using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace Thunderbridge.Desktop;

internal sealed record BridgeEvent(string Type, string? Message, string? Url, string? Destination, string? Password)
{
    internal static BridgeEvent Parse(string line)
    {
        using var json = JsonDocument.Parse(line);
        string? Value(string name) => json.RootElement.TryGetProperty(name, out var item) && item.ValueKind == JsonValueKind.String
            ? item.GetString() : null;
        return new(Value("type") ?? "", Value("message"), Value("url"), Value("destination"), Value("bridge_password"));
    }
}

internal static class BridgeProcess
{
    internal static Process Start(string core, string directory, params string[] arguments)
    {
        var start = new ProcessStartInfo(core)
        {
            WorkingDirectory = Path.GetDirectoryName(core)!,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false),
            StandardOutputEncoding = Encoding.UTF8
        };
        foreach (var argument in new[] { "--state-dir", directory }.Concat(arguments)) start.ArgumentList.Add(argument);
        return Process.Start(start) ?? throw new IOException("Windows could not start the Thunderbridge engine.");
    }

    internal static async Task<string> AuthenticateAsync(string core, string directory, string username,
        Func<BridgeEvent, CancellationToken, Task<string?>> showPrompt, CancellationToken cancellation)
    {
        using var child = Start(core, directory, "desktop-auth", username);
        using var formLifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        using var stop = cancellation.Register(() => TryTerminate(child));
        var drain = child.StandardError.BaseStream.CopyToAsync(Stream.Null);
        Task prompt = Task.CompletedTask;
        CancellationTokenSource? activePrompt = null;
        try
        {
            while (await child.StandardOutput.ReadLineAsync(cancellation) is { } line)
            {
                if (line.Length == 0) continue;
                var status = BridgeEvent.Parse(line);
                switch (status.Type)
                {
                    case "authenticated" when status.Password is { Length: 44 } password:
                        if (Convert.FromBase64String(password).Length != 32)
                            throw new InvalidDataException("The engine returned an invalid bridge password.");
                        return password;
                    case "error":
                        throw new IOException(status.Message ?? "Proton login failed.");
                    case "password" or "totp" or "mailbox_password" or "verification_code" or "captcha":
                        if (activePrompt is not null)
                        {
                            activePrompt.Cancel();
                            await prompt;
                            activePrompt.Dispose();
                        }
                        activePrompt = CancellationTokenSource.CreateLinkedTokenSource(formLifetime.Token);
                        prompt = RespondAsync(status, activePrompt.Token);
                        break;
                    default:
                        throw new InvalidDataException("The engine returned an unexpected login response.");
                }
            }
            cancellation.ThrowIfCancellationRequested();
            await prompt;
            throw new IOException("The engine stopped before Proton login completed.");
        }
        finally
        {
            formLifetime.Cancel();
            TryTerminate(child);
            await child.WaitForExitAsync();
            try { await prompt; }
            catch (Exception ex) when (ex is IOException or OperationCanceledException) { }
            activePrompt?.Dispose();
            await drain;
        }

        async Task RespondAsync(BridgeEvent status, CancellationToken promptToken)
        {
            try
            {
                var answer = await showPrompt(status, promptToken);
                if (promptToken.IsCancellationRequested) return;
                if (answer is null)
                {
                    TryTerminate(child);
                    throw new OperationCanceledException("Login canceled.");
                }
                await child.StandardInput.WriteLineAsync(JsonSerializer.Serialize(new { value = answer }));
                await child.StandardInput.FlushAsync(formLifetime.Token);
            }
            catch (OperationCanceledException) when (promptToken.IsCancellationRequested) { }
            catch
            {
                if (!formLifetime.IsCancellationRequested) TryTerminate(child);
                throw;
            }
        }
    }

    internal static bool IsVerificationUrl(string? url) => Uri.TryCreate(url, UriKind.Absolute, out var result)
        && result.Scheme == Uri.UriSchemeHttps && result.IdnHost == "verify.proton.me"
        && result.IsDefaultPort && result.UserInfo.Length == 0;

    internal static async Task RunCommandAsync(string core, string directory, params string[] args)
    {
        using var child = Start(core, directory, args);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var stop = timeout.Token.Register(() => TryTerminate(child));
        var drainOutput = child.StandardOutput.BaseStream.CopyToAsync(Stream.Null);
        var drainError = child.StandardError.BaseStream.CopyToAsync(Stream.Null);
        await child.WaitForExitAsync();
        await Task.WhenAll(drainOutput, drainError);
        if (child.ExitCode != 0) throw new IOException("The engine could not complete this operation.");
    }

    internal static void TryTerminate(Process process)
    {
        try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
        catch (InvalidOperationException) { }
        catch (System.ComponentModel.Win32Exception) when (process.HasExited) { }
    }
}

internal sealed class BridgeWorker : IAsyncDisposable
{
    private readonly Process child;
    private readonly Task drainError;
    private Task drainOutput = Task.CompletedTask;
    private bool disposed;

    private BridgeWorker(Process child)
    {
        this.child = child;
        drainError = child.StandardError.BaseStream.CopyToAsync(Stream.Null);
        Completion = ObserveExitAsync();
    }

    internal Task<int> Completion { get; }

    internal static async Task<BridgeWorker> StartAsync(string corePath, string stateDirectory, CancellationToken token)
    {
        var worker = new BridgeWorker(BridgeProcess.Start(corePath, stateDirectory,
            "desktop-serve", AppPaths.SettingsFile(stateDirectory)));
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(20));
        try
        {
            var line = await worker.child.StandardOutput.ReadLineAsync(deadline.Token);
            if (line is null) throw new IOException("The engine stopped before its listeners started.");
            var status = BridgeEvent.Parse(line);
            if (status.Type != "ready") throw new IOException(status.Message ?? "The listening ports could not be opened.");
            worker.drainOutput = worker.child.StandardOutput.BaseStream.CopyToAsync(Stream.Null);
            return worker;
        }
        catch
        {
            await worker.DisposeAsync();
            throw;
        }
    }

    private async Task<int> ObserveExitAsync()
    {
        await child.WaitForExitAsync().ConfigureAwait(false);
        return child.ExitCode;
    }

    public async ValueTask DisposeAsync()
    {
        if (disposed) return;
        disposed = true;
        try { child.StandardInput.Close(); }
        catch (IOException) { }
        try { await Completion.WaitAsync(TimeSpan.FromSeconds(4)); }
        catch (TimeoutException) { BridgeProcess.TryTerminate(child); }
        await Completion;
        await Task.WhenAll(drainError, drainOutput);
        child.Dispose();
    }
}
