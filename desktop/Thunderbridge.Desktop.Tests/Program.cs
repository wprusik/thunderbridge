using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text.Json;
using Thunderbridge.Desktop;

if (args is ["--state-dir", _, "desktop-auth", "fake-user"])
{
    Console.WriteLine("{\"type\":\"captcha\",\"url\":\"https://verify.proton.me/start\"}");
    Console.WriteLine("{\"type\":\"totp\"}");
    var answer = Console.ReadLine();
    if (answer != "{\"value\":\"123456\"}") return 3;
    Console.WriteLine(JsonSerializer.Serialize(new { type = "authenticated", bridge_password = Convert.ToBase64String(new byte[32]) }));
    return 0;
}

var root = Path.Combine(Path.GetTempPath(), "ThunderbridgeTests-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
try
{
    var file = new SettingsStore(root);
    Check(file.Load().Accounts.Count == 0, "A new store is empty");
    var alice = new BridgeAccount("alice", 1993, 1465, true, null);
    var bob = SettingsStore.NextAccount("bob", [alice]);
    Check(bob.ImapPort == 1994 && bob.SmtpPort == 1466, "A second account gets a free port pair");
    Check(bob.Enabled, "New accounts are enabled");
    Check(bob.UseTls, "New accounts default to SSL/TLS");
    File.WriteAllText(file.SettingsPath, "{\"accounts\":[{\"username\":\"alice\",\"imap_port\":1993,\"smtp_port\":1465,\"enabled\":true}]}");
    Check(file.Load().Accounts[0].UseTls, "Legacy account settings keep SSL/TLS");
    Reject(() => file.Save(new([alice, alice with { Username = "ALICE" }])), "Case-insensitive duplicates");
    Reject(() => file.Save(new([alice, bob with { SmtpPort = alice.ImapPort }])), "Cross-protocol collisions");
    Reject(() => file.Save(new([alice with { ImapPort = 0 }])), "Invalid port");
    Reject(() => file.Save(new([alice with { Username = "--config" }])), "Invalid username");

    var secret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    alice = alice with { ProtectedPassword = UserSecret.Protect(secret) };
    file.Save(new([alice, bob with { Enabled = false, UseTls = false }]));
    Check(!File.ReadAllText(file.SettingsPath).Contains(secret), "No plaintext password in settings");
    Check(UserSecret.Unprotect(file.Load().Accounts[0].ProtectedPassword!) == secret, "DPAPI round trip");
    Check(!file.Load().Accounts[1].Enabled, "Disabled account stays disabled");
    Check(!file.Load().Accounts[1].UseTls && file.Load().Accounts[0].UseTls, "Connection security is saved per account");
    Check(!Directory.EnumerateFiles(root, "*.tmp").Any(), "Settings leave no temporary files");
    Check(BridgeProcess.IsVerificationUrl("https://verify.proton.me/start"), "Proton verification URL accepted");
    Check(!BridgeProcess.IsVerificationUrl("https://verify.proton.me.example.com/start"), "Only the exact Proton host is allowed");
    Check(!BridgeProcess.IsVerificationUrl("https://user@verify.proton.me/start"), "User-info is rejected");
    Check(!BridgeProcess.IsVerificationUrl("http://verify.proton.me/start"), "Verification requires TLS");
    Check(!BridgeProcess.IsVerificationUrl("https://verify.proton.me:8443/start"), "Unexpected verification port rejected");
    Check(BridgeEvent.Parse("{\"type\":\"captcha\",\"url\":\"https://verify.proton.me/start\"}").Type == "captcha", "Login event decoded");
    Check(WindowsService.Dispatch(["--invalid"]) == 87, "Unknown service arguments rejected");
    Check(WindowsService.ImageSupportsConnectionSettings("\"C:\\Program Files\\Thunderbridge\\Thunderbridge.Service.exe\" --service-run-v2 S-1 \"C:\\state\""), "Updated service supports account connection settings");
    Check(!WindowsService.ImageSupportsConnectionSettings("\"C:\\Program Files\\Thunderbridge\\Thunderbridge.Service.exe\" --service-run S-1 \"C:\\state --service-run-v2 test\""), "Legacy service requires an update for non-TLS accounts");
    Check(!WindowsService.ImageSupportsConnectionSettings(""), "An empty service image declares no connection settings");
    _ = WindowsService.Query();
    Check(true, "Service metadata query works without elevation");
    await TestAuthPromptTransitionsAsync(root);
    if (args is [var core]) await TestListenersAsync(Path.GetFullPath(core), root, file);
    Console.WriteLine("Desktop tests passed.");
}
finally { Directory.Delete(root, true); }
return 0;

static void Check(bool success, string label)
{
    if (!success) throw new Exception(label);
    Console.WriteLine("PASS " + label);
}

static void Reject(Action action, string label)
{
    try { action(); }
    catch (InvalidDataException) { Check(true, label); return; }
    throw new Exception(label + " was accepted");
}

static async Task TestAuthPromptTransitionsAsync(string root)
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    bool captchaClosed = false;
    var password = await BridgeProcess.AuthenticateAsync(Environment.ProcessPath!, root, "fake-user", Prompt, deadline.Token);
    Check(password == Convert.ToBase64String(new byte[32]), "Simulated browser verification followed by TOTP succeeds");

    async Task<string?> Prompt(BridgeEvent step, CancellationToken token)
    {
        if (step.Type == "captcha")
        {
            try { await Task.Delay(Timeout.InfiniteTimeSpan, token); }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { captchaClosed = true; }
            return null;
        }
        Check(captchaClosed && step.Type == "totp", "New prompt dismisses the completed CAPTCHA");
        return "123456";
    }
}

static async Task TestListenersAsync(string core, string directory, SettingsStore store)
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(45));
    File.WriteAllText(Path.Combine(directory, "sessions.json"), "{\"alice\":\"fixture\",\"bob\":\"fixture\"}");
    var sockets = Enumerable.Range(0, 6).Select(_ => new TcpListener(IPAddress.Loopback, 0)).ToArray();
    int[] ports;
    try
    {
        foreach (var socket in sockets) socket.Start();
        ports = sockets.Select(socket => ((IPEndPoint)socket.LocalEndpoint).Port).ToArray();
    }
    finally { foreach (var socket in sockets) socket.Stop(); }
    var alice = new BridgeAccount("alice", ports[0], ports[1], true, null);
    var bob = new BridgeAccount("bob", ports[2], ports[3], true, null);
    store.Save(new([alice, bob]));

    var competingListener = new TcpListener(IPAddress.Loopback, bob.SmtpPort);
    competingListener.Start();
    try
    {
        try
        {
            await using var unexpected = await BridgeWorker.StartAsync(core, directory, deadline.Token);
            throw new Exception("A worker started with an occupied SMTP port.");
        }
        catch (IOException)
        {
            foreach (var port in ports.Take(3)) CheckFree(port);
        }
    }
    finally { competingListener.Stop(); }

    var pem = Path.Combine(directory, "export.pem");
    await BridgeProcess.RunCommandAsync(core, directory, "export-cert", "--out", pem);
    using var expected = X509Certificate2.CreateFromPem(await File.ReadAllTextAsync(pem, deadline.Token));
    var fingerprint = expected.GetCertHash(HashAlgorithmName.SHA256);
    await using (var worker = await BridgeWorker.StartAsync(core, directory, deadline.Token))
    {
        await CheckGreeting(alice.ImapPort, "* OK", "A1 LOGOUT", "* BYE");
        await CheckGreeting(alice.SmtpPort, "220", "QUIT", "221");
        await CheckGreeting(bob.ImapPort, "* OK", "A1 LOGOUT", "* BYE");
        await CheckGreeting(bob.SmtpPort, "220", "QUIT", "221");

        try
        {
            await using var unexpected = await BridgeWorker.StartAsync(core, directory, deadline.Token);
            throw new Exception("A second worker started with the same state directory.");
        }
        catch (IOException)
        {
            Check(true, "A second worker cannot use the same state directory");
            await CheckGreeting(alice.SmtpPort, "220", "QUIT", "221");
        }
    }
    foreach (var port in ports.Take(4)) CheckFree(port);

    store.Save(new([alice, bob with { UseTls = false }]));
    await using (var worker = await BridgeWorker.StartAsync(core, directory, deadline.Token))
    {
        await CheckGreeting(alice.ImapPort, "* OK", "A1 LOGOUT", "* BYE");
        await CheckGreeting(alice.SmtpPort, "220", "QUIT", "221");
        await CheckGreeting(bob.ImapPort, "* OK", "A1 LOGOUT", "* BYE", useTls: false);
        await CheckGreeting(bob.SmtpPort, "220", "QUIT", "221", useTls: false);
    }

    store.Save(new([alice, bob with { Enabled = false }]));
    await using (var worker = await BridgeWorker.StartAsync(core, directory, deadline.Token))
    {
        await CheckGreeting(alice.ImapPort, "* OK", "A1 LOGOUT", "* BYE");
        CheckFree(bob.ImapPort);
        CheckFree(bob.SmtpPort);
    }

    File.WriteAllText(Path.Combine(directory, "tls-identity.json"), "{");
    store.Save(new([alice with { Enabled = false }, bob with { UseTls = false }]));
    await using (var worker = await BridgeWorker.StartAsync(core, directory, deadline.Token))
    {
        await CheckGreeting(bob.ImapPort, "* OK", "A1 LOGOUT", "* BYE", useTls: false);
        await CheckGreeting(bob.SmtpPort, "220", "QUIT", "221", useTls: false);
    }
    Check(File.ReadAllText(Path.Combine(directory, "tls-identity.json")) == "{", "A plaintext-only setup does not touch the TLS identity");

    async Task CheckGreeting(int port, string greeting, string command, string response, bool useTls = true)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port, deadline.Token);
        if (!useTls)
        {
            await ExchangeGreeting(tcp.GetStream(), "Plain loopback");
            return;
        }
        using var tls = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false, (_, remote, _, _) =>
            remote is not null && CryptographicOperations.FixedTimeEquals(remote.GetCertHash(HashAlgorithmName.SHA256), fingerprint));
        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "127.0.0.1" }, deadline.Token);
        await ExchangeGreeting(tls, "TLS");

        async Task ExchangeGreeting(Stream stream, string transport)
        {
            using var input = new StreamReader(stream);
            using var output = new StreamWriter(stream) { NewLine = "\r\n", AutoFlush = true };
            Check((await input.ReadLineAsync(deadline.Token))?.StartsWith(greeting) == true, $"{transport} greeting on {port}");
            await output.WriteLineAsync(command.AsMemory(), deadline.Token);
            Check((await input.ReadLineAsync(deadline.Token))?.StartsWith(response) == true, $"Graceful protocol logout on {port}");
        }
    }

    static void CheckFree(int port)
    {
        var claim = new TcpListener(IPAddress.Loopback, port);
        try { claim.Start(); Check(true, $"Port {port} is free"); }
        finally { claim.Stop(); }
    }
}
