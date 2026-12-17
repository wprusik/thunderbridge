using System.Collections;
using System.ComponentModel;
using System.Diagnostics.CodeAnalysis;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Thunderbridge.Desktop;

internal sealed record ServiceSnapshot(bool Installed, bool Automatic, bool Running, string? State = null,
    bool SupportsConnectionSettings = false);

internal static class WindowsService
{
    private const uint ManagerConnect = 1;
    private const uint ManagerCreate = 2;
    private const uint QueryConfig = 1;
    private const uint ChangeConfig = 2;
    private const uint QueryStatus = 4;
    private const uint StartAccess = 16;
    private const uint StopAccess = 32;
    private const uint DeleteAccess = 0x10000;
    private const uint WriteDacl = 0x40000;
    private const uint ServiceOwnProcess = 16;
    private const uint StartAutomatic = 2;
    private const uint StartDemand = 3;
    private const uint Stopped = 1;
    private const uint StartPending = 2;
    private const uint StopPending = 3;
    private const uint Running = 4;
    private const uint ControlStop = 1;
    private const uint ControlShutdown = 5;
    private const uint AcceptStopAndShutdown = 5;
    private const uint ServiceFailureActionsInfo = 2;
    private const uint ServiceFailureActionsFlagInfo = 4;
    private const uint ServiceSidInfo = 5;
    private const uint ServiceSidEnabled = 1;
    private const uint NoFailureAction = 0;
    private const uint RestartService = 1;
    private const uint NoChange = uint.MaxValue;
    private const string LocalService = "NT AUTHORITY\\LocalService";
    private const string LauncherFile = "Thunderbridge.Service.exe";
    private const string CoreFile = "thunderbridge-core.exe";
    private const string RunArgument = "--service-run-v2";
    private const string LegacyRunArgument = "--service-run";
    private static readonly object ElevationLock = new();

    internal static ServiceSnapshot Query()
    {
        using var manager = Connect();
        using var service = TryOpen(manager, CurrentOwner(), QueryConfig | QueryStatus);
        if (service is null)
            return new(false, false, false);

        var status = GetStatus(service);
        string? state = status.State switch
        {
            StartPending => "Starting…",
            StopPending => "Stopping…",
            Stopped when status.ExitCode != 0 => "The service stopped with an error.",
            _ => null
        };
        var config = ReadConfig(service);
        return new(true, config.StartType == StartAutomatic, status.State == Running, state,
            ImageSupportsConnectionSettings(config.Image));
    }

    internal static bool ImageSupportsConnectionSettings(string image)
    {
        if (!image.StartsWith('"')) return false;
        int endOfExecutable = image.IndexOf('"', 1);
        return endOfExecutable > 1 &&
            image.AsSpan(endOfExecutable + 1).StartsWith($" {RunArgument} ", StringComparison.Ordinal);
    }

    internal static async Task InstallAsync()
    {
        AppPaths.PrepareState();
        if (!Query().Installed)
        {
            RequirePackagedExecutable();
            await ElevateAsync("install");
        }
        GrantStateAccess();
    }

    private static void GrantStateAccess()
    {
        var directory = new DirectoryInfo(AppPaths.StateDirectory);
        if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("The Thunderbridge state directory cannot be a link.");
        var acl = directory.GetAccessControl(AccessControlSections.Access);
        acl.SetAccessRule(StateAccess(ServiceIdentity(CurrentOwner())));
        directory.SetAccessControl(acl);
    }

    internal static Task SetAutomaticAsync(bool automatic)
    {
        if (automatic)
            GrantStateAccess();
        return ElevateAsync(automatic ? "automatic" : "manual");
    }

    internal static Task UpdateAsync()
    {
        RequirePackagedExecutable();
        GrantStateAccess();
        return ElevateAsync("update");
    }

    internal static async Task StartAsync()
    {
        using var manager = Connect();
        using var service = Open(manager, CurrentOwner(), QueryStatus | StartAccess);
        GrantStateAccess();
        await StartAsync(service);
    }

    private static async Task StartAsync(ServiceHandle service)
    {
        if (GetStatus(service).State == StopPending)
            await WaitForAsync(service, Stopped);
        if (!StartService(service, 0, IntPtr.Zero) && Marshal.GetLastPInvokeError() != 1056)
            throw NativeError();
        await WaitForAsync(service, Running);
    }

    internal static async Task StopAsync()
    {
        using var manager = Connect();
        using var service = Open(manager, CurrentOwner(), QueryStatus | StopAccess);
        await StopAsync(service);
    }

    internal static async Task RemoveAsync()
    {
        if (!Query().Installed)
            return;
        var serviceSid = ServiceIdentity(CurrentOwner());
        await ElevateAsync("remove");
        var directory = new DirectoryInfo(AppPaths.StateDirectory);
        if (!directory.Exists)
            return;
        if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("The Thunderbridge state directory cannot be a link.");
        var acl = directory.GetAccessControl(AccessControlSections.Access);
        acl.PurgeAccessRules(serviceSid);
        directory.SetAccessControl(acl);
    }

    internal static int Dispatch(string[] args)
    {
        try
        {
            if (args is [RunArgument or LegacyRunArgument, var runOwner, var runDirectory])
                return Run(ParseOwner(runOwner), ValidateStatePath(runDirectory));

            if (args is ["--service-admin", var operation, var adminOwner, var adminDirectory])
            {
                using var identity = WindowsIdentity.GetCurrent();
                if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                    return 5;
                Admin(operation, ParseOwner(adminOwner), ValidateStatePath(adminDirectory));
                return 0;
            }
            return 87;
        }
        catch (Win32Exception error)
        {
            return error.NativeErrorCode == 0 ? 1 : error.NativeErrorCode;
        }
        catch (Exception)
        {
            return 1;
        }
    }

    private static FileSystemAccessRule StateAccess(SecurityIdentifier sid) => new(sid,
        FileSystemRights.Modify, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.None, AccessControlType.Allow);

    private static SecurityIdentifier CurrentOwner()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return ParseOwner(identity.User?.Value ?? throw new InvalidOperationException("No Windows user SID."));
    }

    private static SecurityIdentifier ParseOwner(string value)
    {
        var sid = new SecurityIdentifier(value);
        if (sid.AccountDomainSid is null && !sid.Value.StartsWith("S-1-12-1-", StringComparison.Ordinal))
            throw new ArgumentException("A Windows user SID is required.");
        return sid;
    }

    private static SecurityIdentifier ServiceIdentity(SecurityIdentifier owner) =>
        (SecurityIdentifier)new NTAccount("NT SERVICE", ServiceName(owner)).Translate(typeof(SecurityIdentifier));

    private static string ServiceName(SecurityIdentifier owner) => $"Thunderbridge-{owner.Value}";

    private static string ValidateStatePath(string value)
    {
        if (!Path.IsPathFullyQualified(value) || value.Length < 4 || !char.IsAsciiLetter(value[0]) ||
            value[1] != ':' || value.AsSpan(2).Contains(':') || value.Any(c => c is '"' or '%' || char.IsControl(c)))
            throw new ArgumentException("The Thunderbridge state path must be a local absolute Windows path.");
        var fullPath = Path.GetFullPath(value);
        if (!fullPath.EndsWith(Path.Combine("Thunderbridge", "state"), StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(Path.GetFileName(Path.GetDirectoryName(fullPath)), "Thunderbridge", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Unexpected Thunderbridge state path.");
        return fullPath;
    }

    private static string InstallDirectory(SecurityIdentifier owner)
    {
        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!Path.IsPathFullyQualified(programFiles) || !Directory.Exists(programFiles))
            throw new InvalidOperationException("Windows could not locate Program Files.");
        return Path.Combine(programFiles, "Thunderbridge", owner.Value);
    }

    [UnconditionalSuppressMessage("SingleFile", "IL3000", Justification = "An empty assembly location identifies a single-file publish.")]
    private static void RequirePackagedExecutable()
    {
        if (typeof(WindowsService).Assembly.Location.Length != 0)
            throw new InvalidOperationException("Service installation requires the published single-file Thunderbridge executable.");
    }

    private static async Task ElevateAsync(string operation)
    {
        var launch = new ProcessStartInfo(Environment.ProcessPath ?? throw new InvalidOperationException("The executable path is unavailable."))
        {
            UseShellExecute = true,
            Verb = "runas",
            WorkingDirectory = Environment.SystemDirectory
        };
        launch.ArgumentList.Add("--service-admin");
        launch.ArgumentList.Add(operation);
        launch.ArgumentList.Add(CurrentOwner().Value);
        launch.ArgumentList.Add(ValidateStatePath(AppPaths.StateDirectory));

        // Keep the launched executable stable while the elevation request is resolved.
        using var executable = File.Open(launch.FileName, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var process = StartElevated(launch);
        await process.WaitForExitAsync();
        if (process.ExitCode != 0)
            throw new Win32Exception(process.ExitCode, $"Windows service operation failed (code {process.ExitCode}).");
    }

    private static Process StartElevated(ProcessStartInfo launch)
    {
        lock (ElevationLock)
        {
            // ShellExecute accepts no separate environment block. Avoid forwarding development
            // host configuration, optional assemblies and profiler settings into the helper.
            var variables = Environment.GetEnvironmentVariables().Cast<DictionaryEntry>()
                .Where(entry => entry.Key is string name && (name.StartsWith("DOTNET_", StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith("CORECLR_", StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith("COREHOST_", StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith("COR_", StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith("COMPLUS_", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("APP_CONTEXT_SWITCH_OVERRIDES", StringComparison.OrdinalIgnoreCase)))
                .ToArray();
            try
            {
                foreach (var variable in variables)
                    Environment.SetEnvironmentVariable((string)variable.Key, null);
                return Process.Start(launch) ?? throw new InvalidOperationException("Windows did not start the service installer.");
            }
            finally
            {
                foreach (var variable in variables)
                    Environment.SetEnvironmentVariable((string)variable.Key, (string?)variable.Value);
            }
        }
    }

    private static void Admin(string operation, SecurityIdentifier owner, string stateDirectory)
    {
        if (operation == "install")
        {
            Install(owner, stateDirectory);
            return;
        }
        if (operation == "update")
        {
            Update(owner, stateDirectory);
            return;
        }

        using var manager = Connect();
        if (operation == "remove")
        {
            using var service = TryOpen(manager, owner, DeleteAccess | QueryStatus | StopAccess);
            if (service is not null)
            {
                StopAsync(service).GetAwaiter().GetResult();
                if (!DeleteService(service))
                    throw NativeError();
            }
            RemoveBinaries(owner);
            return;
        }

        uint startType = operation switch
        {
            "automatic" => StartAutomatic,
            "manual" => StartDemand,
            _ => throw new ArgumentException("Unknown service operation.")
        };
        using var configured = Open(manager, owner, ChangeConfig | StartAccess);
        ConfigureRecovery(configured, startType == StartAutomatic);
        if (!ChangeServiceConfig(configured, NoChange, startType, NoChange, null, null, IntPtr.Zero,
                null, null, null, null))
            throw NativeError();
    }

    private static void ConfigureRecovery(ServiceHandle service, bool automatic)
    {
        // The SCM repeats the last action. End the sequence after three attempts.
        ServiceAction[] actions = automatic
            ? [new(RestartService, 5_000), new(RestartService, 30_000), new(RestartService, 120_000), new(NoFailureAction, 0)]
            : [new(NoFailureAction, 0)];
        var pinned = GCHandle.Alloc(actions, GCHandleType.Pinned);
        try
        {
            var recovery = new ServiceFailureActions
            {
                ResetPeriod = 24 * 60 * 60,
                ActionCount = (uint)actions.Length,
                Actions = pinned.AddrOfPinnedObject()
            };
            if (!ChangeServiceFailureActions(service, ServiceFailureActionsInfo, ref recovery))
                throw NativeError();
        }
        finally { pinned.Free(); }

        uint recoverOnReportedFailure = automatic ? 1u : 0u;
        if (!ChangeServiceConfig2(service, ServiceFailureActionsFlagInfo, ref recoverOnReportedFailure))
            throw NativeError();
    }

    private static void Install(SecurityIdentifier owner, string stateDirectory)
    {
        RequirePackagedExecutable();
        using var manager = Connect(ManagerConnect | ManagerCreate);
        using var existing = TryOpen(manager, owner, QueryStatus);
        if (existing is not null)
            return;

        var installDirectory = StageBinaries(owner);
        var image = ImageCommand(installDirectory, owner, stateDirectory);
        using var service = CreateService(manager, ServiceName(owner), $"Thunderbridge ({owner.Value})",
            ChangeConfig | DeleteAccess | WriteDacl, ServiceOwnProcess, StartDemand, 1, image,
            null, IntPtr.Zero, null, LocalService, null);
        if (service.IsInvalid)
        {
            var error = NativeError();
            TryRemoveVersion(installDirectory);
            throw error;
        }
        try
        {
            uint sidType = ServiceSidEnabled;
            if (!ChangeServiceConfig2(service, ServiceSidInfo, ref sidType))
                throw NativeError();
            // Only administrators can change the service. Its owner can query, start and stop it.
            var security = new RawSecurityDescriptor($"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCRPWP;;;{owner.Value})");
            var bytes = new byte[security.BinaryLength];
            security.GetBinaryForm(bytes, 0);
            if (!SetServiceObjectSecurity(service, 4, bytes))
                throw NativeError();
        }
        catch
        {
            DeleteService(service);
            TryRemoveVersion(installDirectory);
            throw;
        }
    }

    private static void Update(SecurityIdentifier owner, string stateDirectory)
    {
        RequirePackagedExecutable();
        using var manager = Connect();
        using var service = Open(manager, owner, QueryConfig | QueryStatus | ChangeConfig | StopAccess | StartAccess);
        var config = ReadConfig(service);
        var current = config.Image;
        int closingQuote = current.IndexOf('"', 1);
        if (!current.StartsWith('"') || closingQuote < 2)
            throw new InvalidOperationException("The installed service image is invalid.");
        var previousDirectory = ValidatedVersionDirectory(owner, current[1..closingQuote]);
        if (current != ImageCommand(previousDirectory, owner, stateDirectory) &&
            current != ImageCommand(previousDirectory, owner, stateDirectory, LegacyRunArgument))
            throw new InvalidOperationException("The installed service is configured for a different state directory.");

        var initialState = GetStatus(service).State;
        bool wasRunning = initialState is Running or StartPending;
        var staged = StageBinaries(owner);
        bool changed = false;
        try
        {
            StopAsync(service).GetAwaiter().GetResult();
            ChangeImage(service, ImageCommand(staged, owner, stateDirectory));
            changed = true;
            ConfigureRecovery(service, config.StartType == StartAutomatic);
            if (wasRunning)
                StartAsync(service).GetAwaiter().GetResult();
        }
        catch
        {
            if (changed)
            {
                StopAsync(service).GetAwaiter().GetResult();
                ChangeImage(service, current);
            }
            TryRemoveVersion(staged);
            if (wasRunning && GetStatus(service).State == Stopped)
                StartAsync(service).GetAwaiter().GetResult();
            throw;
        }
        TryRemoveVersion(previousDirectory, removeDirectory: previousDirectory != InstallDirectory(owner));
    }

    private static void ChangeImage(ServiceHandle service, string image)
    {
        if (!ChangeServiceConfig(service, NoChange, NoChange, NoChange, image, null, IntPtr.Zero, null, null, null, null))
            throw NativeError();
    }

    private static string ImageCommand(string directory, SecurityIdentifier owner, string stateDirectory, string argument = RunArgument) =>
        $"\"{Path.Combine(directory, LauncherFile)}\" {argument} {owner.Value} \"{stateDirectory}\"";

    private static string StageBinaries(SecurityIdentifier owner)
    {
        var root = InstallDirectory(owner);
        EnsureInstallDirectory(root);
        var directory = Path.Combine(root, "v-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var executable = Environment.ProcessPath ?? throw new InvalidOperationException("The executable path is unavailable.");
        try
        {
            File.Copy(executable, Path.Combine(directory, LauncherFile));
            AppPaths.WriteBundledCore(Path.Combine(directory, CoreFile));
            return directory;
        }
        catch
        {
            TryRemoveVersion(directory);
            throw;
        }
    }

    private static string ValidatedVersionDirectory(SecurityIdentifier owner, string executable)
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(executable));
        var root = InstallDirectory(owner);
        if (directory is null || !Path.GetFileName(executable).Equals(LauncherFile, StringComparison.OrdinalIgnoreCase) ||
            !(directory.Equals(root, StringComparison.OrdinalIgnoreCase) ||
              (Path.GetDirectoryName(directory)?.Equals(root, StringComparison.OrdinalIgnoreCase) == true &&
               IsVersionDirectory(directory))))
            throw new InvalidOperationException("The Windows service executable is outside its installation directory.");
        return directory;
    }

    private static bool IsVersionDirectory(string directory) => Path.GetFileName(directory)
        is { Length: 34 } name && name.StartsWith("v-", StringComparison.Ordinal) && Guid.TryParseExact(name[2..], "N", out _);

    private static void EnsureInstallDirectory(string directory)
    {
        var root = Path.GetDirectoryName(directory) ?? throw new InvalidOperationException("Program Files is unavailable.");
        RejectLink(Path.GetDirectoryName(root)!);
        EnsureProtectedDirectory(root);
        EnsureProtectedDirectory(directory);
    }

    private static void EnsureProtectedDirectory(string path)
    {
        RejectLink(path);
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var service = new SecurityIdentifier(WellKnownSidType.LocalServiceSid, null);
        var security = new DirectorySecurity();
        security.SetOwner(administrators);
        security.SetAccessRuleProtection(true, false);
        var inheritance = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        foreach (var admin in new[] { administrators, system })
            security.AddAccessRule(new FileSystemAccessRule(admin, FileSystemRights.FullControl, inheritance,
                PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(service, FileSystemRights.ReadAndExecute, inheritance,
            PropagationFlags.None, AccessControlType.Allow));

        var directory = new DirectoryInfo(path);
        if (!directory.Exists)
            directory.Create(security);
        var installedSecurity = directory.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        var owner = (SecurityIdentifier?)installedSecurity.GetOwner(typeof(SecurityIdentifier));
        const FileSystemRights write = FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        if (owner != administrators && owner != system || !installedSecurity.AreAccessRulesProtected ||
            installedSecurity.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
                .Any(rule => rule.AccessControlType == AccessControlType.Allow && (rule.FileSystemRights & write) != 0 &&
                    !rule.IdentityReference.Equals(administrators) && !rule.IdentityReference.Equals(system)))
            throw new InvalidOperationException("The service installation directory does not have the expected Windows permissions.");
    }

    private static void RejectLink(string path)
    {
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("A service installation path is a link.");
        }
        catch (FileNotFoundException) { }
        catch (DirectoryNotFoundException) { }
    }

    private static void RemoveBinaries(SecurityIdentifier owner)
    {
        var directory = InstallDirectory(owner);
        RejectLink(Path.GetDirectoryName(directory)!);
        RejectLink(directory);
        if (!Directory.Exists(directory))
            return;
        foreach (var version in Directory.EnumerateDirectories(directory).Where(IsVersionDirectory))
            RemoveVersion(version, removeDirectory: true);
        RemoveVersion(directory, removeDirectory: true);
    }

    private static void TryRemoveVersion(string directory, bool removeDirectory = true)
    {
        try { RemoveVersion(directory, removeDirectory); }
        catch (Exception result) when (result is IOException or UnauthorizedAccessException) { }
    }

    private static void RemoveVersion(string directory, bool removeDirectory)
    {
        RejectLink(directory);
        foreach (var path in new[] { Path.Combine(directory, LauncherFile), Path.Combine(directory, CoreFile) })
        {
            RejectLink(path);
            // SCM can report stopped just before the process releases its executable mapping.
            for (int attempt = 0; ; attempt++)
            {
                try { File.Delete(path); break; }
                catch (Exception error) when (attempt < 20 && error is IOException or UnauthorizedAccessException)
                {
                    Thread.Sleep(100);
                }
            }
        }
        if (removeDirectory && Directory.Exists(directory) && !Directory.EnumerateFileSystemEntries(directory).Any())
            Directory.Delete(directory);
    }

    private static int Run(SecurityIdentifier owner, string stateDirectory)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (identity.User?.IsWellKnown(WellKnownSidType.LocalServiceSid) != true)
            return 5;
        var executable = Environment.ProcessPath ?? throw new InvalidOperationException("The executable path is unavailable.");
        var directory = ValidatedVersionDirectory(owner, executable);

        var name = ServiceName(owner);
        ServiceMainCallback main = (_, _) => ServiceMain(name, stateDirectory, Path.Combine(directory, CoreFile));
        var table = new[] { new ServiceTableEntry(name, Marshal.GetFunctionPointerForDelegate(main)), default };
        bool dispatched = StartServiceCtrlDispatcher(table);
        int error = Marshal.GetLastPInvokeError();
        GC.KeepAlive(main);
        return dispatched ? 0 : error;
    }

    private static void ServiceMain(string name, string stateDirectory, string core)
    {
        using var stop = new CancellationTokenSource();
        IntPtr handle = IntPtr.Zero;
        ServiceControlCallback handler = (code, _, _, _) =>
        {
            if (code is ControlStop or ControlShutdown)
            {
                Report(handle, StopPending, delay: 15000);
                stop.Cancel();
            }
            return 0;
        };
        handle = RegisterServiceCtrlHandlerEx(name, handler, IntPtr.Zero);
        if (handle == IntPtr.Zero)
            return;

        uint exitCode = 0;
        try
        {
            Report(handle, StartPending, delay: 20000);
            RunWorkerAsync().GetAwaiter().GetResult();
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (Exception) { exitCode = 1066; }
        Report(handle, Stopped, exitCode);
        GC.KeepAlive(handler);

        async Task RunWorkerAsync()
        {
            RejectLink(stateDirectory);
            if (!Directory.Exists(stateDirectory))
                throw new DirectoryNotFoundException("The configured Thunderbridge state directory is unavailable.");
            if (!new SettingsStore(stateDirectory).Load().Accounts.Any(account => account.Enabled))
                return;
            await using var worker = await BridgeWorker.StartAsync(core, stateDirectory, stop.Token);
            Report(handle, Running);
            await worker.Completion.WaitAsync(stop.Token);
            // Report an unexpected worker exit as a process failure even before the next boot.
            // Windows applies the non-crash recovery flag only after reboot.
            if (!stop.IsCancellationRequested)
                Environment.Exit(1);
        }
    }

    private static void Report(IntPtr handle, uint state, uint error = 0, uint delay = 0)
    {
        var status = new ServiceStatus
        {
            Type = ServiceOwnProcess,
            State = state,
            Accepted = state == Running ? AcceptStopAndShutdown : 0,
            ExitCode = error,
            SpecificExitCode = error == 1066 ? 1u : 0,
            Checkpoint = delay == 0 ? 0u : 1,
            WaitHint = delay
        };
        SetServiceStatus(handle, ref status);
    }

    private static async Task StopAsync(ServiceHandle service)
    {
        var status = GetStatus(service).State;
        if (status == Stopped)
            return;
        if (status == StartPending)
            await WaitForAsync(service, Running);
        if (!ControlService(service, ControlStop, out _) && Marshal.GetLastPInvokeError() is not (1061 or 1062))
            throw NativeError();
        await WaitForAsync(service, Stopped);
    }

    private static async Task WaitForAsync(ServiceHandle service, uint desired)
    {
        var deadline = Stopwatch.StartNew();
        do
        {
            var status = GetStatus(service);
            if (status.State == desired)
                return;
            if (status.State == Stopped)
                throw new InvalidOperationException("The bridge service stopped during startup. Check account configuration and port availability.");
            await Task.Delay(200);
        } while (deadline.Elapsed < TimeSpan.FromSeconds(30));
        throw new TimeoutException("Timed out waiting for the Thunderbridge service.");
    }

    private static ServiceHandle Connect(uint access = ManagerConnect)
    {
        var handle = OpenSCManager(null, null, access);
        if (!handle.IsInvalid)
            return handle;
        var error = NativeError();
        handle.Dispose();
        throw error;
    }

    private static ServiceHandle Open(ServiceHandle manager, SecurityIdentifier owner, uint access) =>
        TryOpen(manager, owner, access) ?? throw new InvalidOperationException("The Thunderbridge service is not installed.");

    private static ServiceHandle? TryOpen(ServiceHandle manager, SecurityIdentifier owner, uint access)
    {
        var service = OpenService(manager, ServiceName(owner), access);
        if (!service.IsInvalid)
            return service;
        var error = NativeError();
        service.Dispose();
        if (error.NativeErrorCode == 1060)
            return null;
        throw error;
    }

    private static ServiceStatus GetStatus(ServiceHandle service)
    {
        if (!QueryServiceStatus(service, out var status))
            throw NativeError();
        return status;
    }

    private static (uint StartType, string Image) ReadConfig(ServiceHandle service)
    {
        QueryServiceConfig(service, IntPtr.Zero, 0, out uint size);
        if (Marshal.GetLastPInvokeError() != 122 || size > 8192)
            throw NativeError();
        IntPtr buffer = Marshal.AllocHGlobal((int)size);
        try
        {
            if (!QueryServiceConfig(service, buffer, size, out _))
                throw NativeError();
            var config = Marshal.PtrToStructure<ServiceConfig>(buffer);
            return (config.StartType, Marshal.PtrToStringUni(config.Image) ?? "");
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static Win32Exception NativeError() => new(Marshal.GetLastPInvokeError());

    private sealed class ServiceHandle() : SafeHandleZeroOrMinusOneIsInvalid(true)
    {
        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint Type, State, Accepted, ExitCode, SpecificExitCode, Checkpoint, WaitHint;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceConfig
    {
        public uint Type, StartType, ErrorControl;
        public IntPtr Image;
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct ServiceAction(uint type, uint delay)
    {
        private readonly uint type = type;
        private readonly uint delay = delay;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceFailureActions
    {
        public uint ResetPeriod;
        public IntPtr RebootMessage;
        public IntPtr Command;
        public uint ActionCount;
        public IntPtr Actions;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private readonly struct ServiceTableEntry(string? name, IntPtr callback)
    {
        [MarshalAs(UnmanagedType.LPWStr)] private readonly string? name = name;
        private readonly IntPtr callback = callback;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void ServiceMainCallback(uint argc, IntPtr argv);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate uint ServiceControlCallback(uint code, uint kind, IntPtr data, IntPtr context);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ServiceHandle OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ServiceHandle OpenService(ServiceHandle manager, string name, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ServiceHandle CreateService(ServiceHandle manager, string name, string displayName,
        uint access, uint type, uint start, uint error, string image, string? group, IntPtr tag,
        string? dependencies, string user, string? password);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ChangeServiceConfig(ServiceHandle service, uint type, uint start, uint error,
        string? image, string? group, IntPtr tag, string? dependencies, string? user, string? password, string? displayName);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ChangeServiceConfig2(ServiceHandle service, uint infoType, ref uint info);
    [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", ExactSpelling = true, SetLastError = true)]
    private static extern bool ChangeServiceFailureActions(ServiceHandle service, uint infoType, ref ServiceFailureActions info);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetServiceObjectSecurity(ServiceHandle service, uint securityInformation, byte[] descriptor);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryServiceConfig(ServiceHandle service, IntPtr config, uint size, out uint needed);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatus(ServiceHandle service, out ServiceStatus status);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool StartService(ServiceHandle service, uint argc, IntPtr argv);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool ControlService(ServiceHandle service, uint control, out ServiceStatus status);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DeleteService(ServiceHandle service);
    [DllImport("advapi32.dll")] private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool StartServiceCtrlDispatcher([In] ServiceTableEntry[] services);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr RegisterServiceCtrlHandlerEx(string name, ServiceControlCallback callback, IntPtr context);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetServiceStatus(IntPtr handle, ref ServiceStatus status);
}
