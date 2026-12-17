using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Thunderbridge.Desktop;

internal sealed record BridgeAccount(string Username, int ImapPort, int SmtpPort, bool Enabled, string? ProtectedPassword, bool UseTls = true);
internal sealed record BridgeSettings(List<BridgeAccount> Accounts);

internal sealed partial class SettingsStore(string stateDirectory)
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        WriteIndented = true
    };

    internal string SettingsPath => AppPaths.SettingsFile(stateDirectory);

    internal BridgeSettings Load()
    {
        if (!File.Exists(SettingsPath)) return new([]);
        using var stream = File.OpenRead(SettingsPath);
        if (stream.Length > 256 * 1024) throw new InvalidDataException("The settings file is too large.");
        var settings = JsonSerializer.Deserialize<BridgeSettings>(stream, JsonOptions)
            ?? throw new InvalidDataException("The settings file is empty.");
        Validate(settings);
        return settings;
    }

    internal void Save(BridgeSettings settings)
    {
        Validate(settings);
        AppPaths.WriteAtomically(SettingsPath, stream => JsonSerializer.Serialize(stream, settings, JsonOptions));
    }

    internal static BridgeAccount NextAccount(string username, IReadOnlyCollection<BridgeAccount> accounts)
    {
        var reserved = accounts.SelectMany(account => new[] { account.ImapPort, account.SmtpPort }).ToHashSet();
        var imap = Enumerable.Range(1993, 500).First(port => !reserved.Contains(port));
        reserved.Add(imap);
        var smtp = Enumerable.Range(1465, 500).First(port => !reserved.Contains(port));
        return new(username, imap, smtp, true, null);
    }

    internal static void Validate(BridgeSettings settings)
    {
        if (settings.Accounts is null || settings.Accounts.Count > 32)
            throw new InvalidDataException("The bridge supports up to 32 accounts.");

        var usernames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var ports = new HashSet<int>();
        foreach (var account in settings.Accounts)
        {
            if (account?.Username is null || !ValidUsername().IsMatch(account.Username))
                throw new InvalidDataException("Enter a Proton username or email address.");
            if (!usernames.Add(account.Username))
                throw new InvalidDataException("This account is already configured.");
            if (!AddPort(account.ImapPort) || !AddPort(account.SmtpPort))
                throw new InvalidDataException("Use a distinct port from 1024 to 65535 for every IMAP and SMTP listener.");
        }

        bool AddPort(int port) => port is >= 1024 and <= 65535 && ports.Add(port);
    }

    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9_.+@-]{0,253}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ValidUsername();
}

internal static class AppPaths
{
    private static string Root => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Thunderbridge");
    internal static string StateDirectory => Path.Combine(Root, "state");
    internal static string SettingsFile(string stateDirectory) => Path.Combine(stateDirectory, "desktop.json");
    internal static string UserSid => WindowsIdentity.GetCurrent().User?.Value
        ?? throw new InvalidOperationException("Windows could not identify the current user.");

    internal static void PrepareState()
    {
        EnsurePrivateDirectory(Root);
        EnsurePrivateDirectory(StateDirectory);
    }

    internal static string CorePath
    {
        get
        {
            var dir = Path.Combine(Root, "engine");
            EnsurePrivateDirectory(Root);
            EnsurePrivateDirectory(dir);
            using var bundled = OpenBundledCore();
            var digest = SHA256.HashData(bundled);
            var path = Path.Combine(dir, "thunderbridge-" + Convert.ToHexString(digest) + ".exe");
            if (File.Exists(path))
            {
                using var file = File.OpenRead(path);
                if (SHA256.HashData(file).AsSpan().SequenceEqual(digest)) return path;
            }
            WriteBundledCore(path);
            return path;
        }
    }

    internal static void WriteBundledCore(string destination) => WriteAtomically(destination, target =>
    {
        using var bundled = OpenBundledCore();
        bundled.CopyTo(target);
    });

    private static Stream OpenBundledCore() => typeof(AppPaths).Assembly.GetManifestResourceStream("Thunderbridge.Core.exe")
        ?? throw new InvalidOperationException("This desktop build is missing the Rust bridge. Use the complete release executable.");

    internal static void WriteAtomically(string destination, Action<FileStream> write)
    {
        var temporary = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                write(stream);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporary, destination, overwrite: true);
        }
        finally { File.Delete(temporary); }
    }

    private static void EnsurePrivateDirectory(string path)
    {
        var user = new SecurityIdentifier(UserSid);
        var security = new DirectorySecurity();
        security.SetOwner(user);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { user, new(WellKnownSidType.LocalSystemSid, null), new(WellKnownSidType.BuiltinAdministratorsSid, null) })
        {
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        }

        var directory = new DirectoryInfo(path);
        if (!directory.Exists) directory.Create(security);
        directory.Refresh();
        if ((directory.Attributes & FileAttributes.ReparsePoint) != 0 ||
            !user.Equals(directory.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier))))
            throw new IOException("Windows could not verify the Thunderbridge data directory.");
    }
}
