param([Parameter(Mandatory)][string] $Executable)

$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows') {
    throw 'This service fixture requires a disposable GitHub-hosted Windows runner.'
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'The disposable Windows runner must be elevated to exercise its Service Control Manager.'
}
$sid = $identity.User.Value
$serviceName = "Thunderbridge-$sid"
if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
    throw 'There is already a Thunderbridge service on this runner. The fixture cannot manage it.'
}
$app = (Resolve-Path -LiteralPath $Executable).Path
$testRoot = Join-Path (Resolve-Path -LiteralPath $env:RUNNER_TEMP).Path "thunderbridge-service-test-$([Guid]::NewGuid().ToString('N'))"
$state = Join-Path $testRoot 'Thunderbridge/state'

function Invoke-ServiceAdmin([string] $Operation) {
    $argumentLine = "--service-admin $Operation $sid `"$state`""
    $process = Start-Process -FilePath $app -ArgumentList $argumentLine -PassThru -Wait
    if ($process.ExitCode -ne 0) {
        throw "Service operation '$Operation' failed with exit code $($process.ExitCode)."
    }
}

function Assert-Mode([string] $Expected) {
    $mode = (Get-Service -Name $serviceName).StartType.ToString()
    if ($mode -ne $Expected) { throw "Expected service startup mode '$Expected', got '$mode'." }
}

function Assert-Status([string] $Expected) {
    $service = Get-Service -Name $serviceName
    try { $service.WaitForStatus($Expected, [TimeSpan]::FromSeconds(30)) }
    finally { $service.Dispose() }
}

function Assert-RecoveryAfterWorkerExit {
    $current = Get-CimInstance Win32_Service -Filter "Name = '$serviceName'"
    if ($current.State -ne 'Running' -or $current.ProcessId -eq 0) {
        throw 'Expected a running fixture service before checking recovery.'
    }
    $workers = @(Get-CimInstance Win32_Process -Filter "ParentProcessId = $($current.ProcessId) AND Name = 'thunderbridge-core.exe'")
    if ($workers.Count -ne 1) { throw 'Expected exactly one worker owned by the fixture service.' }
    Stop-Process -Id $workers[0].ProcessId -Force

    $wait = [Diagnostics.Stopwatch]::StartNew()
    do {
        Start-Sleep -Milliseconds 250
        $next = Get-CimInstance Win32_Service -Filter "Name = '$serviceName'"
        if ($next.State -eq 'Running' -and $next.ProcessId -ne 0 -and $next.ProcessId -ne $current.ProcessId) {
            return
        }
    } while ($wait.Elapsed -lt [TimeSpan]::FromSeconds(40))
    throw 'Windows did not restart the fixture service after its worker exited.'
}

Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;

public static class ThunderbridgeServiceProbe
{
    public static void Check(int port, string greeting, byte[] certificate)
    {
        using var tcp = new TcpClient();
        tcp.Connect(IPAddress.Loopback, port);
        tcp.ReceiveTimeout = 5000;
        tcp.SendTimeout = 5000;
        var fingerprint = SHA256.HashData(certificate);
        using var ssl = new SslStream(tcp.GetStream(), false, (_, remote, _, _) => remote is not null &&
            CryptographicOperations.FixedTimeEquals(remote.GetCertHash(HashAlgorithmName.SHA256), fingerprint));
        ssl.AuthenticateAsClient("127.0.0.1");
        using var reader = new StreamReader(ssl);
        if (reader.ReadLine()?.StartsWith(greeting, StringComparison.Ordinal) != true)
            throw new InvalidDataException("Unexpected TLS bridge greeting.");
    }
}
'@

$cleanup = $false
try {
    New-Item -ItemType Directory -Path $state | Out-Null
    $ports = @(1..2 | ForEach-Object { [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0) })
    try {
        foreach ($socket in $ports) { $socket.Start() }
        $imap, $smtp = @($ports | ForEach-Object { $_.LocalEndpoint.Port })
    }
    finally { foreach ($socket in $ports) { $socket.Stop() } }

    @{ accounts = @(@{ username = 'fixture'; imap_port = $imap; smtp_port = $smtp; enabled = $true }) } |
        ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $state 'desktop.json') -Encoding utf8NoBOM
    '{"fixture":"simulated-session"}' | Set-Content -LiteralPath (Join-Path $state 'sessions.json') -Encoding utf8NoBOM

    $cleanup = $true
    Invoke-ServiceAdmin 'install'
    Assert-Mode 'Manual'
    $serviceSid = [Security.Principal.NTAccount]::new('NT SERVICE', $serviceName).Translate([Security.Principal.SecurityIdentifier])
    $rule = [Security.AccessControl.FileSystemAccessRule]::new($serviceSid, 'Modify', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
    $acl = Get-Acl -LiteralPath $state
    $acl.SetAccessRule($rule)
    Set-Acl -LiteralPath $state -AclObject $acl

    Invoke-ServiceAdmin 'automatic'
    Assert-Mode 'Automatic'
    Start-Service -Name $serviceName
    Assert-Status 'Running'
    $tls = Get-Content -LiteralPath (Join-Path $state 'tls-identity.json') -Raw | ConvertFrom-Json
    $cert = [byte[]]$tls.certificate
    [ThunderbridgeServiceProbe]::Check($imap, '* OK', $cert)
    [ThunderbridgeServiceProbe]::Check($smtp, '220', $cert)

    Invoke-ServiceAdmin 'update'
    Assert-Status 'Running'
    Assert-Mode 'Automatic'
    [ThunderbridgeServiceProbe]::Check($imap, '* OK', $cert)
    [ThunderbridgeServiceProbe]::Check($smtp, '220', $cert)

    Assert-RecoveryAfterWorkerExit
    [ThunderbridgeServiceProbe]::Check($imap, '* OK', $cert)
    [ThunderbridgeServiceProbe]::Check($smtp, '220', $cert)

    Invoke-ServiceAdmin 'manual'
    Assert-Mode 'Manual'
    Assert-Status 'Running'
    Stop-Service -Name $serviceName
    Assert-Status 'Stopped'
    Start-Sleep -Seconds 7
    if ((Get-Service -Name $serviceName).Status -ne 'Stopped') { throw 'A normal stop unexpectedly triggered a restart.' }
    Write-Output 'Service install, startup mode, LocalService TLS, update, recovery, and explicit stop passed.'
}
finally {
    try {
        if ($cleanup) { Invoke-ServiceAdmin 'remove' }
        if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) { throw 'Fixture service was not removed.' }
    }
    finally {
        if (Test-Path -LiteralPath $testRoot) {
            $resolved = (Resolve-Path -LiteralPath $testRoot).Path
            if ($resolved -ne $testRoot -or (Split-Path -Parent $resolved) -ne (Resolve-Path -LiteralPath $env:RUNNER_TEMP).Path) {
                throw 'Fixture data path is outside the task directory.'
            }
            Remove-Item -LiteralPath $resolved -Recurse -Force
        }
    }
}
