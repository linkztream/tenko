<#
.SYNOPSIS
  Smoke test of the Tenko DDI MSI: silent install, upgrade, uninstall and purge.

.DESCRIPTION
  Installs the MSI unattended with the controller and dns roles (DNS on a high loopback
  port), checks the running service, the health probe, the setup token, the layout, the
  privileges of the service token (sc.exe qprivs: SeChangeNotifyPrivilege alone), the
  firewall rules and that they are bound to the service, the local stop of the dns role
  (refused for a standard user created for that call and removed again; the role off while
  stopped; only SYSTEM and Administrators write the stop file and its folder; refused while
  Authenticated Users may create in that folder; lifted again),
  upgrades to a second package of a
  higher version (or reinstalls the same package when -UpgradeMsi is not given), checks that
  the installer ran nothing against the data directory, that the service looked at the new
  tenko.exe at its start and runs again with the data kept, uninstalls and checks that the
  configuration and the data stay, installs once more over the kept data (the installer
  leaves the directory's access list as it is) and finally uninstalls with TENKO_PURGE=1.

  It changes the machine: it installs the product for real, under its real name, with
  the configuration at %ProgramData%\Tenko\tenko.toml. Run it on a throw-away machine or a
  CI runner, in an elevated PowerShell 7:

    pwsh -File deploy\windows\msi-smoke.ps1 -Msi dist\tenko-0.2.0-windows-x86_64.msi `
        -UpgradeMsi upgrade\tenko-0.2.0-windows-x86_64.msi

  It refuses to start when Tenko is installed already, when a service named tenko exists or
  when %ProgramData%\Tenko\tenko.toml exists. Each step prints a line that starts with
  `==>`; a failure prints the tail of the installer log and of tenko.log, removes what the
  script installed (unless -Keep) and exits with status 1.

.PARAMETER Msi
  The package under test.

.PARAMETER UpgradeMsi
  A package of the same product with a higher MSI version (build-msi.ps1 -MsiVersion).
  Without it the upgrade step is a reinstall of -Msi (REINSTALL=ALL REINSTALLMODE=vomus).

.PARAMETER DataDir
  The data directory to install with. Default: a fresh directory under %ProgramData%.

.PARAMETER DnsPort
  The DNS port of the dns role. Default: 15353.

.PARAMETER LogDir
  Where the installer logs go. Default: the temporary directory.

.PARAMETER Keep
  Leave the product installed after a failure, to look at it.
#>
param(
    [Parameter(Mandatory)][string]$Msi,
    [string]$UpgradeMsi,
    [string]$DataDir = (Join-Path $env:ProgramData ("TenkoMsiSmoke-" + [guid]::NewGuid().ToString('N').Substring(0, 8))),
    [int]$DnsPort = 15353,
    [string]$LogDir = [System.IO.Path]::GetTempPath(),
    [switch]$Keep
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$PSNativeCommandUseErrorActionPreference = $false

$ServiceName = 'tenko'
$ProductName = 'Tenko DDI'
$ConfigFile = Join-Path $env:ProgramData 'Tenko\tenko.toml'
$InstallDir = Join-Path $env:ProgramFiles 'Tenko'
$Exe = Join-Path $InstallDir 'tenko.exe'
$BaseUrl = 'https://localhost:8443'
$CaFile = Join-Path $DataDir 'tls\ca-root.pem'
$Marker = Join-Path $DataDir 'msi-smoke.marker'
$script:LastLog = $null
$script:Installed = $false

function Write-Step([string]$Text) { Write-Host "==> $Text" }

function Assert-That($Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Wait-Until([scriptblock]$Test, [int]$TimeoutSec, [string]$What) {
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSec)
    while ($true) {
        $result = & $Test
        if ($result) { return $result }
        if ([DateTime]::UtcNow -gt $deadline) { throw "timed out after $TimeoutSec s waiting for: $What" }
        Start-Sleep -Seconds 1
    }
}

# Runs msiexec with a verbose log and returns its exit status (0, or 3010 for a reboot that
# a service install never needs, count as success).
function Invoke-Msiexec([string]$Name, [string[]]$Arguments) {
    $log = Join-Path $LogDir "msi-smoke-$Name.log"
    $script:LastLog = $log
    $all = $Arguments + @('/qn', '/norestart', '/l*v', "`"$log`"")
    Write-Host "msiexec $($all -join ' ')"
    $process = Start-Process -FilePath msiexec.exe -ArgumentList $all -Wait -PassThru
    return $process.ExitCode
}

function Invoke-MsiexecOk([string]$Name, [string[]]$Arguments) {
    $code = Invoke-Msiexec $Name $Arguments
    Assert-That ($code -eq 0 -or $code -eq 3010) "msiexec ($Name) exited with status $code; log: $script:LastLog"
}

function Invoke-Tenko([string[]]$Arguments) {
    $output = & $Exe @Arguments 2>&1 | Out-String
    [pscustomobject]@{ Code = $LASTEXITCODE; Output = $output.TrimEnd() }
}

# Runs tenko.exe as a standard user created for this call, whose token is not elevated, and
# removes the user again.
function Invoke-TenkoUnelevated([string[]]$Arguments) {
    $name = 'tenko-smoke-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $password = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
    New-LocalUser -Name $name -Password $password | Out-Null
    $errFile = Join-Path $LogDir "msi-smoke-$name.err"
    try {
        $credential = [pscredential]::new(".\$name", $password)
        $process = Start-Process -FilePath $Exe -ArgumentList $Arguments -Credential $credential `
            -WorkingDirectory $env:SystemRoot -RedirectStandardError $errFile -Wait -PassThru
        [pscustomobject]@{ Code = $process.ExitCode; Output = (Get-Content -LiteralPath $errFile -Raw) }
    }
    finally {
        Remove-LocalUser -Name $name
        Remove-Item -LiteralPath $errFile -ErrorAction SilentlyContinue
    }
}

# Only SYSTEM and Administrators may write, delete or change the access list of $Path; the
# service account (through Users) reads it.
function Assert-NoOtherWriter([string]$Path) {
    # The generic rights (GENERIC_ALL, GENERIC_WRITE) show as raw numbers in Get-Acl.
    $write = [long][Security.AccessControl.FileSystemRights]'Write, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership' -bor 0x50000000
    $acl = Get-Acl -LiteralPath $Path
    foreach ($rule in $acl.Access) {
        $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        $writes = $rule.AccessControlType -eq 'Allow' -and ([long]$rule.FileSystemRights -band $write)
        Assert-That (-not $writes -or $sid -in 'S-1-5-18', 'S-1-5-32-544') "$Path lets $($rule.IdentityReference) write it"
    }
    $owner = (New-Object Security.Principal.NTAccount $acl.Owner).Translate([Security.Principal.SecurityIdentifier]).Value
    Assert-That ($owner -in 'S-1-5-18', 'S-1-5-32-544') "$Path belongs to $($acl.Owner)"
    Write-Host "$Path`: only SYSTEM and Administrators write it"
}

# The installed products named Tenko DDI, from the uninstall registry.
function Get-TenkoProducts {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    @(Get-ItemProperty -Path $keys -ErrorAction SilentlyContinue |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq $ProductName })
}

function Get-ServiceState {
    $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -eq $service) { return $null }
    return [string]$service.Status
}

function Get-FirewallPorts([string]$DisplayName) {
    $rule = Get-NetFirewallRule -DisplayName $DisplayName -ErrorAction SilentlyContinue
    if ($null -eq $rule) { return $null }
    return (($rule | Get-NetFirewallPortFilter).LocalPort -join ',')
}

# The service a firewall rule is bound to ('Any' when it is not bound to one).
function Get-FirewallService([string]$DisplayName) {
    $rule = Get-NetFirewallRule -DisplayName $DisplayName -ErrorAction SilentlyContinue
    if ($null -eq $rule) { return $null }
    return [string](($rule | Get-NetFirewallServiceFilter).Service)
}

# The privileges the service token keeps, from `sc.exe qprivs`: the first one follows
# "PRIVILEGES :", every further one stands on a line of its own after a colon.
function Get-ServicePrivileges {
    $lines = sc.exe qprivs $ServiceName | Out-String -Stream
    return @($lines | ForEach-Object {
        if ($_ -match '^\s*(PRIVILEGES\s*)?:\s*(Se\w+)\s*$') { $Matches[2] }
    })
}

# The privileges are exactly the list `tenko service install` sets.
function Assert-Privileges([string]$When) {
    $privileges = Get-ServicePrivileges
    Assert-That (($privileges -join ',') -eq 'SeChangeNotifyPrivilege') "the service token keeps '$($privileges -join ',')' ($When); expected SeChangeNotifyPrivilege alone"
    Write-Host "privileges: $($privileges -join ',')"
}

# The service runs, answers the liveness probe and runs from the version layout.
function Assert-Running([string]$When) {
    Wait-Until -TimeoutSec 120 -What "service $ServiceName running ($When)" -Test { (Get-ServiceState) -eq 'Running' } | Out-Null
    $health = Wait-Until -TimeoutSec 120 -What "tenko health --live ($When)" -Test {
        if (-not (Test-Path -LiteralPath $CaFile)) { return $null }
        $result = Invoke-Tenko @('health', '--live', '--url', $BaseUrl, '--ca-file', $CaFile)
        if ($result.Code -eq 0) { return $result.Output }
        return $null
    }
    Write-Host $health
    $image = (Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'").PathName
    Assert-That ($image -like "*$DataDir\updates\current\tenko.exe*") "the service runs '$image', not the version layout of $DataDir"
    Assert-That ($image -like "*--payload*$Exe*") "the image path '$image' does not name $Exe as the installer's file"
    $listening = Get-NetTCPConnection -LocalPort $DnsPort -State Listen -ErrorAction SilentlyContinue
    Assert-That ($null -ne $listening) "nothing listens on TCP $DnsPort (the dns role)"
}

function Show-Diagnostics {
    Write-Host '---- diagnostics'
    Write-Host "service: $(Get-ServiceState)"
    if ($script:LastLog -and (Test-Path -LiteralPath $script:LastLog)) {
        Write-Host "---- last 80 lines of $script:LastLog"
        Get-Content -LiteralPath $script:LastLog -Tail 80 | ForEach-Object { Write-Host $_ }
    }
    $serviceLog = Join-Path $DataDir 'logs\tenko.log'
    if (Test-Path -LiteralPath $serviceLog) {
        Write-Host "---- last 80 lines of $serviceLog"
        Get-Content -LiteralPath $serviceLog -Tail 80 | ForEach-Object { Write-Host $_ }
    }
}

# ---------------------------------------------------------------------------------------
# Preconditions
# ---------------------------------------------------------------------------------------
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    [Console]::Error.WriteLine('msi-smoke: run this script in an elevated prompt (Run as administrator)')
    exit 1
}
$Msi = (Resolve-Path -LiteralPath $Msi).Path
if ($UpgradeMsi) { $UpgradeMsi = (Resolve-Path -LiteralPath $UpgradeMsi).Path }
if (@(Get-TenkoProducts).Count -gt 0) {
    [Console]::Error.WriteLine("msi-smoke: $ProductName is installed on this machine; the smoke test needs a machine without it")
    exit 1
}
if ($null -ne (Get-ServiceState)) {
    [Console]::Error.WriteLine("msi-smoke: a service named $ServiceName exists; the smoke test needs a machine without it")
    exit 1
}
if (Test-Path -LiteralPath $ConfigFile) {
    [Console]::Error.WriteLine("msi-smoke: $ConfigFile exists; the smoke test needs a machine without it")
    exit 1
}
if (Test-Path -LiteralPath $DataDir) {
    [Console]::Error.WriteLine("msi-smoke: $DataDir exists; name a new directory with -DataDir")
    exit 1
}

$installArgs = @(
    'TENKO_ROLES=controller,dns',
    "TENKO_DATA_DIR=`"$DataDir`"",
    'TENKO_DNS_ADDRESS=127.0.0.1',
    "TENKO_DNS_PORT=$DnsPort",
    'TENKO_PROFILE=home',
    'TENKO_HOSTNAME=msi-smoke.example.test'
)

$failed = $false
try {
    # -----------------------------------------------------------------------------------
    Write-Step '1/8 silent install'
    $script:Installed = $true
    Invoke-MsiexecOk 'install' (@('/i', "`"$Msi`"") + $installArgs)
    Assert-That (Test-Path -LiteralPath $Exe) "$Exe is missing"
    & (Join-Path $PSScriptRoot 'check-imports.ps1') -Binary $Exe
    Assert-That (Test-Path -LiteralPath (Join-Path $InstallDir 'setup-token.cmd')) 'setup-token.cmd is missing'
    $config = Get-Content -LiteralPath $ConfigFile -Raw
    Write-Host $config
    Assert-That ($config -match [regex]::Escape("$DataDir")) "tenko.toml does not name $DataDir"
    Assert-That ($config -match "127\.0\.0\.1:$DnsPort") "tenko.toml does not listen on 127.0.0.1:$DnsPort"
    Assert-That ((Get-FirewallPorts 'Tenko DDI web UI and API (TCP 8443)') -eq '8443') 'the firewall rule for TCP 8443 is missing'
    Assert-That ((Get-FirewallPorts 'Tenko DDI DNS (UDP)') -eq "$DnsPort") "the firewall rule for UDP $DnsPort is missing"
    Assert-That ((Get-FirewallPorts 'Tenko DDI DNS (TCP)') -eq "$DnsPort") "the firewall rule for TCP $DnsPort is missing"
    # The Home profile prepares the machine for every role: the dhcp rules (UDP 67 and 547)
    # exist although this install does not name the dhcp role. (A role list with dhcp would
    # start a DHCP server on the runner's port 67, which a smoke test must not do.)
    Assert-That ((Get-FirewallPorts 'Tenko DDI DHCP (UDP)') -eq '67') 'the firewall rule for UDP 67 is missing outside Hardened'
    Assert-That ((Get-FirewallPorts 'Tenko DDI DHCPv6 (UDP)') -eq '547') 'the firewall rule for UDP 547 is missing outside Hardened'
    foreach ($rule in 'Tenko DDI web UI and API (TCP 8443)', 'Tenko DDI DNS (UDP)', 'Tenko DDI DNS (TCP)', 'Tenko DDI DHCP (UDP)', 'Tenko DDI DHCPv6 (UDP)') {
        Assert-That ((Get-FirewallService $rule) -eq $ServiceName) "the firewall rule '$rule' is bound to '$(Get-FirewallService $rule)', not to the service $ServiceName"
    }
    Write-Host 'firewall rules: bound to the service'
    Assert-Privileges 'after the install'
    $record = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $ConfigFile) 'prepared-roles') -Raw
    Assert-That ($record -match 'roles=controller,dns,dhcp,probe') "prepared-roles does not name every role: $record"

    # -----------------------------------------------------------------------------------
    Write-Step '2/8 service running, health, setup token'
    Assert-Running 'after the install'
    $token = Invoke-Tenko @('setup', 'token', '--config', $ConfigFile)
    Assert-That ($token.Code -eq 0 -and $token.Output.Trim().Length -gt 0) "tenko setup token failed (status $($token.Code)): $($token.Output)"
    Write-Host 'setup token: readable'
    Set-Content -LiteralPath $Marker -Value 'kept across upgrade and uninstall'
    $configHash = (Get-FileHash -LiteralPath $ConfigFile).Hash

    # -----------------------------------------------------------------------------------
    Write-Step '3/8 local stop of the dns role'
    $stopFile = Join-Path (Split-Path -Parent $ConfigFile) 'local-stop'
    $plain = Invoke-TenkoUnelevated @('dns', 'shutdown')
    Assert-That ($plain.Code -eq 2 -and $plain.Output -match '\[node\.local_stop\.privilege\]') "a process that is not elevated was not refused (status $($plain.Code)): $($plain.Output)"
    Assert-That (-not (Test-Path -LiteralPath $stopFile)) 'a refused call wrote the stop'
    $stop = Invoke-Tenko @('dns', 'shutdown')
    Assert-That ($stop.Code -eq 0 -and $stop.Output -match 'the service restarted') "tenko dns shutdown failed (status $($stop.Code)): $($stop.Output)"
    Assert-That ((Get-Content -LiteralPath $stopFile -Raw) -eq "dns`n") "local-stop does not name dns alone: $(Get-Content -LiteralPath $stopFile -Raw)"
    $plainStart = Invoke-TenkoUnelevated @('dns', 'start')
    Assert-That ($plainStart.Code -eq 2 -and $plainStart.Output -match '\[node\.local_stop\.privilege\]') "a process that is not elevated lifted or tried to lift the stop (status $($plainStart.Code)): $($plainStart.Output)"
    Assert-That ((Get-Content -LiteralPath $stopFile -Raw) -eq "dns`n") 'a refused call changed the stop'
    Assert-NoOtherWriter $stopFile
    Assert-NoOtherWriter (Split-Path -Parent $stopFile)
    Wait-Until -TimeoutSec 120 -What 'service running with dns stopped' -Test { (Get-ServiceState) -eq 'Running' } | Out-Null
    Assert-That ($null -eq (Get-NetTCPConnection -LocalPort $DnsPort -State Listen -ErrorAction SilentlyContinue)) "TCP $DnsPort still listens after the stop"
    # A configuration folder that another account may write is refused, and the stop stays.
    $folder = Split-Path -Parent $stopFile
    try {
        & icacls.exe $folder /grant '*S-1-5-11:(AD)' | Out-Null
        Assert-That ($LASTEXITCODE -eq 0) "icacls could not grant Authenticated Users a create right on $folder"
        $open = Invoke-Tenko @('dns', 'start')
        Assert-That ($open.Code -eq 2 -and $open.Output -match '\[exec\.unsafe_owner\]') "a configuration folder that Authenticated Users may write was not refused (status $($open.Code)): $($open.Output)"
        Assert-That ((Get-Content -LiteralPath $stopFile -Raw) -eq "dns`n") 'a refused call changed the stop'
    }
    finally {
        & icacls.exe $folder /remove:g '*S-1-5-11' | Out-Null
    }
    Assert-NoOtherWriter $folder
    $again = Invoke-Tenko @('dns', 'shutdown')
    Assert-That ($again.Code -eq 0 -and $again.Output -match 'already stopped') "a second shutdown changed something (status $($again.Code)): $($again.Output)"
    $restart = Invoke-Tenko @('dns', 'restart')
    Assert-That ($restart.Code -eq 2 -and $restart.Output -match '\[node\.local_stop\.stopped\]') "restart of a stopped role was not refused (status $($restart.Code)): $($restart.Output)"
    $lift = Invoke-Tenko @('dns', 'start')
    Assert-That ($lift.Code -eq 0 -and -not (Test-Path -LiteralPath $stopFile)) "tenko dns start did not remove the stop (status $($lift.Code)): $($lift.Output)"
    Assert-Running 'after the stop was lifted'

    # -----------------------------------------------------------------------------------
    if ($UpgradeMsi) {
        Write-Step '4/8 silent upgrade to the second package'
        Invoke-MsiexecOk 'upgrade' @('/i', "`"$UpgradeMsi`"")
        Assert-That (@(Get-TenkoProducts).Count -eq 1) "after the upgrade $(@(Get-TenkoProducts).Count) products named $ProductName are installed"
        $current = $UpgradeMsi
    } else {
        Write-Step '4/8 silent reinstall of the same package'
        Invoke-MsiexecOk 'reinstall' @('/i', "`"$Msi`"", 'REINSTALL=ALL', 'REINSTALLMODE=vomus')
        $current = $Msi
    }
    Assert-Running 'after the upgrade'
    # The installer runs nothing against the data directory: no check and no layout switch
    # as SYSTEM. The service looked at the new tenko.exe at its start and, the binary being
    # the same version, left the layout alone.
    $upgradeLog = Get-Content -LiteralPath $script:LastLog -Raw
    Assert-That ($upgradeLog -notmatch 'upgrade check|upgrade layout|TenkoUpgradeCheck|TenkoUpgradeLayout') 'the installer ran upgrade check or upgrade layout as SYSTEM'
    $serviceLog = Join-Path $DataDir 'logs\tenko.log'
    [void](Wait-Until -TimeoutSec 60 -What 'the service to report the installer file in tenko.log' -Test {
        (Select-String -LiteralPath $serviceLog -Pattern 'nothing to adopt|adopted the installer' -Quiet)
    })
    Write-Host 'the service looked at the installer file at its start'
    Assert-Privileges 'after the upgrade'
    Assert-That (Test-Path -LiteralPath $Marker) 'the data directory lost its marker file in the upgrade'
    Assert-That ((Get-FileHash -LiteralPath $ConfigFile).Hash -eq $configHash) 'the upgrade changed tenko.toml'
    Assert-That ((Get-FirewallPorts 'Tenko DDI DNS (UDP)') -eq "$DnsPort") 'the upgrade lost the DNS firewall rule'

    # -----------------------------------------------------------------------------------
    Write-Step '5/8 silent uninstall keeps the configuration and the data'
    Invoke-MsiexecOk 'uninstall' @('/x', "`"$current`"")
    $script:Installed = $false
    Assert-That ($null -eq (Get-ServiceState)) 'the service is still registered after the uninstall'
    Assert-That (-not (Test-Path -LiteralPath $Exe)) "$Exe is still there after the uninstall"
    Assert-That ($null -eq (Get-FirewallPorts 'Tenko DDI web UI and API (TCP 8443)')) 'the firewall rule is still there after the uninstall'
    Assert-That (Test-Path -LiteralPath $Marker) 'the uninstall removed the data directory'
    Assert-That (Test-Path -LiteralPath (Join-Path $DataDir 'store')) 'the uninstall removed the store'
    Assert-That ((Get-FileHash -LiteralPath $ConfigFile).Hash -eq $configHash) 'the uninstall changed or removed tenko.toml'
    Assert-That (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Tenko\Installer') 'the uninstall removed the remembered properties'
    $keptSddl = (Get-Acl -LiteralPath $DataDir).Sddl

    # -----------------------------------------------------------------------------------
    # No properties: the remembered ones apply, the data directory among them.
    Write-Step '6/8 install again over the kept configuration and data'
    $script:Installed = $true
    Invoke-MsiexecOk 'reinstall-kept' @('/i', "`"$current`"")
    Assert-Running 'over the kept data'
    Assert-That ((Get-FileHash -LiteralPath $ConfigFile).Hash -eq $configHash) 'the install replaced the kept tenko.toml'
    # The directory holds data under the list `service install` sets: the installer
    # changes nothing in it, and says so.
    $keptLog = Get-Content -LiteralPath $script:LastLog -Raw
    Assert-That ($keptLog -match 'left as it is') 'service install did not report the kept data directory as left as it is'
    # `service install` runs icacls without echoing it and prints `access limited to` after
    # each change; the word icacls is in every log anyway, from the grant on tenko.toml.
    Assert-That ($keptLog -notmatch 'access limited to') 'service install changed the access list of a data directory that holds data'
    Assert-That ((Get-Acl -LiteralPath $DataDir).Sddl -eq $keptSddl) 'the install changed the access list of the kept data directory'
    Assert-Privileges 'over the kept data'

    # -----------------------------------------------------------------------------------
    Write-Step '7/8 silent uninstall with TENKO_PURGE=1'
    Invoke-MsiexecOk 'purge' @('/x', "`"$current`"", 'TENKO_PURGE=1')
    $script:Installed = $false
    Assert-That ($null -eq (Get-ServiceState)) 'the service is still registered after the purge'
    Assert-That (-not (Test-Path -LiteralPath $DataDir)) "$DataDir is still there after the purge"
    Assert-That (-not (Test-Path -LiteralPath $ConfigFile)) "$ConfigFile is still there after the purge"

    # -----------------------------------------------------------------------------------
    Write-Step '8/8 nothing left'
    Assert-That (@(Get-TenkoProducts).Count -eq 0) "$ProductName is still registered as installed"
    Assert-That (-not (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Tenko\Installer')) 'the remembered properties are still in the registry'
    Write-Host 'msi-smoke: all steps passed'
}
catch {
    $failed = $true
    [Console]::Error.WriteLine("FAILED: $($_.Exception.Message)")
    Show-Diagnostics
}
finally {
    if ($failed -and -not $Keep -and $script:Installed) {
        Write-Host '==> cleanup: uninstall with TENKO_PURGE=1'
        $product = Get-TenkoProducts | Select-Object -First 1
        if ($null -ne $product) {
            Invoke-Msiexec 'cleanup' @('/x', $product.PSChildName, 'TENKO_PURGE=1') | Out-Null
        }
    }
}
if ($failed) { exit 1 }
exit 0
