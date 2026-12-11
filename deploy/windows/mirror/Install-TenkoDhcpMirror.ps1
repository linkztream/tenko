<#
.SYNOPSIS
  Installs or removes the scheduled task of the Tenko DHCP mirror exporter (MIG-08).

.DESCRIPTION
  Copies Tenko-DhcpMirror.ps1 to a directory only administrators can write, writes the
  configuration (controller URL, mirror id, certificate authority fingerprint), leaves the
  token for the exporter's account to store with DPAPI on its first run, and registers the
  task "Tenko DHCP mirror": every minute, under the given account, "run whether the user
  is logged on or not", no highest privileges, a new instance not started while one runs.
  Running it again changes the configuration and the token in place and registers the task
  anew. -Remove unregisters the task and deletes the stored token, the state and the log.

  The account is a member of DHCP Users and of no privileged group (plan section 2.1,
  point 4): a group managed service account (CORP\gmsa-mirror$, no password) or a user
  account with a long random password (-Credential). It gets the right to log on as a
  batch job when the task is registered.

  Run in an elevated PowerShell on the DHCP server, from the directory the two scripts
  were copied to after their digests were compared with SHA256SUMS of the release. With
  -ComputerName it runs on a member server instead and the task reads that DHCP server over
  RPC; each server gets a task and a data directory of its own, so that one host carries the
  tasks of several servers without sharing a state or a token file.

.PARAMETER Url
  The controller, https://<host>:<port>; the API path is fixed.

.PARAMETER MirrorId
  The mirror's id, from the mirror card.

.PARAMETER Fingerprint
  The SHA-256 fingerprint of Tenko's certificate authority, from the mirror card.

.PARAMETER Account
  The task's account, DOMAIN\name or DOMAIN\gmsa$.

.PARAMETER Credential
  The account's credential, for a user account; not for a group managed service account.

.PARAMETER Token
  The mirror's token, shown once on the mirror card. Prompted for when -PromptToken is
  given; omitted, the stored token stays as it is.

.PARAMETER PromptToken
  Ask for the token at the console instead of taking -Token.

.PARAMETER PowerShell
  The interpreter the task runs: powershell.exe (Windows PowerShell 5.1, the default) or
  the path of pwsh.exe.

.PARAMETER ComputerName
  The DHCP server the task reads over RPC, as a fully qualified name; omitted, the server
  the script runs on. It names the default task, "Tenko DHCP mirror <name>", and the default
  data directory, %ProgramData%\Tenko\mirror\<name>, and goes to the exporter through its
  configuration file.

.PARAMETER SkipDryRun
  Do not read the DHCP server before the task is registered: the task's own first run is the
  first read. For an install through a remote session, where the read would be a second hop.

.PARAMETER Remove
  Unregister the task and delete everything the install created. The exporter's directory
  stays while another task still runs it.

.EXAMPLE
  .\Install-TenkoDhcpMirror.ps1 -Url https://tenko1.corp.example.test:8443 -MirrorId 01J... `
    -Fingerprint AB:CD:... -Account 'CORP\gmsa-mirror$' -PromptToken

.EXAMPLE
  .\Install-TenkoDhcpMirror.ps1 -Remove
#>
[CmdletBinding(DefaultParameterSetName = 'Install', SupportsShouldProcess)]
param(
    [Parameter(ParameterSetName = 'Install')][string]$Url,
    [Parameter(ParameterSetName = 'Install')][string]$MirrorId,
    [Parameter(ParameterSetName = 'Install')][string]$Fingerprint,
    [Parameter(ParameterSetName = 'Install')][string]$Account,
    [Parameter(ParameterSetName = 'Install')][pscredential]$Credential,
    [Parameter(ParameterSetName = 'Install')][securestring]$Token,
    [Parameter(ParameterSetName = 'Install')][switch]$PromptToken,
    [Parameter(ParameterSetName = 'Install')][string]$PowerShell = 'powershell.exe',
    [Parameter(ParameterSetName = 'Install')][switch]$SkipDryRun,
    [Parameter(ParameterSetName = 'Remove', Mandatory)][switch]$Remove,
    [string]$ComputerName,
    [string]$InstallDir,
    [string]$DataDir,
    [string]$TaskName,
    [string]$TaskPath = '\Tenko\'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:ExporterName = 'Tenko-DhcpMirror.ps1'
$script:Interval = New-TimeSpan -Minutes 1
$script:TimeLimit = New-TimeSpan -Minutes 5
$script:WaitSeconds = 90
# The task's last result when its account may not log on as a batch job (0x80070569,
# ERROR_LOGON_TYPE_NOT_GRANTED).
$script:BatchLogonRefused = [uint32]2147943785

# ---------------------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------------------

function Write-Note {
    # What the operator sees; the information stream, so that the install's own output
    # (the task) stays separate.
    param([string]$Text)
    Write-Information -MessageData $Text -InformationAction Continue
}

function Test-WindowsHost {
    return ($env:OS -eq 'Windows_NT')
}

function Test-Elevated {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function ConvertTo-FingerprintText {
    # 64 hexadecimal digits, with or without colons, stored as colon-separated uppercase
    # pairs, the way the mirror card shows it.
    param([string]$Fingerprint)
    $hex = ($Fingerprint -replace '[:\s\-]', '').ToUpperInvariant()
    if ($hex -notmatch '^[0-9A-F]{64}$') {
        throw 'the fingerprint must be the SHA-256 of the certificate authority as shown on the mirror card, 64 hexadecimal digits'
    }
    return (($hex -split '(?<=\G.{2})(?!$)') -join ':')
}

function Test-ControllerUrl {
    param([string]$Url)
    $uri = $null
    if (-not [uri]::TryCreate($Url.Trim(), [System.UriKind]::Absolute, [ref]$uri)) { throw "the URL $Url does not parse" }
    if ($uri.Scheme -ne 'https') { throw "the controller URL must start with https://, not $($uri.Scheme)://" }
    if ($uri.PathAndQuery -ne '/' -and $uri.PathAndQuery -ne '') { throw 'the controller URL names the host and the port only; the path is fixed' }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) { throw 'the controller URL carries no credentials' }
    return "$($uri.Scheme)://$($uri.Authority)"
}

function Test-MirrorId {
    param([string]$MirrorId)
    if ($MirrorId -notmatch '^[A-Za-z0-9_\-]{1,64}$') { throw 'the mirror id is letters, digits, hyphens and underscores, as shown on the mirror card' }
    return $MirrorId
}

function Test-AccountName {
    # DOMAIN\name; a group managed service account ends with $ and needs no credential.
    param([string]$Account, [pscredential]$Credential)
    if ($Account -notmatch '^[^\\\s]+\\[^\\\s]+$') { throw 'the account is written DOMAIN\name (or DOMAIN\name$ for a group managed service account)' }
    $gmsa = $Account.EndsWith('$')
    if ($gmsa -and $null -ne $Credential) { throw 'a group managed service account has no password; leave -Credential out' }
    if (-not $gmsa -and $null -eq $Credential) { throw 'a user account needs -Credential (its password registers the task to run whether the user is logged on or not)' }
    if ($null -ne $Credential -and $Credential.UserName -ne $Account) { throw "the credential is for $($Credential.UserName), not for $Account" }
    return [ordered]@{ name = $Account; gmsa = $gmsa }
}

function Test-ComputerName {
    # A fully qualified name, checked as the takeover script checks one: the last label holds
    # a letter, so that no address passes for a name. Lowercase, as the exporter reports it.
    param([string]$ComputerName)
    if ($ComputerName -notmatch '^(?=.{1,253}$)([A-Za-z0-9-]{1,63}\.)+(?=[A-Za-z0-9-]*[A-Za-z])[A-Za-z0-9-]{1,63}$') {
        throw "-ComputerName $ComputerName is not a fully qualified host name"
    }
    return $ComputerName.ToLowerInvariant()
}

function Resolve-AccountSid {
    param([string]$Account)
    $nt = [System.Security.Principal.NTAccount]::new($Account)
    return $nt.Translate([System.Security.Principal.SecurityIdentifier])
}

# ---------------------------------------------------------------------------------------
# What the install writes
# ---------------------------------------------------------------------------------------

function Get-DefaultInstallDir { return (Join-Path (Join-Path $env:ProgramFiles 'Tenko') 'mirror') }
function Get-DefaultDataDir {
    param([string]$ComputerName)
    $dir = Join-Path (Join-Path $env:ProgramData 'Tenko') 'mirror'
    if ($ComputerName) { $dir = Join-Path $dir $ComputerName }
    return $dir
}

function Get-DefaultTaskName {
    param([string]$ComputerName)
    return ('Tenko DHCP mirror ' + $ComputerName).TrimEnd()
}

function Get-MirrorConfigText {
    param([string]$Url, [string]$MirrorId, [string]$Fingerprint, [string]$ComputerName)
    # Plain strings, no escaping needed: the values were checked to be plain.
    $computer = $(if ($ComputerName) { ",`"computer`":`"$ComputerName`"" } else { '' })
    return "{`"url`":`"$Url`",`"mirror`":`"$MirrorId`",`"fingerprint`":`"$Fingerprint`"$computer}"
}

function Assert-InstallDirectory {
    # A directory that exists before the install is used only when Administrators, SYSTEM or
    # this elevated user (the "object creator" owner policy) own it and it is no link: one
    # another account made could hold what that account planted.
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    if ((Get-Item -LiteralPath $Path -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw "$Path is a link: remove it and run the install again" }
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if (@('S-1-5-32-544', 'S-1-5-18', [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value) -notcontains $owner) {
        throw "$Path already exists and is owned by $owner, not by Administrators: remove it and run the install again"
    }
}

function Protect-MirrorDirectory {
    # Only SYSTEM, Administrators and the account: read on the configuration, modify on
    # the state (the token, the sequence, the log). Inheritance from ProgramData is cut.
    param([string]$Path, [System.Security.Principal.SecurityIdentifier]$AccountSid, [switch]$Modify)
    $admins = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetOwner($admins)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) { [void]$acl.RemoveAccessRule($rule) }
    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $propagate = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $system = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($system, 'FullControl', $inherit, $propagate, $allow))
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($admins, 'FullControl', $inherit, $propagate, $allow))
    $rights = $(if ($Modify) { 'Modify' } else { 'ReadAndExecute' })
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($AccountSid, $rights, $inherit, $propagate, $allow))
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Write-PendingToken {
    # The exporter's first run under the account stores it with DPAPI and deletes this.
    # Character by character from the secure string into bytes that are zeroed after the
    # write: the plain token never becomes a string left in memory or a cmdlet's argument.
    param([string]$StateDir, [securestring]$Token)
    $bytes = [byte[]]::new($Token.Length)
    $blank = 0
    $pointer = [System.IntPtr]::Zero
    try {
        $pointer = [System.Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($Token)
        for ($i = 0; $i -lt $bytes.Length; $i++) {
            $char = [System.Runtime.InteropServices.Marshal]::ReadInt16($pointer, 2 * $i) -band 0xFFFF
            if ($char -gt 0x7E) { throw 'the token holds a character outside ASCII; paste it as shown on the mirror card' }
            if ($char -le 0x20) { $blank++ }
            $bytes[$i] = [byte]$char
        }
        if ($blank -eq $bytes.Length) { throw 'the token is empty' }
        if ($blank -gt 0) { throw 'the token contains whitespace; paste it as shown on the mirror card' }
        $path = Join-Path $StateDir 'token.pending'
        [System.IO.File]::WriteAllBytes($path, $bytes)
        return $path
    } finally {
        [System.Array]::Clear($bytes, 0, $bytes.Length)
        if ($pointer -ne [System.IntPtr]::Zero) { [System.Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($pointer) }
    }
}

function Get-TaskArgumentText {
    # Paths only: the server to read is in the configuration file, never on a command line.
    param([string]$ScriptPath, [string]$ConfigPath)
    $text = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$ScriptPath`""
    if ($ConfigPath) { $text += " -ConfigPath `"$ConfigPath`"" }
    return $text
}

function Register-MirrorTask {
    # Every minute, under the account, no highest privileges, one instance at a time.
    param(
        [string]$TaskName, [string]$TaskPath, [string]$PowerShell, [string]$ScriptPath, [string]$ConfigPath,
        [hashtable]$AccountInfo, [pscredential]$Credential
    )
    $action = New-ScheduledTaskAction -Execute $PowerShell -Argument (Get-TaskArgumentText -ScriptPath $ScriptPath -ConfigPath $ConfigPath)
    $start = (Get-Date).AddMinutes(1)
    $start = $start.AddSeconds(-$start.Second)
    $trigger = New-ScheduledTaskTrigger -Once -At $start -RepetitionInterval $script:Interval
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit $script:TimeLimit `
        -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -DontStopOnIdleEnd -Compatibility Win8
    $existing = Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
    if ($null -ne $existing) { Unregister-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -Confirm:$false }
    if ($AccountInfo.gmsa) {
        $principal = New-ScheduledTaskPrincipal -UserId $AccountInfo.name -LogonType Password -RunLevel Limited
        return Register-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -Action $action -Trigger $trigger -Settings $settings -Principal $principal
    }
    $password = $Credential.GetNetworkCredential().Password
    try {
        return Register-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -Action $action -Trigger $trigger -Settings $settings `
            -User $AccountInfo.name -Password $password -RunLevel Limited
    } finally {
        $password = $null
    }
}

function Wait-FirstRun {
    # Waits for the first run to store the token and write its log line.
    param([string]$StateDir, [switch]$TokenPending)
    $deadline = [datetime]::UtcNow.AddSeconds($script:WaitSeconds)
    $pending = Join-Path $StateDir 'token.pending'
    while ([datetime]::UtcNow -lt $deadline) {
        $stored = -not (Test-Path -LiteralPath $pending)
        $log = Get-ChildItem -LiteralPath $StateDir -Filter 'mirror-*.log' -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc | Select-Object -Last 1
        if ((-not $TokenPending -or $stored) -and $null -ne $log) {
            return (Get-Content -LiteralPath $log.FullName | Select-Object -Last 1)
        }
        Start-Sleep -Seconds 3
    }
    return $null
}

function Get-FileDigest {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

# ---------------------------------------------------------------------------------------
# Install and remove
# ---------------------------------------------------------------------------------------

function Install-Mirror {
    param(
        [string]$Url, [string]$MirrorId, [string]$Fingerprint, [string]$Account, [pscredential]$Credential,
        [securestring]$Token, [string]$PowerShell, [string]$InstallDir, [string]$DataDir, [string]$TaskName,
        [string]$TaskPath, [string]$SourceDir, [string]$ComputerName, [switch]$SkipDryRun
    )
    $url = Test-ControllerUrl $Url
    $mirror = Test-MirrorId $MirrorId
    $fingerprint = ConvertTo-FingerprintText $Fingerprint
    $computer = $(if ($ComputerName) { Test-ComputerName $ComputerName } else { '' })
    $accountInfo = Test-AccountName -Account $Account -Credential $Credential
    $sid = Resolve-AccountSid $accountInfo.name
    $source = Join-Path $SourceDir $script:ExporterName
    if (-not (Test-Path -LiteralPath $source)) { throw "$script:ExporterName is not beside this script; copy both from the release" }

    # The exporter, where only administrators write (ADR 0023, I1 in reverse: the task's
    # account never runs a file it can write).
    $stateDir = Join-Path $DataDir 'state'
    foreach ($dir in $InstallDir, $DataDir, $stateDir) {
        Assert-InstallDirectory $dir
        if (-not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir) }
    }
    $target = Join-Path $InstallDir $script:ExporterName
    Copy-Item -LiteralPath $source -Destination $target -Force
    Write-Note "installed $target (sha256 $(Get-FileDigest $target))"

    Protect-MirrorDirectory -Path $DataDir -AccountSid $sid
    Protect-MirrorDirectory -Path $stateDir -AccountSid $sid -Modify
    $configPath = Join-Path $DataDir 'config.json'
    Set-Content -LiteralPath $configPath -Value (Get-MirrorConfigText -Url $url -MirrorId $mirror -Fingerprint $fingerprint -ComputerName $computer) -Encoding ASCII
    Write-Note "wrote $configPath"

    $tokenPending = $false
    if ($null -ne $Token) {
        [void](Write-PendingToken -StateDir $stateDir -Token $Token)
        $tokenPending = $true
        Write-Note "the token waits in $stateDir for the first run, which stores it with DPAPI for $($accountInfo.name)"
    } elseif (-not (Test-Path -LiteralPath (Join-Path $stateDir 'token.dpapi'))) {
        Write-Warning 'no token is stored and none was given; the task will fail until one is (run again with -PromptToken)'
    }

    # The dry run, as the installer: the counts and the losses the first push will carry.
    # Skipped in a remote session, where reading another server would be a second hop: the
    # task's first run is then the first read.
    if (-not $SkipDryRun) {
        Write-Note 'reading the DHCP server once (nothing is pushed):'
        $json = & $PowerShell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $target -Once -ConfigPath $configPath 3>$null
        if ($LASTEXITCODE -ne 0) { throw "the dry run failed (exit $LASTEXITCODE); nothing was registered" }
        $snapshot = ($json -join "`n") | ConvertFrom-Json
        $reservations = 0
        foreach ($scope in $snapshot.dhcp.scopes) { $reservations += @($scope.reservations).Count }
        Write-Note "  scopes $(@($snapshot.dhcp.scopes).Count), reservations $reservations, leases $(@($snapshot.dhcp.leases).Count), loss entries $(@($snapshot.losses.entries).Count)"
        foreach ($entry in $snapshot.losses.entries) { Write-Note "  loss $($entry.code): $($entry.detail)" }
    }

    $task = Register-MirrorTask -TaskName $TaskName -TaskPath $TaskPath -PowerShell $PowerShell -ScriptPath $target -ConfigPath $configPath -AccountInfo $accountInfo -Credential $Credential
    Write-Note "registered the task $TaskPath$TaskName under $($accountInfo.name), every minute"
    Start-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath
    $line = Wait-FirstRun -StateDir $stateDir -TokenPending:$tokenPending
    # Task Scheduler grants the right at the registration, but a Group Policy that defines
    # the right replaces that grant at its next refresh, and the task then never starts.
    $info = Get-ScheduledTaskInfo -TaskName $TaskName -TaskPath $TaskPath
    if ($null -ne $info -and [uint32]$info.LastTaskResult -eq $script:BatchLogonRefused) {
        $pending = Join-Path $stateDir 'token.pending'
        if (Test-Path -LiteralPath $pending) { [System.IO.File]::Delete($pending) }
        throw "the task cannot start (0x80070569): $($accountInfo.name) may not log on as a batch job on this host, since a Group Policy defines 'Log on as a batch job' (SeBatchLogonRight) without it. Add the account, or a group it is in, to that right for this host (Computer Configuration, Windows Settings, Security Settings, Local Policies, User Rights Assignment), run gpupdate /force, then run the install again$(if ($tokenPending) { ' with the token; the plain token file was deleted' })"
    }
    if ($null -eq $line) {
        Write-Warning "the first run has not finished within $script:WaitSeconds s; read the log in $stateDir and the task's history"
    } else {
        Write-Note "first run: $line"
    }
    if (Test-Path -LiteralPath (Join-Path $stateDir 'token.pending')) {
        [System.IO.File]::Delete((Join-Path $stateDir 'token.pending'))
        throw 'the first run did not store the token; the plain file was deleted. Check that the account can log on as a batch job and read the DHCP server, then run again with -PromptToken'
    }
    return $task
}

function Remove-Mirror {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$InstallDir, [string]$DataDir, [string]$TaskName, [string]$TaskPath)
    if (-not $PSCmdlet.ShouldProcess("$TaskPath$TaskName, $InstallDir and $DataDir", 'remove the mirror task, its token, state and log')) { return }
    $existing = Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        Stop-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -Confirm:$false
        Write-Note "unregistered the task $TaskPath$TaskName"
    } else {
        Write-Note "the task $TaskPath$TaskName was not registered"
    }
    # Only what the install and the exporter wrote, by name, and never through a link: the
    # task's account can write in state, and the unnamed install's directory also holds the
    # directories of the servers read over RPC. A directory is deleted only when empty.
    $state = Join-Path $DataDir 'state'
    if (Test-Path -LiteralPath $state) {
        Get-ChildItem -LiteralPath $state -Force |
            Where-Object { -not ($_.Attributes -band ([System.IO.FileAttributes]::Directory -bor [System.IO.FileAttributes]::ReparsePoint)) -and $_.Name -match '^(token\.dpapi|token\.pending|state\.json|mirror-\d{8}\.log)$' } |
            ForEach-Object { [System.IO.File]::Delete($_.FullName) }
        try { [System.IO.Directory]::Delete($state) } catch { throw "$state holds something the mirror did not write, so it was left in place: inspect it and remove it by hand" }
    }
    $config = Join-Path $DataDir 'config.json'
    if (Test-Path -LiteralPath $config) { [System.IO.File]::Delete($config) }
    if ((Test-Path -LiteralPath $DataDir) -and -not (Get-ChildItem -LiteralPath $DataDir -Force)) { [System.IO.Directory]::Delete($DataDir) }
    Write-Note "removed the configuration, the token, the state and the log from $DataDir"
    # The exporter stays while the task of another DHCP server runs it.
    $exporter = [regex]::Escape((Join-Path $InstallDir $script:ExporterName))
    $others = @(Get-ScheduledTask -TaskPath $TaskPath -ErrorAction SilentlyContinue | Where-Object { @($_.Actions | ForEach-Object { $_.Arguments }) -match $exporter })
    if ($others.Count -gt 0) {
        Write-Note "kept $InstallDir, which the task $($others[0].TaskName) runs"
    } elseif (Test-Path -LiteralPath $InstallDir) {
        $installed = Join-Path $InstallDir $script:ExporterName
        if (Test-Path -LiteralPath $installed) { [System.IO.File]::Delete($installed) }
        if (-not (Get-ChildItem -LiteralPath $InstallDir -Force)) { [System.IO.Directory]::Delete($InstallDir) }
        Write-Note "removed $installed"
    }
}

# Dot-sourced by the tests: define the functions and stop here.
if ($MyInvocation.InvocationName -eq '.') { return }

try {
    if (-not (Test-WindowsHost)) { throw 'this script runs on the Windows DHCP server' }
    if (-not (Test-Elevated)) { throw 'run this script in an elevated PowerShell (Run as administrator)' }
    if ($ComputerName) { $ComputerName = Test-ComputerName $ComputerName }
    if ([string]::IsNullOrWhiteSpace($InstallDir)) { $InstallDir = Get-DefaultInstallDir }
    if ([string]::IsNullOrWhiteSpace($DataDir)) { $DataDir = Get-DefaultDataDir -ComputerName $ComputerName }
    if ([string]::IsNullOrWhiteSpace($TaskName)) { $TaskName = Get-DefaultTaskName -ComputerName $ComputerName }
    # Full paths once, so that the cmdlets and the .NET calls name the same directories.
    $InstallDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallDir)
    $DataDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DataDir)
    if ($Remove) {
        Remove-Mirror -InstallDir $InstallDir -DataDir $DataDir -TaskName $TaskName -TaskPath $TaskPath
        exit 0
    }
    foreach ($required in 'Url', 'MirrorId', 'Fingerprint', 'Account') {
        if ([string]::IsNullOrWhiteSpace((Get-Variable -Name $required -ValueOnly))) { throw "-$required is required (or -Remove)" }
    }
    if ($PromptToken) { $Token = Read-Host -Prompt 'The mirror token (shown once on the mirror card)' -AsSecureString }
    if ($PSCmdlet.ShouldProcess("$TaskPath$TaskName under $Account", 'install the mirror task')) {
        [void](Install-Mirror -Url $Url -MirrorId $MirrorId -Fingerprint $Fingerprint -Account $Account -Credential $Credential -Token $Token `
                -PowerShell $PowerShell -InstallDir $InstallDir -DataDir $DataDir -TaskName $TaskName -TaskPath $TaskPath -SourceDir $PSScriptRoot `
                -ComputerName $ComputerName -SkipDryRun:$SkipDryRun)
    }
    exit 0
} catch {
    # On the error stream, so that a caller through a remote session gets the message too.
    Write-Error -Message "Install-TenkoDhcpMirror: $($_.Exception.Message)" -ErrorAction Continue
    exit 1
}
