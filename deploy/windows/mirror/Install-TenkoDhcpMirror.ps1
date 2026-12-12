<#
.SYNOPSIS
  Installs or removes the scheduled task of the Tenko DHCP mirror exporter (MIG-08).

.DESCRIPTION
  Copies Tenko-DhcpMirror.ps1 to a directory only administrators can write, writes the
  configuration (controller URL, mirror id, certificate authority fingerprint, the account's
  SID) in a data directory below it, hands the token to the exporter's account to store with
  DPAPI on its first run, and registers the task "Tenko DHCP mirror": every minute, under
  the given account, "run whether the user is logged on or not", no highest privileges, a
  new instance not started while one runs. Running it again changes the configuration and
  the token in place and registers the task anew. -Remove has the task delete its own files,
  then unregisters it and deletes what the install wrote.

  The account writes only in the folder state of the data directory; nothing this elevated
  script does goes into that folder once it is made. Every level of the two directories
  must be owned and written by SYSTEM, Administrators and TrustedInstaller alone and be no
  link; any other level is refused, never adopted or repaired.

  The account is a member of DHCP Users and of no privileged group (plan section 2.1,
  point 4): a group managed service account (CORP\gmsa-mirror$, no password) or a user
  account with a long random password (-Credential). It must hold the right to log on as a
  batch job on this host before the install; the install stops when the task never starts.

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
  data directory, %ProgramFiles%\Tenko\mirror\<name> (without it, ...\mirror\local), and
  goes to the exporter through its configuration file.

.PARAMETER SkipDryRun
  Do not read the DHCP server before the task is registered: the task's own first run is the
  first read. For an install through a remote session, where the read would be a second hop.

.PARAMETER Remove
  Run the task once more, told to delete its own files, then unregister it and delete
  everything the install created. A state folder that still holds anything is left in
  place and named, with exit code 1. The exporter's directory stays while another task
  still runs it. A data directory of an earlier or unfinished install is refused, by the
  install and by -Remove, with the steps to remove it by hand.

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
# The task's last result while a run is still going (SCHED_S_TASK_RUNNING).
$script:TaskRunning = [uint32]0x41301
# The exporter's own list: read and execute for Users, so that every task's account runs it.
$script:ExporterSddl = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)'
# The start of the data directory's and state's access lists; the account's entries follow.
$script:AdminsOnly = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'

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
    # Below the exporter's directory, where only administrators create folders.
    param([string]$ComputerName)
    return (Join-Path (Get-DefaultInstallDir) $(if ($ComputerName) { $ComputerName } else { 'local' }))
}

function Get-DefaultTaskName {
    param([string]$ComputerName)
    return ('Tenko DHCP mirror ' + $ComputerName).TrimEnd()
}

function Get-MirrorConfigText {
    param([string]$Url, [string]$MirrorId, [string]$Fingerprint, [string]$ComputerName, [string]$Account)
    # Plain strings, no escaping needed: the values were checked to be plain. The account's
    # SID is the one the access lists name, so that a re-install for another account is refused.
    $computer = $(if ($ComputerName) { ",`"computer`":`"$ComputerName`"" } else { '' })
    return "{`"url`":`"$Url`",`"mirror`":`"$MirrorId`",`"fingerprint`":`"$Fingerprint`",`"account`":`"$Account`"$computer}"
}

function Get-PathSecurity {
    # A path's owner, the SIDs that may write, delete or change it, and whether it is a
    # reparse point, read without following a link; $null when nothing is there.
    param([string]$Path)
    try { $attributes = [System.IO.File]::GetAttributes($Path) } catch [System.IO.FileNotFoundException], [System.IO.DirectoryNotFoundException] { return $null }
    if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return @{ Owner = ''; Writers = @(); Reparse = $true } }
    # The writing bits alone (a mask that names Modify or FullControl holds the reading bits
    # too, and would count every reader): add a file or a folder, write extended attributes or
    # attributes, delete a child, delete, change the list or the owner, generic all and write.
    $write = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    $acl = Get-Acl -LiteralPath $Path
    $writers = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
            Where-Object { $_.AccessControlType -eq 'Allow' -and ([int]$_.FileSystemRights -band $write) -ne 0 } | ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique)
    return @{ Owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value; Writers = $writers; Reparse = $false }
}

# A copy of the takeover script's rule (Test-TkTrustedPath); a test keeps the two the same.
function Test-TrustedPath {
    # Owned by SYSTEM, Administrators or TrustedInstaller (or the given owner), written by
    # them alone (CREATOR OWNER only for what they create), and no reparse point.
    param([hashtable]$Security, [string]$AlsoOwner = '')
    $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    if ($Security.Reparse -or (@($trusted) + @($AlsoOwner | Where-Object { $_ })) -notcontains $Security.Owner) { return $false }
    return @($Security.Writers | Where-Object { $trusted -notcontains $_ -and $_ -ne 'S-1-3-0' }).Count -eq 0
}

function Get-MissingLevel {
    # Every level of a full local path below its drive's root, from the top: one that exists
    # must pass Test-TrustedPath and is refused otherwise, never adopted or repaired. Then no
    # account but an administrator can swap a level between this check and its use. Returns
    # the levels still to make.
    param([string]$Path)
    if ($Path -notmatch '^[A-Za-z]:(\\[^\\/:*?"<>|]+)+$' -or $Path -match '\\\.{1,2}(\\|$)') {
        throw "$Path is not a full path on a local drive (UNC and \\?\ paths are refused): give a path such as C:\Program Files\Tenko\mirror"
    }
    $missing = [System.Collections.Generic.List[string]]::new()
    $level = $Path.Substring(0, 2)
    foreach ($name in $Path.Substring(3).Split('\')) {
        $level += '\' + $name
        $security = $(if ($missing.Count -eq 0) { Get-PathSecurity $level })
        if ($null -eq $security) { $missing.Add($level); continue }
        if ($security.Reparse) { throw "$level is a link: remove it and run again" }
        if (-not (Test-TrustedPath $security)) {
            throw "$level is not owned and written by SYSTEM, Administrators and TrustedInstaller alone (owner $($security.Owner), writers $($security.Writers -join ', ')): use the default path below %ProgramFiles%, or remove the folder if another account made it, or set its owner to Administrators if an administrator made it, then run again"
        }
    }
    return $missing.ToArray()
}

function Initialize-TrustedDirectory {
    # One missing level, made with its owner and access list in the same call, then read back.
    # One level at a time: the .NET call gives its list to every missing parent too, and on a
    # folder that exists it returns without applying the list and without an error.
    param([string]$Path, [string]$Sddl)
    if ($null -ne (Get-PathSecurity $Path)) { throw "$Path appeared while the install ran: find out who made it, remove it and run again" }
    $security = [System.Security.AccessControl.DirectorySecurity]::new()
    $security.SetSecurityDescriptorSddlForm($Sddl)
    if ($PSVersionTable.PSEdition -eq 'Desktop') { [void][System.IO.Directory]::CreateDirectory($Path, $security) }
    else { [void][System.IO.FileSystemAclExtensions]::CreateDirectory($security, $Path) }
    if (-not (Test-SameSecurity (Get-Acl -LiteralPath $Path) $Sddl)) {
        throw "$Path was not made with the owner and access list it needs: remove it and run again"
    }
}

function Test-SameSecurity {
    # Owner, protection and the explicit rules of a read-back against the list asked for, by
    # meaning: Windows adds flags that grant nothing (a protected list reads back D:PAI).
    param([System.Security.AccessControl.FileSystemSecurity]$Actual, [string]$Sddl)
    $expected = ($Actual.GetType())::new()
    $expected.SetSecurityDescriptorSddlForm($Sddl)
    $sid = [System.Security.Principal.SecurityIdentifier]
    $rules = { param($security) @($security.GetAccessRules($true, $false, $sid) | ForEach-Object { "$($_.IdentityReference) $([int]$_.FileSystemRights) $($_.AccessControlType) $($_.InheritanceFlags) $($_.PropagationFlags)" } | Sort-Object) -join ';' }
    return ($Actual.GetOwner($sid) -eq $expected.GetOwner($sid) -and $Actual.AreAccessRulesProtected -eq $expected.AreAccessRulesProtected -and (& $rules $Actual) -eq (& $rules $expected))
}

function Protect-ExporterFile {
    # After every copy: a copy over a file keeps that file's list, and the folder may hand
    # down less than every task's account needs.
    param([string]$Path, [string]$Sddl = $script:ExporterSddl)
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetSecurityDescriptorSddlForm($Sddl, 'Owner, Access')
    Set-Acl -LiteralPath $Path -AclObject $acl
    if (-not (Test-SameSecurity (Get-Acl -LiteralPath $Path) $Sddl)) {
        throw "$Path did not take its access list: remove it and run again"
    }
}

function Get-RecordedAccount {
    # The account's SID a data directory was made for, or $null for an earlier or unfinished
    # install (no config.json, no account in it, or no state folder). It lists the data
    # directory only, never what is below it.
    param([string]$DataDir)
    $names = @(Get-ChildItem -LiteralPath $DataDir -Force -Name)
    if ($names -notcontains 'config.json' -or -not ($names -match '^state$')) { return $null }
    $account = (Get-Content -LiteralPath (Join-Path $DataDir 'config.json') -Raw | ConvertFrom-Json).PSObject.Properties['account']
    return $(if ($null -ne $account) { [string]$account.Value })
}

function Get-ByHandRemedy {
    param([string]$DataDir)
    return "remove it by hand: unregister the mirror task, make sure no process of the task's account runs, run cmd /c rmdir /s /q `"$DataDir`", check that the folder is gone, then run this script again"
}

function Write-PendingToken {
    # The exporter's runs under the account store it with DPAPI; the install deletes it.
    # Character by character from the secure string into bytes that are zeroed after the
    # write: the plain token never becomes a string left in memory or a cmdlet's argument.
    param([string]$Dir, [securestring]$Token)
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
        $path = Join-Path $Dir 'token.pending'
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

function Get-RunStart {
    # Now, to the whole second the scheduler keeps a run's start in.
    $now = Get-Date
    return $now.AddTicks(-($now.Ticks % [timespan]::TicksPerSecond))
}

function Wait-TaskResult {
    # The result of the task's run that started at or after $Since and has ended, or $null
    # when none has within the wait. Read from the scheduler, never from the account's files.
    param([string]$TaskName, [string]$TaskPath, [datetime]$Since)
    $deadline = [datetime]::UtcNow.AddSeconds($script:WaitSeconds)
    do {
        $info = Get-ScheduledTaskInfo -TaskName $TaskName -TaskPath $TaskPath
        if ($null -ne $info -and $info.LastRunTime -ge $Since -and [uint32]$info.LastTaskResult -ne $script:TaskRunning) { return [uint32]$info.LastTaskResult }
        Start-Sleep -Seconds 1
    } while ([datetime]::UtcNow -lt $deadline)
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

    # Every level is checked before anything is written. The exporter goes where only
    # administrators write (ADR 0023, I1 in reverse: the task's account never runs a file it
    # can write); so does the data directory, which the account only reads.
    $installMissing = @(Get-MissingLevel $InstallDir)
    $dataMissing = @(Get-MissingLevel $DataDir)
    $configPath = Join-Path $DataDir 'config.json'
    if ($dataMissing.Count -eq 0) {
        if (-not (Get-ChildItem -LiteralPath $DataDir -Force)) { throw "$DataDir is empty and this script did not make it, so its access list is not the install's: delete the folder and run again" }
        $recorded = Get-RecordedAccount $DataDir
        if (-not $recorded) { throw "$DataDir is from an earlier or unfinished install; $(Get-ByHandRemedy $DataDir)" }
        if ($recorded -ne "$sid") { throw "$DataDir was installed for another account; run this script with -Remove first, then install for $($accountInfo.name)" }
    }
    foreach ($level in $installMissing) { Initialize-TrustedDirectory -Path $level -Sddl $script:AdminsOnly }
    # The exporter first: when its list fails, no data directory is left to refuse next time.
    $target = Join-Path $InstallDir $script:ExporterName
    Copy-Item -LiteralPath $source -Destination $target -Force
    Protect-ExporterFile $target
    Write-Note "installed $target (sha256 $(Get-FileDigest $target))"
    foreach ($level in $dataMissing | Where-Object { $installMissing -notcontains $_ }) {
        Initialize-TrustedDirectory -Path $level -Sddl $(if ($level -eq $DataDir) { "$script:AdminsOnly(A;OICI;0x1200a9;;;$sid)" } else { $script:AdminsOnly })
    }
    # The account's folder is made only with a new data directory: an existing one is never
    # looked at, since the account may have made it anything.
    if ($dataMissing -contains $DataDir) { Initialize-TrustedDirectory -Path (Join-Path $DataDir 'state') -Sddl "$script:AdminsOnly(A;;0x1200af;;;$sid)(A;OICIIO;0x1301bf;;;$sid)" }

    Set-Content -LiteralPath $configPath -Value (Get-MirrorConfigText -Url $url -MirrorId $mirror -Fingerprint $fingerprint -ComputerName $computer -Account "$sid") -Encoding ASCII
    Write-Note "wrote $configPath"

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

    # The token waits in the data directory, which the account reads and cannot change; the
    # task's runs store it with DPAPI for the account, and the install deletes it in any case.
    $pending = Join-Path $DataDir 'token.pending'
    try {
        # A forget a broken -Remove left would make the first run delete what it stores.
        [System.IO.File]::Delete((Join-Path $DataDir 'forget'))
        if ($null -ne $Token) {
            [void](Write-PendingToken -Dir $DataDir -Token $Token)
            Write-Note "the token waits in $pending for the task's first run, which stores it with DPAPI for $($accountInfo.name)"
        } elseif ($dataMissing -contains $DataDir) {
            Write-Warning 'no token was given; the task will fail until one is (run again with -PromptToken)'
        }
        $task = Register-MirrorTask -TaskName $TaskName -TaskPath $TaskPath -PowerShell $PowerShell -ScriptPath $target -ConfigPath $configPath -AccountInfo $accountInfo -Credential $Credential
        Write-Note "registered the task $TaskPath$TaskName under $($accountInfo.name), every minute"
        $since = Get-RunStart
        Start-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath
        $result = Wait-TaskResult -TaskName $TaskName -TaskPath $TaskPath -Since $since
        # A run the account may not log on for never starts, and its refusal is no task result:
        # the last run time stays before the start, the result at 0x41303 (has not run).
        if ($null -eq $result -and (Get-ScheduledTaskInfo -TaskName $TaskName -TaskPath $TaskPath).LastRunTime -lt $since) {
            throw "the task $TaskPath$TaskName never started under $($accountInfo.name). The usual cause: the account lacks 'Log on as a batch job' (SeBatchLogonRight) on this host, directly or through a group. Grant it in local security policy (Local Policies, User Rights Assignment), or in the Group Policy that defines the right for this host, then run the install again$(if ($null -ne $Token) { ' with the token; the plain token file was deleted' }). Event 101 in the task's history or event 4625 in the Security log confirms the cause"
        }
        $failed = 'the first run did not store the token; the plain file was deleted. Check that the account is in no privileged group, may log on as a batch job, and has a profile and key DPAPI can use; the exporter''s log in the state folder says why. Then run again with -PromptToken'
        if ($null -eq $result) {
            Write-Warning "the task's first run has not ended within $script:WaitSeconds s; read the task's history and the log in the state folder of $DataDir"
            if ($null -ne $Token) { throw $failed }
        } elseif ($null -eq $Token) {
            Write-Note ('first run: task result 0x{0:X}' -f $result)
        } elseif ($result -eq 0) {
            Write-Note 'first run: the token is stored'
            Write-Note "a token the controller refuses shows on the mirror card and as the task's last result 5 in Task Scheduler"
        } else {
            throw ('{0} (task result 0x{1:X})' -f $failed, $result)
        }
    } finally {
        [System.IO.File]::Delete($pending)
    }
    return $task
}

function Remove-Mirror {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$InstallDir, [string]$DataDir, [string]$TaskName, [string]$TaskPath)
    if (-not $PSCmdlet.ShouldProcess("$TaskPath$TaskName, $InstallDir and $DataDir", 'remove the mirror task, its configuration and its data directory')) { return }
    $installMissing = @(Get-MissingLevel $InstallDir)
    $dataMissing = @(Get-MissingLevel $DataDir)
    $existing = Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
    if ($dataMissing.Count -eq 0 -and -not (Get-RecordedAccount $DataDir)) {
        # Not started: a task of an earlier install would delete nothing in this layout.
        if ($null -ne $existing) { Unregister-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -Confirm:$false }
        throw "$DataDir is from an earlier or unfinished install; $(Get-ByHandRemedy $DataDir)"
    }
    if ($null -ne $existing) {
        Stop-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
        # The account deletes its own files: one last run of the task, told to forget. Written
        # first, so that every run that starts from here on is a forget run.
        $forget = Join-Path $DataDir 'forget'
        try {
            if ($dataMissing.Count -eq 0) {
                [System.IO.File]::WriteAllText($forget, '')
                $deadline = [datetime]::UtcNow.AddSeconds($script:WaitSeconds)
                while ((Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath).State -eq 'Running') {
                    if ([datetime]::UtcNow -ge $deadline) { throw "the task $TaskPath$TaskName still runs $script:WaitSeconds s after it was stopped: end it in Task Scheduler (or end its account's powershell process), then run -Remove again" }
                    Start-Sleep -Seconds 1
                }
                $since = Get-RunStart
                Start-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath
                $result = Wait-TaskResult -TaskName $TaskName -TaskPath $TaskPath -Since $since
                $text = $(if ($null -ne $result) { 'task result 0x{0:X}' -f $result }
                    elseif ((Get-ScheduledTaskInfo -TaskName $TaskName -TaskPath $TaskPath).LastRunTime -lt $since) { "it never started; the usual cause: the account lacks 'Log on as a batch job' (SeBatchLogonRight) on this host" }
                    else { "no result within $script:WaitSeconds s" })
                if ($result -eq 0) { Write-Note "the task's last run, told to forget, ended ($text)" }
                else { Write-Warning "the task's last run, told to forget, did not end with 0 ($text)" }
            }
            Unregister-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -Confirm:$false
        } finally {
            if ($dataMissing.Count -eq 0) { [System.IO.File]::Delete($forget) }
        }
        Write-Note "unregistered the task $TaskPath$TaskName"
    } else {
        Write-Note "the task $TaskPath$TaskName was not registered"
    }
    if ($dataMissing.Count -eq 0) {
        # config.json last: while it is there, a failed remove can be run again.
        foreach ($name in 'token.pending', 'forget', 'config.json') { [System.IO.File]::Delete((Join-Path $DataDir $name)) }
        # Not recursive: on a link this removes the link, and a folder that still holds
        # anything stays.
        $state = Join-Path $DataDir 'state'
        try { [System.IO.Directory]::Delete($state) } catch [System.IO.DirectoryNotFoundException] {
            Write-Verbose "no state folder in $DataDir"
        } catch {
            throw "$state still holds files the task's account did not delete, so it was left in place: inspect it, then $(Get-ByHandRemedy $DataDir)"
        }
        if (-not (Get-ChildItem -LiteralPath $DataDir -Force)) { [System.IO.Directory]::Delete($DataDir) }
        Write-Note "removed the configuration and the data directory $DataDir"
    }
    # The exporter stays while the task of another DHCP server runs it.
    $exporter = [regex]::Escape((Join-Path $InstallDir $script:ExporterName))
    $others = @(Get-ScheduledTask -TaskPath $TaskPath -ErrorAction SilentlyContinue | Where-Object { @($_.Actions | ForEach-Object { $_.Arguments }) -match $exporter })
    if ($others.Count -gt 0) {
        Write-Note "kept $InstallDir, which the task $($others[0].TaskName) runs"
    } elseif ($installMissing.Count -eq 0) {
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
    $InstallDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallDir).TrimEnd('\')
    $DataDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DataDir).TrimEnd('\')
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
