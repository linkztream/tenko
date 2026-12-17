# Shared by the suites: a fake domain (two controllers that are also the DHCP failover pair,
# a member server for the exporter) behind the script's one seam to Windows, Invoke-TkRemote,
# and a fake Tenko behind its one seam to the API, Invoke-TkCall. Both keep their state in
# $world, log every call, and fail once where a test says so. The fake DHCP servers answer
# their cmdlets only while their service runs and serve only when authorized at their last
# start; the fake installer takes only the parameters of the installer the payload carries.
# Nothing reaches a real server.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'mocks bind the parameters of the functions they replace')]
param()

$script:FakeDomain = 'corp.example.test'
$script:FakeSid = 'S-1-5-21-1000-2000-3000'
$script:MirrorDir = Join-Path (Join-Path (Join-Path (Join-Path $PSScriptRoot '..') '..') 'mirror') 'tests'
$script:ContractInstaller = Join-Path (Join-Path $PSScriptRoot 'fixtures') 'Install-TenkoDhcpMirror.contract.ps1'
# The script's own call, before any mock replaces it: a route a test marks unlisted reaches it.
$script:RealTkCall = ${function:Invoke-TkCall}

function Get-FakeRaw {
    # The exporter's reads as the mirror's recorded fixtures hold them.
    $dir = Join-Path $script:MirrorDir 'fixtures'
    $read = { param($Name) $path = Join-Path $dir "$Name.json"; if (Test-Path -LiteralPath $path) { @(Get-Content -LiteralPath $path -Raw | ConvertFrom-Json) } else { @() } }
    $reservations = & $read 'Get-DhcpServerv4Reservation'
    $options = @{}
    foreach ($reservation in $reservations) {
        $ip = [string]$reservation.IPAddress.IPAddressToString
        $options[$ip] = & $read "Get-DhcpServerv4OptionValue-ReservedIP-$ip"
    }
    return @{
        scopes = & $read 'Get-DhcpServerv4Scope'; server_options = & $read 'Get-DhcpServerv4OptionValue'
        option_defs = & $read 'Get-DhcpServerv4OptionDefinition'; classes = & $read 'Get-DhcpServerv4Class'
        policies = @(& $read 'Get-DhcpServerv4Policy') + @(& $read 'Get-DhcpServerv4Policy-ScopeId-192.0.2.0')
        filter_lists = & $read 'Get-DhcpServerv4FilterList'; filters = & $read 'Get-DhcpServerv4Filter'
        superscopes = & $read 'Get-DhcpServerv4Superscope'; failover = & $read 'Get-DhcpServerv4Failover'
        exclusions = @{ '192.0.2.0' = & $read 'Get-DhcpServerv4ExclusionRange' }; reservations = @{ '192.0.2.0' = $reservations }
        scope_options = @{ '192.0.2.0' = & $read 'Get-DhcpServerv4OptionValue-ScopeId-192.0.2.0' }; reservation_options = $options
        dns = @{ '192.0.2.0' = & $read 'Get-DhcpServerv4DnsSetting-ScopeId-192.0.2.0' }; leases = @{ '192.0.2.0' = @() }
    }
}

function Use-FakePayload {
    # The release data as the release run fills it: the repository's exporter, and the
    # installer of the contract, or another installer where a test names one.
    param([string]$Installer = $script:ContractInstaller)
    $mirror = Join-Path (Join-Path (Join-Path $PSScriptRoot '..') '..') 'mirror'
    $files = @{
        'Tenko-DhcpMirror.ps1'        = (Join-Path $mirror 'Tenko-DhcpMirror.ps1')
        'Install-TenkoDhcpMirror.ps1' = $Installer
    }
    foreach ($name in $files.Keys) {
        $bytes = [System.IO.File]::ReadAllBytes($files[$name])
        $script:TkPayloadText[$name] = [System.Convert]::ToBase64String($bytes)
        $script:TkPayloadDigest[$name] = (Get-TkTextDigest $bytes).Digest
    }
    $script:TkVersion = '0.0.0-test'
}

function ConvertTo-FakeSecure {
    param([string]$Text)
    $secure = [securestring]::new()
    foreach ($char in $Text.ToCharArray()) { $secure.AppendChar($char) }
    return $secure
}

function Get-FakeBatchRight {
    # The mirror host's user rights as secedit keeps them: the local holders of the batch
    # logon right, the members a Group Policy names for it ($null while no policy defines it),
    # and other rights. Faults a test may set: an export or a configure that exits non-zero
    # (failOn 'export', 'merged' or 'configure', or 'applied' for a configure that applies the
    # config and then exits 1, or 'unreadable' for a merged export that exits 0 and leaves no
    # file); a plain export that shows the local value
    # under a policy not applied yet (stale) or the right's name in lower case (lower); a plain
    # export after a configure that lists the holders in reverse order (reorder); a configure
    # that applies nothing (ignore), drops an earlier holder (drop) or also changes another
    # right (tamper); a database file the configure keeps open (lock, the handle in open).
    return @{
        work = ''
        local = [System.Collections.ArrayList]@('*S-1-5-32-544', '*S-1-5-32-551')
        policy = $null
        others = [ordered]@{ SeNetworkLogonRight = '*S-1-1-0,*S-1-5-32-544'; SeRemoteInteractiveLogonRight = '*S-1-5-32-544'; SeServiceLogonRight = '*S-1-5-80-0' }
        failOn = ''; stale = $false; lower = $false; reorder = $false; ignore = $false; drop = $false; tamper = $false; lock = $false; open = $null; configured = $false
        # Every secedit command line, every config text a configure read, every break of the
        # form secedit and the takeover's rules ask for, every call of the block.
        calls = [System.Collections.ArrayList]@(); configs = [System.Collections.ArrayList]@(); faults = [System.Collections.ArrayList]@(); runs = [System.Collections.ArrayList]@()
    }
}

function Get-FakeBatchHolder {
    # The holders of the batch logon right in effect: a policy's members where one defines it.
    $b = $script:world.batch
    if ($null -ne $b.policy) { return @($b.policy) }
    return @($b.local)
}

function secedit {
    # secedit.exe of the mirror host against $script:world.batch. The files it writes and reads
    # are real, UTF-16 LE with a BOM as secedit's own; the exit code is in $LASTEXITCODE.
    $b = $script:world.batch
    $list = [string[]]$args
    [void]$b.calls.Add($list -join ' ')
    $value = { param([string]$Flag) $i = [array]::IndexOf($list, $Flag); if ($i -ge 0 -and $i + 1 -lt $list.Count) { $list[$i + 1] } else { '' } }
    $fault = { param([string]$Text) [void]$b.faults.Add("secedit $($list -join ' '): $Text") }
    if ((& $value '/areas') -ne 'USER_RIGHTS') { & $fault 'not /areas USER_RIGHTS' }
    foreach ($flag in '/cfg', '/db') {
        $path = & $value $flag
        if ($path -and -not $path.StartsWith($b.work + '\', [System.StringComparison]::OrdinalIgnoreCase)) { & $fault "$flag outside the work folder" }
    }
    $global:LASTEXITCODE = 0
    $head = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]')
    if ($list[0] -eq '/export') {
        $merged = $list -contains '/mergedpolicy'
        if ($merged -and $b.failOn -eq 'unreadable') { return }
        $rights = [ordered]@{}
        # A failed export still leaves a file with the header alone, which reads as no holder and no policy.
        if ($b.failOn -eq $(if ($merged) { 'merged' } else { 'export' })) { $global:LASTEXITCODE = 1 }
        elseif ($merged) {
            # Only what a policy defines, in lower case as Windows writes it (lab, 2026-12-12).
            $rights.seremoteinteractivelogonright = $b.others.SeRemoteInteractiveLogonRight
            if ($null -ne $b.policy) { $rights.sebatchlogonright = @($b.policy) -join ',' }
        } else {
            $holders = @($(if ($null -ne $b.policy -and -not $b.stale) { $b.policy } else { $b.local }))
            if ($b.reorder -and $b.configured) { [array]::Reverse($holders) }
            foreach ($name in @($b.others.Keys)) {
                $rights[$name] = $b.others[$name]
                if ($name -eq 'SeNetworkLogonRight' -and $holders.Count -gt 0) { $rights[$(if ($b.lower) { 'sebatchlogonright' } else { 'SeBatchLogonRight' })] = $holders -join ',' }
            }
        }
        $text = ($head + @($rights.Keys | ForEach-Object { "$_ = $($rights[$_])" })) -join "`r`n"
        [System.IO.File]::WriteAllText((& $value '/cfg'), $text + "`r`n", [System.Text.Encoding]::Unicode)
        return
    }
    if ($list[0] -ne '/configure') { & $fault 'neither an export nor a configure'; $global:LASTEXITCODE = 1; return }
    $db = & $value '/db'
    if (-not $db) { & $fault 'no /db' } elseif (Test-Path -LiteralPath $db) { & $fault 'the database file existed before the configure' }
    if ($null -ne $b.policy) { & $fault 'a write while a Group Policy defines the right' }
    $bytes = [System.IO.File]::ReadAllBytes((& $value '/cfg'))
    if ($bytes.Count -lt 2 -or $bytes[0] -ne 0xFF -or $bytes[1] -ne 0xFE) { & $fault 'the config is not UTF-16 LE with a BOM' }
    $text = [System.Text.Encoding]::Unicode.GetString($bytes).TrimStart([char]0xFEFF)
    [void]$b.configs.Add($text)
    $lines = @($text -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $holders = $null
    if ($lines.Count -eq 7 -and ($lines[0..5] -join "`n") -ceq ($head -join "`n") -and $lines[6] -cmatch '^SeBatchLogonRight\s*=(.*)$') {
        $holders = @($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        foreach ($holder in $holders) { if ($holder -notmatch '^\*S-1-[0-9-]+$') { & $fault "the holder $holder is not a SID in secedit's form" } }
    } else { & $fault "the config is not the six header lines and exactly one line of the right: $($lines -join ' | ')" }
    if ($b.failOn -eq 'configure') { $global:LASTEXITCODE = 1; return }
    if ($b.lock) { $b.open = [System.IO.File]::Open($db, 'Create', 'ReadWrite', 'None') } else { [System.IO.File]::WriteAllBytes($db, [byte[]]@(0)) }
    if ($null -ne $holders -and -not $b.ignore) {
        $b.local.Clear()
        foreach ($holder in $holders) { [void]$b.local.Add($holder) }
        if ($b.drop) { $b.local.Remove('*S-1-5-32-544') }
    }
    if ($b.tamper) { $b.others.SeServiceLogonRight += ',*S-1-5-21-1111111111-2222222222-3333333333-1999' }
    $b.configured = $true
    if ($b.failOn -eq 'applied') { $global:LASTEXITCODE = 1 }
}

function Get-FakeWorld {
    $zones = [ordered]@{}
    # The PDC emulator's start of authority names per zone: the creating server, and the
    # responsible person Windows gives every new zone (lab, 2026-12-01).
    $soa = @{}
    $apexNs = @('dc1', 'dc2' | ForEach-Object { [pscustomobject]@{ Name = '@'; Type = 'NS'; Data = "$_.$($script:FakeDomain)" } })
    foreach ($name in $script:FakeDomain, "_msdcs.$($script:FakeDomain)", '2.0.192.in-addr.arpa') {
        $soa[$name] = @("dc1.$($script:FakeDomain).", "hostmaster.$($script:FakeDomain).")
        $zones[$name] = [ordered]@{}
        foreach ($dc in 'dc1', 'dc2') {
            $zones[$name][$dc] = @{ Type = 'Primary'; Ds = $true; Update = 'NonsecureAndSecure'; Scope = $(if ($name.StartsWith('_msdcs')) { 'Forest' } else { 'Domain' }); Partition = ''; Transfer = 'NoTransfer'; Notify = 'NoNotify'; Secondaries = @(); NotifyServers = @(); Masters = $null; Registry = @{ Transfer = 3; Notify = 0; Masters = $null } }
        }
    }
    return @{
        zones = $zones
        # Each zone names both controllers at its apex: each adds itself when it loads the zone.
        records = @{
            $script:FakeDomain = @([pscustomobject]@{ Name = '@'; Type = 'A'; Data = '192.0.2.11' }, [pscustomobject]@{ Name = 'pc1'; Type = 'A'; Data = '192.0.2.120' }) + $apexNs
            "_msdcs.$($script:FakeDomain)" = @([pscustomobject]@{ Name = '_ldap._tcp.dc'; Type = 'SRV'; Data = "0 100 389 dc1.$($script:FakeDomain)" }) + $apexNs
            '2.0.192.in-addr.arpa' = @([pscustomobject]@{ Name = '120'; Type = 'PTR'; Data = "pc1.$($script:FakeDomain)" }) + $apexNs
        }
        # Records Tenko serves beside the flip-time ones, which a secondary of it then holds;
        # flip-time ones it deleted since, 'name|type' by zone (tenkoDrops).
        tenkoAdds = @{}; tenkoDrops = @{}
        directory = @($script:FakeDomain, "_msdcs.$($script:FakeDomain)", '2.0.192.in-addr.arpa')
        services = @{ dc1 = @{ Status = 'Running'; Start = 'Automatic'; Serving = $true }; dc2 = @{ Status = 'Running'; Start = 'Automatic'; Serving = $true } }
        authorized = [System.Collections.ArrayList]@('dc1', 'dc2')
        foreign = @()
        accounts = [ordered]@{}; marks = @{}; crashAfterCreate = ''; crashed = $false
        nextRid = 1400
        gpo = ''; gpoMark = ''
        # The PDC emulator's file-backed copies, records Tenko adds once read (lateAdds), a
        # restore that stops after the removal, a fix-up that writes nothing below the apex, the zones a
        # fix-up ran on (fixed) and the start of authority names written there (soaSet).
        copies = @{}; lateAdds = @{}; restoreBreaks = $false; restoreBroken = $false; fixIgnored = $false; soaIgnored = $false; soaUnread = $false; soaSet = @{}; soa = $soa; fixed = @{}
        twoScopes = $false; staleReads = 0; staleList = @(); restartFailsOn = ''
        tenkoAcl = ''; srvDelegation = $false
        nrpt = @(); prompts = [System.Collections.ArrayList]@()
        forge = $null; creators = @{}; timersTamper = $false; stopFailsOn = ''; choices = 0; lastChoice = ''; choiceLog = [System.Collections.ArrayList]@(); objectAcl = @{}; quotaComputer = $false; ttlTamper = $false; zoneScope = @{}; integratedScope = @{}
        tasks = [System.Collections.ArrayList]@()
        batch = (Get-FakeBatchRight)
        rsat = $true
        marker = $null
        markerThief = $false; markerPending = ''; finished = ''
        dnsUser = 'CORP\dhcp-dns'
        v6 = @(); leaseSeconds = 28800; startPolicy = @(); gpp = @(); timeSource = 'time.example.test'
        pwdLastSet = '100'
        written = [System.Collections.ArrayList]@()
        raw = (Get-FakeRaw)
        configChanged = $false
        # Tenko's answers that contradict what the window bound: another partner, a window that
        # names another mirror, a snapshot of another hash.
        partnerDiffers = $false; windowNamesOther = $false; snapshotDiffers = $false
        tenkoRecordsDiffer = $false
        # Tenko's copy lags the PDC emulator's serial (transferLags); a person changed a zone's
        # transfer settings (transferChanged).
        transferLags = $false; transferChanged = $false
        # Tenko's data of a record by 'name|type' (tenkoData); records a controller cannot read
        # (txtUnread, dhcidUnread); Tenko's cursors with a trailing newline or the same one
        # again, or always one more (cursorForm 'malformed', 'repeated', 'endless'); a serial
        # that moves on the PDC emulator once it was read, which Tenko's copy follows
        # (serialMoves).
        tenkoData = @{}; txtUnread = $false; dhcidUnread = $false; cursorForm = ''; serialMoves = $false; pdcSerial = 7; lateRegistration = $null; unloadedOn = ''; windowsWrite = $null; appearsLate = $null; tenkoNs = @{}; nsStaleOn = ''; nsUnreadOn = ''
        # A controller whose transfer list keeps Tenko out (listDropOn); one where a person or a
        # policy holds Secure whatever is set (updateHeldOn); one set to take updates again
        # while its records are read (reopenOn); every update setting written, 'dc|zone|value'.
        # A controller whose set back from the freeze fails (thawFailsOn).
        listDropOn = ''; updateHeldOn = ''; reopenOn = ''; thawFailsOn = ''; updates = [System.Collections.ArrayList]@()
        # Tenko's compare route: per 'zone|dc' a queue of answers, each a state of the shared
        # fixture or a table of fields over it, taken in turn, the last one kept (compare); 429
        # answers before the next report (compareBusy); reports of a serial behind the transfer
        # (compareLags); a write Tenko takes after its flip moves its serial (tenkoWrites).
        # A compare that takes compareTakes seconds to answer.
        compare = @{}; compareBusy = 0; compareLags = 0; compareNoList = $false; tenkoWrites = $false; compareTakes = 0
        # The clock the window reads: each sleep moves it.
        epoch = [datetime]::new(2026, 12, 2, 10, 0, 0, [System.DateTimeKind]::Utc); slept = 0
        locator = @{ name = "dc1.$($script:FakeDomain)"; address = '192.0.2.11' }
        addresses = @{ "dc1.$($script:FakeDomain)" = @('192.0.2.11'); "dc2.$($script:FakeDomain)" = @('192.0.2.12') }
        nameUse = @{ Sid = ''; Spns = 0 }
        badRemoteOwner = $false
        calls = [System.Collections.ArrayList]@()
        failAt = ''; failOn = ''; failed = $false; mastersLostOn = ''
        # Tenko
        mirrors = [ordered]@{}; tzones = [ordered]@{}; zonePage = 1000; window = $null
        # The run's list of mirrors by server; a create may commit and lose its answer
        # (loseCreate); an exporter may never push (noPush); where the logs stood at the
        # collect and at the sitting's first mirror call; the mirror each server's exporter holds.
        runMirrors = [ordered]@{}; loseCreate = $false; noPush = $false; pairBody = ''; atCollect = ''; atMirror = ''; exported = [ordered]@{}
        tenkoCalls = [System.Collections.ArrayList]@()
        failRoute = ''; failSkip = 0; tenkoFailed = $false
        badMirror = $false; badToken = $false; badPrefix = $false; fingerprint = ''
        # Named leases both DHCP servers hold in 192.0.2.0 beside the unnamed one.
        leases = @()
        answers = [System.Collections.ArrayList]@()
        unreachable = $false; disabled = $null; leaveOpen = $false; gpoMembers = @(); restartFails = $false
        # 'METHOD /path' (no query) the node does not open to a takeover's session: 403 auth.delegation.refused, reason unlisted.
        unlisted = @()
        # The DHCP window: each server's interfaces as Get-DhcpServerv4Binding lists them; a
        # server that waits for a restart (rebootPending); the restore values written per path,
        # and a server whose read-back differs (restoreTamper).
        bindings = @{
            dc1 = @(@{ Alias = 'Ethernet'; Address = '192.0.2.11'; Bound = $true }, @{ Alias = 'Backup'; Address = '203.0.113.11'; Bound = $false })
            dc2 = @(@{ Alias = 'Ethernet'; Address = '192.0.2.12'; Bound = $true })
        }
        rebootPending = ''; restoreFiles = [ordered]@{}; restoreTamper = ''
        # Tenko's window jobs, one entry per plan scope in the run view's shape (wjobs); the
        # answers its start gives in turn, then 'ok' (startPlan: 'ok', 'lost' (jobs made, no
        # answer), 'down' (no answer, no jobs), 'missing', 'twice', 'badjob', or
        # 'status code reason'); run views that show the jobs still running (runningReads); a
        # field set on every new entry (jobFields); cancels Tenko does not act on (cancelIgnored);
        # a run view of an older node, without the window's lists (oldView).
        wjobs = [System.Collections.ArrayList]@(); startIds = [System.Collections.ArrayList]@(); startPlan = [System.Collections.ArrayList]@(); runningReads = 0; jobFields = @{}; cancelIgnored = $false; oldView = $false
        # What Tenko could not adopt: the run view's counts (skippedView, $null for none), the
        # items its list pages through (skippedItems), the page size (skippedPage) and cursor
        # refusals it gives before it takes one (cursorRefusals).
        skippedView = [ordered]@{ jobs_done = 1; total = 3; by_code = [ordered]@{ 'migrate.skip.owned_other' = 2; 'migrate.skip.unsupported_option' = 1 } }
        skippedItems = @(
            [ordered]@{ scope = '192.0.2.0/24'; item = 'printer1.corp.example.test'; code = 'migrate.skip.owned_other' }
            [ordered]@{ scope = '192.0.2.0/24'; item = '192.0.2.77'; code = 'migrate.skip.owned_other' }
            [ordered]@{ scope = '192.0.2.0/24'; item = 'option 252'; code = 'migrate.skip.unsupported_option' }
        )
        skippedPage = 1000; cursorRefusals = 0
    }
}

function Invoke-FakeRefusal {
    # A refusal as Invoke-TkCall raises it: status, code and params on the exception.
    param([string]$Method, [string]$Path, [int]$Status, [string]$Code, [object]$Params = $null)
    $failure = [System.Exception]::new("Tenko refused $Method $Path with $Status ${Code}: injected")
    $failure.Data['tk.status'] = $Status
    $failure.Data['tk.code'] = $Code
    $failure.Data['tk.params'] = $Params
    throw $failure
}

function Get-FakeRunView {
    # The run view: the window, the mirrors, and the window's jobs and skipped items (V0-V4).
    $w = $script:world
    $view = [ordered]@{ window = $w.window; mirrors = @($w.runMirrors.Values) }
    if ($w.oldView) { return $view }
    $running = $w.runningReads -gt 0
    if ($running) { $w.runningReads-- }
    $view.takeover = @($w.wjobs | ForEach-Object {
            $entry = [ordered]@{}
            foreach ($key in $_.Keys) { $entry[$key] = $_[$key] }
            if ($running -and $entry.state -eq 'waiting') { $entry.state = 'running'; $entry.step = 2 }
            $entry
        })
    $view.skipped = $(if ($w.wjobs.Count -gt 0) { $w.skippedView })
    return $view
}

# The hash of a mirror's snapshot as Tenko reports it: 64 lowercase hex digits per mirror.
function Get-FakeSnapshotHash { param([string]$Id) return (($Id -replace '-', '') * 2) }

function Get-FakeWindow {
    # The window a person binds on the run page: one entry per mirror, with the hash of its snapshot.
    $mirrors = @($script:world.runMirrors.Values | ForEach-Object {
            [ordered]@{ mirror = $(if ($script:world.windowNamesOther) { [guid]::NewGuid().ToString() } else { $_.mirror }); hash = (Get-FakeSnapshotHash $_.mirror) }
        })
    return [ordered]@{ started_by = 'admin'; started_at = '2026-11-21T10:00:00Z'; mirrors = $mirrors }
}

function Get-FakeShort { param([string]$Server) return $Server.Split('.')[0] }

function Assert-FakeServiceRunning {
    # The DHCP Server cmdlets talk to the running service.
    param([string]$Short)
    if ($script:world.services[$Short].Status -ne 'Running') { throw "Failed to get the information of the DHCP server ${Short}: the DHCP Server service is not running" }
}

function Add-FakeAccount {
    # The run's own account by the SID the script resolved; the mark goes into the new
    # object's description. A sitting may end right after the creation (crashAfterCreate).
    param([string]$Name, [string]$KnownSid, [string]$Mark)
    $w = $script:world
    if ($w.accounts.Contains($Name)) {
        if ($w.accounts[$Name] -ne $KnownSid) { throw "the account $Name exists and is not the run's own: it is not used and never removed" }
        return $w.accounts[$Name]
    }
    $w.nextRid++
    $w.accounts[$Name] = "$($script:FakeSid)-$($w.nextRid)"
    $w.marks[$Name] = $Mark
    if ($w.crashAfterCreate -eq $Name -and -not $w.crashed) { $w.crashed = $true; throw 'injected: the sitting ended right after the creation' }
    return $w.accounts[$Name]
}

function Get-FakeLive {
    # What a secondary of Tenko holds: the flip-time records and what Tenko serves beside them,
    # the apex NS set Tenko's flip named (tenkoNs) in place of the controllers'.
    param([string]$Zone)
    $w = $script:world
    $records = @($w.records[$Zone])
    if ($w.tenkoNs.ContainsKey($Zone)) { $records = @($records | Where-Object { -not ($_.Name -eq '@' -and $_.Type -eq 'NS') }) + @($w.tenkoNs[$Zone] | ForEach-Object { [pscustomobject]@{ Name = '@'; Type = 'NS'; Data = ([string]$_).TrimEnd('.') } }) }
    return @($records + @($(if ($w.tenkoAdds.ContainsKey($Zone)) { $w.tenkoAdds[$Zone] })) | Where-Object { $null -ne $_ -and @($w.tenkoDrops[$Zone]) -notcontains "$($_.Name)|$($_.Type)" })
}

function Write-FakeWin32Error {
    # A DnsServer cmdlet's failure as Windows raises it, 'WIN32 <code>,<cmdlet>' (lab,
    # 2026-12-03): Remove-DnsServerResourceRecord's terminating even under -ErrorAction
    # SilentlyContinue; the Get cmdlets' (-Quiet) held back by it and terminating under Stop.
    param([System.Management.Automation.PSCmdlet]$Cmdlet, [int]$Code, [string]$Message, [switch]$Quiet)
    $record = [System.Management.Automation.ErrorRecord]::new([System.Exception]::new($Message), "WIN32 $Code", 'ObjectNotFound', $null)
    if ($Quiet) { $Cmdlet.WriteError($record) } else { $Cmdlet.ThrowTerminatingError($record) }
}

function ConvertFrom-FakeWire {
    # A TXT string's octets as Windows reads them (lab, 2026-12-01): Resolve-DnsName as UTF-8
    # when they are UTF-8 and otherwise one character per octet, never U+FFFD; the server
    # cmdlet (Cmdlet) as UTF-8 with U+FFFD for an octet it cannot read.
    param([string]$Hex, [switch]$Cmdlet)
    $bytes = [byte[]]@($Hex.Split(' ') | ForEach-Object { [Convert]::ToByte($_, 16) })
    if ($Cmdlet) { return [System.Text.Encoding]::UTF8.GetString($bytes) }
    try { return [System.Text.UTF8Encoding]::new($false, $true).GetString($bytes) } catch { return [System.Text.Encoding]::GetEncoding(28591).GetString($bytes) }
}

function Invoke-FakeRemote {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'blocks of the script run here against stubs of the commands they call')]
    param([string]$Server, [string]$Name, [object[]]$Arguments)
    $w = $script:world
    [void]$w.calls.Add("$(Get-FakeShort $Server)|$Name")
    if ($w.failAt -eq $Name -and -not $w.failed -and (-not $w.failOn -or $w.failOn -eq (Get-FakeShort $Server)) -and $w.failSkip-- -le 0) { $w.failed = $true; throw "injected failure at $Name on $Server" }
    $s = Get-FakeShort $Server
    $a = $Arguments
    $domain = $script:FakeDomain
    switch ($Name) {
        'ReadProgramFiles' { 'C:\Program Files' }
        'ProtectDirectory' { if ($w.badRemoteOwner) { throw "$($a[0])\$($a[1] -join '\') is owned by an account other than SYSTEM and Administrators" } }
        'ReadDomain' {
            @{ Kind = 'domain'; DnsRoot = $domain; NetBIOSName = 'CORP'; DomainSid = $script:FakeSid; Pdc = "dc1.$domain"; DistinguishedName = 'DC=corp,DC=example,DC=test'; ComputersContainer = 'CN=Computers,DC=corp,DC=example,DC=test'; ForestRoot = $domain; Configuration = 'CN=Configuration,DC=corp,DC=example,DC=test'; Quota = '0'; Kds = $false }
            @{ Kind = 'controller'; Name = "dc1.$domain"; IPv4 = '192.0.2.11'; IPv6 = ''; Gc = $true }
            @{ Kind = 'controller'; Name = "dc2.$domain"; IPv4 = '192.0.2.12'; IPv6 = ''; Gc = $true }
        }
        'ReadZones' {
            foreach ($zone in $w.zones.Keys) {
                $z = $w.zones[$zone][$s]
                if ($null -eq $z) { continue }
                @{ Name = $zone; Type = $z.Type; Ds = $z.Ds; Scope = $z.Scope; Partition = $z.Partition; Update = $z.Update; Reverse = $zone.EndsWith('.arpa'); Transfer = $z.Transfer; Notify = $z.Notify; Secondaries = @($z.Secondaries); NotifyServers = @($z.NotifyServers); Masters = @(); Serial = '7'; Aging = $false }
            }
            @{ Name = '.'; Type = 'ServerForwarder'; Masters = @('198.51.100.53') }
            @{ Name = ''; Type = 'Scavenging'; Masters = @(); Aging = $false }
        }
        'ReadDirectoryZones' { foreach ($zone in $w.directory) { @{ Name = $zone; Dn = "DC=$zone,CN=MicrosoftDNS,DC=DomainDnsZones,DC=corp,DC=example,DC=test" } } }
        'ReadDhcpInDirectory' {
            foreach ($dc in $w.authorized) { @{ Name = "$dc.$domain"; Address = $(if ($dc -eq 'dc1') { '192.0.2.11' } else { '192.0.2.12' }) } }
            foreach ($entry in $w.foreign) { $entry }
        }
        'ReadDhcpServer' {
            Assert-FakeServiceRunning $s
            $scopes = @(@{ Id = '192.0.2.0'; Mask = '255.255.255.0'; Start = '192.0.2.100'; End = '192.0.2.199'; State = 'Active'; LeaseSeconds = $w.leaseSeconds; Exclusions = @('192.0.2.150-192.0.2.159'); Reservations = @(@{ Ip = '192.0.2.120'; Client = '00-00-5e-00-53-01' }); Hosts = @('pc1') })
            if ($w.twoScopes) { $scopes += @{ Id = '198.51.100.0'; Mask = '255.255.255.0'; Start = '198.51.100.100'; End = '198.51.100.199'; State = 'Active'; LeaseSeconds = $w.leaseSeconds; Exclusions = @(); Reservations = @(); Hosts = @() } }
            @{
                Scopes     = $scopes
                Bindings   = @($(if ($s -eq 'dc1') { '192.0.2.11' } else { '192.0.2.12' }))
                Failover   = @(@{ Name = 'dc1-dc2'; Partner = $(if ($s -eq 'dc1') { "dc2.$domain" } else { 'dc1' }); Mode = 'LoadBalance'; Scopes = @('192.0.2.0') })
                DnsUser    = $w.dnsUser; V6Scopes = @($w.v6); Multicast = @(); AllowList = $false; DenyList = $false; Policies = @(); Superscope = @(); Service = 'Automatic'; Conflict = 0
            }
        }
        'ReadComputers' {
            @{ Name = "srv1.$domain"; Server = $true; IPv4 = '192.0.2.30'; Sid = "$($script:FakeSid)-1300"; Delegation = [bool]$w.srvDelegation }
            @{ Name = "pc1.$domain"; Server = $false; IPv4 = '192.0.2.120'; Sid = "$($script:FakeSid)-1301"; Delegation = $false }
            # A computer a domain user created under the quota, named like a stale DHCP server.
            if ($w.quotaComputer) { @{ Name = "dhcp3.$domain"; Server = $true; IPv4 = '192.0.2.33'; Sid = "$($script:FakeSid)-1302"; Delegation = $false; Creator = "$($script:FakeSid)-1105" } }
        }
        'ReadNameUse' { $w.nameUse }
        'ReadHardening' { @{ Kind = 'server'; LdapSigning = 2; ChannelBinding = 2; Spooler = 'Stopped'; TimeStatus = 'Last Successful Sync Time: 2026-11-21'; TimeSource = $(if ($s -eq 'dc1') { $w.timeSource } else { "dc1.$domain" }) } }
        'ReadLocalAdmins' { @{ Name = 'CORP\Domain Admins'; Sid = "$($script:FakeSid)-512"; Class = 'Group' } }
        'ReadFeature' { $w.rsat }
        'SetFeature' { $w.rsat = [bool]$a[1]; $w.rsat }
        'ReadMarker' { if ($w.marker -or $w.finished) { $m = $(if ($w.marker) { @{} + $w.marker } else { @{ Run = ''; Host = ''; Time = '' } }); $m.Pending = $w.markerPending; $m.Finished = $w.finished; [pscustomobject]$m } }
        'WriteMarkerPending' { if ($w.marker) { $w.markerPending = $a[1] } }
        'ReadDhcpService' { $service = $w.services[$s]; @{ Status = $service.Status; Start = $service.Start; Listening = $(if ($service.Status -eq 'Running') { 1 } else { 0 }) } }
        'WriteMarker' {
            if ($a[3]) { $w.marker = $null; $w.markerPending = ''; $w.finished = $(if ($a.Count -gt 4) { [string]$a[4] } else { '' }) }
            elseif ($w.markerThief) { $w.marker = @{ Run = 'another-run'; Host = 'ADM2'; Time = '2026-11-21T10:00:00Z' } }
            else { $w.marker = @{ Run = $a[1]; Host = $a[2]; Time = '2026-11-21T10:00:00Z' } }
        }
        'ExportDhcp' { Assert-FakeServiceRunning $s }
        'ExportZone' { "C:\Windows\System32\dns\$($a[1])" }
        'NewAccount' { Add-FakeAccount -Name $(if ($a[1]) { "$($a[0])$" } else { $a[0] }) -KnownSid $a[5] -Mark $a[7] }
        'RemoveAccount' { foreach ($key in @($w.accounts.Keys)) { if ($w.accounts[$key] -eq $a[0]) { $w.accounts.Remove($key) } } }
        'ResetPassword' { }
        'InstallExporter' {
            # The keys the block passes, against the parameters of the installer carried.
            $tokens = $null; $errors = $null
            $have = @([System.Management.Automation.Language.Parser]::ParseFile($script:FakeInstallerPath, [ref]$tokens, [ref]$errors).ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
            $block = $script:TkRemote.InstallExporter.Ast
            $keys = @($block.FindAll({ param($node) $node -is [System.Management.Automation.Language.HashtableAst] }, $true) | Where-Object { @($_.KeyValuePairs | ForEach-Object { $_.Item1.Extent.Text }) -contains 'Url' } | ForEach-Object { $_.KeyValuePairs | ForEach-Object { $_.Item1.Extent.Text } }) + 'Credential'
            foreach ($key in $keys) { if ($have -notcontains $key) { throw "A parameter cannot be found that matches parameter name '$key'." } }
            if (-not ($a[6] -is [securestring])) { throw 'the token reached the installer as something else than a SecureString' }
            # The task's first run starts only for an account that holds the batch logon right.
            if (@(Get-FakeBatchHolder) -notcontains "*$($w.accounts[$script:TkMirrorAccount])") { throw "the exporter's task for $($a[9]) never started: the account lacks 'Log on as a batch job' (SeBatchLogonRight) on this host" }
            if ($w.tasks -notcontains $a[7]) { [void]$w.tasks.Add($a[7]) }
            $w.exported[$a[9]] = $a[2]
            @{ Stored = $true }
        }
        'RemoveExporter' { $w.tasks.Remove($a[1]); @{ Task = $false } }
        'SetBatchRight' {
            # The script's own block against the secedit fake, in a test folder standing for the
            # work folder it was given, with the error preference of a remote session.
            $ErrorActionPreference = 'Continue'
            [void]$w.batch.runs.Add([pscustomobject]@{ Sid = $a[0]; Work = $a[1]; Present = $a[2] })
            & $script:TkRemote.SetBatchRight $a[0] $w.batch.work $a[2]
        }
        'StartExporter' { }
        'SetZoneLists' {
            $z = $w.zones[$a[0]][$s]
            $z.Secondaries = @($a[1] | Where-Object { $w.listDropOn -ne $s -or $_ -ne '192.0.2.53' }); $z.Transfer = $a[2]; $z.Notify = $a[3]; $z.NotifyServers = @($a[4])
            @{ Transfer = $z.Transfer; Notify = $z.Notify; Secondaries = @($z.Secondaries); NotifyServers = @($z.NotifyServers) }
        }
        'SetDnsCredential' { Assert-FakeServiceRunning $s; if ($a[1]) { '' } else { $a[0].UserName } }
        'NewTenkoAccount' {
            $sid = Add-FakeAccount -Name "$($a[0])$" -KnownSid $a[4] -Mark $a[5]
            # A computer object's defaults: Cert Publishers on userCertificate, the license
            # servers on the terminal server attribute; and a reset right of an ordinary account.
            $acl = $(if ($w.tenkoAcl) { $w.tenkoAcl } else { "O:DAG:DUD:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)(A;;CR;;;$($script:FakeSid)-1234)(A;;RPWP;;;PS)(A;;RC;;;AU)(OA;;WP;bf967a7f-0de6-11d0-a285-00aa003049e2;;CA)(OA;;RPWP;6db69a1c-9422-11d1-aebd-0000f80367c1;;S-1-5-32-561)(OA;;RP;46a9b11d-60ae-405a-b7e8-ff8a58d456d2;;S-1-5-32-560)" })
            @{ Dn = "CN=$($a[0]),$($a[1])"; Sid = $sid; Groups = @(); Uac = 4096; Encryption = 24; Spns = @($a[2]); DelegateTo = @(); PwdLastSet = $w.pwdLastSet; Sddl = $acl; AccountOps = 0 }
        }
        'ReadRunObject' {
            # Someone may plant an object of the run's name with a mark copied from another
            # object of the run (forge = @{ Name; From }).
            if ($a[0] -eq 'gpo') {
                if ($w.gpo) { @{ Id = $w.gpo; Mark = $w.gpoMark; Creator = ''; Sddl = 'O:DAG:DAD:(A;;GA;;;DA)(A;;GA;;;SY)(OA;;CR;edacfd8f-ffb3-11d1-b41d-00a0c968f939;;AU)'; AccountOps = 0 } }
                return
            }
            if ($w.forge -and $w.forge.Name -eq $a[1] -and -not $w.accounts.Contains($a[1])) {
                $w.nextRid++; $w.accounts[$a[1]] = "$($script:FakeSid)-$($w.nextRid)"; $w.marks[$a[1]] = $w.marks[$w.forge.From]
            }
            if ($w.accounts.Contains($a[1])) {
                $sddl = $(if ($w.objectAcl.ContainsKey($a[1])) { $w.objectAcl[$a[1]] } else { 'O:DAG:DAD:(A;;GA;;;DA)(A;;GA;;;SY)(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)(OA;;WP;bf967a7f-0de6-11d0-a285-00aa003049e2;;CA)' })
                @{ Id = $w.accounts[$a[1]]; Mark = [string]$w.marks[$a[1]]; Creator = [string]$w.creators[$a[1]]; Sddl = $sddl; AccountOps = 0 }
            }
        }
        'ReadPwdLastSet' { $w.pwdLastSet }
        'DisableAccount' { $w.disabled = $a[0]; $false }
        'NewGpo' {
            if ($w.gpo -and $w.gpo -ne $a[3]) { throw "a group policy object named '$($a[0])' exists and is not the run's own" }
            if (-not $w.gpo) { $w.gpoMark = $a[4] }
            $w.gpo = '6ac1786c-016f-11d2-945f-00c04fb984f9'; $w.gpoMembers = @($a[2]); $w.gpo
        }
        'RemoveGpo' { $w.gpo = '' }
        'Replicate' { @{ Exit = 0; Text = 'SyncAll terminated with no errors.' } }
        'ReadPolling' { 180 }
        'ReadDhcpConfiguration' {
            Assert-FakeServiceRunning $s
            $raw = $w.raw
            if ($w.configChanged) {
                $raw = $raw.Clone(); $raw.reservations = @{ '192.0.2.0' = @($w.raw.reservations['192.0.2.0'] | Select-Object -Skip 1) }
            }
            $raw
        }
        'ReadRecords' {
            # A secondary holds what Tenko serves now, a file-backed copy what it froze, a
            # directory-integrated zone the directory's records. Tenko may add records once a
            # copy of the PDC emulator was read outside the directory (lateAdds).
            # Every record answers its time to live, 3600 unless it names its own.
            $z = $w.zones[$a[0]][$s]
            if ($w.reopenOn -eq $s -and $z.Type -ne 'Secondary') { $z.Update = 'NonsecureAndSecure' }
            $held = $(if ($z.Type -eq 'Secondary') { Get-FakeLive $a[0] } elseif (-not $z.Ds) { @($w.copies[$a[0]]) } else { @($w.records[$a[0]]) })
            # A registration on dc2 that dc1, and so Tenko's copy, holds only from dc1's
            # directory poll on, after Reads reads of dc2 (lateRegistration = @{ Zone; Record; Reads }).
            $late = $w.lateRegistration
            if ($s -eq 'dc2' -and $late -and $late.Zone -eq $a[0] -and $z.Ds) {
                $held = @($held) + $late.Record
                if (--$late.Reads -eq 0) { $w.records[$a[0]] = @($w.records[$a[0]]) + $late.Record; $w.lateRegistration = $null }
            }
            # A registration dc2 holds only after Reads reads of it (appearsLate = @{ Zone; Record; Reads }).
            $appear = $w.appearsLate
            if ($s -eq 'dc2' -and $appear -and $appear.Zone -eq $a[0] -and $z.Ds -and --$appear.Reads -lt 0) { $held = @($held) + $appear.Record }
            # A record written on a controller's still-writable copy after Tenko's flip of the
            # zone, which Tenko's copy lacks (windowsWrite = @{ Zone; Record }).
            $write = $w.windowsWrite
            if ($write -and $write.Zone -eq $a[0] -and $z.Type -ne 'Secondary' -and @($w.tzones.Values | Where-Object { $_.name -eq $a[0] -and $_.kind -eq 'primary' }).Count -gt 0) { $held = @($held) + $write.Record }
            # A TXT string Windows holds as octets (Wire, hex per string) reads as the lab
            # measured; each TXT answer carries the server cmdlet's first strings of its name.
            $held = @($held | Where-Object { $null -ne $_ })
            $firsts = @{}
            foreach ($record in @($held | Where-Object { $_.Type -eq 'TXT' })) {
                if (-not $firsts.ContainsKey($record.Name)) { $firsts[$record.Name] = @() }
                $firsts[$record.Name] += $(if ($record.PSObject.Properties['Wire']) { ConvertFrom-FakeWire $record.Wire[0] -Cmdlet } else { [string]@($record.Data)[0] })
            }
            $held | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Type = $_.Type; Data = $(if ($_.PSObject.Properties['Wire']) { @($_.Wire | ForEach-Object { ConvertFrom-FakeWire $_ }) } else { $_.Data }); First = $firsts[$_.Name]; Ttl = $(if ($_.PSObject.Properties['Ttl']) { $_.Ttl } else { '3600' }); Unread = (($w.txtUnread -and $_.Type -eq 'TXT') -or ($w.dhcidUnread -and $_.Type -eq 'DHCID')) } }
            if ($s -eq 'dc1' -and -not $z.Ds -and $w.lateAdds.ContainsKey($a[0])) {
                $w.tenkoAdds[$a[0]] = @(@($(if ($w.tenkoAdds.ContainsKey($a[0])) { $w.tenkoAdds[$a[0]] })) + @($w.lateAdds[$a[0]]) | Where-Object { $null -ne $_ })
                $w.lateAdds.Remove($a[0])
            }
        }
        'ReadSoa' {
            $serial = $w.pdcSerial
            if ($w.serialMoves -and $w.pdcSerial -lt 8) { $w.pdcSerial++ }
            # A read that answers no primary server (soaUnread); timers an administrator
            # changed after the fix-up (timersTamper).
            @{ Mname = $(if ($w.soaUnread) { '' } else { $w.soa[$a[0]][0] }); Rname = $w.soa[$a[0]][1]; Serial = [string]$serial; Timers = $(if ($w.timersTamper -and $w.fixed.ContainsKey($a[0])) { '1 600 86400 3600 3600' } else { '900 600 86400 3600 3600' }) }
        }
        'ConvertToSecondary' {
            # The script's own block against Windows' zone cmdlets: a controller keeps its
            # loaded directory copy after the PDC emulator's conversion deleted the object, and
            # converts it (lab, 2026-12-01); one that unloaded the zone holds none (unloadedOn).
            # A controller that never hosted the zone holds none either.
            if ($null -eq $w.zones[$a[0]][$s]) { $w.zones[$a[0]][$s] = @{ Type = 'None'; Ds = $false; Update = 'None'; Masters = $null; Registry = @{ Masters = $null } } }
            $z = $w.zones[$a[0]][$s]
            # A zone the server lacks fails with WIN32 9601 (lab, 2026-12-03).
            # The conversion keeps the masters in memory alone, where Get-DnsServerZone shows
            # them; Add and Set write them into the registry too, unless it drops them
            # (mastersLostOn) (lab, 2026-12-07).
            function Get-DnsServerZone { [CmdletBinding()] param([string]$Name) if (-not ($w.unloadedOn -eq $s -and $z.Ds) -and $z.Type -ne 'None') { [pscustomobject]@{ ZoneType = $z.Type; MasterServers = $z.Masters } } else { Write-FakeWin32Error -Cmdlet $PSCmdlet -Code 9601 -Message "Failed to get the zone information for $Name on server $s." -Quiet } }
            function ConvertTo-DnsServerSecondaryZone { param([string]$Name, [string[]]$MasterServers, [string]$ZoneFile, [switch]$Force) [void]$w.calls.Add("$s|convert"); $z.Type = 'Secondary'; $z.Ds = $false; $z.Masters = $MasterServers; $w.directory = @($w.directory | Where-Object { $_ -ne $Name }) }
            function Add-DnsServerSecondaryZone { param([string]$Name, [string[]]$MasterServers, [string]$ZoneFile) [void]$w.calls.Add("$s|add"); $z.Type = 'Secondary'; $z.Ds = $false; $z.Masters = $MasterServers; $z.Registry.Masters = $MasterServers }
            function Set-DnsServerSecondaryZone { [CmdletBinding(SupportsShouldProcess)] param([string]$Name, [string[]]$MasterServers) if ($PSCmdlet.ShouldProcess($Name)) { $z.Masters = $MasterServers; if ($w.mastersLostOn -ne $s) { $z.Registry.Masters = $MasterServers } } }
            function Start-DnsServerZoneTransfer { [CmdletBinding(SupportsShouldProcess)] param([string]$Name, [switch]$FullTransfer) if ($PSCmdlet.ShouldProcess($Name) -and $FullTransfer) { [void]$w.calls.Add("$s|full-transfer") } }
            function dnscmd { $z.Registry.Transfer = 3; $z.Registry.Notify = 0 }
            function Get-ItemProperty { param([string]$Path) [pscustomobject]@{ SecureSecondaries = $z.Registry.Transfer; NotifyLevel = $z.Registry.Notify; MasterServers = $z.Registry.Masters } }
            & $script:TkRemote.ConvertToSecondary $a[0] $a[1] $a[2] $a[3]
        }
        'RegisterDns' { 0 }
        'FreezeZone' {
            $z = $w.zones[$a[0]][$s]
            if ($z.Type -eq 'Missing') { return @{ Type = 'Missing'; Ds = $false; Update = '' } }
            # Windows' conversion names the converting server as the primary server and keeps
            # Tenko's responsible person (lab, 2026-12-01); one that keeps Tenko's names too (soaIgnored).
            if ($z.Type -eq 'Secondary') { $w.copies[$a[0]] = @(Get-FakeLive $a[0]); $z.Type = 'Primary'; $z.Ds = $false; $w.soa[$a[0]] = @($(if ($w.soaIgnored) { "tenko.$domain." } else { "$s.$domain." }), "hostmaster.$domain.") }
            if (-not $z.Ds) { $z.Update = 'None' }
            @{ Type = $z.Type; Ds = $z.Ds; Update = $z.Update }
        }
        'ApplyZoneFix' {
            # A fix-up that leaves every name below the apex as it was (fixIgnored).
            $fixes = @($a[1] | Where-Object { $null -ne $_ -and -not ($w.fixIgnored -and $_.Name -ne '@') })
            # The script's own block against Windows' record cmdlets as the lab measured them: a
            # removal of a name and type the copy lacks fails with WIN32 9714 through
            # -ErrorAction SilentlyContinue, whether the name holds other types or none
            # (2026-12-03). The adds land, and the copy takes the fixes after the block. A write of the start of
            # authority that changes nothing fails with WIN32 9711; one that soaIgnored drops is
            # accepted without an error.
            function Remove-DnsServerResourceRecord {
                [CmdletBinding(SupportsShouldProcess)]
                param([string]$ZoneName, [string]$Name, [string]$RRType, [switch]$Force)
                if ($PSCmdlet.ShouldProcess($Name) -and @($w.copies[$ZoneName] | Where-Object { $_.Name -eq $Name -and $_.Type -eq $RRType }).Count -eq 0) { Write-FakeWin32Error -Cmdlet $PSCmdlet -Code 9714 -Message "Failed to get $Name record in $ZoneName zone on server $s." }
            }
            function Add-DnsServerResourceRecord { }
            function Add-DnsServerResourceRecordA { }
            function Add-DnsServerResourceRecordAAAA { }
            function Add-DnsServerResourceRecordCName { }
            function Add-DnsServerResourceRecordPtr { }
            function Add-DnsServerResourceRecordMX { }
            function Get-DnsServerResourceRecord {
                param([string]$ZoneName, [string]$RRType, [string]$Name)
                $record = [pscustomobject]@{ RecordData = [pscustomobject]@{ PrimaryServer = $script:world.soa[$ZoneName][0]; ResponsiblePerson = $script:world.soa[$ZoneName][1] } }
                $record | Add-Member -MemberType ScriptMethod -Name Clone -Value { [pscustomobject]@{ RecordData = [pscustomobject]@{ PrimaryServer = $this.RecordData.PrimaryServer; ResponsiblePerson = $this.RecordData.ResponsiblePerson } } } -PassThru
            }
            function Set-DnsServerResourceRecord {
                [CmdletBinding(SupportsShouldProcess)]
                param([string]$ZoneName, [object]$OldInputObject, [object]$NewInputObject)
                $names = @([string]$NewInputObject.RecordData.PrimaryServer, [string]$NewInputObject.RecordData.ResponsiblePerson)
                if (($names -join ' ') -eq ($script:world.soa[$ZoneName] -join ' ')) { throw "Failed to update record @ in zone $ZoneName`: ResourceExists, WIN32 9711 (DNS_ERROR_RECORD_ALREADY_EXISTS)" }
                if (-not $PSCmdlet.ShouldProcess($ZoneName)) { return }
                $script:world.soaSet[$ZoneName] = $names -join ' '
                if (-not $script:world.soaIgnored) { $script:world.soa[$ZoneName] = $names }
            }
            & $script:TkRemote.ApplyZoneFix $a[0] $fixes $a[2] $a[3]
            foreach ($fix in $fixes) {
                $w.copies[$a[0]] = @(@($w.copies[$a[0]] | Where-Object { -not ($_.Name -eq $fix.Name -and @($fix.Types) -contains $_.Type) }) + @($fix.Records | ForEach-Object { [pscustomobject]@{ Name = $fix.Name; Type = $_.Type; Data = $_.Data } }))
            }
            # An administrator of the PDC emulator may change a time to live meanwhile (ttlTamper).
            if ($w.ttlTamper) { $w.copies[$a[0]] = @($w.copies[$a[0]] | ForEach-Object { if ($_.Name -eq 'pc1') { [pscustomobject]@{ Name = $_.Name; Type = $_.Type; Data = $_.Data; Ttl = '1' } } else { $_ } }) }
            $w.fixed[$a[0]] = $true
        }
        'RestoreZone' {
            $z = $w.zones[$a[0]][$s]
            if ($w.restoreBreaks -and -not $w.restoreBroken) { $w.restoreBroken = $true; $z.Type = 'Missing'; $z.Ds = $false; throw 'injected failure between the removal and the load' }
            if (-not $a[3]) { throw 'no digest of the export' }
            # The export of phase 2 holds the zone's records as they were before the run.
            $w.copies[$a[0]] = @($w.records[$a[0]]); $z.Type = 'Primary'; $z.Ds = $false
            if (@($w.restoredFromBackup) -notcontains $a[0]) { $w.restoredFromBackup += , $a[0] }
        }
        'IntegrateZone' {
            $z = $w.zones[$a[0]][$s]
            if (-not $z.Ds) { $w.records[$a[0]] = @($w.copies[$a[0]]) }
            $z.Type = 'Primary'; $z.Ds = $true; $z.Update = $a[3]
            $w.integratedScope[$a[0]] = "$($a[1])|$($a[2])"
            if ($w.directory -notcontains $a[0]) { $w.directory += $a[0] }
            @{ Type = 'Primary'; Ds = $true; Update = $(if ($w.leaveOpen) { 'NonsecureAndSecure' } else { $a[3] }) }
        }
        # The directory copy loads with the directory's update setting and a new zone's own lists
        # (lab, 2026-12-02: no transfer, notify the listed servers, none listed).
        # The script's block removes only a secondary copy; a directory copy never converted stays.
        'RemoveSecondary' { $z = $w.zones[$a[0]][$s]; if ($z.Type -ne 'Secondary') { return }; $z.Type = 'Primary'; $z.Ds = $true; $z.Update = $w.zones[$a[0]]['dc1'].Update; $z.Transfer = 'NoTransfer'; $z.Notify = 'NotifyServers'; $z.Secondaries = @(); $z.NotifyServers = @() }
        'SetZoneUpdate' {
            # The script's own block against Windows' zone cmdlets.
            $z = $w.zones[$a[0]][$s]
            if ($w.thawFailsOn -eq $s -and $a[1] -ne 'None') { throw "injected failure of the set back on $s" }
            function Get-DnsServerZone { param([string]$Name) [pscustomobject]@{ ZoneType = $z.Type; DynamicUpdate = $z.Update } }
            function Set-DnsServerPrimaryZone {
                [CmdletBinding(SupportsShouldProcess)]
                param([string]$Name, [string]$DynamicUpdate)
                if (-not $PSCmdlet.ShouldProcess($Name)) { return }
                [void]$w.updates.Add("$s|$Name|$DynamicUpdate")
                $z.Update = $(if ($w.updateHeldOn -eq $s) { 'Secure' } else { $DynamicUpdate })
            }
            & $script:TkRemote.SetZoneUpdate $a[0] $a[1] $a[2]
        }
        'ReadZone' {
            # The apex NS set as the server holds it; a controller other than the PDC emulator adds
            # itself when it loads the directory copy, the converting one never does (lab,
            # 2026-12-01); one that kept Tenko's (nsStaleOn); one whose read of it fails (nsUnreadOn).
            $z = $w.zones[$a[0]][$s]
            $held = $(if ($z.Type -eq 'Secondary') { Get-FakeLive $a[0] } elseif (-not $z.Ds) { @($w.copies[$a[0]]) } else { @($w.records[$a[0]]) })
            $ns = @($held | Where-Object { $_.Name -eq '@' -and $_.Type -eq 'NS' } | ForEach-Object { $_.Data })
            if ($z.Ds -and $s -ne 'dc1' -and $ns -notcontains "$s.$domain") { $ns += "$s.$domain" }
            if ($w.nsStaleOn -eq $s) { $ns += "tenko.$domain" }
            @{ Type = $z.Type; Ds = $z.Ds; Update = $z.Update; Ns = $ns; NsError = $(if ($w.nsUnreadOn -eq $s) { 'injected: the RPC server is unavailable' } else { '' }); Masters = @($z.Registry.Masters | Where-Object { $_ }).Count }
        }
        'ReadLeases' { Assert-FakeServiceRunning $s; if ($a[0] -eq '192.0.2.0') { @{ Ip = '192.0.2.101'; Client = '00-00-5e-00-53-11' }; $w.leases } }
        'StopDhcp' {
            # A service that does not stop (stopFailsOn) is read back as running.
            if ($w.stopFailsOn -eq $s) { return @{ Status = 'Running'; Start = 'Automatic'; Listening = 1 } }
            $w.services[$s].Status = 'Stopped'; $w.services[$s].Serving = $false; $w.services[$s].Start = 'Disabled'; @{ Status = 'Stopped'; Start = 'Disabled'; Listening = 0 }
        }
        'StartDhcp' {
            $service = $w.services[$s]
            $service.Start = $a[0]
            if ($a[1] -and ($w.restartFails -or $w.restartFailsOn -eq $s)) { $service.Status = 'Stopped'; $service.Serving = $false; return @{ Status = 'Stopped'; Start = $a[0]; Authorized = $false } }
            $service.Status = 'Running'
            # A server reads its authorization when its service starts.
            $service.Serving = ($w.authorized -contains $s)
            [void]$w.calls.Add("$s|serving=$($service.Serving)")
            @{ Status = 'Running'; Start = $a[0]; Authorized = $service.Serving }
        }
        'SetAuthorization' {
            $dc = Get-FakeShort $a[0]
            $w.staleList = @($w.authorized)
            if ($a[2]) { if ($w.authorized -notcontains $dc) { [void]$w.authorized.Add($dc) } } else { $w.authorized.Remove($dc) }
        }
        'ReadAuthorization' {
            # A replica that has not caught up yet answers the list before the last change.
            $list = $w.authorized
            if ($w.staleReads -gt 0) { $w.staleReads--; $list = $w.staleList }
            foreach ($dc in $list) { "i192.0.2.$(if ($dc -eq 'dc1') { 11 } else { 12 })`$rc$dc.$domain`$f0x00000000`$s$dc.$domain`$" }
        }
        'WriteLeases' {
            Assert-FakeServiceRunning $s
            foreach ($lease in $a[1]) { [void]$w.written.Add("$s|$($lease.Ip)|$($lease.Client)|$($lease.Seconds)") }
            @('192.0.2.101') + @($a[1] | ForEach-Object { $_.Ip })
        }
        'RemoveZoneObject' { }
        'ReadBinding' { foreach ($entry in @($w.bindings[$s])) { @{} + $entry } }
        'ReadRebootPending' { @{ Servicing = ($w.rebootPending -eq $s); Update = $false; Rename = $false } }
        'WriteRestoreValues' {
            $w.restoreFiles["$s|$($a[0])"] = $a[1]
            $(if ($w.restoreTamper -eq $s) { $a[1] + ' ' } else { $a[1] })
        }
        default { throw "the fake has no block $Name" }
    }
}

function ConvertTo-FakeRrSet {
    # A record of the world as Tenko lists its RRset: the owner absolute, the record typed.
    param([string]$Zone, [object]$Record)
    # A TXT record Windows holds as octets (Wire) has Tenko's strings decoded from them.
    if ($Record.PSObject.Properties['Wire']) { $Record = [pscustomobject]@{ Name = $Record.Name; Type = $Record.Type; Data = @($Record.Wire | ForEach-Object { ConvertFrom-FakeWire $_ }) } }
    $part = ([string]$Record.Data).Split(' ')
    $typed = switch ($Record.Type) {
        'A' { [ordered]@{ type = 'A'; address = $Record.Data } }
        'AAAA' { [ordered]@{ type = 'AAAA'; address = $Record.Data } }
        'PTR' { [ordered]@{ type = 'PTR'; target = "$($Record.Data)." } }
        'NS' { [ordered]@{ type = 'NS'; host = "$($Record.Data)." } }
        'SRV' { [ordered]@{ type = 'SRV'; priority = [int]$part[0]; weight = [int]$part[1]; port = [int]$part[2]; target = "$($part[3])." } }
        'TXT' { [ordered]@{ type = 'TXT'; strings = @($Record.Data) } }
        'DHCID' { [ordered]@{ type = 'unknown'; rtype = 'TYPE49'; data = (([Convert]::FromBase64String($Record.Data) | ForEach-Object { $_.ToString('x2') }) -join '') } }
    }
    $type = $(if ($Record.Type -eq 'DHCID') { 'TYPE49' } else { $Record.Type })
    return [ordered]@{ scope = 'default'; name = "$(if ($Record.Name -eq '@') { $Zone } else { "$($Record.Name).$Zone" })."; type = $type; ttl = 3600; records = @($typed) }
}

function Get-FakeTransferSerial {
    # A PDC emulator whose transfer list does not name Tenko refuses its transfer: the copy stays behind.
    param([string]$Zone)
    $w = $script:world
    if ($w.transferLags -or @($w.zones[$Zone].dc1.Secondaries) -notcontains '192.0.2.53') { return 6 }
    return $(if ($w.serialMoves) { 8 } else { 7 })
}

function Get-FakeCompare {
    # Tenko's compare of a zone in the shape of the shared fixture, the one file the route's
    # tests write (crates/tenko-api/src/routes/dns/transfer.rs): each controller's entry is the
    # fixture's of the state its queue names. A controller without the zone refuses, as RCODE 5
    # and 9 both do. Package R1b's rule: a name server at the apex outside the plan differs while
    # Tenko's copy is a secondary, and is left out once Tenko holds the zone as primary.
    param([object]$Zone)
    $w = $script:world
    if ($w.compareBusy -gt 0) { $w.compareBusy--; return [ordered]@{ status = 429; code = 'dns.zone.compare.busy' } }
    $fixture = ConvertFrom-TkJson -Chars ([System.IO.File]::ReadAllText((Join-Path (Join-Path $PSScriptRoot 'fixtures') 'zone-compare-report.json'))).ToCharArray()
    $serial = $(if ($Zone.kind -eq 'primary') { 9 + [int]$w.tenkoWrites } else { Get-FakeTransferSerial $Zone.name })
    if ($w.compareLags -gt 0) { $w.compareLags--; $serial-- }
    $foreign = @($w.records[$Zone.name] | Where-Object { $_.Name -eq '@' -and $_.Type -eq 'NS' -and @("dc1.$($script:FakeDomain)", "dc2.$($script:FakeDomain)") -notcontains $_.Data })
    $controllers = foreach ($dc in 'dc1', 'dc2') {
        $key = "$($Zone.name)|$dc"
        $queue = @($w.compare[$key])
        $item = $(if ($w.compare.ContainsKey($key)) { $queue[0] } elseif ($null -eq $w.zones[$Zone.name][$dc]) { 'refused' } elseif ($foreign.Count -gt 0 -and $Zone.kind -ne 'primary') { @{ state = 'differs'; only_controller = $foreign.Count; only_tenko = 0; differences = @($foreign | ForEach-Object { [ordered]@{ name = "$($Zone.name)."; type = 'NS'; side = 'controller'; ttl = 3600; data = "$($_.Data)." } }) } } else { 'equal' })
        if ($queue.Count -gt 1) { $w.compare[$key] = @($queue | Select-Object -Skip 1) }
        # A report that names no result for the controller ('omitted').
        if ($item -eq 'omitted') { continue }
        $fields = $(if ($item -is [hashtable]) { $item } else { @{ state = $item } })
        $entry = [ordered]@{}
        $from = @($fixture.controllers | Where-Object { $_.state -eq $fields.state })[0]
        foreach ($field in $from.Keys) { $entry[$field] = $from[$field] }
        # A controller that answered holds Tenko's serial, unless the queue names another.
        $entry.name = "$dc.$($script:FakeDomain)"; $entry.address = $(if ($dc -eq 'dc1') { '192.0.2.11' } else { '192.0.2.12' }); if ($null -ne $entry.serial) { $entry.serial = $serial }
        foreach ($field in $fields.Keys) { $entry[$field] = $fields[$field] }
        $entry
    }
    $report = [ordered]@{ zone = $Zone.id; serial = $serial; revision = $fixture.revision; equal = @($controllers | Where-Object { $_.state -ne 'equal' }).Count -eq 0; controllers = @($controllers) }
    # A report without its list of controllers (compareNoList).
    if ($w.compareNoList) { $report.Remove('controllers') }
    return $report
}

function Invoke-FakeTenko {
    param([string]$Method, [string]$Path, [object]$Body, [int]$TimeoutMs)
    $w = $script:world
    if (-not $TimeoutMs) { $TimeoutMs = $script:TkHttpTimeoutMs }
    [void]$w.tenkoCalls.Add("$Method $Path")
    if ($Path -like '/migrate/mirrors*' -and -not $w.atMirror) { $w.atMirror = "$($w.calls.Count)/$($w.answers.Count)" }
    if ($w.failRoute -and "$Method $Path" -match $w.failRoute -and -not $w.tenkoFailed -and $w.failSkip-- -le 0) { $w.tenkoFailed = $true; throw "Tenko refused $Method $Path with 503 injected" }
    $route = "$Method $($Path -replace '\?.*$', '')"
    $query = $(if ($Path -match '\?(.*)$') { $Matches[1] } else { '' })
    switch -Regex ($route) {
        '^POST /migrate/mirrors$' {
            $id = [guid]::NewGuid().ToString()
            $w.mirrors[$id] = [ordered]@{ id = $id; name = $Body.name; last_sequence = $(if (-not $w.noPush) { 1 }) }
            $w.runMirrors[$Body.name] = [ordered]@{ server = $Body.name; mirror = $id }
            [void]$w.calls.Add('tenko|mirror')
            if ($w.loseCreate) { $w.loseCreate = $false; throw 'the connection to Tenko failed: injected after the create' }
            return [ordered]@{ mirror = [ordered]@{ id = $(if ($w.badMirror) { 'not-an-id' } else { $id }); token = 'token-record-id' }; token = (ConvertTo-FakeSecure $(if ($w.badToken) { 'oops' } else { 'tnkc_' + ('a' * 40) })); ca_fingerprint = $w.fingerprint }
        }
        '^DELETE /migrate/mirrors/(.+)$' { $w.mirrors.Remove($Matches[1]); return $null }
        '^PATCH /migrate/mirrors/([^/]+)$' {
            # Set on both mirrors at once, as Tenko does.
            $w.mirrors[$Matches[1]].partner = $Body.partner
            $w.mirrors[$Body.partner].partner = $Matches[1]
            $w.pairBody = [System.Text.Encoding]::UTF8.GetString((ConvertTo-TkJsonByte $Body))
            [void]$w.calls.Add('tenko|pair'); return [ordered]@{}
        }
        '^GET /migrate/mirrors/[^/]+/snapshot$' {
            $exporter = Join-Path (Join-Path (Join-Path (Join-Path $PSScriptRoot '..') '..') 'mirror') 'Tenko-DhcpMirror.ps1'
            $id = $Path.Split('/')[3]
            return [ordered]@{ mirror = $id; sequence = 1; hash = $(if ($w.snapshotDiffers) { '0' * 64 } else { Get-FakeSnapshotHash $id }); received = '2026-11-21T09:59:00Z'; envelope = (Get-TkMappedSnapshot -Raw $w.raw -Server ($w.mirrors[$id].name) -ExporterPath $exporter) }
        }
        '^GET /migrate/mirrors/([^/]+)$' {
            $partner = Get-TkField $w.mirrors[$Matches[1]] 'partner'
            return [ordered]@{ last_sequence = (Get-TkField $w.mirrors[$Matches[1]] 'last_sequence'); partner = $(if ($w.partnerDiffers) { [guid]::NewGuid().ToString() } else { $partner }) }
        }
        '^POST /migrate/mirrors/[^/]+/scopes/[^/]+/prepare$' {
            [void]$w.calls.Add('tenko|prepare')
            return [ordered]@{ prefix = $(if ($w.badPrefix) { '../x' } else { [guid]::NewGuid().ToString() }) }
        }
        '^DELETE /migrate/runs/[^/]+/scopes/[^/]+$' { [void]$w.calls.Add('tenko|unprepare'); return $null }
        # Tenko lists every zone of the run; a zone keeps the body that created it.
        # A page of at most limit zones (100 without one) and at most zonePage, the cursor its start.
        '^GET /dns/zones$' {
            $at = $(if ($query -match 'cursor=(\d+)') { [int]$Matches[1] } else { 0 })
            $size = [math]::Min($(if ($query -match 'limit=(\d+)') { [int]$Matches[1] } else { 100 }), $w.zonePage)
            $page = [ordered]@{ items = @(@($w.tzones.Values) | Select-Object -Skip $at -First $size) }
            if ($at + $size -lt $w.tzones.Count) { $page.next_cursor = [string]($at + $size) }
            return $page
        }
        '^POST /dns/zones$' { $id = [guid]::NewGuid().ToString(); $w.tzones[$id] = [ordered]@{ id = $id; name = $Body.name; kind = 'secondary'; served = $false; body = [System.Text.Encoding]::UTF8.GetString((ConvertTo-TkJsonByte $Body)) }; return $w.tzones[$id] }
        # Tenko's copy as typed RRsets, one a page (the cursor its index), with its SOA.
        '^GET /dns/zones/[^/]+/records$' {
            $zone = $w.tzones[$Path.Split('/')[3]].name
            $held = @($w.records[$zone] | ForEach-Object { $key = "$($_.Name)|$($_.Type)"; if ($w.tenkoData.ContainsKey($key)) { [pscustomobject]@{ Name = $_.Name; Type = $_.Type; Data = $w.tenkoData[$key] } } else { $_ } })
            $sets = @(@([pscustomobject]@{ Name = '@'; Type = 'SOA'; Data = '' }) + $held | ForEach-Object { ConvertTo-FakeRrSet $zone $_ })
            if ($w.tenkoRecordsDiffer -and $zone -eq $script:FakeDomain) { $sets += ConvertTo-FakeRrSet $zone ([pscustomobject]@{ Name = 'rogue'; Type = 'A'; Data = '203.0.113.9' }) }
            $at = $(if ($query -match 'cursor=(\d+)') { [int]$Matches[1] } else { 0 })
            $page = [ordered]@{ items = @($sets | Select-Object -Skip $at -First 1) }
            if ($at + 1 -lt $sets.Count -or $w.cursorForm -eq 'endless') { $page.next_cursor = $(switch ($w.cursorForm) { 'malformed' { "$($at + 1)`n" } 'repeated' { '1' } default { [string]($at + 1) } }) }
            return $page
        }
        # A PDC emulator whose transfer list does not name Tenko refuses its transfer: the copy stays behind.
        '^GET /dns/zones/[^/]+/transfer$' { return [ordered]@{ serial = (Get-FakeTransferSerial $w.tzones[$Path.Split('/')[3]].name); running = $false } }
        # A zone's flip, which answers Tenko's serial; the run's flip to primary refuses a
        # person's transfer settings, as Tenko does.
        '^POST /dns/zones/([^/]+)/flip$' {
            if ($w.transferChanged -and $Body.to -eq 'primary') { throw "Tenko refused $Method $Path with 409 migrate.run.transfer: a person changed the transfer settings of this zone" }
            $w.tzones[$Matches[1]].kind = $Body.to
            if ($Body.to -eq 'primary') { $w.tenkoNs[$w.tzones[$Matches[1]].name] = @($Body.ns) }
            return [ordered]@{ serial = 9 }
        }
        '^POST /dns/zones/([^/]+)/compare$' {
            # A compare that runs compareTakes seconds: a read limit below that gets no answer,
            # as Invoke-TkHttp reports it.
            if ($w.compareTakes * 1000 -gt $TimeoutMs) { $late = [System.Exception]::new("Tenko's answer took longer than $($TimeoutMs / 1000) s"); $late.Data['tk.timeout'] = $true; throw $late }
            $w.slept += $w.compareTakes
            return (Get-FakeCompare $w.tzones[$Matches[1]])
        }
        '^DELETE /dns/zones/(.+)$' { $w.tzones.Remove($Matches[1]); return $null }
        # The script reads a zone from the list and never changes one: no GET or PATCH of a zone.
        '^POST /dns/' { return [ordered]@{} }
        '^GET /migrate/runs/[^/]+/skipped$' {
            # Pages of the window's skipped items as the route writes them (next_cursor null on
            # the last page; a refused cursor 400 sys.invalid_cursor without params), the cursor
            # 'c' and the index it starts at.
            if ($query -match 'cursor=' -and $w.cursorRefusals -gt 0) { $w.cursorRefusals--; Invoke-FakeRefusal -Method $Method -Path $Path -Status 400 -Code 'sys.invalid_cursor' }
            $code = $(if ($query -match 'code=([^&]+)') { [uri]::UnescapeDataString($Matches[1]) } else { '' })
            $at = $(if ($query -match 'cursor=c(\d+)') { [int]$Matches[1] } else { 0 })
            $items = @($w.skippedItems | Where-Object { -not $code -or $_.code -eq $code })
            $page = [ordered]@{ items = @($items | Select-Object -Skip $at -First $w.skippedPage); next_cursor = $null; unknown = @($w.skippedItems | Where-Object { $null -eq $_.code }).Count }
            if ($at + $w.skippedPage -lt $items.Count) { $page.next_cursor = "c$($at + $w.skippedPage)" }
            [void]$w.calls.Add('tenko|skipped')
            return $page
        }
        '^POST /migrate/runs/[^/]+/takeover$' {
            # The window's start: one job per plan scope, made once; the answers of startPlan in turn.
            $plan = $(if ($w.startPlan.Count -gt 0) { [string]$w.startPlan[0] } else { 'ok' })
            if ($w.startPlan.Count -gt 0) { $w.startPlan.RemoveAt(0) }
            [void]$w.calls.Add("tenko|start=$plan")
            if ($plan -match '^(\d{3}) (\S+)(?: (\S+))?$') { Invoke-FakeRefusal -Method $Method -Path $Path -Status ([int]$Matches[1]) -Code $Matches[2] -Params $(if ($Matches[3]) { [ordered]@{ reason = $Matches[3] } }) }
            if ($plan -eq 'down') { throw 'the connection to Tenko failed: injected' }
            if ($w.wjobs.Count -eq 0) {
                foreach ($cidr in @('192.0.2.0/24') + @($(if ($w.twoScopes) { '198.51.100.0/24' }))) {
                    $id = [guid]::NewGuid().ToString()
                    [void]$w.startIds.Add($id)
                    $entry = [ordered]@{ scope = $cidr; job = $id; state = 'waiting'; step = 3; cancel_requested = $false; error_code = $null; deadline = '2026-11-21T10:30:00Z'; row_state = $null; counts = $null; scope_enabled = $false }
                    foreach ($key in $w.jobFields.Keys) { $entry[$key] = $w.jobFields[$key] }
                    [void]$w.wjobs.Add($entry)
                }
            }
            if ($plan -eq 'lost') { throw 'the connection to Tenko failed: injected after the start' }
            # The answer names the jobs as made, whatever jobFields later shows in the run view.
            $jobs = @(for ($i = 0; $i -lt $w.wjobs.Count; $i++) { [ordered]@{ scope = $w.wjobs[$i].scope; job = $w.startIds[$i] } })
            if ($plan -eq 'missing') { $jobs = @($jobs | Select-Object -Skip 1) }
            if ($plan -eq 'twice') { $jobs = @($jobs) + @($jobs[0]) }
            if ($plan -eq 'badjob') { $jobs[0] = [ordered]@{ scope = $jobs[0].scope; job = 'not-a-job' } }
            return [ordered]@{ jobs = $jobs }
        }
        '^GET /migrate/runs/' {
            # A person starts the window on the run page while the script waits at the review:
            # it shows from the review's first read on.
            if ($null -eq $w.window -and (Get-PSCallStack).FunctionName -contains 'Confirm-TkWindow') { $w.window = Get-FakeWindow }
            return (Get-FakeRunView)
        }
        '^POST /jobs/([^/]+)/cancel$' {
            # A canceled job ends at once (rolled back); a final one refuses; another run's, none.
            $entry = @($w.wjobs | Where-Object { $_.job -eq $Matches[1] })[0]
            [void]$w.calls.Add('tenko|cancel')
            if ($null -eq $entry) { Invoke-FakeRefusal -Method $Method -Path $Path -Status 404 -Code 'jobs.not_found' }
            if (@('succeeded', 'failed', 'rolled_back', 'canceled') -contains $entry.state) { Invoke-FakeRefusal -Method $Method -Path $Path -Status 409 -Code 'jobs.invalid_transition' }
            if (-not $w.cancelIgnored) { $entry.cancel_requested = $true; $entry.state = 'canceled'; $entry.step = $null }
            return [ordered]@{ id = $entry.job; state = $entry.state }
        }
        '^PUT /migrate/runs/' { return [ordered]@{} }
        default { throw "the fake Tenko has no route $route" }
    }
}

function Install-FakeWorld {
    # Mocks every seam; call inside a BeforeEach or an It.
    param([string]$Installer = $script:ContractInstaller)
    $script:world = Get-FakeWorld
    $script:world.restoredFromBackup = @()
    $script:world.batch.work = (New-Item -ItemType Directory -Path (Join-Path $TestDrive ([guid]::NewGuid().ToString()))).FullName
    $script:lastError = ''
    $script:TkDataRoot = Join-Path $TestDrive ([guid]::NewGuid().ToString())
    [void](New-Item -ItemType Directory -Path $script:TkDataRoot)
    Use-FakePayload -Installer $Installer
    $script:FakeInstallerPath = $Installer
    $script:TkTokens = @{}
    $script:TkMirrorPassword = $null
    $script:TkWindowWatch = $null
    $script:TkOffline = $false
    $script:TkPending = @()
    $script:TkPasswordChangeSec = 600
    $script:TkPushWaitSec = 600
    Mock Assert-TkHost { }
    Mock Get-TkTokenSid { @("$($script:FakeSid)-1105", "$($script:FakeSid)-512", "S-1-5-32-544") }
    # The test drive belongs to the test's own account: the state tree is trusted here, and
    # the guard's own tests read real access lists.
    Mock Get-TkPathSecurity { @{ Owner = 'S-1-5-32-544'; Writers = @('S-1-5-18', 'S-1-5-32-544'); Reparse = $false } }
    Mock Initialize-TkProtectedDirectory { [void](New-Item -ItemType Directory -Path $Path) }
    Mock Start-Sleep { $script:world.slept += $Seconds }
    Mock Get-TkUtcNow { $script:world.epoch.AddSeconds($script:world.slept) }
    Mock Test-WSMan { $true }
    Mock Get-TkPdcName { "dc1.$($script:FakeDomain)" }
    # The admin machine's Name Resolution Policy Table, as Get-DnsClientNrptPolicy -Effective answers it.
    Mock Get-TkNrptRule { @($script:world.nrpt) }
    Mock Get-TkDomainLocator { [ordered]@{ name = $script:world.locator.name; address = $script:world.locator.address } }
    Mock Get-TkHostAddress { @($script:world.addresses[$Name] | ForEach-Object { [System.Net.IPAddress]::Parse($_) }) }
    Mock Find-TkPolicyFinding { @{ Passwords = @($script:world.gpp); DhcpStart = @($script:world.startPolicy) } }
    Mock Invoke-TkRemote { Invoke-FakeRemote -Server $Server -Name $Name -Arguments $Arguments }
    Mock Copy-TkToServer { [void]$script:world.calls.Add("$(Get-FakeShort $Server)|Copy") }
    Mock Copy-TkFromServer { [void]$script:world.calls.Add("$(Get-FakeShort $Server)|CopyBack"); Set-Content -LiteralPath $LocalPath -Value 'backup' }
    Mock Resolve-DnsName { [pscustomobject]@{ Type = 'SRV'; NameTarget = "dc1.$($script:FakeDomain)" } }
    Mock Connect-TkNode {
        $script:TkConn.Host = 'tenko.corp.example.test'; $script:TkConn.Port = 8443; $script:TkConn.Address = [System.Net.IPAddress]::Parse('192.0.2.53')
    }
    Mock Test-TkReachable { -not $script:world.unreachable }
    # The collect: where the Windows log and the queued answers stand, against the first mirror call.
    Mock Request-TkApproval { $script:TkConn.Pinned = ('ab' * 32); $script:world.atCollect = "$($script:world.calls.Count)/$($script:world.answers.Count)"; $script:world.atMirror = ''; '0190d1c2-0000-7000-8000-00000000b001' }
    Mock Test-TkServedRoot { }
    Mock Close-TkSession { }
    Mock Invoke-TkCall {
        if ($script:world.unlisted -notcontains "$Method $($Path -replace '\?.*$', '')") { return Invoke-FakeTenko -Method $Method -Path $Path -Body $Body -TimeoutMs $TimeoutMs }
        return , (& $script:RealTkCall -Method $Method -Path $Path -Body $Body -Expect $Expect -TimeoutMs $TimeoutMs)
    }
    Mock Invoke-TkHttp -ParameterFilter { $script:world.unlisted -contains "$Method $(($Path -replace '^/api/v1', '') -replace '\?.*$', '')" } {
        $problem = [ordered]@{ code = 'auth.delegation.refused'; detail = 'route not listed'; params = [ordered]@{ reason = 'unlisted' } }
        return @{ Status = 403; Json = $problem; Text = ''; Code = $problem.code; Detail = $problem.detail }
    }
    Mock Read-TkAnswer {
        if ($script:world.answers.Count -eq 0) { throw "no answer queued for the prompt: $Prompt" }
        $next = $script:world.answers[0]
        $script:world.answers.RemoveAt(0)
        [void]$script:world.prompts.Add($Prompt)
        return [string]$next
    }
    # The host's choice prompt answers the next queued answer, Abort when it names no choice.
    Mock Read-TkChoice {
        if ($script:world.answers.Count -eq 0) { throw "no answer queued for the choice: $Caption" }
        $next = [string]$script:world.answers[0]
        $script:world.answers.RemoveAt(0)
        $script:world.choices++
        $script:world.lastChoice = $Message
        [void]$script:world.choiceLog.Add([ordered]@{ Caption = $Caption; Message = $Message; Choices = @($Choices); Default = $Default })
        $picked = @($Choices | Where-Object { ($_ -replace '&', '') -eq $next })
        return $(if ($picked.Count -eq 1) { $picked[0] } else { $Choices[$Default] })
    }
}

function Complete-FakeWindow {
    # The DHCP window as its later steps leave it, seeded after a first sitting that stopped
    # before the notice: phase 5 done, both DHCP Server services stopped and disabled, both
    # authorizations removed. The finish reads none of the window's own keys.
    $path = Join-Path (Get-TkStateDir 'corp.example.test') 'state.json'
    $state = ConvertFrom-TkJson -Chars ([System.IO.File]::ReadAllText($path).ToCharArray())
    $state.phases['5'] = 'done'
    $state.steps['5.window'] = [ordered]@{ state = 'done'; at = '2026-11-21T10:20:00Z' }
    $state.values.stopped = @($state.readings.dhcp | ForEach-Object { $_.name })
    [System.IO.File]::WriteAllBytes($path, (ConvertTo-TkJsonByte $state))
    foreach ($dc in 'dc1', 'dc2') { $script:world.services[$dc].Status = 'Stopped'; $script:world.services[$dc].Start = 'Disabled'; $script:world.services[$dc].Serving = $false }
    $script:world.authorized.Clear()
}

function Invoke-FakeRun {
    # One sitting of the script, a new process: nothing held in memory survives the last one.
    param([string[]]$Answers = @(), [switch]$Reverse, [switch]$DryRun)
    $script:world.answers.Clear()
    foreach ($answer in $Answers) { [void]$script:world.answers.Add($answer) }
    $script:TkWindowWatch = $null
    $script:TkTokens = @{}
    $script:TkMirrorPassword = $null
    $script:TkRemoteBases = @{}
    $script:lastError = ''
    try {
        return (Invoke-Takeover -Reverse:$Reverse -DryRun:$DryRun -Directory '')
    } catch {
        $script:lastError = $_.Exception.Message
        if ($_.Exception.Data.Contains('tk.exit')) { return [int]$_.Exception.Data['tk.exit'] }
        return 2
    }
}

# The answers the DHCP window asks: the person to call (name, phone), Continue at what Tenko
# could not adopt, Continue at the page.
$script:WindowAnswers = @('Network on-call', '+1 555 0100', 'Continue', 'Continue')

# The answers of a first sitting: the domain, the DHCP servers' confirmation, the mirror
# host, Tenko's address, the change list's confirmation, the window's confirmation, then the
# DHCP window's.
$script:FirstSitting = @('corp.example.test', 'y', '1', 'tenko.corp.example.test', 'corp.example.test', 'corp.example.test') + $script:WindowAnswers
