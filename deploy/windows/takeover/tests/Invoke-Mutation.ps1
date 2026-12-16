# Proofs that the named tests fail without the line they guard: each mutation is one literal
# change to a copy of deploy/windows/takeover (and the mirror beside it) in a folder under
# the system's temporary folder; the named test file runs against the copy, and at least one
# of the named tests must fail. Not run by CI (each pass costs a Phases suite); run it once
# per review round:
#   pwsh -NoProfile -File deploy/windows/takeover/tests/Invoke-Mutation.ps1
# Exit 0 when every mutation is caught, 1 otherwise. The repository is never changed.
[CmdletBinding()]
param([string[]]$Only = @())

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module Pester -RequiredVersion 5.7.1
# -Only a,b from a command line arrives as one string.
$Only = @($Only | ForEach-Object { $_ -split ',' } | Where-Object { $_ })

$windows = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$script = [System.IO.File]::ReadAllText((Join-Path $windows 'takeover\Tenko-Takeover.ps1'))
$nl = "`r`n"
$apartBody = [regex]::Match($script, "(?s)    if \(\`$Name -match '\(\^\|\\\.\)\(_msdcs\|_tcp.*?\.Count -gt 0\r\n").Value
$apartBefore = "    if (`$Name -match '(^|\.)_msdcs\.' -or `$Name -match '^_msdcs\.' -or `$Name -match '(^|\.)(_kerberos|_kpasswd|_ldap|_gc)\.') { return `$true }$nl    return (`$Controllers -contains `$Name -and ('A', 'AAAA' -contains `$Type))$nl"
$mutations = @(
    @{ Name = 'pin-after-collect'; File = 'Tenko-Takeover.ps1'; Old = @("        `$script:TkConn.Pinned = `$tls.RootSha256$nl"); New = @(''); Tests = 'Http.Tests.ps1'; Filter = @("*The approval's pin*") }
    @{ Name = 'no-rehash-before-dot-source'; File = 'Tenko-Takeover.ps1'; Old = @("    Assert-TkPayloadFile -Name 'Tenko-DhcpMirror.ps1' -Path `$ExporterPath$nl"); New = @(''); Tests = 'Guard.Tests.ps1'; Filter = @('*hashes the written copy again*') }
    @{ Name = 'leases-read-again'; File = 'Tenko-Takeover.ps1'; Old = @("if (-not `$State.Data.values.Contains('leases')) {"); New = @('if ($true) {'); Tests = 'Window.Tests.ps1'; Filter = @('*keeps the lease pairs it read*') }
    @{ Name = 'apart-rule-before'; File = 'Tenko-Takeover.ps1'; Old = @($apartBody); New = @($apartBefore); Tests = 'Guard.Tests.ps1'; Filter = @('*The names listed apart*') }
    @{ Name = 'no-staged-digest-check'; File = 'Tenko-Takeover.ps1'; Old = @("        if ((Get-FileHash -LiteralPath `$target -Algorithm SHA256).Hash -ne `$Digest) { throw `"`$target is not the export of phase 2 (its SHA-256 differs from the copy this run holds)`" }$nl"); New = @(''); Tests = 'Guard.Tests.ps1'; Filter = @('*The restore block*') }
    @{ Name = 'contract-without-ComputerName'; File = 'tests\fixtures\Install-TenkoDhcpMirror.contract.ps1'; Old = @('    [string]$ComputerName,'); New = @(''); Tests = 'Phases.Tests.ps1'; Filter = @('*A whole run*') }
    @{ Name = 'no-read-first'; File = 'Tenko-Takeover.ps1'; Old = @('if ($Authorized -and -not $listed) {', 'elseif (-not $Authorized -and $listed) {'); New = @('if ($Authorized) {', 'else {'); Tests = 'Guard.Tests.ps1'; Filter = @('*The authorization block*') }
    @{ Name = 'nrpt-servers-ignored'; File = 'Tenko-Takeover.ps1'; Old = @('        if ($servers.Count -eq 0) { continue }'); New = @('        continue'); Tests = 'Guard.Tests.ps1'; Filter = @('*The name resolution policy*') }
    @{ Name = 'records-case-blind'; File = 'Tenko-Takeover.ps1'; Old = @('$diff = @(Compare-Object -CaseSensitive -ReferenceObject (Get-TkWindowsRecord'); New = @('$diff = @(Compare-Object -ReferenceObject (Get-TkWindowsRecord'); Tests = 'Phases.Tests.ps1'; Filter = @('*before any change when <case>*') }
    @{ Name = 'txt-strings-joined'; File = 'Tenko-Takeover.ps1'; Old = @('return [System.Text.Encoding]::ASCII.GetString((ConvertTo-TkJsonByte -Value @($Strings)))'); New = @('return (@($Strings) -join '''')'); Tests = 'Phases.Tests.ps1'; Filter = @('*an address in any form*') }
    @{ Name = 'soa-names-not-recorded'; File = 'Tenko-Takeover.ps1'; Old = @('if (-not $soa.Mname -or -not $soa.Rname) {'); New = @('if ($false) {'); Tests = 'Phases.Tests.ps1'; Filter = @('*before any change when <case>*') }
    @{ Name = 'soa-names-not-read-back'; File = 'Tenko-Takeover.ps1'; Old = @('if ($mname -and ([string]$soaNow.Mname -cne $mname'); New = @('if ($false -and ([string]$soaNow.Mname -cne $mname'); Tests = 'Phases.Tests.ps1'; Filter = @('*keeps Tenko''s names after it was set back*') }
    @{ Name = 'address-as-text'; File = 'Tenko-Takeover.ps1'; Old = @('    if ([System.Net.IPAddress]::TryParse($Text, [ref]$address)) { return $address.ToString() }'); New = @(''); Tests = 'Phases.Tests.ps1'; Filter = @('*an address in any form*') }
    @{ Name = 'unread-compared'; File = 'Tenko-Takeover.ps1'; Old = @('        if ($unread) { Exit-TkTakeover 4'); New = @('        if ($false) { Exit-TkTakeover 4'); Tests = 'Phases.Tests.ps1'; Filter = @('*before any change when <case>*') }
    @{ Name = 'cursor-with-newline'; File = 'Tenko-Takeover.ps1'; Old = @('''^[A-Za-z0-9_-]{0,4096}\z'''); New = @('''^[A-Za-z0-9_-]{0,4096}$'''); Tests = 'Phases.Tests.ps1'; Filter = @('*before any change when <case>*') }
    @{ Name = 'cursor-repeated'; File = 'Tenko-Takeover.ps1'; Old = @('''^[A-Za-z0-9_-]{0,4096}\z'' -or ($cursor -and -not $cursors.Add($cursor))'); New = @('''^[A-Za-z0-9_-]{0,4096}\z'''); Tests = 'Phases.Tests.ps1'; Filter = @('*before any change when <case>*') }
    @{ Name = 'serial-read-once'; File = 'Tenko-Takeover.ps1'; Old = @("    for (`$try = 0; `$try -lt 30; `$try++) {$nl        `$serial = [string](Invoke-TkRemote -Server `$pdc -Name ReadSoa -Arguments @(`$Zone) | Select-Object -Last 1).Serial$nl"); New = @("    `$serial = [string](Invoke-TkRemote -Server `$pdc -Name ReadSoa -Arguments @(`$Zone) | Select-Object -Last 1).Serial$nl    for (`$try = 0; `$try -lt 30; `$try++) {$nl"); Tests = 'Phases.Tests.ps1'; Filter = @('*serial anew each round*') }
    @{ Name = 'configuration-after-flip'; File = 'Tenko-Takeover.ps1'; Old = @('Again = { $flip = Get-TkField $State.Data.steps ''4.tenko-flip''; $null -eq $flip -or $flip.state -ne ''done'' }'); New = @('Again = { $true }'); Tests = 'Phases.Tests.ps1'; Filter = @('*resumed after Tenko''s flip*') }
    @{ Name = 'route-finding-ignored'; File = 'Tenko-Takeover.ps1'; Old = @('    if ($found.Count -gt 0) { return $found[0] }'); New = @('    if ($false) { return $found[0] }'); Tests = 'Phases.Tests.ps1'; Filter = @('*at the compare just before the flip*') }
    @{ Name = 'flip-back-serial-unchecked'; File = 'Tenko-Takeover.ps1'; Old = @('$untouched = $kept -and [string](Get-TkField $report ''serial'') -ceq $kept -and'); New = @('$untouched = $kept -and'); Tests = 'Phases.Tests.ps1'; Filter = @('*names both ways out*') }
    @{ Name = 'deletion-passes'; File = 'Tenko-Takeover.ps1'; Old = @('            } elseif ($still) {'); New = @('            } elseif ($false) {'); Tests = 'Phases.Tests.ps1'; Filter = @('*lost a record after the compare*') }
    @{ Name = 'no-result-passes'; File = 'Tenko-Takeover.ps1'; Old = @('$found = @(foreach ($dc in @($hosts | Where-Object { $named -notcontains $_ -and $Skip -notcontains $_ })) {'); New = @('$found = @(foreach ($dc in @()) {'); Tests = 'Phases.Tests.ps1'; Filter = @('*names no result*') }
    @{ Name = 'flip-back-same-ignored'; File = 'Tenko-Takeover.ps1'; Old = @(' -or -not ($untouched -or $same)) {'); New = @(' -or -not ($untouched)) {'); Tests = 'Phases.Tests.ps1'; Filter = @('*every controller holds what it holds*') }
    @{ Name = 'flip-back-onto-secondary'; File = 'Tenko-Takeover.ps1'; Old = @('if (@($now | Where-Object { $_.Type -eq ''Secondary'' }).Count -gt 0 -or -not ('); New = @('if (-not ('); Tests = 'Phases.Tests.ps1'; Filter = @('*a secondary of Tenko already*') }
    @{ Name = 'missing-flip-serial-passes'; File = 'Tenko-Takeover.ps1'; Old = @('$still = -not $kept -or '); New = @('$still = $kept -and '); Tests = 'Phases.Tests.ps1'; Filter = @('*was not recorded*') }
    @{ Name = 'flip-back-forgets-the-flip'; File = 'Tenko-Takeover.ps1'; Old = @('$State.Data.steps[''4.tenko-flip''] = [ordered]@{ state = ''failed''; at'); New = @('$State.Data.steps.Remove(''4.tenko-flip''); $null = [ordered]@{ state = ''failed''; at'); Tests = 'Phases.Tests.ps1'; Filter = @('*reverses truthfully after a sitting that flipped*') }
    @{ Name = 'rule-name-not-named'; File = 'Tenko-Takeover.ps1'; Old = @('catch { Exit-TkTakeover $code "the Name Resolution Policy Table rule for'); New = @('catch { throw }; if ($false) { Exit-TkTakeover $code "the Name Resolution Policy Table rule for'); Tests = 'Guard.Tests.ps1'; Filter = @('*whose name is no DNS name*') }
    @{ Name = 'resolver-order'; File = 'Tenko-Takeover.ps1'; Old = @('$candidates = @(@($all | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork }) + @($all | Where-Object { $_.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork }))'); New = @('$candidates = $all'); Tests = 'Http.Tests.ps1'; Filter = @('*tried IPv4 first*') }
    @{ Name = 'notice-refusal-after-calls'; File = 'Tenko-Takeover.ps1'; Old = @("if (`$Reverse -and `$latest -eq '5' -and (Test-TkWindowNoticed `$data.values)) {"); New = @('if ($false) {'); Tests = 'Window.Tests.ps1'; Filter = @('*passed its notice*') }
    @{ Name = 'w4-default-continue'; File = 'Tenko-Takeover.ps1'; Old = @("if (((Read-TkChoice -Caption 'The DHCP window' -Message `$message -Choices @('&Abort', '&Continue') -Default 0)"); New = @("if (((Read-TkChoice -Caption 'The DHCP window' -Message `$message -Choices @('&Abort', '&Continue') -Default 1)"); Tests = 'Window.Tests.ps1'; Filter = @('*is aborted by default: cancels*') }
    @{ Name = 'predicate-ignores-the-cancel'; File = 'Tenko-Takeover.ps1'; Old = @("return -not ([string](Get-TkField `$Entry 'state') -ceq 'waiting' -and -not (`$cancel -is [bool] -and `$cancel))"); New = @('return $true'); Tests = 'Window.Tests.ps1'; Filter = @('*Tenko silent for one entry*') }
    @{ Name = 'alias-unchecked'; File = 'Tenko-Takeover.ps1'; Old = @('if (@($read | Where-Object { [string]$_.Alias -cnotmatch $script:TkAliasPattern }).Count -gt 0) {'); New = @('if ($false) {'); Tests = 'Window.Tests.ps1'; Filter = @('*cannot carry*') }
    @{ Name = 'scope-twice-accepted'; File = 'Tenko-Takeover.ps1'; Old = @('elseif ($seen.ContainsKey($scope) -or @($seen.Values) -ccontains $id) {'); New = @('elseif ($false) {'); Tests = 'Window.Tests.ps1'; Filter = @('*cancels and stops with 4 when the answer*') }
    @{ Name = 'reason-done-ignored'; File = 'Tenko-Takeover.ps1'; Old = @("-and [string](Get-TkField `$failure.Data['tk.params'] 'reason') -ceq 'done') {"); New = @('-and $false) {'); Tests = 'Window.Tests.ps1'; Filter = @('*revert it first*') }
    @{ Name = 'error-code-ignored'; File = 'Tenko-Takeover.ps1'; Old = @(" -or `$null -ne (Get-TkField `$entry 'error_code')) {"); New = @(') {'); Tests = 'Window.Tests.ps1'; Filter = @('*cancels and stops with 2 on an entry*') }
    @{ Name = 'cursor-refused-once-stops'; File = 'Tenko-Takeover.ps1'; Old = @('            if ($start -ge 2) {'); New = @('            if ($true) {'); Tests = 'Window.Tests.ps1'; Filter = @('*reads the list again from its first page once*') }
    @{ Name = 'end-without-cancel'; File = 'Tenko-Takeover.ps1'; Old = @("                Invoke-TkWindowCancel -State `$State -View `$null$nl                Exit-TkTakeover 3 `"this version stops before the notice"); New = @("                Exit-TkTakeover 3 `"this version stops before the notice"); Tests = 'Window.Tests.ps1'; Filter = @('*starts one job per network once*') }
    @{ Name = 'bindings-rewritten'; File = 'Tenko-Takeover.ps1'; Old = @('if (-not $fixed) {'); New = @('if ($true) {'); Tests = 'Window.Tests.ps1'; Filter = @('*never rewrites the bound interfaces*') }
    @{ Name = 'silent-without-a-list'; File = 'Tenko-Takeover.ps1'; Old = @("if (-not (`$View -is [System.Collections.IDictionary] -and `$View['takeover'] -is [array])) { throw"); New = @('if ($false) { throw'); Tests = 'Window.Tests.ps1'; Filter = @('*does not reverse phase 5 when the run view lists no jobs*') }
    @{ Name = 'silent-without-an-answer'; File = 'Tenko-Takeover.ps1'; Old = @('if ($open.Count -eq 0) { $open = @("any job of the window'); New = @('if ($false) { $open = @("any job of the window'); Tests = 'Window.Tests.ps1'; Filter = @('*does not reverse phase 5 when the run view gets no answer*') }
    @{ Name = 'unanswered-start-proves-nothing-started'; File = 'Tenko-Takeover.ps1'; Old = @("        `$ever = `$true$nl"); New = @(''); Tests = 'Window.Tests.ps1'; Filter = @('*after a start that got no answer*') }
    @{ Name = 'start-view-without-a-list'; File = 'Tenko-Takeover.ps1'; Old = @("if (-not (`$view -is [System.Collections.IDictionary] -and `$view['takeover'] -is [array])) {$nl                Invoke-TkWindowCancel"); New = @("if (`$false) {$nl                Invoke-TkWindowCancel"); Tests = 'Window.Tests.ps1'; Filter = @('*after an unanswered start names no jobs*') }
    @{ Name = 'contact-in-state-unchecked'; File = 'Tenko-Takeover.ps1'; Old = @("if (`$key -eq 'w.contact' -and"); New = @('if ($false -and'); Tests = 'Window.Tests.ps1'; Filter = @('*The state file of the window*') }
    @{ Name = 'alias-with-a-line-end'; File = 'Tenko-Takeover.ps1'; Old = @("{0,63}\z'$nl# The person to call"); New = @("{0,63}`$'$nl# The person to call"); Tests = 'Window.Tests.ps1'; Filter = @('*cannot carry*') }
    @{ Name = 'old-node-not-refused'; File = 'Tenko-Takeover.ps1'; Old = @('{ Assert-TkWindowApi -State $state }'); New = @('{ }'); Tests = 'Phases.Tests.ps1'; Filter = @("*lacks the DHCP window's lists*") }
)

$missed = 0
foreach ($mutation in $mutations | Where-Object { $Only.Count -eq 0 -or $Only -contains $_.Name }) {
    $root = Join-Path ([System.IO.Path]::GetTempPath()) ('tenko-mutation-' + [guid]::NewGuid().ToString())
    try {
        [void](New-Item -ItemType Directory -Path $root)
        Copy-Item -LiteralPath (Join-Path $windows 'takeover') -Destination (Join-Path $root 'takeover') -Recurse
        Copy-Item -LiteralPath (Join-Path $windows 'mirror') -Destination (Join-Path $root 'mirror') -Recurse
        $target = Join-Path (Join-Path $root 'takeover') $mutation.File
        $text = [System.IO.File]::ReadAllText($target)
        $applied = $true
        for ($i = 0; $i -lt $mutation.Old.Count; $i++) {
            if (-not $mutation.Old[$i] -or ([regex]::Matches($text, [regex]::Escape($mutation.Old[$i]))).Count -ne 1) { $applied = $false; break }
            $text = $text.Replace($mutation.Old[$i], $mutation.New[$i])
        }
        if (-not $applied) { Write-Output "$($mutation.Name): NOT APPLIED (the line it changes is not found exactly once)"; $missed++; continue }
        [System.IO.File]::WriteAllText($target, $text)
        $configuration = New-PesterConfiguration
        $configuration.Run.Path = Join-Path (Join-Path $root 'takeover') "tests\$($mutation.Tests)"
        $configuration.Run.PassThru = $true
        $configuration.Output.Verbosity = 'None'
        $configuration.Filter.FullName = $mutation.Filter
        # The script's notes go to the information stream: only the verdicts are printed.
        $result = Invoke-Pester -Configuration $configuration 6>$null
        $ran = @($result.Tests | Where-Object { $_.Result -ne 'NotRun' })
        $failed = @($ran | Where-Object { $_.Result -eq 'Failed' })
        if ($failed.Count -eq 0) { $missed++ }
        Write-Output ("{0}: {1} of {2} failed{3}" -f $mutation.Name, $failed.Count, $ran.Count, $(if ($failed.Count -eq 0) { ' (NOT CAUGHT)' } else { ": $($failed[0].ExpandedPath)" }))
    } finally {
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }
}
exit $(if ($missed -eq 0) { 0 } else { 1 })
