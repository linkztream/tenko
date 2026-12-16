# The batch logon right of the exporter's account on the mirror host: the remote block
# SetBatchRight against the secedit fake of Fake.ps1, which writes and reads real UTF-16
# files, so the block's parsing and writing run for real; then the batch-right step of phase 2
# against the fake domain: its place, when it runs again, its undo and the finish.
# Every test ends with no break of secedit's form or of the rule never to write under a
# policy, and with the work folder empty.

BeforeAll {
    . (Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..') -ChildPath 'Tenko-Takeover.ps1')
    . (Join-Path $PSScriptRoot 'Fake.ps1')
    $savedRoot = $script:TkDataRoot
    # A SID no account on any machine has.
    $script:sid = 'S-1-5-21-1111111111-2222222222-3333333333-1105'
    $script:earlier = @('*S-1-5-32-544', '*S-1-5-32-551')
    function Invoke-BatchRight {
        param([bool]$Present = $true, [string]$Sid = $script:sid)
        # A remote session runs the block with this preference, where a failed command goes on.
        $ErrorActionPreference = 'Continue'
        return @(& $script:TkRemote.SetBatchRight $Sid $script:world.batch.work $Present)[-1]
    }
    function Get-FakeConfigure { return @($script:world.batch.calls | Where-Object { $_ -like '/configure *' }) }
    function Read-State { ConvertFrom-TkJson -Chars ([System.IO.File]::ReadAllText((Join-Path (Get-TkStateDir 'corp.example.test') 'state.json')).ToCharArray()) }
    function Get-MirrorSid { return [string]$script:world.accounts[$script:TkMirrorAccount] }
    function Assert-Ascending {
        # Positions in the log of calls, each found and each after the one before it.
        param([int[]]$At)
        $At | Should -Not -Contain -1
        for ($i = 1; $i -lt $At.Count; $i++) { $At[$i] | Should -BeGreaterThan $At[$i - 1] }
    }
}

AfterAll { $script:TkDataRoot = $savedRoot }

Describe 'The batch logon right on the mirror host' {
    BeforeEach {
        Install-FakeWorld
        $b = $script:world.batch
        # Without the block every throw below would come from its absence.
        @($script:TkRemote.Keys) | Should -Contain 'SetBatchRight'
    }

    AfterEach {
        if ($null -ne $b.open) { $b.open.Dispose() }
        @($b.faults) | Should -BeNullOrEmpty
        if (-not $b.lock) { @(Get-ChildItem -LiteralPath $b.work -Force) | Should -BeNullOrEmpty -Because 'the export, config and database files are deleted' }
    }

    It 'replaces the removal block: the table has no RemoveBatchRight, and the block reads no event log or policy result and compiles nothing' {
        @($script:TkRemote.Keys) | Should -Not -Contain 'RemoveBatchRight'
        $script:TkRemote.SetBatchRight.ToString() | Should -Not -Match '(?i)Get-WinEvent|Get-EventLog|wevtutil|RSOP|gpresult|Add-Type'
    }

    It 'leaves an account that holds the right as it is, with no write, where no policy defines it (right named <case>)' -ForEach @(
        @{ case = 'as secedit writes it'; lower = $false }
        @{ case = 'in lower case'; lower = $true }
    ) {
        [void]$b.local.Add("*$script:sid")
        $b.lower = $lower
        (Invoke-BatchRight).Outcome | Should -Be 'held'
        Get-FakeConfigure | Should -BeNullOrEmpty
    }

    It 'grants the right to an account that lacks it, keeping every earlier holder, and proves it on a fresh export (<case>)' -ForEach @(
        @{ case = 'other holders'; holders = @('*S-1-5-32-544', '*S-1-5-32-551'); reorder = $false }
        @{ case = 'no line for the right'; holders = @(); reorder = $false }
        @{ case = 'a fresh export that lists the holders in another order'; holders = @('*S-1-5-32-544', '*S-1-5-32-551'); reorder = $true }
    ) {
        $b.local.Clear()
        foreach ($holder in $holders) { [void]$b.local.Add($holder) }
        $b.reorder = $reorder
        (Invoke-BatchRight).Outcome | Should -Be 'granted'
        @(Get-FakeConfigure).Count | Should -Be 1
        @($b.local | Sort-Object) | Should -Be @(@($holders) + "*$script:sid" | Sort-Object)
        $configure = [array]::IndexOf($b.calls.ToArray(), (Get-FakeConfigure)[0])
        @($b.calls | Select-Object -Skip ($configure + 1) | Where-Object { $_ -like '/export *' -and $_ -notlike '*/mergedpolicy*' }).Count | Should -BeGreaterThan 0 -Because 'a fresh plain export after the write proves it'
        if ($holders.Count -eq 0) {
            @($b.configs[0] -split "`r?`n" | Where-Object { $_.Trim() }) | Should -Be @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]', "SeBatchLogonRight = *$script:sid")
        }
    }

    It 'throws when the fresh export after a <direction> shows that <case>' -ForEach @(
        @{ direction = 'grant'; present = $true; case = 'another right''s line changed'; fault = 'tamper' }
        @{ direction = 'grant'; present = $true; case = 'an earlier holder is gone'; fault = 'drop' }
        @{ direction = 'grant'; present = $true; case = 'the account does not hold the right'; fault = 'ignore' }
        @{ direction = 'removal'; present = $false; case = 'another right''s line changed'; fault = 'tamper' }
        @{ direction = 'removal'; present = $false; case = 'an earlier holder is gone'; fault = 'drop' }
        @{ direction = 'removal'; present = $false; case = 'the SID still holds the right'; fault = 'ignore' }
    ) {
        if (-not $present) { [void]$b.local.Add("*$script:sid") }
        $b[$fault] = $true
        { Invoke-BatchRight -Present $present } | Should -Throw
        @(Get-FakeConfigure).Count | Should -Be 1
    }

    It 'with a policy that names the account and an export that shows it held, writes nothing and succeeds' {
        $b.policy = @('*S-1-5-32-544', "*$script:sid")
        (Invoke-BatchRight).Outcome | Should -Be 'held'
        Get-FakeConfigure | Should -BeNullOrEmpty
    }

    It 'stops with no write while a policy defines the right and <case>' -ForEach @(
        @{ case = 'names no one'; names = $false; holds = $false; stale = $false; empty = $true }
        @{ case = 'does not name the account, which holds the right locally'; names = $false; holds = $true; stale = $false; empty = $false }
        @{ case = 'does not name the account, and the export still shows the local value'; names = $false; holds = $true; stale = $true; empty = $false }
        @{ case = 'names the account, and the export does not show it held yet'; names = $true; holds = $false; stale = $true; empty = $false }
    ) {
        if ($holds) { [void]$b.local.Add("*$script:sid") }
        # Assigned in each branch: a subexpression would turn the empty list into $null.
        if ($empty) { $b.policy = @() } elseif ($names) { $b.policy = @('*S-1-5-32-544', "*$script:sid") } else { $b.policy = @('*S-1-5-32-544') }
        $b.stale = $stale
        { Invoke-BatchRight } | Should -Throw
        @($b.calls | Where-Object { $_ -like '/export *' -and $_ -like '*/mergedpolicy*' }).Count | Should -BeGreaterThan 0 -Because 'the stop follows the merged-policy reading'
        Get-FakeConfigure | Should -BeNullOrEmpty
    }

    It 'removes the right by its SID alone, with no account behind it: <outcome> when <case>' -ForEach @(
        @{ outcome = 'nothing'; case = 'no policy defines the right and the SID holds nothing'; holds = $false; last = $false; policy = $false }
        @{ outcome = 'removed'; case = 'no policy defines the right and the SID holds it beside others'; holds = $true; last = $false; policy = $false }
        @{ outcome = 'removed'; case = 'no policy defines the right and the SID is its last holder'; holds = $true; last = $true; policy = $false }
        @{ outcome = 'policy'; case = 'a policy defines the right'; holds = $true; last = $false; policy = $true }
    ) {
        if ($last) { $b.local.Clear() }
        if ($holds) { [void]$b.local.Add("*$script:sid") }
        if ($policy) { $b.policy = @('*S-1-5-32-544') }
        $before = @($b.local)
        (Invoke-BatchRight -Present $false).Outcome | Should -Be $outcome
        @(Get-FakeConfigure).Count | Should -Be $(if ($outcome -eq 'removed') { 1 } else { 0 })
        if ($outcome -eq 'removed') { @($b.local | Sort-Object) | Should -Be @($before | Where-Object { $_ -ne "*$script:sid" } | Sort-Object) } else { @($b.local) | Should -Be $before }
        if ($last) { @($b.configs[0] -split "`r?`n" | Where-Object { $_.Trim() })[-1].Trim() | Should -Match '^SeBatchLogonRight\s*=$' -Because 'an empty value removes the last holder; the line is never left out' }
    }

    It 'throws when secedit''s <step> exits non-zero, and writes nothing after a failed reading' -ForEach @(
        @{ step = 'plain export'; failOn = 'export'; pattern = '/export *' }
        @{ step = 'merged-policy export'; failOn = 'merged'; pattern = '/export */mergedpolicy*' }
        @{ step = 'configure'; failOn = 'configure'; pattern = '/configure *' }
        @{ step = 'configure, after it applied the config,'; failOn = 'applied'; pattern = '/configure *' }
    ) {
        $b.failOn = $failOn
        # A failed merged-policy export must not read as no policy and lead to a write under one.
        if ($failOn -eq 'merged') { $b.policy = @('*S-1-5-32-544') }
        { Invoke-BatchRight } | Should -Throw
        @($b.calls | Where-Object { $_ -like $pattern }).Count | Should -BeGreaterThan 0 -Because "the $step ran"
        if ($pattern -ne '/configure *') { Get-FakeConfigure | Should -BeNullOrEmpty }
    }

    It 'throws and writes nothing when the merged-policy export under a policy exits 0 and leaves no file' {
        # An export that cannot be read must not read as no policy and lead to a write under one.
        $b.failOn = 'unreadable'
        $b.policy = @('*S-1-5-32-544')
        { Invoke-BatchRight } | Should -Throw
        Get-FakeConfigure | Should -BeNullOrEmpty
    }

    It 'throws when the database file cannot be deleted after the configure, and never configures over a database file that is left' {
        $b.lock = $true
        { Invoke-BatchRight } | Should -Throw
        @(Get-FakeConfigure).Count | Should -Be 1 -Because 'the throw follows the configure'
        # The file stays open: a later write that would reuse it must stop before the configure.
        $b.calls.Clear()
        { Invoke-BatchRight -Sid 'S-1-5-21-1111111111-2222222222-3333333333-1106' } | Should -Throw
        Get-FakeConfigure | Should -BeNullOrEmpty
    }

    It 'keeps the policy stop and its remedy when a work file cannot be removed after it' {
        $b.policy = @('*S-1-5-32-544')
        $b.lock = $true
        $b.open = [System.IO.File]::Open((Join-Path $b.work 'rights.sdb'), 'Create', 'ReadWrite', 'None')
        { Invoke-BatchRight } | Should -Throw -ExpectedMessage '*gpupdate /force*'
    }
}

Describe 'The batch-right step' {
    BeforeEach { Install-FakeWorld }

    AfterEach {
        if ($null -ne $script:world.batch.open) { $script:world.batch.open.Dispose() }
        @($script:world.batch.faults) | Should -BeNullOrEmpty
    }

    It 'runs in phase 2 after mirror-account and mirror-tools and before the exporter, granting the run account''s SID in the work folder' {
        $script:world.rsat = $false
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $steps = @((Read-State).steps.Keys | Where-Object { $_ -like '2.*' })
        $at = [array]::IndexOf($steps, '2.mirror-account')
        $steps[$at..($at + 3)] | Should -Be @('2.mirror-account', '2.mirror-tools', '2.batch-right', '2.exporter')
        $calls = @($script:world.calls)
        Assert-Ascending @($calls.IndexOf('srv1|SetFeature'), $calls.IndexOf('srv1|SetBatchRight'), $calls.IndexOf('srv1|InstallExporter'))
        $run = $script:world.batch.runs[0]
        "$($run.Sid)|$($run.Present)" | Should -Be "$(Get-MirrorSid)|True"
        $run.Work | Should -BeLike '*\takeover\work'
        $script:world.batch.local | Should -Contain "*$(Get-MirrorSid)"
    }

    It 'makes sure of the run account in its own sitting: an account made anew after a stop gets the grant before the exporter installs with it' {
        $script:world.failAt = 'InstallExporter'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $old = Get-MirrorSid
        $script:world.accounts.Remove($script:TkMirrorAccount)
        $script:world.calls.Clear()
        Invoke-FakeRun -Answers (@('c', 'corp.example.test') + $script:WindowAnswers) | Should -Be 3 -Because $script:lastError
        Get-MirrorSid | Should -Not -Be $old
        $script:world.batch.local | Should -Contain "*$(Get-MirrorSid)"
        $calls = @($script:world.calls)
        Assert-Ascending @($calls.IndexOf('dc1|NewAccount'), $calls.IndexOf('srv1|SetBatchRight'), $calls.IndexOf('srv1|InstallExporter'))
    }

    It 'runs again when a later sitting installs the exporter again with new tokens' {
        $script:world.failRoute = 'prepare$'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:world.failAt = 'RemoveExporter'
        Invoke-FakeRun -Reverse | Should -Be 2
        # Someone removed the grant meanwhile; only a new run of the step puts it back.
        $script:world.batch.local.Remove("*$(Get-MirrorSid)")
        $script:world.batch.runs.Clear()
        Invoke-FakeRun -Answers (@('c', 'corp.example.test') + $script:WindowAnswers) | Should -Be 3 -Because $script:lastError
        @($script:world.batch.runs).Count | Should -Be 1
        $script:world.batch.local | Should -Contain "*$(Get-MirrorSid)"
    }

    It 'does not run again in a later sitting once the exporter is installed and no token was minted' {
        $script:world.failRoute = 'prepare$'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:world.batch.runs.Clear()
        Invoke-FakeRun -Answers (@('c', 'corp.example.test') + $script:WindowAnswers) | Should -Be 3 -Because $script:lastError
        @($script:world.batch.runs).Count | Should -Be 0
    }

    It 'stops before any exporter is installed when a policy defines the right without the account, naming the host, the account, the right and the remedy, and writes nothing' {
        $script:world.batch.policy = @('*S-1-5-32-544')
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Not -Be 3
        (Read-State).steps['2.batch-right'].state | Should -Be 'failed'
        $script:world.calls | Should -Not -Contain 'srv1|InstallExporter'
        @($script:world.tasks).Count | Should -Be 0
        Get-FakeConfigure | Should -BeNullOrEmpty
        $message = $script:lastError
        $message | Should -Match 'srv1\.corp\.example\.test'
        $message | Should -Match ([regex]::Escape($script:TkMirrorAccount))
        $message | Should -Match 'Log on as a batch job|SeBatchLogonRight'
        $message | Should -Match 'Group Policy'
        $message | Should -Match '(?i)\badd\b'
        $message | Should -Match 'gpupdate /force'
        $message | Should -Match '(?i)run the script again'
        $message | Should -Match '(?i)once more'
        ($message -replace '(?i)Group Policy', '') | Should -Not -Match '(?i)group' -Because 'group membership is not how the remedy works'
    }

    It 'is undone by -Reverse after the exporter and before mirror-tools and mirror-account, and only the batch-right step removes the right' {
        $script:world.rsat = $false
        $script:world.failRoute = 'prepare$'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $sid = Get-MirrorSid
        $script:world.calls.Clear()
        $script:world.batch.runs.Clear()
        Invoke-FakeRun -Reverse | Should -Be 5 -Because $script:lastError
        $calls = @($script:world.calls)
        Assert-Ascending @([array]::LastIndexOf($calls, 'srv1|RemoveExporter'), $calls.IndexOf('srv1|SetBatchRight'), $calls.IndexOf('srv1|SetFeature'), $calls.IndexOf('dc1|RemoveAccount'))
        @($script:world.batch.runs | ForEach-Object { "$($_.Sid)|$($_.Present)" }) | Should -Be @("$sid|False")
        @($script:world.batch.local) | Should -Be $script:earlier
    }

    It 'undoes the grant with -Reverse as a success when <case>' -ForEach @(
        @{ case = 'the account is gone and only its SID is left'; prep = 'account' }
        @{ case = 'the SID holds nothing any more'; prep = 'released' }
        @{ case = 'a policy defines the right now, with a warning that names the SID'; prep = 'policy' }
    ) {
        $script:world.failRoute = 'prepare$'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $sid = Get-MirrorSid
        switch ($prep) {
            'account' { $script:world.accounts.Remove($script:TkMirrorAccount) }
            'released' { $script:world.batch.local.Remove("*$sid") }
            'policy' { $script:world.batch.policy = @('*S-1-5-32-544') }
        }
        $script:world.batch.calls.Clear()
        $out = @(Invoke-FakeRun -Reverse 3>&1)
        $out[-1] | Should -Be 5 -Because $script:lastError
        $warning = ($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message }) -join ' '
        if ($prep -eq 'policy') {
            Get-FakeConfigure | Should -BeNullOrEmpty
            $warning | Should -Match ([regex]::Escape($sid))
            $warning | Should -Match 'Group Policy'
            $warning | Should -Match 'Log on as a batch job'
            $warning | Should -Match '(?i)local policy'
        } else {
            $script:world.batch.local | Should -Not -Contain "*$sid"
        }
    }

    It 'is removed in the finish after the exporter and before the account' {
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        Complete-FakeWindow
        $sid = Get-MirrorSid
        $script:world.calls.Clear()
        $script:world.batch.runs.Clear()
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 0 -Because $script:lastError
        $calls = @($script:world.calls)
        Assert-Ascending @([array]::LastIndexOf($calls, 'srv1|RemoveExporter'), $calls.IndexOf('srv1|SetBatchRight'), $calls.IndexOf('dc1|RemoveAccount'))
        @($script:world.batch.runs | ForEach-Object { "$($_.Sid)|$($_.Present)" }) | Should -Be @("$sid|False")
        $script:world.batch.local | Should -Not -Contain "*$sid"
    }
}
