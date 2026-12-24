# The DHCP window up to the notice against the fake domain and the fake node of Fake.ps1 and
# Fake.Window.ps1: the run view's shape before phase 2; the start's checks on each server, the
# start of the jobs and its refusals; the wait for every job at the silence step; the skipped
# list over all its pages and the one question; the restore list on each server and the page
# a person keeps; when Tenko counts as silent after a cancel; the stop of this version before
# the notice; a sitting that dies at each step and is started again; the reverse of the window.
# What a person sees is judged: the exit code, the text, the state file, the page and the
# order of the calls. Windows is never changed by the window in this version.

BeforeAll {
    . (Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..') -ChildPath 'Tenko-Takeover.ps1')
    . (Join-Path $PSScriptRoot 'Fake.ps1')
    . (Join-Path $PSScriptRoot 'Fake.Window.ps1')
    $savedRoot = $script:TkDataRoot
    $script:ScriptFile = Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..') -ChildPath 'Tenko-Takeover.ps1'
    $script:Resume = @('c', 'corp.example.test', 'corp.example.test')
    # The blocks that would change a DHCP server's service, binding, authorization or leases.
    $script:Changing = 'SetBinding', 'StopDhcp', 'StartDhcp', 'SetAuthorization', 'WriteLeases', 'ReadStatistics'

    function Read-State { ConvertFrom-TkJson -Chars ([System.IO.File]::ReadAllText((Join-Path (Get-TkStateDir 'corp.example.test') 'state.json')).ToCharArray()) }

    function Get-StateText { [System.IO.File]::ReadAllText((Join-Path (Get-TkStateDir 'corp.example.test') 'state.json')) }

    function Get-Value {
        # A key of the state file's values, $null when absent.
        param([string]$Key)
        $values = (Read-State).values
        if ($null -ne $values -and $values.Contains($Key)) { return $values[$Key] }
        return $null
    }

    function Get-ValueKey {
        param([string]$Pattern)
        $values = (Read-State).values
        if ($null -eq $values) { return @() }
        return @($values.Keys | Where-Object { $_ -match $Pattern })
    }

    function Get-PageFile { @(Get-ChildItem -LiteralPath (Get-TkStateDir 'corp.example.test') -Filter 'window-*.txt' -ErrorAction SilentlyContinue) }

    function Get-PageLine {
        $file = @(Get-PageFile)
        if ($file.Count -ne 1) { throw "expected one page, found $($file.Count)" }
        $lines = @([System.IO.File]::ReadAllText($file[0].FullName) -split "`r?`n")
        while ($lines.Count -gt 0 -and $lines[-1] -eq '') { $lines = @($lines | Select-Object -SkipLast 1) }
        return $lines
    }

    function Invoke-WindowRun {
        # One sitting; the exit code and everything it said (its output, information and
        # warnings, and the message it ended with).
        param([string[]]$Answers = $script:FirstSitting, [string[]]$Choices = @('go', 'go'), [switch]$Reverse)
        $script:world.win.choiceQueue.Clear()
        foreach ($choice in $Choices) { [void]$script:world.win.choiceQueue.Add($choice) }
        $out = @(Invoke-FakeRun -Answers $Answers -Reverse:$Reverse 6>&1 3>&1)
        # The message it ended with first, so a failed test shows it.
        $text = @($script:lastError) + @($out | Select-Object -SkipLast 1 | ForEach-Object { if ($_ -is [System.Management.Automation.WarningRecord]) { $_.Message } else { [string]$_ } })
        return [pscustomobject]@{ Exit = $out[-1]; Text = ($text -join "`n") }
    }

    function Get-At {
        # The first index of a call in the world's log at or after From, -1 when absent.
        param([string]$Call, [int]$From = 0)
        $calls = @($script:world.calls)
        for ($i = $From; $i -lt $calls.Count; $i++) { if ($calls[$i] -eq $Call) { return $i } }
        return -1
    }

    function Get-JobId { @($script:world.win.jobs.Keys | ForEach-Object { $script:world.win.jobs[$_].job }) }

    function Get-StartCount { @($script:world.calls | Where-Object { $_ -eq 'tenko|start' }).Count }

    function Assert-AllCanceled {
        # Cancel all: a cancel for every job the node started, then a read of the run view.
        @(Get-JobId).Count | Should -BeGreaterThan 0 -Because 'the window started jobs'
        $last = -1
        foreach ($id in Get-JobId) {
            $at = [array]::LastIndexOf(@($script:world.calls), "tenko|cancel $id")
            $at | Should -BeGreaterThan -1 -Because "the job $id is canceled"
            if ($at -gt $last) { $last = $at }
        }
        [array]::LastIndexOf(@($script:world.calls), 'tenko|view') | Should -BeGreaterThan $last -Because 'the run view is read after the cancels'
    }

    function Assert-WindowsUntouched {
        # No block that changes a DHCP server's serving ran in this sitting.
        $names = @($script:world.calls | Where-Object { $_ -notlike 'tenko|*' -and $_ -notlike 'prompt|*' } | ForEach-Object { $_.Split('|')[1] })
        foreach ($name in $script:Changing) { $names | Should -Not -Contain $name }
    }

    function Assert-NoQuietClaim {
        # While a job is open, no text may say that nothing was changed.
        param([string]$Text)
        $Text | Should -Not -Match 'nothing (was |has been )?changed|no change was made'
    }

    function Get-Prompt {
        # The choice prompts shown, by a pattern of their text.
        param([string]$Pattern)
        return @($script:world.win.choiceLog | Where-Object { $_.Message -match $Pattern })
    }

    function Get-Question { @($script:world.win.choiceLog | Where-Object { $_.Message -match 'printer-3f|cause missing' }) }

    function Get-PageQuestion { @($script:world.win.choiceLog | Where-Object { $_.Message -match '(?i)print' -and $_.Message -notmatch 'printer-3f' }) }

    function Write-StateValue {
        # Writes a key into the state file's values as a later version would have.
        param([string]$Key, [string]$Json)
        $path = Join-Path (Get-TkStateDir 'corp.example.test') 'state.json'
        $text = [System.IO.File]::ReadAllText($path)
        $text = $text -replace '"values":\{', ('"values":{"' + $Key + '":' + $Json + ',')
        [System.IO.File]::WriteAllText($path, $text)
    }
}

AfterAll { $script:TkDataRoot = $savedRoot }

Describe 'The node''s run view before phase 2' {
    BeforeEach { Install-FakeWindowWorld }

    It 'a node whose run view <case> stops the first sitting with exit 1 before phase 2 changes anything' -ForEach @(
        @{ case = 'has no takeover list'; setup = { $script:world.win.viewDrop = 'takeover' } }
        @{ case = 'has no skipped counts'; setup = { $script:world.win.viewDrop = 'skipped' } }
        @{ case = 'holds a text where the takeover list stands'; setup = { $script:world.win.viewForm = 'none' } }
        @{ case = 'holds an object where the takeover list stands'; setup = { $script:world.win.viewForm = [ordered]@{ scope = '192.0.2.0/24' } } }
    ) {
        & $setup
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 1 -Because $run.Text
        $script:world.calls | Should -Not -Contain 'tenko|mirror'
        @($script:world.calls | Where-Object { $_ -match '\|(ExportDhcp|Copy|InstallExporter|NewAccount|SetZoneLists)$' }) | Should -BeNullOrEmpty
        @($script:world.tenkoCalls | Where-Object { $_ -match '^(POST|PUT|PATCH|DELETE) ' }) | Should -BeNullOrEmpty
    }

    It 'takes a run view with an empty takeover list and null skipped counts, and no longer reads the takeover list route' {
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        @($script:world.tenkoCalls | Where-Object { $_ -like 'GET /migrate/takeovers*' }) | Should -BeNullOrEmpty
    }
}

Describe 'The start''s checks on each server' {
    BeforeEach { Install-FakeWindowWorld }

    It 'reads every server''s bindings and pending reboot before the jobs start' {
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        $start = Get-At 'tenko|start'
        foreach ($dc in 'dc1', 'dc2') {
            Get-At "$dc|ReadBinding" | Should -BeLessThan $start -Because "$dc's interfaces are read before the start"
            (Get-At "$dc|ReadBinding") | Should -BeGreaterThan -1
            $reboot = @($script:world.calls | Select-Object -First $start | Where-Object { $_ -match "^$dc\|.*Reboot" })
            $reboot.Count | Should -BeGreaterThan 0 -Because "$dc's pending reboot is read before the start"
        }
    }

    It 'refuses an interface alias with <case> with exit 1 before the start, naming the server and asking for a rename' -ForEach @(
        @{ case = 'a single quote'; alias = "LAN'A" }
        @{ case = 'a double quote'; alias = 'LAN"A' }
        @{ case = 'a dollar sign'; alias = 'LAN$(Stop-Service DHCPServer)' }
        @{ case = 'a semicolon'; alias = 'LAN;A' }
        @{ case = 'a backtick'; alias = 'LAN`A' }
        @{ case = 'a pipe'; alias = 'LAN|A' }
        @{ case = 'an angle bracket'; alias = 'LAN<A>' }
        @{ case = 'a line break'; alias = "LAN`nA" }
        @{ case = 'a first character that is not a letter or digit'; alias = '-LAN' }
        @{ case = 'nothing'; alias = '' }
        @{ case = '65 characters'; alias = ('L' * 65) }
    ) {
        $script:world.win.bindings.dc2 = @([ordered]@{ alias = $alias; address = '192.0.2.22'; bound = $true })
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 1 -Because $run.Text
        $run.Text | Should -Match 'dc2'
        $run.Text | Should -Match '(?i)rename'
        Get-StartCount | Should -Be 0
        @(Get-ValueKey '^w\.job\.') | Should -BeNullOrEmpty
        Get-PageFile | Should -BeNullOrEmpty
        Assert-WindowsUntouched
    }

    It 'refuses a bad alias on an interface that is not bound too (the safe reading: every alias read is checked)' {
        $script:world.win.bindings.dc1 = @([ordered]@{ alias = 'LAN-A'; address = '192.0.2.21'; bound = $true }, [ordered]@{ alias = 'Old;NIC'; address = '198.51.100.21'; bound = $false })
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 1 -Because $run.Text
        $run.Text | Should -Match 'dc1'
        Get-StartCount | Should -Be 0
    }

    It 'accepts an alias of the allowed form with spaces, parentheses and a hash, and quotes it whole on the page' {
        $alias = 'Ethernet 2 (LAN) #1.a_b-c'
        $script:world.win.bindings.dc2 = @([ordered]@{ alias = $alias; address = '192.0.2.22'; bound = $true })
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        @(Get-PageLine | Where-Object { $_ -match 'Set-DhcpServerv4Binding' -and $_.Contains("'$alias'") }).Count | Should -Be 1
    }

    It 'refuses a server with no bound interface with exit 1 before the start, naming it' {
        $script:world.win.bindings.dc2 = @([ordered]@{ alias = 'LAN-A'; address = '192.0.2.22'; bound = $false })
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 1 -Because $run.Text
        $run.Text | Should -Match 'dc2'
        Get-StartCount | Should -Be 0
        Assert-WindowsUntouched
    }

    It 'refuses a server with a pending reboot with exit 1 before the start, naming it' {
        $script:world.win.reboot.dc1 = $true
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 1 -Because $run.Text
        $run.Text | Should -Match 'dc1'
        $run.Text | Should -Match '(?i)reboot|restart'
        Get-StartCount | Should -Be 0
    }

    It 'asks for the person to call, keeps it in the state file and does not ask again in the next sitting' {
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        $script:world.win.contactAsks | Should -BeGreaterThan 0
        Get-At 'prompt|contact' | Should -BeLessThan (Get-At 'tenko|start')
        Get-StateText | Should -Match ([regex]::Escape('the network on-call'))
        Get-StateText | Should -Match ([regex]::Escape('555-0100'))
        $script:world.win.contactAsks = 0
        Invoke-WindowRun -Answers $script:Resume | Out-Null
        $script:world.win.contactAsks | Should -Be 0
    }

    It 'refuses an empty contact (Enter) with exit 1 before the start' {
        $script:world.win.contactName = ''
        $script:world.win.contactPhone = ''
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 1 -Because $run.Text
        Get-StartCount | Should -Be 0
    }

    It 'never takes a contact with <case> into the state file or a page, and starts no job' -ForEach @(
        @{ case = 'a command in it'; name = 'ops"; Remove-Item C:\ -Recurse; "'; phone = '555-0100' }
        @{ case = 'a dollar sign'; name = 'the on-call $(whoami)'; phone = '555-0100' }
        @{ case = 'an angle bracket'; name = 'the on-call'; phone = '<555-0100>' }
        @{ case = 'over 64 characters'; name = ('n' * 65); phone = '555-0100' }
    ) {
        $script:world.win.contactName = $name
        $script:world.win.contactPhone = $phone
        $run = Invoke-WindowRun
        $run.Exit | Should -Not -Be 3 -Because $run.Text
        $run.Exit | Should -Not -Be 0
        Get-StartCount | Should -Be 0
        $bad = $(if ($name -ne 'the on-call') { $name } else { $phone })
        Get-StateText | Should -Not -Match ([regex]::Escape($bad))
        Get-PageFile | Should -BeNullOrEmpty
    }
}

Describe 'The start of the jobs' {
    BeforeEach { Install-FakeWindowWorld }

    It 'starts the window once, with no body, records each scope''s job and the window''s start, then starts each server''s exporter' {
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        Get-StartCount | Should -Be 1
        @($script:world.win.startBodies | Where-Object { $null -ne $_ }) | Should -BeNullOrEmpty
        $job = $script:world.win.jobs['192.0.2.0/24'].job
        Get-Value 'w.job.192.0.2.0/24' | Should -Be $job
        (Get-Value 'w.window' | ConvertTo-Json -Depth 5 -Compress) | Should -Match '2026-11-21T10:00:00Z'
        $start = Get-At 'tenko|start'
        foreach ($dc in 'dc1', 'dc2') { Get-At "$dc|StartExporter" $start | Should -BeGreaterThan $start -Because "$dc's exporter is started after the start" }
    }

    It 'takes the start''s answer with status <status>' -ForEach @(@{ status = 202 }, @{ status = 200 }) {
        $script:world.win.startModes = [System.Collections.ArrayList]@("ok$status")
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        Get-Value 'w.job.192.0.2.0/24' | Should -Be $script:world.win.jobs['192.0.2.0/24'].job
    }

    It 'starts again after a session conflict and goes on when the third start is answered' {
        $script:world.win.startModes = [System.Collections.ArrayList]@('conflict', 'conflict', 'ok')
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        Get-StartCount | Should -Be 3
    }

    It 'gives up after the session conflict repeats, at most four starts, with exit 2' {
        # Reading: "the start again, at most three times" is three or four starts; both are accepted.
        $script:world.win.startModes = [System.Collections.ArrayList]@('conflict')
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 2 -Because $run.Text
        Get-StartCount | Should -BeIn @(3, 4)
        Get-Question | Should -BeNullOrEmpty
    }

    It 'reads the run view after a start whose answer is lost, and goes on with the jobs it lists' {
        $script:world.win.startModes = [System.Collections.ArrayList]@('lost', 'ok')
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        Get-StartCount | Should -Be 1
        $script:world.win.created | Should -Be 1
        Get-Value 'w.job.192.0.2.0/24' | Should -Be $script:world.win.jobs['192.0.2.0/24'].job
    }

    It 'stops with exit 1 when no start is answered and the run view lists no job, after at most four starts' {
        $script:world.win.startModes = [System.Collections.ArrayList]@('down')
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 1 -Because $run.Text
        Get-StartCount | Should -BeIn @(3, 4)
        @(Get-ValueKey '^w\.job\.') | Should -BeNullOrEmpty
        $script:world.win.cancels | Should -BeNullOrEmpty
    }

    It 'stops with exit 1 before any job when the node refuses the start with <status> <code> <reason>' -ForEach @(
        @{ status = 409; code = 'migrate.takeover.running'; reason = 'done'; text = 'go back by hand first, as the README''s ''Going back by hand'' says, with the revert as the last step' }
        @{ status = 409; code = 'migrate.takeover.running'; reason = 'job'; text = '' }
        @{ status = 409; code = 'migrate.takeover.running'; reason = 'silencing'; text = '' }
        @{ status = 409; code = 'migrate.takeover.scope_enabled'; reason = ''; text = '' }
        @{ status = 404; code = 'migrate.mirror.scope_not_found'; reason = ''; text = '' }
        @{ status = 404; code = 'dhcp.scope.not_found'; reason = ''; text = '' }
        @{ status = 404; code = 'migrate.run.not_found'; reason = ''; text = '' }
        @{ status = 403; code = 'migrate.run.session_only'; reason = ''; text = '' }
        @{ status = 403; code = 'auth.delegation.refused'; reason = 'unlisted'; text = '' }
        @{ status = 501; code = 'sys.not_implemented'; reason = ''; text = '' }
    ) {
        $script:world.win.startModes = [System.Collections.ArrayList]@("refuse|$status|$code|$reason")
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 1 -Because $run.Text
        if ($text) { $run.Text | Should -Match ([regex]::Escape($text)) }
        @(Get-ValueKey '^w\.job\.') | Should -BeNullOrEmpty
        Get-Question | Should -BeNullOrEmpty
        Assert-WindowsUntouched
    }

    It 'cancels every job the node named and stops with exit 4 when the answer <case>' -ForEach @(
        @{ case = 'misses a plan scope'; mode = 'missingScope'; named = @('192.0.2.0/24') }
        @{ case = 'names a scope twice'; mode = 'twice'; named = @('192.0.2.0/24', '198.51.100.0/24') }
        @{ case = 'names one job for two scopes'; mode = 'sameJob'; named = @('192.0.2.0/24') }
    ) {
        $script:world.twoScopes = $true
        $script:world.win.startModes = [System.Collections.ArrayList]@($mode)
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 4 -Because $run.Text
        foreach ($cidr in $named) { $script:world.calls | Should -Contain "tenko|cancel $($script:world.win.jobs[$cidr].job)" }
        $script:world.win.choiceLog | Should -BeNullOrEmpty
        Assert-NoQuietClaim $run.Text
    }

    It 'stops with exit 4 on a job id not of UUID form, and never puts it into a path' {
        $script:world.win.startModes = [System.Collections.ArrayList]@('badId')
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 4 -Because $run.Text
        @($script:world.tenkoCalls | Where-Object { $_ -match 'not-a-uuid' }) | Should -BeNullOrEmpty
        @(Get-ValueKey '^w\.job\.' | Where-Object { (Get-Value $_) -match 'not-a-uuid' }) | Should -BeNullOrEmpty
    }

    It 'reads job states only from the run view: no job read during the whole sitting' {
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        @($script:world.tenkoCalls | Where-Object { $_ -match '^GET /jobs/' }) | Should -BeNullOrEmpty
        @($script:world.tenkoCalls | Where-Object { $_ -match '/steps/\d+/complete$|^GET /migrate/takeovers|/takeovers/[^/]+/resume$|/scopes/[^/]+/(takeover|revert)$' }) | Should -BeNullOrEmpty
    }
}

Describe 'The wait for every job at the silence step' {
    BeforeEach { Install-FakeWindowWorld }

    It 'asks the question only once every job waits at step 3 without a cancel' {
        $script:world.twoScopes = $true
        $script:world.win.sequence = @(@{ state = 'running'; step = 1 }, @{ state = 'waiting'; step = 2 }, @{ state = 'waiting'; step = 2 }, @{ state = 'waiting'; step = 3 })
        $script:world.win.atWait = @{}
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        $start = Get-At 'tenko|start'
        $prompt = Get-At 'prompt|1'
        @($script:world.calls[$start..$prompt] | Where-Object { $_ -eq 'tenko|view' }).Count | Should -BeGreaterOrEqual 4
        foreach ($cidr in $script:world.win.jobs.Keys) { $script:world.win.meta[$cidr].reads | Should -BeGreaterOrEqual 4 }
    }

    It 'cancels every job and stops with exit 2 when a job <case>, before any question' -ForEach @(
        @{ case = 'shows missing'; fields = @{ state = 'missing' }; drop = $false }
        @{ case = 'is left out of the run view'; fields = $null; drop = $true }
        @{ case = 'has failed'; fields = @{ state = 'failed'; error_code = 'dhcp.scope.changed' }; drop = $false }
        @{ case = 'was canceled by a person'; fields = @{ state = 'canceled'; cancel_requested = $true }; drop = $false }
        @{ case = 'has succeeded'; fields = @{ state = 'succeeded' }; drop = $false }
        @{ case = 'carries an error code while it runs'; fields = @{ state = 'running'; step = 2; error_code = 'migrate.mirror.stale' }; drop = $false }
    ) {
        $script:world.twoScopes = $true
        if ($drop) { $script:world.win.drop['198.51.100.0/24'] = $true }
        else { $script:world.win.sequence = @(@{ state = 'running'; step = 1 }, @{ state = 'running'; step = 2 }, $fields) }
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 2 -Because $run.Text
        $run.Text | Should -Match 'a person replaces the window in Tenko'
        $script:world.win.choiceLog | Should -BeNullOrEmpty
        foreach ($id in Get-JobId) { $script:world.calls | Should -Contain "tenko|cancel $id" }
        Assert-NoQuietClaim $run.Text
        Assert-WindowsUntouched
    }

    It 'never asks while a job shows a state no rule names (<state>), and ends with the jobs canceled and exit 2' -ForEach @(
        @{ state = 'Waiting' }
        @{ state = 'paused' }
        @{ state = $null }
    ) {
        $script:world.win.sequence = @(@{ state = 'running'; step = 1 }, @{ state = $state; step = 3 })
        $script:world.win.deadlineAfter = 30
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 2 -Because $run.Text
        $script:world.win.choiceLog | Should -BeNullOrEmpty
        $script:world.win.restore.Count | Should -Be 0
        $script:world.calls | Should -Contain "tenko|cancel $(Get-JobId)"
    }
}

Describe 'The skipped list and the one question' {
    BeforeEach { Install-FakeWindowWorld }

    It 'reads every page of the names another owner holds, and shows every name and the counts per code in the question' {
        # Names without digits, so a count in the question cannot come from a name.
        $script:world.win.owned = @(0..1199 | ForEach-Object { [ordered]@{ scope = '192.0.2.0/24'; item = 'host-' + [char][int](97 + [math]::Floor($_ / 676)) + [char][int](97 + [math]::Floor($_ / 26) % 26) + [char][int](97 + $_ % 26); code = 'migrate.skip.owned_other' } })
        $script:world.win.owned[0].item = 'printer-3f'
        $script:world.win.pageSize = 500
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        $asked = @(Get-Question)
        $asked.Count | Should -Be 1
        foreach ($item in $script:world.win.owned) { $asked[0].Message.Contains($item.item) | Should -BeTrue -Because "$($item.item) is named in the question" }
        $asked[0].Message | Should -Match '1,?200'
        $asked[0].Message | Should -Match 'unsupported_option'
        $pages = @($script:world.calls | Where-Object { $_ -like 'tenko|skipped *' })
        @($pages | Where-Object { $_ -match 'code=migrate\.skip\.owned_other' -and $_ -match 'limit=1000' }).Count | Should -Be 3
        @($pages | Where-Object { $_ -notmatch 'code=' }).Count | Should -Be 1 -Because 'one first page with no code'
        @($pages | Where-Object { $_ -match 'cursor=p500' }).Count | Should -Be 1
        @($pages | Where-Object { $_ -match 'cursor=p1000' }).Count | Should -Be 1
        Get-At 'prompt|1' | Should -BeGreaterThan ([array]::LastIndexOf(@($script:world.calls), $pages[-1]))
    }

    It 'says "cause missing" when the node gives no counts by code' {
        $script:world.win.byCodeNull = $true
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        @(Get-Question).Count | Should -Be 1
        (Get-Question)[0].Message | Should -Match 'cause missing'
    }

    It 'shows the silence text of order A in the question' {
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        (Get-Question)[0].Message | Should -Match ([regex]::Escape((Get-TkSilenceText -Readings (Read-State).readings)))
    }

    It 'asks even right after the DNS window''s confirmation, with Abort the default, and records the Continue' {
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        $asked = @(Get-Question)
        $asked.Count | Should -Be 1
        ($asked[0].Choices[$asked[0].Default] -replace '&', '') | Should -Be 'Abort'
        (Get-Value 'w.confirmed') | Should -BeTrue
    }

    It 'answered with <case> cancels every job and stops with exit 3, a person replacing the window before the next try' -ForEach @(@{ case = 'Enter'; answer = '' }, @{ case = 'Abort'; answer = 'Abort' }) {
        $script:world.twoScopes = $true
        $run = Invoke-WindowRun -Choices @($answer)
        $run.Exit | Should -Be 3 -Because $run.Text
        $run.Text | Should -Match '(?i)abort'
        $run.Text | Should -Match 'a person replaces the window in Tenko'
        Assert-AllCanceled
        Get-Value 'w.confirmed' | Should -Not -BeTrue
        $script:world.win.restore.Count | Should -Be 0
        Get-PageFile | Should -BeNullOrEmpty
        Assert-NoQuietClaim $run.Text
    }

    It 'reads the list again from its first page once when the node refuses a cursor' {
        $script:world.win.owned = @(1..3 | ForEach-Object { [ordered]@{ scope = '192.0.2.0/24'; item = "host-$_"; code = 'migrate.skip.owned_other' } })
        $script:world.win.pageSize = 2
        $script:world.win.cursorFaults = 1
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        @($script:world.calls | Where-Object { $_ -like 'tenko|skipped *' -and $_ -match 'code=migrate\.skip\.owned_other' -and $_ -notmatch 'cursor=' }).Count | Should -Be 2
        foreach ($n in 1..3) { @(Get-Prompt "host-$n").Count | Should -Be 1 }
    }

    It 'cancels every job and stops with exit 2 when the node refuses a cursor twice' {
        $script:world.win.owned = @(1..3 | ForEach-Object { [ordered]@{ scope = '192.0.2.0/24'; item = "host-$_"; code = 'migrate.skip.owned_other' } })
        $script:world.win.pageSize = 2
        $script:world.win.cursorFaults = 2
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 2 -Because $run.Text
        $script:world.win.choiceLog | Should -BeNullOrEmpty
        Assert-AllCanceled
        Assert-NoQuietClaim $run.Text
    }

    It 'asks for a new approval when the skipped list answers 401, and reads it again' {
        $script:world.win.skippedUnauthorized = 1
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        Should -Invoke Request-TkApproval -Times 2 -Exactly
        @(Get-Question).Count | Should -Be 1
    }
}

Describe 'The restore list and the page' {
    BeforeEach { Install-FakeWindowWorld }

    It 'reads each server''s bindings and leases, writes the restore values on each, writes the page, and only then asks' {
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        $question = Get-At 'prompt|1'
        $pageAsked = Get-At 'prompt|2'
        $pageAsked | Should -BeGreaterThan $question
        foreach ($dc in 'dc1', 'dc2') {
            (Get-At "$dc|ReadBinding" $question) | Should -BeIn ($question..$pageAsked)
            (Get-At "$dc|ReadLeases" $question) | Should -BeIn ($question..$pageAsked)
            (Get-At "$dc|WriteRestoreValues" $question) | Should -BeIn ($question..$pageAsked)
        }
        $pageQuestion = @(Get-PageQuestion)
        $pageQuestion.Count | Should -Be 1
        $pageQuestion[0].Page | Should -BeTrue -Because 'the page is written before the question'
        ($pageQuestion[0].Choices[$pageQuestion[0].Default] -replace '&', '') | Should -Be 'Abort'
    }

    It 'keeps only the bound interfaces, alias and address, per server in the state file and on each server' {
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        $keys = @(Get-ValueKey '^w\.bindings\.')
        $keys.Count | Should -Be 2
        $dc1 = (Get-Value @($keys | Where-Object { $_ -match 'dc1' })[0]) | ConvertTo-Json -Depth 6 -Compress
        $dc1 | Should -Match 'LAN-A'
        $dc1 | Should -Match '192\.0\.2\.21'
        $dc1 | Should -Not -Match 'Backup'
        foreach ($dc in 'dc1', 'dc2') { (@($script:world.win.restore[$dc]) | ConvertTo-Json -Depth 8 -Compress) | Should -Match 'LAN-A' -Because "$dc holds its own restore values" }
        (@($script:world.win.restore.dc1) | ConvertTo-Json -Depth 8 -Compress) | Should -Not -Match 'Backup'
        @((Read-State).values.leases['dc1.corp.example.test|192.0.2.0']).Count | Should -Be 1
    }

    It 'answered with Enter after the page cancels every job and stops with exit 3' {
        $run = Invoke-WindowRun -Choices @('go', '')
        $run.Exit | Should -Be 3 -Because $run.Text
        Assert-AllCanceled
        Assert-NoQuietClaim $run.Text
    }

    It 'cancels every job and stops with exit 2, naming the server, when <case> at the page''s reads' -ForEach @(
        @{ case = 'a server has no bound interface any more'; later = @([ordered]@{ alias = 'LAN-A'; address = '192.0.2.22'; bound = $false }); rename = $false }
        @{ case = 'an alias changed to one with a semicolon'; later = @([ordered]@{ alias = 'LAN;A'; address = '192.0.2.22'; bound = $true }); rename = $true }
        @{ case = 'an alias changed to one with a quote'; later = @([ordered]@{ alias = "LAN'A"; address = '192.0.2.22'; bound = $true }); rename = $true }
    ) {
        $script:world.win.bindingsLater.dc2 = $later
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 2 -Because $run.Text
        $run.Text | Should -Match 'dc2'
        if ($rename) { $run.Text | Should -Match '(?i)rename' }
        Assert-AllCanceled
        @(Get-PageQuestion) | Should -BeNullOrEmpty
        Get-StateText | Should -Not -Match 'LAN[;'']A'
        Assert-NoQuietClaim $run.Text
    }

    It 'fills the page with every value of this run and the script''s own SHA-256' {
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        $runId = @($script:world.tenkoCalls | Where-Object { $_ -match '^POST /migrate/runs/([^/]+)/takeover$' } | ForEach-Object { [void]($_ -match '^POST /migrate/runs/([^/]+)/takeover$'); $Matches[1] })[0]
        (Get-PageFile)[0].Name | Should -Be "window-$runId.txt"
        $lines = @(Get-PageLine)
        $page = $lines -join "`n"
        $page | Should -Match ([regex]::Escape($runId))
        $page | Should -Match '2026-11-21T10:00:00Z|20261121T100000Z'
        $page | Should -Match ([regex]::Escape((Get-FileHash -Algorithm SHA256 -LiteralPath $script:ScriptFile).Hash))
        $page | Should -Match ([regex]::Escape('the network on-call'))
        $page | Should -Match ([regex]::Escape('555-0100'))
        $page | Should -Match "-TakeOver $([regex]::Escape($runId))"
        $network = @($lines | Where-Object { $_.Contains('192.0.2.0/24') })
        $network.Count | Should -BeGreaterThan 0
        ($network -join ' ') | Should -Match '192\.0\.2\.21' -Because 'beside the network stands the address of the interface that serves it'
        ($network -join ' ') | Should -Match '192\.0\.2\.22'
        @($lines | Where-Object { $_ -match 'Add-DhcpServerInDC' -and $_ -match 'dc1\.corp\.example\.test' -and $_ -match '192\.0\.2\.11' }).Count | Should -Be 1 -Because 'B2 authorizes by the server''s own address'
        @($lines | Where-Object { $_ -match 'Add-DhcpServerInDC' -and $_ -match 'dc2\.corp\.example\.test' -and $_ -match '192\.0\.2\.12' }).Count | Should -Be 1
        @($lines | Where-Object { $_ -match 'Set-DhcpServerv4Binding' -and $_.Contains("'LAN-A'") }).Count | Should -Be 2
        $page | Should -Not -CMatch 'Backup' -Because 'the unbound interface is not named'
        $page | Should -Not -Match '<'
    }

    It 'never puts the contact into a command' {
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        $commands = @(Get-PageLine | Where-Object { $_ -match 'Set-DhcpServer|Add-DhcpServerInDC|Start-Service|Set-Service|tenko(\.exe)? dhcp|Tenko-Takeover\.ps1|ss -H|Get-NetUDPEndpoint' })
        $commands.Count | Should -BeGreaterThan 0
        foreach ($line in $commands) { $line | Should -Not -Match 'on-call|555-0100' }
    }

    It 'puts part A before part B, B1''s proof by the port before B2''s first binding, the restart of the DHCP service between the authorizations and the bindings, and the label sentence' {
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        $lines = @(Get-PageLine)
        $a = [array]::IndexOf($lines, @($lines | Where-Object { $_ -match '^A\.' })[0])
        $b = [array]::IndexOf($lines, @($lines | Where-Object { $_ -match '^B\.' })[0])
        $a | Should -BeGreaterThan -1
        $b | Should -BeGreaterThan $a
        $proof = [array]::IndexOf($lines, @($lines | Where-Object { $_ -match "sport = :67|LocalPort 67" })[0])
        $bind = [array]::IndexOf($lines, @($lines | Where-Object { $_ -match 'Set-DhcpServerv4Binding' })[0])
        $proof | Should -BeGreaterThan $b
        $bind | Should -BeGreaterThan $proof
        # Measured: a running server that is authorized again serves nobody until its restart.
        $restart = @(0..($lines.Count - 1) | Where-Object { $lines[$_] -match 'Restart-Service DHCPServer' })
        $restart.Count | Should -Be 1 -Because 'B2 restarts the DHCP service'
        $restart[0] | Should -BeGreaterThan ([array]::IndexOf($lines, @($lines | Where-Object { $_ -match 'Add-DhcpServerInDC -DnsName dc2' })[0]))
        $bind | Should -BeGreaterThan $restart[0]
        (($lines -join ' ') -replace '\s+', ' ') | Should -Match 'ONLY with its network disconnected'
    }

    It 'puts in B1 the restart of the service that a broken-off or an earlier stop needs before the proof by the port, and the power-off when the stop is never proven (<restart>)' -ForEach @(
        @{ restart = 'sudo systemctl restart tenko'; proof = 'sport = :67' }
        @{ restart = 'Restart-Service tenko'; proof = 'LocalPort 67' }
    ) {
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        $page = @(Get-PageLine) -join "`n"
        $again = $page.IndexOf('until it says "already stopped"')
        $again | Should -BeGreaterThan $page.IndexOf('dhcp shutdown')
        # A stop that no answer proves may not be written: the next start then serves beside Windows.
        $never = $page.IndexOf('a stopped service is no proof')
        $never | Should -BeGreaterThan $again
        $page.IndexOf('power the node off') | Should -BeGreaterThan $never
        $page.IndexOf($restart) | Should -BeGreaterThan $page.IndexOf('power the node off')
        $page.IndexOf($proof) | Should -BeGreaterThan $page.IndexOf($restart)
    }

    It 'stays within 45 lines plus one per further network and two per further server, each line at most 90 characters (<case>)' -ForEach @(
        @{ case = 'one network, two servers'; two = $false }
        @{ case = 'two networks, two servers'; two = $true }
    ) {
        $script:world.twoScopes = $two
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        $lines = @(Get-PageLine)
        $networks = $(if ($two) { 2 } else { 1 })
        $lines.Count | Should -BeLessOrEqual (45 + ($networks - 1) + 2 * (2 - 1))
        foreach ($line in $lines) { $line.Length | Should -BeLessOrEqual 90 -Because $line }
        if ($two) { ($lines -join "`n") | Should -Match '198\.51\.100\.0/24' }
    }

    It 'sets a value longer than a line on a line of its own' {
        $alias = 'A' + ('b' * 63)
        $script:world.win.bindings.dc2 = @([ordered]@{ alias = $alias; address = '192.0.2.22'; bound = $true })
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        foreach ($line in @(Get-PageLine | Where-Object { $_.Length -gt 90 })) { $line | Should -Match $alias -Because "only the long value may pass 90 characters: $line" }
    }
}

Describe 'Tenko silent after a cancel' {
    BeforeEach { Install-FakeWindowWorld }

    It 'counts a job as silent after the cancel when it shows <case>: Abort ends with exit 3' -ForEach @(
        @{ case = 'missing'; fields = @{ state = 'missing' } }
        @{ case = 'its scope deleted (scope_enabled null)'; fields = @{ state = 'canceled'; cancel_requested = $true; scope_enabled = $null } }
        @{ case = 'a row silencing with its scope off'; fields = @{ state = 'canceled'; cancel_requested = $true; row_state = 'silencing'; scope_enabled = $false } }
        @{ case = 'a row rolled back'; fields = @{ state = 'canceled'; cancel_requested = $true; row_state = 'rolled_back'; scope_enabled = $false } }
        @{ case = 'a row reverted with its scope off'; fields = @{ state = 'canceled'; cancel_requested = $true; row_state = 'reverted'; scope_enabled = $false } }
        @{ case = 'waiting with its cancel asked'; fields = @{ state = 'waiting'; cancel_requested = $true } }
    ) {
        $script:world.win.afterCancel = @{ '*' = $fields }
        $run = Invoke-WindowRun -Choices @('Abort')
        $run.Exit | Should -Be 3 -Because $run.Text
        Assert-AllCanceled
    }

    It 'does not count a job as silent when it shows <case>: the wait ends after 600 s with exit 2, naming the job, Windows serving' -ForEach @(
        @{ case = 'waiting without a cancel'; fields = @{ state = 'waiting'; cancel_requested = $false } }
        @{ case = 'waiting with no cancel field (the safe reading)'; fields = @{ state = 'waiting'; cancel_requested = $null } }
        @{ case = 'a row done'; fields = @{ state = 'succeeded'; cancel_requested = $true; row_state = 'done' } }
        @{ case = 'a row state no rule names'; fields = @{ state = 'canceled'; cancel_requested = $true; row_state = 'reverting' } }
        @{ case = 'a row state not in snake case'; fields = @{ state = 'canceled'; cancel_requested = $true; row_state = 'Silencing' } }
        @{ case = 'its scope enabled'; fields = @{ state = 'canceled'; cancel_requested = $true; scope_enabled = $true } }
        @{ case = 'a reverted row with its scope on'; fields = @{ state = 'canceled'; cancel_requested = $true; row_state = 'reverted'; scope_enabled = $true } }
    ) {
        $script:world.win.afterCancel = @{ '*' = $fields }
        $run = Invoke-WindowRun -Choices @('Abort')
        $run.Exit | Should -Be 2 -Because $run.Text
        $run.Text | Should -Match ([regex]::Escape(@(Get-JobId)[0]))
        $run.Text | Should -Match 'Windows serves'
        $waited = $script:world.slept - (Get-Question)[0].Slept
        $waited | Should -BeGreaterOrEqual 600
        $waited | Should -BeLessOrEqual 900
        $script:world.win.guardFired | Should -BeFalse
        Assert-NoQuietClaim $run.Text
    }

    It 'takes a cancel the node answers 409 or 404 as no error: the run view decides' {
        $script:world.twoScopes = $true
        $script:world.win.cancelReplyByScope = @{ '192.0.2.0/24' = '409'; '198.51.100.0/24' = '404' }
        $script:world.win.afterCancel = @{ '192.0.2.0/24' = @{ state = 'failed'; error_code = 'dhcp.scope.changed' }; '198.51.100.0/24' = @{ state = 'missing' } }
        $run = Invoke-WindowRun -Choices @('Abort')
        $run.Exit | Should -Be 3 -Because $run.Text
        Assert-AllCanceled
    }
}

Describe 'The stop of this version before the notice' {
    BeforeEach { Install-FakeWindowWorld }

    It 'cancels every job after the page''s Continue and stops with exit 3, sending no notice and changing no DHCP server' {
        $script:world.twoScopes = $true
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        $run.Text | Should -Match 'this version stops before the notice'
        $pageAsked = Get-At 'prompt|2'
        foreach ($id in Get-JobId) { Get-At "tenko|cancel $id" $pageAsked | Should -BeGreaterThan $pageAsked }
        Assert-AllCanceled
        @($script:world.tenkoCalls | Where-Object { $_ -match '/notice$|/silence$' }) | Should -BeNullOrEmpty
        Assert-WindowsUntouched
        foreach ($dc in 'dc1', 'dc2') { "$($script:world.services[$dc].Status)/$($script:world.services[$dc].Start)" | Should -Be 'Running/Automatic' }
        @($script:world.authorized).Count | Should -Be 2
        @(Get-ValueKey '^w\.(noticed|silencing|silenced|committed|stopped|deauthorized)') | Should -BeNullOrEmpty
        Assert-NoQuietClaim $run.Text
    }

    It 'writes none of the old phase-5 keys' {
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        $state = Read-State
        @(Get-ValueKey '^(method|stopped|silenced|deauthorized|completed\.)') | Should -BeNullOrEmpty
        if ($state.Contains('jobs') -and $null -ne $state.jobs) { @($state.jobs.Keys | Where-Object { $_ -like 'takeover.*' }) | Should -BeNullOrEmpty }
    }

    # About four minutes under the fake: the first sitting's phases grow faster than the networks.
    It 'handles three hundred networks: one job each, every network on the page within its bound, every job canceled' -Tag 'Slow' {
        $script:world.win.many = 299
        $script:world.win.owned = @(1..2500 | ForEach-Object { [ordered]@{ scope = '198.18.0.0/24'; item = "h$_"; code = 'migrate.skip.owned_other' } })
        $script:world.win.owned[0].item = 'printer-3f'
        $run = Invoke-WindowRun
        $run.Exit | Should -Be 3 -Because $run.Text
        $script:world.win.jobs.Count | Should -Be 300
        @(Get-ValueKey '^w\.job\.').Count | Should -Be 300
        $lines = @(Get-PageLine)
        $page = $lines -join "`n"
        foreach ($cidr in $script:world.win.jobs.Keys) { $page.Contains($cidr) | Should -BeTrue -Because "$cidr is on the page" }
        $lines.Count | Should -BeLessOrEqual (45 + 299 + 2)
        foreach ($line in $lines) { $line.Length | Should -BeLessOrEqual 90 -Because $line }
        Assert-AllCanceled
        (Get-Question)[0].Message.Contains('h2500') | Should -BeTrue
    }
}

Describe 'A sitting that dies and is started again' {
    BeforeEach { Install-FakeWindowWorld }

    It 'dies between the start and its answer, and the next sitting uses the same jobs, never a second window' {
        $script:world.win.startModes = [System.Collections.ArrayList]@('lost', 'ok')
        $script:world.win.downFrom = 1
        $first = Invoke-WindowRun
        # Reading: the node holds jobs the script could not learn, so the stop is not exit 1.
        $first.Exit | Should -Be 2 -Because $first.Text
        Assert-NoQuietClaim $first.Text
        @(Get-ValueKey '^w\.job\.') | Should -BeNullOrEmpty
        $job = $script:world.win.jobs['192.0.2.0/24'].job
        $script:world.win.down = $false; $script:world.win.downFrom = 0
        $run = Invoke-WindowRun -Answers $script:Resume
        $run.Exit | Should -Be 3 -Because $run.Text
        $script:world.win.created | Should -Be 1
        Get-Value 'w.job.192.0.2.0/24' | Should -Be $job
    }

    It 'dies after the jobs are recorded (an exporter''s start fails), and the next sitting waits for them without a new start' {
        $script:world.win.exporterFailOn = 'dc2'
        $first = Invoke-WindowRun
        $first.Exit | Should -Be 2 -Because $first.Text
        $job = Get-Value 'w.job.192.0.2.0/24'
        $job | Should -Be $script:world.win.jobs['192.0.2.0/24'].job
        $script:world.calls.Clear()
        $run = Invoke-WindowRun -Answers $script:Resume
        $run.Exit | Should -Be 3 -Because $run.Text
        Get-StartCount | Should -Be 0
        Get-Value 'w.job.192.0.2.0/24' | Should -Be $job
        @(Get-Question).Count | Should -Be 1
    }

    It 'dies while it waits for the jobs, and the next sitting waits again without a new start' {
        $script:world.win.sequence = @(@{ state = 'running'; step = 1 })
        $script:world.win.downFrom = 4
        $first = Invoke-WindowRun
        $first.Exit | Should -Be 2 -Because $first.Text
        $job = Get-Value 'w.job.192.0.2.0/24'
        $job | Should -Not -BeNullOrEmpty
        $script:world.win.down = $false; $script:world.win.downFrom = 0
        $script:world.win.sequence = @(@{ state = 'waiting'; step = 3 })
        $script:world.calls.Clear()
        $run = Invoke-WindowRun -Answers $script:Resume
        $run.Exit | Should -Be 3 -Because $run.Text
        Get-StartCount | Should -Be 0
        Get-Value 'w.job.192.0.2.0/24' | Should -Be $job
    }

    It 'dies at the question, and the next sitting asks it again' {
        $first = Invoke-WindowRun -Choices @()
        $first.Exit | Should -Be 2 -Because $first.Text
        Get-Value 'w.confirmed' | Should -Not -BeTrue
        $script:world.win.choiceLog.Clear()
        $run = Invoke-WindowRun -Answers $script:Resume
        $run.Exit | Should -Be 3 -Because $run.Text
        @(Get-Question).Count | Should -Be 1
        Get-StartCount | Should -Be 1
    }

    It 'dies while it writes the restore values, and the next sitting reads again, writes on every server and does not ask the question again' {
        $script:world.failAt = 'WriteRestoreValues'; $script:world.failOn = 'dc2'
        $first = Invoke-WindowRun
        $first.Exit | Should -Be 2 -Because $first.Text
        Get-Value 'w.confirmed' | Should -BeTrue
        $script:world.win.choiceLog.Clear()
        $script:world.calls.Clear()
        $run = Invoke-WindowRun -Answers $script:Resume -Choices @('go')
        $run.Exit | Should -Be 3 -Because $run.Text
        @(Get-Question) | Should -BeNullOrEmpty
        @(Get-PageQuestion).Count | Should -Be 1
        foreach ($dc in 'dc1', 'dc2') {
            $script:world.calls | Should -Contain "$dc|ReadBinding"
            $script:world.calls | Should -Contain "$dc|WriteRestoreValues"
        }
        Get-StartCount | Should -Be 0
    }

    It 'started again after this version''s stop, starts no second window and names the person''s part' {
        $first = Invoke-WindowRun
        $first.Exit | Should -Be 3 -Because $first.Text
        $script:world.calls.Clear()
        $run = Invoke-WindowRun -Answers $script:Resume
        $run.Exit | Should -Be 2 -Because $run.Text
        Get-StartCount | Should -Be 0
        $run.Text | Should -Match 'a person replaces the window in Tenko'
        Assert-WindowsUntouched
    }
}

Describe 'The reverse of the window in this version' {
    BeforeEach { Install-FakeWindowWorld }

    It 'cancels every job, proves Tenko silent, reverses the phase with exit 5 and changes no DHCP server; the earlier phases then go back to the start' {
        $start = @("services $($script:world.services.dc1.Status)/$($script:world.services.dc1.Start) $($script:world.services.dc2.Status)/$($script:world.services.dc2.Start)", "authorized $(@($script:world.authorized | Sort-Object) -join ',')")
        $first = Invoke-WindowRun
        $first.Exit | Should -Be 3 -Because $first.Text
        $script:world.calls.Clear()
        $run = Invoke-WindowRun -Reverse -Answers @()
        $run.Exit | Should -Be 5 -Because $run.Text
        Assert-AllCanceled
        Assert-WindowsUntouched
        foreach ($phase in 4, 3, 2) { (Invoke-WindowRun -Reverse -Answers @()).Exit | Should -Be 5 -Because "phase $phase is reversed ($script:lastError)" }
        @("services $($script:world.services.dc1.Status)/$($script:world.services.dc1.Start) $($script:world.services.dc2.Status)/$($script:world.services.dc2.Start)", "authorized $(@($script:world.authorized | Sort-Object) -join ',')") | Should -Be $start
        @($script:world.mirrors.Keys).Count | Should -Be 0
    }

    It 'does not reverse the phase while a job ignores its cancel: exit 2 after the wait, and the next reverse cancels again' {
        $first = Invoke-WindowRun -Choices @('go', 'go')
        $first.Exit | Should -Be 3 -Because $first.Text
        $id = @(Get-JobId)[0]
        $meta = $script:world.win.meta['192.0.2.0/24']
        $meta.canceled = $false; $meta.applied = $false
        $script:world.win.jobs['192.0.2.0/24'].state = 'waiting'; $script:world.win.jobs['192.0.2.0/24'].cancel_requested = $false
        $script:world.win.afterCancel = @{ '*' = @{ state = 'waiting'; cancel_requested = $false } }
        $run = Invoke-WindowRun -Reverse -Answers @()
        $run.Exit | Should -Be 2 -Because $run.Text
        $run.Text | Should -Match ([regex]::Escape($id))
        Assert-NoQuietClaim $run.Text
        $script:world.calls.Clear()
        (Invoke-WindowRun -Reverse -Answers @()).Exit | Should -Be 2
        $script:world.calls | Should -Contain "tenko|cancel $id" -Because 'phase 5 is still the one to reverse'
    }

    It 'refuses with exit 1 before any call once a notice is recorded' {
        $first = Invoke-WindowRun
        $first.Exit | Should -Be 3 -Because $first.Text
        Write-StateValue 'w.noticed' '{"silencing_at":"2026-12-02T10:30:00Z","deadline":"2026-12-02T10:32:00Z","budget_secs":120}'
        $script:world.calls.Clear()
        $script:world.tenkoCalls.Clear()
        $run = Invoke-WindowRun -Reverse -Answers @()
        $run.Exit | Should -Be 1 -Because $run.Text
        $run.Text | Should -Match 'the reverse of the DHCP window comes with the next version of this script'
        $script:world.tenkoCalls | Should -BeNullOrEmpty
        $script:world.calls | Should -BeNullOrEmpty
    }
}
