# The DHCP window up to its notice (phase 5) against the fake domain and the fake Tenko of
# Fake.ps1: the refusals before any call, the start of the window's jobs, the wait at their
# silence step from the run view alone, what Tenko could not adopt, the restore values on each
# server, in the state file and on the page; this version then cancels the jobs and stops with
# exit 3. Windows is never changed. Also: Tenko's silence per entry, cancel all and its bound,
# a new approval on 401, a resume after each death point, and the reverse before the notice.

BeforeAll {
    . (Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..') -ChildPath 'Tenko-Takeover.ps1')
    . (Join-Path $PSScriptRoot 'Fake.ps1')
    $savedRoot = $script:TkDataRoot
    $script:BeforeWindow = @('corp.example.test', 'y', '1', 'tenko.corp.example.test', 'corp.example.test', 'corp.example.test')
    $script:Run = '0190d1c2-0000-7000-8000-00000000b001'
    $script:Stamp = '20261121T100000Z'
    function Read-State { ConvertFrom-TkJson -Chars ([System.IO.File]::ReadAllText((Join-Path (Get-TkStateDir 'corp.example.test') 'state.json')).ToCharArray()) }
    function Save-State { param($State) [System.IO.File]::WriteAllBytes((Join-Path (Get-TkStateDir 'corp.example.test') 'state.json'), (ConvertTo-TkJsonByte $State)) }
    function Invoke-ToWindow {
        # A first sitting through the DNS window, then the given answers of the DHCP window.
        param([string[]]$Answers = $script:WindowAnswers)
        return (Invoke-FakeRun -Answers (@($script:BeforeWindow) + @($Answers)))
    }
    function Get-Start { @($script:world.tenkoCalls | Where-Object { $_ -match '^POST /migrate/runs/[^/]+/takeover$' }) }
    function Get-Cancel { @($script:world.tenkoCalls | Where-Object { $_ -match '^POST /jobs/[^/]+/cancel$' }) }
    function Get-WindowsSetting {
        # The calls that change a Windows setting: a service, an authorization, a lease, a binding.
        @($script:world.calls | Where-Object { $_ -match '\|(StopDhcp|StartDhcp|SetAuthorization|WriteLeases|SetBinding)$' })
    }
    function Get-Shape { "$($script:world.services.dc1.Status)/$($script:world.services.dc1.Start) $($script:world.services.dc2.Status)/$($script:world.services.dc2.Start) $(@($script:world.authorized) -join ',')" }
    function Get-PageState {
        # A state for the page alone: Servers DHCP servers, Networks networks; the first server
        # serves the first network, every other server all of them.
        param([int]$Servers = 1, [int]$Networks = 1, [string]$FirstName = 'dhcp1.example.test')
        $cidrs = @('198.51.100.0/24', '203.0.113.0/24', '192.0.2.128/25')[0..($Networks - 1)]
        $values = [ordered]@{ 'w.contact' = [ordered]@{ name = 'Network on-call'; phone = '+1 555 0100' } }
        $dhcp = @()
        for ($i = 1; $i -le $Servers; $i++) {
            $name = $(if ($i -eq 1) { $FirstName } else { "dhcp$i.example.test" })
            $served = $(if ($i -eq 1) { @($cidrs[0]) } else { $cidrs })
            $dhcp += , [ordered]@{ name = $name; address = "192.0.2.1$i"; scopes = @($served | ForEach-Object { [ordered]@{ cidr = $_ } }) }
            $letter = 0
            $values["w.bindings.$name"] = [ordered]@{
                bound      = @($served | ForEach-Object { $letter++; [ordered]@{ alias = "LAN-$([char](64 + $letter))"; address = ($_.Split('/')[0] -replace '\.0$', ".1$i") -replace '\.128$', ".13$i" } })
                address    = "192.0.2.1$i"
                start_type = 'Automatic'
            }
        }
        return @{ Dir = $TestDrive; Data = [ordered]@{ run = '7c9e6679-7425-40de-944b-e07fc1f90ae7'; domain = 'example.test'; tenko = [ordered]@{ node = 'tenko1'; host = 'tenko1.example.test' }; readings = [ordered]@{ dhcp = $dhcp }; plan = [ordered]@{ scopes = $cidrs }; values = $values } }
    }
}

AfterAll { $script:TkDataRoot = $savedRoot }

Describe 'The DHCP window up to its notice' {
    BeforeAll {
        Install-FakeWorld
        $script:before = Get-Shape
        $out = @(Invoke-ToWindow 6>&1)
        $script:code = $out[-1]
        $script:shown = ($out | Select-Object -SkipLast 1) -join "`n"
        $script:state = Read-State
    }

    It 'starts one job per network once, waits at the silence step, asks, keeps the values, then cancels and stops with 3: this version stops before the notice' {
        $script:code | Should -Be 3 -Because $script:lastError
        $script:lastError | Should -Match '^this version stops before the notice: the window''s jobs in Tenko are canceled and no Windows setting was changed'
        @(Get-Start).Count | Should -Be 1
        @(Get-Cancel).Count | Should -Be 1
        $script:world.wjobs[0].state | Should -Be 'canceled'
        $script:state.steps['5.refusals'].state | Should -Be 'done'
        $script:state.steps['5.window'].state | Should -Be 'failed'
    }

    It 'never changes a Windows setting, sends no notice and reads no job outside the run view' {
        Get-WindowsSetting | Should -BeNullOrEmpty
        Get-Shape | Should -Be $script:before
        @($script:world.tenkoCalls | Where-Object { $_ -match '/notice$|^GET /jobs/' }) | Should -BeNullOrEmpty
        @($script:world.tenkoCalls | Where-Object { $_ -match '^POST /migrate/runs/[^/]+/silence$' }) | Should -BeNullOrEmpty
    }

    It 'records the window, its job per network, the confirmation, each server''s bound interfaces and the leases' {
        $v = $script:state.values
        $v['w.window'] | Should -Be '2026-11-21T10:00:00Z'
        $v['w.job.192.0.2.0/24'] | Should -Be $script:world.wjobs[0].job
        $v['w.confirmed'] | Should -BeTrue
        $v['w.contact'].name | Should -Be 'Network on-call'
        $v['w.contact'].phone | Should -Be '+1 555 0100'
        foreach ($dc in 'dc1', 'dc2') {
            $kept = $v["w.bindings.$dc.corp.example.test"]
            @($kept.bound).Count | Should -Be 1 -Because 'only the bound interface is kept'
            $kept.bound[0].alias | Should -Be 'Ethernet'
            $kept.bound[0].address | Should -Be $(if ($dc -eq 'dc1') { '192.0.2.11' } else { '192.0.2.12' })
            $kept.address | Should -Be $(if ($dc -eq 'dc1') { '192.0.2.11' } else { '192.0.2.12' })
            $kept.start_type | Should -Be 'Automatic'
        }
        @($v.leases['dc1.corp.example.test|192.0.2.0']).Count | Should -Be 1
        $v.leases['dc1.corp.example.test|192.0.2.0'][0].ip | Should -Be '192.0.2.101'
        @($v.Keys | Where-Object { $_ -in 'method', 'stopped', 'silenced', 'deauthorized' -or $_ -like 'completed.*' }) | Should -BeNullOrEmpty
        @($script:state.jobs.Keys | Where-Object { $_ -like 'takeover.*' }) | Should -BeNullOrEmpty
    }

    It 'writes the restore values on each server into the script''s folder as data of this run and window, read back' {
        foreach ($dc in 'dc1', 'dc2') {
            $key = "$dc|C:\Program Files\Tenko\takeover\restore-$($script:Run)-$($script:Stamp).json"
            $script:world.restoreFiles.Contains($key) | Should -BeTrue -Because $key
            $file = ConvertFrom-TkJson -Chars $script:world.restoreFiles[$key].ToCharArray()
            @($file.Keys) | Should -Be @('run', 'window', 'server', 'bound', 'address', 'start_type')
            $file.run | Should -Be $script:Run
            $file.window | Should -Be $script:Stamp
            $file.server | Should -Be "$dc.corp.example.test"
            $file.bound[0].alias | Should -Be 'Ethernet'
            $file.start_type | Should -Be 'Automatic'
        }
        $script:world.calls | Should -Contain 'dc1|ProtectDirectory'
    }

    It 'asks what Tenko could not adopt in one prompt with the silence text, Abort the default, then the page with Abort the default' {
        $script:world.choiceLog.Count | Should -Be 2
        $ask = $script:world.choiceLog[0]
        $ask.Choices | Should -Be @('&Abort', '&Continue')
        $ask.Default | Should -Be 0
        $ask.Message | Should -Match 'Tenko could not adopt 3 items'
        $ask.Message | Should -Match 'migrate\.skip\.owned_other: 2'
        $ask.Message | Should -Match 'migrate\.skip\.unsupported_option: 1'
        $ask.Message | Should -Match '192\.0\.2\.0/24 printer1\.corp\.example\.test'
        $ask.Message | Should -Match '192\.0\.2\.0/24 192\.0\.2\.77'
        $ask.Message | Should -Not -Match 'option 252' -Because 'only the items another source owns are named'
        $ask.Message | Should -Match ([regex]::Escape((Get-TkSilenceText -Readings $script:state.readings)))
        $page = $script:world.choiceLog[1]
        $page.Default | Should -Be 0
        $page.Message | Should -Match 'Print this page or copy it off this machine'
        @($script:world.tenkoCalls | Where-Object { $_ -match '/skipped\?limit=1000$' }).Count | Should -Be 1 -Because 'one first page with no code'
    }

    It 'puts the order of the DHCP window into the DNS window''s prompt and asks its own question anyway' {
        $prompt = @($script:world.prompts | Where-Object { $_ -match 'start the DNS window' })
        $prompt.Count | Should -Be 1
        $prompt[0] | Should -Match ([regex]::Escape((Get-TkSilenceText -Readings $script:state.readings)))
        $prompt[0] | Should -Match 'stop answering on the interfaces that serve these networks'
        $prompt[0] | Should -Not -Match '15 minutes'
        $script:shown | Should -Not -Match 'stands for the DHCP window'
    }

    It 'shows the page and writes it beside the state file' {
        $path = Join-Path (Get-TkStateDir 'corp.example.test') "window-$($script:Run).txt"
        Test-Path -LiteralPath $path | Should -BeTrue
        $text = [System.IO.File]::ReadAllText($path)
        $text | Should -Match "Run $($script:Run), window $($script:Stamp)"
        $text | Should -Match 'CALL WHEN UNSURE, AND CHANGE NOTHING: Network on-call, phone \+1 555 0100\.'
        $text | Should -Match '192\.0\.2\.0/24 +DC1 192\.0\.2\.11, DC2 192\.0\.2\.12'
        $text | Should -Match "DC1: Add-DhcpServerInDC -DnsName dc1\.corp\.example\.test -IPAddress 192\.0\.2\.11"
        $text | Should -Match "DC2: Set-DhcpServerv4Binding -InterfaceAlias 'Ethernet' -BindingState \`$true"
        $script:shown | Should -Match 'TENKO DHCP WINDOW: KEEP THIS PAGE'
    }
}

Describe 'The page of the DHCP window' {
    It 'has at most 45 lines for one server and one network, one more per further network and two per further server (<servers> servers, <networks> networks)' -ForEach @(
        @{ servers = 1; networks = 1 }, @{ servers = 2; networks = 1 }, @{ servers = 1; networks = 2 }, @{ servers = 2; networks = 2 }, @{ servers = 3; networks = 3 }
    ) {
        $page = @(Get-TkWindowPage -State (Get-PageState -Servers $servers -Networks $networks) -Stamp '20261216T220512Z')
        # One binding line per interface: each server after the first serves every network on
        # an interface of its own, so it adds one line per further network.
        @($page | Where-Object { $_ -cmatch '^ +[A-Z0-9-]+:$' }) | Should -BeNullOrEmpty -Because 'no command of these names is wider than a line'
        $page.Count | Should -BeLessOrEqual (45 + ($networks - 1) + 2 * ($servers - 1) + ($servers - 1) * ($networks - 1))
        $page.Count | Should -BeGreaterThan 40 -Because 'each line is one element'
        @($page | Where-Object { $_.Length -gt 90 }) | Should -BeNullOrEmpty
        ($page -join "`n") | Should -Not -Match '<'
    }

    It 'fills every value of the run, the script''s SHA-256, part A before B and the proof of B1 before B2' {
        $page = @(Get-TkWindowPage -State (Get-PageState -Servers 2 -Networks 2) -Stamp '20261216T220512Z')
        $text = $page -join "`n"
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path (Join-Path $PSScriptRoot '..') 'Tenko-Takeover.ps1')).Hash
        $text | Should -Match "(?m)^     $hash$"
        $text | Should -Match 'Run 7c9e6679-7425-40de-944b-e07fc1f90ae7, window 20261216T220512Z, script '
        $text | Should -Match 'Then: Tenko-Takeover\.ps1 -TakeOver 7c9e6679-7425-40de-944b-e07fc1f90ae7'
        $text | Should -Match '198\.51\.100\.0/24 +DHCP1 198\.51\.100\.11, DHCP2 198\.51\.100\.12'
        $text | Should -Match '203\.0\.113\.0/24 +DHCP2 203\.0\.113\.12'
        $text | Should -Match 'DHCP1: Add-DhcpServerInDC -DnsName dhcp1\.example\.test -IPAddress 192\.0\.2\.11'
        # One line per interface: -InterfaceAlias takes one name.
        $text | Should -Match "(?m)^   DHCP2: Set-DhcpServerv4Binding -InterfaceAlias 'LAN-A' -BindingState \`$true\r?$"
        $text | Should -Match "(?m)^   DHCP2: Set-DhcpServerv4Binding -InterfaceAlias 'LAN-B' -BindingState \`$true\r?$"
        $text | Should -Not -Match "','"
        $text | Should -Match 'Tape this to the node'
        $text | Should -Match 'Tenko runs on tenko1\.'
        $text | Should -Match 'on tenko1\.example\.test as root'
        $a = [array]::IndexOf($page, 'A. ALWAYS FIRST: RUN THE SCRIPT AGAIN. It reads both sides, decides and acts.')
        $b = @(0..($page.Count - 1) | Where-Object { $page[$_] -like 'B. BY HAND*' })[0]
        $proof = @(0..($page.Count - 1) | Where-Object { $page[$_] -match "ss -Hulpn 'sport = :67'" })[0]
        $b2 = @(0..($page.Count - 1) | Where-Object { $page[$_] -like 'B2 *' })[0]
        $a | Should -BeGreaterThan -1
        $b | Should -BeGreaterThan $a
        $proof | Should -BeGreaterThan $b
        $b2 | Should -BeGreaterThan $proof
    }

    It 'takes a stop that was broken off or stood already for the stop only after a restart of the service, and a stopped service for a proof only after "already stopped", on both platforms' {
        $text = (@(Get-TkWindowPage -State (Get-PageState) -Stamp '20261216T220512Z') -join ' ') -replace '\s+', ' '
        $b1 = $text.Substring($text.IndexOf('B1 Stop'), $text.IndexOf('B2 Windows') - $text.IndexOf('B1 Stop'))
        # The order is what makes it safe: a start older than the stop opens port 67 after a look at it,
        # and a stop that could not be written leaves port 67 closed only until the service starts again.
        $at = -1
        foreach ($part in @('sudo /usr/local/sbin/tenko dhcp shutdown', 'tenko.exe" dhcp shutdown', '"the service restarted" or "applies at its next start"', 'Ctrl+C', 'run it again until it says "already stopped"',
                'If it never does', 'a stopped service is no proof', 'power the node off', 'If it does: sudo systemctl restart tenko', 'Restart-Service tenko', 'until no error', 'else stop the service',
                "only then: ss -Hulpn 'sport = :67' prints nothing", 'Get-NetUDPEndpoint -LocalPort 67', 'No login or no proof, no B2: power the node off')) {
            $next = $b1.IndexOf($part, $at + 1, [System.StringComparison]::Ordinal)
            $next | Should -BeGreaterThan $at -Because "B1 says '$part', in this order"
            $at = $next
        }
    }

    It 'restarts the DHCP service on each server after every authorization and before the bindings, whatever state the service is in' {
        $text = (@(Get-TkWindowPage -State (Get-PageState -Servers 2) -Stamp '20261216T220512Z') -join ' ') -replace '\s+', ' '
        $b2 = $text.Substring($text.IndexOf('B2 Windows'), $text.IndexOf('B3 A client') - $text.IndexOf('B2 Windows'))
        # A server that runs without its authorization logs 1046 until its restart, also once it is authorized.
        $at = -1
        foreach ($part in @('Each: Set-Service DHCPServer -StartupType Automatic; Start-Service DHCPServer', 'DHCP1: Add-DhcpServerInDC', 'DHCP2: Add-DhcpServerInDC', 'Each: repadmin /syncall /AdeP',
                'Restart-Service DHCPServer', 'Set-DhcpServerSetting -ConflictDetectionAttempts 2', 'DHCP1: Set-DhcpServerv4Binding', 'DHCP2: Set-DhcpServerv4Binding', 'Proof on each')) {
            $next = $b2.IndexOf($part, $at + 1, [System.StringComparison]::Ordinal)
            $next | Should -BeGreaterThan $at -Because "B2 says '$part', in this order"
            $at = $next
        }
        $b2 | Should -Not -Match 'Only where' -Because 'a running server can lack its authorization too'
    }

    It 'has in B1 and B2 the text that the form in README.md has' {
        $form = @(Get-Content -LiteralPath (Join-Path (Join-Path $PSScriptRoot '..') 'README.md')) -replace '<node''s host name>', 'tenko1.example.test' -replace '<node>', 'tenko1' `
            -creplace '<SERVER>', 'DHCP1' -creplace '<server''s address>', '192.0.2.11' -creplace '<server>', 'dhcp1.example.test' -creplace '<interface>', 'LAN-A'
        $page = @(Get-TkWindowPage -State (Get-PageState) -Stamp '20261216T220512Z')
        $b = @($form, $page | ForEach-Object { [regex]::Match(($_ -join "`n"), '(?ms)^B1 Stop.*?^B2 Windows.*?(?=^B3 A client)').Value })
        $b[0] | Should -Not -BeNullOrEmpty
        $b[1] | Should -BeExactly $b[0]
    }

    It 'keeps its width with a node name of 15 characters, whatever machine runs the script' {
        $state = Get-PageState
        $state.Data.tenko.node = 'n' * 15
        $page = @(Get-TkWindowPage -State $state -Stamp '20261216T220512Z')
        @($page | Where-Object { $_.Length -gt 90 }) | Should -BeNullOrEmpty
        @($page | Where-Object { $_ -match 'n{15}' }).Count | Should -Be 2
        # The longest computer name and the longest version of a release, on the lines that hold them.
        $machine = [System.Environment]::MachineName
        foreach ($line in @($page | Where-Object { $_.Contains($machine) })) { $line.Replace($machine, 'm' * 15).Length | Should -BeLessOrEqual 90 }
    }

    It 'puts a command that carries a long name on a line of its own' {
        $long = 'dhcp1.' + ('a' * 60) + '.' + ('b' * 40) + '.example.test'
        $page = @(Get-TkWindowPage -State (Get-PageState -FirstName $long) -Stamp '20261216T220512Z')
        $wide = @($page | Where-Object { $_.Length -gt 90 })
        $wide.Count | Should -Be 1
        $wide[0].Trim() | Should -Be "Add-DhcpServerInDC -DnsName $long -IPAddress 192.0.2.11"
        $page[[array]::IndexOf($page, $wide[0]) - 1] | Should -Be '     DHCP1:'
    }

    It 'prints the person to call as text only, never inside a command' {
        $state = Get-PageState
        $state.Data.values['w.contact'] = [ordered]@{ name = 'Kari (on-call)'; phone = '+46 8-555 01 00' }
        $page = @(Get-TkWindowPage -State $state -Stamp '20261216T220512Z')
        @($page | Where-Object { $_ -match 'Kari' }) | Should -Be @('CALL WHEN UNSURE, AND CHANGE NOTHING: Kari (on-call), phone +46 8-555 01 00.')
    }
}

Describe 'Tenko silent for one entry' {
    It '<case> is <silent>' -ForEach @(
        @{ case = 'a missing entry'; silent = $true; entry = [ordered]@{ scope = $null; job = $null; state = 'missing'; step = $null; cancel_requested = $null; error_code = $null; row_state = $null; scope_enabled = $null } }
        @{ case = 'a deleted scope (scope_enabled null)'; silent = $true; entry = [ordered]@{ state = 'canceled'; cancel_requested = $true; row_state = $null; scope_enabled = $null } }
        @{ case = 'an enabled scope'; silent = $false; entry = [ordered]@{ state = 'canceled'; cancel_requested = $true; row_state = $null; scope_enabled = $true } }
        @{ case = 'scope_enabled as text'; silent = $false; entry = [ordered]@{ state = 'canceled'; cancel_requested = $true; row_state = $null; scope_enabled = 'false' } }
        @{ case = 'a row silencing'; silent = $true; entry = [ordered]@{ state = 'canceled'; cancel_requested = $true; row_state = 'silencing'; scope_enabled = $false } }
        @{ case = 'a row rolled_back'; silent = $true; entry = [ordered]@{ state = 'rolled_back'; cancel_requested = $true; row_state = 'rolled_back'; scope_enabled = $false } }
        @{ case = 'a row reverted with a disabled scope'; silent = $true; entry = [ordered]@{ state = 'succeeded'; cancel_requested = $false; row_state = 'reverted'; scope_enabled = $false } }
        @{ case = 'a row done'; silent = $false; entry = [ordered]@{ state = 'succeeded'; cancel_requested = $false; row_state = 'done'; scope_enabled = $false } }
        @{ case = 'an unknown row state'; silent = $false; entry = [ordered]@{ state = 'canceled'; cancel_requested = $true; row_state = 'committing'; scope_enabled = $false } }
        @{ case = 'a row state in another case'; silent = $false; entry = [ordered]@{ state = 'canceled'; cancel_requested = $true; row_state = 'Silencing'; scope_enabled = $false } }
        @{ case = 'a job waiting without a cancel'; silent = $false; entry = [ordered]@{ state = 'waiting'; cancel_requested = $false; row_state = $null; scope_enabled = $false } }
        @{ case = 'a job waiting with a cancel'; silent = $true; entry = [ordered]@{ state = 'waiting'; cancel_requested = $true; row_state = $null; scope_enabled = $false } }
        @{ case = 'a job waiting with no cancel field'; silent = $false; entry = [ordered]@{ state = 'waiting'; cancel_requested = $null; row_state = $null; scope_enabled = $false } }
        @{ case = 'a job running'; silent = $true; entry = [ordered]@{ state = 'running'; cancel_requested = $false; row_state = $null; scope_enabled = $false } }
    ) {
        Test-TkTenkoSilent $entry | Should -Be $silent
    }
}

Describe 'The refusals before the start' {
    BeforeEach { Install-FakeWorld }

    It 'a server that waits for a restart stops with 1 before any call of the window' {
        $script:world.rebootPending = 'dc2'
        Invoke-ToWindow | Should -Be 1
        $script:lastError | Should -Match '^dc2\.corp\.example\.test waits for a restart .*nothing of the DHCP window was changed'
        Get-Start | Should -BeNullOrEmpty
        (Read-State).values.Contains('w.contact') | Should -BeFalse
    }

    It 'a server with no bound interface stops with 1 before any call of the window' {
        $script:world.bindings.dc1 = @(@{ Alias = 'Ethernet'; Address = '192.0.2.11'; Bound = $false })
        Invoke-ToWindow | Should -Be 1
        $script:lastError | Should -Match '^dc1\.corp\.example\.test serves DHCP on no interface; nothing of the DHCP window was changed'
        Get-Start | Should -BeNullOrEmpty
    }

    It 'an interface name the page cannot carry (<alias>) stops with 1, naming the server and asking to rename it' -ForEach @(
        @{ alias = "LAN'A" }, @{ alias = 'LAN$x' }, @{ alias = 'LAN;A' }, @{ alias = 'LAN|A' }, @{ alias = 'LAN`A' }, @{ alias = ' LAN' }, @{ alias = ('L' * 65) }, @{ alias = "LAN-A`n" }
    ) {
        $script:world.bindings.dc2 = @(@{ Alias = $alias; Address = '192.0.2.12'; Bound = $true })
        Invoke-ToWindow | Should -Be 1
        $script:lastError | Should -Match '^dc2\.corp\.example\.test has an interface whose name the page cannot carry: rename it'
        Get-Start | Should -BeNullOrEmpty
    }

    It 'no person to call, or one not of the form (<name> / <phone>), stops with 1 before any call of the window' -ForEach @(
        @{ name = ''; phone = '+1 555 0100' }, @{ name = 'On-call'; phone = '' }, @{ name = 'On-call <x>'; phone = '+1 555 0100' }, @{ name = 'On-call'; phone = '555-0100; Stop-Service' }
    ) {
        Invoke-ToWindow -Answers @($name, $phone) | Should -Be 1
        $script:lastError | Should -Match '^the DHCP window needs a person to call'
        Get-Start | Should -BeNullOrEmpty
    }
}

Describe 'The start of the window''s jobs' {
    BeforeEach { Install-FakeWorld }

    It 'takes 200 and 202, sends no key, and starts no second time in a later sitting of the same window' {
        Invoke-ToWindow | Should -Be 3 -Because $script:lastError
        Should -Invoke Invoke-TkCall -ParameterFilter { $Path -like '/migrate/runs/*/takeover' -and $Expect -contains 200 -and $Expect -contains 202 -and $null -eq $Body } -Times 1 -Exactly
        [System.IO.File]::ReadAllText((Join-Path (Join-Path $PSScriptRoot '..') 'Tenko-Takeover.ps1')) | Should -Not -Match 'Idempotency-Key'
    }

    It 'sends the start again after <n> conflicts and goes on' -ForEach @(@{ n = 1 }, @{ n = 3 }) {
        foreach ($i in 1..$n) { [void]$script:world.startPlan.Add('409 auth.conflict') }
        Invoke-ToWindow | Should -Be 3 -Because $script:lastError
        @(Get-Start).Count | Should -Be ($n + 1)
    }

    It 'cancels and stops with 2 after a fourth conflict' {
        foreach ($i in 1..4) { [void]$script:world.startPlan.Add('409 auth.conflict') }
        Invoke-ToWindow | Should -Be 2
        @(Get-Start).Count | Should -Be 4
        $script:lastError | Should -Match 'four times .*a person replaces the window in Tenko'
    }

    It 'stops with 1 when Tenko holds a network from an earlier window that is done: go back by hand first' {
        [void]$script:world.startPlan.Add('409 migrate.takeover.running done')
        Invoke-ToWindow | Should -Be 1
        $script:lastError | Should -Match 'go back by hand first, as the README''s ''Going back by hand'' says, with the revert as the last step; nothing of the DHCP window was changed$'
        Get-Cancel | Should -BeNullOrEmpty
    }

    It 'stops with 1 on <plan> while no job was ever recorded' -ForEach @(
        @{ plan = '409 migrate.takeover.running job' }, @{ plan = '404 migrate.mirror.scope_not_found' }, @{ plan = '404 dhcp.scope.not_found' }
        @{ plan = '409 migrate.takeover.scope_enabled' }, @{ plan = '403 migrate.run.session_only' }, @{ plan = '403 auth.delegation.refused' }, @{ plan = '404 migrate.run.not_found' }
    ) {
        [void]$script:world.startPlan.Add($plan)
        Invoke-ToWindow | Should -Be 1
        $script:lastError | Should -Match "^Tenko refused the start of the DHCP window \(.*$([regex]::Escape($plan.Split(' ')[1])).*\); nothing of the DHCP window was changed$"
        Get-Cancel | Should -BeNullOrEmpty
    }

    It 'cancels and stops with 2 on a refusal once an earlier window of the run recorded jobs' {
        Invoke-ToWindow | Should -Be 3 -Because $script:lastError
        $script:world.window = [ordered]@{ started_by = 'admin'; started_at = '2026-11-21T11:00:00Z'; mirrors = $script:world.window.mirrors }
        $script:world.wjobs.Clear(); $script:world.startIds.Clear()
        [void]$script:world.startPlan.Add('409 migrate.takeover.scope_enabled')
        Invoke-FakeRun -Answers @('c') | Should -Be 2
        $script:lastError | Should -Match '^Tenko refused the start of the DHCP window .*a person replaces the window in Tenko'
        @((Read-State).values['w.old_windows']).Count | Should -Be 1
        (Read-State).values['w.old_windows'][0].window | Should -Be '2026-11-21T10:00:00Z'
    }

    It 'stops with 1 on a node without the window (501)' {
        [void]$script:world.startPlan.Add('501 sys.not_implemented')
        Invoke-ToWindow | Should -Be 1
        $script:lastError | Should -Match "^this node's version of Tenko cannot run the DHCP window"
    }

    It 'takes the jobs from the run view when the start''s answer is lost, without a second start' {
        [void]$script:world.startPlan.Add('lost')
        Invoke-ToWindow | Should -Be 3 -Because $script:lastError
        @(Get-Start).Count | Should -Be 1
        $script:world.wjobs.Count | Should -Be 1
        (Read-State).values['w.job.192.0.2.0/24'] | Should -Be $script:world.wjobs[0].job
    }

    It 'sends the start again up to three times while it is not answered and the run view shows no job, then reads once more and stops with 1' {
        foreach ($i in 1..4) { [void]$script:world.startPlan.Add('down') }
        Invoke-ToWindow | Should -Be 1
        @(Get-Start).Count | Should -Be 4
        $script:lastError | Should -Match 'its run shows no job of it; nothing of the DHCP window was changed$'
    }

    It 'cancels and stops with 2 on a refusal after a start that got no answer: that start may have made jobs' {
        [void]$script:world.startPlan.Add('down')
        [void]$script:world.startPlan.Add('409 migrate.takeover.scope_enabled')
        Invoke-ToWindow | Should -Be 2
        $script:lastError | Should -Match '^Tenko refused the start of the DHCP window .*a person replaces the window in Tenko'
        $script:lastError | Should -Not -Match 'nothing of the DHCP window was changed'
    }

    It 'cancels and stops with 2, never claiming that nothing changed, when the run view after an unanswered start names no jobs' {
        foreach ($i in 1..4) { [void]$script:world.startPlan.Add('down') }
        Mock Invoke-FakeTenko -ParameterFilter { $Method -eq 'GET' -and $Path -match '^/migrate/runs/[^/]+$' -and $script:world.calls -contains 'tenko|start=down' } { $view = Get-FakeRunView; $view.Remove('takeover'); $view }
        Invoke-ToWindow | Should -Be 2
        $script:lastError | Should -Not -Match 'nothing of the DHCP window was changed'
        @(Get-Start).Count | Should -Be 1
    }

    It 'goes on when a later start is answered' {
        foreach ($i in 1..3) { [void]$script:world.startPlan.Add('down') }
        Invoke-ToWindow | Should -Be 3 -Because $script:lastError
        @(Get-Start).Count | Should -Be 4
    }

    It 'cancels and stops with 4 when the answer <plan>' -ForEach @(
        @{ plan = 'missing'; why = 'no job for 192\.0\.2\.0/24' }, @{ plan = 'twice'; why = 'a network or a job twice' }, @{ plan = 'badjob'; why = 'a job that is not of the exact form' }
    ) {
        [void]$script:world.startPlan.Add($plan)
        Invoke-ToWindow | Should -Be 4
        $script:lastError | Should -Match "^Tenko answered the start of the DHCP window with $why"
        $script:world.wjobs[0].state | Should -Be 'canceled'
        @((Read-State).values.Keys | Where-Object { $_ -like 'w.job.*' }) | Should -BeNullOrEmpty
    }

    It 'records one job per network for two networks' {
        $script:world.twoScopes = $true
        Invoke-ToWindow | Should -Be 3 -Because $script:lastError
        $values = (Read-State).values
        $values['w.job.192.0.2.0/24'] | Should -Not -Be $values['w.job.198.51.100.0/24']
        @(Get-Cancel).Count | Should -Be 2
    }
}

Describe 'The wait at the silence step' {
    BeforeEach { Install-FakeWorld }

    It 'reads the run view until every job waits, and no job route' {
        $script:world.runningReads = 3
        Invoke-ToWindow | Should -Be 3 -Because $script:lastError
        $script:world.slept | Should -BeGreaterOrEqual (3 * $script:TkPollSec)
        @($script:world.tenkoCalls | Where-Object { $_ -match '^GET /jobs/' }) | Should -BeNullOrEmpty
    }

    It 'cancels and stops with 2 on an entry <case>: a person replaces the window in Tenko' -ForEach @(
        @{ case = 'missing'; fields = @{ state = 'missing'; job = $null; step = $null } }
        @{ case = 'rolled back'; fields = @{ state = 'rolled_back' } }
        @{ case = 'failed'; fields = @{ state = 'failed' } }
        @{ case = 'with an error code'; fields = @{ error_code = 'migrate.takeover.adopt_failed' } }
    ) {
        $script:world.jobFields = $fields
        Invoke-ToWindow | Should -Be 2
        $script:lastError | Should -Match 'does not wait at its silence step: the window''s jobs are canceled and Windows serves; a person replaces the window in Tenko \(the run''s page\), then runs the script again$'
        $script:world.choiceLog.Count | Should -Be 0
        Get-WindowsSetting | Should -BeNullOrEmpty
    }

    It 'cancels and stops with 2 when the jobs never reach their silence step' {
        $script:world.runningReads = 100000
        Invoke-ToWindow | Should -Be 2
        $script:lastError | Should -Match 'did not reach their silence step within 10 minutes'
    }
}

Describe 'What Tenko could not adopt' {
    BeforeEach { Install-FakeWorld }

    It 'is aborted by default: cancels and stops with 3, changes nothing in Windows' {
        Invoke-ToWindow -Answers @('Network on-call', '+1 555 0100', 'neither') | Should -Be 3
        $script:lastError | Should -Match '^aborted; a person replaces the window in Tenko before the next try'
        $script:world.wjobs[0].state | Should -Be 'canceled'
        (Read-State).values.Contains('w.confirmed') | Should -BeFalse
        $script:world.restoreFiles.Count | Should -Be 0
    }

    It 'names every item another source owns over all pages, and says "cause missing"' {
        $script:world.skippedPage = 1
        $script:world.skippedView = [ordered]@{ jobs_done = 1; total = 4; by_code = $null }
        $script:world.skippedItems += [ordered]@{ scope = '192.0.2.0/24'; item = 'scanner.corp.example.test'; code = $null }
        Invoke-ToWindow | Should -Be 3 -Because $script:lastError
        $message = $script:world.choiceLog[0].Message
        $message | Should -Match 'printer1\.corp\.example\.test'
        $message | Should -Match '192\.0\.2\.77'
        $message | Should -Match 'cause missing: Tenko does not say why'
        $message | Should -Match 'cause missing: 1 items'
    }

    It 'reads the list again from its first page once when Tenko refuses its own cursor' {
        $script:world.skippedPage = 1
        $script:world.cursorRefusals = 1
        Invoke-ToWindow | Should -Be 3 -Because $script:lastError
        $script:world.choiceLog[0].Message | Should -Match '192\.0\.2\.77'
    }

    It 'cancels and stops with 2 when Tenko refuses its cursor twice' {
        $script:world.skippedPage = 1
        $script:world.cursorRefusals = 2
        Invoke-ToWindow | Should -Be 2
        $script:lastError | Should -Match 'refused its own page of skipped items twice'
        $script:world.wjobs[0].state | Should -Be 'canceled'
    }

    It 'cancels and stops with 4 when the list is longer than Tenko''s count' {
        $script:world.skippedView = [ordered]@{ jobs_done = 1; total = 1; by_code = [ordered]@{ 'migrate.skip.owned_other' = 1 } }
        Invoke-ToWindow | Should -Be 4
        $script:world.wjobs[0].state | Should -Be 'canceled'
    }

    It 'cancels and stops with 4 when the list is shorter than Tenko''s count by code' {
        # Every job waits at its silence step, so every adoption is done: the count by code
        # and the list read the same adoptions, and a shorter list drops items.
        $script:world.skippedView = [ordered]@{ jobs_done = 1; total = 4; by_code = [ordered]@{ 'migrate.skip.owned_other' = 3; 'migrate.skip.unsupported_option' = 1 } }
        Invoke-ToWindow | Should -Be 4
        $script:lastError | Should -Match 'does not match its count'
        $script:world.wjobs[0].state | Should -Be 'canceled'
        $script:world.choiceLog | Should -BeNullOrEmpty
    }

    It 'asks for a new approval when the session ended while the prompt was open, and reads on' {
        $script:ended = $false
        Mock Invoke-FakeTenko -ParameterFilter { $Path -like '*/skipped*' -and -not $script:ended } { $script:ended = $true; Invoke-FakeRefusal -Method GET -Path $Path -Status 401 -Code 'auth.unauthenticated' }
        Invoke-ToWindow | Should -Be 3 -Because $script:lastError
        Should -Invoke Request-TkApproval -Times 2 -Exactly
    }
}

Describe 'The restore values and the page' {
    BeforeEach { Install-FakeWorld }

    It 'cancels and stops with 2, naming the server, when it serves on no interface by now' {
        $script:reads = 0
        $script:world.bindings.dc2 = @(@{ Alias = 'Ethernet'; Address = '192.0.2.12'; Bound = $true })
        Mock Invoke-FakeRemote -ParameterFilter { $Name -eq 'ReadBinding' -and $Server -like 'dc2*' } { $script:reads++; if ($script:reads -gt 1) { @{ Alias = 'Ethernet'; Address = '192.0.2.12'; Bound = $false } } else { @{ Alias = 'Ethernet'; Address = '192.0.2.12'; Bound = $true } } }
        Invoke-ToWindow | Should -Be 2
        $script:lastError | Should -Match '^dc2\.corp\.example\.test serves DHCP on no interface; the window''s jobs are canceled'
        $script:world.wjobs[0].state | Should -Be 'canceled'
    }

    It 'cancels and stops with 2 when an interface was renamed to a name the page cannot carry' {
        $script:reads = 0
        Mock Invoke-FakeRemote -ParameterFilter { $Name -eq 'ReadBinding' -and $Server -like 'dc1*' } { $script:reads++; @{ Alias = $(if ($script:reads -gt 1) { "LAN'1" } else { 'Ethernet' }); Address = '192.0.2.11'; Bound = $true } }
        Invoke-ToWindow | Should -Be 2
        $script:lastError | Should -Match '^dc1\.corp\.example\.test has an interface whose name the page cannot carry'
    }

    It 'is aborted by default at the page: cancels and stops with 3' {
        Invoke-ToWindow -Answers @('Network on-call', '+1 555 0100', 'Continue', '') | Should -Be 3
        $script:lastError | Should -Match '^aborted; a person replaces the window in Tenko before the next try'
        $script:world.wjobs[0].state | Should -Be 'canceled'
    }

    It 'stops when a server does not read back the values written' {
        $script:world.restoreTamper = 'dc2'
        Invoke-ToWindow | Should -Be 2
        $script:lastError | Should -Match 'dc2\.corp\.example\.test does not read back the restore values'
    }

    It 'never rewrites the bound interfaces once the window changed a binding' {
        Invoke-ToWindow | Should -Be 3 -Because $script:lastError
        $state = Read-State
        $state.values['w.silencing.dc1.corp.example.test'] = $true
        $state.values['w.confirmed'] = $true
        Save-State $state
        $script:world.window = [ordered]@{ started_by = 'admin'; started_at = '2026-11-21T10:00:00Z'; mirrors = $script:world.window.mirrors }
        foreach ($entry in $script:world.wjobs) { $entry.state = 'waiting'; $entry.step = 3; $entry.cancel_requested = $false }
        $script:world.bindings.dc1 = @(@{ Alias = 'Other'; Address = '192.0.2.11'; Bound = $true })
        Invoke-FakeRun -Answers @('c', 'Continue') | Should -Be 3 -Because $script:lastError
        (Read-State).values['w.bindings.dc1.corp.example.test'].bound[0].alias | Should -Be 'Ethernet'
    }
}

Describe 'Cancel all' {
    BeforeEach { Install-FakeWorld }

    It 'stops with 2 after ten minutes when Tenko does not end the jobs, naming them, and says who serves' {
        $script:world.cancelIgnored = $true
        Invoke-ToWindow | Should -Be 2
        $script:lastError | Should -Match "Tenko does not show them ended within 10 minutes: 192\.0\.2\.0/24 \(job $($script:world.wjobs[0].job)\)\. Windows serves, and Tenko holds these networks until each job has ended"
        $script:world.slept | Should -BeGreaterOrEqual $script:TkCancelWaitSec
    }

    It 'asks for a new approval when the session ended, and cancels' {
        $script:ended = $false
        Mock Invoke-FakeTenko -ParameterFilter { $Path -like '/jobs/*/cancel' -and -not $script:ended } { $script:ended = $true; Invoke-FakeRefusal -Method POST -Path $Path -Status 401 -Code 'auth.unauthenticated' }
        Invoke-ToWindow | Should -Be 3 -Because $script:lastError
        Should -Invoke Request-TkApproval -Times 2 -Exactly
        $script:world.wjobs[0].state | Should -Be 'canceled'
    }

    It 'does not reverse phase 5 when the run view <case> and no job was recorded: 2 after the wait, phase 5 kept' -ForEach @(
        @{ case = 'gets no answer'; fault = { Mock Invoke-FakeTenko -ParameterFilter { $Method -eq 'GET' -and $Path -match '^/migrate/runs/[^/]+$' } { Invoke-FakeRefusal -Method GET -Path $Path -Status 503 -Code 'sys.unavailable' } } }
        @{ case = 'lists no jobs'; fault = { $script:world.oldView = $true } }
    ) {
        # A sitting that died between the start and its answer: Tenko holds jobs the state file does not name.
        [void]$script:world.startPlan.Add('lost')
        $script:died = $false
        Mock Invoke-FakeTenko -ParameterFilter { $Method -eq 'GET' -and $Path -match '^/migrate/runs/[^/]+$' -and $script:world.wjobs.Count -gt 0 -and -not $script:died } { $script:died = $true; throw 'injected: the sitting ended' }
        Invoke-ToWindow | Should -Be 2
        @((Read-State).values.Keys | Where-Object { $_ -like 'w.job.*' }) | Should -BeNullOrEmpty
        & $fault
        $out = @(Invoke-FakeRun -Reverse 6>&1)
        $out[-1] | Should -Be 2 -Because $script:lastError
        ($out -join "`n") | Should -Not -Match 'is reversed'
        $script:lastError | Should -Match 'Tenko does not show them ended'
        (Read-State).phases['5'] | Should -Not -Be 'reversed'
    }

    It 'stops with 2 when Tenko no longer shows the run to the session' {
        Invoke-ToWindow | Should -Be 3 -Because $script:lastError
        Mock Invoke-FakeTenko -ParameterFilter { $Method -eq 'GET' -and $Path -like '/migrate/runs/*' } { Invoke-FakeRefusal -Method GET -Path $Path -Status 404 -Code 'migrate.run.not_found' }
        Invoke-FakeRun -Answers @('c') | Should -Be 2
        $script:lastError | Should -Match '^Tenko no longer shows this run to the session'
    }
}

Describe 'A sitting after a death in the window' {
    BeforeEach { Install-FakeWorld }

    It 'sends the start again after a death before its answer, and Tenko''s jobs stay one per network' {
        [void]$script:world.startPlan.Add('lost')
        $script:died = $false
        Mock Invoke-FakeTenko -ParameterFilter { $Method -eq 'GET' -and $Path -match '^/migrate/runs/[^/]+$' -and $script:world.wjobs.Count -gt 0 -and -not $script:died } { $script:died = $true; throw 'injected: the sitting ended' }
        Invoke-ToWindow | Should -Be 2
        @((Read-State).values.Keys | Where-Object { $_ -like 'w.job.*' }) | Should -BeNullOrEmpty
        Invoke-FakeRun -Answers (@('c') + $script:WindowAnswers) | Should -Be 3 -Because $script:lastError
        @(Get-Start).Count | Should -Be 2
        $script:world.wjobs.Count | Should -Be 1
    }

    It 'asks again after a death before the confirmation, without a second start' {
        $script:world.failRoute = '/skipped'
        Invoke-ToWindow | Should -Be 2
        Invoke-FakeRun -Answers @('c', 'Continue', 'Continue') | Should -Be 3 -Because $script:lastError
        @(Get-Start).Count | Should -Be 1
        $script:world.choiceLog.Count | Should -Be 2 -Because 'the first sitting asked nothing'
    }

    It 'does not ask again after a death past the confirmation, and reads the restore values again' {
        # The DNS window's list of lost names reads each server's leases first, once per server.
        $script:world.failAt = 'ReadLeases'
        $script:world.failSkip = 2
        Invoke-ToWindow | Should -Be 2
        $script:lastError | Should -Match 'injected failure at ReadLeases'
        (Read-State).values['w.confirmed'] | Should -BeTrue
        $script:world.calls.Clear()
        Invoke-FakeRun -Answers @('c', 'Continue') | Should -Be 3 -Because $script:lastError
        $script:world.choiceLog.Count | Should -Be 2 -Because 'one confirmation, one page'
        $script:world.calls | Should -Contain 'dc1|ReadBinding'
        $script:world.calls | Should -Contain 'dc1|ReadLeases'
    }

    It 'keeps the lease pairs it read when the step resumes' {
        $script:world.failAt = 'WriteRestoreValues'
        Invoke-ToWindow | Should -Be 2
        @((Read-State).values.leases['dc1.corp.example.test|192.0.2.0']).Count | Should -Be 1
        $script:world.calls.Clear()
        Invoke-FakeRun -Answers @('c', 'Continue') | Should -Be 3 -Because $script:lastError
        $script:world.calls | Should -Not -Contain 'dc1|ReadLeases' -Because 'a resume never reads again what the state file holds'
    }

    It 'after the stop before the notice, asks a person to replace the window; a replaced window starts anew' {
        Invoke-ToWindow | Should -Be 3 -Because $script:lastError
        $first = (Read-State).values['w.job.192.0.2.0/24']
        Invoke-FakeRun -Answers @('c') | Should -Be 2
        $script:lastError | Should -Match 'a person replaces the window in Tenko \(the run''s page\), then runs the script again$'
        $script:world.window = [ordered]@{ started_by = 'admin'; started_at = '2026-11-21T11:00:00Z'; mirrors = $script:world.window.mirrors }
        $script:world.wjobs.Clear(); $script:world.startIds.Clear()
        Invoke-FakeRun -Answers @('c', 'Continue', 'Continue') | Should -Be 3 -Because $script:lastError
        $values = (Read-State).values
        $values['w.window'] | Should -Be '2026-11-21T11:00:00Z'
        $values['w.job.192.0.2.0/24'] | Should -Not -Be $first
        $values['w.old_windows'][0].jobs | Should -Be @($first)
        $script:world.restoreFiles.Contains("dc1|C:\Program Files\Tenko\takeover\restore-$($script:Run)-20261121T110000Z.json") | Should -BeTrue
    }
}

Describe 'The reverse of the DHCP window before its notice' {
    BeforeEach { Install-FakeWorld }

    It 'cancels the jobs, changes nothing in Windows, reverses phase 5 with 5, and phase 4 after it' {
        Invoke-ToWindow | Should -Be 3 -Because $script:lastError
        # The jobs as a sitting that died before its stop leaves them: waiting.
        foreach ($entry in $script:world.wjobs) { $entry.state = 'waiting'; $entry.cancel_requested = $false }
        $script:world.calls.Clear()
        Invoke-FakeRun -Reverse | Should -Be 5 -Because $script:lastError
        $script:world.wjobs[0].state | Should -Be 'canceled'
        Get-WindowsSetting | Should -BeNullOrEmpty
        (Read-State).phases['5'] | Should -Be 'reversed'
        Invoke-FakeRun -Reverse | Should -Be 5 -Because $script:lastError
        (Read-State).phases['4'] | Should -Be 'reversed'
    }

    It 'refuses with 1 before any call once the window passed its notice' {
        Invoke-ToWindow | Should -Be 3 -Because $script:lastError
        foreach ($key in 'w.noticed', 'w.silencing.dc1.corp.example.test') {
            $state = Read-State
            foreach ($old in 'w.noticed', 'w.silencing.dc1.corp.example.test') { $state.values.Remove($old) }
            $state.values[$key] = $true
            Save-State $state
            $script:world.calls.Clear()
            $script:world.tenkoCalls.Clear()
            Invoke-FakeRun -Reverse | Should -Be 1 -Because $key
            $script:lastError | Should -Be 'the reverse of the DHCP window comes with the next version of this script; nothing was changed'
            $script:world.calls | Should -BeNullOrEmpty
            $script:world.tenkoCalls | Should -BeNullOrEmpty
        }
    }
}

Describe 'A refusal from Tenko' {
    It 'carries the answer''s params on the exception' {
        Mock Invoke-TkHttp { @{ Status = 409; Json = [ordered]@{ code = 'migrate.takeover.running'; detail = 'held'; params = [ordered]@{ reason = 'done'; scope = '192.0.2.0/24' } }; Code = 'migrate.takeover.running'; Detail = 'held' } }
        $caught = $null
        try { [void](Invoke-TkCall -Method POST -Path '/migrate/runs/x/takeover' -Expect @(200, 202)) } catch { $caught = $_.Exception }
        $caught.Data['tk.status'] | Should -Be 409
        $caught.Data['tk.code'] | Should -Be 'migrate.takeover.running'
        $caught.Data['tk.params'].reason | Should -Be 'done'
    }
}

Describe 'The state file of the window' {
    BeforeEach { Install-FakeWorld }

    It 'refuses with 4 an interface name, an address or a job of another form before anything runs (<key>)' -ForEach @(
        @{ key = 'alias'; edit = { param($v) $v['w.bindings.dc1.corp.example.test'].bound[0].alias = "x'; Stop-Computer" } }
        @{ key = 'address'; edit = { param($v) $v['w.bindings.dc1.corp.example.test'].bound[0].address = '192.0.2.011' } }
        @{ key = 'server address'; edit = { param($v) $v['w.bindings.dc2.corp.example.test'].address = 'dc2' } }
        @{ key = 'job'; edit = { param($v) $v['w.job.192.0.2.0/24'] = 'not-a-job' } }
        @{ key = 'contact name'; edit = { param($v) $v['w.contact'].name = 'ops"; Stop-Computer; "' } }
        @{ key = 'contact phone'; edit = { param($v) $v['w.contact'].phone = '<555-0100>' } }
        @{ key = 'contact with a line end'; edit = { param($v) $v['w.contact'].name = "Network on-call`n" } }
    ) {
        Invoke-ToWindow | Should -Be 3 -Because $script:lastError
        $state = Read-State
        & $edit $state.values
        Save-State $state
        $script:world.calls.Clear()
        Invoke-FakeRun -Answers @('c') | Should -Be 4
        $script:lastError | Should -Match 'not of its exact form; nothing was run$'
        $script:world.calls | Should -BeNullOrEmpty
    }
}
