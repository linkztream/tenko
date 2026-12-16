# The phases against the fake domain and the fake Tenko of Fake.ps1 (MIG-17, MIG-08): every
# phase forward, again with nothing changed, and back with -Reverse; a failure at each step
# stops with exit 2 and resumes; a value that Windows contradicts stops with exit 4; the
# refusals of the discovery and of the DHCP window; the DHCP window's order both ways, with
# servers that answer only while their service runs; what the DNS reverse writes back.

BeforeAll {
    . (Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..') -ChildPath 'Tenko-Takeover.ps1')
    . (Join-Path $PSScriptRoot 'Fake.ps1')
    $savedRoot = $script:TkDataRoot
    function Get-WindowsChange {
        # The calls that change Windows, from the world's log.
        $reads = 'ReadDomain', 'ReadZones', 'ReadDirectoryZones', 'ReadDhcpInDirectory', 'ReadDhcpServer', 'ReadComputers', 'ReadNameUse', 'ReadHardening', 'ReadLocalAdmins', 'ReadFeature', 'ReadMarker', 'ReadDhcpConfiguration', 'ReadRecords', 'ReadZone', 'ReadLeases', 'ReadAuthorization', 'ReadPwdLastSet', 'ReadSoa', 'ReadProgramFiles'
        return @($script:world.calls | Where-Object { $reads -notcontains $_.Split('|')[1] })
    }
    function Get-WindowsShape {
        # What the reverse must bring back.
        $w = $script:world
        $zones = foreach ($zone in $w.zones.Keys) { foreach ($dc in 'dc1', 'dc2') { $z = $w.zones[$zone][$dc]; "$zone|$dc|$($z.Type)|$($z.Ds)|$($z.Update)|$($z.Transfer)|$($z.Notify)|$(@($z.Secondaries) -join ',')|$(@($z.NotifyServers) -join ',')" } }
        return (@($zones) + "services $($w.services.dc1.Status)/$($w.services.dc1.Start) $($w.services.dc2.Status)/$($w.services.dc2.Start)" +
            "authorized $(@($w.authorized | Sort-Object) -join ',')" + "accounts $(@($w.accounts.Keys) -join ',')" + "gpo $($w.gpo)" + "tasks $(@($w.tasks) -join ',')" + "batch $(@($w.batch.local) -join ',')" + "marker $($null -ne $w.marker)") -join "`n"
    }
    function Read-State { ConvertFrom-TkJson -Chars ([System.IO.File]::ReadAllText((Join-Path (Get-TkStateDir 'corp.example.test') 'state.json')).ToCharArray()) }
}

AfterAll { $script:TkDataRoot = $savedRoot }

Describe 'A whole run' {
    BeforeAll { Install-FakeWorld }

    It 'takes the domain through phases 2 to 5 in the first sitting and waits for the parallel period' {
        $script:start = Get-WindowsShape
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $w = $script:world
        $w.services.dc1.Status | Should -Be 'Stopped'
        $w.services.dc2.Start | Should -Be 'Disabled'
        @($w.authorized).Count | Should -Be 0
        $w.zones['corp.example.test'].dc1.Type | Should -Be 'Secondary'
        $w.zones['corp.example.test'].dc2.Type | Should -Be 'Secondary'
        @($w.tasks).Count | Should -Be 2
        @($w.tzones.Values | Where-Object { $_.kind -eq 'primary' }).Count | Should -Be 3
        @($w.gpoMembers) | Should -Be @('pc1')
        $script:beforeFinish = [System.IO.File]::ReadAllBytes((Join-Path (Get-TkStateDir 'corp.example.test') 'state.json'))
    }

    It 'creates each plan zone with the one body Tenko takes from a run, and asks for no forwarding rules' {
        # The same file as crates/tenko-api/src/routes/fixtures/zone-create.json.
        $fixture = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixtures/zone-create.json') -Raw).Trim()
        @($script:world.tzones.Values | Where-Object { $_.name -eq 'corp.example.test' })[0].body | Should -BeExactly $fixture
        (Read-State).plan.operations | Should -Not -Contain 'forwarding_rules'
    }

    It 'finishes in the second sitting after the confirmation, without starting the DHCP Server service or reading a stopped server' {
        $script:world.calls.Clear()
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 0 -Because $script:lastError
        $script:finishCalls = @($script:world.calls)
        foreach ($dc in 'dc1', 'dc2') { "$($script:world.services[$dc].Status)/$($script:world.services[$dc].Start)" | Should -Be 'Stopped/Disabled' -Because $dc }
        @($script:world.authorized).Count | Should -Be 0
        $script:world.calls | Should -Not -Contain 'dc1|StartDhcp'
        $script:world.calls | Should -Not -Contain 'dc1|ReadDhcpServer'
        $script:world.marker | Should -BeNullOrEmpty
        $script:world.finished | Should -Be (Read-State).id -Because 'the domain names the finished run'
        @($script:world.mirrors.Keys).Count | Should -Be 0
    }

    It 'says before the finish that there is no scripted way back, what stays on the servers and where the export is' {
        $prompt = @($script:world.prompts | Where-Object { $_ -match 'finish \(phase 6\)' })[-1]
        $prompt | Should -Match 'After it there is no scripted way back: -Reverse is refused and going back is manual work\.'
        $prompt | Should -Match 'The finish \(phase 6\) releases the frozen names in Tenko''s zones and removes'
        $prompt | Should -Match 'Each DHCP server keeps the DHCP Server role and its database; the finish neither starts nor authorizes its service\. The DHCP Server service and authorization read now: dc1\.corp\.example\.test Stopped and Disabled, not authorized; dc2\.corp\.example\.test Stopped and Disabled, not authorized\.'
        $prompt | Should -Match ([regex]::Escape("The export of phase 2 stays in Program Files\Tenko\takeover\backup on each DHCP server and in $(Join-Path (Get-TkStateDir 'corp.example.test') 'backup') here."))
        $prompt | Should -Not -Match 'Set-DhcpServerDnsCredential' -Because 'the servers keep the DNS credential they had'
    }

    It 'calls on Windows exactly the blocks the finish is known to call, none that installs, removes, starts or restarts' {
        # A new remote call in the finish fails here until someone has decided that it belongs.
        @($script:finishCalls | ForEach-Object { $_.Split('|')[1] } | Sort-Object -Unique) | Should -Be @('ProtectDirectory', 'ReadComputers', 'ReadDhcpInDirectory', 'ReadDhcpService', 'ReadDirectoryZones', 'ReadDomain', 'ReadFeature', 'ReadHardening', 'ReadLocalAdmins', 'ReadMarker', 'ReadProgramFiles', 'ReadZones', 'RemoveAccount', 'RemoveExporter', 'SetBatchRight', 'WriteMarker')
        foreach ($name in @($script:finishCalls | ForEach-Object { $_.Split('|')[1] } | Sort-Object -Unique)) { $script:TkRemote[$name].ToString() | Should -Not -Match '\b(Install|Uninstall|Add|Remove)-WindowsFeature\b|\b(Enable|Disable)-WindowsOptionalFeature\b|\b(Restart|Stop)-Computer\b|\bshutdown\b|\bdism\b|\b(Start|Set|Restart)-Service\b|\bAdd-DhcpServerInDC\b' -Because $name }
    }

    It 'refuses -Reverse after the finish with exit 1 and changes nothing' {
        $script:world.calls.Clear()
        $script:world.tenkoCalls.Clear()
        Invoke-FakeRun -Reverse | Should -Be 1
        $script:lastError | Should -Match 'the finish \(phase 6\) has started: there is no scripted way back'
        $script:world.calls | Should -BeNullOrEmpty
        $script:world.tenkoCalls | Should -BeNullOrEmpty
        (Read-State).phases['6'] | Should -Be 'done'
    }

    It 'changes nothing when run again' {
        $script:world.calls.Clear()
        $script:world.tenkoCalls.Clear()
        Invoke-FakeRun | Should -Be 0 -Because $script:lastError
        $script:world.calls | Should -BeNullOrEmpty
        $script:world.tenkoCalls | Should -BeNullOrEmpty
    }

    It 'refuses -Reverse from a copy of the state file made before the finish, by the mark the domain keeps' {
        $script:world.calls.Clear()
        $script:world.tenkoCalls.Clear()
        [System.IO.File]::WriteAllBytes((Join-Path (Get-TkStateDir 'corp.example.test') 'state.json'), $script:beforeFinish)
        Invoke-FakeRun -Reverse | Should -Be 1
        $script:lastError | Should -Match 'the finish \(phase 6\) has started: there is no scripted way back'
        Get-WindowsChange | Should -BeNullOrEmpty
        $script:world.tenkoCalls | Should -BeNullOrEmpty
    }

    It 'walks every phase before the finish back with -Reverse to the starting state' {
        Install-FakeWorld
        $start = Get-WindowsShape
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        foreach ($phase in 5, 4, 3, 2) {
            Invoke-FakeRun -Reverse | Should -Be 5 -Because "phase $phase is reversed ($script:lastError)"
        }
        Get-WindowsShape | Should -Be $start
        @($script:world.mirrors.Keys).Count | Should -Be 0
        @($script:world.tzones.Keys).Count | Should -Be 0
    }

    It 'resumes a finish cut short, with a step done and one running and no phase recorded, and refuses -Reverse meanwhile' {
        Install-FakeWorld
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $path = Join-Path (Get-TkStateDir 'corp.example.test') 'state.json'
        $text = [System.IO.File]::ReadAllText($path)
        $text = $text -replace '"steps":\{', '"steps":{"6.tenko":{"state":"done","at":"2026-11-24T10:00:00Z"},"6.exporter":{"state":"running","at":"2026-11-24T10:00:01Z"},'
        [System.IO.File]::WriteAllText($path, $text)
        $script:world.calls.Clear()
        $script:world.tenkoCalls.Clear()
        Invoke-FakeRun -Reverse | Should -Be 1
        $script:world.calls | Should -BeNullOrEmpty
        $script:world.tenkoCalls | Should -BeNullOrEmpty
        Invoke-FakeRun | Should -Be 0 -Because $script:lastError
        (Read-State).phases['6'] | Should -Be 'done'
        @($script:world.mirrors.Keys).Count | Should -Be 0
    }

    It 'does not start the finish when Tenko refuses its dry run: nothing of the finish is recorded and -Reverse still works' {
        Install-FakeWorld
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:world.failRoute = 'release$'
        Invoke-FakeRun -Answers @('c') | Should -Be 1
        $script:lastError | Should -Match '^finish not started, nothing changed, -Reverse works: release of [^:]+: Tenko refused POST /dns/zones/[^/]+/release'
        @((Read-State).steps.Keys | Where-Object { $_ -like '6.*' }) | Should -BeNullOrEmpty
        (Read-State).phases.Contains('6') | Should -BeFalse
        Invoke-FakeRun -Reverse | Should -Be 5 -Because $script:lastError
    }

    It 'does not start the finish when Tenko answers its first real release after the confirmation with <status> <code>: nothing is recorded and -Reverse still works' -ForEach @(
        @{ status = 403; code = 'auth.delegation.refused'; shown = '403 auth\.delegation\.refused, not opened to a takeover''s session by this node' }
        @{ status = 429; code = 'dns.zone.flip.busy'; shown = '429 dns\.zone\.flip\.busy' }
    ) {
        Install-FakeWorld
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:refused = $_
        Mock Invoke-FakeTenko -ParameterFilter { $Path -like '*/release' -and -not $Body.dry_run } {
            $refusal = [System.Exception]::new("Tenko refused POST $Path with $($script:refused.status) $($script:refused.code): refused")
            $refusal.Data['tk.status'] = $script:refused.status
            $refusal.Data['tk.code'] = $script:refused.code
            throw $refusal
        }
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 1
        $script:lastError | Should -Match "^finish not started, nothing changed, -Reverse works: release of [^:]+: $shown$"
        @((Read-State).steps.Keys | Where-Object { $_ -like '6.*' }) | Should -BeNullOrEmpty
        Invoke-FakeRun -Reverse | Should -Be 5 -Because $script:lastError
    }

    It 'counts the finish as started when its first real release ends with <case>, and resumes it' -ForEach @(
        @{ case = 'no answer'; status = 0 }
        @{ case = '503, an unknown outcome'; status = 503 }
    ) {
        Install-FakeWorld
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:timedOut = $false
        $script:unknown = $status
        Mock Invoke-FakeTenko -ParameterFilter { $Path -like '*/release' -and -not $Body.dry_run -and -not $script:timedOut } {
            $script:timedOut = $true
            if (-not $script:unknown) { throw 'the request to Tenko timed out' }
            $failure = [System.Exception]::new("Tenko refused POST $Path with $($script:unknown) sys.store.timeout: no answer from the store")
            $failure.Data['tk.status'] = $script:unknown
            $failure.Data['tk.code'] = 'sys.store.timeout'
            throw $failure
        }
        $out = @(Invoke-FakeRun -Answers @('c', 'corp.example.test') 6>&1)
        $out[-1] | Should -Be 2
        ($out -join "`n") | Should -Match 'The release of [^:]+ may have happened: the finish counts as started, -Reverse is refused\. Run the script again to resume the finish\.'
        (Read-State).steps['6.tenko'].state | Should -Be 'failed'
        Invoke-FakeRun -Reverse | Should -Be 1
        Invoke-FakeRun | Should -Be 0 -Because $script:lastError
    }

    It 'records a refusal of a later zone''s release, after the first succeeded, as a failed step' {
        Install-FakeWorld
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:realReleases = 0
        Mock Invoke-FakeTenko -ParameterFilter { $Path -like '*/release' -and -not $Body.dry_run } {
            $script:realReleases++
            if ($script:realReleases -ne 3) { return [ordered]@{ names = @(); rrsets = 0 } }
            $refusal = [System.Exception]::new("Tenko refused POST $Path with 403 auth.step_up_required: refused")
            $refusal.Data['tk.status'] = 403
            $refusal.Data['tk.code'] = 'auth.step_up_required'
            throw $refusal
        }
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 2
        (Read-State).steps['6.tenko'].state | Should -Be 'failed'
        Invoke-FakeRun -Reverse | Should -Be 1
    }

    It 'deletes the DNS update account it made and says that the servers need another credential before a start' {
        Install-FakeWorld
        $script:world.dnsUser = ''
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:world.accounts.Contains('tenko-dhcp-dns') | Should -BeTrue
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 0 -Because $script:lastError
        $script:world.accounts.Contains('tenko-dhcp-dns') | Should -BeFalse
        @($script:world.prompts | Where-Object { $_ -match 'finish \(phase 6\)' })[-1] | Should -Match 'names tenko-dhcp-dns, an account the finish deletes: to serve again, a server needs another, set with Set-DhcpServerDnsCredential after its service is started unauthorized and before it is authorized\.'
    }
}

Describe 'A failure at a step' {
    It 'stops at <step> with exit 2, records it, and resumes there in a new process' -ForEach @(
        @{ step = '2.mirrors'; route = '^POST /migrate/mirrors$' }
        @{ step = '2.backups'; block = 'ExportDhcp' }
        @{ step = '2.mirror-account'; block = 'NewAccount' }
        @{ step = '2.batch-right'; block = 'SetBatchRight' }
        @{ step = '2.exporter'; block = 'InstallExporter' }
        @{ step = '2.zone-lists'; block = 'SetZoneLists' }
        @{ step = '2.gpo'; block = 'NewGpo' }
        @{ step = '2.tenko-zones'; route = '^POST /dns/zones$' }
        @{ step = '2.tenko-pair'; route = 'prepare$' }
        @{ step = '3.review'; route = '^GET /migrate/runs/'; skip = 1 }
        @{ step = '4.configuration'; block = 'ReadDhcpConfiguration' }
        @{ step = '4.freeze'; block = 'SetZoneUpdate' }
        @{ step = '4.tenko-flip'; route = 'flip$' }
        @{ step = '4.windows-secondaries'; block = 'ConvertToSecondary' }
        @{ step = '4.register'; block = 'RegisterDns' }
        @{ step = '5.takeover'; route = 'takeover$' }
        @{ step = '5.silence'; block = 'StopDhcp' }
        @{ step = '5.silence'; block = 'ReadAuthorization' }
        @{ step = '5.check'; route = '^GET /migrate/takeovers\?job=' }
    ) {
        Install-FakeWorld
        if ($_.ContainsKey('block')) { $script:world.failAt = $_.block } else { $script:world.failRoute = $_.route }
        if ($_.ContainsKey('skip')) { $script:world.failSkip = $_.skip }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $state = Read-State
        $state.steps[$step].state | Should -Be 'failed'
        $state.steps[$step].error | Should -Match 'injected'
        # A new process: the mirrors' tokens are gone, and the mirrors step makes them anew.
        # A sitting that starts the DNS window confirms it; the DHCP window asks its choice.
        $resume = $(if ($step -like '5.*') { @('c', 'Continue') } else { @('c', 'corp.example.test', 'Continue') })
        Invoke-FakeRun -Answers $resume | Should -Be 3 -Because $script:lastError
        (Read-State).steps[$step].state | Should -Be 'done'
        @($script:world.tasks).Count | Should -Be 2
    }

    It 'stops at the finish''s <step> with exit 2, refuses -Reverse and resumes there' -ForEach @(
        @{ step = '6.tenko'; route = 'release$'; pre = { $script:world.failSkip = @($script:world.tzones.Keys).Count + 1 } }
        @{ step = '6.exporter'; block = 'RemoveExporter' }
        @{ step = '6.batch-right'; block = 'SetBatchRight' }
        @{ step = '6.mirror-account'; block = 'RemoveAccount' }
        @{ step = '6.zone-objects'; block = 'RemoveZoneObject'; pre = { $script:world.directory += 'corp.example.test' } }
        @{ step = '6.mirrors'; route = '^DELETE /migrate/mirrors' }
        @{ step = '6.marker'; block = 'WriteMarker'; pre = { $script:world.failSkip = 1 } }
    ) {
        Install-FakeWorld
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        if ($_.ContainsKey('pre')) { & $_.pre }
        if ($_.ContainsKey('block')) { $script:world.failAt = $_.block } else { $script:world.failRoute = $_.route }
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 2
        Invoke-FakeRun -Reverse | Should -Be 1
        (Read-State).steps[$step].state | Should -Be 'failed'
        Invoke-FakeRun | Should -Be 0 -Because $script:lastError
    }
}

Describe 'The run''s mirrors' {
    BeforeEach { Install-FakeWorld }

    It 'are made and paired first after the collect, and made anew and paired by a resume before the exporter holds their tokens' {
        $script:world.failAt = 'InstallExporter'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:world.atMirror | Should -Be $script:world.atCollect -Because 'no call to Windows and no question stands between the collect and the mirrors'
        $calls = @($script:world.calls)
        $calls.IndexOf('tenko|pair') | Should -BeLessThan $calls.IndexOf('dc1|ExportDhcp')
        $first = @($script:world.mirrors.Keys)
        $script:world.calls.Clear()
        Invoke-FakeRun -Answers @('c', 'corp.example.test', 'Continue') | Should -Be 3 -Because $script:lastError
        $script:world.atMirror | Should -Be $script:world.atCollect
        $now = @($script:world.mirrors.Keys)
        $now | Should -HaveCount 2
        $now | Where-Object { $first -contains $_ } | Should -BeNullOrEmpty
        $calls = @($script:world.calls)
        $calls.IndexOf('tenko|pair') | Should -BeLessThan $calls.IndexOf('srv1|InstallExporter')
        $script:world.pairBody | Should -BeExactly "{`"partner`":`"$($now[1])`"}"
        $script:world.mirrors[$now[0]].partner | Should -Be $now[1]
    }

    It 'of one DHCP server are not paired' {
        $script:world.authorized = [System.Collections.ArrayList]@('dc1')
        $script:world.failAt = 'ExportDhcp'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        @($script:world.mirrors.Keys) | Should -HaveCount 1
        $script:world.calls | Should -Not -Contain 'tenko|pair'
    }

    It 'are deleted first by a reverse of phase 2, before any call to Windows after the collect' {
        $script:world.failAt = 'NewGpo'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        Invoke-FakeRun -Reverse | Should -Be 5 -Because $script:lastError
        $script:world.atMirror | Should -Be $script:world.atCollect
        @($script:world.mirrors.Keys) | Should -BeNullOrEmpty
    }

    It 'that a lost create answer left are deleted by the run''s own list, on a resume and on a reverse' {
        $script:world.loseCreate = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $lost = @($script:world.mirrors.Keys)[0]
        @((Read-State).mirrors.Values) | Should -Not -Contain $lost
        Invoke-FakeRun -Answers @('c', 'corp.example.test', 'Continue') | Should -Be 3 -Because $script:lastError
        $script:world.tenkoCalls | Should -Contain "DELETE /migrate/mirrors/$lost"
        @($script:world.mirrors.Keys) | Should -HaveCount 2
        Install-FakeWorld
        $script:world.loseCreate = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        Invoke-FakeRun -Reverse | Should -Be 5 -Because $script:lastError
        @($script:world.mirrors.Keys) | Should -BeNullOrEmpty
    }

    It 'are waited for no longer than the limit, and the failure names the limit, the server and the exporter''s log' {
        $script:world.noPush = $true
        $script:TkPushWaitSec = 0
        # Without the limit the wait polls on, and the step fails with this error instead.
        $script:polls = 0
        Mock Start-Sleep { if (++$script:polls -gt 3) { throw 'polled past the limit' } }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        (Read-State).steps['2.tenko-pair'].error | Should -BeExactly 'the exporter of dc1.corp.example.test has not pushed within 0 minutes; see its log in Program Files\Tenko\takeover\mirror\dc1\state on srv1.corp.example.test and its mirror page'
    }

    It 'are made anew and the exporter installed again with them when a reverse stops at the exporter and the run goes on (phase 2 <phase2> before the reverse)' -ForEach @(
        @{ phase2 = 'failed'; route = 'prepare$'; skip = 0 }
        @{ phase2 = 'done'; route = '^GET /migrate/runs/'; skip = 1 }
    ) {
        $script:world.failRoute = $route
        $script:world.failSkip = $skip
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        # A failure at the review leaves phase 2 done; its reverse comes first.
        if ($phase2 -eq 'done') { Invoke-FakeRun -Reverse | Should -Be 5 -Because $script:lastError }
        $script:world.failAt = 'RemoveExporter'
        Invoke-FakeRun -Reverse | Should -Be 2
        @($script:world.mirrors.Keys) | Should -BeNullOrEmpty
        (Read-State).phases['2'] | Should -Be 'failed'
        Invoke-FakeRun -Answers @('c', 'corp.example.test', 'Continue') | Should -Be 3 -Because $script:lastError
        @($script:world.mirrors.Keys) | Should -HaveCount 2
        @($script:world.exported.Values) | Should -Be @($script:world.mirrors.Keys)
    }

    It 'listed by the run under an id of another form get no DELETE' {
        $script:world.runMirrors['dc1.corp.example.test'] = [ordered]@{ server = 'dc1.corp.example.test'; mirror = '../x' }
        $script:world.failAt = 'ExportDhcp'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        @($script:world.tenkoCalls | Where-Object { $_ -like 'DELETE *' }) | Should -BeNullOrEmpty
    }
}

Describe 'The run''s scopes' {
    BeforeEach { Install-FakeWorld }

    It 'are prepared once per plan scope from the first server''s mirror, each answered prefix kept, and no phase is reported' {
        $script:world.twoScopes = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $state = Read-State
        $first = $state.mirrors['dc1.corp.example.test']
        @($script:world.tenkoCalls | Where-Object { $_ -like 'POST */prepare' }) | Should -Be @("POST /migrate/mirrors/$first/scopes/192.0.2.0%2F24/prepare", "POST /migrate/mirrors/$first/scopes/198.51.100.0%2F24/prepare")
        foreach ($cidr in '192.0.2.0/24', '198.51.100.0/24') { $state.values["prepare.$cidr"] | Should -CMatch $script:TkUuidPattern }
        $script:world.tenkoCalls | Where-Object { $_ -like 'PUT *' } | Should -BeNullOrEmpty
    }

    It 'are removed by a reverse of phase 2 right after the mirrors, and their prefixes leave the record' {
        $script:world.failRoute = '^GET /migrate/runs/'
        $script:world.failSkip = 1
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        # The failed review is reversed first, then phase 2.
        Invoke-FakeRun -Reverse | Should -Be 5 -Because $script:lastError
        Invoke-FakeRun -Reverse | Should -Be 5 -Because $script:lastError
        $calls = @($script:world.tenkoCalls)
        $state = Read-State
        $removed = [array]::IndexOf($calls, "DELETE /migrate/runs/$($state.run)/scopes/192.0.2.0%2F24")
        $removed | Should -BeGreaterThan 0
        $calls[$removed - 1] | Should -BeLike 'DELETE /migrate/mirrors/*'
        $state.values.Contains('prepare.192.0.2.0/24') | Should -BeFalse
    }

    It 'that Tenko keeps with a 409 hold no Windows step of the reverse back: a warning names the scope and the administrator''s removal' {
        $script:world.failRoute = '^GET /migrate/runs/'
        $script:world.failSkip = 1
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        Invoke-FakeRun -Reverse | Should -Be 5 -Because $script:lastError
        Mock Invoke-FakeTenko -ParameterFilter { $Method -eq 'DELETE' -and $Path -like '/migrate/runs/*/scopes/*' } {
            $refusal = [System.Exception]::new("Tenko refused DELETE $Path with 409 migrate.takeover.scope_enabled: someone else changed Tenko's switched-off scope (option set)")
            $refusal.Data['tk.status'] = 409
            $refusal.Data['tk.code'] = 'migrate.takeover.scope_enabled'
            throw $refusal
        }
        $output = @(Invoke-FakeRun -Reverse 3>&1)
        $output[-1] | Should -Be 5 -Because $script:lastError
        $state = Read-State
        $state.phases['2'] | Should -Be 'reversed'
        $warning = ($output | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message }) -join ' '
        $warning | Should -BeLike "*Tenko keeps its scope 192.0.2.0/24 (*option set)*DELETE /api/v1/migrate/runs/$($state.run)/scopes/192.0.2.0%2F24 in an administrator's session.*"
    }
}

Describe 'A value from Tenko that Windows contradicts' {
    BeforeEach { Install-FakeWorld }

    It 'a prefix that is not of the exact form stops with exit 4' {
        $script:world.badPrefix = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4
        (Read-State).values.Keys | Where-Object { $_ -like 'prepare.*' } | Should -BeNullOrEmpty
    }

    It 'a mirror id that is not of the exact form stops with exit 4' {
        $script:world.badMirror = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4
        $script:world.tasks | Should -BeNullOrEmpty
    }

    It 'a token that is not of the exact form stops with exit 4' {
        $script:world.badToken = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4
        $script:world.calls | Should -Not -Contain 'dc1|ExportDhcp'
    }

    It 'a mirror''s fingerprint that is not the pinned root stops with exit 4' {
        $script:world.fingerprint = 'cd' * 32
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4
    }

    It 'a copy of a zone that differs from a controller''s records refuses the flip with exit 4' {
        $script:world.tenkoRecordsDiffer = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4
        $script:lastError | Should -Match 'differs from dc1'
        # A difference from the PDC emulator, whose serial Tenko's copy holds, is no lag: no wait.
        Should -Invoke Start-Sleep -ParameterFilter { $Seconds -eq 30 } -Exactly 0
        @($script:world.tenkoCalls | Where-Object { $_ -match 'flip$' }) | Should -BeNullOrEmpty
        $script:world.zones['corp.example.test'].dc1.Type | Should -Be 'Primary'
    }

    It 'a configuration that differs from the bound one stops the window before any change' {
        $script:world.configChanged = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4
        $script:world.calls | Should -Not -Contain 'dc1|SetZoneUpdate'
        @($script:world.tenkoCalls | Where-Object { $_ -match 'flip$' }) | Should -BeNullOrEmpty
    }

    It 'phase 4 stops with exit 4 before any change when <case>' -ForEach @(
        @{ case = 'the mirror''s partner is not the other server''s mirror'; knob = 'partnerDiffers'; text = 'is not paired with the other DHCP server''s mirror'; last = '^GET /migrate/mirrors/[^/]+$' }
        @{ case = 'the window names another mirror for a server'; knob = 'windowNamesOther'; text = 'names no mirror of dc1\.corp\.example\.test'; last = '^GET /migrate/mirrors/[^/]+$' }
        @{ case = 'the snapshot is not the configuration the window bound'; knob = 'snapshotDiffers'; text = 'snapshot of dc1\.corp\.example\.test is not the configuration the window bound'; last = '^GET /migrate/mirrors/[^/]+/snapshot$' }
    ) {
        $script:world[$knob] = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match $text
        $script:world.tenkoCalls[-1] | Should -Match $last
        $script:world.calls | Should -Not -Contain 'dc1|SetZoneUpdate'
        $script:world.calls | Should -Not -Contain 'dc1|ConvertToSecondary'
        @($script:world.tenkoCalls | Where-Object { $_ -match 'flip$' }) | Should -BeNullOrEmpty
    }

    It 'phase 4 stops with exit 1 before any change when the state file holds no mirror of a plan server' {
        Invoke-FakeRun -Answers @('corp.example.test', 'y', '1', 'tenko.corp.example.test', 'corp.example.test', 'no') | Should -Be 3
        $path = Join-Path (Get-TkStateDir 'corp.example.test') 'state.json'
        $data = ConvertFrom-TkJson -Chars ([System.IO.File]::ReadAllText($path)).ToCharArray()
        $data.mirrors = [ordered]@{}
        [System.IO.File]::WriteAllBytes($path, (ConvertTo-TkJsonByte $data))
        $script:world.tenkoCalls.Clear()
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 1 -Because $script:lastError
        $script:lastError | Should -Match 'holds no mirror of dc1\.corp\.example\.test from this script: run -Reverse and start again'
        $script:world.tenkoCalls[-1] | Should -Match '^GET /migrate/runs/'
        $script:world.calls | Should -Not -Contain 'dc1|SetZoneUpdate'
        $script:world.calls | Should -Not -Contain 'dc1|ConvertToSecondary'
    }

    It 'phase 4 reads Tenko''s copy as typed records over its pages once it holds the PDC emulator''s serial, and flips without reading or changing a zone' {
        # The domain zone holds an AAAA, a DHCID and a TXT record too, which the copy renders.
        $script:world.records['corp.example.test'] += @(
            [pscustomobject]@{ Name = 'pc1'; Type = 'AAAA'; Data = '2001:db8::120' }
            [pscustomobject]@{ Name = 'pc1'; Type = 'DHCID'; Data = 'AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=' }
            [pscustomobject]@{ Name = 'note'; Type = 'TXT'; Data = 'v=spf1 -all' }
        )
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $calls = @($script:world.tenkoCalls)
        @($calls | Where-Object { $_ -match '^GET /dns/zones/[^/]+/records\?limit=1000&cursor=\d+$' }).Count | Should -BeGreaterThan 0
        @($calls | Where-Object { $_ -match '^GET /dns/zones/[^/?]+$' -or $_ -match '^PATCH /dns/zones' }) | Should -BeNullOrEmpty
        foreach ($zone in @($script:world.tzones.Values)) {
            $wait = [array]::IndexOf($calls, "GET /dns/zones/$($zone.id)/transfer")
            $read = [array]::IndexOf($calls, "GET /dns/zones/$($zone.id)/records?limit=1000")
            $wait | Should -BeGreaterThan ([array]::IndexOf($calls, "POST /dns/zones/$($zone.id)/transfer")) -Because $zone.name
            $read | Should -BeGreaterThan $wait -Because $zone.name
        }
        # Each is kept as the PDC emulator holds it, and the flip's serial with it.
        $kept = @((Read-State).values['records.corp.example.test'])
        $kept | Should -Contain 'pc1.corp.example.test|AAAA|2001:db8::120'
        $kept | Should -Contain 'note.corp.example.test|TXT|["v=spf1 -all"]'
        $kept | Should -Contain 'pc1.corp.example.test|DHCID|AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA='
        foreach ($zone in @($script:world.zones.Keys)) { (Read-State).values["flipserial.$zone"] | Should -Be '9' -Because $zone }
    }

    It 'phase 4 keeps the PDC emulator''s records at the flip, not Tenko''s: a TXT record''s strings with their bounds, a character of code page 1252''s 80 to 9F as unrendered, and an address in any form in one form' {
        $script:world.records['corp.example.test'] += @(
            [pscustomobject]@{ Name = 'note'; Type = 'TXT'; Data = @('first part', 'second part') }
            [pscustomobject]@{ Name = 'path'; Type = 'TXT'; Data = @('back\slash', "tab`there") }
            [pscustomobject]@{ Name = 'pc2'; Type = 'AAAA'; Data = '2001:db8:0:0:1:0:0:1' }
            [pscustomobject]@{ Name = 'cafe'; Type = 'TXT'; Wire = @('61 c3 a9 62') }
            # U+20AC in UTF-8, which Resolve-DnsName also answers for the single octet 80.
            [pscustomobject]@{ Name = 'euro'; Type = 'TXT'; Wire = @('61 e2 82 ac 62') }
            # A later string that is not UTF-8, and U+FFFD in the server cmdlet's first string.
            [pscustomobject]@{ Name = 'later'; Type = 'TXT'; Wire = @('6f 6b', '61 e9 62') }
            [pscustomobject]@{ Name = 'bad'; Type = 'TXT'; Wire = @('61 ef bf bd') }
        )
        $script:world.tenkoData['note|TXT'] = @('from Tenko')
        $script:world.tenkoData['pc2|AAAA'] = '2001:db8::1:0:0:1'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $kept = @((Read-State).values['records.corp.example.test'])
        $kept | Should -Contain 'note.corp.example.test|TXT|["first part","second part"]'
        $kept | Should -Contain 'path.corp.example.test|TXT|["back\\slash","tab\u0009here"]'
        $kept | Should -Contain 'pc2.corp.example.test|AAAA|2001:db8::1:0:0:1'
        $kept | Should -Contain 'cafe.corp.example.test|TXT|["a\u00e9b"]'
        $kept | Should -Contain 'euro.corp.example.test|TXT|unrendered: not read'
        $kept | Should -Contain 'later.corp.example.test|TXT|unrendered: not read'
        $kept | Should -Contain 'bad.corp.example.test|TXT|unrendered: not read'
    }

    It 'phase 4 runs whole in a culture with another calendar: the freeze''s time reads back alike' {
        $culture = [System.Threading.Thread]::CurrentThread.CurrentCulture
        try {
            [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::new('th-TH')
            Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        } finally { [System.Threading.Thread]::CurrentThread.CurrentCulture = $culture }
        (Read-State).values.frozen_at | Should -Match '^\d+$'
    }

    It 'phase 4 compares with the cmdlets only A, AAAA, CNAME, PTR, NS, MX, SRV and DHCID: a CAA record and TXT records they cannot read exactly do not stop it' {
        $script:world.records['corp.example.test'] += @(
            [pscustomobject]@{ Name = '@'; Type = 'CAA'; Data = '0 issue "ca.example.net"' }
            [pscustomobject]@{ Name = 'bin'; Type = 'TXT'; Wire = @('6f 6b', '61 e9 62') }
            [pscustomobject]@{ Name = 'note'; Type = 'TXT'; Data = @('v=spf1 -all') }
        )
        $script:world.tenkoData['note|TXT'] = @('V=spf1 -all')
        $script:world.txtUnread = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        @($script:world.tzones.Values | Where-Object { $_.kind -eq 'primary' }).Count | Should -Be 3
    }

    It 'phase 4 stops with exit 4 before any change when <case>' -ForEach @(
        @{ case = 'a DHCID record differs in case only'; records = @([pscustomobject]@{ Name = 'pc1'; Type = 'DHCID'; Data = 'AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=' }); tenko = @{ 'pc1|DHCID' = 'aAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=' }; knob = ''; cursor = ''; text = 'differs from dc1\.corp\.example\.test in 2 records' }
        @{ case = 'the PDC emulator answers no start of authority names'; records = @(); tenko = @{}; knob = 'soaUnread'; cursor = ''; text = 'the start of authority of \S+ on dc1\.corp\.example\.test cannot be read; the flip of \S+ is refused' }
        @{ case = 'a controller''s DHCID record cannot be read'; records = @([pscustomobject]@{ Name = 'pc1'; Type = 'DHCID'; Data = 'AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=' }); tenko = @{}; knob = 'dhcidUnread'; cursor = ''; text = 'the DHCID record at pc1\.corp\.example\.test on dc1\.corp\.example\.test cannot be read in full' }
        @{ case = 'Tenko names a cursor that ends in a newline'; records = @(); tenko = @{}; knob = ''; cursor = 'malformed'; text = 'not of the exact form' }
        @{ case = 'Tenko names a cursor a second time'; records = @(); tenko = @{}; knob = ''; cursor = 'repeated'; text = 'one it named before' }
        @{ case = 'Tenko names more pages than a zone the flip takes holds'; records = @(); tenko = @{}; knob = ''; cursor = 'endless'; text = 'more pages of the records of corp\.example\.test' }
    ) {
        $script:world.records['corp.example.test'] += $records
        foreach ($key in $tenko.Keys) { $script:world.tenkoData[$key] = $tenko[$key] }
        if ($knob) { $script:world[$knob] = $true }
        $script:world.cursorForm = $cursor
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match $text
        @($script:world.tenkoCalls | Where-Object { $_ -match 'flip$' }) | Should -BeNullOrEmpty
        $script:world.calls | Should -Not -Contain 'dc1|ConvertToSecondary'
        $script:world.calls | Should -Not -Contain 'dc2|ConvertToSecondary'
    }

    It 'phase 4 takes and compares a zone again while a controller has not polled the directory yet, and flips once the copies agree' {
        $script:world.lateRegistration = @{ Zone = 'corp.example.test'; Record = [pscustomobject]@{ Name = 'pc9'; Type = 'A'; Data = '192.0.2.129' }; Reads = 3 }
        $out = @(Invoke-FakeRun -Answers $script:FirstSitting 6>&1)
        $out[-1] | Should -Be 3 -Because $script:lastError
        ($out -join "`n") | Should -Match 'differs from dc2\.corp\.example\.test in 1 records .*a controller may not have read the directory yet: the copy is taken and compared again in 30 seconds'
        @((Read-State).values['records.corp.example.test']) | Should -Contain 'pc9.corp.example.test|A|192.0.2.129'
        @($script:world.tenkoCalls | Where-Object { $_ -match 'flip$' }).Count | Should -Be $script:world.tzones.Count
    }

    It 'phase 4 flips no zone and stops with exit 4 when a later zone still differs on a controller twice the directory polling interval after the freeze, and names the next step' {
        # The reverse zone comes after the domain zone, which agrees at once.
        $script:world.lateRegistration = @{ Zone = '2.0.192.in-addr.arpa'; Record = [pscustomobject]@{ Name = '129'; Type = 'PTR'; Data = 'pc9.corp.example.test' }; Reads = 1000 }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4
        $script:lastError | Should -Match "^Tenko's copy of 2\.0\.192\.in-addr\.arpa differs from dc2\.corp\.example\.test in 1 records .*; no zone is flipped and nothing changed on Windows: run the script again once the controllers agree \(compared until 360 seconds after the freeze, twice the controllers' longest directory polling interval of 180 seconds\)$"
        # The quiet period's 200 seconds, then a round every 30 seconds while the next ends by 360.
        Should -Invoke Start-Sleep -ParameterFilter { $Seconds -eq 30 } -Exactly 5
        @($script:world.tenkoCalls | Where-Object { $_ -match 'flip$' }) | Should -BeNullOrEmpty
    }

    It 'phase 4 says which zones are flipped and what to run when a later zone differs at its last comparison' {
        # The reverse zone agrees in the first round and differs at the comparison before its flip.
        $script:world.appearsLate = @{ Zone = '2.0.192.in-addr.arpa'; Record = [pscustomobject]@{ Name = '129'; Type = 'PTR'; Data = 'pc9.corp.example.test' }; Reads = 1 }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4
        $script:lastError | Should -Match "^Tenko's copy of 2\.0\.192\.in-addr\.arpa differs from dc2\.corp\.example\.test in 1 records .*; the flip of 2\.0\.192\.in-addr\.arpa is refused, and the zones before it in this sitting, if any, are flipped on Tenko while Windows still holds them: run the script again at once, or run it with -Reverse$"
        @($script:world.tzones.Values | Where-Object { $_.kind -eq 'primary' } | ForEach-Object { $_.name }) | Should -Be @('corp.example.test')
    }

    It 'phase 4 converts no zone that a controller wrote to after Tenko''s flip, and names the records Tenko lacks' {
        $script:world.windowsWrite = @{ Zone = 'corp.example.test'; Record = [pscustomobject]@{ Name = 'pc8'; Type = 'A'; Data = '192.0.2.128' } }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4
        $script:lastError | Should -Match "^dc1\.corp\.example\.test holds 1 records of corp\.example\.test that Tenko's copy lacks \(first: pc8\.corp\.example\.test\|A\|192\.0\.2\.128\), written after Tenko's flip; its conversion would drop them"
        $script:world.calls | Should -Not -Contain 'dc1|convert'
        $script:world.zones['corp.example.test'].dc1.Type | Should -Be 'Primary'
    }

    It 'phase 4 makes the other controller a secondary of Tenko by <step> when it <holds> after the PDC emulator''s conversion' -ForEach @(
        @{ unloaded = ''; step = 'convert'; holds = 'still holds its loaded directory copy'; full = @('dc1|full-transfer', 'dc2|full-transfer') }
        @{ unloaded = 'dc2'; step = 'add'; holds = 'holds no copy'; full = @('dc1|full-transfer') }
    ) {
        $script:world.unloadedOn = $unloaded
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        @($script:world.calls | Where-Object { $_ -match '\|(convert|add)$' }) | Should -Be (@('dc1|convert', "dc2|$step") * 3)
        # A converted copy keeps its own serial: each takes Tenko's copy in full at once.
        @($script:world.calls | Where-Object { $_ -match '\|full-transfer$' }) | Should -Be ($full * 3)
        foreach ($zone in @($script:world.zones.Keys)) { $script:world.zones[$zone].dc2.Type | Should -Be 'Secondary' -Because $zone }
    }

    It 'phase 4 reads the PDC emulator''s serial anew each round, so Tenko''s copy of a zone that changed meanwhile is taken' {
        $script:world.serialMoves = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        @($script:world.tenkoCalls | Where-Object { $_ -match 'flip$' }).Count | Should -Be $script:world.tzones.Count
    }

    It 'phase 4 stops with exit 4 before any change when Tenko''s copy does not reach the PDC emulator''s serial' {
        $script:world.transferLags = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match 'Tenko did not receive corp\.example\.test from dc1\.corp\.example\.test within a minute'
        @($script:world.tenkoCalls | Where-Object { $_ -match 'records|flip$' }) | Should -BeNullOrEmpty
        $script:world.calls | Should -Not -Contain 'dc1|ConvertToSecondary'
    }

    It 'phase 4 meets Tenko''s refusal of a zone''s changed transfer settings before any conversion on Windows' {
        $script:world.transferChanged = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:lastError | Should -Match 'migrate\.run\.transfer'
        $script:world.calls | Should -Not -Contain 'dc1|ConvertToSecondary'
        $script:world.calls | Should -Not -Contain 'dc2|ConvertToSecondary'
    }

    It 'phase 4 checks the configuration again when it resumes, after a window a person replaced' {
        $script:world.failRoute = 'flip$'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        (Read-State).steps['4.configuration'].state | Should -Be 'done'
        $script:world.snapshotDiffers = $true
        $script:world.tenkoCalls.Clear()
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match 'is not the configuration the window bound'
        @($script:world.tenkoCalls | Where-Object { $_ -match 'flip$' }) | Should -BeNullOrEmpty
    }

    It 'phase 4 resumed after Tenko''s flip does not check the configuration again, whose stop would say that nothing changed' {
        $script:world.failAt = 'ConvertToSecondary'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        (Read-State).steps['4.tenko-flip'].state | Should -Be 'done'
        $script:world.snapshotDiffers = $true
        $script:world.tenkoCalls.Clear()
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 3 -Because $script:lastError
        $script:lastError | Should -Not -Match 'before any change'
        @($script:world.tenkoCalls | Where-Object { $_ -match '/snapshot$' }) | Should -BeNullOrEmpty
    }

    It 'phase 2 refuses to prepare a run whose window was started, and creates nothing' {
        $script:world.window = [ordered]@{ started_by = 'admin'; started_at = '2026-11-21T10:00:00Z'; mirrors = @() }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 1
        $script:lastError | Should -Be "the run's window was started: this run prepares nothing again; run -Reverse to its start, have a person close the run, then start a new one"
        @($script:world.mirrors.Keys) | Should -BeNullOrEmpty
        @($script:world.tzones.Keys) | Should -BeNullOrEmpty
        $script:world.calls | Should -Not -Contain 'tenko|mirror'
    }

    It 'the reverse of phase 2 deletes the run''s mirrors and zones although its window was started' {
        Invoke-FakeRun -Answers @('corp.example.test', 'y', '1', 'tenko.corp.example.test', 'corp.example.test', 'no') | Should -Be 3
        $script:world.window | Should -Not -BeNullOrEmpty
        @($script:world.mirrors.Keys).Count | Should -Be 2
        foreach ($phase in 3, 2) { Invoke-FakeRun -Reverse | Should -Be 5 -Because "phase $phase is reversed ($script:lastError)" }
        @($script:world.mirrors.Keys) | Should -BeNullOrEmpty
        @($script:world.tzones.Keys) | Should -BeNullOrEmpty
        (Read-State).phases['2'] | Should -Be 'reversed'
    }

    It 'different leases do not stop the window' {
        $script:world.raw.leases = @{ '192.0.2.0' = @([pscustomobject]@{ IPAddress = [pscustomobject]@{ IPAddressToString = '192.0.2.101' }; ClientId = '00-00-5e-00-53-11'; HostName = 'pc9'; AddressState = 'Active'; LeaseExpiryTime = '2026-11-21T12:00:00Z' }) }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
    }

    It 'a later sitting whose locator answer differs from the discovery''s stops before any session' {
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:world.locator = @{ name = 'dc9.corp.example.test'; address = '203.0.113.9' }
        $script:world.calls.Clear()
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 4
        $script:world.calls | Should -BeNullOrEmpty
    }

    It 'a controller that resolves to an address the discovery did not record stops before any session' {
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:world.addresses['dc2.corp.example.test'] = @('203.0.113.12')
        $script:world.calls.Clear()
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 4
        $script:world.calls | Should -BeNullOrEmpty
    }

    It 'a controller address to restore is checked against the sitting''s own discovery, never the state file''s' {
        $readings = [ordered]@{ controllers = @([ordered]@{ addresses = @('203.0.113.9') }); values = @('NoTransfer') }
        $script:TkFresh = @{ controllers = @(@{ addresses = @('192.0.2.11') }) }
        { Assert-TkRestoreValue -Readings $readings -Value '203.0.113.9' -Class address } | Should -Throw '*not one the discovery recorded*'
        { Assert-TkRestoreValue -Readings $readings -Value 'TransferAnyServer' -Class discovered } | Should -Throw '*not one the discovery recorded*'
        { Assert-TkRestoreValue -Readings $readings -Value '192.0.2.11' -Class address } | Should -Not -Throw
    }
}

Describe 'Tenko''s compare in the DNS window' {
    # The fake answers in the shape of fixtures/zone-compare-report.json, which the route's own
    # tests write; per 'zone|dc' a queue of answers, the last one kept.
    BeforeEach { Install-FakeWorld }

    It 'stops with exit 4 before any flip, the zones set back, when a controller is <state> at the compare just before the flip' -ForEach @(
        @{ state = 'differs'; text = "^Tenko's compare of corp\.example\.test: dc2\.corp\.example\.test differs, 1 records only it holds and 1 only Tenko holds \(first: controller t3\.corp\.example\.test TXT `"x`" `"a\\226\\130\\172b`"; tenko t3\.corp\.example\.test TXT `"x`" `"a\\128b`"\); the flip of corp\.example\.test is refused" }
        @{ state = 'refused'; text = "^Tenko's compare of corp\.example\.test: dc2\.corp\.example\.test refused \(192\.0\.2\.13:53 refused the transfer \(RCODE 5\)\), 0 records only it holds and 0 only Tenko holds; its transfer list does not name Tenko \(192\.0\.2\.53\): set it with Set-DnsServerPrimaryZone -ComputerName dc2\.corp\.example\.test -Name corp\.example\.test -SecureSecondaries TransferToSecureServers -SecondaryServers 192\.0\.2\.53, then run the script again; the flip of" }
        @{ state = 'failed'; text = '^Tenko''s compare of corp\.example\.test: dc2\.corp\.example\.test failed \(no connection to 192\.0\.2\.15:53 in time\), .*; bring it back, or demote it, then collect and approve the plan again; the flip of corp\.example\.test is refused' }
        @{ state = 'not_tried'; text = '^Tenko''s compare of corp\.example\.test: dc2\.corp\.example\.test not_tried, .*; bring it back, or demote it, then collect and approve the plan again; the flip of corp\.example\.test is refused' }
    ) {
        $script:world.compare['corp.example.test|dc2'] = @('equal', $state)
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match $text
        @($script:world.tenkoCalls | Where-Object { $_ -match 'flip$' }) | Should -BeNullOrEmpty
        foreach ($zone in @($script:world.zones.Keys)) { foreach ($dc in 'dc1', 'dc2') { $script:world.zones[$zone][$dc].Update | Should -Be 'NonsecureAndSecure' -Because "$zone on $dc" } }
    }

    It 'takes a compare that answers after one request''s 30 s as a result: the call waits the route''s 120 s and a margin' {
        $script:world.compareTakes = 60
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        @($script:world.tzones.Values | Where-Object { $_.kind -eq 'primary' }).Count | Should -Be 3
    }

    It 'stops with exit 4 before any flip, the zones set back, when a compare never answers: no result never passes' {
        $script:world.compareTakes = 100000
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match '^Tenko gave no answer to the compare of the zone \S+ within 150 seconds, .*run the script again'
        @($script:world.tenkoCalls | Where-Object { $_ -match 'flip$' }) | Should -BeNullOrEmpty
        foreach ($zone in @($script:world.zones.Keys)) { foreach ($dc in 'dc1', 'dc2') { $script:world.zones[$zone][$dc].Update | Should -Be 'NonsecureAndSecure' -Because "$zone on $dc" } }
    }

    It 'refuses a controller that refuses the transfer at once, without a wait' {
        $script:world.compare['corp.example.test|dc2'] = @('refused')
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match 'its transfer list does not name Tenko .*; no zone is flipped and nothing changed on Windows'
        Should -Invoke Start-Sleep -ParameterFilter { $Seconds -eq 30 } -Exactly 0
    }

    It 'compares again every 30 seconds while a controller is <state>, and flips once it is equal' -ForEach @(
        @{ state = 'differs' }, @{ state = 'failed' }, @{ state = 'not_tried' }
    ) {
        $script:world.compare['corp.example.test|dc2'] = @($state, $state, 'equal')
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        Should -Invoke Start-Sleep -ParameterFilter { $Seconds -eq 30 } -Exactly 2
        @($script:world.tzones.Values | Where-Object { $_.kind -eq 'primary' }).Count | Should -Be 3
    }

    It 'stops when the PDC emulator differs, without a wait: Tenko''s copy holds its serial' {
        $script:world.compare['corp.example.test|dc1'] = @('differs')
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match '^Tenko''s compare of corp\.example\.test: dc1\.corp\.example\.test differs'
        Should -Invoke Start-Sleep -ParameterFilter { $Seconds -eq 30 } -Exactly 0
    }

    It 'compares again when the PDC emulator differs at another serial than the one waited for' {
        $script:world.compare['corp.example.test|dc1'] = @(@{ state = 'differs'; serial = 8 }, 'equal')
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        Should -Invoke Start-Sleep -ParameterFilter { $Seconds -eq 30 } -Exactly 1
    }

    It 'stops with exit 4 when Tenko''s report names no result for a controller that hosts the zone (<case>)' -ForEach @(
        @{ case = 'dc2 left out'; knob = ''; text = 'names no result for dc2\.corp\.example\.test' }
        @{ case = 'no list of controllers'; knob = 'compareNoList'; text = 'names no result for dc1\.corp\.example\.test' }
    ) {
        if ($knob) { $script:world[$knob] = $true } else { $script:world.compare['corp.example.test|dc2'] = @('omitted') }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match "^Tenko's compare of corp\.example\.test $text; run the script again; no zone is flipped"
        Should -Invoke Start-Sleep -ParameterFilter { $Seconds -eq 30 } -Exactly 0
    }

    It 'does not convert a zone when Tenko''s report after the flip names no result for a controller' {
        $script:world.compare['corp.example.test|dc2'] = @('equal', 'equal', 'omitted')
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match 'names no result for dc2\.corp\.example\.test; run the script again; corp\.example\.test is not converted$'
        $script:world.calls | Should -Not -Contain 'dc1|convert'
    }

    It 'does not convert a zone a controller differs from after the flip without counts' {
        $script:world.compare['corp.example.test|dc2'] = @('equal', 'equal', @{ state = 'differs'; only_controller = $null; only_tenko = $null })
        $script:world.tenkoWrites = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match 'dc2\.corp\.example\.test differs, 0 records only it holds and 0 only Tenko holds .*; a difference without counts cannot be judged: run the script again; corp\.example\.test is not converted$'
    }

    It 'asks again every 5 seconds while <case>, and goes on' -ForEach @(
        @{ case = 'another compare runs on the node (429)'; knob = 'compareBusy' }
        @{ case = 'its report is of a serial behind the transfer waited for'; knob = 'compareLags' }
    ) {
        $script:world[$knob] = 2
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        Should -Invoke Start-Sleep -ParameterFilter { $Seconds -eq 5 } -Exactly 2
    }

    It 'stops with exit 4 when Tenko answers 429 for two minutes' {
        $script:world.compareBusy = 1000
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match '^Tenko gave no compare of the zone \S+ in two minutes of asking'
        Should -Invoke Start-Sleep -ParameterFilter { $Seconds -eq 5 } -Exactly 24
        @($script:world.tenkoCalls | Where-Object { $_ -match 'flip$' }) | Should -BeNullOrEmpty
    }

    It 'stops with exit 4 when a controller the discovery did not record with the zone holds it' {
        $script:world.zones['corp.example.test'].Remove('dc2')
        $script:world.compare['corp.example.test|dc2'] = @('equal')
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match '^Tenko''s compare of corp\.example\.test: dc2\.corp\.example\.test equal, .*; it hosts the zone, which the discovery did not record: collect the plan again'
    }

    It 'takes the refusal of a controller that does not host the zone, and adds it a secondary' {
        $script:world.zones['corp.example.test'].Remove('dc2')
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        @($script:world.updates | Where-Object { $_ -like 'dc2|corp.example.test|*' }) | Should -BeNullOrEmpty -Because 'the freeze is of the zone''s hosts'
        $script:world.zones['corp.example.test'].dc2.Type | Should -Be 'Secondary'
    }

    It 'names a zone gone from a controller since the freeze as gone, before Tenko''s compare' {
        Mock Invoke-FakeRemote -ParameterFilter { $Name -eq 'ReadZone' -and $Server -like 'dc2*' } { }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match '^corp\.example\.test is missing on dc2\.corp\.example\.test since the freeze; the flip of corp\.example\.test is refused'
        @($script:world.tenkoCalls | Where-Object { $_ -match 'compare$' }).Count | Should -Be 3 -Because 'only the first round compared'
    }

    It 'stops before the flip when Tenko''s copy took another transfer after the compare' {
        Mock Invoke-FakeTenko -ParameterFilter { $Path -like '/dns/zones/*/transfer' -and $Method -eq 'GET' -and (Get-PSCallStack).FunctionName -notcontains 'Wait-TkZoneCopy' } { [ordered]@{ serial = 8; running = $false } }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match '^corp\.example\.test changed on Tenko or on dc1\.corp\.example\.test after the compare \(serial 8 on Tenko, 7 on dc1\.corp\.example\.test, 7 compared\); the flip of corp\.example\.test is refused'
    }

    It 'stops before the flip when the PDC emulator''s serial moved after the compare' {
        Mock Invoke-FakeRemote -ParameterFilter { $Name -eq 'ReadSoa' -and (Get-PSCallStack).FunctionName -notcontains 'Wait-TkZoneCopy' -and (Get-PSCallStack).FunctionName -notcontains 'Get-TkZoneReturn' } { @{ Mname = 'dc1.corp.example.test.'; Rname = 'hostmaster.corp.example.test.'; Serial = '8'; Timers = '900 600 86400 3600 3600' } }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match '^corp\.example\.test changed on Tenko or on dc1\.corp\.example\.test after the compare \(serial 7 on Tenko, 8 on dc1\.corp\.example\.test, 7 compared\)'
        @($script:world.tenkoCalls | Where-Object { $_ -match 'flip$' }) | Should -BeNullOrEmpty
    }

    It 'stops before any flip when the first comparison of every zone runs past its budget' {
        # 200 + 2 x 180 + 3 x 150 = 1010 seconds from the freeze; the clock jumps past it at the first compare.
        Mock Get-TkUtcNow { $script:world.epoch.AddSeconds($script:world.slept + $(if (@($script:world.tenkoCalls | Where-Object { $_ -match 'compare$' }).Count -gt 0) { 1000 } else { 0 })) }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match '^the first comparison of every zone ran until 1200 seconds after the freeze, past its budget of 1010 seconds; no zone is flipped and nothing changed on Windows'
        @($script:world.tenkoCalls | Where-Object { $_ -match 'flip$' }) | Should -BeNullOrEmpty
    }

    It 'stops before a zone''s flip once the comparisons before the flips run past their budget: the zones flipped stay frozen, the rest are set back' {
        # 3 x 150 = 450 seconds from the end of the first comparison; the clock jumps past it at the first flip.
        Mock Get-TkUtcNow { $script:world.epoch.AddSeconds($script:world.slept + $(if (@($script:world.tzones.Values | Where-Object { $_.kind -eq 'primary' }).Count -gt 0) { 1000 } else { 0 })) }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match '^the comparisons before the flips have run for 1000 seconds, past their budget of 450 seconds; the flip of 2\.0\.192\.in-addr\.arpa is refused'
        @($script:world.tzones.Values | Where-Object { $_.kind -eq 'primary' } | ForEach-Object { $_.name }) | Should -Be @('corp.example.test')
        $script:world.zones['corp.example.test'].dc2.Update | Should -Be 'None'
        $script:world.zones['2.0.192.in-addr.arpa'].dc2.Update | Should -Be 'NonsecureAndSecure'
    }

    It 'does not convert a zone a controller holds records of that Tenko lacks after the flip' {
        $script:world.compare['corp.example.test|dc2'] = @('equal', 'equal', @{ state = 'differs'; only_controller = 1; only_tenko = 0 })
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match 'dc2\.corp\.example\.test differs, 1 records only it holds and 0 only Tenko holds .*; the records only it holds were written there after Tenko''s flip, and its conversion would drop them: add them on Tenko, or run the script with -Reverse, then run it again; corp\.example\.test is not converted$'
        $script:world.calls | Should -Not -Contain 'dc1|convert'
    }

    It 'converts a zone a controller lacks records of that Tenko took after its flip' {
        $script:world.compare['corp.example.test|dc1'] = @('equal', 'equal', @{ state = 'differs'; only_controller = 0; only_tenko = 1 })
        $script:world.tenkoWrites = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:world.zones['corp.example.test'].dc1.Type | Should -Be 'Secondary'
    }

    It 'does not convert a zone whose PDC emulator lost a record after the compare while Tenko took no write' {
        $script:world.compare['corp.example.test|dc1'] = @('equal', 'equal', @{ state = 'differs'; only_controller = 0; only_tenko = 1 })
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match "^Tenko's compare of corp\.example\.test: dc1\.corp\.example\.test differs, 0 records only it holds and 1 only Tenko holds .*; Tenko took no write since its flip, so the records only Tenko holds were deleted on Windows after the compare, and its conversion would bring them back: delete them on Tenko or put them back on Windows, or run the script with -Reverse, then run it again; corp\.example\.test is not converted$"
        $script:world.calls | Should -Not -Contain 'dc1|ConvertToSecondary'
        Should -Invoke Start-Sleep -ParameterFilter { $Seconds -eq 30 } -Exactly 0
    }

    It 'waits one directory poll for another controller to follow such a deletion, then stops' {
        $script:world.compare['corp.example.test|dc2'] = @('equal', 'equal', @{ state = 'differs'; only_controller = 0; only_tenko = 1 })
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match 'dc2\.corp\.example\.test differs, 0 records only it holds and 1 only Tenko holds'
        Should -Invoke Start-Sleep -ParameterFilter { $Seconds -eq 30 } -Exactly 6
    }

    It 'stops at a name server at the apex outside the plan before the flip, and takes it after the flip, where Tenko''s compare leaves the apex NS set out' {
        $ns = [pscustomobject]@{ Name = '@'; Type = 'NS'; Data = 'ns9.example.net' }
        $script:world.records['corp.example.test'] += $ns
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match '^Tenko''s compare of corp\.example\.test: dc1\.corp\.example\.test differs, 1 records only it holds .*\(first: controller corp\.example\.test\. NS ns9\.example\.net\.\)'
        Install-FakeWorld
        $script:world.failAt = 'ConvertToSecondary'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2 -Because $script:lastError
        $script:world.records['corp.example.test'] += $ns
        Invoke-FakeRun -Answers @('c', 'corp.example.test', 'Continue') | Should -Be 3 -Because $script:lastError
        $script:world.zones['corp.example.test'].dc1.Type | Should -Be 'Secondary'
    }

    It 'flips back a zone Tenko holds as primary while a controller takes updates again, when Tenko took no write since its flip, then takes it like any other' {
        $script:world.failAt = 'ConvertToSecondary'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2 -Because $script:lastError
        # As a reverse without Tenko leaves it: Windows takes updates again, and a record more.
        $script:world.zones['corp.example.test'].dc1.Update = 'NonsecureAndSecure'
        $script:world.compare['corp.example.test|dc1'] = @(@{ state = 'differs'; only_controller = 1; only_tenko = 0 }, 'equal')
        $script:world.tenkoCalls.Clear()
        # The sitting ends after the flip back; the next one checks the configuration again and flips.
        $out = @(Invoke-FakeRun -Answers @('c', 'corp.example.test', 'Continue') 3>&1 6>&1)
        $out[-1] | Should -Be 3 -Because $script:lastError
        $script:lastError | Should -Match '^corp\.example\.test is a secondary of the PDC emulator on Tenko again, .*run the script again to check the configuration and take it$'
        ($out -join "`n") | Should -Not -Match 'The step 4\.freeze failed'
        @($script:world.tenkoCalls | Where-Object { $_ -match '/snapshot$' }) | Should -BeNullOrEmpty
        Invoke-FakeRun -Answers @('c', 'corp.example.test', 'Continue') | Should -Be 3 -Because $script:lastError
        @($script:world.tenkoCalls | Where-Object { $_ -match '/snapshot$' }) | Should -Not -BeNullOrEmpty -Because 'the configuration is checked again before the zone''s flip'
        $calls = @($script:world.tenkoCalls | Where-Object { $_ -match 'flip$' })
        $calls.Count | Should -Be 2 -Because 'flipped back, then flipped again'
        $script:world.zones['corp.example.test'].dc2.Type | Should -Be 'Secondary'
        (Read-State).values['flipserial.corp.example.test'] | Should -Be '9'
    }

    It 'reverses truthfully after a sitting that flipped a zone back: every zone a secondary on Tenko again and every controller set back' {
        $script:world.failAt = 'ConvertToSecondary'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2 -Because $script:lastError
        $script:world.zones['corp.example.test'].dc1.Update = 'NonsecureAndSecure'
        Invoke-FakeRun -Answers @('c', 'corp.example.test', 'Continue') | Should -Be 3 -Because $script:lastError
        Invoke-FakeRun -Reverse | Should -Be 5 -Because $script:lastError
        (Read-State).phases['4'] | Should -Be 'reversed'
        @($script:world.tzones.Values | Where-Object { $_.kind -eq 'primary' } | ForEach-Object { $_.name }) | Should -BeNullOrEmpty
        foreach ($zone in @($script:world.zones.Keys)) { foreach ($dc in 'dc1', 'dc2') { $script:world.zones[$zone][$dc].Update | Should -Be 'NonsecureAndSecure' -Because "$zone on $dc" } }
    }

    It 'flips back such a zone when Tenko took writes but every controller holds what it holds' {
        $script:world.failAt = 'ConvertToSecondary'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2 -Because $script:lastError
        $script:world.zones['corp.example.test'].dc1.Update = 'NonsecureAndSecure'
        $script:world.tenkoWrites = $true
        Invoke-FakeRun -Answers @('c', 'corp.example.test', 'Continue') | Should -Be 3 -Because $script:lastError
        @($script:world.tzones.Values | Where-Object { $_.name -eq 'corp.example.test' })[0].kind | Should -Be 'secondary'
    }

    It 'stops for a person when a controller is a secondary of Tenko already, though Tenko took no write' {
        $script:world.failAt = 'ConvertToSecondary'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2 -Because $script:lastError
        $script:world.zones['corp.example.test'].dc1.Update = 'NonsecureAndSecure'
        $script:world.zones['corp.example.test'].dc2.Type = 'Secondary'
        Invoke-FakeRun -Answers @('c', 'corp.example.test', 'Continue') | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match '^corp\.example\.test is primary on Tenko while a controller takes updates for it again'
        @($script:world.tzones.Values | Where-Object { $_.name -eq 'corp.example.test' })[0].kind | Should -Be 'primary'
    }

    It 'keeps the deletion rule after the flip when the flip''s serial was not recorded' {
        $script:world.failAt = 'ConvertToSecondary'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2 -Because $script:lastError
        $path = Join-Path (Get-TkStateDir 'corp.example.test') 'state.json'
        $data = Read-State
        $data.values.Remove('flipserial.corp.example.test')
        [System.IO.File]::WriteAllBytes($path, (ConvertTo-TkJsonByte $data))
        $script:world.tenkoWrites = $true
        $script:world.compare['corp.example.test|dc1'] = @(@{ state = 'differs'; only_controller = 0; only_tenko = 1 })
        Invoke-FakeRun -Answers @('c', 'corp.example.test', 'Continue') | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match 'the records only Tenko holds were deleted on Windows after the compare'
    }

    It 'stops for a person when Tenko took writes since its flip of a zone a controller takes updates for again, and names both ways out' {
        $script:world.failAt = 'ConvertToSecondary'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2 -Because $script:lastError
        $script:world.zones['corp.example.test'].dc1.Update = 'NonsecureAndSecure'
        # Tenko deleted a record since its flip: its serial moved, and only a controller holds it.
        $script:world.tenkoWrites = $true
        $script:world.compare['corp.example.test|dc1'] = @(@{ state = 'differs'; only_controller = 1; only_tenko = 0 })
        $out = @(Invoke-FakeRun -Answers @('c', 'corp.example.test', 'Continue') 3>&1 6>&1)
        $out[-1] | Should -Be 4 -Because $script:lastError
        # Its own text names the ways out: no "stays frozen", no -Reverse from the step runner.
        ($out -join "`n") | Should -Not -Match '(?m)^corp\.example\.test stays frozen|The step 4\.freeze failed'
        $script:lastError | Should -Match '^corp\.example\.test is primary on Tenko while a controller takes updates for it again, .*dc1\.corp\.example\.test differs, 1 records only it holds and 0 only Tenko holds.*Write on Windows what Tenko holds, or remove it on Tenko, until every controller is equal, then run the script again; or flip it back in an administrator''s session with: tenko dns zone flip corp\.example\.test --to secondary --primary 192\.0\.2\.11, which keeps what Windows holds'
        @($script:world.tzones.Values | Where-Object { $_.name -eq 'corp.example.test' })[0].kind | Should -Be 'primary'
    }
}

Describe 'Tenko''s list of zones past one page' {
    # A hundred other zones of the run come first, at 100 a page: the plan's zones are on page 2.
    BeforeEach {
        Install-FakeWorld
        $script:world.zonePage = 100
        foreach ($i in 1..100) { $id = [guid]::NewGuid().ToString(); $script:world.tzones[$id] = [ordered]@{ id = $id; name = "z$i.other.example.test"; kind = 'secondary'; served = $false; body = '' } }
    }

    It 'finds each plan zone on the second page and creates none twice' {
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:world.tzones.Count | Should -Be 103
        @($script:world.tzones.Values | Where-Object { $_.kind -eq 'primary' }).Count | Should -Be 3
    }

    It 'leaves a zone Tenko holds as primary on the second page frozen at a stop' {
        $script:world.appearsLate = @{ Zone = '2.0.192.in-addr.arpa'; Record = [pscustomobject]@{ Name = '129'; Type = 'PTR'; Data = 'pc9.corp.example.test' }; Reads = 1 }
        $out = @(Invoke-FakeRun -Answers $script:FirstSitting 3>&1)
        $out[-1] | Should -Be 4 -Because $script:lastError
        $script:lastError | Should -Match 'the flip of 2\.0\.192\.in-addr\.arpa is refused'
        foreach ($dc in 'dc1', 'dc2') { $script:world.zones['corp.example.test'][$dc].Update | Should -Be 'None' -Because $dc }
        @($out | Where-Object { "$_" -like 'corp.example.test stays frozen on every controller: Tenko holds it as primary*' }).Count | Should -Be 1
    }
}

Describe 'The names the freeze cost' {
    # The DHCP server does not retry an update the frozen zone refused, and its lease still
    # says registered (lab, E2b and E2c). After the conversions the script reads each DHCP
    # server's leases and lists every named lease whose names Tenko's copy lacks, whatever its
    # time; it writes nothing to DNS.
    BeforeAll {
        function Get-TestLease { param([string]$Name, [string]$Ip) return @{ Ip = $Ip; Client = '00-00-5e-00-53-99'; Name = $Name } }
        function Read-LostName { @(Get-Content -LiteralPath (Join-Path (Get-TkStateDir 'corp.example.test') 'lost-names.txt')) }
    }
    BeforeEach { Install-FakeWorld }

    It 'lists after the conversions each named lease whose A or PTR Tenko lacks, once for the failover pair, and writes the list to lost-names.txt' {
        $script:world.records['corp.example.test'] += [pscustomobject]@{ Name = 'pc2'; Type = 'A'; Data = '192.0.2.121' }
        $script:world.leases = @(
            (Get-TestLease 'pc9.corp.example.test' '192.0.2.129')
            # A bare name gets the domain; Tenko holds its A and PTR.
            (Get-TestLease 'pc1' '192.0.2.120')
            (Get-TestLease 'pc2.corp.example.test' '192.0.2.121')
            (Get-TestLease 'pc8.other.example.test' '192.0.2.131')
        )
        $out = @(Invoke-FakeRun -Answers $script:FirstSitting 6>&1)
        $out[-1] | Should -Be 3 -Because $script:lastError
        Read-LostName | Should -Be @('pc2.corp.example.test 192.0.2.121: no PTR', 'pc9.corp.example.test 192.0.2.129: no A, no PTR')
        ($out -join "`n") | Should -Match '(?m)^  pc9\.corp\.example\.test 192\.0\.2\.129: no A, no PTR$'
        ($out -join "`n") | Should -Match 'Nothing is written to DNS'
        (Read-State).steps['4.lost-names'].state | Should -Be 'done'
        $script:world.calls.IndexOf('dc1|ReadLeases') | Should -BeGreaterThan $script:world.calls.LastIndexOf('dc2|ConvertToSecondary')
    }

    It 'names a DHCP server it cannot read as not read, never as nothing lost, and still ends the window' {
        $script:world.leases = @(Get-TestLease 'pc9.corp.example.test' '192.0.2.129')
        $script:world.failAt = 'ReadLeases'; $script:world.failOn = 'dc2'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $lines = Read-LostName
        $lines | Should -Contain 'pc9.corp.example.test 192.0.2.129: no A, no PTR'
        @($lines | Where-Object { $_ -match '^dc2\.corp\.example\.test 192\.0\.2\.0/24: not read \(injected failure at ReadLeases' }).Count | Should -Be 1
    }

    It 'lists a lease that a policy gave a shorter time than the scope''s, granted after the freeze' {
        # Granted two hours after the run's clock starts, for one hour, as Windows holds it: its
        # end less the scope's eight hours lies before the freeze.
        $lease = Get-TestLease 'pc9.corp.example.test' '192.0.2.129'
        $lease.Expiry = $script:world.epoch.AddHours(3).Ticks
        $script:world.leases = @($lease)
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        Read-LostName | Should -Be @('pc9.corp.example.test 192.0.2.129: no A, no PTR')
    }

    It 'keeps two names that share their first 200 characters apart' {
        $script:world.leases = @((Get-TestLease "$('a' * 200)1.corp.example.test" '192.0.2.150'), (Get-TestLease "$('a' * 200)2.corp.example.test" '192.0.2.150'))
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        @(Read-LostName).Count | Should -Be 2
    }

    It 'keeps a name with control characters and a backslash as data, on one escaped line' {
        $script:world.leases = @(Get-TestLease "evil$([char]27)[2J\x$([char]10)y.corp.example.test" '192.0.2.140')
        $out = @(Invoke-FakeRun -Answers $script:FirstSitting 6>&1)
        $out[-1] | Should -Be 3 -Because $script:lastError
        Read-LostName | Should -Be @('evil [2j\x y.corp.example.test 192.0.2.140: no A, no PTR')
        @($out | Where-Object { $_ -is [System.Management.Automation.InformationRecord] -and [string]$_.MessageData -match "$([char]27)" }) | Should -BeNullOrEmpty
    }

    It 'shows the first 200 lines on the console and writes every line to the file' {
        $script:world.leases = @(0..200 | ForEach-Object { Get-TestLease "h$_.corp.example.test" "198.51.100.$_" })
        $out = @(Invoke-FakeRun -Answers $script:FirstSitting 6>&1)
        $out[-1] | Should -Be 3 -Because $script:lastError
        @(Read-LostName).Count | Should -Be 201
        @($out | Where-Object { $_ -is [System.Management.Automation.InformationRecord] -and [string]$_.MessageData -match '^  h\d+\.corp\.example\.test ' }).Count | Should -Be 200
        ($out -join "`n") | Should -Match '  and 1 more in .*lost-names\.txt'
    }

    It 'writes nothing to DNS and changes nothing on Windows while it lists' {
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:world.leases = @(Get-TestLease 'pc9.corp.example.test' '192.0.2.129')
        # The step runs in phase 4, while the DHCP services still run; the sitting went on to stop them.
        foreach ($dc in 'dc1', 'dc2') { $script:world.services[$dc].Status = 'Running' }
        $script:world.calls.Clear(); $script:world.tenkoCalls.Clear()
        $state = Open-TkState 'corp.example.test'
        try { Write-TkLostName -State $state 6>$null } finally { Close-TkState $state }
        Read-LostName | Should -Be @('pc9.corp.example.test 192.0.2.129: no A, no PTR')
        @($script:world.calls | Where-Object { $_ -notmatch '\|ReadLeases$' }) | Should -BeNullOrEmpty
        @($script:world.tenkoCalls | Where-Object { $_ -notmatch '^GET ' }) | Should -BeNullOrEmpty
    }
}

Describe 'Every controller: the transfer lists and the freeze' {
    BeforeEach {
        Install-FakeWorld
        Mock Start-Sleep { [void]$script:world.calls.Add("sleep|$Seconds"); $script:world.slept += $Seconds }
    }

    It 'phase 2 puts Tenko into each controller''s transfer list of each zone and reads it back there; only the PDC emulator notifies Tenko' {
        Invoke-FakeRun -Answers @('corp.example.test', 'y', '1', 'tenko.corp.example.test', 'corp.example.test', 'no') | Should -Be 3
        foreach ($zone in @($script:world.zones.Keys)) {
            foreach ($dc in 'dc1', 'dc2') { $z = $script:world.zones[$zone][$dc]; "$($z.Transfer) $(@($z.Secondaries) -join ',')" | Should -Be 'TransferToSecureServers 192.0.2.53' -Because "$zone on $dc" }
            @($script:world.zones[$zone].dc1.NotifyServers) | Should -Be @('192.0.2.53')
            $script:world.zones[$zone].dc2.Notify | Should -Be 'NoNotify' -Because 'Tenko transfers from the PDC emulator alone'
        }
    }

    It 'phase 2 stops with exit 2 when a controller reads back a transfer list without Tenko' {
        $script:world.listDropOn = 'dc2'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:lastError | Should -Match '^the lists of corp\.example\.test on dc2\.corp\.example\.test do not name Tenko after the change'
    }

    It 'phase 4 freezes every zone on every controller, waits the quiet period and only then compares' {
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        @($script:world.updates | Where-Object { $_ -like '*|None' } | Sort-Object) | Should -Be @(foreach ($dc in 'dc1', 'dc2') { foreach ($zone in @($script:world.zones.Keys) | Sort-Object) { "$dc|$zone|None" } })
        $calls = @($script:world.calls)
        $quiet = [array]::IndexOf($calls, 'sleep|200')
        $quiet | Should -BeGreaterThan ([array]::LastIndexOf($calls, 'dc2|SetZoneUpdate'))
        $quiet | Should -BeLessThan ([array]::IndexOf($calls, 'dc1|ReadRecords'))
    }

    It 'a controller that does not read back None stops the freeze before any comparison, and a zone where another hand holds a value is written nowhere' {
        $script:world.updateHeldOn = 'dc2'
        $out = @(Invoke-FakeRun -Answers $script:FirstSitting 3>&1)
        $out[-1] | Should -Be 2
        $script:lastError | Should -Match '^corp\.example\.test on dc2\.corp\.example\.test takes update Secure, not None \(NonsecureAndSecure before\)'
        $script:world.calls | Should -Not -Contain 'dc1|ReadRecords'
        # One replicated value (lab, 2026-12-03): a write on dc1 would replace dc2's at the directory poll.
        $script:world.zones['corp.example.test'].dc1.Update | Should -Be 'None'
        $script:world.zones['corp.example.test'].dc2.Update | Should -Be 'Secure' -Because 'a value another hand set is left alone'
        @($out | Where-Object { "$_" -like 'corp.example.test is left as it is on every controller: dc2.corp.example.test shows Secure, *' }).Count | Should -Be 1
    }

    It 'a stop after the freeze at <case> sets back every zone Tenko does not hold as primary, and names the ones that stay frozen' -ForEach @(
        @{ case = 'a copy that differs from the PDC emulator'; knob = 'tenkoRecordsDiffer'; value = $true; code = 4; text = 'differs from dc1'; frozen = @(); down = $false }
        @{ case = 'a flip Tenko does not answer'; knob = 'failRoute'; value = 'flip$'; code = 2; text = 'injected'; frozen = @(); down = $false }
        @{ case = 'a controller that takes updates again before the flip'; knob = 'reopenOn'; value = 'dc2'; code = 4; text = '^corp\.example\.test on dc2\.corp\.example\.test takes updates again \(NonsecureAndSecure\) since the freeze; the flip of corp\.example\.test is refused'; frozen = @(); down = $false }
        @{ case = 'a later zone that differs before its flip'; knob = 'appearsLate'; value = @{ Zone = '2.0.192.in-addr.arpa'; Record = [pscustomobject]@{ Name = '129'; Type = 'PTR'; Data = 'pc9.corp.example.test' }; Reads = 1 }; code = 4; text = 'the flip of 2\.0\.192\.in-addr\.arpa is refused'; frozen = @('corp.example.test'); down = $false }
        @{ case = 'a write Tenko lacks before a conversion'; knob = 'windowsWrite'; value = @{ Zone = 'corp.example.test'; Record = [pscustomobject]@{ Name = 'pc8'; Type = 'A'; Data = '192.0.2.128' } }; code = 4; text = 'its conversion would drop them'; frozen = @('corp.example.test', '2.0.192.in-addr.arpa', '_msdcs.corp.example.test'); down = $false }
        # Without Tenko's answer the state file decides, which records a flip before its call.
        @{ case = 'a flip Tenko does not answer, and no answer at the stop either'; knob = 'failRoute'; value = 'flip$'; code = 2; text = 'injected'; frozen = @('corp.example.test'); down = $true }
    ) {
        $script:world[$knob] = $value
        if ($down) { Mock Invoke-FakeTenko -ParameterFilter { $Path -like '/dns/zones[?]*' -and (Get-PSCallStack).FunctionName -contains 'Write-TkZoneUpdate' } { throw 'the connection to Tenko failed: injected' } }
        $out = @(Invoke-FakeRun -Answers $script:FirstSitting 3>&1)
        $out[-1] | Should -Be $code
        $script:lastError | Should -Match $text
        foreach ($zone in @($script:world.zones.Keys)) {
            foreach ($dc in 'dc1', 'dc2') { $script:world.zones[$zone][$dc].Update | Should -Be $(if ($frozen -contains $zone) { 'None' } else { 'NonsecureAndSecure' }) -Because "$zone on $dc" }
            @($out | Where-Object { "$_" -like "$zone stays frozen on every controller: Tenko holds it as primary*" }).Count | Should -Be $(if ($frozen -contains $zone) { 1 } else { 0 }) -Because $zone
        }
    }

    It 'leaves a zone as it is on every controller when a person set its update setting on one during the window: the setting is one replicated value' {
        # A write of the zone's setting on dc1 would reach dc2 at its directory poll and replace
        # the person's value there (lab, 2026-12-03).
        Mock Start-Sleep { [void]$script:world.calls.Add("sleep|$Seconds"); $script:world.slept += $Seconds; $script:world.zones['corp.example.test'].dc2.Update = 'Secure' }
        $out = @(Invoke-FakeRun -Answers $script:FirstSitting 3>&1)
        $out[-1] | Should -Be 4
        @($script:world.updates | Where-Object { $_ -like '*|corp.example.test|NonsecureAndSecure' }) | Should -BeNullOrEmpty
        $script:world.zones['corp.example.test'].dc2.Update | Should -Be 'Secure'
        @($out | Where-Object { "$_" -like 'corp.example.test is left as it is on every controller: dc2.corp.example.test shows Secure, *the script did not set it back*' }).Count | Should -Be 1
        foreach ($zone in '_msdcs.corp.example.test', '2.0.192.in-addr.arpa') { foreach ($dc in 'dc1', 'dc2') { $script:world.zones[$zone][$dc].Update | Should -Be 'NonsecureAndSecure' -Because "$zone on $dc" } }
    }

    It 'a controller that cannot be read at the set back keeps its own warning and command, and the others are set back' {
        Mock Invoke-FakeRemote -ParameterFilter { $Name -eq 'ReadZone' -and $Server -like 'dc2*' -and $Arguments[0] -eq 'corp.example.test' -and (Get-PSCallStack).FunctionName -contains 'Write-TkZoneUpdate' } { throw 'injected: no answer' }
        $script:world.tenkoRecordsDiffer = $true
        $out = @(Invoke-FakeRun -Answers $script:FirstSitting 3>&1)
        $out[-1] | Should -Be 4
        $warnings = @($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { "$_" })
        @($warnings | Where-Object { $_ -eq 'corp.example.test on dc2.corp.example.test is not set back from the freeze and takes no client registration; run: Set-DnsServerPrimaryZone -ComputerName dc2.corp.example.test -Name corp.example.test -DynamicUpdate NonsecureAndSecure' }).Count | Should -Be 1
        $warnings | Should -Contain '1 controller zones are not set back from the freeze; each is named above with the command that sets it back'
        @($warnings | Where-Object { $_ -like '* is left as it is on every controller*' }) | Should -BeNullOrEmpty
        $script:world.zones['corp.example.test'].dc1.Update | Should -Be 'NonsecureAndSecure'
        $script:world.zones['corp.example.test'].dc2.Update | Should -Be 'None' -Because 'a controller it cannot read is not written'
    }

    It 'a controller that cannot be set back is named in a warning of its own with the command that sets it back' {
        $script:world.tenkoRecordsDiffer = $true
        $script:world.thawFailsOn = 'dc2'
        $out = @(Invoke-FakeRun -Answers $script:FirstSitting 3>&1)
        $out[-1] | Should -Be 4
        $warnings = @($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { "$_" })
        foreach ($zone in @($script:world.zones.Keys)) {
            $warnings | Should -Contain "$zone on dc2.corp.example.test is not set back from the freeze and takes no client registration; run: Set-DnsServerPrimaryZone -ComputerName dc2.corp.example.test -Name $zone -DynamicUpdate NonsecureAndSecure"
            $script:world.zones[$zone].dc1.Update | Should -Be 'NonsecureAndSecure' -Because 'one failure does not end the set back of the others'
        }
        $warnings | Should -Contain '3 controller zones are not set back from the freeze; each is named above with the command that sets it back'
    }

    It 'a sitting after one that ended inside the DNS window warns first that its zones may be frozen, with the commands, none for a flipped zone or a secondary copy' {
        $z = $script:world.zones['2.0.192.in-addr.arpa'].dc2
        $z.Type = 'Secondary'; $z.Ds = $false
        # The first flip's call is recorded before it is made.
        $script:world.failRoute = 'flip$'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        # As if the process had ended there: the step still running, the zones frozen.
        $path = Join-Path (Get-TkStateDir 'corp.example.test') 'state.json'
        $data = Read-State
        $data.steps['4.tenko-flip'] = [ordered]@{ state = 'running'; at = '2026-12-02T10:00:00Z' }
        [System.IO.File]::WriteAllBytes($path, (ConvertTo-TkJsonByte $data))
        $script:world.calls.Clear()
        $out = @(Invoke-FakeRun -Reverse 3>&1)
        $out[-1] | Should -Be 5 -Because $script:lastError
        $warnings = @($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { "$_" })
        $warnings[0] | Should -Match '^An earlier sitting ended inside the DNS window: its zones may take no dynamic update on any controller'
        $commands = @($warnings | Where-Object { $_ -like '  Set-DnsServerPrimaryZone *' })
        $commands | Should -Be @(
            '  Set-DnsServerPrimaryZone -ComputerName dc1.corp.example.test -Name _msdcs.corp.example.test -DynamicUpdate NonsecureAndSecure'
            '  Set-DnsServerPrimaryZone -ComputerName dc2.corp.example.test -Name _msdcs.corp.example.test -DynamicUpdate NonsecureAndSecure'
            '  Set-DnsServerPrimaryZone -ComputerName dc1.corp.example.test -Name 2.0.192.in-addr.arpa -DynamicUpdate NonsecureAndSecure'
        )
        $warnings | Should -Contain '  Not by hand: corp.example.test, which Tenko may hold as primary, stay frozen until the script runs again or with -Reverse.'
    }

    It 'a state file whose address of Tenko is <case> stops with exit 4 <when>' -ForEach @(
        @{ case = 'not an address'; value = '192.0.2.53,203.0.113.9'; when = 'before any call to a server'; text = "^the state file's address of Tenko is not an address of its exact form" }
        @{ case = 'another address than Tenko answers at'; value = '203.0.113.9'; when = 'before any change'; text = '^Tenko answers at 192\.0\.2\.53, not at 203\.0\.113\.9' }
    ) {
        Invoke-FakeRun -Answers @('corp.example.test', 'y', '1', 'tenko.corp.example.test', 'corp.example.test', 'no') | Should -Be 3
        $path = Join-Path (Get-TkStateDir 'corp.example.test') 'state.json'
        $data = Read-State
        $data.tenko.address = $value
        [System.IO.File]::WriteAllBytes($path, (ConvertTo-TkJsonByte $data))
        $script:world.calls.Clear()
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 4
        $script:lastError | Should -Match $text
        if ($case -eq 'not an address') { $script:world.calls | Should -BeNullOrEmpty } else { Get-WindowsChange | Should -BeNullOrEmpty }
    }

    It '-Reverse with a state file whose address of Tenko is not the one Tenko answers at warns and completes' {
        Invoke-FakeRun -Answers @('corp.example.test', 'y', '1', 'tenko.corp.example.test', 'corp.example.test', 'no') | Should -Be 3
        $path = Join-Path (Get-TkStateDir 'corp.example.test') 'state.json'
        $data = Read-State
        $data.tenko.address = '203.0.113.9'
        [System.IO.File]::WriteAllBytes($path, (ConvertTo-TkJsonByte $data))
        $out = @(Invoke-FakeRun -Reverse 3>&1)
        $out[-1] | Should -Be 5 -Because $script:lastError
        @($out | Where-Object { "$_" -eq "Tenko answers at 192.0.2.53, not at 203.0.113.9, the address the run put into the controllers' transfer lists; the reverse goes on with the recorded address" }).Count | Should -Be 1
        (Read-State).phases['3'] | Should -Be 'reversed'
    }

    It '-Reverse after a stop inside the freeze leaves every zone on its update setting and flips nothing' {
        $script:world.failAt = 'SetZoneUpdate'
        $script:world.failOn = 'dc2'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        (Read-State).steps['4.freeze'].state | Should -Be 'failed'
        Invoke-FakeRun -Reverse | Should -Be 5 -Because $script:lastError
        (Read-State).phases['4'] | Should -Be 'reversed'
        foreach ($zone in @($script:world.zones.Keys)) { foreach ($dc in 'dc1', 'dc2') { $script:world.zones[$zone][$dc].Update | Should -Be 'NonsecureAndSecure' -Because "$zone on $dc" } }
        @($script:world.tenkoCalls | Where-Object { $_ -match 'flip$' }) | Should -BeNullOrEmpty
    }

    It 'a controller that holds a zone as a secondary gets no list, no freeze and no set back there, and does not stop the flip' {
        $z = $script:world.zones['2.0.192.in-addr.arpa'].dc2
        $z.Type = 'Secondary'; $z.Ds = $false
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        @($script:world.updates | Where-Object { $_ -like 'dc2|2.0.192.in-addr.arpa|*' }) | Should -BeNullOrEmpty
        @($z.Secondaries) | Should -BeNullOrEmpty
        Install-FakeWorld
        $z = $script:world.zones['2.0.192.in-addr.arpa'].dc2
        $z.Type = 'Secondary'; $z.Ds = $false
        $script:world.tenkoRecordsDiffer = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4
        @($script:world.updates | Where-Object { $_ -like 'dc2|2.0.192.in-addr.arpa|*' }) | Should -BeNullOrEmpty
        $script:world.zones['2.0.192.in-addr.arpa'].dc1.Update | Should -Be 'NonsecureAndSecure'
    }

    It 'a sitting after a stop freezes and waits again before it compares and flips' {
        $script:world.failRoute = 'flip$'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:world.updates.Clear()
        Invoke-FakeRun -Answers @('c', 'corp.example.test', 'Continue') | Should -Be 3 -Because $script:lastError
        @($script:world.updates | Where-Object { $_ -like '*|None' }).Count | Should -Be 6
        @($script:world.calls | Where-Object { $_ -eq 'sleep|200' }).Count | Should -Be 2
        $script:world.zones['corp.example.test'].dc2.Type | Should -Be 'Secondary'
    }

    It 'the way back gives each controller its own lists back with Tenko in them, so a forward run transfers and flips again; phase 2''s reverse takes Tenko out' {
        foreach ($zone in @($script:world.zones.Keys)) { $z = $script:world.zones[$zone].dc2; $z.Transfer = 'TransferToSecureServers'; $z.Secondaries = @('192.0.2.40'); $z.Notify = 'NotifyServers'; $z.NotifyServers = @('192.0.2.40') }
        $start = @((Get-WindowsShape).Split("`n") | Select-Object -First 6)
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        foreach ($phase in 5, 4) { Invoke-FakeRun -Reverse | Should -Be 5 -Because "phase $phase is reversed ($script:lastError)" }
        foreach ($zone in @($script:world.zones.Keys)) {
            $dc1 = $script:world.zones[$zone].dc1; $dc2 = $script:world.zones[$zone].dc2
            "$($dc1.Transfer) $(@($dc1.Secondaries) -join ',') $($dc1.Notify) $(@($dc1.NotifyServers) -join ',')" | Should -Be 'TransferToSecureServers 192.0.2.53 NotifyServers 192.0.2.53' -Because $zone
            "$($dc2.Transfer) $(@($dc2.Secondaries) -join ',') $($dc2.Notify) $(@($dc2.NotifyServers) -join ',')" | Should -Be 'TransferToSecureServers 192.0.2.40,192.0.2.53 NotifyServers 192.0.2.40' -Because $zone
        }
        # Phase 4 again (the fake's DHCP window does not run twice; that is not this test).
        [void](Invoke-FakeRun -Answers @('c', 'corp.example.test', 'Continue'))
        (Read-State).phases['4'] | Should -Be 'done' -Because $script:lastError
        @($script:world.tzones.Values | Where-Object { $_.kind -eq 'primary' }).Count | Should -Be 3
    }

    It 'only the reverse of phase 2 takes Tenko out of the lists' {
        foreach ($zone in @($script:world.zones.Keys)) { $z = $script:world.zones[$zone].dc2; $z.Secondaries = @('192.0.2.40'); $z.Transfer = 'TransferToSecureServers' }
        $start = @((Get-WindowsShape).Split("`n") | Select-Object -First 6)
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        foreach ($phase in 5, 4, 3, 2) { Invoke-FakeRun -Reverse | Should -Be 5 -Because "phase $phase is reversed ($script:lastError)" }
        @((Get-WindowsShape).Split("`n") | Select-Object -First 6) | Should -Be $start
    }
}

Describe 'The masters of a converted zone' {
    # The fake's conversion keeps the masters in memory alone, as Windows' does (lab, 2026-12-07).
    BeforeEach {
        Install-FakeWorld
        Mock Start-Sleep { }
    }

    It 'phase 4 writes the masters of every converted zone into each controller''s registry' {
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        foreach ($zone in @($script:world.zones.Keys)) { foreach ($dc in 'dc1', 'dc2') { @($script:world.zones[$zone][$dc].Registry.Masters) | Should -Be @('192.0.2.53') -Because "$zone on $dc" } }
    }

    It 'a controller whose registry does not keep the masters stops the step, named with the zone' {
        $script:world.mastersLostOn = 'dc2'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:lastError | Should -Match '^corp\.example\.test on dc2\.corp\.example\.test has no master in its registry after the conversion'
        (Read-State).steps['4.windows-secondaries'].state | Should -Be 'failed'
    }

    It 'a resumed run writes the masters of a zone an earlier sitting converted without them' {
        $script:world.mastersLostOn = 'dc2'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:world.zones['corp.example.test'].dc2.Type | Should -Be 'Secondary'
        $script:world.mastersLostOn = ''
        $script:world.calls.Clear()
        Invoke-FakeRun -Answers @('c', 'corp.example.test', 'Continue') | Should -Be 3 -Because $script:lastError
        @($script:world.zones['corp.example.test'].dc2.Registry.Masters) | Should -Be @('192.0.2.53')
        @($script:world.calls | Where-Object { $_ -eq 'dc2|convert' }).Count | Should -Be 2 -Because 'only the two zones not converted before are converted'
    }

    It 'the DNS window''s check fails while a converted zone has no master in a controller''s registry' {
        Mock Invoke-FakeRemote -ParameterFilter { $Name -eq 'RegisterDns' } { $script:world.zones['corp.example.test'].dc2.Registry.Masters = $null; 0 }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:lastError | Should -Match '^corp\.example\.test on dc2\.corp\.example\.test is not a secondary with its master in its registry: .*Set-DnsServerSecondaryZone -ComputerName dc2\.corp\.example\.test -Name corp\.example\.test -MasterServers 192\.0\.2\.53'
        (Read-State).steps['4.check'].state | Should -Be 'failed'
    }
}

Describe 'The refusals' {
    BeforeEach { Install-FakeWorld }

    It 'a zone that takes secure updates only is refused in phase 0 with the release''s sentence, nothing changed, no Tenko' {
        $script:world.zones['corp.example.test'].dc1.Update = 'Secure'
        Invoke-FakeRun -Answers @('corp.example.test', 'y', '1') | Should -Be 1
        (Get-WindowsChange) | Should -BeNullOrEmpty
        $script:world.tenkoCalls | Should -BeNullOrEmpty
        Should -Invoke Connect-TkNode -Times 0
        $script:world.answers.Add('y') | Out-Null
        $readings = Get-TkDiscovery -Domain 'corp.example.test'
        $readings.refusals | Should -Contain 'The zone corp.example.test takes secure updates only. This release of Tenko cannot yet take over a zone that takes secure updates only without weakening it, because its secure updates (the Kerberos line of the identity plan) are not complete. Nothing was changed. Take over this domain with a release whose notes say the Kerberos line is complete.'
    }

    It 'a zone its reverse could not put back where it is (<case>) is refused in phase 0' -ForEach @(
        @{ case = 'not directory-integrated'; setup = { foreach ($dc in 'dc1', 'dc2') { $script:world.zones['corp.example.test'][$dc].Ds = $false } }; text = 'not directory-integrated' }
        @{ case = 'a custom partition not named'; setup = { foreach ($dc in 'dc1', 'dc2') { $script:world.zones['corp.example.test'][$dc].Scope = 'Custom' } }; text = "replicated to 'Custom'" }
    ) {
        & $setup
        $out = @(Invoke-FakeRun -Answers $script:FirstSitting 6>&1)
        $out[-1] | Should -Be 1
        ($out -join "`n") | Should -Match ([regex]::Escape("The zone corp.example.test is $text"))
        (Get-WindowsChange) | Should -BeNullOrEmpty
    }

    It 'the DHCP window is refused while <case>' -ForEach @(
        @{ case = 'a DHCPv6 scope exists'; setup = { $script:world.v6 = @('2001:db8::') } }
        @{ case = 'a group policy sets the start of DHCPServer'; setup = { $script:world.startPolicy = @('\\corp.example.test\SYSVOL\corp.example.test\Policies\{X}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf') } }
        @{ case = 'a lease time is under an hour'; setup = { $script:world.leaseSeconds = 1800 } }
    ) {
        & $setup
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 1
        $script:lastError | Should -Match 'DHCP window is refused'
        $script:world.services.dc1.Status | Should -Be 'Running'
        @($script:world.authorized).Count | Should -Be 2
    }

    It 'a name resolution policy that sends the domain''s names to fixed servers stops the first sitting before any change' {
        $script:world.nrpt = @([pscustomobject]@{ Namespace = @('.corp.example.test'); NameServers = @('192.0.2.11'); DirectAccessDnsServers = @() })
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 1
        $script:lastError | Should -Match 'sends the names of corp\.example\.test to fixed servers by policy'
        (Get-WindowsChange) | Should -BeNullOrEmpty
        $script:world.tenkoCalls | Should -BeNullOrEmpty
    }

    It 'reads the name resolution policy again right before the DNS window''s check' {
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        Should -Invoke Get-TkNrptRule -Times 2 -Exactly
    }

    It 'a policy rule that appears before the DNS window''s check stops that step to resume, with exit 2' {
        $script:nrptReads = 0
        Mock Get-TkNrptRule { $script:nrptReads++; if ($script:nrptReads -gt 1) { @([pscustomobject]@{ Namespace = @('.corp.example.test'); NameServers = @('192.0.2.11'); DirectAccessDnsServers = @() }) } }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:lastError | Should -Match 'remove the rule on this machine and run the script again to resume, or run it with -Reverse'
        (Read-State).steps['4.check'].state | Should -Be 'failed'
    }

    It 'a node that cannot report answered clients is refused in the first sitting before any change' {
        foreach ($form in 'missing', 'malformed') {
            Install-FakeWorld
            $script:world.takeoverList = $form
            Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 1 -Because $form
            $script:lastError | Should -Match "this node's version of Tenko cannot report answered clients per takeover.*no DNS or DHCP setting was changed; this run's marker on the PDC emulator stays, so run the script again from this machine"
            (Get-WindowsChange | Where-Object { $_ -notmatch '\|WriteMarker$' }) | Should -BeNullOrEmpty
            $script:world.marker.Run | Should -Be (Read-State).id -Because 'the message says the marker stays'
        }
    }

    It 'a node that does not open the takeover list to the session (403 unlisted) is refused in the first sitting before any change' {
        Install-FakeWorld
        $script:world.unlisted = @('GET /migrate/takeovers')
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 1
        $script:lastError | Should -Match "Tenko refused GET /migrate/takeovers with 403 auth\.delegation\.refused: route not listed \(this node's release does not open GET /migrate/takeovers to a takeover's session"
        (Get-WindowsChange | Where-Object { $_ -notmatch '\|WriteMarker$' }) | Should -BeNullOrEmpty
    }

    It 'the dry run shows the change list and every refusal before it ends with the policy''s exit 1' {
        $script:world.nrpt = @([pscustomobject]@{ Namespace = @('.corp.example.test'); NameServers = @('192.0.2.11'); DirectAccessDnsServers = @() })
        $out = @(Invoke-FakeRun -DryRun -Answers @('corp.example.test', 'y', '1') 3>&1 6>&1)
        $out[-1] | Should -Be 1
        ($out -join "`n") | Should -Match 'Changes on Windows'
        (@($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] }).Message -join ' ') | Should -Match 'fixed servers by policy'
    }

    It 'a second run recorded on the PDC emulator stops with exit 1' {
        $script:world.marker = @{ Run = 'another-run'; Host = 'ADM2'; Time = '2026-11-21T09:00:00Z' }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 1
        $script:lastError | Should -Match 'another run'
    }

    It 'a marker another run wrote at the same moment stops before the approval' {
        $script:world.markerThief = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 1
        $script:lastError | Should -Match 'at the same time'
        Should -Invoke Request-TkApproval -Times 0
    }

    It 'a second process on the same state stops with exit 1' {
        $held = Open-TkState -Domain 'corp.example.test'
        try { { Open-TkState -Domain 'corp.example.test' } | Should -Throw '*another run of the script*' } finally { Close-TkState $held }
    }

    It 'a declined change list changes nothing' {
        Invoke-FakeRun -Answers @('corp.example.test', 'y', '1', 'tenko.corp.example.test', 'no') | Should -Be 1
        (Get-WindowsChange) | Should -BeNullOrEmpty
    }

    It 'a window not confirmed at the console waits with exit 3 and changes nothing of phase 4' {
        Invoke-FakeRun -Answers @('corp.example.test', 'y', '1', 'tenko.corp.example.test', 'corp.example.test', 'no') | Should -Be 3
        $script:world.calls | Should -Not -Contain 'dc1|ConvertToSecondary'
    }

    It 'a node name that is a computer account or a service principal name of the domain is refused' {
        $script:world.nameUse = @{ Sid = 'S-1-5-21-1000-2000-3000-2000'; Spns = 1 }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 1
        $script:lastError | Should -Match 'is taken'
        (Get-WindowsChange) | Should -BeNullOrEmpty
    }

    It 'an installer without the parameters of the scripted install is refused before any change' {
        Install-FakeWorld -Installer (Join-Path (Join-Path $PSScriptRoot 'fixtures') 'Install-TenkoDhcpMirror.without-switches.ps1')
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 1
        $script:lastError | Should -Match 'has no -ComputerName, -SkipDryRun'
        (Get-WindowsChange) | Should -BeNullOrEmpty
    }
}

Describe 'A stop before the approval' {
    # The run's id is on disk before the marker names it: a state that holds the id and
    # nothing read. A sitting that ends before the approval's save starts again as a first
    # sitting with the same id and passes its own marker.
    BeforeEach {
        Install-FakeWorld
        $script:approvalFail = $null
        $script:approvals = 0
        Mock Request-TkApproval { $script:approvals++; if ($null -ne $script:approvalFail) { & $script:approvalFail }; $script:TkConn.Pinned = ('ab' * 32); '0190d1c2-0000-7000-8000-00000000b001' }
        $script:statePath = Join-Path (Get-TkStateDir 'corp.example.test') 'state.json'
        # A first sitting's answers but the domain, which the state's folder names.
        $script:Restart = @($script:FirstSitting | Select-Object -Skip 1)
        $script:slow = { Exit-TkTakeover 4 "Tenko's answer to the approval request came after 11113 ms, more than 5000 ms; start again" }
    }

    It 'reads the fresh state saved with its id back as a first sitting: nothing read, no plan, no address, no phase, no step' {
        $state = Open-TkState -Domain 'corp.example.test'
        try { $id = $state.Data.id; Save-TkState $state } finally { Close-TkState $state }
        $state = Open-TkState -Domain 'corp.example.test'
        try { $data = $state.Data } finally { Close-TkState $state }
        $data.id | Should -Be $id
        $null -eq $data.readings | Should -BeTrue
        $null -eq $data.plan | Should -BeTrue
        $data.run | Should -Be ''
        $data.tenko | Should -BeOfType [System.Collections.IDictionary]
        $data.tenko.Contains('host') | Should -BeFalse
        Get-TkNextPhase $data.phases | Should -Be '2'
        Get-TkLatestPhase $data.phases | Should -Be ''
        @($data.steps.Keys).Count | Should -Be 0
        @($data.values.Keys).Count | Should -Be 0
        { Assert-TkStateShape $data } | Should -Not -Throw
    }

    It 'has the run''s id on disk, and nothing read, when the marker is written' {
        $script:atMarker = [System.Collections.ArrayList]::new()
        Mock Invoke-TkRemote -ParameterFilter { $Name -eq 'WriteMarker' -and -not $Arguments[3] } {
            [void]$script:atMarker.Add(@{ Run = $Arguments[1]; File = $(if (Test-Path -LiteralPath $script:statePath) { [System.IO.File]::ReadAllText($script:statePath) } else { '' }) })
            Invoke-FakeRemote -Server $Server -Name $Name -Arguments $Arguments
        }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:atMarker.Count | Should -Be 1
        $script:atMarker[0].File | Should -Not -BeNullOrEmpty -Because 'the state file exists when the marker is written'
        $saved = ConvertFrom-TkJson -Chars $script:atMarker[0].File.ToCharArray()
        $saved.id | Should -Be $script:atMarker[0].Run
        $null -eq $saved.readings | Should -BeTrue
        $null -eq $saved.plan | Should -BeTrue
        @($saved.tenko.Keys).Count | Should -Be 0
        $saved.run | Should -Be ''
        @($saved.phases.Keys).Count | Should -Be 0
        @($saved.steps.Keys).Count | Should -Be 0
    }

    It 'writes no state file on a machine that stops at another run''s marker' {
        $script:world.marker = @{ Run = 'another-run'; Host = 'ADM2'; Time = '2026-11-21T09:00:00Z' }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 1
        $script:lastError | Should -Match '^another run \(another-run from ADM2 '
        Test-Path -LiteralPath $script:statePath | Should -BeFalse
    }

    It 'starts again after the approval <case>: every question but the domain, the same id past its own marker, a new approval' -ForEach @(
        @{ case = 'exits 4'; fail = { Exit-TkTakeover 4 "Tenko's answer to the approval request came after 11113 ms, more than 5000 ms; start again" }; code = 4 }
        @{ case = 'exits 1'; fail = { Exit-TkTakeover 1 'Tenko refused the approval request: 429 auth.approval.rate_limited' }; code = 1 }
        @{ case = 'throws'; fail = { throw 'the connection to Tenko failed: injected' }; code = 2 }
    ) {
        $script:approvalFail = $fail
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be $code
        $id = (Read-State).id
        $script:world.marker.Run | Should -Be $id
        $script:approvalFail = $null
        $script:world.prompts.Clear()
        Invoke-FakeRun -Answers $script:Restart | Should -Be 3 -Because $script:lastError
        $script:world.answers.Count | Should -Be 0 -Because 'every other question of a first sitting was asked again'
        @($script:world.prompts | Where-Object { $_ -like 'The domain to take over*' }) | Should -BeNullOrEmpty
        (Read-State).id | Should -Be $id
        $script:world.marker.Run | Should -Be $id
        $script:approvals | Should -Be 2
    }

    It 'writes the marker with the saved id after a kill between the state''s save and the marker, and passes it after a kill past the marker' {
        $script:kill = 'before'
        Mock Invoke-TkRemote -ParameterFilter { $Name -eq 'WriteMarker' -and -not $Arguments[3] } {
            if ($script:kill -eq 'before') { $script:kill = ''; throw 'injected: the process was killed' }
            Invoke-FakeRemote -Server $Server -Name $Name -Arguments $Arguments
            if ($script:kill -eq 'after') { $script:kill = ''; throw 'injected: the process was killed' }
        }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $id = (Read-State).id
        $script:world.marker | Should -BeNullOrEmpty
        $script:kill = 'after'
        Invoke-FakeRun -Answers $script:Restart | Should -Be 2
        $script:world.marker.Run | Should -Be $id
        $script:kill = ''
        Invoke-FakeRun -Answers $script:Restart | Should -Be 3 -Because $script:lastError
        (Read-State).id | Should -Be $id
        $script:world.marker.Run | Should -Be $id
        $script:approvals | Should -Be 1
    }

    It 'starts again as a first sitting with the same id and the same plan when the process ends after the approval and before the save' {
        # Tenko joins a sitting to the open run of its domain only for an equal plan; the fake
        # Tenko has no approval route, so the plans sent are compared here.
        $script:sentPlans = [System.Collections.ArrayList]::new()
        # The save after the approval fails: a folder stands where it writes its new file.
        $script:blocker = "$($script:statePath).new"
        Mock Request-TkApproval {
            $script:approvals++
            [void]$script:sentPlans.Add([System.Text.Encoding]::UTF8.GetString((ConvertTo-TkJsonByte $Plan)))
            if ($script:approvals -eq 1) { [void](New-Item -ItemType Directory -Path $script:blocker) }
            $script:TkConn.Pinned = ('ab' * 32); '0190d1c2-0000-7000-8000-00000000b001'
        }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        Remove-Item -LiteralPath $script:blocker
        $id = (Read-State).id
        $null -eq (Read-State).readings | Should -BeTrue -Because 'the full save never happened'
        (Read-State).run | Should -Be ''
        Invoke-FakeRun -Answers $script:Restart | Should -Be 3 -Because $script:lastError
        (Read-State).id | Should -Be $id
        $script:sentPlans.Count | Should -Be 2
        $script:sentPlans[1] | Should -BeExactly $script:sentPlans[0]
    }

    It 'leaves a later sitting''s state as it was when its approval exits 4, and the next start goes on' {
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $before = Read-State
        $script:approvalFail = $script:slow
        Invoke-FakeRun -Answers @('c') | Should -Be 4
        $after = Read-State
        $after.id | Should -Be $before.id
        $after.run | Should -Be $before.run
        $after.phases['5'] | Should -Be 'done'
        $after.tenko.address | Should -Be $before.tenko.address
        $null -ne $after.readings | Should -BeTrue
        $script:approvalFail = $null
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 0 -Because $script:lastError
    }

    It '-Reverse with <case> says that nothing is to reverse, and asks, opens and requests nothing' -ForEach @(
        @{ case = 'a state that holds only the run''s id'; skeleton = $true; said = 'nothing to reverse; nothing was changed' }
        @{ case = 'no state file'; skeleton = $false; said = 'no run is recorded on this machine; nothing was changed (a run is reversed on the machine that started it)' }
    ) {
        if ($skeleton) {
            $script:approvalFail = $script:slow
            Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4
            $script:approvalFail = $null
        }
        $marker = $(if ($script:world.marker) { $script:world.marker.Run } else { '' })
        $file = $(if (Test-Path -LiteralPath $script:statePath) { [System.IO.File]::ReadAllText($script:statePath) } else { '' })
        $script:world.prompts.Clear(); $script:world.calls.Clear(); $script:world.tenkoCalls.Clear(); $script:approvals = 0
        Invoke-FakeRun -Reverse -Answers @('corp.example.test') | Should -Be 1
        $script:lastError | Should -BeExactly $said
        $script:world.prompts | Should -BeNullOrEmpty
        $script:world.calls | Should -BeNullOrEmpty -Because 'no session was opened'
        $script:world.tenkoCalls | Should -BeNullOrEmpty
        $script:approvals | Should -Be 0
        $(if ($script:world.marker) { $script:world.marker.Run } else { '' }) | Should -Be $marker
        $(if (Test-Path -LiteralPath $script:statePath) { [System.IO.File]::ReadAllText($script:statePath) } else { '' }) | Should -BeExactly $file
    }

    It '-Reverse with a typed domain that has no state file on a machine with the files of two other domains says that no run is recorded on this machine' {
        # Another machine may hold a run of the typed domain with changes to undo.
        $script:approvalFail = $script:slow
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4
        $script:approvalFail = $null
        $state = Open-TkState -Domain 'other.example.test'
        try { Save-TkState $state } finally { Close-TkState $state }
        $otherPath = Join-Path (Get-TkStateDir 'other.example.test') 'state.json'
        $typedPath = Join-Path (Get-TkStateDir 'absent.example.test') 'state.json'
        $file = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($script:statePath))
        $other = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($otherPath))
        $script:world.prompts.Clear(); $script:world.calls.Clear(); $script:world.tenkoCalls.Clear(); $script:approvals = 0
        Invoke-FakeRun -Reverse -Answers @('absent.example.test') | Should -Be 1
        $script:lastError | Should -BeExactly 'no run is recorded on this machine; nothing was changed (a run is reversed on the machine that started it)'
        @($script:world.prompts).Count | Should -Be 1
        $script:world.prompts[0] | Should -BeLike 'The domain to take over*'
        $script:world.calls | Should -BeNullOrEmpty -Because 'no session was opened'
        $script:world.tenkoCalls | Should -BeNullOrEmpty
        $script:approvals | Should -Be 0
        Test-Path -LiteralPath $typedPath | Should -BeFalse
        [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($script:statePath)) | Should -BeExactly $file
        [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($otherPath)) | Should -BeExactly $other
    }

    It '-Reverse on a run killed <case> goes on to the approval, as a recorded run does' -ForEach @(
        @{ case = 'inside a phase: its steps recorded, no phase'; keep = '2.*' }
        @{ case = 'after the approval''s save: no step, no phase'; keep = '' }
    ) {
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $state = Open-TkState -Domain 'corp.example.test'
        try {
            $steps = [ordered]@{}
            if ($keep) { foreach ($key in @($state.Data.steps.Keys | Where-Object { $_ -like $keep })) { $steps[$key] = $state.Data.steps[$key] } }
            $state.Data.steps = $steps
            $state.Data.phases = [ordered]@{}
            Save-TkState $state
        } finally { Close-TkState $state }
        (Read-State).run | Should -Not -BeNullOrEmpty
        @((Read-State).steps.Keys).Count -gt 0 | Should -Be ([bool]$keep)
        $script:approvals = 0
        Invoke-FakeRun -Reverse | Should -Be 1
        $script:lastError | Should -BeExactly 'nothing to reverse' -Because 'the run has no phase to undo once its approval is collected'
        $script:approvals | Should -Be 1
    }
}

Describe 'The DHCP servers of the domain' {
    BeforeEach { Install-FakeWorld }

    It 'are only those whose computer object of the domain names their address; the rest is shown, never contacted' {
        $script:world.foreign = @(@{ Name = 'old-dhcp.corp.example.test'; Address = '192.0.2.99' }, @{ Name = 'dhcp.other.example.test'; Address = '198.51.100.67' })
        $out = @(Invoke-FakeRun -DryRun -Answers @('corp.example.test', 'y', '1') 3>&1 6>&1)
        $out[-1] | Should -Be 0
        @($script:world.calls | Where-Object { $_ -like 'old-dhcp|*' -or $_ -like 'dhcp|*' }) | Should -BeNullOrEmpty
        ($out -join "`n") | Should -Match 'old-dhcp.corp.example.test \(192.0.2.99\), which is no computer of corp.example.test'
    }

    It 'are shown and confirmed before any session to them' {
        Invoke-FakeRun -Answers @('corp.example.test', 'n') | Should -Be 1
        $script:world.calls | Should -Not -Contain 'dc1|ReadDhcpServer'
    }

    It 'refuse a listed name whose computer object a domain user made under the machine account quota' {
        $script:world.quotaComputer = $true
        $script:world.foreign = @(@{ Name = 'dhcp3.corp.example.test'; Address = '192.0.2.33' })
        Invoke-FakeRun -Answers @('corp.example.test', 'y', '1') | Should -Be 1
        $script:lastError | Should -Match 'dhcp3\.corp\.example\.test, whose computer object S-1-5-21-1000-2000-3000-1105 created under the machine account quota'
        $script:world.calls | Should -Not -Contain 'dhcp3|ReadDhcpServer'
    }

    It 'are read only on an explicit yes: Enter declines' {
        Invoke-FakeRun -Answers @('corp.example.test', '') | Should -Be 1
        $script:world.calls | Should -Not -Contain 'dc1|ReadDhcpServer'
    }

    It 'warn when the mirror host is trusted for unconstrained delegation' {
        $script:world.srvDelegation = $true
        $out = @(Invoke-FakeRun -DryRun -Answers @('corp.example.test', 'y', '1') 3>&1 6>&1)
        $out[-1] | Should -Be 0
        ($out -join "`n") | Should -Match 'mirror host srv1\.corp\.example\.test is trusted for unconstrained delegation'
    }
}

Describe 'The objects of the run' {
    BeforeEach { Install-FakeWorld }

    It 'sends the plan of its first sitting value for value in the next one, read back from the state file' {
        # Tenko joins a sitting to the open run of its domain only for an equal plan.
        $script:sentPlans = [System.Collections.ArrayList]::new()
        Mock Request-TkApproval { [void]$script:sentPlans.Add([System.Text.Encoding]::UTF8.GetString((ConvertTo-TkJsonByte $Plan))); $script:TkConn.Pinned = ('ab' * 32); '0190d1c2-0000-7000-8000-00000000b001' }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 0 -Because $script:lastError
        $script:sentPlans.Count | Should -Be 2
        $script:sentPlans[1] | Should -BeExactly $script:sentPlans[0]
    }

    It 'an account of the run''s name that this run did not create is refused and survives the reverse' {
        $script:world.accounts['tenko-mirror'] = 'S-1-5-21-1000-2000-3000-999'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 1
        $script:lastError | Should -Match 'carries neither the SID nor the mark of this run'
        Invoke-FakeRun -Reverse | Should -Be 5 -Because $script:lastError
        $script:world.accounts['tenko-mirror'] | Should -Be 'S-1-5-21-1000-2000-3000-999'
    }

    It 'an account a sitting created but could not record is known again by its own mark, whose secret the state file holds' {
        $script:world.crashAfterCreate = 'tenko-mirror'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $values = (Read-State).values
        $values.mark_secret | Should -Match '^[0-9a-f]{64}$'
        $mark = Get-TkRunMark -State @{ Data = @{ values = $values } } -Name 'tenko-mirror'
        $script:world.marks['tenko-mirror'] | Should -BeExactly $mark
        $mark | Should -Not -BeExactly (Get-TkRunMark -State @{ Data = @{ values = $values } } -Name 'tenko$') -Because 'a mark fits one name only'
        Invoke-FakeRun -Answers @('c', 'corp.example.test', 'Continue') | Should -Be 3 -Because $script:lastError
        (Read-State).values.mirror_account_sid | Should -Be $script:world.accounts['tenko-mirror']
    }

    It 'an account that carries the mark but was made under the machine account quota, or that another account may write, is refused' {
        $script:world.crashAfterCreate = 'tenko-mirror'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:world.creators['tenko-mirror'] = 'S-1-5-21-1000-2000-3000-1105'
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 1
        $script:lastError | Should -Match 'created by S-1-5-21-1000-2000-3000-1105 under the machine account quota'
        $script:world.creators.Remove('tenko-mirror')
        $script:world.objectAcl['tenko-mirror'] = 'O:DAG:DAD:(A;;GA;;;DA)(A;;WP;;;S-1-5-21-1000-2000-3000-1105)'
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 1
        $script:lastError | Should -Match 'may be written by S-1-5-21-1000-2000-3000-1105'
        $script:world.objectAcl['tenko-mirror'] = 'O:S-1-5-21-1000-2000-3000-1105G:DAD:(A;;GA;;;DA)'
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 1
        $script:lastError | Should -Match 'is owned by S-1-5-21-1000-2000-3000-1105'
    }

    It 'Tenko''s computer account planted with a mark copied from another object of the run is refused, its password untouched' {
        $script:TkKerberosLineComplete = $true
        try {
            $script:world.zones['corp.example.test'].dc1.Update = 'Secure'; $script:world.zones['corp.example.test'].dc2.Update = 'Secure'
            $script:world.forge = @{ Name = 'tenko$'; From = 'tenko-mirror' }
            Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 1
            $script:lastError | Should -Match 'the account tenko\$ exists and carries neither the SID nor the mark of this run'
            $script:world.calls | Should -Not -Contain 'dc1|NewTenkoAccount'
        } finally { $script:TkKerberosLineComplete = $false }
    }

    It 'a group policy object of the run''s name that this run did not make is refused' {
        $script:world.gpo = '00000000-0000-0000-0000-00000000abcd'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 1
        $script:lastError | Should -Match 'carries neither the SID nor the mark of this run'
    }

    It 'a remote folder owned by another account is refused, never adopted' {
        $script:world.badRemoteOwner = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:world.calls | Should -Not -Contain 'dc1|ExportDhcp'
    }
}

Describe 'The DHCP window' {
    BeforeAll {
        Install-FakeWorld
        $out = @(Invoke-FakeRun -Answers $script:FirstSitting 6>&1)
        $out[-1] | Should -Be 3 -Because $script:lastError
        $shown = ($out | Select-Object -SkipLast 1) -join "`n"
        $calls = @($script:world.calls)
        $tenko = @($script:world.tenkoCalls)
    }

    It 'puts the DHCP window''s warning into the DNS window''s own prompt, which stands for it within 15 minutes: no second question in one sitting' {
        $script:world.choices | Should -Be 0
        # In the prompt's text, which no redirection of the script's output can hide.
        $prompt = @($script:world.prompts | Where-Object { $_ -match 'start the DNS window' })
        $prompt.Count | Should -Be 1
        $prompt[0] | Should -Match 'The window was started by admin at 2026-11-21T10:00:00Z, according to Tenko'
        $prompt[0] | Should -Match 'stopped and disabled on dc1\.corp\.example\.test and dc2\.corp\.example\.test'
        $prompt[0] | Should -Match 'Tenko starts answering 192\.0\.2\.0/24 at once'
        $prompt[0] | Should -Match 'may take some minutes to reach every controller'
        $prompt[0] | Should -Match 'Tenko-Takeover\.ps1 -Reverse'
        $prompt[0] | Should -Match ([regex]::Escape((Get-TkSilenceText -Readings (Read-State).readings)))
        $shown | Should -Match "The DNS window's confirmation 0 minutes ago stands for the DHCP window"
    }

    It 'stops DHCPServer on both servers and reads the silence back, completes Tenko''s task, and only then removes both authorizations and reads them back on each controller' {
        $stop1 = [array]::IndexOf($calls, 'dc1|StopDhcp'); $stop2 = [array]::IndexOf($calls, 'dc2|StopDhcp')
        $task = [array]::IndexOf($calls, 'tenko|task-complete')
        $auth = [array]::IndexOf($calls, 'dc1|SetAuthorization')
        $read1 = [array]::LastIndexOf($calls, 'dc1|ReadAuthorization'); $read2 = [array]::LastIndexOf($calls, 'dc2|ReadAuthorization')
        $stop1 | Should -BeGreaterThan -1
        $stop2 | Should -BeGreaterThan $stop1
        $task | Should -BeGreaterThan $stop2 -Because 'Tenko goes on only once both silences are read back'
        $auth | Should -BeGreaterThan $task -Because 'the authorizations follow Tenko''s task'
        $read1 | Should -BeGreaterThan $auth
        $read2 | Should -BeGreaterThan $auth
        @($tenko | Where-Object { $_ -match '/steps/1/complete$' }).Count | Should -Be 1
        @((Read-State).values.barrier_pending).Count | Should -Be 0
    }

    It 'names the DHCP Server service exactly, never the DHCP client' {
        $text = $script:TkRemote.StopDhcp.ToString()
        $text | Should -Match '-Name DHCPServer'
        $text | Should -Not -Match '-Name Dhcp\b'
    }

    It 'is reversed with Windows ready before Tenko is silent: started unauthorized, the narrow write-back, authorized, and only then Tenko off and the restart' {
        $script:world.calls.Clear(); $script:world.tenkoCalls.Clear()
        $script:world.tenkoLeases = @(
            [ordered]@{ ip = '192.0.2.102'; client_id = '00-00-5e-00-53-12'; remaining_secs = 99999; host_name = 'planted' }
            [ordered]@{ ip = '192.0.2.155'; client_id = '00-00-5e-00-53-13'; remaining_secs = 60 }
            [ordered]@{ ip = '192.0.2.120'; client_id = '00-00-5e-00-53-14'; remaining_secs = 60 }
            [ordered]@{ ip = '198.51.100.7'; client_id = '00-00-5e-00-53-15'; remaining_secs = 60 }
            [ordered]@{ ip = '192.0.2.0103'; client_id = '00-00-5e-00-53-16'; remaining_secs = 60 }
            [ordered]@{ ip = '192.0.2.103'; client_id = 'evil"; Remove-Item'; remaining_secs = 60 }
        )
        Invoke-FakeRun -Answers @('r') | Should -Be 5 -Because $script:lastError
        $written = @($script:world.written | Where-Object { $_ -like 'dc1|*' })
        $written | Should -Contain 'dc1|192.0.2.101|00-00-5e-00-53-11|28800'
        $written | Should -Contain 'dc1|192.0.2.102|00-00-5e-00-53-12|28800'
        $written.Count | Should -Be 2 -Because 'the excluded, reserved, foreign, non-canonical and malformed leases are left out'
        $calls = @($script:world.calls)
        $startedUnauthorized = [array]::IndexOf($calls, 'dc1|serving=False')
        $write = [array]::IndexOf($calls, 'dc1|WriteLeases')
        $authorize = [array]::IndexOf($calls, 'dc1|SetAuthorization')
        $off = [array]::IndexOf($calls, 'tenko|scopes-off')
        $serving = [array]::IndexOf($calls, 'dc1|serving=True')
        $startedUnauthorized | Should -BeGreaterThan -1
        $write | Should -BeGreaterThan $startedUnauthorized
        $authorize | Should -BeGreaterThan $write
        $off | Should -BeGreaterThan $authorize -Because 'Tenko serves until Windows is ready'
        $serving | Should -BeGreaterThan $off
        $script:world.services.dc1.Status | Should -Be 'Running'
        $script:world.services.dc1.Start | Should -Be 'Automatic'
        (Read-State).values.Contains('reverted.takeover.192.0.2.0/24') | Should -BeTrue
    }
}

Describe 'A failure inside the DHCP window' {
    BeforeEach { Install-FakeWorld }

    It 'keeps the lease pairs read before the stop when the step resumes' {
        $script:world.failAt = 'ReadAuthorization'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        @((Read-State).values.leases['dc1.corp.example.test|192.0.2.0']).Count | Should -Be 1
        $script:world.calls.Clear()
        Invoke-FakeRun -Answers @('c', 'corp.example.test') | Should -Be 3 -Because $script:lastError
        $script:world.calls | Should -Not -Contain 'dc1|ReadLeases' -Because 'a resume never reads again what the state file holds'
        @((Read-State).values.leases['dc1.corp.example.test|192.0.2.0']).Count | Should -Be 1
    }

    It 'starts the first server again and leaves Tenko off when the stop of the second fails, and can still reverse' {
        $script:world.failAt = 'StopDhcp'; $script:world.failOn = 'dc2'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:lastError | Should -Match 'started again as they were and answer, and Tenko''s scopes stay off'
        $script:world.services.dc1.Status | Should -Be 'Running'
        $script:world.services.dc1.Serving | Should -BeTrue
        $script:world.scopesOn | Should -BeFalse
        $script:world.calls | Should -Not -Contain 'tenko|task-complete'
        $script:world.calls.Clear()
        Invoke-FakeRun -Reverse -Answers @() | Should -Be 5 -Because $script:lastError
        $script:world.services.dc1.Serving | Should -BeTrue
        $script:world.services.dc2.Serving | Should -BeTrue
    }

    It 'leaves Windows serving and Tenko off when a silence is not read back' {
        $script:world.stopFailsOn = 'dc2'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:lastError | Should -Match 'dc2\.corp\.example\.test is not silent'
        $script:world.services.dc1.Status | Should -Be 'Running'
        $script:world.services.dc1.Start | Should -Be 'Automatic'
        $script:world.services.dc2.Serving | Should -BeTrue
        $script:world.scopesOn | Should -BeFalse
        @($script:world.authorized).Count | Should -Be 2
        @((Read-State).values.stopped).Count | Should -Be 0
    }

    It 'asks Abort or Continue when more than 15 minutes have passed since the DNS window''s confirmation, and changes nothing on Abort, the default' {
        $script:TkWindowHoldSec = 0
        try {
            $answers = @($script:FirstSitting) + 'Abort'
            Invoke-FakeRun -Answers $answers | Should -Be 3
            $script:world.choices | Should -Be 1
            $script:world.lastChoice | Should -Match 'The DHCP window makes these changes'
            $script:lastError | Should -Match 'aborted at the console'
            $script:world.calls | Should -Not -Contain 'dc1|StopDhcp'
            $script:world.calls | Should -Not -Contain 'tenko|task-complete'
            $script:world.services.dc1.Serving | Should -BeTrue
        } finally { $script:TkWindowHoldSec = 900 }
        # A resumed sitting confirmed no DNS window in this process: it asks.
        Invoke-FakeRun -Answers @('c', '') | Should -Be 3 -Because 'a choice that names neither is Abort'
        $script:world.choices | Should -Be 2
        $script:world.calls | Should -Not -Contain 'dc1|StopDhcp'
        Invoke-FakeRun -Answers @('c', 'Continue') | Should -Be 3 -Because $script:lastError
        $script:world.choices | Should -Be 3
        $script:world.scopesOn | Should -BeTrue
    }

    It 'resumes after the silence into Tenko''s task without asking or stopping again' {
        $script:world.crashAtComplete = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        (Read-State).values.silenced | Should -BeTrue
        $script:world.scopesOn | Should -BeFalse
        Invoke-FakeRun -Answers @('c') | Should -Be 3 -Because $script:lastError
        $script:world.choices | Should -Be 0 -Because 'one sitting asks no second question, and a resume after the silence asks none'
        @($script:world.calls | Where-Object { $_ -like '*|StopDhcp' }).Count | Should -Be 2
        @($script:world.calls | Where-Object { $_ -eq 'tenko|task-complete' }).Count | Should -Be 1
        @($script:world.tenkoCalls | Where-Object { $_ -match '/takeover$' }).Count | Should -Be 1
    }

    It 'reads each service again on a resume and stops one that answers again before Tenko goes on' {
        $script:world.crashAtComplete = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        # Between the sittings someone starts dc1's service again.
        $script:world.services.dc1.Status = 'Running'; $script:world.services.dc1.Start = 'Automatic'
        $script:world.calls.Clear()
        Invoke-FakeRun -Answers @('c') | Should -Be 3 -Because $script:lastError
        $calls = @($script:world.calls)
        [array]::IndexOf($calls, 'dc1|ReadDhcpService') | Should -BeGreaterThan -1
        [array]::IndexOf($calls, 'dc1|StopDhcp') | Should -BeLessThan ([array]::IndexOf($calls, 'tenko|task-complete'))
        $calls | Should -Not -Contain 'dc2|StopDhcp' -Because 'dc2 was read back silent'
        $script:world.services.dc1.Status | Should -Be 'Stopped'
    }

    It 'starts Windows again, still authorized, and says who answers, when Tenko never completes its task' {
        $script:world.completeFails = $true
        $out = @(Invoke-FakeRun -Answers $script:FirstSitting 6>&1)
        $out[-1] | Should -Be 2
        $script:lastError | Should -Match 'Tenko did not complete the takeover of 192\.0\.2\.0/24 .*: Windows answers every scope again and Tenko is off; run Tenko-Takeover\.ps1 again to retry the DHCP window'
        ($out -join "`n") | Should -Match '192\.0\.2\.0/24: Windows answers \(dc1\.corp\.example\.test, dc2\.corp\.example\.test\); Tenko is off'
        $script:world.completes | Should -Be 3
        $script:world.services.dc1.Serving | Should -BeTrue
        $script:world.services.dc2.Serving | Should -BeTrue
        $script:world.scopesOn | Should -BeFalse
        @($script:world.authorized).Count | Should -Be 2
        (Read-State).values.Contains('silenced') | Should -BeFalse
        $script:world.completeFails = $false
        Invoke-FakeRun -Answers @('c', 'Continue') | Should -Be 3 -Because $script:lastError
        $script:world.scopesOn | Should -BeTrue
    }

    It 'reverts the completed takeover first, then starts Windows, when the second completion fails' {
        $script:world.twoScopes = $true; $script:world.completeOk = 1
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:lastError | Should -Match 'Windows answers every scope again and Tenko is off; run Tenko-Takeover\.ps1 -Reverse'
        $calls = @($script:world.calls)
        $off = [array]::IndexOf($calls, 'tenko|scopes-off')
        $off | Should -BeGreaterThan ([array]::IndexOf($calls, 'tenko|task-complete'))
        [array]::LastIndexOf($calls, 'dc1|serving=True') | Should -BeGreaterThan $off
        $script:world.services.dc1.Serving | Should -BeTrue
        $script:world.scopesOn | Should -BeFalse
        $script:world.completeOk = 0
        Invoke-FakeRun -Answers @('r') | Should -Be 5 -Because $script:lastError
        $script:world.services.dc1.Serving | Should -BeTrue
    }

    It 'reverts and starts Windows again when Tenko''s job fails after its task was completed' {
        $script:world.jobFailsAfter = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:lastError | Should -Match 'the takeover of 192\.0\.2\.0/24 ended failed after its task was completed: Windows answers every scope again'
        $script:world.services.dc1.Serving | Should -BeTrue
        $script:world.scopesOn | Should -BeFalse
        @($script:world.calls | Where-Object { $_ -like '*|ReadAuthorization' }).Count | Should -Be 0 -Because 'nothing waits for a replica before Windows answers'
    }

    It 'takes a completion Tenko already made as made, and a job that already succeeded as completed' {
        $script:world.completeThenFail = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:world.completes | Should -Be 1
        $script:world.scopesOn | Should -BeTrue
        # A record lost between the completion and the state file: the job's success counts.
        Install-FakeWorld
        $script:world.failAt = 'SetAuthorization'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $path = Join-Path (Get-TkStateDir 'corp.example.test') 'state.json'
        $data = ConvertFrom-TkJson -Chars ([System.IO.File]::ReadAllText($path)).ToCharArray()
        $data.values.Remove('completed.takeover.192.0.2.0/24')
        [System.IO.File]::WriteAllBytes($path, (ConvertTo-TkJsonByte $data))
        Invoke-FakeRun -Answers @('c') | Should -Be 3 -Because $script:lastError
        @($script:world.calls | Where-Object { $_ -eq 'tenko|task-complete' }).Count | Should -Be 1
    }

    It 'records a pending barrier beside the run''s marker, which a sitting without the state file offers to finish' {
        $script:TkReplicaWaitSec = 0
        try {
            $script:world.staleReads = 1000
            Invoke-FakeRun -Answers $script:FirstSitting 3>$null | Should -Be 3 -Because $script:lastError
            $script:world.markerPending | Should -Be 'dc1.corp.example.test,dc2.corp.example.test'
            Remove-Item -LiteralPath (Get-TkStateDir 'corp.example.test') -Recurse -Force
            $script:world.staleReads = 0
            $out = @(Invoke-FakeRun -Answers @('corp.example.test', 'y', 'y') 3>$null 6>&1)
            ($out -join "`n") | Should -Match 'has a pending step: the removal of the DHCP authorization of dc1\.corp\.example\.test, dc2\.corp\.example\.test'
            ($out -join "`n") | Should -Match 'the pending step is done'
            $script:world.markerPending | Should -Be ''
        } finally { $script:TkReplicaWaitSec = 300 }
    }

    It 'resumes inside the authorization barrier without completing Tenko''s task twice' {
        $script:world.failAt = 'SetAuthorization'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:world.scopesOn | Should -BeTrue
        Invoke-FakeRun -Answers @('c') | Should -Be 3 -Because $script:lastError
        @($script:world.calls | Where-Object { $_ -eq 'tenko|task-complete' }).Count | Should -Be 1
        $script:world.choices | Should -Be 0
        @($script:world.authorized).Count | Should -Be 0
    }

    It 'ends the sitting with the barrier pending and a warning when a replica does not catch up, and a later sitting clears it' {
        $script:TkReplicaWaitSec = 0
        try {
            $script:world.staleReads = 1000
            $out = @(Invoke-FakeRun -Answers $script:FirstSitting 3>&1)
            $out[-1] | Should -Be 3 -Because $script:lastError
            $script:world.scopesOn | Should -BeTrue
            @($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message }) -join ' ' | Should -Match 'has not reached dc1\.corp\.example\.test, dc2\.corp\.example\.test yet'
            @((Read-State).values.barrier_pending) | Should -Be @('dc1.corp.example.test', 'dc2.corp.example.test')
            $script:world.staleReads = 0
            $out = @(Invoke-FakeRun -Answers @('', '') 6>&1)
            ($out -join "`n") | Should -Match 'Pending: the removal of the DHCP servers'' authorization has not reached'
            ($out -join "`n") | Should -Match 'has now reached every controller'
            @((Read-State).values.barrier_pending).Count | Should -Be 0
        } finally { $script:TkReplicaWaitSec = 300 }
    }

    It 'turns Tenko''s scopes on again when the restart of Windows fails, so that one side serves' {
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:world.restartFails = $true
        $script:world.calls.Clear()
        Invoke-FakeRun -Answers @('r') | Should -Be 2
        $script:lastError | Should -Match "Tenko's scopes are on again"
        $script:world.scopesOn | Should -BeTrue
        $script:world.calls | Should -Contain 'tenko|scopes-on'
    }

    It 'stops the server that did restart before Tenko goes on again, when the other restart fails' {
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:world.restartFailsOn = 'dc2'
        $script:world.calls.Clear()
        Invoke-FakeRun -Answers @('r') | Should -Be 2
        $calls = @($script:world.calls)
        $served = [array]::IndexOf($calls, 'dc1|serving=True')
        $stopped = [array]::LastIndexOf($calls, 'dc1|StopDhcp')
        $on = [array]::IndexOf($calls, 'tenko|scopes-on')
        $served | Should -BeGreaterThan -1
        $stopped | Should -BeGreaterThan $served
        $on | Should -BeGreaterThan $stopped -Because 'Tenko goes on only once no Windows server serves'
        $script:world.services.dc1.Status | Should -Be 'Stopped'
        $script:world.services.dc1.Start | Should -Be 'Disabled'
        @($script:world.authorized).Count | Should -Be 0 -Because 'the next reverse starts each server unauthorized again'
        $script:world.restartFailsOn = ''
        Invoke-FakeRun -Answers @('r') | Should -Be 5 -Because $script:lastError
        $script:world.services.dc1.Serving | Should -BeTrue
        $script:world.services.dc2.Serving | Should -BeTrue
    }

    It 'puts back the scopes already reverted when a later revert fails, with Windows stopped again' {
        $script:world.twoScopes = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:world.revertFailAt = 2
        $script:world.calls.Clear()
        Invoke-FakeRun -Answers @('r') | Should -Be 2
        $script:lastError | Should -Match "Tenko's revert failed"
        @($script:world.calls | Where-Object { $_ -eq 'tenko|scopes-on' }).Count | Should -Be 1 -Because 'the one scope reverted is on again'
        $script:world.calls | Should -Not -Contain 'dc1|serving=True'
        $script:world.services.dc1.Status | Should -Be 'Stopped'
        $script:world.revertFailAt = 0
        Invoke-FakeRun -Answers @('r') | Should -Be 5 -Because $script:lastError
    }

    It 'tries the call that turns Tenko on again three times, then names what serves and the command that completes it' {
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:world.restartFails = $true; $script:world.resumeFails = 'down'
        Invoke-FakeRun -Answers @('r') | Should -Be 2
        $script:world.resumeCalls | Should -Be 3
        $script:lastError | Should -Match 'no server answers 192\.0\.2\.0/24 now, the Windows servers are stopped; run Tenko-Takeover\.ps1 -Reverse again once Tenko answers'
        $script:world.services.dc1.Status | Should -Be 'Stopped'
        $script:world.restartFails = $false; $script:world.resumeFails = ''
        $script:world.calls.Clear()
        Invoke-FakeRun -Answers @('r') | Should -Be 5 -Because $script:lastError
        $calls = @($script:world.calls)
        [array]::IndexOf($calls, 'tenko|scopes-on') | Should -BeLessThan ([array]::IndexOf($calls, 'dc1|serving=False')) -Because 'the next reverse turns Tenko on first'
    }

    It 'takes a refusal of that call as Tenko''s decision: no retry, and the next reverse brings Windows back without asking again' {
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:world.restartFails = $true; $script:world.resumeFails = 'refuse'
        Invoke-FakeRun -Answers @('r') | Should -Be 2
        $script:world.resumeCalls | Should -Be 1
        $script:lastError | Should -Match 'Tenko refused to turn 192\.0\.2\.0/24 on again .*make the Windows DHCP servers start again, then run Tenko-Takeover\.ps1 -Reverse'
        $script:world.restartFails = $false
        Invoke-FakeRun -Answers @('r') | Should -Be 5 -Because $script:lastError
        $script:world.resumeCalls | Should -Be 1
        $script:world.services.dc1.Serving | Should -BeTrue
    }

    It 'tells an ended session apart from a refusal: no permanent mark, and the next reverse asks Tenko again' {
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:world.restartFails = $true; $script:world.resumeFails = 'session'
        Invoke-FakeRun -Answers @('r') | Should -Be 2
        $script:world.resumeCalls | Should -Be 1
        $script:lastError | Should -Match 'the session with Tenko ended before it turned 192\.0\.2\.0/24 on again .*asks for a new approval'
        (Read-State).values.Contains('refused.takeover.192.0.2.0/24') | Should -BeFalse
        $script:world.restartFails = $false; $script:world.resumeFails = ''
        Invoke-FakeRun -Answers @('r') | Should -Be 5 -Because $script:lastError
        $script:world.resumeCalls | Should -Be 2 -Because 'the next sitting turns Tenko on first'
    }

    It 'reads the replicas until they show the change, and judges the last read' {
        $script:world.staleReads = 3
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        @($script:world.calls | Where-Object { $_ -eq 'dc1|Replicate' }).Count | Should -BeGreaterThan 1
    }

    It 'finishes the check in a quiet network with the warning and the takeover recorded as unproven, and a later sitting says whether Tenko has answered since' {
        $script:TkAckWaitSec = 0
        try {
            $script:world.acks = 0
            $out = @(Invoke-FakeRun -Answers $script:FirstSitting 3>&1 6>&1)
            $out[-1] | Should -Be 3 -Because $script:lastError
            $text = @($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message }) -join ' '
            $text | Should -Match ([regex]::Escape($script:TkQuietText))
            $text | Should -Match '87\.5 percent of the lease time.*ipconfig /renew.*or run -Reverse'
            $text | Should -Match 'Not answered yet: 192\.0\.2\.0/24\.'
            ($out -join "`n") | Should -Match "Tenko's scopes are on; not yet proven by an answered client: 192\.0\.2\.0/24"
            ($out -join "`n") | Should -Not -Match 'Tenko serves the scopes'
            (Read-State).steps['5.check'].state | Should -Be 'done'
            @((Read-State).values.unproven) | Should -Be @('192.0.2.0/24')
            $out = @(Invoke-FakeRun -Answers @('', '') 6>&1)
            ($out -join "`n") | Should -Match 'Tenko reports no answered client yet for 192\.0\.2\.0/24'
            @($script:world.prompts | Where-Object { $_ -match 'finish \(phase 6\)' })[-1] | Should -Match 'Tenko reports no answered client yet for 192\.0\.2\.0/24' -Because 'the finish names what is unproven, and does not refuse'
            $script:world.acks = 2
            $out = @(Invoke-FakeRun -Answers @('', '') 6>&1)
            ($out -join "`n") | Should -Match 'Tenko reports that it has answered a client of every scope since the DHCP window'
            (Read-State).values.Contains('unproven') | Should -BeFalse
        } finally { $script:TkAckWaitSec = 300 }
    }

    It 'proves each scope on its own: the one with no answered client is named, and the record clears only when both are answered' {
        $script:TkAckWaitSec = 0
        try {
            $script:world.twoScopes = $true
            $script:world.acksByScope = @{ '192.0.2.0/24' = 3; '198.51.100.0/24' = 0 }
            $out = @(Invoke-FakeRun -Answers $script:FirstSitting 3>&1)
            $out[-1] | Should -Be 3 -Because $script:lastError
            (@($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message }) -join ' ') | Should -Match 'Not answered yet: 198\.51\.100\.0/24\.$'
            @((Read-State).values.unproven) | Should -Be @('198.51.100.0/24')
            # A counter that is not a number counts as not answered, and ends nothing.
            $script:world.acksByScope['198.51.100.0/24'] = 'many'
            $out = @(Invoke-FakeRun -Answers @('', '') 6>&1)
            $out[-1] | Should -Be 3 -Because $script:lastError
            @((Read-State).values.unproven) | Should -Be @('198.51.100.0/24')
            $script:world.acksByScope['198.51.100.0/24'] = 1
            [void](Invoke-FakeRun -Answers @('', ''))
            (Read-State).values.Contains('unproven') | Should -BeFalse
        } finally { $script:TkAckWaitSec = 300 }
    }

    It 'reads only the item of the scope''s own job, whatever the server lists first, and counts a scope without a job as unproven' {
        $script:TkAckWaitSec = 0
        try {
            $script:world.acks = 0; $script:world.ignoreFilter = $true; $script:world.foreignFirst = $true
            Invoke-FakeRun -Answers $script:FirstSitting 3>$null | Should -Be 3 -Because $script:lastError
            @((Read-State).values.unproven) | Should -Be @('192.0.2.0/24') -Because 'another job''s counter is never this scope''s'
        } finally { $script:TkAckWaitSec = 300 }
        $state = @{ Data = @{ readings = [ordered]@{ dhcp = @([ordered]@{ scopes = @([ordered]@{ cidr = '198.51.100.0/24' }) }) }; jobs = [ordered]@{} } }
        @(Get-TkUnproven -State $state) | Should -Be @('198.51.100.0/24')
    }

    It 'tells a node that reports no ACK counter apart from a counter of 0, and refuses two items of one job with exit 4' {
        $script:TkAckWaitSec = 0
        try {
            # Right after the silence: the check stops and says which side serves.
            $script:world.noCounterByJob = $true
            Invoke-FakeRun -Answers $script:FirstSitting 3>$null | Should -Be 2
            $script:lastError | Should -Match "Tenko's node does not report answered clients for 192\.0\.2\.0/24 \(its takeover has no ACK counter\).*Tenko's scopes are on and the Windows DHCP services are stopped: update the node, then run the script again, or run it with -Reverse"
            (Read-State).steps['5.check'].state | Should -Be 'failed'
            $script:world.services.dc1.Serving | Should -BeFalse
            # A later sitting with no failed step reports it and goes on.
            Install-FakeWorld
            $script:world.acks = 0
            Invoke-FakeRun -Answers $script:FirstSitting 3>$null | Should -Be 3 -Because $script:lastError
            $script:world.noCounterByJob = $true
            $out = @(Invoke-FakeRun -Answers @('', '') 3>&1 6>&1)
            $out[-1] | Should -Be 3 -Because $script:lastError
            (@($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] }).Message -join ' ') | Should -Match "does not report answered clients for 192\.0\.2\.0/24.*The scopes stay recorded as unproven\."
            ($out -join "`n") | Should -Not -Match 'Tenko reports no answered client yet'
            @((Read-State).values.unproven) | Should -Be @('192.0.2.0/24')
        } finally { $script:TkAckWaitSec = 300 }
        $job = '0190d1c2-0000-7000-8000-000000000001'
        $state = @{ Data = @{ readings = [ordered]@{ dhcp = @([ordered]@{ scopes = @([ordered]@{ cidr = '192.0.2.0/24' }) }) }; jobs = [ordered]@{ 'takeover.192.0.2.0/24' = $job } } }
        Mock Invoke-Tenko { [ordered]@{ items = @([ordered]@{ job = $job; acks = 0 }, [ordered]@{ job = $job; acks = 5 }) } }
        $caught = $null
        try { [void](Get-TkUnproven -State $state) } catch { $caught = $_.Exception }
        $caught.Data['tk.exit'] | Should -Be 4
        $caught.Message | Should -Match "lists the job $job of 192\.0\.2\.0/24 2 times"
    }

    It 'refuses with exit 4 a node that names one job for two scopes, while Windows still serves' {
        $script:world.twoScopes = $true; $script:world.sameJob = $true
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 4
        $script:lastError | Should -Match 'Tenko named the job \S+ for the takeover of 198\.51\.100\.0/24 and of 192\.0\.2\.0/24, so the script cannot prove each scope on its own\. Windows still serves\. Tenko may hold a takeover job for 198\.51\.100\.0/24 that this run did not record.*cancel it in Tenko before you run the script again'
        $script:world.calls | Should -Not -Contain 'dc1|StopDhcp'
        $script:world.services.dc1.Serving | Should -BeTrue
    }

    It 'refuses the DHCP window on a node that cannot report answered clients, before its question and any stop' {
        $script:world.failRoute = 'takeover$'
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:world.takeoverList = 'missing'
        $script:world.calls.Clear()
        Invoke-FakeRun -Answers @('c', 'Continue') | Should -Be 2
        $script:lastError | Should -Match "this node's version of Tenko cannot report answered clients per takeover .*so the DHCP window is not started and Windows answers as before: update the node"
        $script:world.choices | Should -Be 0
        $script:world.calls | Should -Not -Contain 'dc1|StopDhcp'
        $script:world.services.dc1.Serving | Should -BeTrue
    }

    It 'gives no warning when a client is answered within the wait' {
        $out = @(Invoke-FakeRun -Answers $script:FirstSitting 3>&1)
        $out[-1] | Should -Be 3 -Because $script:lastError
        @($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] -and $_.Message -match 'has not answered a client yet' }) | Should -BeNullOrEmpty
        (Read-State).values.Contains('unproven') | Should -BeFalse
    }

    It 'lets no confirmation of an earlier run in the same process stand for the next' {
        $script:TkWindowWatch = [System.Diagnostics.Stopwatch]::StartNew()
        Mock Assert-TkHost { if ($null -ne $script:TkWindowWatch) { throw 'an earlier run''s confirmation was still held' } }
        $caught = ''
        try { [void](Invoke-Takeover -Directory '') } catch { $caught = $_.Exception.Message }
        $caught | Should -Not -Match 'still held'
    }
}

Describe 'The DNS reverse' {
    BeforeEach {
        Install-FakeWorld
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        # Tenko serves a new ordinary name and a locator record of its own after the flip.
        $script:world.tenkoAdds['_msdcs.corp.example.test'] = @([pscustomobject]@{ Name = '_ldap._tcp.dc'; Type = 'SRV'; Data = '0 100 389 evil.corp.example.test' })
        $script:world.tenkoAdds['corp.example.test'] = @([pscustomobject]@{ Name = 'new1'; Type = 'A'; Data = '192.0.2.140' })
        Invoke-FakeRun -Reverse | Should -Be 5 -Because $script:lastError
    }

    It 'shows the differences and keeps Tenko''s version only where the domain''s name is typed, with names listed apart kept at their flip-time records' {
        $out = @(Invoke-FakeRun -Reverse -Answers @('corp.example.test', 'no') 6>&1)
        $out[-1] | Should -Be 5 -Because $script:lastError
        ($out -join "`n") | Should -Match '!\+ _ldap\._tcp\.dc\._msdcs\.corp\.example\.test SRV 0 100 389 evil\.corp\.example\.test'
        ($out -join "`n") | Should -Match ' \+ new1\.corp\.example\.test A 192\.0\.2\.140'
        @($script:world.records['corp.example.test'] | Where-Object { $_.Name -eq 'new1' }).Count | Should -Be 1
        @($script:world.records['_msdcs.corp.example.test'] | Where-Object { $_.Data -match 'evil' }).Count | Should -Be 0
    }

    It 'shows a TXT record it cannot read as a difference to keep or restore, rather than stopping the way back' {
        $script:world.tenkoAdds['corp.example.test'] += [pscustomobject]@{ Name = 'note'; Type = 'TXT'; Data = @('v=spf1 -all') }
        $script:world.txtUnread = $true
        $out = @(Invoke-FakeRun -Reverse -Answers @('corp.example.test', 'no') 6>&1)
        $out[-1] | Should -Be 5 -Because $script:lastError
        ($out -join "`n") | Should -Match ' \+ note\.corp\.example\.test TXT unrendered: not read'
        @($script:world.records['corp.example.test'] | Where-Object { $_.Name -eq 'note' }).Count | Should -Be 1
    }

    It 'shows a value it could not read at the flip and cannot read now as a change, though both read alike' {
        $path = Join-Path (Get-TkStateDir 'corp.example.test') 'state.json'
        $data = ConvertFrom-TkJson -Chars ([System.IO.File]::ReadAllText($path)).ToCharArray()
        $data.values['records.corp.example.test'] = @(@($data.values['records.corp.example.test']) + 'note.corp.example.test|TXT|unrendered: not read' | Sort-Object -CaseSensitive)
        [System.IO.File]::WriteAllBytes($path, (ConvertTo-TkJsonByte $data))
        $script:world.records['corp.example.test'] += [pscustomobject]@{ Name = 'note'; Type = 'TXT'; Data = @('v=spf1 -all') }
        $script:world.txtUnread = $true
        $out = @(Invoke-FakeRun -Reverse -Answers @('corp.example.test', 'no') 6>&1)
        $out[-1] | Should -Be 5 -Because $script:lastError
        ($out -join "`n") | Should -Match ' - note\.corp\.example\.test TXT unrendered: not read \(at the flip\)'
        ($out -join "`n") | Should -Match ' \+ note\.corp\.example\.test TXT unrendered: not read'
    }

    It 'sets every kept zone''s apex NS back to the controllers without asking, and reads it back on each controller' {
        $out = @(Invoke-FakeRun -Reverse -Answers @('corp.example.test', 'no') 6>&1)
        $out[-1] | Should -Be 5 -Because $script:lastError
        foreach ($zone in @($script:world.zones.Keys)) {
            @($script:world.records[$zone] | Where-Object { $_.Name -eq '@' -and $_.Type -eq 'NS' } | ForEach-Object { $_.Data } | Sort-Object) | Should -Be @('dc1.corp.example.test', 'dc2.corp.example.test') -Because $zone
        }
        @($script:world.prompts | Where-Object { $_ -match '^Type (corp\.example\.test|_msdcs\.corp\.example\.test|2\.0\.192\.in-addr\.arpa) to keep' }) | Should -BeNullOrEmpty
        $script:world.calls | Should -Contain 'dc2|ReadZone'
    }

    It 'keeps a name server the zone named at the flip besides the controllers, and drops Tenko''s' {
        # A secondary outside the domain, at the zone's apex at the flip.
        $path = Join-Path (Get-TkStateDir 'corp.example.test') 'state.json'
        $data = ConvertFrom-TkJson -Chars ([System.IO.File]::ReadAllText($path)).ToCharArray()
        $data.values['records.corp.example.test'] = @(@($data.values['records.corp.example.test']) + 'corp.example.test|NS|ns3.example.net' | Sort-Object -CaseSensitive)
        [System.IO.File]::WriteAllBytes($path, (ConvertTo-TkJsonByte $data))
        Invoke-FakeRun -Reverse -Answers @('corp.example.test', 'no') | Should -Be 5 -Because $script:lastError
        @($script:world.records['corp.example.test'] | Where-Object { $_.Name -eq '@' -and $_.Type -eq 'NS' } | ForEach-Object { $_.Data } | Sort-Object) | Should -Be @('dc1.corp.example.test', 'dc2.corp.example.test', 'ns3.example.net')
    }

    It 'stops the way back when a controller loads an apex NS set that still names Tenko' {
        $script:world.nsStaleOn = 'dc2'
        Invoke-FakeRun -Reverse -Answers @('corp.example.test', 'no') | Should -Be 2
        $script:lastError | Should -Match 'on dc2\.corp\.example\.test names the name servers .*tenko\.corp\.example\.test after the way back, not every controller and no Tenko'
    }

    It 'stops the way back when a controller''s apex NS set cannot be read' {
        $script:world.nsUnreadOn = 'dc2'
        Invoke-FakeRun -Reverse -Answers @('corp.example.test', 'no') | Should -Be 2
        $script:lastError | Should -Match 'the apex NS set of corp\.example\.test on dc2\.corp\.example\.test could not be read after the way back: injected: the RPC server is unavailable'
    }

    It 'restores the export of phase 2 when the domain''s name is not typed' {
        Invoke-FakeRun -Reverse -Answers @('no') | Should -Be 5 -Because $script:lastError
        @($script:world.restoredFromBackup) | Should -Contain 'corp.example.test'
        @($script:world.restoredFromBackup) | Should -Contain '_msdcs.corp.example.test'
        @($script:world.records['corp.example.test'] | Where-Object { $_.Name -eq 'new1' }).Count | Should -Be 0
    }

    It 'cuts the zones loose from Tenko before it reads them: a record Tenko adds after the read never reaches the directory' {
        $script:world.lateAdds['corp.example.test'] = @([pscustomobject]@{ Name = 'late'; Type = 'A'; Data = '203.0.113.7' })
        $script:world.calls.Clear()
        Invoke-FakeRun -Reverse -Answers @('corp.example.test', 'no') | Should -Be 5 -Because $script:lastError
        @($script:world.tenkoAdds['corp.example.test'] | Where-Object { $_.Name -eq 'late' }).Count | Should -Be 1 -Because 'Tenko did add it after the read'
        @($script:world.records['corp.example.test'] | Where-Object { $_.Name -eq 'late' }).Count | Should -Be 0
        $calls = @($script:world.calls)
        [array]::IndexOf($calls, 'dc1|FreezeZone') | Should -BeLessThan ([array]::IndexOf($calls, 'dc1|ReadRecords'))
    }

    It 'integrates nothing that differs from what was shown, record by record' {
        $script:world.fixIgnored = $true
        Invoke-FakeRun -Reverse -Answers @('corp.example.test', 'no') | Should -Be 4
        # The domain zone's apex NS is written; the locator record set back below the apex is not.
        $script:lastError | Should -Match '^the copy of _msdcs\.corp\.example\.test on dc1\.corp\.example\.test differs from what was shown in 1 records \(first: _ldap\._tcp\.dc\._msdcs\.corp\.example\.test\|SRV\|0 100 389 evil\.corp\.example\.test\); nothing of it reached the directory'
        $script:world.zones['corp.example.test'].dc1.Ds | Should -BeTrue
        @($script:world.records['_msdcs.corp.example.test'] | Where-Object { $_.Data -match 'evil' }).Count | Should -Be 0
        $script:world.zones['_msdcs.corp.example.test'].dc1.Ds | Should -BeFalse
    }

    It 'lists a delegation under _tcp apart and sets it back when its name is not typed; the start of authority goes back too' {
        $script:world.tenkoAdds['corp.example.test'] += [pscustomobject]@{ Name = '_tcp'; Type = 'NS'; Data = 'ns.evil.example.test' }
        $out = @(Invoke-FakeRun -Reverse -Answers @('corp.example.test', 'no', 'no') 6>&1)
        $out[-1] | Should -Be 5 -Because $script:lastError
        ($out -join "`n") | Should -Match '!\+ _tcp\.corp\.example\.test NS ns\.evil\.example\.test'
        ($out -join "`n") | Should -Match 'corp\.example\.test: A \+1 -0, NS \+1 -0; 1 marked !'
        @($script:world.records['corp.example.test'] | Where-Object { $_.Type -eq 'NS' -and $_.Name -ne '@' }).Count | Should -Be 0
        # The conversion already named the PDC emulator, so nothing was written: Windows refuses a write that changes nothing.
        $script:world.soa['corp.example.test'] | Should -Be @('dc1.corp.example.test.', 'hostmaster.corp.example.test.')
        $script:world.soaSet.Count | Should -Be 0
    }

    It 'sets back a locator record Tenko deleted: the removal of a name and type the copy lacks does not stop the way back' {
        $script:world.tenkoAdds.Remove('_msdcs.corp.example.test')
        $script:world.tenkoDrops['_msdcs.corp.example.test'] = @('_ldap._tcp.dc|SRV')
        $out = @(Invoke-FakeRun -Reverse -Answers @('corp.example.test', 'no') 6>&1)
        $out[-1] | Should -Be 5 -Because $script:lastError
        ($out -join "`n") | Should -Match '!- _ldap\._tcp\.dc\._msdcs\.corp\.example\.test SRV 0 100 389 dc1\.corp\.example\.test'
        @($script:world.records['_msdcs.corp.example.test'] | Where-Object { $_.Type -eq 'SRV' } | ForEach-Object { $_.Data }) | Should -Be @('0 100 389 dc1.corp.example.test')
    }

    It 'writes the start of authority back where its flip-time responsible person differs from the one Tenko served' {
        $path = Join-Path (Get-TkStateDir 'corp.example.test') 'state.json'
        $data = ConvertFrom-TkJson -Chars ([System.IO.File]::ReadAllText($path)).ToCharArray()
        $data.values['soa.corp.example.test'].rname = 'admin.corp.example.test.'
        [System.IO.File]::WriteAllBytes($path, (ConvertTo-TkJsonByte $data))
        Invoke-FakeRun -Reverse -Answers @('corp.example.test', 'no') | Should -Be 5 -Because $script:lastError
        $script:world.soaSet['corp.example.test'] | Should -Be 'dc1.corp.example.test. admin.corp.example.test.'
        $script:world.soa['corp.example.test'] | Should -Be @('dc1.corp.example.test.', 'admin.corp.example.test.')
        $script:world.soaSet.Count | Should -Be 1
    }

    It 'restores the export of a zone whose name listed apart differs in a type the script cannot write back' {
        $script:world.tenkoAdds['corp.example.test'] += [pscustomobject]@{ Name = 'DomainDnsZones'; Type = 'TXT'; Data = 'planted' }
        Invoke-FakeRun -Reverse -Answers @('corp.example.test', 'no', 'no') | Should -Be 5 -Because $script:lastError
        @($script:world.restoredFromBackup) | Should -Contain 'corp.example.test'
        @($script:world.records['corp.example.test'] | Where-Object { $_.Type -eq 'TXT' -or $_.Name -eq 'new1' }).Count | Should -Be 0
    }

    It 'integrates nothing whose time to live or start of authority timers changed after it was shown' {
        $script:world.ttlTamper = $true
        Invoke-FakeRun -Reverse -Answers @('corp.example.test', 'no') | Should -Be 4
        $script:lastError | Should -Match 'differs from what was shown in 2 records .*pc1\.corp\.example\.test\|a\|192\.0\.2\.120 ttl'
        $script:world.zones['corp.example.test'].dc1.Ds | Should -BeFalse
        $script:world.ttlTamper = $false; $script:world.timersTamper = $true
        Invoke-FakeRun -Reverse -Answers @('corp.example.test', 'no') | Should -Be 4
        $script:lastError | Should -Match 'start of authority timers 1 600 86400 3600 3600, shown 900 600 86400 3600 3600'
    }

    It 'integrates nothing whose start of authority keeps Tenko''s names after it was set back' {
        $script:world.soaIgnored = $true
        $script:world.calls.Clear()
        Invoke-FakeRun -Reverse -Answers @('corp.example.test', 'no') | Should -Be 4
        $script:lastError | Should -Match 'start of authority names tenko\.corp\.example\.test\. hostmaster\.corp\.example\.test\., recorded dc1\.corp\.example\.test\. hostmaster\.corp\.example\.test\.'
        $script:world.calls | Should -Not -Contain 'dc1|IntegrateZone'
    }

    It 'puts each zone back into the partition the discovery read' {
        Invoke-FakeRun -Reverse -Answers @('corp.example.test', 'no') | Should -Be 5 -Because $script:lastError
        $script:world.integratedScope['corp.example.test'] | Should -Be 'Domain|'
        $script:world.integratedScope['_msdcs.corp.example.test'] | Should -Be 'Forest|'
    }

    It 'finishes a restore that stopped between the removal of the zone and its load' {
        $script:world.restoreBreaks = $true
        Invoke-FakeRun -Reverse -Answers @('no') | Should -Be 2
        $script:world.zones['corp.example.test'].dc1.Type | Should -Be 'Missing'
        Invoke-FakeRun -Reverse -Answers @('no') | Should -Be 5 -Because $script:lastError
        $script:world.zones['corp.example.test'].dc1.Ds | Should -BeTrue
        @($script:world.restoredFromBackup) | Should -Contain 'corp.example.test'
        @($script:world.records['corp.example.test'] | Where-Object { $_.Name -eq 'new1' }).Count | Should -Be 0
    }
}

Describe 'Tenko''s computer account' {
    BeforeEach {
        Install-FakeWorld
        $script:TkKerberosLineComplete = $true
        $script:world.zones['corp.example.test'].dc1.Update = 'Secure'
        $script:world.zones['corp.example.test'].dc2.Update = 'Secure'
    }
    AfterEach { $script:TkKerberosLineComplete = $false }

    It 'is created with one DNS name, AES only, no group and no delegation, and its rights are warned about by SID' {
        Mock Invoke-FakeTenko -ParameterFilter { $Path -eq '/dns/kerberos/adopt' } { $script:world.pwdLastSet = '200'; [void]$script:world.tenkoCalls.Add('POST /dns/kerberos/adopt'); [ordered]@{} }
        $warnings = @(Invoke-FakeRun -Answers $script:FirstSitting 3>&1)
        $warnings[-1] | Should -Be 3
        $script:world.accounts.Contains('tenko$') | Should -BeTrue
        $text = ($warnings | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message }) -join ' '
        $text | Should -Match 'S-1-5-21-1000-2000-3000-1234 may reset the password of Tenko''s account'
        $text | Should -Not -Match 'S-1-5-21-1000-2000-3000-512 may'
        $text | Should -Not -Match '-517 may|S-1-5-32-56[01] may' -Because 'a computer object''s default groups hold their default attributes'
        $script:TkRemote.NewTenkoAccount.ToString() | Should -Not -Match 'HTTP/'
    }

    It 'warns about Cert Publishers and the license servers beyond the attributes they hold by default' {
        Mock Invoke-FakeTenko -ParameterFilter { $Path -eq '/dns/kerberos/adopt' } { $script:world.pwdLastSet = '200'; [ordered]@{} }
        $script:world.tenkoAcl = 'O:DAG:DUD:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)(A;;WP;;;CA)(OA;;WP;bf967a79-0de6-11d0-a285-00aa003049e2;;S-1-5-32-561)'
        $warnings = @(Invoke-FakeRun -Answers $script:FirstSitting 3>&1)
        $warnings[-1] | Should -Be 3
        $text = ($warnings | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message }) -join ' '
        $text | Should -Match 'S-1-5-21-1000-2000-3000-517 may write Tenko''s account'
        $text | Should -Match 'S-1-5-32-561 may write Tenko''s account'
    }

    It 'is disabled when Tenko has not changed its password in time, by the stopwatch and pwdLastSet' {
        $script:TkPasswordChangeSec = 0
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:world.disabled | Should -Be $script:world.accounts['tenko$']
        $script:lastError | Should -Match 'disabled'
    }

    It 'is removed by the reverse, by its SID, only after every zone is back on its update setting' {
        Mock Invoke-FakeTenko -ParameterFilter { $Path -eq '/dns/kerberos/adopt' } { $script:world.pwdLastSet = '200'; [ordered]@{} }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        foreach ($phase in 5, 4, 3, 2) { Invoke-FakeRun -Reverse | Should -Be 5 -Because $script:lastError }
        $script:world.accounts.Contains('tenko$') | Should -BeFalse
        $script:world.zones['corp.example.test'].dc1.Update | Should -Be 'Secure'
    }

    It 'fails the reverse when a zone is left open to unsigned updates' {
        Mock Invoke-FakeTenko -ParameterFilter { $Path -eq '/dns/kerberos/adopt' } { $script:world.pwdLastSet = '200'; [ordered]@{} }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        Invoke-FakeRun -Reverse | Should -Be 5
        $script:world.leaveOpen = $true
        Invoke-FakeRun -Reverse | Should -Be 2
        $script:lastError | Should -Match 'open to unsigned updates'
    }
}

Describe 'Without Tenko' {
    It 'reverses the Windows half after the confirmation and records Tenko''s half as pending' {
        Install-FakeWorld
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:world.unreachable = $true
        $script:world.tenkoCalls.Clear()
        $out = @(Invoke-FakeRun -Reverse -Answers @('corp.example.test') 3>&1)
        $out[-1] | Should -Be 5 -Because $script:lastError
        ($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] }).Message | Should -Match 'may still serve DHCP'
        $script:world.tenkoCalls | Should -BeNullOrEmpty
        $script:world.services.dc1.Status | Should -Be 'Running'
        @((Read-State).values['pending.5']).Count | Should -BeGreaterThan 0
    }

    It 'refuses the Windows half alone with exit 1 when Tenko answers with another version, and changes nothing' {
        # The real reachability test and connect, against a node that answers its health with another version.
        $reachable = ${function:Test-TkReachable}
        $connect = ${function:Connect-TkNode}
        Install-FakeWorld
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $script:world.addresses['tenko.corp.example.test'] = @('192.0.2.53')
        Mock Test-TkReachable $reachable
        Mock Connect-TkNode $connect
        Mock Invoke-TkHttp { @{ Status = 200; Json = @{ version = '9.9.9' } } }
        $shape = Get-WindowsShape
        $changes = @(Get-WindowsChange).Count
        $prompts = $script:world.prompts.Count
        Invoke-FakeRun -Reverse -Answers @('corp.example.test') 3>$null | Should -Be 1
        $script:lastError | Should -Match "runs version 9\.9\.9; this script is version $([regex]::Escape($script:TkVersion)): take the script of the node's own release"
        @(Get-WindowsChange).Count | Should -Be $changes
        Get-WindowsShape | Should -Be $shape
        $script:world.prompts.Count | Should -Be $prompts -Because 'no half reverse is offered'
        (Read-State).values.Contains('pending.5') | Should -BeFalse
    }

    It 'sets every zone back from the freeze when it reverses the DNS window, and names each zone Tenko may still hold as primary' {
        Install-FakeWorld
        # A stop at the first flip with Tenko gone: the zone recorded as flipped stays frozen.
        $script:world.failRoute = 'flip$'
        Mock Invoke-FakeTenko -ParameterFilter { $Path -like '/dns/zones[?]*' -and (Get-PSCallStack).FunctionName -contains 'Write-TkZoneUpdate' } { throw 'the connection to Tenko failed: injected' }
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 2
        $script:world.zones['corp.example.test'].dc1.Update | Should -Be 'None'
        $script:world.unreachable = $true
        $out = @(Invoke-FakeRun -Reverse -Answers @('corp.example.test') 3>&1)
        $out[-1] | Should -Be 5 -Because $script:lastError
        foreach ($zone in @($script:world.zones.Keys)) { foreach ($dc in 'dc1', 'dc2') { $script:world.zones[$zone][$dc].Update | Should -Be 'NonsecureAndSecure' -Because "$zone on $dc" } }
        @($out | Where-Object { "$_" -like 'corp.example.test takes updates on Windows again while Tenko may still hold it as primary*with: tenko dns zone flip corp.example.test --to secondary --primary 192.0.2.11' }).Count | Should -Be 1
        $out = @(Invoke-FakeRun -Reverse -Answers @('corp.example.test') 3>&1)
        $out[-1] | Should -Be 5 -Because $script:lastError
        @($out | Where-Object { "$_" -like '*stays frozen*' }) | Should -BeNullOrEmpty
        foreach ($zone in @($script:world.zones.Keys)) { $script:world.zones[$zone].dc2.Update | Should -Be 'NonsecureAndSecure' -Because $zone }
    }
}

Describe 'The dry run' {
    It 'prints the change list, changes nothing on Windows and contacts no Tenko' {
        Install-FakeWorld
        $out = @(Invoke-FakeRun -DryRun -Answers @('corp.example.test', 'y', '1') 6>&1)
        $out[-1] | Should -Be 0
        ($out -join "`n") | Should -Match 'Changes on Windows'
        Get-WindowsChange | Should -BeNullOrEmpty
        $script:world.tenkoCalls | Should -BeNullOrEmpty
        Should -Invoke Connect-TkNode -Times 0
        Should -Invoke Request-TkApproval -Times 0
        Test-Path -LiteralPath (Get-TkStateDir 'corp.example.test') | Should -BeFalse
    }
}

Describe 'The policy findings in SYSVOL' {
    # Find-TkSysvolMatch ran with `return , @(...)`, which wrapped the list in one more array:
    # with no match the DHCP start list held two empty arrays and the discovery refused the
    # DHCP window with a blank policy name. The share is replaced by one file in a temp folder.
    BeforeAll {
        $script:policyDir = Join-Path ([System.IO.Path]::GetTempPath()) ([System.IO.Path]::GetRandomFileName())
        New-Item -ItemType Directory -Path $script:policyDir | Out-Null
        $script:policyFile = Join-Path $script:policyDir 'Services.xml'
    }
    AfterAll { Remove-Item -LiteralPath $script:policyDir -Recurse -Force }

    It 'finds nothing in a domain without a matching policy' {
        Set-Content -LiteralPath $script:policyFile -Value '<NTServices />' -Encoding UTF8
        Mock Test-Path { $true }
        Mock Get-ChildItem { Get-Item -LiteralPath $script:policyFile }
        $found = Find-TkPolicyFinding 'corp.example.test'
        @($found.DhcpStart).Count | Should -Be 0
        @($found.Passwords).Count | Should -Be 0
    }

    It 'finds nothing when SYSVOL has no Policies folder' {
        Mock Test-Path { $false }
        $found = Find-TkPolicyFinding 'corp.example.test'
        @($found.DhcpStart).Count | Should -Be 0
        @($found.Passwords).Count | Should -Be 0
    }

    It 'gives one entry for each matching policy file, never a blank one' {
        Set-Content -LiteralPath $script:policyFile -Value '<NTServices serviceName="DHCPServer" cpassword="x" />' -Encoding UTF8
        Mock Test-Path { $true }
        Mock Get-ChildItem { Get-Item -LiteralPath $script:policyFile }
        $found = Find-TkPolicyFinding 'corp.example.test'
        @($found.Passwords).Count | Should -Be 1
        @($found.DhcpStart).Count | Should -Be 1
        $found.DhcpStart | Should -Be $script:policyFile
        $found.Passwords | Should -Be $script:policyFile
    }
}

Describe 'The state file' {
    It 'holds no password, token, session or code after every phase' {
        Install-FakeWorld
        Invoke-FakeRun -Answers $script:FirstSitting | Should -Be 3 -Because $script:lastError
        $text = [System.IO.File]::ReadAllText((Join-Path (Get-TkStateDir 'corp.example.test') 'state.json'))
        $text | Should -Not -Match 'tnk[abc]?_'
        $text | Should -Not -Match 'Tk1-'
        $text | Should -Not -CMatch '(?<![0-9a-f-])[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}(?![0-9a-f-])' -Because 'an approval code has the form of four groups of four, a UUID has none'
    }
}
