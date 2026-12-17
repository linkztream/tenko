# The DHCP window's side of the fake node and the fake DHCP servers, loaded after Fake.ps1:
# the run view with its takeover entries and skip counts, the start of the window, the skipped
# list in pages, the cancel of a job; the blocks that read an interface's binding and a
# pending reboot and write the restore values on a server; a choice prompt and a contact
# prompt that answer from their own queues. Every route and block not named here goes to
# Fake.ps1. A refusal goes through the script's own Invoke-TkCall, so the script reads its
# code and params as it reads a real node's.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'mocks bind the parameters of the functions they replace')]
param()

$script:FakeTenkoBase = ${function:Invoke-FakeTenko}
$script:FakeRemoteBase = ${function:Invoke-FakeRemote}

function Get-FakeWindowWorld {
    return @{
        # Plan scopes as the run prepared them, in order (filled at the first start).
        scopes = @()
        # cidr -> the run view's entry; cidr -> what the fake keeps beside it.
        jobs = [ordered]@{}; meta = @{}; created = 0
        # The answers to the start in turn (the last one kept): ok, ok200, ok202 (both through
        # the script's own call), conflict, lost (started, answer lost), down (nothing started),
        # missingScope, twice, sameJob, badId, or 'refuse|<status>|<code>|<reason>'.
        startModes = [System.Collections.ArrayList]@('ok'); startBodies = [System.Collections.ArrayList]@()
        # The states a job shows on its n-th read after the start (the last one kept), fields
        # set once it waits at the silence step (atWait, by cidr or '*'), fields after its
        # cancel (afterCancel, by cidr or '*'), entries left out of the view (drop), the read
        # after which a job past its deadline shows failed.
        sequence = @(@{ state = 'running'; step = 1 }, @{ state = 'waiting'; step = 3 })
        atWait = @{}; afterCancel = @{}; drop = @{}; deadlineAfter = 300
        # A node that answers none of the window's calls (down), from the downFrom-th read of
        # the run view after the first start on; the run view without a field (viewDrop: takeover, skipped) or with
        # takeover in another form (viewForm); a bound on the reads that ends an endless wait.
        reads = 0; after = 0; started = $false; down = $false; downFrom = 0; readLimit = 2000; guardFired = $false
        viewDrop = ''; viewForm = $null
        # The skipped list: counts by code (byCodeNull: the cause missing), the owned_other
        # items, a page's size, cursors refused with 400, answers 401.
        byCodeNull = $false; otherCodes = [ordered]@{ 'migrate.skip.unsupported_option' = 3 }
        owned = @(
            [ordered]@{ scope = '192.0.2.0/24'; item = 'printer-3f'; code = 'migrate.skip.owned_other' }
            [ordered]@{ scope = '192.0.2.0/24'; item = 'badge-reader-12'; code = 'migrate.skip.owned_other' }
        )
        pageSize = 1000; cursorFaults = 0; skippedUnauthorized = 0; pages = 0
        # The cancel's refusal ('409', '404') by job id or by scope; every cancel in order.
        cancelReply = @{}; cancelReplyByScope = @{}; cancels = [System.Collections.ArrayList]@()
        # Interfaces per server, by short name; the list a later read answers (bindingsLater,
        # from the second read on); a pending reboot per server.
        bindings = @{
            dc1 = @([ordered]@{ alias = 'LAN-A'; address = '192.0.2.21'; bound = $true }, [ordered]@{ alias = 'Backup'; address = '198.51.100.21'; bound = $false })
            dc2 = @([ordered]@{ alias = 'LAN-A'; address = '192.0.2.22'; bound = $true })
        }
        bindingsLater = @{}; bindingReads = @{}; reboot = @{}
        # A server whose exporter does not start once the window's jobs exist (once).
        exporterFailOn = ''
        # What each server's WriteRestoreValues received, by short name.
        restore = @{}
        # The contact a person types (name, phone), how often it was asked.
        contactName = 'the network on-call'; contactPhone = '555-0100'; contactAsks = 0
        # The choice prompts' answers in turn: go (the one choice that is not Abort), Abort,
        # or '' (Enter: the default); every prompt shown.
        choiceQueue = [System.Collections.ArrayList]@(); choiceLog = [System.Collections.ArrayList]@()
        # Scopes added to each server beyond the fake's own (many).
        many = 0
    }
}

function Get-FakeRebootAnswer {
    # A pending-reboot read's answer: the block's keys are not measured yet, so the answer is
    # a boolean that also carries the proposed keys as properties.
    param([bool]$Pending)
    $answer = [psobject]::new($Pending)
    foreach ($key in 'Pending', 'RebootPending', 'RebootRequired', 'PendingFileRenameOperations', 'Servicing', 'Update', 'Rename') { $answer | Add-Member -NotePropertyName $key -NotePropertyValue $Pending }
    return $answer
}

function Get-FakePlanScope {
    # The plan's scopes as the run prepared them on the node.
    $scopes = @($script:world.tenkoCalls | Where-Object { $_ -match '^POST /migrate/mirrors/[^/]+/scopes/([^/]+)/prepare$' } | ForEach-Object { [void]($_ -match '/scopes/([^/]+)/prepare$'); [uri]::UnescapeDataString($Matches[1]) })
    return @($scopes | Select-Object -Unique)
}

function Send-FakeProblem {
    # A refusal as the node writes it, read by the script's own call.
    param([string]$Method, [string]$Path, [object]$Body, [int]$Status, [string]$Code, [System.Collections.IDictionary]$Params = [ordered]@{})
    $problem = [ordered]@{ code = $Code; detail = "injected $Code" }
    # The node's serializer leaves out params without one.
    if ($Params.Count -gt 0) { $problem.params = $Params }
    $script:world.httpReply = @{ Status = $Status; Json = $problem; Text = ''; Code = $Code; Detail = $problem.detail }
    return , (& $script:RealTkCall -Method $Method -Path $Path -Body $Body -Expect $script:world.expect -TimeoutMs $script:world.timeoutMs)
}

function Send-FakeAnswer {
    # A success with its status through the script's own call.
    param([string]$Method, [string]$Path, [object]$Body, [int]$Status, [object]$Json)
    $script:world.httpReply = @{ Status = $Status; Json = $Json; Text = ''; Code = ''; Detail = '' }
    return , (& $script:RealTkCall -Method $Method -Path $Path -Body $Body -Expect $script:world.expect -TimeoutMs $script:world.timeoutMs)
}

function Add-FakeWindowJob {
    # One job per plan scope, once: a second start answers the same jobs (the node converges a repeated start).
    $win = $script:world.win
    if ($win.scopes.Count -eq 0) { $win.scopes = @(Get-FakePlanScope) }
    foreach ($cidr in $win.scopes) {
        if ($win.jobs.Contains($cidr)) { continue }
        $id = [guid]::NewGuid().ToString()
        $win.created++
        $win.jobs[$cidr] = [ordered]@{ scope = $cidr; job = $id; state = 'running'; step = 1; cancel_requested = $false; error_code = $null; deadline = '2026-12-02T12:00:00Z'; row_state = $null; counts = $null; scope_enabled = $false }
        $win.meta[$cidr] = @{ reads = 0; canceled = $false; applied = $false; waited = $false }
    }
}

function Get-FakeJobList {
    $win = $script:world.win
    return @($win.jobs.Keys | ForEach-Object { [ordered]@{ scope = $_; job = $win.jobs[$_].job } })
}

function Merge-FakeField {
    param([System.Collections.IDictionary]$Entry, [System.Collections.IDictionary]$Fields)
    if ($null -eq $Fields) { return }
    foreach ($key in @($Fields.Keys)) { $Entry[$key] = $Fields[$key] }
    if ($Entry.state -eq 'missing') { foreach ($key in 'step', 'cancel_requested', 'error_code', 'deadline', 'row_state', 'counts', 'scope_enabled') { $Entry[$key] = $null } }
}

function Get-FakeFieldFor {
    param([hashtable]$Table, [string]$Cidr)
    if ($Table.ContainsKey($Cidr)) { return $Table[$Cidr] }
    if ($Table.ContainsKey('*')) { return $Table['*'] }
    return $null
}

function Get-FakeRunEntry {
    # The takeover entries of one read of the run view.
    $win = $script:world.win
    $entries = foreach ($cidr in @($win.jobs.Keys)) {
        $entry = $win.jobs[$cidr]; $meta = $win.meta[$cidr]
        $meta.reads++
        if ($meta.canceled) {
            if (-not $meta.applied) {
                $meta.applied = $true
                $after = Get-FakeFieldFor $win.afterCancel $cidr
                if ($null -eq $after) { $after = @{ state = 'canceled'; cancel_requested = $true } }
                Merge-FakeField $entry $after
            }
        } elseif ($entry.state -ne 'missing') {
            $at = [math]::Min($meta.reads, $win.sequence.Count) - 1
            Merge-FakeField $entry $win.sequence[$at]
            if ($entry.state -eq 'waiting' -and $entry.step -eq 3 -and -not $meta.waited) { $meta.waited = $true; Merge-FakeField $entry (Get-FakeFieldFor $win.atWait $cidr) }
            elseif ($meta.waited) { Merge-FakeField $entry (Get-FakeFieldFor $win.atWait $cidr) }
            # Tenko ends a job at its deadline.
            if ($meta.reads -ge $win.deadlineAfter -and @('succeeded', 'failed', 'canceled', 'missing') -notcontains $entry.state) { $entry.state = 'failed'; $entry.error_code = 'jobs.deadline' }
        }
        if (-not $win.drop.ContainsKey($cidr)) {
            $copy = [ordered]@{}
            foreach ($key in @($entry.Keys)) { $copy[$key] = $entry[$key] }
            $copy
        }
    }
    return @($entries)
}

function Get-FakeSkipped {
    $win = $script:world.win
    if ($win.jobs.Count -eq 0) { return $null }
    $byCode = $null
    if (-not $win.byCodeNull) {
        $byCode = [ordered]@{}
        if ($win.owned.Count -gt 0) { $byCode['migrate.skip.owned_other'] = $win.owned.Count }
        foreach ($code in $win.otherCodes.Keys) { $byCode[$code] = $win.otherCodes[$code] }
    }
    # total: the items skipped over the jobs whose adoption is done (T5 V3), not the jobs.
    return [ordered]@{ jobs_done = $win.jobs.Count; total = $win.owned.Count + [long]($win.otherCodes.Values | Measure-Object -Sum).Sum; by_code = $byCode }
}

function Invoke-FakeTenko {
    param([string]$Method, [string]$Path, [object]$Body, [int]$TimeoutMs)
    $w = $script:world
    $win = $w.win
    $route = "$Method $($Path -replace '\?.*$', '')"
    $query = $(if ($Path -match '\?(.*)$') { $Matches[1] } else { '' })
    $handled = '^(GET /migrate/runs/[^/]+(/skipped)?|POST /migrate/runs/[^/]+/takeover|POST /jobs/[^/]+/cancel|GET /dhcp/scopes)$'
    if ($route -notmatch $handled) { return (& $script:FakeTenkoBase -Method $Method -Path $Path -Body $Body -TimeoutMs $TimeoutMs) }
    [void]$w.tenkoCalls.Add("$Method $Path")
    $call = @{ Method = $Method; Path = $Path; Body = $Body }
    if ($win.down) { [void]$w.calls.Add('tenko|down'); throw 'the connection to Tenko failed: injected' }
    switch -Regex ($route) {
        '^GET /migrate/runs/[^/]+/skipped$' {
            [void]$w.calls.Add("tenko|skipped $query")
            if (++$win.pages -gt 200) { throw 'the fake ends an endless paging' }
            if ($win.skippedUnauthorized -gt 0) { $win.skippedUnauthorized--; return (Send-FakeProblem @call -Status 401 -Code 'auth.session.expired') }
            $cursor = $(if ($query -match '(^|&)cursor=([^&]*)') { [uri]::UnescapeDataString($Matches[2]) } else { '' })
            # As the route writes it: a refused cursor 400 sys.invalid_cursor without params,
            # next_cursor null on the last page.
            if ($cursor -and $win.cursorFaults -gt 0) { $win.cursorFaults--; return (Send-FakeProblem @call -Status 400 -Code 'sys.invalid_cursor') }
            $all = @($win.owned)
            if ($query -notmatch '(^|&)code=') { $all = @($all) + @([ordered]@{ scope = '192.0.2.0/24'; item = 'option-249'; code = 'migrate.skip.unsupported_option' }) }
            elseif ($query -notmatch '(^|&)code=migrate\.skip\.owned_other(&|$)') { $all = @() }
            $limit = $(if ($query -match '(^|&)limit=(\d+)') { [int]$Matches[2] } else { 100 })
            $size = [math]::Min($limit, $win.pageSize)
            $at = $(if ($cursor -match '^p(\d+)$') { [int]$Matches[1] } else { 0 })
            $page = [ordered]@{ items = @($all | Select-Object -Skip $at -First $size); next_cursor = $null; unknown = 0 }
            if ($at + $size -lt $all.Count) { $page.next_cursor = "p$($at + $size)" }
            return $page
        }
        '^GET /migrate/runs/[^/]+$' {
            [void]$w.calls.Add('tenko|view')
            if (++$win.reads -gt $win.readLimit) { $win.guardFired = $true; throw 'the connection to Tenko failed: the fake ends an endless wait' }
            if ($win.started -and $win.downFrom -gt 0 -and ++$win.after -ge $win.downFrom) { $win.down = $true; [void]$w.calls.Add('tenko|down'); throw 'the connection to Tenko failed: injected' }
            $view = & $script:FakeTenkoBase -Method $Method -Path $Path -Body $Body -TimeoutMs $TimeoutMs
            $view.takeover = @(Get-FakeRunEntry)
            $view.skipped = Get-FakeSkipped
            if ($null -ne $win.viewForm) { $view.takeover = $win.viewForm }
            if ($win.viewDrop) { $view.Remove($win.viewDrop) }
            return $view
        }
        '^POST /migrate/runs/[^/]+/takeover$' {
            [void]$w.calls.Add('tenko|start')
            $win.started = $true
            [void]$win.startBodies.Add($Body)
            $mode = [string]$win.startModes[0]
            if ($win.startModes.Count -gt 1) { $win.startModes.RemoveAt(0) }
            if ($mode -like 'refuse|*') {
                $part = $mode.Split('|')
                $params = [ordered]@{}
                if ($part[3]) { $params.reason = $part[3] }
                return (Send-FakeProblem @call -Status ([int]$part[1]) -Code $part[2] -Params $params)
            }
            switch ($mode) {
                'conflict' { return (Send-FakeProblem @call -Status 409 -Code 'auth.conflict') }
                'down' { throw 'the connection to Tenko failed: injected' }
                'lost' { Add-FakeWindowJob; throw 'the connection to Tenko failed: injected after the start' }
            }
            Add-FakeWindowJob
            $jobs = @(Get-FakeJobList)
            switch ($mode) {
                'missingScope' { $jobs = @($jobs | Select-Object -First ($jobs.Count - 1)) }
                'twice' { $jobs = @($jobs) + @([ordered]@{ scope = $jobs[0].scope; job = $jobs[0].job }) }
                'sameJob' { $jobs = @($jobs | ForEach-Object { [ordered]@{ scope = $_.scope; job = $jobs[0].job } }) }
                'badId' { $jobs = @($jobs | ForEach-Object { [ordered]@{ scope = $_.scope; job = 'not-a-uuid/../../runs' } }) }
            }
            $answer = [ordered]@{ jobs = $jobs }
            if ($mode -eq 'ok200') { return (Send-FakeAnswer @call -Status 200 -Json $answer) }
            if ($mode -eq 'ok202') { return (Send-FakeAnswer @call -Status 202 -Json $answer) }
            return $answer
        }
        '^POST /jobs/([^/]+)/cancel$' {
            $id = $Matches[1]
            [void]$w.calls.Add("tenko|cancel $id")
            [void]$win.cancels.Add($id)
            $cidr = @($win.jobs.Keys | Where-Object { $win.jobs[$_].job -eq $id })
            if ($cidr.Count -eq 0) { return (Send-FakeProblem @call -Status 404 -Code 'jobs.not_found') }
            $meta = $win.meta[$cidr[0]]
            $reply = [string]$win.cancelReply[$id]
            if (-not $reply -and $win.cancelReplyByScope.ContainsKey($cidr[0])) { $reply = [string]$win.cancelReplyByScope[$cidr[0]] }
            if ($reply -eq '404') { $meta.canceled = $true; return (Send-FakeProblem @call -Status 404 -Code 'jobs.not_found') }
            if ($meta.canceled -or $reply -eq '409') { $meta.canceled = $true; return (Send-FakeProblem @call -Status 409 -Code 'jobs.invalid_transition') }
            $meta.canceled = $true
            return [ordered]@{ id = $id; state = 'running'; cancel_requested = $true }
        }
        '^GET /dhcp/scopes$' { return [ordered]@{ items = @() } }
    }
}

function Invoke-FakeRemote {
    param([string]$Server, [string]$Name, [object[]]$Arguments)
    $w = $script:world
    $win = $w.win
    $s = Get-FakeShort $Server
    # A server's exporter runs on the mirror host as the task named for that server.
    if ($Name -eq 'StartExporter') {
        $s = ([string]$Arguments[0]).Split(' ')[-1]
        if ($win.exporterFailOn -eq $s -and $win.jobs.Count -gt 0) {
            $win.exporterFailOn = ''
            [void]$w.calls.Add("$s|$Name")
            throw "injected failure at $Name on $Server"
        }
        [void]$w.calls.Add("$s|$Name")
    }
    if ($Name -ne 'ReadBinding' -and $Name -ne 'WriteRestoreValues' -and $Name -notmatch 'Reboot') {
        $result = & $script:FakeRemoteBase -Server $Server -Name $Name -Arguments $Arguments
        if ($Name -eq 'ReadDhcpServer' -and $win.many -gt 0) {
            # Many networks: /24s of the benchmark range 198.18.0.0/15 on every server.
            $extra = foreach ($n in 0..($win.many - 1)) { @{ Id = "198.$(18 + [math]::Floor($n / 256)).$($n % 256).0"; Mask = '255.255.255.0'; Start = "198.$(18 + [math]::Floor($n / 256)).$($n % 256).100"; End = "198.$(18 + [math]::Floor($n / 256)).$($n % 256).199"; State = 'Active'; LeaseSeconds = $w.leaseSeconds; Exclusions = @(); Reservations = @(); Hosts = @() } }
            $result.Scopes = @($result.Scopes) + @($extra)
        }
        return $result
    }
    [void]$w.calls.Add("$s|$Name")
    if ($w.failAt -eq $Name -and -not $w.failed -and (-not $w.failOn -or $w.failOn -eq $s) -and $w.failSkip-- -le 0) { $w.failed = $true; throw "injected failure at $Name on $Server" }
    if ($Name -match 'Reboot') { return (Get-FakeRebootAnswer ([bool]$win.reboot[$s])) }
    # The block answers what it reads back from the file it wrote.
    if ($Name -eq 'WriteRestoreValues') { $win.restore[$s] = @($Arguments); return $Arguments[1] }
    $win.bindingReads[$s] = 1 + [int]$win.bindingReads[$s]
    $list = $(if ($win.bindingReads[$s] -gt 1 -and $win.bindingsLater.ContainsKey($s)) { $win.bindingsLater[$s] } else { $win.bindings[$s] })
    foreach ($interface in @($list)) { [pscustomobject]$interface }
}

function Install-FakeWindowWorld {
    # Fake.ps1's world and mocks, then the window's. Call inside a BeforeEach or an It.
    Install-FakeWorld
    $script:world.win = Get-FakeWindowWorld
    $script:world.httpReply = $null
    $script:world.expect = @()
    $script:world.timeoutMs = $script:TkHttpTimeoutMs
    Mock Invoke-TkCall {
        $script:world.expect = $Expect
        $script:world.timeoutMs = $(if ($TimeoutMs) { $TimeoutMs } else { $script:TkHttpTimeoutMs })
        if ($script:world.unlisted -notcontains "$Method $($Path -replace '\?.*$', '')") { return Invoke-FakeTenko -Method $Method -Path $Path -Body $Body -TimeoutMs $TimeoutMs }
        return , (& $script:RealTkCall -Method $Method -Path $Path -Body $Body -Expect $Expect -TimeoutMs $TimeoutMs)
    }
    Mock Invoke-TkHttp -ParameterFilter { $null -ne $script:world.httpReply } {
        $reply = $script:world.httpReply
        $script:world.httpReply = $null
        return $reply
    }
    # The contact's prompts answer from the window's world; every other prompt from the queue.
    Mock Read-TkAnswer {
        $win = $script:world.win
        if ($Prompt -match 'phone|contact|to call|on-call|on call') {
            [void]$script:world.prompts.Add($Prompt)
            [void]$script:world.calls.Add('prompt|contact')
            if (++$win.contactAsks -gt 6) { throw "the contact was asked for $($win.contactAsks) times" }
            if ($Prompt -match 'phone') { return [string]$win.contactPhone }
            return [string]$win.contactName
        }
        if ($script:world.answers.Count -eq 0) { throw "no answer queued for the prompt: $Prompt" }
        $next = $script:world.answers[0]
        $script:world.answers.RemoveAt(0)
        [void]$script:world.prompts.Add($Prompt)
        return [string]$next
    }
    Mock Read-TkChoice {
        $w = $script:world
        $win = $w.win
        $page = @(Get-ChildItem -LiteralPath (Get-TkStateDir 'corp.example.test') -Filter 'window-*.txt' -ErrorAction SilentlyContinue)
        [void]$win.choiceLog.Add([pscustomobject]@{ Caption = $Caption; Message = $Message; Choices = @($Choices); Default = $Default; Page = ($page.Count -gt 0); Slept = $w.slept })
        [void]$w.calls.Add("prompt|$($win.choiceLog.Count)")
        $w.choices++
        $w.lastChoice = $Message
        if ($win.choiceQueue.Count -eq 0) { throw "no answer queued for the choice: $Caption" }
        $next = [string]$win.choiceQueue[0]
        $win.choiceQueue.RemoveAt(0)
        if ($next -eq '') { return $Choices[$Default] }
        $abort = @($Choices | Where-Object { ($_ -replace '&', '') -eq 'Abort' })
        if ($next -eq 'Abort') { return $abort[0] }
        $other = @($Choices | Where-Object { ($_ -replace '&', '') -ne 'Abort' })
        if ($other.Count -ne 1) { throw "the choice $Caption offers no single way on: $($Choices -join ', ')" }
        return $other[0]
    }
}
