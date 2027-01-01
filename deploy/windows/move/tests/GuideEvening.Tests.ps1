# The guide in the evening: rows P (one step at a time) and C (the evening) of the guided move. Each test carries its row's number.

BeforeAll {
  . (Join-Path $PSScriptRoot 'World.ps1')
  $script:span = @{ first = '192.0.2.162'; last = '192.0.2.219' }
  function Get-Last($r, $n = 16) { @($r.Lines | Where-Object { $_.Trim() } | Select-Object -Last $n) -join "`n" }
  function Hold($s, $text) {      # another process has the lock: written, read by all, open to its end
    $f = [IO.File]::Open("$(Folder $s)\step.lock", 'Create', 'Write', 'Read'); $x = [Text.Encoding]::ASCII.GetBytes("$text"); $f.Write($x, 0, $x.Length); $f.Flush(); $f }
  function Read-Shared($f) { $x = [IO.File]::Open($f, 'Open', 'Read', 'ReadWrite'); try { [IO.StreamReader]::new($x).ReadToEnd() } finally { $x.Close() } }
  # A real Silence, and what its lock said while it ran: so the tests need not know how the lock is written
  function Get-Running {
    New-Office; $null = Prepare; $global:kept = $null
    $global:hook = { if (-not $global:kept) { $global:kept = @{ lock = Read-Shared "$(Folder W1)\step.lock"; held = Test-Held W1; there = Test-Held W2 } } }
    $global:made = Move-Now; $global:hook = $null; $global:kept.words = @($made.Steps | Where-Object { $_.Step -eq 'Silence' })[0].Words; $global:kept.lines = [IO.File]::ReadAllLines($kept.words) }
}
AfterAll { Remove-World }

Describe 'P1 and P3: when a step is done, and its words' {
  It 'P1 <step>, <how>: not done, and no later step is started' -ForEach @(
    foreach ($s in 'Start', 'Reserve', 'Cards') { @{ step = $s; how = 'an error after its last line' }; @{ step = $s; how = 'without its last line for W2' } }) {
    $line = @{ Start = 'W2: service on, cards off'; Reserve = 'W2: .* are reserved or given to nobody'; Cards = 'back: done' }[$step]; $script:hit = 0
    Evening; $global:tamper = { param($s, $p) if ($s -eq $step) { if ($how -like 'an error*') { $p.code = 1 } else { $q = @($p.queue.ToArray()); $p.queue.Clear(); foreach ($l in $q) { if ($l -match $line) { $script:hit++ } else { $p.queue.Enqueue($l) } } } } }.GetNewClosure()
    $r = Guide @{ Net = 'y'; Home = 'H', 'Q'; Off = 'TENKO IS OFF'; Alone = '' }; $all = 'Start', 'Reserve', 'Cards'
    foreach ($later in @($all | Select-Object -Skip ([array]::IndexOf($all, $step) + 1))) { @($r.Steps | Where-Object Go).Step | Should -Not -Contain $later -Because $r.Text }; @($r.Steps | Where-Object Go).Step | Should -Contain $step; Assert-Words $r 'P3' }
  It 'P1 Fence with an error after its last line is not done' { New-Office; $global:tamper = { param($s, $p) if ($s -eq 'Fence') { $p.code = 1 } }; $r = Guide 'Net=y', 'T=y'; Assert-Words $r 'P3'; $r.Asked | Should -Not -Contain 'Ready' }
  It 'P3 every word of a step is shown, line by line while it runs, and each step has a file of its own' {
    New-Office; $r = Prepare; $m = Move-Now; $global:late += [timespan]::FromMinutes(2); $h = Guide $goHome; $files = @()
    foreach ($x in $r, $m, $h) { foreach ($s in $x.Steps) { $files += $s.Words; $s.Words | Should -Match "^$([regex]::Escape((Folder W1)))\\words\\[^\\]*\d[^\\]*-$($s.Step)\.txt$"
      foreach ($l in [IO.File]::ReadAllLines($s.Words)) { if ($l.Trim() -and $s.Step -ne 'Look') { ($x.Lines -join "`n").Contains($l.Trim()) | Should -BeTrue -Because "'$l' of $($s.Step) is shown" } } } }
    @($files | Select-Object -Unique).Count | Should -Be $files.Count -Because 'no two steps share a file' }
  It 'P3 the file is shown as it grows, not at its end' {
    New-Office; $null = Prepare; $script:first = 0; $script:last = 0; $global:tamper = { param($s, $p) if ($s -eq 'Silence') { $script:p = $p } }
    $global:spy = { if ($script:p -and -not $script:p.ended) { if (-not $script:first) { $script:first = $global:g.screen.Count }; $script:last = $global:g.screen.Count } }
    $r = Move-Now; $last | Should -BeGreaterThan ($first + 2) -Because "the screen grows while the step runs: $($r.Text)" }
  It 'P3 a reason longer than the hidden window is wide is not cut inside a word' {
    Evening; $why = 'the service cannot be started, for ' + ((1..30 | ForEach-Object { "reason$_" }) -join ' '); $w.W1.broken = $why; $r = Guide @{ Net = 'y'; Home = 'H', 'Q'; Off = 'TENKO IS OFF'; Alone = '' }
    $r.Text | Should -Match (($why.Split(' ') | ForEach-Object { [regex]::Escape($_) }) -join '\s+'); Assert-Words $r 'P3' }
}

Describe 'P2: the lock' {
  It 'P2 while a step runs, its own server''s lock is held and tells of it, the partner''s is not; after its end it is free' {
    Get-Running; $kept.held | Should -BeTrue; $kept.there | Should -BeFalse -Because 'it holds no file on the partner'; $kept.lock | Should -Match 'Silence'; $kept.lock | Should -Match "\b$PID\b"; $kept.lock | Should -Match '\d\d:\d\d'
    $kept.lock | Should -Match ([regex]::Escape([IO.Path]::GetFileName($kept.words))); Test-Held W1 | Should -BeFalse }
  It 'P2 a step with -Go refuses while a step runs on <_>, and changes nothing' -ForEach 'W1', 'W2' { New-Office; $h = Hold $_ 'x'; $before = Get-Windows; try { $r = M Fence -Go; $r | Should -Not -Match 'fence: done'; Get-Windows | Should -Be $before } finally { $h.Close() }; M Fence -Go | Should -Match 'fence: done' }
  It 'P2 a step without -Go needs no lock' { New-Office; $h = Hold W1 'x'; try { M Look | Should -Match 'Pool '; M Fence | Should -Match 'will be kept out' } finally { $h.Close() } }
  It 'P2 with -Without the partner is not asked' { Evening; $h = Hold W2 'x'; try { Back W2 | Should -Match 'back: done with W1' } finally { $h.Close() } }
  It 'P2 a start while a step runs on <s>, from <from>: its words to the end, then the state anew, and no step that changes' -ForEach @{ s = 'W1'; from = 'W1' }, @{ s = 'W1'; from = 'W2' } {
    Get-Running; $n = [math]::Max(1, $kept.lines.Count - 3); [IO.File]::WriteAllLines($kept.words, [string[]]$kept.lines[0..($n - 1)]); $script:h = Hold $s $kept.lock; $script:turn = 0
    $global:spy = { if ($h -and ++$script:turn -eq 5) { [IO.File]::AppendAllText($kept.words, ($kept.lines[$n..($kept.lines.Count - 1)] -join "`r`n") + "`r`n"); $h.Close(); $script:h = $null } }
    $before = Get-Windows; try { $r = Guide @{ Net = 'y'; Home = 'Q' } -On $from } finally { if ($h) { $h.Close() } }
    Assert-Words $r 'P2' @{ step = 'Silence'; server = $s }; Assert-Order $r.Text 'A step runs already', $kept.lines[0], $kept.lines[-2], 'WINDOWS IS SILENT'; @($r.Steps | Where-Object Go) | Should -BeNullOrEmpty; Get-Windows | Should -Be $before }
  It 'P2 five minutes without a new word: E ends the step that runs on this server' {
    Get-Running; $i = [Diagnostics.ProcessStartInfo]::new("$env:SystemRoot\System32\ping.exe", '-n 3600 127.0.0.1'); $i.UseShellExecute = $false; $i.CreateNoWindow = $true      # a program that lives for an hour, whatever its input is
    $global:dummy = [Diagnostics.Process]::Start($i); $script:h = Hold W1 ($kept.lock -replace "\b$PID\b", $dummy.Id); [IO.File]::WriteAllLines($kept.words, [string[]]$kept.lines[0..1])
    $global:hang = 'another'; $global:spy = { if ($h -and $dummy.HasExited) { $h.Close(); $script:h = $null } }; $start = $late; $global:onAsk = { param($q) if ($q -eq 'E') { $script:waited = $late - $start } }
    try { $r = Guide @{ E = 'E'; Home = 'Q'; Net = 'y' }; $r.Asked | Should -Contain 'E' -Because $r.Text; $dummy.HasExited | Should -BeTrue; $waited.TotalMinutes | Should -BeGreaterOrEqual 4.9; $waited.TotalMinutes | Should -BeLessThan 7; $r.Asked | Should -Contain 'Home' }
    finally { if ($h) { $h.Close() }; if (-not $dummy.HasExited) { $dummy.Kill() } } }
  It 'P2 a step on the partner without a new word for more than five minutes: E is not offered here, for its number is another program''s here' {
    Get-Running; $script:h = Hold W2 ($kept.lock -replace "\b$PID\b", 424242); $null = [IO.Directory]::CreateDirectory("$(Folder W2)\words"); $global:hang = 'another'; $script:turn = 0; $global:spy = { if ($h -and ++$script:turn -gt 700) { $h.Close(); $script:h = $null } }
    try { $r = Guide @{ E = 'E'; Home = 'Q'; Net = 'y' } } finally { if ($h) { $h.Close() } }; $r.Asked | Should -Not -Contain 'E'; @($calls -like 'ended *') | Should -BeNullOrEmpty; $turn | Should -BeGreaterThan 700 }
  It 'P2 a step of the guide''s own that never ends: the same E, and it is not done' { New-Office; $global:hang = 'Fence'; $r = Guide 'Net=y', 'T=y', 'E=E'; @($calls -like 'ended *').Count | Should -BeGreaterThan 0; $r.Asked | Should -Not -Contain 'Ready' }
  It 'P2 the step has ended while the question stands, <how>: E ends nothing' -ForEach @{ how = 'and its lock is free'; next = '' }, @{ how = 'and another step has the lock'; next = "Cards`r`n2026-12-31T21:10:00`r`n515151`r`ny.txt`r`n" } {
    Evening; $script:next = $next; $null = [IO.Directory]::CreateDirectory("$(Folder W1)\words"); foreach ($x in 'x', 'y') { [IO.File]::WriteAllText("$(Folder W1)\words\$x.txt", "a word of $x`r`n") }
    $script:h = Hold W1 "Cards`r`n2026-12-31T21:00:00`r`n424242`r`nx.txt`r`n"; $global:hang = 'another'; $global:onAsk = { param($q) if ($q -eq 'E') { $h.Close(); $script:h = $(if ($next) { Hold W1 $next }) } }
    $global:spy = { if ($h -and ($global:g.screen -join "`n") -match 'a word of y') { $h.Close(); $script:h = $null } }
    try { $r = Guide @{ E = 'E'; Home = 'Q' } } finally { if ($h) { $h.Close() } }; @($calls -like 'ended *') | Should -BeNullOrEmpty -Because $r.Text; $r.Asked | Should -Be 'E', 'Home'; ($r.Text -match 'a word of y') | Should -Be ([bool]$next) }
  It 'P2 the guide''s own step ends while the question stands: E ends nothing, and the guide goes on' {
    New-Office; $global:hang = 'Fence'; $global:onAsk = { param($q) if ($q -eq 'E') { Stop-All } }; $r = Guide 'Net=y', 'T=y', 'E=E', 'Clean=', 'Ready='; @($calls -like 'ended *') | Should -BeNullOrEmpty; $r.Asked | Should -Contain 'Ready' }
  It 'P2 a step begins on <_> just before the guide''s own: its words are shown, nothing is changed, and all is read anew' -ForEach 'W1', 'W2' {
    New-Office; $null = Prepare; $before = Get-Windows; $script:s = $_; $null = [IO.Directory]::CreateDirectory("$(Folder $s)\words"); [IO.File]::WriteAllText("$(Folder $s)\words\x.txt", "a word of the other step`r`n")
    $global:onAsk = { param($q) if ($q -eq 'Move') { $global:onAsk = $null; $script:h = Hold $s "Fence`r`n2026-12-31T21:00:00`r`n424242`r`nx.txt`r`n" } }; $global:spy = { if ($h -and ($global:g.screen -join "`n") -match 'a word of the other step') { $h.Close(); $script:h = $null } }
    try { $r = Guide @{ Net = 'y'; Clean = ''; Ready = 'M', ''; Move = 'MOVE' } } finally { if ($h) { $h.Close() } }; Assert-Words $r 'P2' @{ step = 'Fence'; server = $s }; $r.Text | Should -Match 'a word of the other step'; Get-Windows | Should -Be $before; $r.Asked[-1] | Should -Be 'Ready' }
  It 'P2 and D5 TENKO IS OFF is typed on both servers in the same moment, and both steps are refused: the first line of the screen that comes back says that the way home did not happen from here' {
    Evening; $before = Get-Windows; $global:onAsk = { param($q) if ($q -eq 'Off') { $global:onAsk = $null; $script:h = Hold W2 "Start`r`n2026-12-31T21:00:00`r`n424242`r`nx.txt`r`n"; $global:tamper = { $global:tamper = $null; $h.Close() } } }
    try { $r = Guide @{ Home = 'H', 'Q'; Off = 'TENKO IS OFF' } } finally { $h.Close() }; Get-Windows | Should -Be $before; $after = (Split-At $r Off 'TENKO IS OFF').after; $after | Should -Match 'a step runs already on W2'
    Assert-Words $r 'D5 refused'; $after | Should -Match '(?m)^The way home from this window did NOT happen[^\n]*\n[^\n]*\n\nWINDOWS IS SILENT since'; (Split-At $r Home H).before | Should -Not -Match 'did NOT happen' }
  It 'P3 the switches are warned of when a step has named one, and not else' {
    Evening; Clear-Folder (Folder W2); $r = Guide @{ Home = 'H'; Alone = '' }; $r.Text | Should -Match '-Without W2'; Assert-Words $r 'P3 switches'; $r.Text | Should -Match 'Never type the switches named above\. Mend this before a way home'
    New-Office; $w.W2.filter = $true; $r = Guide 'Net=y'; Assert-Words $r 'P3'; $r.Text | Should -Not -Match 'Never type the switches' }
  It 'shape: a window that is closed while a step runs does not stop it' {
    New-Office; $null = Prepare; $global:leave = 'Silence'; $global:dies = 'window'; $r = Guide 'Net?=y', 'Clean?=', 'Ready=M', 'Move=MOVE'; $r.Died | Should -BeTrue; "$($w.W1.start) $($w.W2.start)" | Should -Be 'Disabled Disabled'
    Assert-Words (Guide @{ Net = 'y'; Home = 'Q' }) 'C3' }
}

Describe 'C1 and C2: the evening begins' {
  BeforeEach { New-Office; $script:prep = Prepare; $script:before = Get-Windows }
  It 'C1 Enter changes nothing' { Assert-Words $prep 'C1'; $r = Guide 'Net?=y', 'Clean?=', 'Ready='; Assert-Words $r 'C1'; Get-Windows | Should -Be $before; @($r.Steps | Where-Object { $_.Step -eq 'Silence' }) | Should -BeNullOrEmpty }
  It 'C1 M reads everything anew: <what> since then is a refusal with the reason' -ForEach @(
    @{ what = 'a policy with addresses of its own'; make = { $w.W2.policy = Pol 'Phones' 'scope' @() '192.0.2.150' }; says = 'W2 has the policy "Phones" on the scope' }, @{ what = 'T let in on W2'; make = { $w.W2.out = @() }; says = 'W2' }, @{ what = 'a pair that is not normal'; make = { $w.W2.states = @('CommunicationInterrupted') }; says = 'CommunicationInterrupted' }) {
    $global:onAsk = { param($q) if ($q -eq 'Ready') { & $make; $global:onAsk = $null; $script:before = Get-Windows } }; $r = Guide @{ Net = 'y'; Clean = ''; Ready = 'M', ''; Move = 'MOVE' }
    Get-Windows | Should -Be $before; (Serving) | Should -Be 'W1 W2'; (Split-At $r Ready M).after | Should -Match $says }
  It 'C1 another guide typed MOVE before M is typed here, and its silence <how>: the screen of the open move, and not a word that no move is open' -ForEach @(
    @{ how = 'is half done'; at = 'card W2 False'; words = 'C5d', 'C5 question' }, @{ how = 'has ended'; at = 0; words = 'C3' }) {
    $script:cut = $at; $global:onAsk = { param($q) if ($q -eq 'Ready') { $global:onAsk = $null; $global:dieAt = $cut; $null = M Silence -Go; $global:dead = $false; $global:dieAt = 0 } }; $r = Guide @{ Net = 'y'; Clean = ''; Ready = 'M'; Home = 'Q' }
    foreach ($x in $words) { Assert-Words $r $x }; $after = (Split-At $r Ready M).after; $after | Should -Not -Match 'no move is open|on the other server'; $r.Asked[-1] | Should -Be 'Home' }
  It 'C1 another guide typed MOVE while Look ran <when>, and its silence <how>: the same' -ForEach @(
    foreach ($x in @{ when = 'after M'; ready = 'M' }, @{ when = 'at a start'; ready = '' }) { $x + @{ how = 'is half done'; at = 'card W2 False'; words = 'C5d', 'C5 question' }; $x + @{ how = 'has ended'; at = 0; words = 'C3' }; $x + @{ how = 'has its note alone: both servers still serve'; at = 6; words = 'C5d', 'C5 question' } }) {
    $script:cut = $at; $script:begin = { $global:onAsk = $null; $global:tamper = { param($s) if ($s -eq 'Look') { $global:tamper = $null; $was = $global:g; $global:g = $null; $global:dieAt = $(if ($cut -is [int] -and $cut) { $global:tick + $cut } else { $cut }); $null = M Silence -Go; $global:dead = $false; $global:dieAt = 0; $global:g = $was } } }
    if ($ready) { $global:onAsk = { param($q) if ($q -eq 'Ready') { & $begin } } } else { & $begin }; $r = Guide @{ Clean = ''; Ready = $ready; Home = 'Q' }
    foreach ($x in $words) { Assert-Words $r $x }; $r.Text | Should -Not -Match 'no move is open|on the other server'; $r.Asked[-1] | Should -Be 'Home' }
  It 'C1 another guide typed MOVE just after Look <when>, and its silence <how>: the same, and all is read anew once' -ForEach @(
    foreach ($x in @{ when = 'after M'; ready = 'M' }, @{ when = 'at a start'; ready = '' }) { $x + @{ how = 'is half done'; at = 'card W2 False'; words = 'C5d', 'C5 question' }; $x + @{ how = 'has ended'; at = 0; words = 'C3' } }) {
    $global:cut = $at; $global:looked = $false; $script:begin = { $global:onAsk = $null; $global:tamper = { param($s) if ($s -eq 'Look') { $global:tamper = $null; $global:looked = $true } } }
    $global:save = ${function:global:Get-DhcpServerv4Scope}; function global:Get-DhcpServerv4Scope { param($ComputerName, $ScopeId)      # the guide's first question to Windows after Look
      if ($global:looked -and @(Get-PSCallStack | Where-Object { $_.Command -eq 'Get-Pool' })) { $global:looked = $false; $was = $global:g; $global:g = $null; $global:dieAt = $global:cut; $null = M Silence -Go; $global:dead = $false; $global:dieAt = 0; $global:g = $was }
      & $global:save -ComputerName $ComputerName -ScopeId $ScopeId }
    try { if ($ready) { $global:onAsk = { param($q) if ($q -eq 'Ready') { & $begin } } } else { & $begin }; $r = Guide @{ Clean = ''; Ready = $ready; Home = 'Q' } } finally { Set-Item function:global:Get-DhcpServerv4Scope $global:save }
    foreach ($x in $words) { Assert-Words $r $x }; $r.Text | Should -Not -Match 'no move is open|on the other server|does not answer|Mend the reason'; $r.Asked[-1] | Should -Be 'Home'; [regex]::Matches($r.Text, '(?m)^Reading W1').Count | Should -Be 2 }
  It 'C1 a plan that Windows no longer matches, <what>: it is said and put aside, and all begins again at the network' -ForEach @(
    @{ what = 'another network'; make = { $global:net = '198.51.100.0'; $global:me = '198.51.100.5', 24; $global:pool = '198.51.100.100', '198.51.100.219'; Leases { } } }, @{ what = 'another partner'; make = { $w.W1.partner = 'w3.corp.example.test' } }) {
    & $make; $r = Guide 'Net='; $r.Text | Should -Match '(?i)plan'; Get-Plan | Should -BeNullOrEmpty }
  It 'C1 a pool that T is not in any more: the plan is put aside, and T is chosen anew' {
    $global:pool = '192.0.2.100', '192.0.2.199'; $r = Guide @{ Net = 'y'; T = 'y'; Clean = ''; Ready = 'M', ''; Move = '' }; $r.Asked | Should -Contain 'T' -Because $r.Text; $r.Text | Should -Match '(?i)plan'; Get-Plan | Should -Not -Match '192\.0\.2\.162' }
  It 'C1 a pool that has grown around T: the plan is kept' { $global:pool = '192.0.2.90', '192.0.2.230'; $r = Guide 'Net?=y', 'Clean?=', 'Ready=M', 'Move='; $r.Asked | Should -Not -Contain 'T' -Because $r.Text; Get-Plan | Should -Match '192\.0\.2\.162' }
  It 'C1 an address with two devices is shown, and the person says yes or no: <answer>' -ForEach @{ answer = 'n'; goes = $false }, @{ answer = 'y'; goes = $true } {
    $global:onAsk = { param($q) if ($q -eq 'Ready') { $w.W1.lease += Row 192.0.2.150 $c 20; $w.W2.lease += Row 192.0.2.150 $d 20; $global:onAsk = $null } }; $r = Guide @{ Net = 'y'; Clean = ''; Ready = 'M', ''; YesNo = $answer; Move = '' }
    $r.Asked | Should -Contain 'YesNo' -Because $r.Text; ($r.Asked -contains 'Move') | Should -Be $goes; $r.Text | Should -Match '192\.0\.2\.150'; Get-Windows | Should -Be $before }
  It 'C2 before MOVE: Tenko, the step, the time, the price, the short line' { $r = Guide 'Net?=y', 'Clean?=', 'Ready=M', 'Move='; Assert-Words $r 'C2' $span; Get-Windows | Should -Be $before }
  It 'C2 and B10 every device is reserved: going home takes no names away once each has renewed, and not before' {
    $null = Guide 'Clean?=', 'Reserve=y', 'Ready='; $r = Guide 'Clean?=', 'Ready=M', 'Move='; Assert-Words $r 'C2' ($span + @{ M = '' }); $r.Text | Should -Not -Match 'takes no DNS names away'
    Renew-All; $r = Guide 'Clean?=', 'Ready=M', 'Move='; Assert-Words $r 'C2 all reserved'; $r.Text | Should -Not -Match 'takes the DNS names of devices away' }
  It 'C2 and B10 all have renewed, but <what>: the names go, as before' -ForEach @(
    @{ what = 'a new device has no reservation'; n = 3; m = '1 of 3 '; make = { foreach ($s in 'W1', 'W2') { $w[$s].lease += Row 192.0.2.110 $c 20 } } }, @{ what = 'one sleeps'; n = 2; m = ''; make = { $w.W2.lease[0].AddressState = 'InactiveReservation' } }, @{ what = 'one is out, with a lease that has ended'; n = 3; m = '1 of 3 '; make = { $w.W1.lease += Row 192.0.2.111 $d -30 'Expired' } }) {
    $null = Guide 'Clean?=', 'Reserve=y', 'Ready='; Renew-All; & $make; $r = Guide 'Clean?=', 'Reserve?=', 'Ready=M', 'Move='; Assert-Words $r 'C2' ($span + @{ N = $n; M = $m }); $r.Text | Should -Not -Match 'takes no DNS names away' }
  It 'B10 and D5 a device that was reserved beforehand has its address after the way home, and a new one is reserved then' {
    $null = Guide 'Clean?=', 'Reserve=y', 'Ready='; foreach ($s in 'W1', 'W2') { $w[$s].lease += Row 192.0.2.110 $c 20 }; $null = Move-Now; $global:calls = @(); $null = Guide $goHome; Serving | Should -Be 'W1 W2'; @($calls -like 'reserve *').Count | Should -Be 2; foreach ($s in 'W1', 'W2') { "$($w[$s].res['192.0.2.101']) $($w[$s].res['192.0.2.110'])" | Should -Be "$a $c" } }
  It 'C2 any other word (<_>) changes nothing' -ForEach 'yes', 'MOV', 'MOVE NOW', 'M' { $r = Guide 'Net?=y', 'Clean?=', 'Ready=M', "Move=$_"; Get-Windows | Should -Be $before; $r.Steps.Step | Should -Not -Contain 'Silence' }
}

Describe 'C3, C4 and C6: after MOVE' {
  BeforeEach { New-Office; $null = Prepare }
  It 'C3 the silent screen: the time, where the file is, the three acts, one deadline 30 minutes on; no window opens over it' {
    $r = Move-Now; Assert-Words $r 'C3' @{ folder = Folder W1 }; "$($w.W1.run) $($w.W2.run)" | Should -Be 'False False'; $r.Explorer | Should -BeNullOrEmpty
    $m = [regex]::Match($r.Text, '(?s)SILENT since [^,]*?(\d\d):(\d\d).*?not serving by [^:]*?(\d\d):(\d\d)'); $m.Success | Should -BeTrue -Because $r.Text
    $min = { param($i) [int]$m.Groups[$i].Value * 60 + [int]$m.Groups[$i + 1].Value }; ((& $min 3) - (& $min 1) + 1440) % 1440 | Should -BeIn 29, 30, 31 }
  It 'C3 F opens the folder on the file, and the same question stands again' {
    $null = Move-Now; $before = Get-Windows; $r = Guide @{ Home = 'F', 'Q' }; $r.Explorer | Should -Be "/select,`"$(Folder W1)\evening\pins.csv`""; $r.Asked | Should -Be 'Home', 'Home'; Get-Windows | Should -Be $before }
  It 'C3 one time for the silence, that of the step''s last line, on the first screen and at a later start, <when>' -ForEach @{ when = 'in the day'; hour = 12 }, @{ when = 'over midnight'; hour = 23.99 } {
    $global:late = [datetime]::Today.AddDays(1).AddHours($hour) - [datetime]::Now; $longer = { $global:late += [timespan]::FromSeconds(70) }; $global:hook = $longer; $global:tamper = { param($s) if ($s -eq 'Silence') { & $longer } }.GetNewClosure()
    $r = Move-Now; $global:hook = $null; $m = [regex]::Match($r.Text, 'silent since (\d\d:\d\d):\d\d'); $m.Success | Should -BeTrue; $day = [datetime]::Today.AddDays($(if ($hour -gt 23) { 2 } else { 1 })).ToString('yyyy-MM-dd')
    foreach ($x in $r, (Guide @{ Home = 'Q' })) { $x.Text | Should -Match "WINDOWS IS SILENT since $day $($m.Groups[1].Value)," } }
  It 'C3 a later start shows the deadline while it is ahead, and no more after it' { $null = Move-Now; (Guide @{ Net = 'y'; Home = 'Q' }).Text | Should -Match 'Tenko not serving by'; $global:late += [timespan]::FromMinutes(32); $r = Guide @{ Net = 'y'; Home = 'Q' }; Assert-Words $r 'C3'; $r.Text | Should -Not -Match 'Tenko not serving by' }
  It 'C3 first what must be done before the import: OLD PIN, LEFT OUT and Note' {
    $null = Move-Now; $null = Guide $goHome; foreach ($s in 'W1', 'W2') { $w[$s].res.Remove('192.0.2.101') }; Leases { Row 192.0.2.130 $a 30; Row 192.0.2.131 $b 25 }      # a has moved; b is reserved at .103, and has .131 now
    $global:onAsk = { param($q) if ($q -eq 'Ready') { $w.W1.lease += Row 192.0.2.150 $c 20; $w.W2.lease += Row 192.0.2.150 $d 20; $global:onAsk = $null } }
    $r = Guide @{ Net = 'y'; Clean = ''; Ready = 'M'; YesNo = 'y'; Move = 'MOVE'; Home = 'Q' }; Assert-Words $r 'C3' @{ N = 2 }; $screen = $r.Text.Substring($r.Text.LastIndexOf('WINDOWS IS SILENT'))
    $screen | Should -Match 'FIRST delete these hosts in Tenko, IPAM, Hosts, with what they contain: .*pin-192-0-2-101'; $screen | Should -Match 'These get a new address, once: .*192\.0\.2\.150'; $screen | Should -Match '192\.0\.2\.131' -Because 'the Note: this device changes its address'; Assert-Order $screen 'FIRST delete', '1. In Tenko, Import' }
  It 'C3 and C5a the window is closed in the silence: the next start still says which host to delete first' {
    $null = Move-Now; $null = Guide $goHome; foreach ($s in 'W1', 'W2') { $w[$s].res.Remove('192.0.2.101') }; Leases { Row 192.0.2.130 $a 30 }
    $global:leave = 'Silence'; $global:dies = 'window'; (Guide 'Net?=y', 'Clean?=', 'Ready=M', 'Move=MOVE').Died | Should -BeTrue; $r = Guide @{ Net = 'y'; Home = 'Q' }; Assert-Words $r 'C3'
    $r.Text | Should -Match 'FIRST delete these hosts in Tenko, IPAM, Hosts, with what they contain: .*pin-192-0-2-101' }
  It 'C3 and C5a a second guide, on <_>, types MOVE before the first one does: the first one still says which host to delete first, and so does the next start' -ForEach 'W1', 'W2' {
    $null = Move-Now; $null = Guide $goHome; foreach ($s in 'W1', 'W2') { $w[$s].res.Remove('192.0.2.101') }; Leases { Row 192.0.2.130 $a 30 }; $script:where = $_      # not $on: the guide has a parameter of that name
    $global:onAsk = { param($q) if ($q -eq 'Move') { $global:onAsk = $null; $script:second = Guide 'Net?=y', 'T?=y', 'Clean?=', 'Ready=M', 'Move=MOVE', 'Home=Q' -On $where; Use-Server W1 } }; $old = 'FIRST delete these hosts in Tenko, IPAM, Hosts, with what they contain: .*pin-192-0-2-101'
    $r = Move-Now; $second.Text | Should -Match $old; (Split-At $r Move MOVE).after | Should -Match 'an evening is open'; (Split-At $r Move MOVE).after | Should -Match $old; (Guide @{ Home = 'Q' }).Text | Should -Match $old
    @([IO.Directory]::GetFiles("$(Folder $where)\words", '*-Silence.txt')).Count | Should -Be $(if ($where -eq 'W1') { 3 } else { 1 }) -Because 'the second guide ran there' }
  It 'C5a the words of the silence are gone, and there was an evening before it: that no OLD PIN is named is said' {
    $null = Move-Now; (Guide @{ Home = 'Q' }).Text | Should -Not -Match 'no OLD PIN is named'; $null = Guide $goHome; $null = Move-Now; Clear-Folder "$(Folder W1)\words"; (Guide @{ Home = 'Q' }).Text | Should -Match 'no OLD PIN is named' }
  It 'C5a a later start also says that Tenko can serve already, before it names a host to delete' {
    $null = Move-Now; $null = Guide $goHome; foreach ($s in 'W1', 'W2') { $w[$s].res.Remove('192.0.2.101') }; Leases { Row 192.0.2.130 $a 30 }; $r = Move-Now; $r.Text | Should -Not -Match 'Tenko serves already'
    $global:late += [timespan]::FromDays(3); $r = Guide @{ Home = 'Q' }; Assert-Words $r 'C3'; Assert-Order $r.Text 'Tenko serves already? Then skip 1 to 3, and delete nothing.', 'FIRST delete' }
  It 'C3 and L1 log.txt cannot be written from the end of the silence on: the silent screen comes, and it is said' {
    $global:tamper = { param($s, $p) if ($s -eq 'Silence') { $script:h = [IO.File]::Open("$(Folder W1)\log.txt", 'Open', 'ReadWrite', 'None') } }; try { $r = Move-Now } finally { $h.Close() }
    Assert-Words $r 'C3'; $r.Asked[-1] | Should -Be 'Home'; $r.Text | Should -Match 'log\.txt cannot be written' }
  It 'C4 an error in the silence, undone: nothing has moved, with the reason' {
    $global:errAt = 'stop W2'; $r = Guide 'Net?=y', 'Clean?=', 'Ready=M', 'Move=MOVE'; Serving | Should -Be 'W1 W2'; Assert-Words $r 'C4'; (Get-Claim $r.Text).says | Should -Match 'Nothing has moved'; $r.Text | Should -Match 'The reason: .*cut off here'; $r.Explorer | Should -BeNullOrEmpty }
  It 'C4 a refusal before the first change: the same words' { $global:onAsk = { param($q) if ($q -eq 'Move') { $w.W2.policy = Pol 'Phones' 'scope' @() '192.0.2.150' } }; $r = Guide 'Net?=y', 'Clean?=', 'Ready=M', 'Move=MOVE'; Assert-Words $r 'C4'; $r.Text | Should -Match 'The reason: .*W2 has the policy "Phones"' }
  It 'C4 undone, but W2 stays dark: the way home, and STILL SILENT stands last' {
    $global:errAt = 'stop W2'; $global:hook = { param($s, $on) if ($s -eq 'W2' -and $on) { $w.W2.on = $false; throw 'no such interface alias' } }; $r = Guide 'Net?=y', 'Clean?=', 'Ready=M', 'Move=MOVE', 'Home=Q'
    Serving | Should -Be 'W1'; Assert-Words $r 'C5d'; $r.Text | Should -Match 'Never type the switches named above\. The reason:'; Get-Last $r | Should -Match 'STILL SILENT: W2'; (Get-Claim $r.Text).serves | Should -BeFalse }
  It 'C4 undone, but the pair answers nobody: MAY ANSWER NOBODY stands last' {
    $global:errAt = 'stop W2'; $global:hook = { param($s, $on) if ($on) { $w[$s].states = @('Startup') } }; $r = Guide @{ Net = 'y'; Clean = ''; Ready = 'M', ''; Move = 'MOVE'; Home = 'Q' }; Get-Last $r | Should -Match 'MAY ANSWER NOBODY'; (Get-Claim (Split-At $r Move MOVE).after).serves | Should -Not -Be $true -Because $r.Text }
  It 'C4 undone, but the pair answers nobody: the servers are named, and the next start does not say READY' {
    $global:errAt = 'stop W2'; $global:hook = { param($s, $on) if ($on) { $w[$s].states = @('Startup') } }; $r = Guide 'Net?=y', 'Clean?=', 'Ready=M', 'Move=MOVE'; $r.Text | Should -Match 'Not known to answer devices: W1 and w2\.'; $r.Text | Should -Not -CMatch 'ANSWERS DEVICES'
    $global:hook = $null; (Guide @{ Net = 'y'; Clean = ''; Ready = '' }).Text | Should -Not -Match 'READY FOR THE EVENING' }
  It 'C6 the silent screen has F, H and Q alone: <_> is no answer, and changes nothing' -ForEach 'done', 'y', 'M', '' {
    $null = Move-Now; $before = Get-Windows; $r = Guide @{ Net = 'y'; Home = $_, 'Q' }; Get-Windows | Should -Be $before; @($r.Steps | Where-Object Go) | Should -BeNullOrEmpty; $r.Text | Should -Not -Match '(?m)^.*\bM = ' }
  It 'C3 on Q: what a device reserved from now on means, and the short line; the alarm, which watches Windows, stays off until Windows serves' {
    $r = Move-Now; Assert-Words $r 'C3 on Q'; Assert-ShortLine $r; $r.Text | Should -Not -Match 'alarm' }
  It 'C3 on Q, the clean-up is off: it is said' { New-Office; $null = Prepare y; $r = Move-Now; ($r.Lines | Select-Object -Last 6) -join "`n" | Should -Match '(?i)clean-up' }
}

Describe 'C5: an evening is open, and the state is read from Windows' {
  BeforeEach { Evening }
  It 'C5a both silent: the silent screen, from <_>' -ForEach 'W1', 'W2' { $r = Guide @{ Net = 'y'; Home = 'Q' } -On $_; Assert-Words $r 'C3' @{ W1 = $_; W2 = $(if ($_ -eq 'W1') { 'W2' } else { 'W1' }) } }
  It 'C5b <_> answers devices: both may serve' -ForEach 'W1', 'W2' {
    $w[$_].run = $true; $w[$_].on = $true; $r = Guide @{ Net = 'y'; Home = 'Q' }; Assert-Words $r 'C5b' @{ W2 = $_ }; Assert-Words $r 'C5 question'; $r.Text | Should -Not -Match 'WINDOWS IS SILENT' }
  It 'C5c W2 cannot be read (<why>): not known, with Windows'' reason' -ForEach @{ why = 'no power' }, @{ why = 'Access is denied' }, @{ why = 'its service is Stopped, Automatic' } {
    if ($why -eq 'no power') { Cut-Power W2 } elseif ($why -like 'its*') { $w.W2.start = 'Automatic' } else { Hide W2 $why }; $r = Guide @{ Net = 'y'; Home = 'Q' }; Assert-Words $r 'C5c'; Assert-Words $r 'C5 question'; if ($why -ne 'no power') { $r.Text -replace '\n {4}(?=\S)', ' ' | Should -Match "W2: not known \(.*$why" } }
  It 'C5c and D6 W2 cannot be read, and Windows says why in seven lines: one line on the screen, the rest in log.txt' {
    Hide W2 "[W2] Connecting to remote server W2 failed with the following error message : WinRM cannot complete the operation. Verify that the specified computer name is valid, that the computer is accessible over the network, and that a firewall exception for the WinRM service is enabled and allows access from this computer."
    $r = Guide @{ Home = 'H'; Alone = '' }; Assert-Words $r 'C5c' @{ reason = 'WinRM cannot complete the operation. More in log.txt' }; Assert-Words $r 'D6' @{ what = 'cannot be read: WinRM cannot complete the operation. More in log.txt' }
    $r.Text | Should -Not -Match 'Verify that'; [IO.File]::ReadAllText("$(Folder W1)\log.txt") | Should -Match 'Verify that the specified computer name is valid' }
  It 'C5d W2 runs with its card off: perhaps nobody serves' { $w.W2.run = $true; $w.W2.start = 'Automatic'; $r = Guide @{ Net = 'y'; Home = 'Q' }; Assert-Words $r 'C5d'; Assert-Words $r 'C5 question'; $r.Text | Should -Match 'W2: RUNS, ANSWERS NOBODY' }
  It 'C5d both are stopped and would start with Windows: not known, and no import' { foreach ($s in 'W1', 'W2') { $w[$s].start = 'Automatic' }; $r = Guide @{ Home = 'Q' }; Assert-Words $r 'C5d'; Assert-Words $r 'C5 question' }
  It 'C5b and D7 W2 has port 67 open, and its pair is in <state>: it answers nobody yet, and may serve beside Tenko soon' -ForEach @{ state = 'Startup' }, @{ state = 'Recover' } {
    $w.W2.run = $true; $w.W2.on = $true; $w.W2.start = 'Automatic'; $w.W2.states = @($state); $r = Guide @{ Home = 'Q' }; $r.Text | Should -Match 'W2: starting, answers nobody yet\.'; $r.Text | Should -Not -CMatch 'ANSWERS DEVICES|WINDOWS IS SILENT|NOBODY SERVES|leave it as it is'; Assert-Words $r 'C5b on'; Assert-Words $r 'C5 question' }
  It 'C5b W1 starts beside a partner without power: it is on, and Tenko is not to be left beside it' {
    Cut-Power W2; $w.W1.run = $true; $w.W1.on = $true; $w.W1.start = 'Automatic'; $w.W1.states = @('Startup'); $r = Guide @{ Home = 'Q' }; Assert-Words $r 'C5b on' @{ W2 = 'W1' }; $r.Text | Should -Not -Match 'leave it as it is'; $r.Text -replace '\n {4}(?=\S)', ' ' | Should -Match 'W1: starting, answers nobody yet\. W2: not known'
    $w.W1.states = @('CommunicationInterrupted'); Assert-Words (Guide @{ Home = 'Q' }) 'C5b' @{ W2 = 'W1' } }
  It 'C5b W2 has port 67 open, and its pair <how>: not known, with the reason, and it is on' -ForEach @{ how = 'cannot be read'; make = { $w.W2.states = @('unread', 'Normal') }; why = 'WIN32 1722' }, @{ how = 'is gone'; make = { $w.W2.paired = $false }; why = 'this network is in no pair there' } {
    $w.W2.run = $true; $w.W2.on = $true; $w.W2.start = 'Automatic'; & $make; $r = Guide @{ Home = 'Q' }; Assert-Words $r 'C5b on'; $r.Text | Should -Not -Match 'leave it as it is'; $r.Text -replace '\n {4}(?=\S)', ' ' | Should -Match "W2: not known \($why\)" }
  It 'C5 signed out in the silence: both services run, both pairs say Normal, and port 67 is shut: neither is said to answer' {
    New-Office; $null = Prepare; $global:onAsk = { param($q) if ($q -eq 'Move') { $global:dieAt = 'card W2 False'; $global:dies = 'step' } }; $null = Guide 'Clean?=', 'Ready=M', 'Move=MOVE', 'Home=Q'; $global:onAsk = $null
    "$($w.W1.run) $($w.W2.run) $($w.W1.start) $($w.W2.start)" | Should -Be 'True True Automatic Automatic'
    $r = Guide @{ Home = 'Q' }; $r.Text | Should -Match 'W1: RUNS, ANSWERS NOBODY\. W2: RUNS, ANSWERS NOBODY\.'; Assert-Words $r 'C5d' }
  It 'L1 a step that was cut off, by a sign-out: the next start on <_> names it with its last line, and its words are kept' -ForEach 'W1', 'W2' {
    New-Office; $null = Prepare; $global:onAsk = { param($q) if ($q -eq 'Move') { $global:dieAt = 'card W2 False'; $global:dies = 'step' } }; $m = Guide 'Clean?=', 'Ready=M', 'Move=MOVE', 'Home=Q'; $global:onAsk = $null
    $f = @($m.Steps | Where-Object { $_.Step -eq 'Silence' })[0].Words; $last = @([IO.File]::ReadAllLines($f))[-1]; $last | Should -Match 'W1: cards on: none'; $r = Guide @{ Home = 'Q' } -On $_
    $r.Text -replace '\n {4}(?=\S)', ' ' | Should -Match "The step Silence was cut off at \d{4}-\d\d-\d\d \d\d:\d\d\. Its last line: $([regex]::Escape($last))"; Assert-Order $r.Text 'was cut off', 'A MOVE WAS BEGUN'; [IO.File]::Exists($f) | Should -BeTrue
    $r = Guide $goHome; Serving | Should -Be 'W1 W2'; (Guide @{ Net = 'y'; Clean = ''; Ready = '' } -On W1).Text | Should -Not -Match 'was cut off' -Because 'the way home ended whole' }
  It 'L1 a step cut off before its first word' { $null = [IO.Directory]::CreateDirectory("$(Folder W1)\words"); [IO.File]::WriteAllText("$(Folder W1)\words\20261231-210000000-Silence.txt", ''); (Guide @{ Home = 'Q' }).Text | Should -Match 'Silence was cut off at .* Its last line: none' }
  It 'L1 the last words of a step that was cut off are read as the step wrote them, and those of an older version with every sign of ASCII' {
    $f = "$(Folder W1)\words\20261231-210000000-Silence.txt"; $null = [IO.Directory]::CreateDirectory("$(Folder W1)\words"); $last = "21:00:00 W1: cards on: N$([char]0xE4)t (2)"
    [IO.File]::WriteAllText($f, "$last`r`n"); (Guide @{ Home = 'Q' }).Lines -clike 'The step Silence was cut off at *' | Should -BeLikeExactly "* Its last line: $last"
    [IO.File]::WriteAllText($f, "$last`r`n", [Text.Encoding]::GetEncoding(850)); (Guide @{ Home = 'Q' }).Lines -clike 'The step Silence was cut off at *' | Should -BeLikeExactly '* Its last line: 21:00:00 W1: cards on: N?t (2)' }
  It 'P1 the reason of a refused step is as the step gave it: a line of its own for each row of also.csv, and none inside a name' {
    New-Office; $null = Prepare; Also "address,client`r`n192.0.2.7`r`n"; $r = Guide 'Clean?='; $r.Lines | Should -Contain "W1 line 2: '192.0.2.7'. the client is not octets such as aa-bb-cc-dd-ee-ff" -Because $r.Text; Also "address,client`r`n"
    $global:onAsk = { param($q) if ($q -eq 'Move') { $w.W2.policy = Pol 'a. Nothing is changedSTOP, b' 'scope' @() '192.0.2.150' } }; $r = Guide 'Clean?=', 'Ready=M', 'Move=MOVE'; $r.Text -replace '\n {4}(?=\S)', ' ' | Should -Match 'The reason: STOP, W2 has the policy "a\. Nothing is changedSTOP, b" on the scope'; $r.Lines | Should -Not -Match '^ *STOP, b' }
  It 'L1 a step that ended whole, or was refused with a reason, is not said to be cut off' {
    New-Office; $null = Prepare; (Guide 'Clean?=', 'Ready=').Text | Should -Not -Match 'cut off'; $global:onAsk = { param($q) if ($q -eq 'Move') { $w.W2.policy = Pol 'Phones' 'scope' @() '192.0.2.150' } }; $null = Guide 'Clean?=', 'Ready=M', 'Move=MOVE'; $w.W2.policy = $null; $global:onAsk = $null; (Guide 'Clean?=', 'Ready=').Text | Should -Not -Match 'cut off' }
  It 'C5 W1 is home, W2 is not and cannot be read: W1 serves alone, and nothing is asked' { $null = Back W2; $w.W2.up = $false; $w.W2.why = 'the RPC server is unavailable'; $r = Guide; Assert-Words $r 'D7 one'; $r.Text | Should -Match 'W2: not known \(the RPC server' }
  It 'C5b W1 is home and W2 is not: S says "the whole way back", and one answers' { $null = Back W2; $r = Guide @{ Net = 'y'; Home = 'Q' }; Assert-Words $r 'C5b' @{ W2 = 'W1' }; Assert-Words $r 'C5 question' }
  It 'C5d the window died before the list' { New-Office; $null = M Fence -Go; $global:dieAt = 'card W2 False'; $null = M Silence -Go; $global:dead = $false; $global:dieAt = 0; $r = Guide @{ Net = 'y'; Home = 'Q' }; Assert-Words $r 'C5d'; Assert-Words $r 'C5 question' }
  It 'C5 a start changes nothing by itself' { $before = Get-Windows; $r = Guide @{ Net = 'y'; Home = 'Q' }; Get-Windows | Should -Be $before; @($r.Steps | Where-Object Go) | Should -BeNullOrEmpty; Assert-ShortLine $r }
}
