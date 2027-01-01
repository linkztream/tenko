# The steps, started with parameters: the way back, with what it can meet, also.csv, and a network of 2,046 devices.

BeforeAll {
  . (Join-Path $PSScriptRoot 'World.ps1')
  function Check($ok, $text) { [bool]$ok | Should -BeTrue -Because "$text" }
  function Half { Evening; $null = (M Start -Say -Go) + (M Reserve -Say -Go); $global:hook = { param($s, $on) if ($s -eq 'W2' -and $on) { $w.W2.on = $false; throw 'no such interface alias' } } }
}
AfterAll { Remove-World }

Describe 'The way back meets something' {
  It 'a dead server is named' { Evening; Cut-Power W2; M Look | Should -BeLike 'THROWN*-Without W2*' }
  It 'W1 alone is home' { $r = Back W2; Check ($r -match 'back: done with W1\. W2 is not home' -and $w.W1.on) $r }
  It 'W2 comes home later, W1 is left alone' {
    Give-Power W2; $w.W1.lease = @(Row 192.0.2.160 $b 30); Also "address,client`n192.0.2.160,$c" W2; $global:calls = @()
    $script:r = Back; Check ($r -match 'W1: home already' -and $r -match 'back: done with W2' -and $w.W2.on -and $w.W2.res['192.0.2.101'] -eq $a -and -not @($calls -like 'card W1*')) $r }
  It 'and what W1 has given meanwhile is pinned to nobody else' { Check (-not $w.W2.res['192.0.2.160'] -and $r -match '192.0.2.160 is on lease to another device' -and $w.W2.out.Count -eq 2) $r }
  It 'served since: reserved on neither server, kept out on both' {
    Evening; Leases { Row 192.0.2.101 $b 30 }; $r = (M Start -Say -Go) + (M Reserve -Say -Go)
    Check (-not $w.W1.res['192.0.2.101'] -and -not $w.W2.res['192.0.2.101'] -and $w.W1.out.Count -eq 2 -and $w.W2.out.Count -eq 2) $r }
  It 'W1 dead: W2 comes home from its own files' { Evening; Use-Server W2; Cut-Power W1; $r = Back W1; Check ($r -match 'back: done with W2\. W1 is not home' -and $w.W2.on) $r; Unhide W1 }
  It '-Without a name that the note does not have is refused' { Evening; Use-Server W2; M Look -Without W3 | Should -BeLike 'THROWN*W1, W2*' }
  It 'a full name typed at the way back: the note has the names, and W2 has its card' {
    Reset-World; $null = M Fence -Go; $global:dieAt = 'card W2 False'; $null = M Silence -Go; $global:dead = $false; $global:dieAt = 0; $dark = -not $w.W2.on
    $r = M Cards -Say -Go -W2 W2.corp.example.test; Check ($dark -and (Serving) -eq 'W1 W2') "$dark $r" }
  It 'an empty note is not "home already"' { Evening; [IO.File]::WriteAllText("$(Folder W2)\evening\note.json", ''); $r = Back; Check ($r -match 'STOP, W2 has a folder evening, but no note' -and $r -notmatch 'is home|back: done') $r }
  It 'the same on this machine' {
    [IO.File]::Copy("$(Folder W1)\evening\note.json", "$(Folder W2)\evening\note.json", $true); [IO.File]::WriteAllText("$(Folder W1)\evening\note.json", ''); $r = M Look; Check ($r -match 'STOP, W1 has a folder evening, but no note') $r }
  It 'copied from the other server: home' { [IO.File]::Copy("$(Folder W2)\evening\note.json", "$(Folder W1)\evening\note.json", $true); $r = Back; Check ((Serving) -eq 'W1 W2') $r }
  It 'a service that ran but was Disabled comes home as Automatic' { Evening; $w.W1.run = $true; $r = Back; Check ((Serving) -eq 'W1 W2') "$($w.W1.start) $r" }
  It 'a file held open on W1: both serve, and the folder is named' {
    Evening; $h = [IO.File]::Open("$(Folder W1)\evening\pins.csv", 'Open', 'Read', 'ReadWrite'); try { $r = Back } finally { $h.Close() }
    Check ((Serving) -eq 'W1 W2' -and $r -match 'W1 IS ON, but its folder evening cannot be renamed') $r }
  It 'a server that is gone for a moment: the step stops, no device is kept out' {
    Evening; $null = M Start -Say -Go; $before = $w.W1.out.Count; $w.W1.refuse = @('192.0.2.101'); $save = ${function:global:Add-DhcpServerv4Reservation}; $global:save = $save
    function global:Add-DhcpServerv4Reservation { param($ComputerName, $ScopeId, [ipaddress]$IPAddress, $ClientId, $Description) if ($ComputerName -eq 'W1') { $global:w.W1.gone = 2; $global:w.W1.refuse = @() }; & $global:save @PSBoundParameters }
    try { $r = M Reserve -Say -Go } finally { Set-Item function:global:Add-DhcpServerv4Reservation $save }
    Check ($r -match 'STOP, W1 does not answer any more' -and $w.W1.out.Count -eq $before) $r }
  It 'run again: every device has its reservation' { $w.W1.gone = 0; $r = (M Reserve -Say -Go) + (M Cards -Say -Go); Check ($w.W1.res['192.0.2.101'] -eq $a -and $w.W1.res['192.0.2.102'] -eq $b -and (Serving) -eq 'W1 W2') $r }
  It 'the fence is gone on W2: it is put back before the cards' {
    Evening; $w.W2.out = @(); $r = M Start -Say -Go; $r = M Cards -Say -Go; $r += M Reserve -Say -Go; $n = $w.W2.out.Count; $r += M Cards -Say -Go; Check ($n -eq 1 -and $w.W2.out[0].StartRange -eq '192.0.2.200' -and (Serving) -eq 'W1 W2') $r }
  It 'every device reserved but no fence: no cards' {
    Evening; foreach ($s in 'W1', 'W2') { $w[$s].res['192.0.2.101'] = $a; $w[$s].res['192.0.2.102'] = $b; $w[$s].out = @() }; $null = M Start -Say -Go
    $r = M Cards -Say -Go; Check ($r -match 'STOP, run Reserve first. W1 does not keep' -and -not $w.W1.on) $r }
  It 'a lease is judged by its own server''s clock' { Evening; $w.W2.skew = 10800; $w.W2.lease = @(Row 192.0.2.101 $c 150); $r = (M Start -Say -Go) + (M Reserve -Say -Go); Check ($w.W1.res['192.0.2.101'] -eq $a) $r }
}

Describe 'also.csv' {
  It 'also.csv, <what>: named, nothing changed' -ForEach @(
    @{ what = 'semicolons'; text = "address;client`n192.0.2.201;DEV" }, @{ what = 'no first line'; text = '192.0.2.201,DEV' }, @{ what = 'no such address'; text = "address,client`n192.0.2.300,DEV" }
    @{ what = 'another network'; text = "address,client`n198.18.0.9,DEV" }, @{ what = 'the first octet is there'; text = "address,client`n192.0.2.201,01-DEV" }, @{ what = 'half a row'; text = "address,client`n192.0.2.201," }) {
    Evening; $null = M Start -Say -Go; Also $text.Replace('DEV', $d); $global:tick = 0; $r = M Reserve -Say -Go; Check ($r -match 'STOP, also.csv' -and $r -match 'W2 line \d' -and $tick -eq 0) $r }
  It 'also.csv, <what>: refused by Look with its line and the reason, both before the silence and with the services stopped, and by Reserve; nothing changed' -ForEach @(
    @{ what = 'the address of a router'; ip = '192.0.2.1' }, @{ what = 'the address of a DNS server'; ip = '192.0.2.53' }, @{ what = 'an address of W1'; ip = '192.0.2.5' }, @{ what = 'an address of W2'; ip = '192.0.2.6' }) {
    Reset-World; foreach ($s in 'W1', 'W2') { $w[$s].opt = (Opt 3 '192.0.2.1'), (Opt 6 @('198.51.100.53', '192.0.2.53') $null 'server') }; Leases { Row 192.0.2.101 $a 20 }; $null = M Fence -Go
    $row = "address,client`n192.0.2.203,$c`n$ip,$d"; $says = "STOP, also.csv .*\nW1 line 3: '$([regex]::Escape($ip)),$d'\. it is the address of a router, of a DNS server or of one of the two servers"
    Also $row; $r = (M Look) + (M Silence -Go); Check ([regex]::Matches($r, $says).Count -eq 2 -and (Serving) -eq 'W1 W2') $r; Also "address,client`n192.0.2.203,$c"; M Silence -Go | Should -Match 'silent since'
    Also $row; M Look | Should -Match $says; $null = M Start -Say -Go; $global:tick = 0; $r = M Reserve -Say -Go; Check ($r -match $says -and $tick -eq 0) $r }
  It 'also.csv, an address outside the pool: named and left, the others and the cards go on' {
    Evening; $null = M Start -Say -Go; Also "address,client`n192.0.2.9,$d`n192.0.2.203,$c"; $r = (M Reserve -Say -Go) + (M Cards -Say -Go)
    Check ($r -match 'W1 refuses 192.0.2.9' -and $w.W2.res['192.0.2.203'] -eq $c -and (Serving) -eq 'W1 W2') $r }
  It 'also.csv, empty on one server: said, and the other one is used' {
    Evening; $null = M Start -Say -Go; Also '' W1; Also "address,client`n192.0.2.203,$c" W2; $r = M Reserve -Say -Go
    Check ($r -match 'also.csv on W1: the file is empty, 0 devices' -and $r -match 'not the same on both' -and $w.W1.res['192.0.2.203'] -eq $c) $r }
  It 'a refused address that cannot be kept out: no cards' {
    Evening; $null = M Start -Say -Go; $w.W1.refuse = @('192.0.2.101'); $save = ${function:global:Add-DhcpServerv4ExclusionRange}; function global:Add-DhcpServerv4ExclusionRange { throw 'no' }
    try { $r = (M Reserve -Say -Go) + (M Cards -Say -Go) } finally { Set-Item function:global:Add-DhcpServerv4ExclusionRange $save }; Check ($r -match 'STOP, the cards stay off' -and -not $w.W1.on) $r }
  It 'more than ten refused in a row: that is no odd device' {
    Evening; $null = M Start -Say -Go; Also ("address,client`n" + ((103..118 | ForEach-Object { "192.0.2.$_,02-00-00-00-00-$('{0:x2}' -f $_)" }) -join "`n")); $w.W1.refuse = @(103..118 | ForEach-Object { "192.0.2.$_" })
    $r = M Reserve -Say -Go; Check ($r -match 'STOP, W1 refuses more than ten in a row' -and $w.W1.out.Count -eq 1) $r }
  # one address with two devices in the evening's list and in also.csv: neither gets it, and Look says so in daytime
  It 'also.csv against the list: Look names it' { Evening; Also "address,client`n192.0.2.101,$d"; M Look | Should -Match 'STOP, 192.0.2.101 has two devices in the lists: aa-aa-aa-aa-aa-01 and dd-dd-dd-dd-dd-04' }
  It 'also.csv against the list, the listed device still on lease: the true reason, reserved for neither, kept out on both' {
    $r = (M Start -Say -Go) + (M Reserve -Say -Go)
    Check ($r -match '192.0.2.101 has two devices' -and $r -notmatch 'Windows has served since' -and $r -match 'LEFT: 192.0.2.101 is given to nobody' -and -not $w.W1.res['192.0.2.101'] -and -not $w.W2.res['192.0.2.101'] -and $w.W1.out.Count -eq 2 -and $w.W2.out.Count -eq 2 -and $w.W2.res['192.0.2.102'] -eq $b) $r }
  It 'and the cards go on' { $r = M Cards -Say -Go; Check ($r -match 'back: done with W1 and W2' -and (Serving) -eq 'W1 W2') $r }
  It 'the same with every Windows lease ended: neither server reserves it' {
    Evening; Also "address,client`n192.0.2.101,$d"; Leases { Row 192.0.2.101 $a -5; Row 192.0.2.102 $b -5 }; $r = Back
    Check ($r -match 'LEFT: 192.0.2.101 is given to nobody' -and -not $w.W1.res['192.0.2.101'] -and -not $w.W2.res['192.0.2.101'] -and (Serving) -eq 'W1 W2') $r }
  It 'a reservation from before: said to stay with its device' {
    Evening; $w.W1.res['192.0.2.101'] = $a; $w.W2.res['192.0.2.101'] = $a; Also "address,client`n192.0.2.101,$d"; $r = Back; Check ($r -match "LEFT: 192.0.2.101 stays with $a" -and (Serving) -eq 'W1 W2') $r }
}

Describe 'On is not serving: the words follow the state of the pair' {
  It 'the cards are on before the wait' {
    Evening; Use-Server W2; $w.W1.up = $false; $null = (M Start -Say -Go -Without W1) + (M Reserve -Say -Go -Without W1); $w.W2.states = @('Startup') * 20 + 'CommunicationInterrupted'
    $global:early = 0; $global:spy = { if (-not $w.W2.on) { $global:early++ } }; $script:r = M Cards -Say -Go -Without W1; $global:spy = $null; $early | Should -Be 0 }
  It 'W2 alone: nobody is answered in Startup, and it serves only after that' {
    Check ($r -match '(?s)its pair is Startup\. It answers NOBODY yet.*W2 serves, its pair is CommunicationInterrupted.*back: done with W2' -and @([regex]::Matches($r, 'answers NOBODY')).Count -eq 1 -and @([regex]::Matches($r, 'W2 serves')).Count -eq 1 -and $r -notmatch 'MAY ANSWER') $r }
  It 'Startup for ever: said, and never that it serves' {
    Evening; Use-Server W2; $w.W1.up = $false; $null = (M Start -Say -Go -Without W1) + (M Reserve -Say -Go -Without W1); $w.W2.states = @('Startup'); $r = M Cards -Say -Go -Without W1
    Check ($r -match 'W2 MAY ANSWER NOBODY: its pair is still Startup' -and $r -notmatch 'W2 serves' -and $w.W2.on -and -not (Evenings W2)) $r }
  It 'a pair in RecoverWait: no waiting, and not said to serve' {
    Evening; $null = (M Start -Say -Go) + (M Reserve -Say -Go); $w.W1.states = @('RecoverWait'); $r = M Cards -Say -Go
    Check ($r -match 'W1: its pair is RecoverWait.*Until then only that one can' -and $r -notmatch 'MAY ANSWER' -and $r -match 'W2 serves, its pair is Normal' -and $r -notmatch 'W1 serves' -and $r -match 'back: done with W1 and W2') $r }
  It 'any other state is not serving either' {
    Evening; $null = (M Start -Say -Go) + (M Reserve -Say -Go); $w.W2.states = @('PotentialConflict', 'Normal'); M Cards -Say -Go | Should -Match '(?s)W2: its pair is PotentialConflict\. It answers NOBODY.*W2 serves, its pair is Normal' }
  It 'W2 stays dark: said, W1 serves' {
    Half; $r = M Cards -Say -Go -All; Check ((Serving) -eq 'W1' -and (Evenings W2) -and $r -match 'STOP, still silent: W2\. Mend that, then run Cards again' -and $r -notmatch 'Serving:') $r }
  It 'mended: Cards alone brings it home, W1 is left alone' { $global:hook = $null; $r = M Cards -Say -Go; Check ((Serving) -eq 'W1 W2' -and $r -match 'W1: home already' -and $r -match 'back: done with W2') $r }
  It 'W2 dark and W1 in RecoverWait: nobody is said to serve' { Half; $w.W1.states = @('RecoverWait'); $r = M Cards -Say -Go -All; Check ($r -match 'STILL SILENT: W2' -and $r -match 'W1: its pair is RecoverWait' -and $r -notmatch 'W\d serves|Serving') $r }
  It 'a state that cannot be read is not called NOBODY' {
    Evening; $null = (M Start -Say -Go) + (M Reserve -Say -Go); $w.W2.states = @('unread', 'unread', 'Normal'); $r = M Cards -Say -Go
    Check ($r -match '(?s)W2: its pair is not read: .*So it is not known whether it answers.*W2 serves' -and $r -notmatch 'NOBODY') $r }
  It 'the other states that answer' {
    Evening; $null = (M Start -Say -Go) + (M Reserve -Say -Go); $w.W1.states = @('PartnerDown'); $w.W2.states = @('ResolutionInterrupted'); $r = M Cards -Say -Go
    Check ($r -match 'W1 serves, its pair is PartnerDown' -and $r -match 'W2 serves, its pair is ResolutionInterrupted' -and $r -notmatch 'NOBODY') $r }
}

Describe 'Without -Go, and the size of a real network' {
  It 'Reserve without -Go changes nothing' { Evening; $null = M Start -Say -Go; $global:tick = 0; $r = M Reserve; Check ($tick -eq 0 -and $r -match '2 of 2 devices still need' -and $r -match 'Nothing is changed' -and -not $w.W1.res.Count) $r }
  It 'Cards without -Go changes nothing' { $null = M Reserve -Say -Go; $global:tick = 0; $r = M Cards; Check ($tick -eq 0 -and $r -match 'cards on: Ethernet' -and $r -match 'Nothing is changed' -and -not $w.W1.on -and -not $w.W2.on) $r }
  It '2,046 rows on each server' {
    Reset-World; $global:net = '198.18.0.0'; $global:me = '198.18.0.5', 16; $global:pool = '198.18.64.1', '198.18.79.254'
    $rows = @(for ($i = 1; $i -le 2046; $i++) { Row "198.18.$(64 + [math]::Floor($i / 256)).$($i % 256)" ('02-00-00-00-{0:x2}-{1:x2}' -f [int][math]::Floor($i / 256), ($i % 256)) (20 + $i % 200) }); foreach ($s in 'W1', 'W2') { $w[$s].lease = $rows }
    $t = @{ First = '198.18.79.0'; Last = '198.18.79.254' }; $null = M Fence -Go @t; $time = [ordered]@{}; $r = ''
    foreach ($step in @('Look', { M Look @t }), @('Silence', { M Silence -Go @t }), @('Start', { foreach ($s in 'W1', 'W2') { $w[$s].lease = $rows }; M Start -Say -Go }), @('Reserve', { M Reserve -Say -Go }), @('Cards', { M Cards -Say -Go }), @('Silence again', { M Silence -Go @t })) {
      $sw = [Diagnostics.Stopwatch]::StartNew(); $r += & $step[1]; $time[$step[0]] = $sw.Elapsed.TotalSeconds }
    Check ($r -match 'silent since .* 2046 devices' -and $r -match 'back: done with W1 and W2' -and $w.W2.res.Count -eq 2046) $r
    @($time.Values | Where-Object { $_ -gt 60 }).Count | Should -Be 0 -Because "each step ends within a minute: $(@($time.Keys | ForEach-Object { "$_ $([math]::Round($time[$_], 1)) s" }) -join ', ')" }
}
