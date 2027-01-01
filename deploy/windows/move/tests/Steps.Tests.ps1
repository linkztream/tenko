# The steps, started with parameters: the way forward, what is refused, and a silence that is cut. Rows C3, C4 and P1 of the
# guide rest on these words. StepsBack.Tests.ps1 has the way back.

BeforeAll {
  . (Join-Path $PSScriptRoot 'World.ps1')
  function Check($ok, $text) { [bool]$ok | Should -BeTrue -Because "$text" }
}
AfterAll { Remove-World }

Describe 'One course, forward and back' {
  BeforeAll { Reset-World; foreach ($s in 'W1', 'W2') { $w[$s].res['192.0.2.120'] = $c }; Leases { Row 192.0.2.101 $a 20; Row 192.0.2.102 $duid -40 } }
  It 'a clean Look has no STOP' { $r = M Look; Check ($r -notmatch 'STOP|THROWN' -and $r -match '3 devices' -and $r -match '192.0.2.121 to 192.0.2.219, 99 addresses') $r }
  It 'the file and each remote block set the module path' {
    try { $null = & "$(Folder W1)\Move-Dhcp.ps1" -Scope $net -Prefix 24 -W1 W1 -W2 W2; $env:PSModulePath | Should -Be "$PSHOME\Modules" } finally { $env:PSModulePath = $real.modules; $global:ErrorActionPreference = $real.errors }
    $naked | Should -Be 0 }
  It 'no silence without the fence' { $r = M Silence -Go; Check ($r -like 'THROWN*run Fence*' -and $w.W1.on -and -not (Evenings W1)) $r }
  It 'Fence without -Go changes nothing' { $global:tick = 0; $r = M Fence; Check ($tick -eq 0 -and $r -match 'will be kept out on W1 and W2' -and $r -match 'Nothing is changed') $r }
  It 'the fence stands on both' { $r = M Fence -Go; Check ($r -match 'fence: done' -and $w.W1.out.Count -eq 1 -and $w.W2.out.Count -eq 1) $r }
  It 'a fence on one server alone is finished' { $w.W2.out = @(); $r = M Fence -Go; Check ($r -match 'fence: done' -and $w.W1.out.Count -eq 1 -and $w.W2.out.Count -eq 1) $r }
  It 'Look stops at a lone reservation and at two devices' {
    $w.W1.res['192.0.2.150'] = $a.Replace('01', '09'); $w.W2.lease += Row 192.0.2.150 $b 25
    $r = M Look; Check ($r -match 'STOP, a reservation on one server only: 192.0.2.150' -and $r -match 'STOP, two devices for one address: 192.0.2.150') $r }
  It 'Silence without -Go changes nothing, and says what it would do' { $global:tick = 0; $r = M Silence; Check ($tick -eq 0 -and (Serving) -eq 'W1 W2' -and $r -match 'cards off: Ethernet' -and $r -match 'has 3 devices now' -and $r -match 'Nothing is changed') $r }
  It 'silent, and .150 is pinned to neither' { $r = M Silence -Go; $p = Pins W1; Check ($r -match 'silent since .* 3 devices' -and $r -match 'LEFT OUT.*192.0.2.150' -and @($p.address) -notcontains '192.0.2.150' -and @($p).Count -eq 3) $r }
  It 'the ended row is in the list, its identifier begins with ff' { $p = Pins W1; Check (@($p | Where-Object { $_.address -eq '192.0.2.102' })[0].client_id -eq "ff-$duid") ($p | Out-String) }
  It 'both are stopped, disabled, cards off' { Check (-not ($w.W1.run -or $w.W2.run -or $w.W1.on -or $w.W2.on)) ''; "$($w.W1.start) $($w.W2.start)" | Should -Be 'Disabled Disabled' }
  It 'no second evening over an open one' { M Silence -Go | Should -BeLike 'THROWN*' }
  It 'Look of the way back reads with both services stopped' { $r = M Look; Check ($r -match '3 devices, the whole way back' -and $r -match 'also.csv on W1: there is no such file, 0 devices') $r }
  It 'the way back without -Go changes nothing' { $global:tick = 0; $r = (M Start) + (M Reserve) + (M Cards); Check ($tick -eq 0 -and $r -match 'will be Running, Automatic' -and $r -match 'run Start first') $r }
  It 'nothing without the word' { $r = M Start -Go; Check ($r -like 'THROWN*TenkoIsSilent*' -and -not $w.W1.run) $r }
  It 'no cards before the reservations' {
    Also "address,client`n192.0.2.201,DD:DD:DD:DD:DD:04`n192.0.2.120,$b"      # a new fixed device, and one that Windows refuses
    $r = (M Start -Say -Go) + (M Cards -Say -Go); Check ($r -like '*THROWN*run Reserve first*' -and -not $w.W1.on) $r }
  It 'reserved on both, the refused one is kept out' { $r = M Reserve -Say -Go; Check ($w.W2.res['192.0.2.101'] -eq $a -and $w.W1.res['192.0.2.201'] -eq $d -and $r -match 'LEFT: 192.0.2.120' -and $r -notmatch 'THROWN' -and $w.W1.out.Count -eq 2 -and $w.W2.out.Count -eq 2) $r }
  It 'home' { $r = M Cards -Say -Go; Check ($r -match 'back: done with W1 and W2' -and (Serving) -eq 'W1 W2') $r }
  It 'a new pair typed on the way forward: the old note does not hide it' { M Look -W2 W9 | Should -BeLike 'THROWN*W9 does not answer*' }
  It 'once more: nothing to do, the cards stay on' { $r = M Cards -Say -Go; Check ($r -like 'THROWN*no evening is open*' -and $w.W1.on) $r }
  It 'forward again: the old pin is named' {
    foreach ($s in 'W1', 'W2') { $w[$s].res.Remove('192.0.2.101'); $w[$s].res.Remove('192.0.2.150') }; Leases { Row 192.0.2.130 $a 30 }
    $r = M Silence -Go; Check ($r -match 'OLD PIN: delete the host pin-192-0-2-101 ' -and $r -match 'silent since') $r }
  It 'each stop is written to disk, and each remote block sets its module path' { $naked | Should -Be 0 }
}

Describe 'The wrong place, and what the silence must not hit' {
  BeforeEach { Reset-World }
  It 'a /24 with 16 typed is refused' { M Look -Prefix 16 | Should -BeLike 'THROWN*192.0.2.0/16*' }
  It 'a card in a /16 with 24 typed is refused' { $global:me = '192.0.2.5', 16; M Look -Prefix 24 | Should -BeLike 'THROWN*192.0.2.0/24*' }
  It 'the /16 with 16 typed passes' {
    $global:net = '198.18.0.0'; $global:me = '198.18.0.5', 16; $global:pool = '198.18.64.1', '198.18.71.254'; Leases { Row 198.18.64.9 $a 20 }
    $r = M Look; Check ($r -notmatch 'STOP|THROWN' -and $r -match 'Pool 198.18.64.1 to 198.18.71.254') $r }
  It 'another version on the partner is refused' { [IO.File]::AppendAllText("$(Folder W2)\Move-Dhcp.ps1", '# another version'); M Look | Should -BeLike 'THROWN*W2 does not have this same file*' }
  It 'no file on the partner: no silence' { [IO.File]::Delete("$(Folder W2)\Move-Dhcp.ps1"); $r = M Silence -Go; Check ($r -like 'THROWN*W2 does not have this same file*' -and (Serving) -eq 'W1 W2') $r }
  It 'Look runs on the partner too, for the night W1 is dead' { Use-Server W2; $r = M Look; Check ($r -notmatch 'STOP|THROWN' -and $r -match 'Pool') $r }
  It 'but Silence does not' { Use-Server W2; $r = M Silence -Go; Check ($r -like 'THROWN*on W1*' -and (Serving) -eq 'W1 W2') $r }
  It 'a STOP in Look, and no silence: <what>' -ForEach @(
    @{ what = 'IPv6 or a multicast'; make = { $w.W2.v6 = [pscustomobject]@{ State = 'Active' } } }
    @{ what = 'W2 has the policy "Phones" on the scope, with an address range of its own'; make = { $w.W2.policy = Pol 'Phones' 'scope' @() '192.0.2.150' } }
    @{ what = 'W2 has the policy "Phones" on the scope, with an address range and a lease time of its own'; make = { $w.W2.policy = Pol 'Phones' 'scope' @(Opt 66 'boot') '192.0.2.150' '02:00:00' } }
    @{ what = 'W1 has the policy "Phones" on the server, with a lease time of its own'; make = { $w.W1.policy = Pol 'Phones' 'server' @(Opt 51 '7200') } }
    @{ what = 'W1 has the policy "Phones" on the server, with DNS settings \(a suffix counts\) of its own: [^\n]*If nobody needs it, take it away or turn it off in the DHCP console, under Policies\. Else this network cannot move yet'; make = { $w.W1.policy = Pol 'Phones' 'server' @(Opt 81 '52') } }
    @{ what = 'filter list'; make = { $w.W2.filter = $true } }
    @{ what = 'the clock of W2 is 10800 seconds'; make = { $w.W2.skew = 10800 } }) {
    $null = M Fence -Go; & $make; $r = (M Look) + (M Silence -Go); Check ($r -match "STOP, [^\n]*$what" -and $r -match 'THROWN' -and (Serving) -eq 'W1 W2') $r }
  It 'a policy that <what> stops nothing, and Look says <says>' -ForEach @(
    @{ what = 'gives only options'; says = 'so for each server'; line = 'the policy "Phones" on the scope\. Windows gives its devices other options \(66, 67\), and Tenko will not'; make = { $w[$s].policy = Pol 'Phones' 'scope' @((Opt 66 'boot'), (Opt 67 'x.efi'), (Opt 67 'y.efi' 'MSFT')) } }
    @{ what = 'stands on a scope where all policies are deactivated'; says = 'only of the one on the server'; line = 'the policy "Guests" on the server\. Windows gives its devices other options \(67\), and Tenko will not'
      make = { $w[$s].policy = (Pol 'Phones' 'scope' @(Opt 51 '7200') '192.0.2.150'), (Pol 'Guests' 'server' @(Opt 67 'x.efi')); $w[$s].scopes = @(New-Scope 192.0.2.0 255.255.255.0 192.0.2.100 192.0.2.219 | Add-Member ActivatePolicies $false -PassThru) } }
    @{ what = 'Windows has made for the option of a user class'; says = 'so for each server'; line = 'the policy "guests" on the server\. Windows gives its devices other options \(66\), and Tenko will not'; make = { $w[$s].opt += Opt 66 'boot' $null 'server' 'guests' } }
    @{ what = 'is turned off'; says = 'nothing of it'; make = { $w[$s].policy = Pol 'Phones' 'scope' @(Opt 66 'boot') '192.0.2.150' '02:00:00' $false } }
    @{ what = 'does nothing, as the one that Windows leaves behind when its option is taken away,'; says = 'nothing of it'; make = { $w[$s].policy = Pol 'guests' 'server' } }) {
    Leases { Row 192.0.2.101 $a 20 }; foreach ($s in 'W1', 'W2') { & $make }; $null = M Fence -Go; $r = M Look; $r | Should -Not -Match 'STOP'; @($r -split "`r?`n" -match 'policy') -join "`n" | Should -Match "^$(if ($line) { "W1: $line\nW2: $line" })$"; M Silence -Go | Should -Match 'silent since' }
  It 'options: whole, from both servers, and a raw 43 on a line of its own' {
    $w.W2.opt += Opt 121 (1..13); foreach ($s in 'W1', 'W2') { $w[$s].opt += (Opt 43 @('0x01', '0x04', '0xC0', '0x00', '0x02', '0x07')), (Opt 43 '0x09' 'MSFT') }
    $r = M Look; Check ($r -match '0x01 0x04 0xC0 0x00 0x02 0x07' -and $r -match 'STOP, an option on W2 alone: scope: 121 o121 = 1 2 3 4 5 6 7 8 9 10 11 12 13' -and @([regex]::Matches($r, 'RAW OPTION 43')).Count -eq 1) $r }
  It 'Look: each card with a usual name has its line by hand, and for all others stands the way in the DHCP console, once' {
    $w.W1.card = $usual + $unusual; $r = (M Look -All) -split "`n"; $by = 'by hand, only while Tenko has never served: '; $line = { param($s, $n) "Set-DhcpServerv4Binding -ComputerName $s -InterfaceAlias '$n' -BindingState `$true" }
    @($r -match $by) | Should -BeExactly "  $by$((@($usual | ForEach-Object { & $line W1 $_ }) + 'Turn on each card with an unusual name in the DHCP console: W1, Add/Remove Bindings.') -join '; ')", "  $by$(& $line W2 'Ethernet')" }
  It 'a card''s name is shown in clear, but for characters that are no signs, on one line in every step; and the card goes off and on by its whole name' {
    Leases { Row 192.0.2.101 $a 20 }; $w.W1.card = "a`r`nb", 'O''Hara $(1)', "c$([char]0x2028)d"; $shown = 'a  b, O''Hara $(1), c d'; $null = M Fence -Go; $look = M Look -All; $dry = M Silence -All; $gone = M Silence -Go -All; $null = M Start -Say -Go; $null = M Reserve -Say -Go; $will = M Cards -Say -All; $back = M Cards -Say -Go -All
    foreach ($x in @($look, "  cards on: $shown"), @($dry, "W1: cards off: $shown. Then"), @($will, "W1: cards on: $shown. Its"), @($back, " W1: cards on: $shown")) { Check $x[0].Contains($x[1]) "$($x[1]) in $($x[0])" }; Check ($gone -match 'silent since' -and (Serving) -eq 'W1 W2') "$gone $back" }
  It 'a card that does not turn off: its name stands in the reason in the same way' { Leases { Row 192.0.2.101 $a 20 }; $w.W1.card = "a`nb"; $null = M Fence -Go; $global:hook = { param($s, $on) if (-not $on) { $w[$s].on = $true } }; $r = M Silence -Go; $global:hook = $null; Check $r.Contains('cards that did not turn off: a b a b') $r }
  It 'a policy that is gone when Windows is asked what it gives: the reason, with its name, stands on one line' {
    $p = Pol "a`nSTOP, b"; $p.PSObject.Properties.Remove('Enabled'); $w.W2.policy = $p | Add-Member ScriptProperty Enabled { $w.W2.policy = $null; $true } -PassThru; ((M Look -All) -split "`n")[-1] | Should -BeExactly 'THROWN Failed to get the policy a STOP, b' }
  It 'what Windows says when it refuses <command> stands on one line of the reason, in <step>' -ForEach @{ step = 'Look'; command = 'Get-DhcpServerSetting' }, @{ step = 'Fence'; command = 'Get-NetNeighbor' }, @{ step = 'Silence'; command = 'Get-DhcpServerv4FilterList' }, @{ step = 'Look'; command = 'Get-DhcpServerv4OptionValue' } {
    $save = Get-Content "function:global:$command"; Set-Item "function:global:$command" { throw "Failed to read a`r`nSTOP, b" }; try { $r = M $step -Go:($step -ne 'Look') -All } finally { Set-Item "function:global:$command" $save }; ($r -split "`n")[-1] | Should -BeExactly 'THROWN Failed to read a  STOP, b' }
  It 'a partner in the pair whose name has a line break stands on one line of the reason' { $w.W1.partner = "a`nSTOP, b"; (M Look -All) -split "`n" | Select-Object -Last 1 | Should -BeExactly "THROWN STOP, W1 shares 192.0.2.0 with 'a STOP, b' and not with W2" }
  It 'a bad also.csv is found before the silence' { Also 'address;client'; $r = M Silence -Go; Check ($r -match 'STOP, also.csv' -and (Serving) -eq 'W1 W2') $r }
}

Describe 'A silence that is cut' {
  It 'the silence cut by <how> after each of its changes: both serve' -ForEach @{ how = 'errAt' }, @{ how = 'dieAt' } {
    $k = 0; $wrong = @()
    do {
      $k++; Reset-World; Leases { Row 192.0.2.101 $a 20 }; $null = M Fence -Go; $global:tick = 0; Set-Variable $how $k -Scope Global; $r = M Silence -Go; $cut = $tick -ge $k
      $global:dead = $false; $global:dieAt = 0; $global:errAt = 0; if (-not $cut) { break }
      if ($r -match 'silent since' -and $how -eq 'errAt') { $wrong += "$k says silent since" }
      if ($how -eq 'errAt' -and ((Serving) -ne 'W1 W2' -or (Evenings W1) -or (Evenings W2))) { $wrong += "${k}: $(Serving) serves by itself. $r" }
      $lists = (Test-Path "$(Folder W1)\evening\way-back.csv") -and (Test-Path "$(Folder W2)\evening\way-back.csv")
      $r2 = Back; if ((Serving) -ne 'W1 W2' -or (Evenings W1) -or (Evenings W2)) { $wrong += "${k}: after the way back $(Serving) serves. $r $r2" }
      if (-not $lists -and $w.W1.res.Count) { $wrong += "${k}: names were lost for nothing" }
    } while ($k -lt 40)
    Check (-not $wrong -and $k -gt 10 -and $k -lt 40) "$k changes`n$($wrong -join "`n")" }
  It 'the undo waits for a service that has just started' {
    Reset-World; Leases { Row 192.0.2.101 $a 20 }; $null = M Fence -Go; $w.W1.slow = 3; $w.W2.slow = 3; $global:errAt = 'stop W2'; $r = M Silence -Go
    Check ($r -match 'THROWN' -and $r -notmatch 'STILL SILENT' -and (Serving) -eq 'W1 W2') $r }
  It 'an error in the silence: W1 serves, W2 is named' {      # W2 stops answering just after its cards went off
    Reset-World; Leases { Row 192.0.2.101 $a 20 }; $null = M Fence -Go; $global:hook = { param($s, $on) if ($s -eq 'W2' -and -not $on) { $w.W2.up = $false } }
    $r = M Silence -Go; Check ($w.W1.on -and -not $w.W2.on -and (Evenings W2) -and -not (Evenings W1) -and $r -match 'Do not go on in Tenko') $r }
  It 'W2 back: only its cards' { $global:hook = $null; $w.W2.up = $true; $r = (M Look) + (M Cards -Say -Go); Check ($r -match 'W1: home already' -and $r -match 'only the cards' -and $w.W2.on -and $w.W2.res.Count -eq 0) $r }
  It 'the old list is gone: said, and still silent since' {
    Evening; $null = Back; Remove-Item "$(Folder W1)\evening-home-*\way-back.csv"; $r = M Silence -Go; Check ($r -match 'silent since' -and $r -match 'no OLD PIN is named') $r }
  It 'an undone silence says it too' {      # on is not serving: the words follow the pair's state
    Reset-World; Leases { Row 192.0.2.101 $a 20 }; $null = M Fence -Go; $global:hook = { param($s, $on) if ($s -eq 'W1' -and $on) { $w.W1.states = @('Startup', 'Normal') } }; $global:errAt = 'stop W2'
    $r = M Silence -Go -All; Check ($r -match '(?s)W1: its pair is Startup\. It answers NOBODY.*W1 serves, its pair is Normal' -and $r -match 'THROWN' -and (Serving) -eq 'W1 W2') $r }
  It 'an undone silence, W2 stays dark: the reason comes first' {
    Reset-World; Leases { Row 192.0.2.101 $a 20 }; $null = M Fence -Go; $global:hook = { param($s, $on) if ($s -eq 'W2' -and $on) { $w.W2.on = $false; throw 'no such interface alias' } }; $global:errAt = 'stop W2'
    $r = M Silence -Go -All; $global:hook = $null
    Check ((Serving) -eq 'W1' -and $r -match '(?s)STOP, do not go on in Tenko\. Everything is being turned on again: .*W1: cards on.*STILL SILENT: W2.*W1 serves' -and $r -match 'THROWN STOP') $r }
  It 'and W2 comes home with its cards alone' { $r = M Cards -Say -Go; Check ((Serving) -eq 'W1 W2' -and $w.W1.res.Count -eq 0) $r }
  It 'an undone silence, W2 dark, W1 never read: the reason stands last, and nobody is said to serve' {
    Reset-World; Leases { Row 192.0.2.101 $a 20 }; $null = M Fence -Go; $global:errAt = 'stop W2'
    $global:hook = { param($s, $on) if ($s -eq 'W1' -and $on) { $w.W1.states = @('unread') * 200 }; if ($s -eq 'W2' -and $on) { $w.W2.on = $false; throw 'no such interface alias' } }
    $r = M Silence -Go -All; Check ($r -match '(?s)W1 MAY ANSWER NOBODY.*THROWN STOP, cut off here\. Do not go on in Tenko$' -and $r -notmatch 'W\d serves') $r }
}
