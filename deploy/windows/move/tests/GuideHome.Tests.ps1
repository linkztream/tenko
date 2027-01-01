# The guide on the way home: rows D of the guided move. Each test carries its row's number.

BeforeAll {
  . (Join-Path $PSScriptRoot 'World.ps1')
  function Get-Before($r) { (Split-At $r Off 'TENKO IS OFF').before }
  function Get-Went($r) { @($r.Steps | Where-Object Go | ForEach-Object { $_.Step }) }
}
AfterAll { Remove-World }

Describe 'D1 to D5: home' {
  BeforeEach { Evening }
  It 'D1 on <_>, with the names from its note: Look, then Start, Reserve and Cards in a row, and both serve' -ForEach 'W1', 'W2' {
    $r = Guide $goHome -On $_; Serving | Should -Be 'W1 W2' -Because $r.Text; Get-Went $r | Should -Be 'Start', 'Reserve', 'Cards'; @($r.Steps | Where-Object { $_.Go -and -not $_.Say }) | Should -BeNullOrEmpty
    $w.W2.res['192.0.2.101'] | Should -Be $a; Assert-Words $r 'D4'; Assert-Words $r 'D7 both' @{ W1 = $_; W2 = $(if ($_ -eq 'W1') { 'W2' } else { 'W1' }) }; Assert-Words $r 'D7 then'; Assert-ShortLine $r }
  It 'D1 nobody types a value: the names, the network and T come from the note' { $r = Guide $goHome; @($r.Asked | Where-Object { $_ -notin 'Net', 'Home', 'Off', 'Enter' }) | Should -BeNullOrEmpty; Serving | Should -Be 'W1 W2' -Because $r.Text }
  It 'D2 Look comes first, and says how many devices, and how many rows of also.csv on each server' {
    Also "address,client`n192.0.2.203,$c"; Also "address,client`n192.0.2.203,$c`n192.0.2.204,$d" W2; $r = Guide $goHome; $t = Get-Before $r; $t | Should -Match '\b2 devices'; $t | Should -Match 'W1[^\n]*\b1\b'; $t | Should -Match 'W2[^\n]*\b2\b'; $t | Should -Match 'also\.csv'; $w.W1.res['192.0.2.204'] | Should -Be $d }
  It 'D2 a row of also.csv that cannot be used: the guide stops there, names the row, and nothing is changed' {
    Also "address;client`n192.0.2.203;$c"; $before = Get-Windows; $r = Guide @{ Net = 'y'; Home = 'H', 'Q'; Off = 'TENKO IS OFF' }; $r.Asked | Should -Not -Contain 'Off' -Because $r.Text; Get-Windows | Should -Be $before; $r.Text | Should -Match '(?m)^\s*W1 line 1: ''address;client'''; $r.Text | Should -Not -Match 'NOT KNOWN THAT ANYBODY'
    (Guide @{ Home = 'Q' }).Text | Should -Match 'Mend this before a way home: STOP, also\.csv' -Because 'each start names it' }
  It 'D2 the row stands on W2 alone: that is a file to mend, and no server to leave out' { Also "address;client`n192.0.2.203;$c" W2; $r = Guide @{ Home = 'H' }; $r.Asked | Should -Not -Contain 'Alone' -Because $r.Text; $r.Text | Should -Match 'W2 line 1: ''address;client''' }
  It 'D2 a STOP that Look only prints is shown, and the way goes on' { Also "address,client`n192.0.2.101,$d"; $r = Guide $goHome; Get-Before $r | Should -Match 'STOP, 192\.0\.2\.101 has two devices'; Serving | Should -Be 'W1 W2'; foreach ($s in 'W1', 'W2') { $w[$s].res['192.0.2.101'] | Should -BeNullOrEmpty; @($w[$s].out).Count | Should -Be 2 } }
  It 'D3 an evening that was never finished: no name is lost, the same words, and only the cards' {
    New-Office; $null = M Fence -Go; $global:dieAt = 'card W2 False'; $null = M Silence -Go; $global:dead = $false; $global:dieAt = 0; $r = Guide $goHome
    Assert-Words $r 'D3'; Assert-Order $r.Text 'Tenko never got a list', 'Type TENKO IS OFF'; Get-Went $r | Should -Be 'Cards'; Serving | Should -Be 'W1 W2'; $w.W1.res.Count | Should -Be 0 }
  It 'D4 and B10 every device was reserved beforehand, and <what>: the way home says of the names what MOVE said' -ForEach @{ what = 'no other came'; new = $false }, @{ what = 'one more came'; new = $true } {
    New-Office; $null = Guide 'Net=y', 'T=y', 'Clean=', 'Reserve=y', 'Ready='; Renew-All; if ($new) { foreach ($s in 'W1', 'W2') { $w[$s].lease += Row 192.0.2.110 $c 20 } }; $r = Guide 'Clean?=', 'Reserve?=', 'Ready=M', 'Move=MOVE', 'Home=H', 'Off=TENKO IS OFF'; Serving | Should -Be 'W1 W2'
    if ($new) { Assert-Words $r 'C2' @{ N = 3; M = '1 of 3 ' }; Assert-Words $r 'D4' @{ N = 3; M = 1 }; $r.Text | Should -Match 'DNS names of 1 of 3 devices are away' } else { Assert-Words $r 'C2 all reserved'; Assert-Words $r 'D4'; $r.Text | Should -Not -Match 'devices are away' } }
  It 'D4 any other word (<_>) changes nothing' -ForEach '', 'yes', 'TENKO IS ON', 'TENKO' { $before = Get-Windows; $r = Guide @{ Net = 'y'; Home = 'H', 'Q'; Off = $_ }; Get-Windows | Should -Be $before; Get-Went $r | Should -BeNullOrEmpty; Assert-Words $r 'D4'; $r.Text | Should -Match 'Nothing is changed'; $r.Text | Should -Not -Match 'NOT KNOWN THAT ANYBODY' -Because 'nothing was touched' }
  It 'D4 the words in small letters are the words' { $r = Guide @{ Home = 'H'; Off = 'tenko is off' }; Serving | Should -Be 'W1 W2' -Because $r.Text }
  It 'D4 a guide on the other server has brought both home while this one asks: all is read anew' { $global:onAsk = { param($q) if ($q -eq 'Home') { $global:onAsk = $null; $null = Back } }; $r = Guide @{ Net = 'y'; Home = 'H'; T = 'y'; Clean = ''; Ready = '' }; $r.Asked[-1] | Should -Be 'Ready' -Because $r.Text; $r.Asked | Should -Not -Contain 'Off' }
  It 'D5 a card on at Start on both servers: Start is run again, once for each, and it is said' { $w.W1.on = $true; $w.W2.on = $true; $r = Guide $goHome; Get-Went $r | Should -Be 'Start', 'Start', 'Start', 'Reserve', 'Cards' -Because $r.Text; Serving | Should -Be 'W1 W2'; $r.Text | Should -Match 'W1 had a card on'; $r.Text | Should -Match 'W2 had a card on' }
  It 'D5 a card that is on each time: the guide stops, with no reservation and no Cards' {
    $save = ${function:global:Start-Service}; $global:save = $save; function global:Start-Service { & $global:save @args; $global:w[$env:COMPUTERNAME].on = $true }
    try { $r = Guide @{ Net = 'y'; Home = 'H', 'Q'; Off = 'TENKO IS OFF'; Alone = '' } } finally { Set-Item function:global:Start-Service $save }
    Get-Went $r | Should -Not -Contain 'Reserve'; @(Get-Went $r).Count | Should -BeLessOrEqual 3; Assert-Words $r 'P3' }
  It 'D5 any other failure stops the guide there, and the end says who serves now' {
    foreach ($s in 'W1', 'W2') { $w[$s].refuse = @('192.0.2.101') }; $save = ${function:global:Add-DhcpServerv4ExclusionRange}; function global:Add-DhcpServerv4ExclusionRange { throw 'no' }
    try { $r = Guide @{ Net = 'y'; Home = 'H', 'Q'; Off = 'TENKO IS OFF'; Alone = '' } } finally { Set-Item function:global:Add-DhcpServerv4ExclusionRange $save }
    Get-Went $r | Should -Be 'Start', 'Reserve'; Serving | Should -BeNullOrEmpty; Assert-Words $r 'P3'; (Get-Claim $r.Text).says | Should -Match 'NOT KNOWN THAT ANYBODY SERVES' }
  It 'D5 a card whose name goes on as the words about the folder evening: only the line of Cards about a server counts, and the folder of W2 stays' {
    New-Office; $w.W1.card = 'W2 IS ON, but its folder evening x to evening-x'; $null = M Fence -Go; $null = M Silence -Go; $w.W2.broken = 'the service cannot be started'
    $r = Guide ($goHome + @{ Alone = 'y' }); Serving | Should -Be 'W1' -Because $r.Text; $r.Text | Should -Match 'cards on: W2 IS ON, but'; $r.Text | Should -Not -Match 'W2 serves'; $r.Asked | Should -Not -Contain 'Enter'; Evenings W2 | Should -Be 1; Assert-Words $r 'D7 one' }
  It 'D5 a card that cannot be turned off, with a name as the words about a card: it is not said to be off again, and Start is not run once more' {
    New-Office; $w.W1.card = 'W2 had a card on'; $null = M Fence -Go; $null = M Silence -Go; $w.W1.on = $true; $global:hook = { param($s, $on) if ($s -eq 'W1') { $w.W1.on = $true } }
    $r = Guide @{ Net = 'y'; Home = 'H', 'Q'; Off = 'TENKO IS OFF'; Alone = '' }; Get-Went $r | Should -Be 'Start' -Because $r.Text; $r.Text | Should -Match 'cards that did not turn off: W2 had a card on'; $r.Text | Should -Not -Match 'It is off again' }
}

Describe 'D6: one server' {
  BeforeEach { Evening }
  It 'D6 W2 has no power: asked, then W1 goes home alone, and that is what the end says' {
    Cut-Power W2; $r = Guide ($goHome + @{ Alone = 'y' }); Assert-Words $r 'D6'; Serving | Should -Be 'W1' -Because $r.Text; @($r.Steps | Where-Object { $_.Go -and $_.Without -ne 'W2' }) | Should -BeNullOrEmpty; Assert-Words $r 'D7 one'; $r.Text | Should -Not -Match 'WINDOWS SERVES AGAIN' }
  It 'D6 Enter means no, and nothing is changed' { Cut-Power W2; $before = Get-Windows; $r = Guide @{ Net = 'y'; Home = 'H', 'Q'; Off = 'TENKO IS OFF'; Alone = '' }; $r.Asked | Should -Contain 'Alone'; Get-Windows | Should -Be $before; Get-Went $r | Should -BeNullOrEmpty; $r.Text | Should -Not -Match 'NOT KNOWN THAT ANYBODY' }
  It 'D6 W2 answers, but refuses its folders: the same question, and W1 goes home alone' { Set-Share W2 -Refused; try { $r = Guide ($goHome + @{ Alone = 'y' }) } finally { Set-Share W2 }; $r.Asked | Should -Contain 'Alone' -Because $r.Text; $r.Text | Should -Match 'W2 cannot be read: '; Serving | Should -Be 'W1' }
  It 'D6 Look fails on W2: asked, and W1 goes home alone' { [IO.File]::WriteAllText("$(Folder W2)\evening\note.json", '{'); $r = Guide ($goHome + @{ Alone = 'y' }); Assert-Words $r 'D6' @{ what = 'failed at Look' }; Serving | Should -Be 'W1'; @($r.Steps | Where-Object { $_.Go -and $_.Without -ne 'W2' }) | Should -BeNullOrEmpty }
  It 'D6 a step fails on W2 while W1 is home: nobody is left to go home alone' { $null = Back W2; $w.W2.broken = 'the service cannot be started'; $r = Guide $goHome; $r.Asked | Should -Not -Contain 'Alone'; Assert-Words $r 'D7 one' }
  It 'D6 this server cannot read its own service: start the short line on the other' {
    $save = ${function:global:Get-Service}; $global:save = $save; function global:Get-Service { if ($env:COMPUTERNAME -eq 'W1') { throw 'the RPC server is unavailable' }; & $global:save @args }
    try { $r = Guide @{ Home = 'H' } } finally { Set-Item function:global:Get-Service $save }; $r.Asked | Should -Be 'Home'; $r.Text | Should -Match 'Start the short line on W2' }
  It 'D6 W2 answers again: the next start brings it home too' { Cut-Power W2; $null = Guide ($goHome + @{ Alone = 'y' }); Give-Power W2; $global:calls = @(); $r = Guide $goHome; Serving | Should -Be 'W1 W2' -Because $r.Text; @($calls -like 'card W1*') | Should -BeNullOrEmpty -Because 'W1 is left alone'; Assert-Words $r 'D7 both' }
  It 'D1 and D6 W1 has no power: a start on W2 goes home alone, with the names from its own note' { Cut-Power W1; $r = Guide ($goHome + @{ Alone = 'y' }) -On W2; Serving | Should -Be 'W2' -Because $r.Text; Assert-Words $r 'D6' @{ W1 = 'W2'; W2 = 'W1' }; Assert-Words $r 'D7 one' @{ W1 = 'W2'; W2 = 'W1' } }
  It 'D6 a step fails on W2: asked, and W1 goes home alone' { $w.W2.broken = 'the service cannot be started'; $r = Guide ($goHome + @{ Alone = 'y' }); $r.Asked | Should -Contain 'Alone' -Because $r.Text; Serving | Should -Be 'W1'; Assert-Words $r 'D7 one' }
  It 'D6 a step fails on this server: start the short line on the other' { $w.W1.broken = 'the service cannot be started'; $r = Guide @{ Net = 'y'; Home = 'H', 'Q'; Off = 'TENKO IS OFF'; Alone = '' }; $r.Text | Should -Match 'Start the short line on W2'; (Get-Claim $r.Text).serves | Should -Not -Be $true; $w.W1.on | Should -BeFalse }
  It 'D6 a step fails on this server, and the other has no power: nobody is sent there' { Cut-Power W2; $w.W1.broken = 'the service cannot be started'; $r = Guide ($goHome + @{ Alone = 'y' }); $r.Text | Should -Match 'the service cannot be started'; $r.Text | Should -Not -Match 'Start the short line on' }
}

Describe 'D7 and D8: the end, read from Windows' {
  BeforeEach { Evening }
  It 'D7 "back: done", and the server that was home already answers nobody: it is not said to serve' { $null = Back W2; $w.W1.on = $false; $r = Guide $goHome; Serving | Should -Be 'W2'; $r.Text | Should -Not -Match 'WINDOWS SERVES AGAIN' -Because $r.Text; Assert-Words $r 'D7 one' @{ W1 = 'W2'; W2 = 'W1' } }
  It 'D7 "back: done", and both pairs stay in Startup: not known that anybody serves' { $global:hook = { param($s, $on) if ($on) { $w[$s].states = @('Startup') } }; $r = Guide $goHome; Assert-Words $r 'D7 none'; (Get-Claim $r.Text).serves | Should -BeFalse -Because $r.Text }
  It 'D7 a pair that is in Recover answers nobody yet: W2 is not said to serve' { $global:hook = { param($s, $on) if ($on -and $s -eq 'W2') { $w.W2.states = @('Recover') } }; $r = Guide $goHome; $r.Text | Should -Not -Match 'WINDOWS SERVES AGAIN'; Assert-Words $r 'D7 one' }
  It 'D7 W1 went home alone, and W2 serves by itself (<how>): it is not said to be home' -ForEach @(
    @{ how = 'its power came back'; make = { Cut-Power W2; $global:hook = { param($s, $on) if ($on -and $s -eq 'W1') { $w.W2.start = 'Automatic'; $w.W2.on = $true; Give-Power W2 } } } }
    @{ how = 'it refuses its folders'; make = { $w.W2.run = $true; $w.W2.start = 'Automatic'; $w.W2.on = $true; Set-Share W2 -Refused } }) {
    & $make; try { $r = Guide ($goHome + @{ Alone = 'y' }) } finally { Set-Share W2 }; Serving | Should -Be 'W1 W2'; $r.Text | Should -Not -Match 'WINDOWS SERVES AGAIN' -Because $r.Text; Assert-Words $r 'D7 one' }
  It 'D7 pins.csv is held open on W2, and the person leaves it: both serve, and the last words are to rename the folder by hand' {
    $x = [IO.File]::Open("$(Folder W2)\evening\pins.csv", 'Open', 'Read', 'ReadWrite'); try { $r = Guide ($goHome + @{ Enter = 'Q' }) } finally { $x.Close() }; Serving | Should -Be 'W1 W2'; $r.Text | Should -Not -Match 'SERVES ALONE'; Assert-Words $r 'D7 both'
    Assert-Order ($r.Text -replace '\n {4}(?=\S)', ' ') 'WINDOWS SERVES AGAIN', "Rename $(Folder W2)\evening to evening-home-", 'Try a Windows PC' }
  It 'D7 pins.csv is held open on W1 and left, and W1 goes home alone after that with the file closed: nobody is told to rename a folder that is gone' {
    $script:x = [IO.File]::Open("$(Folder W1)\evening\pins.csv", 'Open', 'Read', 'ReadWrite'); $global:hook = { param($s, $on) if ($s -eq 'W2' -and $on) { $w.W2.on = $false; throw 'no such interface alias' } }; $global:onAsk = { param($q) if ($q -eq 'Alone') { $x.Close() } }
    try { $r = Guide ($goHome + @{ Alone = 'y'; Enter = 'Q' }) } finally { $x.Close() }; Assert-Words $r 'D7 one'; Evenings W1 | Should -Be 0; $r.Text | Should -Not -CMatch 'Rename ' }
  It 'D7 pins.csv is held open: the person is told to close it, and the folder is renamed' {
    $script:h = [IO.File]::Open("$(Folder W1)\evening\pins.csv", 'Open', 'Read', 'ReadWrite'); $close = { if ($h -and ($global:g.screen -join "`n") -match 'close pins\.csv in every program') { $h.Close(); $script:h = $null } }; $global:spy = $close; $global:onAsk = $close
    try { $r = Guide $goHome; $h | Should -BeNullOrEmpty -Because "the person was told: $($r.Text)"; Assert-Order ($r.Text -replace '\n {6}(?=\S)', ' ') 'rename it by hand to evening-home-', 'You need not rename it by hand:', 'and press Enter.', 'Enter = it is closed' } finally { if ($h) { $h.Close() } }; Serving | Should -Be 'W1 W2'; Evenings W1 | Should -Be 0; Evenings W2 | Should -Be 0 }
  It 'D8 T stays kept out on both servers after a way home' { $r = Guide $goHome; Serving | Should -Be 'W1 W2' -Because $r.Text; foreach ($s in 'W1', 'W2') { "$($w[$s].out[0].StartRange) $($w[$s].out[0].EndRange)" | Should -Be '192.0.2.200 192.0.2.219' } }
}
