# The guide until the evening: rows A (start), B (before) and L (log) of the guided move. Each test carries its row's number.
# A network of 120 addresses, two devices, 104 to 219 free: T is the last half of that, 162 to 219.

BeforeAll {
  . (Join-Path $PSScriptRoot 'World.ps1')
  $script:users = ([Security.Principal.SecurityIdentifier]'S-1-5-32-545').Translate([Security.Principal.NTAccount]).Value
  function Add-Right($s, $ace) { $w[$s].acl += $ace }
  function Get-Rule($s) { $x = [Security.AccessControl.DirectorySecurity]::new(); $x.SetSecurityDescriptorSddlForm($w[$s].acl); @($x.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) }
  function Get-Writer($s) { @(Get-Rule $s | Where-Object { "$($_.AccessControlType)" -eq 'Allow' -and ([int64]$_.FileSystemRights -band 0x500D0156) } | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique) }
  function Get-Stop($r) { @($r.Text -replace '\n {4}(?=\S)', ' ' -split "`n" | Where-Object { $_ -cmatch 'STOP' }) -join "`n" }      # a long line goes on after four blanks
  function Assert-Stopped($r, $before) {      # nothing is changed in Windows, no step that changes was started, and nothing more is offered
    Get-Stop $r | Should -Not -BeNullOrEmpty -Because $r.Text; Get-Windows | Should -Be $before; @($r.Steps | Where-Object Go) | Should -BeNullOrEmpty
    foreach ($q in 'T', 'Clean', 'Reserve', 'Ready', 'Move') { $r.Asked | Should -Not -Contain $q -Because $r.Text } }
  $script:span = @{ first = '192.0.2.162'; last = '192.0.2.219'; size = 58; F = 60 }
}
AfterAll { Remove-World }

Describe 'The frame: with parameters it is the steps, without any it is the guide' {
  BeforeEach { New-Office }
  It 'a parameter and no <no>: one sentence, exit code 1, nothing asked' -ForEach @{ no = 'Scope'; with = @{ Prefix = 24 } }, @{ no = 'Prefix'; with = @{ Scope = '192.0.2.0' } }, @{ no = 'Scope or Prefix'; with = @{ Step = 'Fence'; Go = $true } } {
    $r = Guide -With $with; $r.Code | Should -Be 1; @($r.Lines | Where-Object { $_.Trim() }).Count | Should -Be 1 -Because $r.Text; $r.Text | Should -MatchExactly '-Scope|-Prefix' -Because 'it says what is missing'; $r.Asked | Should -BeNullOrEmpty; $r.Steps | Should -BeNullOrEmpty }
  It 'the guide starts each step with the seams of the contract, and with the same file' {
    $r = Prepare; @($r.Steps.Step | Select-Object -Unique) | Should -Be 'Look', 'Fence'; $env:TENKO_MOVE_WORDS | Should -BeNullOrEmpty -Because 'a step typed by hand in the same window is no step of the guide'
    foreach ($s in $r.Steps) {
      $s.Exe | Should -Be "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"; $s.Window | Should -Be 'Hidden'; $s.Line | Should -Match '-NoProfile'; $s.Line | Should -Match '-ExecutionPolicy Bypass'; $s.Line | Should -Match ([regex]::Escape("$(Folder W1)\Move-Dhcp.ps1")) } }
  It 'the guide ends with the short line, whatever ends it: <what>' -ForEach @(
    @{ what = 'no to the network'; answers = @('Net=') }, @{ what = 'no to T'; answers = 'Net=y', 'T=' }, @{ what = 'quit when all is ready'; answers = 'Net=y', 'T=y', 'Clean=', 'Ready=' }, @{ what = 'no at MOVE'; answers = 'Net=y', 'T=y', 'Clean=', 'Ready=M', 'Move=' }) {
    Assert-ShortLine (Guide $answers) }
  It 'and after a STOP' { $w.W1.paired = $false; Assert-ShortLine (Guide) }
  It 'the short line starts the file from the Command Prompt and from Windows PowerShell' {
    $line = (Prepare).Lines.Trim() -like 'powershell *' | Select-Object -Last 1; $f = Folder W1; $line | Should -Be (Get-Short); [IO.File]::WriteAllText("$f\Move-Dhcp.ps1", "'the guide begins'"); $sys = "$env:SystemRoot\System32"
    foreach ($x in @("$sys\cmd.exe", "/d /s /c `"$line`""), @("$sys\WindowsPowerShell\v1.0\powershell.exe", "-NoProfile -EncodedCommand $([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($line)))")) {
      $i = [Diagnostics.ProcessStartInfo]::new($x[0], $x[1]); $i.UseShellExecute = $false; $i.CreateNoWindow = $true; $i.RedirectStandardOutput = $true; $p = [Diagnostics.Process]::Start($i); $p.StandardOutput.ReadToEnd() | Should -Match 'the guide begins' -Because $x[0]; $p.WaitForExit() } }
}

Describe 'A: the start' {
  BeforeEach { New-Office }
  It 'A2 a folder "evening" on the partner alone: the way home, never B or C1' {
    Evening; $null = Back W2; $r = Guide @{ Net = 'y'; Home = 'Q' }; $r.Asked | Should -Contain 'Home' -Because $r.Text; foreach ($q in 'T', 'Ready') { $r.Asked | Should -Not -Contain $q } }
  It 'A2 no note here: the partner''s folder is read after the yes, and it comes home by a start on this server' {
    Evening; $null = Back W2; Clear-Folder @([IO.Directory]::GetDirectories((Folder W1), 'evening-home-*'))[0]
    $r = Guide $goHome; $r.Asked[0] | Should -Be 'Net'; Serving | Should -Be 'W1 W2' -Because $r.Text; $r.Asked | Should -Not -Contain 'T' }
  It 'A3 somebody else may write in the folder on <s> (<ace>): STOP, with the name and the line that mends it' -ForEach @(
    @{ s = 'W1'; ace = '(A;OICI;0x1301bf;;;BU)' }, @{ s = 'W2'; ace = '(A;OICI;0x1301bf;;;BU)' }, @{ s = 'W1'; ace = '(A;;0x100002;;;BU)' }, @{ s = 'W1'; ace = '(A;OICIIO;GA;;;BU)' }, @{ s = 'W2'; ace = '(A;;WD;;;BU)' }) {
    Add-Right $s $ace; $before = Get-Windows; $r = Guide @{ Net = 'y' }; Assert-Stopped $r $before
    Get-Stop $r | Should -Match ([regex]::Escape($users)); if ($s -eq 'W2') { Get-Stop $r | Should -Match 'W2' }
    @($r.Lines | Where-Object { $_ -match 'icacls|Set-Acl' -and $_ -match 'TenkoMove' }) | Should -Not -BeNullOrEmpty -Because "the line that mends it: $($r.Text)" }
  It 'A3 the folder is a link on <_>: STOP' -ForEach 'W1', 'W2' {
    $f = Folder $_; [IO.Directory]::Move($f, "$f-real"); $null = Microsoft.PowerShell.Management\New-Item -ItemType Junction -Path $f -Value "$f-real"
    $before = Get-Windows; Assert-Stopped (Guide @{ Net = 'y' }) $before }
  It 'A3 the rights that Program Files gives are no reason to stop; afterwards only SYSTEM and Administrators write there, and the account reads' {
    $r = Prepare; foreach ($s in 'W1', 'W2') {
      Get-Writer $s | Should -Be 'S-1-5-18', 'S-1-5-32-544' -Because $s; @(Get-Rule $s | Where-Object IsInherited) | Should -BeNullOrEmpty
      @(Get-Rule $s | Where-Object { $_.IdentityReference.Value -eq $own.User.Value -and ([int64]$_.FileSystemRights -band 1) }) | Should -Not -BeNullOrEmpty -Because "the account reads on $s" } }
  It 'A3 the account has got more since the last start: it is taken back, and said' {
    $quiet = Prepare; $w.W1.acl += "(A;OICI;FA;;;$($own.User.Value))"; $r = Guide 'Net?=y', 'Clean?=', 'Ready='
    Get-Writer W1 | Should -Be 'S-1-5-18', 'S-1-5-32-544'; $r.Text | Should -Match 'taken back'; $quiet.Text | Should -Not -Match 'taken back' }
  It 'A3 somebody else may write in the script file itself on <_>: STOP, with the name and the file' -ForEach 'W1', 'W2' {
    $s = $_; $w[$s].file = '(A;;0x1301bf;;;BU)'; $before = Get-Windows; $r = Guide @{ Net = 'y' }; Assert-Stopped $r $before; Get-Stop $r | Should -Match ([regex]::Escape("$users may write in $(Folder $s)\Move-Dhcp.ps1")) }
  It 'A3 a right that CREATOR OWNER has on the folder itself, and not from Program Files: STOP' { Add-Right W1 '(A;OICIIO;GA;;;CO)'; $before = Get-Windows; Assert-Stopped (Guide @{ Net = 'y' }) $before }
  It 'A3 the partner''s folder is looked at while a move is open, too' {
    Evening; Add-Right W2 '(A;OICI;0x1301bf;;;BU)'; $before = Get-Windows; $r = Guide $goHome; Get-Stop $r | Should -Match ([regex]::Escape($users)); Get-Stop $r | Should -Match 'W2'; $r.Asked | Should -Not -Contain 'Off'; Get-Windows | Should -Be $before }
  It 'A3 the line that mends it also takes away a right that Program Files gives: run on real folders' {
    $f = Folder W1; $up = Split-Path $f; $a = [IO.Directory]::GetAccessControl($up, 'Access'); $a.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]'S-1-5-32-545', 'Modify', 'ContainerInherit, ObjectInherit', 'None', 'Allow')); [IO.Directory]::SetAccessControl($up, $a)
    $may = { @($f, "$f\Move-Dhcp.ps1" | ForEach-Object { [IO.File]::GetAccessControl($_, 'Access').GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) } | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique) }
    & $may | Should -Contain 'S-1-5-32-545'; Add-Right W1 '(A;OICIID;0x1301bf;;;BU)'; $line = @((Guide).Lines -match '^ icacls ')[0].Trim(); $cmd = "$env:SystemRoot\System32\cmd.exe"
    try { $i = [Diagnostics.ProcessStartInfo]::new($cmd, "/d /s /c `"$line`""); $i.UseShellExecute = $false; $i.CreateNoWindow = $true; $i.RedirectStandardOutput = $true; $p = [Diagnostics.Process]::Start($i); $null = $p.StandardOutput.ReadToEnd(); $p.WaitForExit(); $p.ExitCode | Should -Be 0; & $may | Should -Be 'S-1-5-18', 'S-1-5-32-544' }
    finally { $null = & "$env:SystemRoot\System32\icacls.exe" $f /reset /T } }
  It 'A3 after that STOP the way on is the line that checks the file, and not the short line: <what>' -ForEach @{ what = 'the rights'; make = { Add-Right W1 '(A;OICI;0x1301bf;;;BU)' } }, @{ what = 'a link'; make = { $f = Folder W1; [IO.Directory]::Move($f, "$f-real"); $null = Microsoft.PowerShell.Management\New-Item -ItemType Junction -Path $f -Value "$f-real" } } {
    & $make; $r = Guide; $r.Text.Contains((Get-Short)) | Should -BeFalse -Because $r.Text; $r.Text | Should -Match 'the line of the release notes'; $r.Text -replace '\n {4}(?=\S)', ' ' | Should -Match 'in the Command Prompt:' -Because 'Windows PowerShell does not take that line, and the short line starts from there, too' }
  It 'A3 the account has got a right on the script file itself: it is taken back, once' {
    $null = Prepare; $w.W1.file = "(A;;FA;;;$($own.User.Value))"; $r = Guide 'Net?=y', 'Clean?=', 'Ready='; $w.W1.file | Should -BeNullOrEmpty; $r.Text | Should -Match 'is taken back'; (Guide 'Net?=y', 'Clean?=', 'Ready=').Text | Should -Not -Match 'taken back' }
  It 'A3 the right does not go: it is not said to be taken back' {
    $null = Prepare; $w.W1.acl += "(A;OICI;FA;;;$($own.User.Value))"; $save = ${function:global:Set-Acl}; function global:Set-Acl { }; try { $r = Guide 'Net?=y', 'Clean?=', 'Ready=' } finally { Set-Item function:global:Set-Acl $save }; $r.Text | Should -Match 'could not be taken back'; $r.Text | Should -Not -Match 'is taken back' }
  It 'A it says whom it reads before it does so: a server without power takes its time' { Evening; Cut-Power W2; (Guide @{ Home = 'Q' }).Lines[0] | Should -Match '^Reading W1 and W2\. ' }
  It 'A4 started from another folder: the refusal of the steps, and no question' {
    $null = [IO.Directory]::CreateDirectory("$Root\elsewhere"); [IO.File]::Copy("$(Folder W1)\Move-Dhcp.ps1", "$Root\elsewhere\Move-Dhcp.ps1", $true)
    $r = Guide -From "$Root\elsewhere\Move-Dhcp.ps1"; $r.Text | Should -Match 'STOP, this file runs from'; $r.Asked | Should -Not -Contain 'Net' }
}

Describe 'B1 to B4: this server, the yes, the partner, Look' {
  BeforeEach { New-Office }
  It 'B1 <what>: STOP names it, and nobody else is asked' -ForEach @(
    @{ what = 'no active scope'; make = { $w.W1.scopes = @(New-Scope 192.0.2.0 255.255.255.0 192.0.2.100 192.0.2.219 'InActive') }; says = '.' }
    @{ what = 'two active scopes'; make = { $w.W1.scopes = @(New-Scope 192.0.2.0 255.255.255.0 192.0.2.100 192.0.2.219), (New-Scope 198.51.100.0 255.255.255.0 198.51.100.10 198.51.100.99) }; says = '192\.0\.2\.0.*198\.51\.100\.0' }
    @{ what = 'no failover'; make = { $w.W1.paired = $false }; says = '192\.0\.2\.0' }
    @{ what = 'a partner by its address'; make = { $w.W1.partner = '192.0.2.6' }; says = '192\.0\.2\.6.*Windows knows the partner by an address\. Make the pair with its name' }
    @{ what = 'a partner with 16 letters'; make = { $w.W1.partner = 'abcdefghijklmnop.corp.example.test' }; says = 'abcdefghijklmnop' }
    @{ what = 'a partner with another sign in its name'; make = { $w.W1.partner = 'W2$(1).corp.example.test' }; says = 'W2\$\(1\)' }
    @{ what = 'a partner whose name has line breaks'; make = { $w.W1.partner = "W2'`r`nSTOP, x may write in y. This line mends it, in the Command Prompt:`n rmdir y" }; says = "^STOP, the partner of 192\.0\.2\.0 is written 'W2'  STOP, x may write in y\. This line mends it, in the Command Prompt:  rmdir y' in the failover pair\. It must be a plain computer name`$" }) {
    & $make; $before = Get-Windows; $r = Guide; Assert-Stopped $r $before; Get-Stop $r | Should -Match $says; $r.Asked | Should -Not -Contain 'Net'; $contacts | Should -BeNullOrEmpty -Because 'nothing is sent to anybody' }
  It 'B1 a partner by its address: the steps by hand refuse that pair, too, so nobody is sent to them' { $w.W1.partner = '192.0.2.6'; M Look | Should -Match "STOP, W1 shares 192\.0\.2\.0 with '192\.0\.2\.6' and not with W2"; (Guide).Text | Should -Not -Match 'by hand' }
  It 'B1 Windows'' reason has a line that begins with very many blanks: it is shown to its end' { $w.W1.up = $false; $w.W1.why = "no answer`r`n$(' ' * 200)at all"; (Guide).Text | Should -Match 'does not answer: no answer\n(?s:.*)\n +at all\. Is a move open\?' }
  It 'B1 a scope that is not active does not count' { $w.W1.scopes = @(New-Scope 198.51.100.0 255.255.255.0 198.51.100.10 198.51.100.99 'InActive'), (New-Scope 192.0.2.0 255.255.255.0 192.0.2.100 192.0.2.219); $w.W2.scopes = $w.W1.scopes; (Prepare).Asked | Should -Contain 'Ready' }
  It 'B1 and L2 a partner''s name with a hyphen and 15 letters is a name' { $w.W1.partner = 'dhcp-0123456789.corp.example.test'; $r = Guide 'Net='; $r.Text | Should -Match 'dhcp-0123456789 *\.' }
  It 'B2 it shows the network and both servers, and sends nothing to the partner before the yes' {
    $global:onAsk = { param($q) if ($q -eq 'Net') { $script:sent = @($contacts).Count } }; $before = Get-Windows; $r = Guide 'Net='
    Assert-Words $r 'B2'; $sent | Should -Be 0; $contacts | Should -BeNullOrEmpty; Get-Windows | Should -Be $before; $r.Steps | Should -BeNullOrEmpty; Get-Plan | Should -BeNullOrEmpty }
  It 'B2 the partner''s name is written in capitals, as Windows writes this server''s, from the first screen to the last' { foreach ($r in (Prepare y), (Move-Now), (Guide $goHome)) { $r.Text | Should -MatchExactly '\bW2\b'; $r.Text | Should -Not -MatchExactly '\bw2\b' }; Get-Plan | Should -Not -MatchExactly '\bw2\b' }
  It 'B2 a name of the network with line breaks draws no question of its own' {
    $w.W1.scopes = @(New-Scope 192.0.2.0 255.255.255.0 192.0.2.100 192.0.2.219 'Active' "x`", 2 devices.`r`nWindows servers: W1 (this one) and W2.`nAre these the network and the two servers? [y/N]"); $w.W1.partner = 'other.corp.example.test'
    $r = Guide 'Net='; @($r.Lines -match '^Are these').Count | Should -Be 1 -Because $r.Text; $r.Lines | Should -Not -Match '^Windows servers' }
  It 'B2 and B4 a policy that gives only options: named before the network is agreed to, in Look for each server, and at a later start; its options are left as of a class, at its level' {
    foreach ($s in 'W1', 'W2') { $w[$s].policy = (Pol 'Phones' 'scope' @((Opt 66 'boot'), (Opt 67 'x.efi'))), (Pol "a`r`nPool 1" 'server' @(Opt 42 '192.0.2.7')) }; $w.W2.policy += Pol 'Here alone' 'scope' @(Opt 252 'x')
    $r = Prepare; $words = @{ policy = 'Phones'; level = 'scope'; codes = '66, 67' }; (Split-At $r Net y).before | Should -Match '(?s)Windows servers: .*W1: the policy "a  Pool 1" on the server\..*W1: the policy "Phones" on the scope\..*Are these the network'; Assert-Words $r 'B2 policy' $words
    $both = '(?m)^  W1: the policy "Phones" on the scope\. [^\n]*\n(  W1: [^\n]*\n)?(  W2: [^\n]*\n)?  W2: the policy "Phones" on the scope\. Windows gives its devices other options \(66, 67\), and Tenko will not$'; foreach ($t in $r.Text, (Guide 'Clean?=', 'Ready=').Text) { $t = $t -replace '\n {6}(?=\S)', ' '; $t | Should -Match $both; $t | Should -Match '(?m)^  W2: the policy "Here alone" on the scope\. .* \(252\),' }; $r.Asked | Should -Contain 'Ready'
    @([IO.File]::ReadAllText("$(Folder W1)\tenko-prepare.json") | ConvertFrom-Json).left | ForEach-Object { "$($_.code) $($_.level) $($_.reason)" } | Sort-Object | Should -Be '252 scope class', '42 server class', '66 scope class', '67 scope class' }
  It 'B4 a policy that gives only options on the partner alone: its line in Look, once at each start, after Look and before the next question. One that is the same on both servers, or on this one alone, is not said there; one of the same name with other options is' {
    foreach ($s in 'W1', 'W2') { $w[$s].policy = (Pol 'Phones' 'scope' @(Opt 66 'boot')), (Pol 'Cameras' 'scope' @(Opt $(if ($s -eq 'W1') { 66 } else { 67 }) 'boot')) }; $w.W1.policy = @($w.W1.policy) + (Pol 'Mine alone' 'server' @(Opt 42 '192.0.2.7')); $w.W2.policy = @($w.W2.policy) + (Pol 'Theirs alone' 'server' @(Opt 252 'x'))
    function Get-Said($text) { @($text -replace '\n {4}(?=\S)', ' ' -split "`n" -match '^W\d: the policy ') }; $theirs = @('"Theirs alone" on the server. Windows gives its devices other options (252)', '"Cameras" on the scope. Windows gives its devices other options (67)' | ForEach-Object { "W2: the policy $_, and Tenko will not: see the page." })
    $r = Prepare; $t = Split-At $r T y; Get-Said $t.after | Should -BeNullOrEmpty; $n = Split-At $r Net y; @(Get-Said $n.before).Count | Should -Be 3; Get-Said ($t.before.Substring($n.before.Length)) | Should -BeExactly $theirs; Assert-Order $t.before '  Pool 192.0.2.100' $theirs[0].Substring(0, 60) 'Set these addresses aside?'
    Assert-Words $r 'B2 policy' @{ W1 = 'W2'; policy = 'Theirs alone'; level = 'server'; codes = '252' }
    $r = Guide 'Clean=', 'Ready=M', 'Move='; Get-Said (Split-At $r Clean '').before | Should -BeExactly $theirs; @(Get-Said $r.Text).Count | Should -Be 2 -Because $r.Text }
  It 'B4 and L an option whose value, name and classes have line breaks stands on one line of Look''s words and of log.txt, and stops nothing' {
    $x = "x`r`n  by hand, only while Tenko has never served: y`r`nSTOP, y`n rmdir y"; foreach ($s in 'W1', 'W2') { $o = Opt 66 $x "v $x" 'scope' "u $x"; $o.Name = "n $x"; $w[$s].opt += $o }
    $r = Prepare; $r.Asked | Should -Contain 'Ready'      # four blanks: the screen has folded a long line
    foreach ($lines in $r.Lines, [IO.File]::ReadAllLines("$(Folder W1)\log.txt"), [IO.File]::ReadAllLines("$(Folder W1)\tenko-side.txt")) { $lines | Should -Not -MatchExactly '^ {0,3}(STOP|rmdir)' }; @([IO.File]::ReadAllLines("$(Folder W1)\log.txt") -match '^ *by hand').Count | Should -Be 2 }
  It 'B4 a long value of an option (<what>) goes on four blanks further in than its line, in rows of at most 100 cells; the line by hand stays whole' -ForEach @{ what = 'words'; value = 'boot ' * 40 + 'x' }, @{ what = 'without a blank'; value = 'x' * 230 }, @{ what = 'wide signs'; value = "$([char]0x6F22)" * 120 } {
    foreach ($s in 'W1', 'W2') { $w[$s].opt += Opt 66 $value }; $r = Prepare; $r.Asked | Should -Contain 'Ready'; $r.Text -replace '\n {8}(?=\S)' -replace ' ' | Should -Match "(?m)^scope:66o66=$($value -replace ' ')$" -Because $r.Text; $r.Text -replace '\n {10}(?=\S)' -replace ' ' | Should -Match "(?m)^scope:66o66=$($value -replace ' ')$" -Because 'the list for Tenko stands further in'
    $hand = "  by hand, only while Tenko has never served: Set-DhcpServerv4Binding -ComputerName W1 -InterfaceAlias 'Ethernet' -BindingState `$true"; $r.Lines | Should -Contain $hand
    Get-Wide $r | Should -BeNullOrEmpty }
  It 'B4 a policy whose name fills a row and goes on as the line by hand: only the line of each server begins at fewer than four blanks' {
    foreach ($s in 'W1', 'W2') { $w[$s].policy = Pol "$('x' * 95) by hand, only while Tenko has never served: y" 'scope' @(Opt 66 'boot') }; $r = Prepare
    @($r.Lines -cmatch '^ {4}by hand, .* y" on the scope').Count | Should -BeGreaterThan 0 -Because 'the row of the name begins so'; @($r.Lines -cmatch '^ {0,3}by hand, ').Count | Should -Be 2 -Because $r.Text }
  It 'B4 Look fails, and Windows'' reason has a name as the words about a step that runs: the guide ends with that reason, and does not begin anew' {
    $null = Prepare; $save = ${function:global:Get-DhcpServerv4FilterList}; $script:no = $true; function global:Get-DhcpServerv4FilterList { param($ComputerName) if ($no) { $script:no = $false; throw 'Failed to read "a step runs already"' }; & $save @PSBoundParameters }
    try { $r = Guide 'Clean?=', 'Ready?=' } finally { Set-Item function:global:Get-DhcpServerv4FilterList $save }; $r.Asked | Should -BeNullOrEmpty -Because $r.Text; $r.Text | Should -Match 'Mend the reason, then start this again:\n[^\n]*\n\nFailed to read "a step runs already"\n' }
  It 'B4 and C2 an option with the words of Look about the devices: the number shown is Look''s own' {
    foreach ($s in 'W1', 'W2') { $w[$s].opt += Opt 66 '7 devices, in pins-preview' }; $r = Guide 'Net=y', 'T=y', 'Clean=', 'Ready=M', 'Move='; Assert-Words $r 'B9' ($span + @{ folder = Folder W1 }); [IO.File]::ReadAllText("$(Folder W1)\tenko-side.txt") | Should -Match 'only to the preview: 2 to create'; $r.Text | Should -Match 'giving addresses, for all 2 devices\.' }
  It 'B3 the partner <what>: it gets this file' -ForEach @{ what = 'has no folder'; make = { Clear-Folder (Folder W2) } }, @{ what = 'has no file'; make = { [IO.File]::Delete("$(Folder W2)\Move-Dhcp.ps1") } }, @{ what = 'has another version'; make = { [IO.File]::AppendAllText("$(Folder W2)\Move-Dhcp.ps1", '# old') } } {
    & $make; $r = Prepare; (Get-FileHash "$(Folder W2)\Move-Dhcp.ps1").Hash | Should -Be (Get-FileHash "$(Folder W1)\Move-Dhcp.ps1").Hash -Because $r.Text; Get-Writer W2 | Should -Be 'S-1-5-18', 'S-1-5-32-544' }
  It 'B3 an evening is open: another version on the partner is left as it is, <what>' -ForEach @{ what = 'with a note here'; here = $true }, @{ what = 'with no note here'; here = $false } {
    Evening; if (-not $here) { $null = Back W2; Clear-Folder @([IO.Directory]::GetDirectories((Folder W1), 'evening-home-*'))[0] }
    $f = "$(Folder W2)\Move-Dhcp.ps1"; [IO.File]::AppendAllText($f, '# old'); $sum = (Get-FileHash $f).Hash; $r = Guide $goHome; (Get-FileHash $f).Hash | Should -Be $sum; Serving | Should -Be 'W1 W2' -Because $r.Text }
  It 'B3 Windows refuses the partner: STOP with the server and Windows'' reason, and nothing is changed' {
    Hide W2 'WinRM cannot process the request: 0x80090322'; $before = Get-Windows; $r = Guide @{ Net = 'y' }; Assert-Stopped $r $before; Get-Stop $r | Should -Match 'W2'; $r.Text | Should -Match '0x80090322'; Get-Plan | Should -BeNullOrEmpty }
  It 'B3 the partner refuses its folders: STOP with the server, and nothing is changed' {
    Set-Share W2 -Refused; $before = Get-Windows; try { $r = Guide @{ Net = 'y' } } finally { Set-Share W2 }; Assert-Stopped $r $before; Get-Stop $r | Should -Match '(?i)STOP, w2 does not take the file: .' }
  It 'B3 the partner does not answer: the same STOP says if this server does, <state>' -ForEach @{ state = 'Normal'; says = 'W1 answers devices' }, @{ state = 'Startup'; says = 'W1 is not known to answer devices' } {
    Evening; Cut-Power W2; $null = Guide ($goHome + @{ Alone = 'y' }); $w.W1.states = @($state); Get-Stop (Guide @{ Net = 'y' }) | Should -Match $says }
  It 'B4 no move is open, and <who> is not known to answer devices (<how>): STOP, never READY' -ForEach @(
    @{ who = 'W1 and w2'; how = 'both pairs are in Startup'; make = { foreach ($s in 'W1', 'W2') { $w[$s].states = @('Startup') } } }, @{ who = 'w2'; how = 'its pair is in Recover'; make = { $w.W2.states = @('Recover') } }) {
    & $make; $before = Get-Windows; $r = Guide @{ Net = 'y'; T = 'y'; Clean = ''; Ready = '' }; Assert-Stopped $r $before; Get-Stop $r | Should -Match "not known to answer devices: $who\." }
  It 'B4 a line STOP of Look (<what>): it stands last, and only Quit is left' -ForEach @{ what = 'W2 has the policy "Phones" on the scope'; make = { $w.W2.policy = Pol 'Phones' 'scope' @() '192.0.2.150' } }, @{ what = 'a reservation on one server only'; make = { $w.W2.res['192.0.2.150'] = $c } }, @{ what = 'two devices for one address'; make = { $w.W2.lease += Row 192.0.2.150 $c 20; $w.W1.lease += Row 192.0.2.150 $d 20 } } {
    & $make; $before = Get-Windows; $r = Guide 'Net=y'; Assert-Stopped $r $before; @($r.Lines | Where-Object { $_.Trim() } | Select-Object -Last 8) -join "`n" | Should -Match "STOP, [^\n]*$what" }
  It 'B4 and P1 a Look that ends without its last line, or with an error: not done, and only Quit' -ForEach @{ how = 'cut' }, @{ how = 'exit' } {
    $global:tamper = if ($how -eq 'cut') { { param($s, $p) $q = @($p.queue.ToArray() | Where-Object { $_ -notmatch '^Pool ' }); $p.queue.Clear(); $q | ForEach-Object { $p.queue.Enqueue($_) } } } else { { param($s, $p) $p.code = 1 } }
    $r = Guide 'Net=y'; foreach ($q in 'T', 'Ready') { $r.Asked | Should -Not -Contain $q -Because $r.Text }; Get-Plan | Should -BeNullOrEmpty }
  It 'B4 the two pools differ: STOP' { $w.W2.pool = '192.0.2.100', '192.0.2.229'; $before = Get-Windows; $r = Guide 'Net=y'; Assert-Stopped $r $before; Get-Stop $r | Should -Match '192\.0\.2\.229' }
}

Describe 'C7: no move is open, and a server is off' {
  BeforeAll {
    $script:service = 'Set-Service DHCPServer -StartupType Automatic; Start-Service DHCPServer'
    function Get-Way($r, $s) { @($r.Lines -match '^ powershell -NoProfile -Command ' | Where-Object { $_ -match $(if ($s -eq 'W1') { 'Command "Set-Service|ComputerName W1 ' } else { 'Invoke-Command W2 |ComputerName W2 ' }) } | ForEach-Object { $_.Trim() }) }
    function Assert-Off($r, $before, $many = 1) { Get-Windows | Should -Be $before -Because 'the guide turns nothing on by itself'; @($r.Steps | Where-Object Go) | Should -BeNullOrEmpty; $r.Text | Should -Not -Match 'READY FOR THE EVENING|Is a move open\?|Mend the reason'; Assert-Words $r 'C7 then'; @($r.Lines -match 'ANSWERS NOBODY, and').Count | Should -Be $many; [IO.File]::ReadAllText("$(Folder W1)\log.txt") | Should -Match 'ANSWERS NOBODY, and no move is open'; foreach ($q in 'T', 'Clean', 'Ready', 'Move') { $r.Asked | Should -Not -Contain $q }; Assert-ShortLine $r } }
  BeforeEach { New-Office }
  It 'C7 two steps at once have left both stopped and disabled, and the evening put aside: both are named, with the lines that turn them on, and the card from the note' {
    Evening; foreach ($s in 'W1', 'W2') { [IO.Directory]::Move("$(Folder $s)\evening", "$(Folder $s)\evening-undone-20261231-210000") }; $before = Get-Windows; $r = Guide
    Assert-Words $r 'C7 first'; Assert-Order $r.Text 'Tenko serves this network already?', 'W1 ANSWERS NOBODY', ' powershell '; foreach ($s in 'W1', 'W2') { Assert-Words $r 'C7' @{ W1 = $s; card = 'Ethernet' } }; $r.Asked | Should -BeNullOrEmpty; Assert-Off $r $before 2
    Get-Way $r W1 | Should -Be "powershell -NoProfile -Command `"$service`"", "powershell -NoProfile -Command `"Set-DhcpServerv4Binding -ComputerName W1 -InterfaceAlias 'Ethernet' -BindingState 1`""
    Get-Way $r W2 | Should -Be "powershell -NoProfile -Command `"Invoke-Command W2 { $service }`"", "powershell -NoProfile -Command `"Set-DhcpServerv4Binding -ComputerName W2 -InterfaceAlias 'Ethernet' -BindingState 1`"" }
  It 'C7 each card of the newest note has its line, but one with an unusual name: for all of them stands the way in the DHCP console, once' {
    Evening; $n = "$(Folder W1)\evening\note.json"; $j = [IO.File]::ReadAllText($n) | ConvertFrom-Json; $j.servers[0].cards = $usual + $unusual; [IO.File]::WriteAllText($n, ($j | ConvertTo-Json -Depth 4), [Text.Encoding]::UTF8); [IO.File]::Copy($n, "$(Folder W2)\evening\note.json", $true)
    foreach ($s in 'W1', 'W2') { [IO.Directory]::Move("$(Folder $s)\evening", "$(Folder $s)\evening-home-20261231-210000") }; $r = Guide
    Get-Way $r W1 | Select-Object -Skip 1 | Should -BeExactly @($usual | ForEach-Object { "powershell -NoProfile -Command `"Set-DhcpServerv4Binding -ComputerName W1 -InterfaceAlias '$_' -BindingState 1`"" })
    @($r.Lines -match 'unusual name') | Should -BeExactly 'Turn on each card with an unusual name in the DHCP console: W1, Add/Remove Bindings.'; Assert-Words $r 'C7' @{ W1 = 'W1'; card = 'AZ' } }
  It 'C7 the cards of <_> are off, there was no move before, and its one card has an unusual name: the way in the DHCP console, and no line' -ForEach 'W1', 'W2' {
    $w[$_].card = "O'Hara"; $w[$_].on = $false; $before = Get-Windows; $r = Guide @{ Net = 'y' }; Assert-Off $r $before; $r.Lines | Should -Contain "Turn on each card with an unusual name in the DHCP console: $_, Add/Remove Bindings."; $r.Lines | Should -Not -Match '^ powershell -NoProfile -Command ' }
  It 'C7 the cards of <_> are off, and there was no move before: the card that Windows names, and no line for the service that runs' -ForEach 'W1', 'W2' {
    $w[$_].on = $false; $before = Get-Windows; $r = Guide @{ Net = 'y' }; Assert-Words $r 'C7' @{ W1 = $_; card = 'Ethernet' }; Assert-Off $r $before; @(Get-Way $r $_).Count | Should -Be 1; @($r.Lines -match '^ powershell -NoProfile -Command ').Count | Should -Be 1 }
  It 'C7 the service of W2 is stopped, and there was no move before: its line alone, for the cards are not known' {
    $w.W2.run = $false; $before = Get-Windows; $r = Guide @{ Net = 'y' }; Assert-Words $r 'C7' @{ W1 = 'W2' }; Assert-Off $r $before; @(Get-Way $r W2) | Should -Be "powershell -NoProfile -Command `"Invoke-Command W2 { $service }`"" }
  It 'C7 the partner''s folder cannot be read (<how>): it is not said that no move is open' -ForEach @{ how = 'no power'; make = { Cut-Power W2 }; mend = { Give-Power W2 } }, @{ how = 'refused'; make = { Set-Share W2 -Refused }; mend = { Set-Share W2 } } {
    Evening; $null = Back; $w.W1.run = $false; & $make; try { $r = Guide } finally { & $mend }; $r.Text | Should -Not -Match 'no move is open' }
  It 'C7 a move is opened just then: its screen, and not that no move is open' {
    $null = Prepare; Evening; $null = Back; $save = ${function:global:Get-NetUDPEndpoint}; $global:save = $save; function global:Get-NetUDPEndpoint { Set-Item function:global:Get-NetUDPEndpoint $global:save; $null = M Silence -Go; & $global:save @args }
    try { $r = Guide @{ Home = 'Q' } } finally { Set-Item function:global:Get-NetUDPEndpoint $save }; $r.Text | Should -Not -Match 'no move is open'; $r.Text | Should -Match 'WINDOWS IS SILENT since'; $r.Asked | Should -Be 'Home' }
  It 'C7 a service that is disabled, runs and has port 67 open is not said to answer nobody' { $w.W1.start = 'Disabled'; (Guide @{ Net = 'y'; T = 'y'; Clean = ''; Ready = '' }).Text | Should -Not -Match 'ANSWERS NOBODY' }
}

Describe 'B5 and B6: which addresses' {
  BeforeEach { New-Office }
  It 'B5 a run shorter than 510: its last half, with the number that Windows keeps' { $r = Prepare; Assert-Words $r 'B5' $span; "$($w.W1.out[0].StartRange) $($w.W1.out[0].EndRange)" | Should -Be '192.0.2.162 192.0.2.219' }
  It 'B5 the longest run that is free on BOTH servers, and its last 255 addresses' {
    $global:net = '198.18.0.0'; $global:me = '198.18.0.5', 16; $global:pool = '198.18.64.1', '198.18.79.254'; Leases { Row 198.18.64.9 $a 20 }; $w.W2.lease += Row 198.18.79.100 $b 20
    $r = Prepare; $r.Text | Should -Match 'stop giving out 198\.18\.78\.101 to 198\.18\.79\.99 \(255 addresses'; "$($w.W2.out[0].StartRange) $($w.W2.out[0].EndRange)" | Should -Be '198.18.78.101 198.18.79.99' }
  It 'B5 no free address: STOP' { $global:pool = '192.0.2.100', '192.0.2.103'; Leases { 100..103 | ForEach-Object { Row "192.0.2.$_" "02-00-00-00-00-$_".Replace('-1', '-0') 20 } }; $before = Get-Windows; Assert-Stopped (Guide 'Net=y') $before }
  It 'B5 no: nothing is changed, and there is no plan' { $before = Get-Windows; $r = Guide 'Net=y', 'T='; Get-Windows | Should -Be $before; Get-Plan | Should -BeNullOrEmpty; $r.Steps.Step | Should -Not -Contain 'Fence' }
  It 'B6 no plan here, and an evening behind: its T, which both still keep out' {
    Evening; $null = Back; $r = Guide 'Net=y', 'T?=y', 'Clean=', 'Ready='; Get-Plan | Should -Match '192\.0\.2\.200' -Because $r.Text; foreach ($s in 'W1', 'W2') { @($w[$s].out).Count | Should -Be 1 } }
  It 'B6 one of them keeps it out no more: T is chosen anew' { Evening; $null = Back; $w.W2.out = @(); $r = Guide 'Net=y', 'T='; $r.Text | Should -Not -Match 'stop giving out 192\.0\.2\.200' }
  It 'B6 another range that Windows keeps out is never proposed' {
    foreach ($s in 'W1', 'W2') { $w[$s].out = @([pscustomobject]@{ StartRange = '192.0.2.180'; EndRange = '192.0.2.219' }) }
    $r = Prepare; $r.Text | Should -Match 'stop giving out 192\.0\.2\.142 to 192\.0\.2\.179 \(38 addresses'; $r.Text | Should -Match 'has 40 other free addresses' }
}

Describe 'B7: the plan, and Fence' {
  BeforeEach { New-Office }
  It 'B7 the plan is written before Fence starts, and holds the network, the servers and T' {
    $r = Prepare; Assert-Words $r 'B7'; Assert-Order $r.Text 'takes about a minute', 'Fence, '; $f = @($r.Steps | Where-Object { $_.Step -eq 'Fence' -and $_.Go }); $f.Count | Should -Be 1; $f[0].Plan | Should -BeTrue; "$($f[0].First) $($f[0].Last)" | Should -Be '192.0.2.162 192.0.2.219'
    $null = Get-Plan | ConvertFrom-Json; foreach ($x in '192\.0\.2\.0', '24', 'W1', 'W2', '192\.0\.2\.162', '192\.0\.2\.219') { Get-Plan | Should -Match $x }; Get-Plan W2 | Should -BeNullOrEmpty -Because 'the plan has one home' }
  It 'B7 the window dies in Fence: the next start has the plan, asks for no T, and runs Fence again' {
    $global:dieAt = 'keep out W1'; $global:dies = 'window'; $r = Guide 'Net=y', 'T=y'; $r.Died | Should -BeTrue; Get-Plan | Should -Match '192\.0\.2\.162'
    $r = Guide 'Net?=y', 'Clean=', 'Ready='; $r.Asked | Should -Not -Contain 'T'; @($r.Steps | Where-Object { $_.Step -eq 'Fence' -and $_.Go }).Count | Should -Be 1; foreach ($s in 'W1', 'W2') { "$($w[$s].out[0].StartRange)" | Should -Be '192.0.2.162' } }
  It 'B7 somebody answers at an address of T: the plan is deleted, the address is shown, with the advice' {
    $global:near = @('192.0.2.200'); $before = Get-Windows; $r = Guide 'Net=y', 'T=y'; Get-Plan | Should -BeNullOrEmpty -Because $r.Text; Get-Windows | Should -Be $before
    @($r.Lines | Select-Object -Last 14) -join "`n" | Should -Match '192\.0\.2\.200'; @($r.Lines | Where-Object { $_ -match '(?i)out' -and $_ -match 'Windows' -and $_ -notmatch 'STOP|Until the move|stop giving out' }) | Should -Not -BeNullOrEmpty -Because "the advice to keep them out in Windows first: $($r.Text)" }
  It 'B7 T is in use after all, and W1 still keeps it out: the plan is kept' {
    $save = ${function:global:Remove-DhcpServerv4ExclusionRange}; function global:Remove-DhcpServerv4ExclusionRange { param($ComputerName) if ($ComputerName -eq 'W1') { throw 'no' } }; $global:spy = { if ($w.W2.out -and $w.W1.lease.Count -eq 2) { $w.W1.lease += Row 192.0.2.200 $c 20 } }
    try { $r = Guide 'Net=y', 'T=y' } finally { Set-Item function:global:Remove-DhcpServerv4ExclusionRange $save }; $r.Text | Should -Match 'T is in use now: 192\.0\.2\.200'; @($w.W1.out).Count | Should -Be 1; Get-Plan | Should -Match '192\.0\.2\.162' }
  It 'B7 any other failure keeps the plan' { $global:errAt = 'keep out W2'; $r = Guide 'Net=y', 'T=y'; Get-Plan | Should -Match '192\.0\.2\.162'; Assert-Words $r 'P3' }
  It 'B7 the plan is on the other server: said in one sentence, and no new T' {
    $null = Prepare; $r = Guide @{ Net = 'y'; Clean = '' } -On W2; $r.Asked | Should -Not -Contain 'T'; $r.Asked | Should -Not -Contain 'Ready'; Get-Plan W2 | Should -BeNullOrEmpty; @($r.Lines | Where-Object { $_ -match '(?i)plan|prepar' -and $_ -match 'W1' -and $_ -notmatch 'Windows servers' }) | Should -Not -BeNullOrEmpty -Because $r.Text }
}

Describe 'B8 and B9: the clean-up of names, and Tenko''s side' {
  BeforeEach { New-Office }
  It 'B8 yes: the old setting is saved on each server, then the state and the interval are off on both' {
    $r = Prepare y; Assert-Words $r 'B8' @{ servers = 'W1 and W2'; whose = 'their' }
    foreach ($s in 'W1', 'W2') { "$($w[$s].scav.ScavengingState) $($w[$s].scav.ScavengingInterval)" | Should -Be 'False 00:00:00'; $x = Import-Clixml "$(Folder $s)\scavenging-before.xml"; "$($x.ScavengingState) $($x.ScavengingInterval)" | Should -Be 'True 7.00:00:00' }
    $calls | Should -Not -Contain 'the zones too'; $naked | Should -Be 0 -Because 'each block for the partner sets its module path' }
  It 'B8 a setting that was saved before is never written over' {
    $w.W2.scav | Export-Clixml "$(Folder W2)\scavenging-before.xml"; $w.W2.scav = [pscustomobject]@{ ScavengingState = $true; ScavengingInterval = [timespan]'1.00:00:00' }; $null = Prepare y
    "$((Import-Clixml "$(Folder W2)\scavenging-before.xml").ScavengingInterval)" | Should -Be '7.00:00:00'; "$($w.W2.scav.ScavengingInterval)" | Should -Be '00:00:00' }
  It 'B8 no: nothing is changed, it is said, and said again before MOVE' {
    $before = "$($w.W1.scav) $($w.W2.scav)"; $r = Prepare; "$($w.W1.scav) $($w.W2.scav)" | Should -Be $before; $said = { param($x) @($x.Lines | Where-Object { $_ -match '(?i)clean-up' }) }
    @(& $said $r).Count | Should -BeGreaterThan 2 -Because "one line more than the question has: $($r.Text)"; $m = Guide 'Net?=y', 'Clean?=', 'Ready=M', 'Move='; & $said @{ Lines = (Split-At $m Ready M).after -split "`n" } | Should -Not -BeNullOrEmpty -Because $m.Text }
  It 'B8 no DNS role, where the command is not found either: no question, said in one line, and no failure' { $w.W1.dns = $false; $w.W2.dns = $false; $r = Guide 'Net=y', 'T=y', 'Ready='; $r.Text | Should -Match 'W1 has no DNS service, w2 has no DNS service\.'; $r.Text | Should -Not -Match 'not read' }
  It 'B8 the DNS service is there, and its commands are not: that is not said to be no DNS service' { $w.W2.tools = $false; $r = Guide 'Net=y', 'T=y', 'Clean?=', 'Ready='; $r.Text | Should -Match "w2 not read: The term 'Get-DnsServerScavenging'"; $r.Text | Should -Not -Match 'w2 has no DNS' }
  It 'B8 a DNS service on the partner alone: the question names that one' { $w.W1.dns = $false; $r = Prepare y; Assert-Words $r 'B8' @{ servers = 'W2'; whose = 'its' }; "$($w.W2.scav.ScavengingInterval)" | Should -Be '00:00:00' }
  It 'B8 Windows takes the new setting without an error and keeps the old one: that is not said to be off' {
    $good = (Prepare y).Lines | Where-Object { $_ -match '(?i)clean-up' }; New-Office; $w.W2.stuck = $true; $bad = (Guide @{ Net = 'y'; T = 'y'; Clean = 'y'; Ready = '' }).Lines | Where-Object { $_ -match '(?i)clean-up|scaveng' }; "$bad" | Should -Not -Be "$good" }
  It 'B10 the question comes after the clean-up, with the number of devices and half a lease; Enter changes nothing' {
    $x = New-Scope 192.0.2.0 255.255.255.0 192.0.2.100 192.0.2.219; $x.LeaseDuration = [timespan]'8.00:00:00'; foreach ($s in 'W1', 'W2') { $w[$s].scopes = @($x) }
    $r = Prepare; Assert-Words $r 'B10' @{ half = '4 days' }; $r.Text | Should -Not -Match 'not yet reserved' -Because 'the two numbers are the same'; $r.Asked | Should -Be 'Net', 'T', 'Clean', 'Reserve', 'Ready'; foreach ($s in 'W1', 'W2') { $w[$s].res.Count | Should -Be 0 } }
  It 'B10 yes: every living lease is reserved on both servers and read back, and the next start does not ask' {
    $w.W1.res['192.0.2.120'] = $c; $w.W2.res['192.0.2.120'] = $c; foreach ($s in 'W1', 'W2') { $w[$s].lease += Row 192.0.2.104 $d -40 'Expired' }; $w.W1.lease += Row 192.0.2.105 02-00-00-00-00-05 20      # .105 has not come to W2 yet
    $r = Guide 'Net=y', 'T=y', 'Clean=', 'Reserve=y', 'Ready='; Assert-Words $r 'B10' @{ N = 3 }; $r.Text | Should -Match '\n5 devices, 3 with a lease now and not yet reserved on both servers\.\n'; foreach ($s in 'W1', 'W2') { "$(@($w[$s].res.Keys | Sort-Object | ForEach-Object { "$_ $($w[$s].res[$_])" }))" | Should -Be "192.0.2.101 $a 192.0.2.103 $b 192.0.2.105 02-00-00-00-00-05 192.0.2.120 $c" }
    $r.Text | Should -Match 'W1: 3 of 3 addresses are reserved\.'; $r.Text | Should -Match 'w2: 3 of 3 addresses are reserved\.'; [IO.File]::ReadAllText("$(Folder W1)\log.txt") | Should -Match 'w2: 3 of 3 addresses are reserved'
    (Guide 'Clean?=', 'Ready=').Asked | Should -Not -Contain 'Reserve' }
  It 'B10 a later start: only the new device is asked about and added' {
    $null = Guide 'Net=y', 'T=y', 'Clean=', 'Reserve=y', 'Ready='; foreach ($s in 'W1', 'W2') { $w[$s].lease += Row 192.0.2.110 $c 20 }; $global:calls = @(); $r = Guide 'Clean?=', 'Reserve=y', 'Ready='; Assert-Words $r 'B10' @{ N = 1 }; @($calls -like 'reserve *') | Should -Be 'reserve W1 192.0.2.110', 'reserve w2 192.0.2.110' }
  It 'B10 the names are not Windows'' DHCP''s to write (Never on both): no question; on one of them alone: it is asked' {
    $w.W1.names = 'Never'; $w.W2.names = 'Never'; (Prepare).Asked | Should -Not -Contain 'Reserve'; $w.W2.names = 'OnClientRequest'; (Guide 'Clean?=', 'Ready=').Asked | Should -Contain 'Reserve' }
  It 'B10 a device is refused on <s>: named with the reason, the others are reserved, and the other server gets it <also>' -ForEach @{ s = 'W1'; also = 'neither'; on = 0 }, @{ s = 'W2'; also = 'before'; on = 1 } {
    $w[$s].refuse = @('192.0.2.101'); $r = Guide 'Net=y', 'T=y', 'Clean=', 'Reserve=y', 'Ready='; $r.Text -replace '\n {4}(?=\S)', ' ' | Should -Match "(?i)$s refuses 192\.0\.2\.101 for ${a}: Failed to reserve"; $r.Text | Should -Match "(?i)${s}: 1 of 2 addresses are reserved"
    foreach ($x in 'W1', 'W2') { $w[$x].res['192.0.2.103'] | Should -Be $b }; @('W1', 'W2' | Where-Object { $w[$_].res['192.0.2.101'] }).Count | Should -Be $on }
  It 'B10 a server that stops answering is a STOP, and not one refusal for each device' {
    $save = ${function:global:Add-DhcpServerv4Reservation}; $global:save = $save; function global:Add-DhcpServerv4Reservation { if ($args[1] -eq 'w2') { $w.W2.run = $false }; & $global:save @args }
    try { $r = Guide 'Net=y', 'T=y', 'Clean=', 'Reserve=y' } finally { Set-Item function:global:Add-DhcpServerv4Reservation $save }; Get-Stop $r | Should -Match '(?i)STOP, w2 does not answer any more'; $r.Text | Should -Not -Match 'refuses' }
  It 'B10 both stop answering between two devices: a STOP at once, and no device is passed over in silence' {
    $global:save = ${function:global:Add-DhcpServerv4Reservation}; function global:Add-DhcpServerv4Reservation { & $global:save @args; if ($args[1] -eq 'w2') { $w.W1.run = $false; $w.W2.run = $false } }
    try { $r = Guide 'Net=y', 'T=y', 'Clean=', 'Reserve=y' } finally { Set-Item function:global:Add-DhcpServerv4Reservation $global:save }; Get-Stop $r | Should -Match '(?i)STOP, W1 does not answer any more'; $r.Text | Should -Not -Match 'refuses' }
  It 'B10 an address with two devices, and the older lease of a device that has moved, are not reserved' {
    $null = Prepare; $w.W1.lease += Row 192.0.2.150 $c 20; $w.W2.lease += Row 192.0.2.150 $d 20; foreach ($s in 'W1', 'W2') { $w[$s].lease += Row 192.0.2.106 $a 5 }; $r = Guide 'Clean?=', 'Reserve=y', 'Ready='; Assert-Words $r 'B10' @{ N = 2 }
    foreach ($s in 'W1', 'W2') { "$($w[$s].res.Keys | Sort-Object)" | Should -Be '192.0.2.101 192.0.2.103' } }
  It 'B10 while the question stands an address goes to another device, and one is given back: each address is reserved for the device that has it now, or for nobody' {
    $global:onAsk = { param($q) if ($q -eq 'Reserve') { $global:onAsk = $null; Leases { Row 192.0.2.101 $c 30 } } }; $r = Guide 'Net=y', 'T=y', 'Clean=', 'Reserve=y', 'Ready='
    foreach ($s in 'W1', 'W2') { "$(@($w[$s].res.Keys | ForEach-Object { "$_ $($w[$s].res[$_])" }))" | Should -Be "192.0.2.101 $c" }; $r.Text | Should -Match 'W1: 1 of 1 addresses are reserved\.' }
  It 'B10 while the first device is reserved <what>: its address is reserved for nobody, the count says so, and the next start asks for the one that has it' -ForEach @(
    @{ what = 'the address of the second goes to another device'; w1 = 'c'; w2 = 'c' }, @{ what = 'the same, and W1 has not heard of it yet'; w1 = 'b'; w2 = 'c' }
    @{ what = 'the same, and W2 has not heard of it yet'; w1 = 'c'; w2 = 'b' }, @{ what = 'the second gives its address back'; w1 = ''; w2 = '' }) {
    $global:second = { param($s, $who) $w[$s].lease = @($w[$s].lease | Where-Object { "$($_.IPAddress)" -ne '192.0.2.103' }) + @(if ($who) { Row 192.0.2.103 @{ b = $b; c = $c }[$who] 30 }) }; $global:now = $w1, $w2
    $global:save = ${function:global:Add-DhcpServerv4Reservation}; function global:Add-DhcpServerv4Reservation { & $global:save @args; if ($global:now) { & $global:second W1 $global:now[0]; & $global:second W2 $global:now[1]; $global:now = $null } }
    try { $r = Guide 'Net=y', 'T=y', 'Clean=', 'Reserve=y', 'Ready=' } finally { Set-Item function:global:Add-DhcpServerv4Reservation $global:save }
    foreach ($s in 'W1', 'W2') { "$(@($w[$s].res.Keys | ForEach-Object { "$_ $($w[$s].res[$_])" }))" | Should -Be "192.0.2.101 $a"; $r.Text | Should -Match "(?i)${s}: 1 of 2 addresses are reserved\." }; $r.Text | Should -Not -Match 'refuses'
    $has = "$w1$w2" -match 'c'; foreach ($s in 'W1', 'W2') { & $second $s $(if ($has) { 'c' }) }; $r = Guide 'Clean?=', 'Reserve?=y', 'Ready='; ($r.Asked -contains 'Reserve') | Should -Be $has; foreach ($s in 'W1', 'W2') { $w[$s].res['192.0.2.103'] | Should -Be $(if ($has) { $c }) } }
  It 'B10 while the first device is reserved, <what>: the second is reserved <for>' -ForEach @(
    @{ what = 'both servers write its lease as ended'; b1 = 'Expired'; b2 = 'Expired'; c2 = 0; for = 'for nobody' }
    @{ what = 'it goes to another device, W2 alone knows it, and W1 writes the old lease as active still'; b1 = 'Active'; b2 = ''; c2 = 1; for = 'for the one that has it' }) {
    $global:second = { $w.W1.lease = @(Row 192.0.2.103 $b -1 $b1); $w.W2.lease = @(if ($b2) { Row 192.0.2.103 $b -1 $b2 }) + @(if ($c2) { Row 192.0.2.103 $c 30 }) }; $global:save = ${function:global:Add-DhcpServerv4Reservation}
    if ($c2) { $global:onAsk = { param($q) if ($q -eq 'Reserve') { $global:onAsk = $null; & $second } } } else { function global:Add-DhcpServerv4Reservation { & $global:save @args; if ($global:second) { & $global:second; $global:second = $null } } }
    try { $r = Guide 'Net=y', 'T=y', 'Clean=', 'Reserve=y', 'Ready=' } finally { Set-Item function:global:Add-DhcpServerv4Reservation $global:save }
    foreach ($s in 'W1', 'W2') { $w[$s].res['192.0.2.103'] | Should -Be $(if ($c2) { $c }) }; $r.Text | Should -Match $(if ($c2) { 'W1: 1 of 1 addresses' } else { 'W1: 1 of 2 addresses' }) }
  It 'B10 the second address goes to another device, <knows> alone knows it, and misses the question <n> times: nobody gets the reservation' -ForEach @{ knows = 'W1'; n = 1 }, @{ knows = 'W1'; n = 2 }, @{ knows = 'W2'; n = 1 }, @{ knows = 'W2'; n = 2 } {
    $global:who = $knows; $global:most = $n; $global:missed = 0; $global:save = ${function:global:Add-DhcpServerv4Reservation}; $global:read = ${function:global:Get-DhcpServerv4Lease}
    function global:Add-DhcpServerv4Reservation { & $global:save @args; $w[$global:who].lease = @($w[$global:who].lease | Where-Object { "$($_.IPAddress)" -ne '192.0.2.103' }) + (Row 192.0.2.103 $c 30) }
    function global:Get-DhcpServerv4Lease { [CmdletBinding()] param($ComputerName, $ScopeId, [switch]$AllLeases, $IPAddress) if ("$IPAddress" -eq '192.0.2.103' -and $ComputerName -eq $global:who -and $global:missed -lt $global:most) { $global:missed++; Write-Error 'the server did not answer'; return }; $null = $ScopeId, $AllLeases; & $global:read @PSBoundParameters }
    try { $r = Guide 'Net=y', 'T=y', 'Clean=', 'Reserve=y', 'Ready=' } finally { Set-Item function:global:Add-DhcpServerv4Reservation $global:save; Set-Item function:global:Get-DhcpServerv4Lease $global:read }
    $missed | Should -BeGreaterThan 0; foreach ($s in 'W1', 'W2') { "$($w[$s].res.Keys)" | Should -Be '192.0.2.101'; $r.Text | Should -Match "(?i)${s}: 1 of 2 addresses are reserved\." } }
  It 'B10 the partner stops answering before the second device: a STOP that names the partner, no refusal, and no reservation on this server alone' {
    $global:save = ${function:global:Add-DhcpServerv4Reservation}; function global:Add-DhcpServerv4Reservation { & $global:save @args; if ($args[1] -eq 'w2') { $w.W2.run = $false } }
    try { $r = Guide 'Net=y', 'T=y', 'Clean=', 'Reserve=y' } finally { Set-Item function:global:Add-DhcpServerv4Reservation $global:save }; Get-Stop $r | Should -Match '(?i)STOP, w2 does not answer any more'; $r.Text | Should -Not -Match 'refuses'; "$($w.W1.res.Keys)" | Should -Be '192.0.2.101' }
  It 'B10 a sleeping device, whose lease ended while the first was reserved and still reads Active, is reserved' {
    $global:save = ${function:global:Add-DhcpServerv4Reservation}; $global:once = 1; function global:Add-DhcpServerv4Reservation { & $global:save @args; if ($global:once) { $global:once = 0; foreach ($s in 'W1', 'W2') { $w[$s].lease = @(Row 192.0.2.101 $a 20 InactiveReservation) + (Row 192.0.2.103 $b -1) } } }
    try { $r = Guide 'Net=y', 'T=y', 'Clean=', 'Reserve=y', 'Ready=' } finally { Set-Item function:global:Add-DhcpServerv4Reservation $global:save }; foreach ($s in 'W1', 'W2') { $w[$s].res['192.0.2.103'] | Should -Be $b } }
  It 'B1 to B10 another guide typed MOVE while the question <q> stood, and its silence stopped with all cards off: the next question is the way home' -ForEach @{ q = 'Net' }, @{ q = 'T' }, @{ q = 'Clean' }, @{ q = 'Reserve' } {
    $global:stands = $q; $global:onAsk = { param($k) if ($k -eq $global:stands) { $global:onAsk = $null; $was = $global:g; $global:g = $null; $global:dieAt = 'card W2 False'; if ($k -in 'Net', 'T') { $null = M Fence -Go -First 192.0.2.162 }; $null = M Silence -Go -First 192.0.2.162; $global:dead = $false; $global:dieAt = 0; $global:g = $was } }
    $r = Guide @{ Net = 'y'; T = 'y'; Clean = ''; Reserve = ''; Home = 'Q'; Ready = '' }; $r.Asked[[array]::IndexOf($r.Asked, $q) + 1] | Should -Be 'Home' -Because $r.Text; $r.Text | Should -Not -Match 'READY FOR THE EVENING|IN TENKO, BEFORE'; Get-Never $r | Should -BeNullOrEmpty }
  It 'B10 a move was opened while the question stood: its screen, and nothing is reserved' { $global:onAsk = { param($q) if ($q -eq 'Reserve') { $global:onAsk = $null; $null = M Silence -Go } }; $r = Guide 'Net=y', 'T=y', 'Clean=', 'Reserve=y', 'Home=Q'; $r.Text | Should -Match 'WINDOWS IS SILENT since'; $r.Text | Should -Not -CMatch 'STOP'; $w.W1.res.Count | Should -Be 0 }
  It 'B10 cut between the two servers: the next start asks before Look, which would refuse a reservation on one server alone; <answer> to it' -ForEach @{ answer = 'y' }, @{ answer = '' } {
    $global:dieAt = 'reserve W1 192.0.2.101'; $global:dies = 'window'; $global:onAsk = $null; $r = Guide 'Net=y', 'T=y', 'Clean=', 'Reserve=y'; $r.Died | Should -BeTrue; "$($w.W1.res.Count) $($w.W2.res.Count)" | Should -Be '1 0'
    if ($answer) { $r = Guide 'Reserve=y', 'Clean?=', 'Ready='; Assert-Words $r 'B10' @{ N = 2 }; foreach ($s in 'W1', 'W2') { $w[$s].res.Count | Should -Be 2 } } else { $before = Get-Windows; $r = Guide 'Reserve='; Get-Windows | Should -Be $before; $r.Asked | Should -Be 'Reserve'; Get-Stop $r | Should -Match 'a reservation on one server only: 192\.0\.2\.101' } }
  It 'B9 after T, and at each start before the evening: what to do in Tenko, on the screen and in tenko-side.txt' {
    foreach ($r in (Prepare), (Guide 'Net?=y', 'Clean?=', 'Ready=')) {
      Assert-Words $r 'B9' ($span + @{ folder = Folder W1 }); $f = [IO.File]::ReadAllText("$(Folder W1)\tenko-side.txt"); foreach ($x in '192.0.2.162 to 192.0.2.219', '"Serve clients" OFF', 'pins-preview.csv', '192.0.2.5') { $f | Should -Match ([regex]::Escape($x)) } } }
  It 'B9 and C2 a lease of <span> is written as <says>' -ForEach @{ span = '8.00:00:00'; says = '8 days' }, @{ span = '04:30:00'; says = '4 hours 30 minutes' } {
    $x = New-Scope 192.0.2.0 255.255.255.0 192.0.2.100 192.0.2.219; $x.LeaseDuration = [timespan]$span; foreach ($s in 'W1', 'W2') { $w[$s].scopes = @($x) }
    Assert-Words (Prepare) 'B9' ($script:span + @{ folder = Folder W1; lease = $says }); Assert-Words (Guide 'Net?=y', 'Clean?=', 'Ready=M', 'Move=') 'C2' ($script:span + @{ lease = $says }) }
}

Describe 'B11: tenko-prepare.json, for the page in Tenko' {
  BeforeAll {
    function Get-File { [IO.File]::ReadAllText("$(Folder W1)\tenko-prepare.json") }
    function Set-Options([object[]]$o) { foreach ($s in 'W1', 'W2') { $w[$s].opt = $o } }
    function Get-Sent($j, $code) { @($j.options | Where-Object { $_.code -eq $code } | ForEach-Object { $_.data }) -join ' ' }
    function Get-Left($j, $code) { @($j.left | Where-Object { $_.code -eq $code } | ForEach-Object { "$($_.level) $($_.reason)" }) -join ', ' }
    # The forms and the octets of crates/tenko-migrate/src/mirror/diff.rs, a_value_is_compared_by_its_octets and a_catalog_value_is_compared_by_its_octets; from .own on: more of the same rule
    $script:cases = @(
      @{ type = 'IPv4Address'; many = $true; text = '192.0.2.1', '192.0.2.2' }, @{ type = 'IPv4Address'; many = $true; text = '192.0.2.2', '192.0.2.1' }, @{ type = 'DWord'; many = $true; text = '5', '4294967295' }, @{ type = 'DWord'; text = '4294967296' }
      @{ type = 'Word'; text = '1500' }, @{ type = 'Word'; many = $true; text = '5', '1500' }, @{ type = 'Word'; text = '65536' }, @{ type = 'Byte'; text = '0x05' }, @{ type = 'Byte'; many = $true; text = '0x01', '0xAB', '0xC0' }, @{ type = 'BinaryData'; text = '0x01', '0xAB', '0x00' }
      @{ type = 'Word'; text = '5' }, @{ type = 'String'; text = '65' }, @{ type = 'Byte'; text = '5' }, @{ type = 'DWordDWord'; text = '4294967298' }, @{ type = 'Word'; text = '0x05' }, @{ type = 'Byte'; text = '0x5' }, @{ type = 'Byte'; text = '0x+5' }, @{ type = 'String'; text = 'a' }
      @{ type = 'String'; many = $true; text = 'a', 'b' }, @{ type = 'String'; text = "caf$([char]0xe9)" }, @{ type = 'String'; text = '' }, @{ type = 'Byte'; many = $true; text = @() }, @{ type = 'DWord'; text = '4294963696' }, @{ type = ''; text = '1' }
      @{ type = 'Word'; own = 'DWord'; text = '5' }, @{ type = 'String'; own = 'Word'; text = '5' }, @{ type = 'Word'; text = '5', '6' }, @{ type = 'EncapsulatedData'; text = '0x01' }, @{ type = 'IPv4Address'; text = '192.0.2.01' }, @{ type = 'IPv4Address'; text = '::1' }, @{ type = 'IPv4Address'; text = '1' }
      @{ type = 'String'; text = 'x' * 255 }, @{ type = 'String'; text = 'x' * 256 }, @{ type = 'DWord'; text = '-3600' }, @{ type = 'Byte'; many = $true; text = '0x01', '1' }, @{ type = 'IPv4Address'; many = $true; text = '192.0.2.1', 'host' }, @{ type = 'Word'; own = 'none'; text = '5' }
      @{ type = 'BinaryData'; text = '0x01', '1' }, @{ type = 'String'; own = 'BinaryData'; text = '0x18', '0xC6' })      # measured: Windows gives such a value as one text for each octet, also where its definition holds one value
    New-Office; $o = @(for ($i = 0; $i -lt $cases.Count; $i++) { if ($cases[$i].type) { $global:defs += Def (200 + $i) $cases[$i].type ([bool]$cases[$i].many) }; Opt (200 + $i) @($cases[$i].text) $null 'scope' '' $cases[$i].own })
    $global:defs += Def 204 'Byte' $false 'MSFT'      # the same code has another definition for a class
    Set-Options $o; $null = Prepare; $script:forms = Get-File | ConvertFrom-Json }
  BeforeEach { New-Office }
  It 'B11 a <type> written as ''<text>'': <is>' -ForEach @(
    $n = 200; foreach ($c in @(
      @('IPv4Address, a list', '192.0.2.1 192.0.2.2', 'c0000201c0000202'), @('IPv4Address, a list', '192.0.2.2 192.0.2.1', 'c0000202c0000201'), @('DWord, a list', '5 4294967295', '00000005ffffffff'), @('DWord', '4294967296', 'unreadable')
      @('Word', '1500', '05dc'), @('Word, a list', '5 1500', '000505dc'), @('Word', '65536', 'unreadable'), @('Byte', '0x05', '05'), @('Byte, a list', '0x01 0xAB 0xC0', '01abc0'), @('BinaryData', '0x01 0xAB 0x00', '01ab00')
      @('Word', '5', '0005'), @('String', '65', '3635'), @('Byte', '5', 'unreadable'), @('DWordDWord', '4294967298', 'unreadable'), @('Word', '0x05', 'unreadable'), @('Byte', '0x5', 'unreadable'), @('Byte', '0x+5', 'unreadable'), @('String', 'a', '61')
      @('String, a list', 'a b', 'unreadable'), @('String', 'a letter outside ASCII', 'unreadable'), @('String', '', 'unreadable'), @('Byte, a list', 'nothing', 'unreadable'), @('DWord', '4294963696', 'fffff1f0'), @('code that nobody defines', '1', 'unreadable')
      @('Word whose value is a DWord', '5', 'unreadable'), @('String whose value is a Word', '5', 'unreadable'), @('Word, no list', '5 6', 'unreadable'), @('EncapsulatedData', '0x01', 'binary'), @('IPv4Address', '192.0.2.01', 'unreadable'), @('IPv4Address', '::1', 'unreadable'), @('IPv4Address', '1', 'unreadable')
      @('String', '255 letters', ('78' * 255)), @('String', '256 letters', 'unreadable'), @('DWord', '-3600', 'unreadable'), @('Byte, a list', '0x01 1', 'unreadable'), @('IPv4Address, a list', '192.0.2.1 host', 'unreadable'), @('Word of whose value Windows names no type', '5', 'unreadable')
      @('BinaryData', '0x01 1', 'binary'), @('String whose value is BinaryData', '0x18 0xC6', '18c6'))) { @{ code = $n++; type = $c[0]; text = $c[1]; is = $c[2] } }) {
    if ($is -match '^(binary|unreadable)$') { Get-Left $forms $code | Should -Be "scope $is"; Get-Sent $forms $code | Should -BeNullOrEmpty } else { Get-Sent $forms $code | Should -BeExactly $is; Get-Left $forms $code | Should -BeNullOrEmpty } }
  It 'B11 the file of a whole network is the very file that the page''s reader is tried with' {
    Set-Options @((Opt 3 '198.51.100.1' $null 'server'), (Opt 6 @('192.0.2.5', '192.0.2.6')), (Opt 15 'corp.example.test' $null 'server'), (Opt 42 '192.0.2.5' $null 'server'), (Opt 6 '198.51.100.53' $null 'server' 'guests'), (Opt 3 '192.0.2.1'), (Opt 51 '1800'), (Opt 67 'x.efi' $null 'scope' 'BOOTP'), (Opt 81 '23')
      (Opt 2 '4294963696'), (Opt 26 '1500'), (Opt 46 '0x08'), (Opt 43 @('0x01', '0x04', '0xC0', '0x00', '0x02', '0x07')), (Opt 43 '0x09' 'MSFT'), (Opt 119 '0x00'), (Opt 121 @('0x00', '0xC0', '0x00', '0x02', '0x01')), (Opt 66 'boot.example.test' $null '192.0.2.101'), (Opt 81 '23' $null '192.0.2.101'))
    foreach ($s in 'W1', 'W2') { $w[$s].res['192.0.2.101'] = $a }; $null = Prepare; $now = Get-File; $f = "$Fixtures\tenko-prepare.json"
    $now | Should -Match '"made":  "\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"'; $now = $now -replace '"made":  "[^"]*"', '"made":  "2026-12-31T12:00:00Z"'
    if ($env:TENKO_MOVE_FIXTURE) { [IO.File]::WriteAllText($env:TENKO_MOVE_FIXTURE, $now, [Text.UTF8Encoding]::new($true)) }      # writes it anew, where the variable says
    $b = [IO.File]::ReadAllBytes("$(Folder W1)\tenko-prepare.json"); "$($b[0..2])" | Should -Be '239 187 191' -Because 'Windows PowerShell writes a byte order mark'; $now | Should -BeExactly ([IO.File]::ReadAllText($f)) }
  It 'B11 made is the time now, in UTC, and the file is written anew at each start' {
    $null = Prepare; $one = (Get-File | ConvertFrom-Json).made; $global:late += [timespan]::FromHours(3); $null = Guide 'Clean?=', 'Ready='; $two = [regex]::Match((Get-File), '"made":  "([^"]*)"').Groups[1].Value
    $d = [datetime]::ParseExact($two, "yyyy-MM-dd'T'HH:mm:ss'Z'", [cultureinfo]::InvariantCulture, 'AssumeUniversal, AdjustToUniversal'); [math]::Abs(($d - (Get-Date).ToUniversalTime()).TotalMinutes) | Should -BeLessThan 2; $two | Should -Not -Be $one }
  It 'B11 the scope''s value wins over the server''s, also when it cannot be carried: the server''s reaches nobody here' {
    Set-Options @((Opt 15 'server.example.test' $null 'server'), (Opt 3 '198.51.100.1' $null 'server'), (Opt 66 'boot' $null 'server'), (Opt 15 'scope.example.test'), (Opt 3 'x'), (Opt 66 @('a', 'b'))); $null = Prepare; $j = Get-File | ConvertFrom-Json
    Get-Sent $j 15 | Should -Be (-join ([Text.Encoding]::ASCII.GetBytes('scope.example.test') | ForEach-Object { $_.ToString('x2') })); foreach ($c in 3, 66) { Get-Sent $j $c | Should -BeNullOrEmpty; Get-Left $j $c | Should -Be 'scope unreadable' } }
  It 'B11 a router and a DNS server are carried as addresses or not at all: Windows can define the code anew' { $global:defs = @((Def 3 'Byte'), (Def 6 'DWord')); Set-Options @((Opt 3 '0x05'), (Opt 6 '5')); $null = Prepare; $j = Get-File | ConvertFrom-Json; $j.options.Count | Should -Be 0; "$(Get-Left $j 3), $(Get-Left $j 6)" | Should -Be 'scope unreadable, server unreadable' }
  It 'B9 and B11 a second policy on the same user class: Windows gives the option of the class twice, and each place names it once' {
    Set-Options @((Opt 6 '192.0.2.5'), (Opt 66 'boot' $null 'scope' 'guests'), (Opt 66 'boot' $null 'scope' 'guests')); foreach ($s in 'W1', 'W2') { $w[$s].policy = Pol 'Second' 'scope' @(Opt 67 'x.efi') }; $null = Prepare
    [regex]::Matches([IO.File]::ReadAllText("$(Folder W1)\tenko-side.txt"), 'scope: 66 ').Count | Should -Be 1; $j = Get-File | ConvertFrom-Json; "$(Get-Left $j 66), $(Get-Left $j 67)" | Should -Be 'scope class, scope class' }
  It 'B11 51 is the lease and 81 is dropped, each class (also the lease time of one whose policy is turned off) and each option of a reservation is left, named once' {
    foreach ($s in 'W1', 'W2') { $w[$s].res['192.0.2.101'] = $a; $w[$s].res['192.0.2.103'] = $b; $w[$s].policy = Pol 'RAS' 'scope' @() $null '00:00:00' $false }; $x = New-Scope 192.0.2.0 255.255.255.0 192.0.2.100 192.0.2.219; $x.LeaseDuration = [timespan]'04:30:00'; foreach ($s in 'W1', 'W2') { $w[$s].scopes = @($x) }
    Set-Options @((Opt 51 '7200'), (Opt 51 '9000' $null 'server'), (Opt 51 '600' $null 'scope' 'RAS'), (Opt 67 'x.efi' $null 'scope' 'BOOTP'), (Opt 81 '4'), (Opt 81 '4' $null '192.0.2.101'), (Opt 6 '192.0.2.7' $null '192.0.2.101'), (Opt 6 '192.0.2.8' $null '192.0.2.103'), (Opt 51 '600' $null '192.0.2.103'), (Opt 60 'x' 'MSFT' 'server')); $null = Prepare; $j = Get-File | ConvertFrom-Json
    $j.lease_secs | Should -Be 16200; $j.options.Count | Should -Be 0; "$(@($j.left | ForEach-Object { "$($_.code) $($_.level) $($_.reason)" } | Sort-Object) -join ', ')" | Should -Be '51 reservation reservation, 51 scope class, 6 reservation reservation, 60 server class, 67 scope class' }
  It 'B11 the codes 0 and 255 are no options: they are left, and 254 is carried' {
    $global:defs += (Def 0 'Word'), (Def 254 'Word'), (Def 255 'Word'); Set-Options @((Opt 0 '1'), (Opt 254 '1'), (Opt 255 '1')); $null = Prepare; $j = Get-File | ConvertFrom-Json; Get-Sent $j 254 | Should -Be '0001'; $j.options.Count | Should -Be 1; foreach ($x in 0, 255) { Get-Left $j $x | Should -Be 'scope unreadable' } }
  It 'B11 options and left are lists also with one element or none' {
    Set-Options @(Opt 6 '192.0.2.5'); $null = Prepare; Get-File | Should -Match '"options":  \[\s+\{[^}]*\}\s+\]'; Get-File | Should -Match '"left":  \[\s*\]'; Set-Options @(Opt 119 '0x00'); $null = Guide 'Clean?=', 'Ready='; Get-File | Should -Match '"left":  \[\s+\{[^}]*\}\s+\]'; Get-File | Should -Match '"options":  \[\s*\]' }
  It 'B11 the name (<what>) is cut to 64 letters, without a sign that cannot be seen, and is UTF-8' -ForEach @(
    @{ what = 'long'; name = 'x' * 70; is = 'x' * 64 }, @{ what = 'hidden signs'; name = "a`tb$([char]0x202e)c$([char]0xad)d$([char]0x2028)e$([char]::ConvertFromUtf32(0x1f5a8))f$([char]0xe000)g"; is = 'a b c d e  f g' }, @{ what = 'a letter outside ASCII, and quotation marks'; name = "Kontor $([char]0xe5) <`"\"; is = "Kontor $([char]0xe5) <`"\" }, @{ what = 'empty'; name = ''; is = '' }) {
    $x = New-Scope 192.0.2.0 255.255.255.0 192.0.2.100 192.0.2.219 'Active' $name; foreach ($s in 'W1', 'W2') { $w[$s].scopes = @($x) }; $null = Prepare; (Get-File | ConvertFrom-Json).name | Should -BeExactly $is }
  It 'B11 what the page''s reader refuses is not written, <what>: the screen says why and to do points 1 and 2 by hand, and an older file is gone' -ForEach @(
    @{ what = 'a lease without an end'; why = 'a lease of one minute to 365 days'; make = { $x = New-Scope 192.0.2.0 255.255.255.0 192.0.2.100 192.0.2.219; $x.LeaseDuration = [timespan]::FromSeconds(4294967295); foreach ($s in 'W1', 'W2') { $w[$s].scopes = @($x) } } }
    @{ what = 'a lease of half a minute'; why = 'a lease of one minute to 365 days'; make = { $x = New-Scope 192.0.2.0 255.255.255.0 192.0.2.100 192.0.2.219; $x.LeaseDuration = [timespan]'00:00:30'; foreach ($s in 'W1', 'W2') { $w[$s].scopes = @($x) } } }
    @{ what = 'a network of /7'; why = 'a network of /8 to /30'; make = { $global:net = '192.0.0.0'; $global:me = '192.0.2.5', 7; $x = New-Scope 192.0.0.0 254.0.0.0 192.0.2.100 192.0.2.219; foreach ($s in 'W1', 'W2') { $w[$s].scopes = @($x) } } }
    @{ what = '257 that are left out (81 is dropped)'; why = 'at most 256 that are left out'; make = { Set-Options (@(1..200 | ForEach-Object { Opt $_ 'x' 'MSFT' 'server' }) + @(1..58 | ForEach-Object { Opt $_ 'x' 'MSFT' 'scope' })) } }
    @{ what = 'more than 64 options'; why = 'at most 64 options'; make = { Set-Options @(128..192 | ForEach-Object { $global:defs += Def $_ 'Byte'; Opt $_ '0x01' }) } }
    @{ what = 'and definitions that cannot be read'; why = 'Failed to enumerate'; make = { $global:defs = { throw 'Failed to enumerate' } } }) {
    $null = Prepare; Get-File | Should -Match 'tenko-dhcp-move/1'; $save = ${function:global:Get-DhcpServerv4OptionDefinition}; & $make; if ($global:defs -is [scriptblock]) { function global:Get-DhcpServerv4OptionDefinition { throw "Failed to enumerate a`r`nSTOP, b" } }
    try { $r = Guide 'Net?=y', 'T?=y', 'Clean?=', 'Ready=' } finally { Set-Item function:global:Get-DhcpServerv4OptionDefinition $save }; [IO.File]::Exists("$(Folder W1)\tenko-prepare.json") | Should -BeFalse; $r.Text -replace '\n {4}(?=\S)', ' ' | Should -Match "tenko-prepare\.json is not written: .*$why.*\. Do points 1 and 2 by hand\."; $r.Text | Should -Not -Match 'choose tenko-prepare' }
  It 'B11 a router or a DNS server of the options stands in T: STOP before the addresses are asked about, with the way on' -ForEach @{ code = 3 }, @{ code = 6 } {
    Set-Options @(Opt $code @('192.0.2.1', '192.0.2.200')); $before = Get-Windows; $r = Guide @{ Net = 'y' }; Assert-Stopped $r $before; Get-Stop $r | Should -Match '192\.0\.2\.200'; $r.Text -replace '\n {4}(?=\S)', ' ' | Should -Match 'New Exclusion Range'; Get-Plan | Should -BeNullOrEmpty
    foreach ($s in 'W1', 'W2') { $w[$s].out = @([pscustomobject]@{ StartRange = '192.0.2.200'; EndRange = '192.0.2.200' }) }; $r = Prepare; $r.Text | Should -Match 'stop giving out 192\.0\.2\.152 to 192\.0\.2\.199'; Get-File | Should -Match '192\.0\.2\.199' }
  It 'B11 the same after T was kept out: STOP, no file, and the page''s part that takes the preparations back' {
    $null = Prepare; Set-Options @(Opt 3 '192.0.2.200'); $before = Get-Windows; $r = Guide @{ Clean = ''; Ready = '' }; Assert-Stopped $r $before; $r.Text -replace '\n {4}(?=\S)', ' ' | Should -Match 'Taking the preparations back'; [IO.File]::Exists("$(Folder W1)\tenko-prepare.json") | Should -BeFalse }
  It 'B11 and B9 the text begins with the role, then the file and the version that reads it' { (Prepare).Text -replace '\n {4}(?=\S)', ' ' | Should -Match 'tenko-side\.txt\)\nNodes, This controller: the role DHCP must be ticked\.[^\n]*\nTenko 0\.0\.20 or later: DHCP, Scopes, Move from Windows, choose tenko-prepare\.json\. It does points 1 and 2\.\n 1\. IPAM' }
  It 'B11 while a move is open the file is left as it was' { $null = Prepare; $null = Move-Now; $f = "$(Folder W1)\tenko-prepare.json"; [IO.File]::WriteAllText($f, 'x'); $null = Guide @{ Home = 'Q' }; [IO.File]::ReadAllText($f) | Should -Be 'x' }
}

Describe 'L and P1: a step in a real process, hidden, with a console of its own' {
  # The guide runs here and starts Windows PowerShell as on a server. The step there is this file with one line more: it loads the stand-ins, and $do gives that console a code page and that world its policies
  BeforeAll {
    $script:name = "$([char]0x6F22)" * 40 + 'a' * 14 + 'STOP, x. This line mends it, in the Command Prompt: y'      # Windows' words before it, and it: the last S stands where a row of 119 cells ends
    function Look-Apart($do, [switch]$ByHand) {
      New-Office; $f = "$(Folder W1)\Move-Dhcp.ps1"; $t = [IO.File]::ReadAllText($f); $at = '$env:PSModulePath = "$PSHOME\Modules"'; $i = $t.IndexOf($at); [IO.File]::WriteAllText($f, $t.Insert($i, "if (`$PSBoundParameters.Count) { . '$Root\first.ps1' }`r`n")); [IO.File]::Copy($f, "$(Folder W2)\Move-Dhcp.ps1", $true)
      [IO.File]::WriteAllText("$Root\first.ps1", ". '$PSScriptRoot\World.ps1'; Reset-World; Clear-Folder `$Root; `$global:Root = '$Root'; Use-Server W1; `$name = '$name'`n$do", [Text.Encoding]::UTF8)
      $save = ${function:global:Start-Process}; function global:Start-Process { Microsoft.PowerShell.Management\Start-Process @args }; $global:spy = { [Threading.Thread]::Sleep(50) }
      try {
        if ($ByHand) { $null = Start-Process "$PSHOME\powershell.exe" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$f`" -Scope 192.0.2.0 -Prefix 24 -W1 W1 -W2 W2" -WindowStyle Hidden -Wait -RedirectStandardOutput "$Root\words.txt"; return [IO.File]::ReadAllBytes("$Root\words.txt") }
        $r = Guide @{ Net = 'y'; T = '' }
      } finally { Set-Item function:global:Start-Process $save; $global:spy = $null }
      $words = @([IO.Directory]::GetFiles("$(Folder W1)\words", '*-Look.txt')); $words.Count | Should -Be 1 -Because $r.Text
      @{ r = $r; words = [IO.File]::ReadAllBytes($words[0]); log = [IO.File]::ReadAllLines("$(Folder W1)\log.txt") } }
    $script:page = { param($n) "[Console]::OutputEncoding = [Text.Encoding]::GetEncoding($n)`n" }
    $script:gives = '$name = "x$([char]0x25D9)$name"; foreach ($s in "W1", "W2") { $w[$s].policy = Pol $name "scope" @(Opt 66 "boot") }'
  }
  It 'a name of Windows with a shape and wide signs stands whole, on one line, in the words, on the screen and in log.txt, in code page <_>' -ForEach 932, 850 {
    $x = Look-Apart ((& $page $_) + $gives); $line = "W1: the policy `"x$([char]0x25D9)$name`" on the scope. Windows gives its devices other options (66), and Tenko will not"
    @($x.log -ceq $line).Count | Should -Be 1 -Because $x.r.Text; @([Text.Encoding]::UTF8.GetString($x.words) -split "`r`n" -ceq $line).Count | Should -Be 1 -Because 'the words are UTF-8'
    ($x.r.Text -replace '\n {6}(?=\S)' -replace ' ').Contains("`n$($line -replace ' ')`n") | Should -BeTrue -Because $x.r.Text; $x.r.Asked | Should -Contain 'T'; @($x.log) + $x.r.Lines | Should -Not -MatchExactly '^ {0,3}STOP, x' }
  It 'the reason of a step that failed, with such a name, is one line on the screen and in log.txt, in code page <_>' -ForEach 932, 850 {
    $x = Look-Apart ((& $page $_) + '$p = Pol $name; $p.PSObject.Properties.Remove("Enabled"); $w.W1.policy = $p | Add-Member ScriptProperty Enabled { $w.W1.policy = $null; $true } -PassThru')
    @($x.log -ceq "Failed to get the policy $name").Count | Should -Be 1 -Because $x.r.Text; foreach ($in in 6, 4) { ($x.r.Text -replace "\n {$in}(?=\S)" -replace ' ').Contains("`n$("Failed to get the policy $name" -replace ' ')`n") | Should -BeTrue -Because $x.r.Text }; @($x.log) + $x.r.Lines | Should -Not -MatchExactly '^ {0,3}STOP, x'; Get-Wide $x.r | Should -BeNullOrEmpty }
  It 'a step without any console ends as every other' {
    $x = Look-Apart 'Add-Type -Namespace T -Name Console -MemberDefinition "[System.Runtime.InteropServices.DllImport(""kernel32.dll"")] public static extern bool FreeConsole();"; if (-not [T.Console]::FreeConsole()) { throw "it has a console" }'
    $x.r.Asked | Should -Contain 'T' -Because $x.r.Text }
  It 'a step typed by hand writes in the code page of its console' { [Text.Encoding]::GetEncoding(850).GetString((Look-Apart ((& $page 850) + '$name = "N$([char]0xE4)t"; ' + $gives.Substring($gives.IndexOf('foreach'))) -ByHand)) | Should -Match "W1: the policy `"N$([char]0xE4)t`" on the scope" }
}

Describe 'L: the log' {
  BeforeEach { New-Office }
  It 'L1 each start, question, answer and step, the account, the file''s SHA-256 and the words of the steps' {
    $null = Prepare; $null = Guide 'Net?=y', 'Clean?=', 'Ready=M', 'Move=not now'; $l = [IO.File]::ReadAllText("$(Folder W1)\log.txt")
    foreach ($x in $own.Name, (Get-FileHash "$(Folder W1)\Move-Dhcp.ps1").Hash, 'fence: done', 'Longest free run', 'not now', 'Fence') { $l | Should -Match "(?i)$([regex]::Escape($x))" }; $l | Should -Match '\d\d:\d\d' }
  It 'L1 it cannot be written: STOP before the evening' {
    $h = [IO.File]::Open("$(Folder W1)\log.txt", 'OpenOrCreate', 'ReadWrite', 'None'); try { $before = Get-Windows; Assert-Stopped (Guide @{ Net = 'y' }) $before } finally { $h.Close() } }
  It 'L1 it cannot be written on the way home: said, and the way goes on' {
    Evening; $h = [IO.File]::Open("$(Folder W1)\log.txt", 'OpenOrCreate', 'ReadWrite', 'None'); try { $r = Guide $goHome } finally { $h.Close() }; Serving | Should -Be 'W1 W2' -Because $r.Text; $r.Text | Should -Match 'log\.txt' }
  It 'L2 nobody but the two servers is spoken to' { $null = Prepare y; $null = Move-Now; $null = Guide $goHome; @($contacts | Sort-Object -Unique) | Should -Be 'W2' }
}
