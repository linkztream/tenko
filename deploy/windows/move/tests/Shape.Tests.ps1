# What the file is, read and not run: the proven steps are in it unchanged, Windows' own sentences refuse the wrong shell, nothing
# in it reaches out to anything but the two servers; and the list that a stand-in evening leaves is the one Tenko's import is tested with.

BeforeDiscovery { $names = @((Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixtures/steps.json') -Raw | ConvertFrom-Json).functions.PSObject.Properties.Name) }
BeforeAll {
  . (Join-Path $PSScriptRoot 'World.ps1'); . (Join-Path $PSScriptRoot 'Shape.ps1')
  $script:was = Get-Content -LiteralPath "$Fixtures\steps.json" -Raw | ConvertFrom-Json; $script:is = Get-Shape $Source
  $t = $null; $e = $null; $script:ast = [Management.Automation.Language.Parser]::ParseFile($Source, [ref]$t, [ref]$e)
}
AfterAll { Remove-World }

Describe 'Frame: the parsed file is the proven steps, but for the named places' {
  It 'the function <_> is unchanged' -ForEach $names { $is.functions[$_] | Should -Be $was.functions.$_ }
  It 'the text from "which way" to the end is unchanged' { $is.end | Should -Be $was.end }
  It 'the parameters are the same, but -Scope and -Prefix are not mandatory' { $is.param | Should -Be $was.param; $is.mandatory | Should -BeNullOrEmpty }
  It 'the statements before the functions are all there, in their order and first' { for ($i = 0; $i -lt $was.statements.Count; $i++) { $is.statements[$i] | Should -Be $was.statements[$i] -Because "statement $($i + 1)" } }
}

Describe 'A4 and L2: read in the file' {
  It 'A4 Windows itself refuses a window that is not elevated, and PowerShell 7' { $ast.ScriptRequirements.IsElevationRequired | Should -BeTrue; $ast.ScriptRequirements.RequiredPSEditions | Should -Be 'Desktop'; "$($ast.ScriptRequirements.RequiredPSVersion)" | Should -Be '5.1' }
  It 'the released file is ASCII with CRLF line ends' {
    $b = [IO.File]::ReadAllBytes($Source); @($b | Where-Object { $_ -gt 126 }).Count | Should -Be 0; $x = [Text.Encoding]::ASCII.GetString($b); [regex]::Matches($x, "(?<!`r)`n").Count | Should -Be 0 -Because 'every line ends with CRLF' }
  # Measured: a console without UTF-8 writes U+25D9 as a line feed, U+266A as a return and U+2190 as an escape, and the guide reads a step's words in that form
  It 'a text that Get-Clear has passed is one line, and moves nothing on the screen, in code page <_>' -ForEach @([Text.Encoding]::GetEncodings().CodePage | Where-Object { $_ -in 437..869 + 874, 932, 936, 949, 950, 1258 -and $_ -ne 500 }) {
    . ([scriptblock]::Create($ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-Clear' }, $true).Extent.Text)); $all = -join [char[]](@(0..0xD7FF) + @(0xE000..0xFFFF))
    $b = [Text.Encoding]::GetEncoding($_).GetBytes((Get-Clear $all)); @(8, 10, 11, 12, 13, 27 | Where-Object { [array]::IndexOf($b, [byte]$_) -ge 0 }) | Should -BeNullOrEmpty; Get-Clear 'Kontor #2 (A-B)' | Should -BeExactly 'Kontor #2 (A-B)' }
  It 'L2 no command and no type in the file reaches out to the network' {
    $c = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ })
    @($c | Where-Object { $_ -match '^(Invoke-(WebRequest|RestMethod|Expression)|iwr|irm|iex|curl|wget|Start-BitsTransfer|bitsadmin|certutil|Send-MailMessage|Resolve-DnsName|nslookup|Test-NetConnection|net\.exe|sc\.exe|ssh|scp)(\.exe)?$' }) | Should -BeNullOrEmpty
    [regex]::Matches($ast.Extent.Text, '(?i)\bNet\.(WebClient|WebRequest|HttpWebRequest|Http\.|Sockets|Mail|Dns\b)|System\.Net\.(Http|Sockets)|MSXML2|WinHttp').Count | Should -Be 0 }
}

Describe 'The page' {
  It 'has a heading for each place that the screens and the steps point to: <_>' -ForEach 'That does not work either', 'One server is dead', 'STILL SILENT', 'A server woke up', 'ANSWERS NOBODY', 'A policy that gives options', 'The end of the move', 'Taking the preparations back' {
    [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\README.md')) | Should -MatchExactly "(?m)^#+ [^\r\n]*$_" }
  It 'says <what>' -ForEach @(
    @{ what = 'to name the folder evening again before Tenko serves again: else the guide knows of no move, and says to turn Windows on'; x = 'rename the newest folder `evening-home-<time>` to `evening` on each server, and only then tick \*Serve clients\*' }
    @{ what = 'that Windows is not turned on beside Tenko'; x = 'no move is open[^:]*: turn nothing on' }
    @{ what = 'how the guide gets the way home again when Tenko serves and it knows of no move'; x = 'turn nothing on, or both serve\. For a way home, give the newest folder `evening-home-<time>` the name `evening` on each server\.' }
    @{ what = 'which server keeps the scope when the pair is removed'; x = 'Removing the pair deletes the scope on the other server: make the two equal first' }
    @{ what = 'that the stop at the console leaves the scope on'; x = '\*Serve clients\* is still on behind it: take it away on the page before anybody types `tenko dhcp start`' }
    @{ what = 'how Tenko''s DHCP comes back after that stop, when Windows serves nobody'; x = 'After `tenko dhcp shutdown` type `sudo /usr/local/sbin/tenko dhcp start` on its console, too' }
    @{ what = 'how it comes back before a second evening'; x = 'went home with `tenko dhcp shutdown`[^.]*\. Take \*Serve clients\* away on the page, and then type `sudo /usr/local/sbin/tenko dhcp start`' }
    @{ what = 'when Windows may give T to others again'; x = '\*\*Only when no move is open, and one Tenko lease time has passed since Tenko last served\*\*' }
    @{ what = 'where a card with an unusual name is turned on, when the guide turns on a server'; x = 'paste the lines that stand there [^-]*a card with an unusual name is turned on in the DHCP console, \*Add/Remove Bindings\* of the server' }
    @{ what = 'which cards those are'; x = 'The cards that were on stand after `cards on` in `log.txt` of the server where the guide was started before, and after `cards` in the newest `evening\*\\note\.json`' }
    @{ what = 'and when nothing else works'; x = 'after `by hand`\. A card with an unusual name has none: turn it on in the DHCP console, \*Add/Remove Bindings\* of the server' }
    @{ what = 'that a DNS suffix in a policy stops the move'; x = 'a lease time or DNS settings \(a suffix counts\) of its own' }
    @{ what = 'to begin no clean-up in a zone that had none'; x = 'Steps 1 and 2 are only for a zone, forward or reverse, where `Get-DnsServerZoneAging <zone>` says `AgingEnabled : True`' }
    @{ what = 'to look at the router and the DNS servers before Prepare'; x = 'Look at the router and the DNS servers[^.]*\. Then press \*Prepare\*' }) {
    [regex]::IsMatch(([IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\README.md')) -replace '\s+', ' '), $x) | Should -BeTrue }
  It 'has the three lines that make Tenko silent at its console as the screen has them' {
    $l = @(Read-Words 'D4' | Where-Object { $_ -match '^ +sudo ' } | ForEach-Object { $_.Trim() }); $l.Count | Should -Be 3; $l | ForEach-Object { [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\README.md')).Contains($_) | Should -BeTrue -Because $_ } }
}

Describe 'The list for Tenko' {
  # crates/tenko-ipam/tests/windows_move.rs takes the same file through Tenko's import
  It 'a stand-in evening leaves the very file that the import is tested with' {
    Reset-World; foreach ($s in 'W1', 'W2') { $w[$s].res['192.0.2.120'] = '00-00-5e-00-53-20' }
    Leases { Row 192.0.2.101 00-00-5e-00-53-01 20; Row 192.0.2.102 $duid 25; Row 192.0.2.103 00-00-5e-00-53-03-01 25; Row 192.0.2.104 00-00-5e-00-53-04 -40 }
    $null = M Fence -Go; M Silence -Go | Should -Match 'silent since .* 5 devices'
    $made = [IO.File]::ReadAllBytes("$(Folder W1)\evening\pins.csv"); $kept = [IO.File]::ReadAllBytes((Join-Path $PSScriptRoot '..\..\..\..\crates\tenko-ipam\tests\fixtures\windows-move-pins.csv'))
    [BitConverter]::ToString($made) | Should -Be ([BitConverter]::ToString($kept)) }
}
