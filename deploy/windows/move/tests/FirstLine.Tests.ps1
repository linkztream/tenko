# The first line of the release notes as New-MoveNotes.ps1 writes it, run in a real cmd over a script that says one
# word. In the line itself the folder is a scratch folder and the address a file of this machine or a shut port: Windows gives
# each new process its own ProgramFiles, so a variable would not keep it from the real folder.

BeforeAll {
  $script:root = Join-Path ([IO.Path]::GetTempPath()) "tenko-first-$([guid]::NewGuid().ToString('N').Substring(0, 8))"; $script:folder = "$root\Program Files\TenkoMove"; $script:file = "$folder\Move-Dhcp.ps1"
  $script:notes = Join-Path $PSScriptRoot '..\build\New-MoveNotes.ps1'; $script:released = "$root\Move-Dhcp.ps1"; $script:changed = "$root\changed.ps1"
  $null = [IO.Directory]::CreateDirectory($root); [IO.File]::WriteAllText($released, "'the guide begins'`r`n"); [IO.File]::WriteAllText($changed, "'another file begins'`r`n")
  $script:sum = (Get-FileHash $released).Hash; $script:other = (Get-FileHash $changed).Hash
  $script:line = @((& $notes -Tag v0.0.0 -Script $released) -split "`n" -like 'set "PSModulePath=*')
  function Start-Line($from = 'http://127.0.0.1:9/') {
    $l = "$line"; foreach ($x in @('%ProgramFiles%', "$root\Program Files"), @(' https://github.com/linkztream/tenko/releases/download/v0.0.0/Move-Dhcp.ps1;', " $from;")) { if ($l.Split([string[]]$x[0], 'None').Count -ne 2) { throw "not once in the line: $($x[0])" }; $l = $l.Replace($x[0], $x[1]) }
    $i = [Diagnostics.ProcessStartInfo]::new("$env:SystemRoot\System32\cmd.exe", "/d /s /c `"$l`""); $i.UseShellExecute = $false; $i.CreateNoWindow = $true; $i.RedirectStandardOutput = $true; $i.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($i); $err = $p.StandardError.ReadToEndAsync(); $out = $p.StandardOutput.ReadToEnd(); $p.WaitForExit(); @{ Out = $out; All = "$out $($err.Result)"; Code = $p.ExitCode } }
  function Assert-Refused($r) { $r.Out | Should -Match $sum -Because $r.All; $r.Out | Should -Match $other; $r.Out | Should -Not -Match 'begins'; $r.Code | Should -Be 1 }
}
AfterAll { [IO.Directory]::Delete($root, $true) }

Describe 'A1: the first line' {
  BeforeEach { $null = [IO.Directory]::CreateDirectory($folder); [IO.File]::Delete($file) }
  It 'A1 it is one line, and the notes say what to do with another version' { $line.Count | Should -Be 1; (& $notes -Tag v0.0.0 -Script $released) -join "`n" | Should -Match 'another version' }
  It 'A1 the file is there, with the digest: it starts' { [IO.File]::Copy($released, $file); $r = Start-Line; $r.Out | Should -Match 'the guide begins' -Because $r.All; $r.Code | Should -Be 0 }
  It 'A1 no folder: it is made, the file is fetched, and it starts' { [IO.Directory]::Delete($folder); $r = Start-Line ([uri]$released).AbsoluteUri; $r.Out | Should -Match 'the guide begins' -Because $r.All; (Get-FileHash $file).Hash | Should -Be $sum }
  It 'A1 a file that was there has another digest: both are named, nothing is run, and it stays as it was' { [IO.File]::Copy($changed, $file); Assert-Refused (Start-Line ([uri]$released).AbsoluteUri); (Get-FileHash $file).Hash | Should -Be $other }
  It 'A1 a fetched file has another digest: both are named, nothing is run, and it is taken away' { Assert-Refused (Start-Line ([uri]$changed).AbsoluteUri); [IO.File]::Exists($file) | Should -BeFalse }
  It 'A1 no file and no network: copy it to the folder first' { $r = Start-Line; $r.Out | Should -Match ([regex]::Escape("Copy Move-Dhcp.ps1 to $folder first.")) -Because $r.All; $r.Code | Should -Be 1 }
  It 'A1 it cannot be read: open the Command Prompt as administrator' {
    [IO.File]::Copy($released, $file); $h = [IO.File]::Open($file, 'Open', 'Read', 'None'); try { $r = Start-Line } finally { $h.Close() }; $r.Out | Should -Match 'Open the Command Prompt as administrator\.' -Because $r.All; $r.Out | Should -Not -Match 'begins'; $r.Code | Should -Be 1 }
  It 'A1 it cannot be written: the same' {
    [IO.Directory]::Delete($folder); [IO.File]::WriteAllText($folder, 'no folder'); try { $r = Start-Line ([uri]$released).AbsoluteUri } finally { [IO.File]::Delete($folder) }; $r.Out | Should -Match 'Open the Command Prompt as administrator\.' -Because $r.All; $r.Code | Should -Be 1 }
  It 'the build refuses a script with <what>' -ForEach @{ what = 'LF line ends'; text = "'x'`n" }, @{ what = 'a letter that is not ASCII'; text = "'$([char]0xe5)'`r`n" } { [IO.File]::WriteAllText("$root\bad.ps1", $text); { & $notes -Tag v0.0.0 -Script "$root\bad.ps1" } | Should -Throw '*is not ASCII with CRLF line ends' }
}
