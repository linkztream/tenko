# Runs every test file beside this one, each in a Windows PowerShell of its own, side by side, and prints each file's
# summary, and each failed test with the lines after it.
# No TestRegistry: runs side by side each make its key in the registry, and the second of two at once fails.
# Exit code: the number of files that did not end with every test passed. Pester 5.7.1 is installed already.
#   powershell -NoProfile -ExecutionPolicy Bypass -File Invoke-Tests.ps1 [-Name 'Guide*'] [-Logs <folder>] [-Minutes 15]
param([string]$Name = '*', [string]$Logs = (Join-Path ([IO.Path]::GetTempPath()) "tenko-move-logs-$PID"), [int]$Minutes = 15)
$null = New-Item -ItemType Directory -Path $Logs -Force; $exe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$runs = @(foreach ($f in Get-ChildItem -LiteralPath $PSScriptRoot -Filter "$Name.Tests.ps1") {
  $do = "Import-Module Pester -RequiredVersion 5.7.1; `$c = New-PesterConfiguration; `$c.Run.Path = '$($f.FullName.Replace("'", "''"))'; `$c.Run.Exit = `$true; `$c.TestRegistry.Enabled = `$false; `$c.Output.Verbosity = 'Detailed'; Invoke-Pester -Configuration `$c"
  $p = Start-Process $exe -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($do))) -NoNewWindow -PassThru -RedirectStandardOutput "$Logs\$($f.BaseName).log" -RedirectStandardError "$Logs\$($f.BaseName).err"
  $null = $p.Handle; [pscustomobject]@{ Name = $f.BaseName; Process = $p } })
if (-not $runs) { Write-Host "no test file '$Name'"; exit 1 }
$clock = [Diagnostics.Stopwatch]::StartNew(); $bad = 0
foreach ($r in $runs) {
  if (-not $r.Process.WaitForExit([math]::Max(0, [int]($Minutes * 60000 - $clock.ElapsedMilliseconds)))) { taskkill.exe /PID $r.Process.Id /T /F | Out-Null; $r.Process.WaitForExit() }
  $last = @(Get-Content -LiteralPath "$Logs\$($r.Name).log" | Where-Object { $_ -match 'Tests Passed:' })[-1] -replace '\x1b\[\d+m', ''      # no summary: it did not come to its end
  if ($r.Process.ExitCode -ne 0 -or -not $last) { $bad++; Get-Content -LiteralPath "$Logs\$($r.Name).log" | Select-String '\[-\]' -Context 0, 40 | ForEach-Object { @($_.Line) + $_.Context.PostContext } | ForEach-Object { Write-Host "  $($_ -replace '\x1b\[\d+m', '')" } }
  Write-Host "$($r.Name): $(if ($last) { $last } else { 'NO SUMMARY' }) exit $($r.Process.ExitCode)"
}
Write-Host "$($runs.Count) files, $bad not passed, $([math]::Round($clock.Elapsed.TotalSeconds)) s. Logs: $Logs"; exit $bad
