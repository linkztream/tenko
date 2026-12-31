# The orders of events: the window, or the step alone, is dead after each change of the world, then the file is started again. After
# each: no address at two devices, no dark network that the last screen calls served, no way home that is not offered. World.ps1
# (Watch-Answer, Get-Never) says how each is seen. GuideCutHome.Tests.ps1 has the way home.

BeforeAll { . (Join-Path $PSScriptRoot 'World.ps1'); $script:ready = { New-Office; $null = Prepare } }
AfterAll { Remove-World }

Describe 'Cut before the evening and in the silence' {
  It 'the window dead after each change until all is ready: the next start ends ready, with the same T' {
    Test-Every { New-Office } ($person.quiet + @{ Reserve = 'y' }) 'window' {
      Start-Again ($person.quiet + @{ Reserve = 'y' }); foreach ($s in 'W1', 'W2') { if ("$($w[$s].res['192.0.2.101']) $($w[$s].res['192.0.2.103'])" -ne "$a $b") { throw "$s has not reserved both" } }; if ((Get-Plan) -notmatch '192\.0\.2\.162') { throw "the plan: $(Get-Plan)" }
      foreach ($s in 'W1', 'W2') { if (@($w[$s].out).Count -ne 1 -or "$($w[$s].scav.ScavengingInterval)" -ne '00:00:00' -or "$((Import-Clixml "$(Folder $s)\scavenging-before.xml").ScavengingInterval)" -ne '7.00:00:00') { throw "$s is not ready" } } } 9 }
  It 'the window dead after each change of the silence: the next start brings both home, and no name is lost for nothing' {
    Test-Every $ready $person.part 'window' {
      $lists = (Test-Path "$(Folder W1)\evening\way-back.csv") -and (Test-Path "$(Folder W2)\evening\way-back.csv"); Start-Again $person.quiet
      if (-not $lists -and $w.W1.res.Count) { throw 'names were lost for nothing' } } 12 }
  It 'the step dead after each change of the silence, and the guide lives: home by itself or by the next start' { Test-Every $ready $person.move 'step' { Start-Again $person.quiet } 12 }
}
