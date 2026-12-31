# The orders of events: the window, or the step alone, is dead after each change of the world, then the file is started again. After
# each: no address at two devices, no dark network that the last screen calls served, no way home that is not offered. World.ps1
# (Watch-Answer, Get-Never) says how each is seen. GuideCut.Tests.ps1 has the silence.

BeforeAll { . (Join-Path $PSScriptRoot 'World.ps1'); $script:ready = { New-Office; $null = Prepare } }
AfterAll { Remove-World }

Describe 'Cut in the silence, and then W1 has no power' {
  It 'a start on W2 serves alone, or says that nobody does; W1 comes home when it lives' {
    Test-Every $ready $person.part 'window' {
      if ((Serving) -eq 'W1 W2' -and -not (Evenings W2)) { return }      # W2 has no evening: there is nothing to go home from
      Cut-Power W1; Start-Again $person.alone 'W2' 'W2'; Give-Power W1; Start-Again $person.quiet 'W2' } 12 }
}
Describe 'Cut on the way home, after Tenko has served every pin and a new device' {
  It 'the window dead after each change: the next start brings both home' {
    Test-Every { Evening; Start-Tenko } $goHome 'window' { Start-Again $person.quiet; if ($w.W2.res['192.0.2.101'] -ne $a) { throw 'the device has no reservation' } } 8 }
  It 'the step dead after each change, and the guide lives' { Test-Every { Evening; Start-Tenko } $person.quiet 'step' { Start-Again $person.quiet } 8 }
  It 'W2 alone, the window dead after each change: the next start brings it home, and W1 later' {
    Test-Every { Evening; Start-Tenko; Cut-Power W1; Use-Server W2 } $person.alone 'window' { Start-Again $person.alone 'W2' 'W2'; Give-Power W1; Start-Again $person.quiet 'W2' } 4 }
}
