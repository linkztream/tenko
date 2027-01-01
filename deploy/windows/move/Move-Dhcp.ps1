#Requires -Version 5.1
#Requires -PSEdition Desktop
#Requires -RunAsAdministrator
# Moves one DHCP network from two Windows servers in failover to Tenko, and back. The same file on both servers.
# Without any parameter it is a guide: it finds the network and the servers, asks, and runs the steps below. Begin there: README.md
# With parameters it is one step. A step with -Go holds step.lock open to its end, so that no other step starts on either server:
#   Look      changes nothing in Windows. No evening open: reads both servers, writes pins-preview.csv beside this file.
#             An evening open: how far it came, and what the way back will do
#   Fence     both servers keep T (-First to -Last) out
#   Silence   note, cards off, list, files, services stopped. Go on in Tenko only after the line "silent since"
# The way back, also when the window died. It knows how far the evening came, and every step can be run again:
#   Start     services on, cards still off
#   Reserve   every device of the evening, and of also.csv, gets a reservation on both servers. Names go here
#   Cards     cards on. The server is home, and is left alone from then on
# Without -Go a step says what it would do, and changes nothing.
param(
  [Parameter()][string]$Scope,               # the network, such as 192.0.2.0
  [Parameter()][int]$Prefix,                 # its prefix length, typed by hand, such as 24
  [ValidateSet('Look', 'Fence', 'Silence', 'Start', 'Reserve', 'Cards')][string]$Step = 'Look',
  [string]$W1, [string]$W2,                  # the way forward: this machine and its partner, by short name. The way back has them from the note
  [string]$First, [string]$Last,             # T: the addresses that only Tenko may give
  [switch]$Go,
  [switch]$TenkoIsSilent,                    # the way back: your word that Tenko's scope is off, or its port 67 shut, or its power cut
  [string]$Without)                          # the way back: the server that is dead
$env:PSModulePath = "$PSHOME\Modules"        # first of all: no module from the administrator's own documents
$global:ErrorActionPreference = 'Stop'       # global, or it does not reach the DHCP commands
$dir = Join-Path $env:ProgramFiles 'TenkoMove'
$dry = 'Nothing is changed. The same line with -Go does it'
if ($env:TENKO_MOVE_WORDS) { try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { $null = $_ } }      # the guide reads these words: each sign is written as it is, and an error is folded by signs, not by cells (measured). A step typed by hand writes as its console does

function ToInt($ip) { $b = ([ipaddress]"$ip").GetAddressBytes(); [array]::Reverse($b); [long][BitConverter]::ToUInt32($b, 0) }
function ToIp([long]$n) { $b = [BitConverter]::GetBytes([uint32]$n); [array]::Reverse($b); ([ipaddress]::new([byte[]]$b)).ToString() }
function Net($ip) { $n = 32 - $Prefix; ((ToInt $ip) -shr $n) -shl $n }
function At($s) { "\\$s\$($dir.Replace(':', '$'))" }      # the folder of this file on that server
function Now { Get-Date -Format HH:mm:ss }
function Group-On($rows, $key) { $h = [ordered]@{}; foreach ($r in $rows) { $k = "$($r.$key)"; if (-not $h.Contains($k)) { $h[$k] = [Collections.ArrayList]@() }; $null = $h[$k].Add($r) }; $h }      # Group-Object is slow at 2,000

# ---- what a server says
function Get-Clear($text) { "$text" -replace '[\p{C}\p{Zl}\p{Zp}\u00AD]', ' ' }      # a text of Windows as it is shown: on one line
function Get-CardLine($s, $names, $line) {      # $line for each card, its name at <card>. Somebody pastes it, so only a usual name stands there. Letters with a capital and a small form alone: a code page can write another one as a sign (measured). At most 79: the line is not folded, and no row of a window of 80 cells or more holds a name alone
  $names | ForEach-Object { if ($_ -cmatch '^[\p{Lu}\p{Ll}0-9 _.()#-]{1,79}\z') { $line.Replace('<card>', $_) } else { "Turn on each card with an unusual name in the DHCP console: $s, Add/Remove Bindings." } } | Select-Object -Unique
}
function Get-Card($s) { @(Get-DhcpServerv4Binding -ComputerName $s | Where-Object { $_.BindingState } | ForEach-Object { "$($_.InterfaceAlias)" } | Select-Object -Unique) }
function Set-Card($s, $names, [bool]$on) {
  foreach ($n in $names) { Set-DhcpServerv4Binding -ComputerName $s -InterfaceAlias $n -BindingState $on }
  $is = @(Get-Card $s); $bad = @($names | Where-Object { ($is -contains $_) -ne $on })
  if ($bad -or (-not $on -and $is)) { throw "$s, cards that did not turn $(if ($on) { 'on' } else { 'off' }): $(Get-Clear "$bad $is")" }
  "$(Now) ${s}: cards on: $(if ($is) { Get-Clear ($is -join ', ') } else { 'none' })"
}
function On-Server($s, $block, $with) {      # remoting only to the partner: Windows can refuse a server that calls itself (measured in the lab)
  if ("$s".Split('.')[0] -eq $env:COMPUTERNAME) { & $block $with } else { Invoke-Command -ComputerName $s -ScriptBlock $block -ArgumentList @($with) }
}
function Get-Service67($s) {      # Off: how many seconds that server's clock is ahead of this machine's
  $x = On-Server $s { $env:PSModulePath = "$PSHOME\Modules"; $x = Get-Service DHCPServer; [pscustomobject]@{ Status = "$($x.Status)"; Start = "$($x.StartType)"; Port67 = @(Get-NetUDPEndpoint -LocalPort 67 -ErrorAction SilentlyContinue).Count; Utc = [datetime]::UtcNow.Ticks } }
  $x | Add-Member -NotePropertyName Off -NotePropertyValue ([math]::Round(($x.Utc - [datetime]::UtcNow.Ticks) / 1e7)) -PassThru
}
function Start-One($s, $start) {      # on, with the start type of the note. A service that has just started does not answer at once
  On-Server $s { param($start) $env:PSModulePath = "$PSHOME\Modules"; Set-Service DHCPServer -StartupType $start -ErrorAction Stop; Start-Service DHCPServer -ErrorAction Stop } $start
  for ($i = 0; $i -lt 30; $i++) { try { $null = Get-DhcpServerv4Scope -ComputerName $s; break } catch { Start-Sleep 1 } }
  $x = Get-Service67 $s; if ($x.Status -ne 'Running' -or $x.Start -ne $start) { throw "the service on $s is $($x.Status), $($x.Start), and not Running, $start" }
}
function Stop-One($s) { On-Server $s {      # DHCPServer, never Dhcp
  $env:PSModulePath = "$PSHOME\Modules"; Set-Service DHCPServer -StartupType Disabled -ErrorAction Stop; Stop-Service DHCPServer -Force -ErrorAction Stop
  # Windows writes the registry to disk later. A power cut 32 s after the silence brought the server back with its service and its cards on (measured in the lab)
  $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM'); $x = [object].Assembly.GetType('Microsoft.Win32.Win32Native').GetMethod('RegFlushKey', [Reflection.BindingFlags]'NonPublic,Static').Invoke($null, @($k.Handle)); $k.Close()
  if ($x) { throw "stopped, but not written to disk: RegFlushKey says $x" } } }
function Get-Pool($s) { $v4 = @(Get-DhcpServerv4Scope -ComputerName $s -ScopeId $Scope)[0]; [pscustomobject]@{ From = ToInt $v4.StartRange; To = ToInt $v4.EndRange; Lease = $v4.LeaseDuration } }
function Get-Fence($s) { @(Get-DhcpServerv4ExclusionRange -ComputerName $s -ScopeId $Scope | ForEach-Object { [pscustomobject]@{ From = ToInt $_.StartRange; To = ToInt $_.EndRange } }) }
function Test-Fence($s, $from, $to) { @(Get-Fence $s | Where-Object { $_.From -le (ToInt $from) -and $_.To -ge (ToInt $to) }).Count -gt 0 }
function Get-Held($s) { $h = @{}; foreach ($r in Get-DhcpServerv4Reservation -ComputerName $s -ScopeId $Scope) { $h["$($r.IPAddress)"] = "$($r.ClientId)".ToLower() }; $h }

# ---- the evening's folder, and also.csv
function Get-Pair {      # the names of the two servers, from the newest note on this machine
  $n = @(Get-ChildItem -Path "$dir\evening*\note.json" | Sort-Object { $_.Directory.Name -eq 'evening' }, { $_.Directory.Name -replace '^.*?-(\d+-\d+)$', '$1' } -Descending)[0]
  if ($n) { try { @((Get-Content -LiteralPath $n.FullName -Raw | ConvertFrom-Json).servers | ForEach-Object { $_.name } | Where-Object { $_ }) } catch { } }      # Read-Evening says what is wrong with it
}
function Read-Evening {      # what each living server has. No folder evening: it is home
  foreach ($s in @($servers | Where-Object { $_ -ne $Without })) {
    $e = "$(At $s)\evening"; $note = $null
    if (-not (Test-Path -LiteralPath (At $s))) { throw "STOP, $s does not answer, or has no folder $dir. Is it dead, on the way back: -Without $s" }
    if (Test-Path -LiteralPath $e) {
      try { $note = Get-Content -LiteralPath "$e\note.json" -Raw | ConvertFrom-Json } catch { }
      if (@($note.servers | Where-Object { $_.name -eq $s }).Count -ne 1) { throw "STOP, $s has a folder evening, but no note in it that can be read. Copy note.json there from the other server. Neither has one: the runbook, 'That does not work either'" }
      if ("$($note.scope)/$($note.prefix)" -ne "$Scope/$Prefix") { throw "STOP, the note on $s is about $($note.scope)/$($note.prefix) and not $Scope/$Prefix" }
    }
    [pscustomobject]@{ Name = $s; Note = $note; Mine = @($note.servers | Where-Object { $_.name -eq $s })[0]; List = "$e\way-back.csv"; HasList = Test-Path -LiteralPath "$e\way-back.csv"
      Undone = @(Get-ChildItem -Path (At $s) -Directory -Filter 'evening-undone-*' | ForEach-Object { $_.Name }) }
  }
}
function Close-Evening($s, $as) {      # the cards are on already, so this never stops anything
  try { if (Test-Path -LiteralPath "$(At $s)\evening") { Rename-Item -LiteralPath "$(At $s)\evening" -NewName $as }; "$(Now) ${s}: service and cards on, and it is left alone from now on" }
  catch { "$(Now) $s IS ON, but its folder evening cannot be renamed. Close the files in it, then rename it by hand to $as" }
}
function Get-Taken {      # what no row of also.csv may name: the routers and the DNS servers of the options, and every address of the two servers
  @(foreach ($s in $servers) {
    foreach ($by in @{}, @{ ScopeId = $Scope }) { Get-DhcpServerv4OptionValue -ComputerName $s -All @by | Where-Object { $_.OptionId -in 3, 6 } | ForEach-Object { $_.Value } }
    On-Server $s { $env:PSModulePath = "$PSHOME\Modules"; Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | ForEach-Object { $_.IPAddress } }
  }) | ForEach-Object { "$_" } | Select-Object -Unique      # new texts: what Windows adds to one that comes from the partner would stand in the note
}
function Get-Also {      # also.csv: the devices that got an address while Tenko served. A bad row stops the step before anything is changed
  $rows = @{}; $bad = @(); $say = @(); $taken = $(if ($open) { $open[0].Note.taken } else { Get-Taken })      # while an evening is open the options cannot be read: the note has them
  foreach ($s in @($all | ForEach-Object { $_.Name })) {
    $f = "$(At $s)\also.csv"; $n = 0; $count = 0; $head = $false
    if (-not (Test-Path -LiteralPath $f)) { $say += "also.csv on ${s}: there is no such file, 0 devices"; continue }
    foreach ($line in @(Get-Content -LiteralPath $f)) {
      $n++; if (-not "$line".Trim()) { continue }
      $a, $c = @("$line,".Replace('"', '').Split(',') | ForEach-Object { $_.Trim().ToLower().Replace(':', '-') })[0, 1]
      if (-not $head) { $head = $true; if ("$a,$c" -ne 'address,client') { $bad += "$s line ${n}: '$line'. The first line is address,client with a comma" }; continue }
      $why = $(if ($a -notmatch '^\d+(\.\d+){3}$' -or "$($a -as [ipaddress])" -ne $a -or (Net $a) -ne (ToInt $Scope)) { "no address of $Scope/$Prefix" }
        elseif ($taken -contains $a) { 'it is the address of a router, of a DNS server or of one of the two servers' }
        elseif ($c -notmatch '^([0-9a-f]{2}-)+[0-9a-f]{2}$') { 'the client is not octets such as aa-bb-cc-dd-ee-ff' }
        elseif ($c -match '^(01(-..){6}|ff(-..){4}-00-0[1-4]-.+)$') { 'leave out the first octet of the client: Windows does not use it' })
      if ($why) { $bad += "$s line ${n}: '$line'. $why" } else { $count++; if ($rows["$a $c"] -notcontains $s) { $rows["$a $c"] = [array]$rows["$a $c"] + $s } }
    }
    $say += "also.csv on ${s}: $(if (-not $n) { 'the file is empty, ' })$count devices"
  }
  if ($bad) { throw "STOP, also.csv has rows that cannot be used. Mend or delete them, the rest is not read without them. Nothing is changed`n$($bad -join "`n")" }
  if (@($rows.Values | Where-Object { @($_).Count -lt $all.Count })) { $say += 'Note: also.csv is not the same on both servers. Every row of both is used' }
  @{ Say = $say; Rows = @($rows.Keys | ForEach-Object { [pscustomobject]@{ address = $_.Split(' ')[0]; client = $_.Split(' ')[1] } }) }
}

# ---- the way forward
function Assert-Forward {      # the wrong network is refused, and a pair where the way back could not start
  if ($servers.Count -ne 2) { throw 'STOP, no evening is open here. The way forward needs -W1 and -W2' }
  if ($Step -ne 'Look' -and $env:COMPUTERNAME -ne $servers[0]) { throw "STOP, run $Step on $($servers[0])" }
  if (-not @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.PrefixLength -eq $Prefix -and (Net $_.IPAddress) -eq (ToInt $Scope) })) { throw "STOP, no card of this machine stands in $Scope/$Prefix. Wrong machine, or the scope or the prefix is wrong" }
  foreach ($s in $servers) {
    $f = "$(At $s)\$(Split-Path $PSCommandPath -Leaf)"
    if (-not (Test-Path -LiteralPath $f) -or (Get-FileHash $f).Hash -ne (Get-FileHash $PSCommandPath).Hash) { throw "STOP, $s does not have this same file in $dir. The way back must be able to start there" }
    $on = @(Get-DhcpServerv4Scope -ComputerName $s | Where-Object { "$($_.State)" -eq 'Active' } | ForEach-Object { "$($_.ScopeId)" })
    if ("$on" -ne $Scope) { throw "STOP, the active scopes on $s are: $on. It must be $Scope and no other, for the silence hits them all" }
    $r = @(Get-DhcpServerv4Failover -ComputerName $s | Where-Object { @($_.ScopeId | ForEach-Object { "$_" }) -contains $Scope })
    $other = "$($servers | Where-Object { $_ -ne $s })"
    if ($r.Count -ne 1 -or "$($r[0].PartnerServer)".Split('.')[0] -ne $other) { throw "STOP, $s shares $Scope with '$(@($r | ForEach-Object { $_.PartnerServer }) -join ', ')' and not with $other" }
  }
}
function Get-State($s) { "$(@(Get-DhcpServerv4Failover -ComputerName $s | Where-Object { @($_.ScopeId | ForEach-Object { "$_" }) -contains $Scope })[0].State)" }
function Wait-Pair($names) {      # on is not serving: a server that starts while its partner is dead answers nobody in Startup (measured in the lab: 120 s). Throws nothing, says what is so
  $clock = [Diagnostics.Stopwatch]::StartNew()
  foreach ($s in $names) {
    $was = ''; $i = 0; $end = $false
    do {
      Start-Sleep 5; $i++; $is = try { Get-State $s } catch { "not read: $_" }; if (-not $is) { $is = 'not read: this network is in no pair there' }
      if ($is -in 'Normal', 'CommunicationInterrupted', 'PartnerDown', 'ResolutionInterrupted', 'ConflictDone') { $end = $true; "$(Now) $s serves, its pair is $is" }
      elseif ($is -like 'Recover*') { $end = $true; "$(Now) ${s}: its pair is $is. It serves when that is Normal, about the pair's MaxClientLeadTime from now, if the other server lives. Until then only that one can" }
      elseif ($is -ne $was) { $was = $is; "$(Now) ${s}: its pair is $is. $(if ($is -like 'not read*') { 'So it is not known whether it answers' } else { 'It answers NOBODY yet' }). Wait here, two to five minutes when the other server is dead" }
    } until ($end -or $i -ge 120 -or $clock.Elapsed.TotalMinutes -ge 10)
    if (-not $end) { "$(Now) $s MAY ANSWER NOBODY: its pair is still $is. The runbook, 'One server is dead'" }
  }
}
function Get-Policy {      # the policies that are on and do something, of every server. Windows leaves one that does nothing behind when its option is taken away. What it gives is asked for by its name: -All alone does not show it (measured)
  try { foreach ($s in $servers) { foreach ($level in 'server', 'scope') {
    $by = @{ ComputerName = $s }; if ($level -eq 'scope') { $by.ScopeId = $Scope; if ((Get-DhcpServerv4Scope @by).ActivatePolicies -eq $false) { continue } }      # all of the scope turned off at once. What the same switch of the server does to a scope is not documented, so that one is not asked
    foreach ($p in @(Get-DhcpServerv4Policy @by | Where-Object { $_.Enabled })) {
      $codes = @(Get-DhcpServerv4OptionValue @by -PolicyName $p.Name -All | ForEach-Object { [int]$_.OptionId } | Select-Object -Unique)
      $own = @(if ($level -eq 'scope' -and (Get-DhcpServerv4PolicyIPRange @by -Name $p.Name)) { 'an address range' }; if ($codes -contains 51 -or "$($p.LeaseDuration)" -notin '', '00:00:00') { 'a lease time' }; if ($codes -contains 81) { 'DNS settings (a suffix counts)' }) -join ' and '
      if ($own -or $codes) { [pscustomobject]@{ Server = $s; Level = $level; Codes = $codes; Own = $own; Text = "the policy `"$(Get-Clear $p.Name)`" on the $level" } }
    } } } } catch { throw (Get-Clear $_) }      # Windows' own reason can hold the policy's name
}
function Show-Policy {      # one that only gives options stops nothing
  Get-Policy | Where-Object { -not $_.Own } | ForEach-Object { "$($_.Server): $($_.Text). Windows gives its devices other options ($($_.Codes -join ', ')), and Tenko will not" }
}
function Get-Unfit {      # what the silence hits too, and what Tenko would not do the same
  Get-Policy | Where-Object { $_.Own } | ForEach-Object { "$($_.Server) has $($_.Text), with $($_.Own) of its own: Tenko would not do the same. If nobody needs it, take it away or turn it off in the DHCP console, under Policies. Else this network cannot move yet" }
  foreach ($s in $servers) {
    if (@(Get-DhcpServerv6Scope -ComputerName $s) + @(Get-DhcpServerv4MulticastScope -ComputerName $s) | Where-Object { $_ -and "$($_.State)" -ne 'InActive' }) { "$s has an IPv6 or a multicast scope: the silence hits it too" }
    $f = Get-DhcpServerv4FilterList -ComputerName $s; if ($f.Allow -or $f.Deny) { "$s has a filter list on: Tenko would not do the same" }
    $off = (Get-Service67 $s).Off; if ([math]::Abs($off) -gt 60) { "the clock of $s is $off seconds from this machine's: the end of a lease cannot be judged" }
  }
}
function Get-Row {      # every reservation and lease of both servers
  foreach ($s in $servers) {
    foreach ($r in @(Get-DhcpServerv4Reservation -ComputerName $s -ScopeId $Scope)) { [pscustomobject]@{ server = $s; address = "$($r.IPAddress)"; client = "$($r.ClientId)".ToLower(); kind = 'reserved'; ends = [datetime]::MaxValue; name = "$($r.Name)" } }
    foreach ($r in @(Get-DhcpServerv4Lease -ComputerName $s -ScopeId $Scope -AllLeases | Where-Object { "$($_.AddressState)" -in 'Active', 'Expired' })) {
      [pscustomobject]@{ server = $s; address = "$($r.IPAddress)"; client = "$($r.ClientId)".ToLower(); kind = 'lease'; ends = $(if ($r.LeaseExpiryTime) { $r.LeaseExpiryTime } else { [datetime]::MaxValue }); name = "$($r.HostName)" } } }
}
function Resolve-Row($rows) {      # an ended lease can still read Active: the end time decides, not the state
  $at = Get-Date; $two = [ordered]@{}; $one = @(); $keep = @(); $moves = @(); $lone = @()
  foreach ($g in (Group-On $rows 'address').Values) {
    $live = @($g | Where-Object { $_.ends -gt $at })
    if (@($live | ForEach-Object { $_.client } | Select-Object -Unique).Count -gt 1) { $two[$g[0].address] = "$($g[0].address): $(@($live | ForEach-Object { "$($_.client) ($($_.kind) on $($_.server))" }) -join ', ')" }
    else { $one += @($g | Sort-Object ends -Descending)[0] }      # the reservation, else the row that ends last
    foreach ($c in (Group-On @($g | Where-Object { $_.kind -eq 'reserved' }) 'client').Values) { if ($c.Count -ne 2) { $lone += "$($c[0].address) for $($c[0].client), on $($c[0].server) alone" } }
  }
  foreach ($g in (Group-On $one 'client').Values) {
    $of = @($g | Sort-Object ends -Descending); $keep += $of[0]
    $moves += @($of | Select-Object -Skip 1 | Where-Object { $_.ends -gt $at } | ForEach-Object { "$($_.client) has $($_.address) now, and gets $($of[0].address)" })
  }
  @{ Keep = $keep; Two = $two; Moves = $moves; Lone = $lone }
}
function Show-Left($v) {
  $v.Two.Values | ForEach-Object { "LEFT OUT, two devices for one address: $_. Neither has a pin; the address is given to nobody" }
  $v.Moves | ForEach-Object { "Note: $_, once" }
}
function Export-Pin($rows, $file) {      # the file for Tenko's import
  $rows | ForEach-Object { $mac = $_.client.Length -eq 17      # six octets
    [pscustomobject]@{ address = $_.address; interface = 'eth0'; mode = 'reserved'; host = "pin-$($_.address)".Replace('.', '-'); mac = $(if ($mac) { $_.client })
      # Windows leaves out the first octet of any other identifier: a guess, ff before four octets and a DUID, else 00
      client_id = $(if (-not $mac) { $(if ($_.client -match '^(..-){4}00-0[1-4]-') { 'ff-' } else { '00-' }) + $_.client }) }
  } | Export-Csv $file -NoTypeInformation -Encoding UTF8
}
function Get-Option($s) {      # one line for each option of the server, the scope and each reservation, with its whole value
  $at = @(@{ On = 'server'; By = @{} }, @{ On = 'scope'; By = @{ ScopeId = $Scope } }) + @(Get-DhcpServerv4Reservation -ComputerName $s -ScopeId $Scope | ForEach-Object { @{ On = "reservation $($_.IPAddress)"; By = @{ ReservedIP = "$($_.IPAddress)" } } })
  foreach ($l in $at) { $by = $l.By; foreach ($o in @(Get-DhcpServerv4OptionValue -ComputerName $s -All @by)) { if ($o) {
    "$($l.On): $($o.OptionId) $($o.Name)$(if ($o.VendorClass) { ", vendor class $($o.VendorClass)" })$(if ($o.UserClass) { ", user class $($o.UserClass)" }) = $($o.Value -join ' ')" } } }
}
function Show-Look {
  Get-Unfit | ForEach-Object { "STOP, $_" }; Show-Policy
  foreach ($s in $servers) {
    $x = Get-Service67 $s; $c = @(Get-Card $s)
    "$(Now) ${s}: service $($x.Status), $($x.Start); clock $($x.Off) s from this machine's; pair $(Get-State $s); lease $((Get-Pool $s).Lease); conflict detection $((Get-DhcpServerSetting -ComputerName $s).ConflictDetectionAttempts)"
    "  cards on: $($c -join ', ')"
    "by hand, only while Tenko has never served: $(@(Get-CardLine $s $c "Set-DhcpServerv4Binding -ComputerName $s -InterfaceAlias '<card>' -BindingState `$true") -join '; ')"
    $d = Get-DhcpServerv4DnsSetting -ComputerName $s -ScopeId $Scope; "  names: updates $($d.DynamicUpdates), protection $($d.NameProtection), delete at the end $($d.DeleteDnsRROnLeaseExpiry)"
    "  kept out: $(@(Get-Fence $s | ForEach-Object { "$(ToIp $_.From) to $(ToIp $_.To)" }) -join ', ')"
  }
  $o1 = @(Get-Option $servers[0]); $o2 = @(Get-Option $servers[1])
  "Options on $($servers[0]): type the same in Tenko, but not 51 (the lease time) and 81 (Windows' own switch for the names)"; $o1 | ForEach-Object { "  $_" }
  $o1 | Where-Object { $o2 -notcontains $_ } | ForEach-Object { "STOP, an option on $($servers[0]) alone: $_. Make the two servers equal in Windows first" }
  $o2 | Where-Object { $o1 -notcontains $_ } | ForEach-Object { "STOP, an option on $($servers[1]) alone: $_. Make the two servers equal in Windows first" }
  $o1 + $o2 | Select-Object -Unique | Where-Object { $_ -match '^[^:]+: 43 ' -and $_ -notmatch ', vendor class ' } | ForEach-Object { "RAW OPTION 43, $($_.Split(':')[0]): Tenko sends it only to a device that asks for it. Try one such device (runbook)" }
  $rows = @(Get-Row); $v = Resolve-Row $rows
  $v.Lone | ForEach-Object { "STOP, a reservation on one server only: $_. Make the two servers equal in Windows first" }
  $v.Two.Values | ForEach-Object { "STOP, two devices for one address: $_. Mend it in Windows first" }
  $v.Moves | ForEach-Object { "Note: $_, once" }
  Export-Pin $v.Keep (Join-Path $dir 'pins-preview.csv'); "$($v.Keep.Count) devices, in pins-preview.csv: for Tenko's preview, never to apply"
  # the longest run of addresses that no row and no exclusion touches, on either server
  $busy = @{}; foreach ($ip in @($rows | ForEach-Object { $_.address }) + @(foreach ($s in $servers) { Get-DhcpServerv4Lease -ComputerName $s -ScopeId $Scope -AllLeases | ForEach-Object { "$($_.IPAddress)" } })) { $busy[(ToInt $ip)] = 1 }
  foreach ($s in $servers) { foreach ($x in Get-Fence $s) { for ($n = $x.From; $n -le $x.To; $n++) { $busy[$n] = 1 } } }
  $pool = Get-Pool $servers[0]; $run = 0; $best = 0; $to = 0
  for ($n = $pool.From; $n -le $pool.To; $n++) { if ($busy[$n]) { $run = 0 } else { $run++; if ($run -ge $best) { $best = $run; $to = $n } } }
  "Pool $(ToIp $pool.From) to $(ToIp $pool.To). Longest free run: $(if ($best) { "$(ToIp ($to - $best + 1)) to $(ToIp $to), $best addresses" } else { 'none' })"
}

function Get-Used {      # rows of either server inside T
  $f = ToInt $First; $l = ToInt $Last
  @(foreach ($s in $servers) { Get-DhcpServerv4Lease -ComputerName $s -ScopeId $Scope -AllLeases; Get-DhcpServerv4Reservation -ComputerName $s -ScopeId $Scope }) | ForEach-Object { "$($_.IPAddress)" } | Where-Object { $n = ToInt $_; $n -ge $f -and $n -le $l } | Select-Object -Unique
}
function Get-Answering {      # who answers at an address of T, though Windows has no row for it
  $ips = @(for ($n = ToInt $First; $n -le (ToInt $Last); $n++) { ToIp $n })
  $ping = @(Test-Connection -ComputerName $ips -Count 1 -AsJob | Wait-Job | Receive-Job | Where-Object { $_.StatusCode -eq 0 } | ForEach-Object { "$($_.Address)" })
  $arp = @(Get-NetNeighbor -AddressFamily IPv4 | Where-Object { "$($_.State)" -notin 'Unreachable', 'Incomplete' -and $ips -contains "$($_.IPAddress)" } | ForEach-Object { "$($_.IPAddress)" })
  $ping + $arp | Select-Object -Unique
}
function Add-Fence {
  $pool = Get-Pool $servers[0]; $f = ToInt $First; $l = ToInt $Last; $todo = @(); $done = @()
  if ($f -gt $l -or $f -lt $pool.From -or $l -gt $pool.To) { throw 'STOP, T is not inside the pool. Nothing is changed' }
  foreach ($s in $servers) {
    $x = @(Get-Fence $s | Where-Object { $_.From -le $l -and $_.To -ge $f })
    if (-not $x) { $todo += $s } elseif ($x.Count -gt 1 -or $x[0].From -ne $f -or $x[0].To -ne $l) { throw "STOP, $s keeps $(ToIp $x[0].From) to $(ToIp $x[0].To) out already. Nothing is changed" }
  }
  if (-not $todo) { return "$(Now) fence: done, it stands already on $($servers -join ' and ')" }
  $used = @(Get-Used) + @(Get-Answering); if ($used) { throw "STOP, T is in use: $($used -join ', '). Nothing is changed" }
  "$First to $Last will be kept out on $($todo -join ' and ')"
  if (-not $Go) { return $dry }
  try {
    foreach ($s in $todo) { Add-DhcpServerv4ExclusionRange -ComputerName $s -ScopeId $Scope -StartRange $First -EndRange $Last; $done += $s }
    Start-Sleep 60; $used = @(Get-Used); if ($used) { throw "T is in use now: $($used -join ', ')" }      # an offer made just before is taken by now
  } catch {
    $why = $_; foreach ($s in $done) { try { Remove-DhcpServerv4ExclusionRange -ComputerName $s -ScopeId $Scope -StartRange $First -EndRange $Last } catch { "STILL KEPT OUT on ${s}: $_" } }
    throw "STOP, $why. What this run kept out is taken away again"
  }
  "$(Now) fence: done, $($servers -join ' and ') keep out $First to $Last"
}

function Undo-Silence($note) {      # Tenko has not spoken: everything on again, and the evening's files are put aside
  $on = @()
  foreach ($n in $note.servers) {
    try { Start-One $n.name $n.start; Set-Card $n.name $n.cards $true } catch { "$(Now) STILL SILENT: $($n.name): $_. When it answers: -Step Cards -TenkoIsSilent -Go turns its cards on"; continue }
    Close-Evening $n.name "evening-undone-$($note.stamp)"; $on += $n.name
  }
  Wait-Pair $on
}
function Start-Silence {
  $unfit = @(Get-Unfit); if ($unfit) { throw "STOP, $($unfit -join '; '). Nothing is changed" }
  $note = [pscustomobject]@{ stamp = Get-Date -Format yyyyMMdd-HHmmss; scope = $Scope; prefix = $Prefix; first = $First; last = $Last; taken = @(Get-Taken); servers = @(foreach ($s in $servers) {
    $x = Get-Service67 $s; $c = @(Get-Card $s); $state = Get-State $s
    if ($x.Status -ne 'Running' -or $x.Start -eq 'Disabled') { throw "STOP, the service on $s is $($x.Status), $($x.Start). Nothing is changed" }
    if ($state -ne 'Normal') { throw "STOP, the pair is $state on $s. Nothing is changed" }
    if (-not $c) { throw "STOP, $s has no card on. Nothing is changed" }
    if (-not (Test-Fence $s $First $Last)) { throw "STOP, $s does not keep $First to $Last out: run Fence. Nothing is changed" }
    [pscustomobject]@{ name = $s; cards = $c; start = $x.Start } }) }
  $home1 = @(Get-ChildItem -Path $dir -Directory -Filter 'evening-home-*' | Sort-Object Name -Descending)[0]; $old = @()      # read now: nothing may fail after the silence
  if ($home1) { try { $old = @(Import-Csv "$($home1.FullName)\way-back.csv") } catch { "Note: the list in $($home1.Name) cannot be read, so no OLD PIN is named. Compare Tenko's hosts pin-... with pins.csv" } }
  if (-not $Go) {
    foreach ($n in $note.servers) { "$($n.name): cards off: $(Get-Clear ($n.cards -join ', ')). Then its service is stopped and disabled, now $($n.start)" }
    $v = Resolve-Row @(Get-Row); "The list has $($v.Keep.Count) devices now"; Show-Left $v; return $dry
  }
  $json = $note | ConvertTo-Json -Depth 4
  try {
    foreach ($s in $servers) {      # before the first card goes off: the way back reads this, not the memory of this window
      $e = "$(At $s)\evening"; $null = New-Item -ItemType Directory -Path "$e-new" -Force; Set-Content -LiteralPath "$e-new\note.json" -Value $json -Encoding UTF8
      if (@((Get-Content -LiteralPath "$e-new\note.json" -Raw | ConvertFrom-Json).servers).Count -ne 2) { throw "the note on $s cannot be read back" }
      Rename-Item -LiteralPath "$e-new" -NewName evening      # so that a folder evening has its note
    }
    foreach ($n in $note.servers) { Set-Card $n.name $n.cards $false }
    "$(Now) nobody serves. The list is read in five seconds"
    Start-Sleep 5
    $v = Resolve-Row @(Get-Row); if (-not $v.Keep) { throw 'the list is empty' }
    $here = "$(At $servers[0])\evening"; $there = "$(At $servers[1])\evening"
    $v.Keep | Select-Object address, client, kind, @{ n = 'ends'; e = { $_.ends.ToString('s') } }, name | Export-Csv "$here\way-back.csv" -NoTypeInformation -Encoding UTF8
    Export-Pin $v.Keep "$here\pins.csv"
    foreach ($f in 'way-back.csv', 'pins.csv') {
      Copy-Item "$here\$f" "$there\$f"; $sum = (Get-FileHash "$here\$f").Hash.ToLower()
      if ($sum -ne (Get-FileHash "$there\$f").Hash -or @(Import-Csv "$here\$f").Count -ne $v.Keep.Count) { throw "$f is not whole on both servers" }
    }
    foreach ($s in $servers) {
      Stop-One $s; $x = Get-Service67 $s; if ($x.Status -ne 'Stopped' -or $x.Start -ne 'Disabled' -or $x.Port67) { throw "the service on $s is $($x.Status), $($x.Start), port 67 open: $($x.Port67)" }
    }
  } catch { $why = $_; "$(Now) STOP, do not go on in Tenko. Everything is being turned on again: $why"; Undo-Silence $note; throw "STOP, $why. Do not go on in Tenko" }
  Show-Left $v
  $of = @{}; foreach ($p in $v.Keep) { $of[$p.client] = $p.address }
  foreach ($p in $old) { if (($of[$p.client] -and $of[$p.client] -ne $p.address) -or $v.Two.Contains($p.address)) { "OLD PIN: delete the host pin-$($p.address.Replace('.', '-')) in Tenko before the import. It is not that device's address any more" } }
  "SHA-256 of pins.csv: $sum"
  "silent since $(Now), $($v.Keep.Count) devices"
}

# ---- the way back
function Get-Want($also) {      # the evening's list, and also.csv, each pair of address and device once
  $list = @(Import-Csv @($open | Where-Object { $_.HasList })[0].List); if (-not $list) { throw 'STOP, the list is empty' }
  $seen = @{}; foreach ($p in $list + $also.Rows) { $k = "$($p.address) $($p.client)"; if (-not $seen[$k]) { $seen[$k] = 1; $p } }
}
function Show-Double($want, $out) {      # as on the way forward: one address, two devices in the lists, goes to neither
  foreach ($g in @((Group-On $want 'address').Values)) { if ($g.Count -gt 1) {
    $ip = "$($g[0].address)"; $who = @($g | ForEach-Object { $_.client }) -join ' and '
    if ($null -eq $out) { "STOP, $ip has two devices in the lists: $who. Mend also.csv now, or it goes to neither"; continue }
    $out[$ip] = 1; "$ip has two devices in the lists: $who. It is reserved for neither, and kept out"
  } }
}
function Get-Risk($s, $ips) {      # which of them this server can give to somebody: in the pool, and not kept out
  $pool = Get-Pool $s; $out = @(Get-Fence $s)
  @($ips | Where-Object { $n = ToInt $_; $n -ge $pool.From -and $n -le $pool.To -and -not @($out | Where-Object { $_.From -le $n -and $_.To -ge $n }) })
}
function Get-Missing($want, $s) { $h = Get-Held $s; Get-Risk $s @($want | Where-Object { $h[$_.address] -ne $_.client } | ForEach-Object { $_.address }) }
function Assert-Running { foreach ($o in $open) { $x = Get-Service67 $o.Name; if ($x.Status -ne 'Running') { throw "STOP, the service on $($o.Name) is $($x.Status): run Start first" } } }
function Start-Windows {
  if (-not $full) { return 'Tenko never served: go on with Cards' }
  foreach ($o in $open) { $x = Get-Service67 $o.Name; "$($o.Name): the service is $($x.Status), $($x.Start). It will be Running, $($o.Mine.start), with its cards off" }
  if (-not $Go) { return $dry }
  foreach ($o in $open) {
    Start-One $o.Name $o.Mine.start
    $on = @(Get-Card $o.Name); if ($on) { Set-Card $o.Name $on $false; throw "STOP, $($o.Name) had a card on. It is off again. Look at who got an address meanwhile, then run Start once more" }
    "$(Now) $($o.Name): service on, cards off"
  }
}
function Add-Back {
  if (-not $full) { return 'Tenko never served: nothing to reserve, go on with Cards' }
  Assert-Running; $also = Get-Also; $also.Say; $want = @(Get-Want $also); $t = $open[0].Note; $living = @{}; $out = [ordered]@{}; $todo = @{}
  foreach ($a in $all) {      # every living lease on every server that lives, by that server's own clock, before the first reservation
    $at = (Get-Date).AddSeconds((Get-Service67 $a.Name).Off)
    foreach ($r in Get-DhcpServerv4Lease -ComputerName $a.Name -ScopeId $Scope -AllLeases) { if ("$($r.AddressState)" -eq 'Active' -and $r.LeaseExpiryTime -gt $at) { $living["$($r.IPAddress)"] = @($living["$($r.IPAddress)"]) + "$($r.ClientId)".ToLower() } }
  }
  Show-Double $want $out
  foreach ($p in $want) { if (-not $out.Contains($p.address) -and @($living[$p.address] | Where-Object { $_ -and $_ -ne $p.client })) { $out[$p.address] = 1; "$($p.address) is on lease to another device: Windows has served since the evening. It is reserved for nobody and kept out" } }
  foreach ($o in $open) {
    $held = Get-Held $o.Name; $todo[$o.Name] = @($want | Where-Object { -not $out.Contains($_.address) -and $held[$_.address] -ne $_.client })
    "$($o.Name): $($todo[$o.Name].Count) of $($want.Count) devices still need their reservation$(if (-not (Test-Fence $o.Name $t.first $t.last)) { ". It does not keep T out any more: $($t.first) to $($t.last) will be kept out again" })"
  }
  if (-not $Go) { return $dry }
  foreach ($o in $open) { if (-not (Test-Fence $o.Name $t.first $t.last)) { Add-DhcpServerv4ExclusionRange -ComputerName $o.Name -ScopeId $Scope -StartRange $t.first -EndRange $t.last } }
  foreach ($o in $open) {
    $row = 0
    foreach ($p in $todo[$o.Name]) {
      if ($out.Contains($p.address)) { continue }
      foreach ($try in 1, 2) {
        try { Add-DhcpServerv4Reservation -ComputerName $o.Name -ScopeId $Scope -IPAddress $p.address -ClientId $p.client -Description 'Tenko move'; $row = 0; break }
        catch {
          $why = $_; try { $null = Get-Pool $o.Name } catch { throw "STOP, $($o.Name) does not answer any more: $_. Run Reserve again. It is dead: -Without $($o.Name)" }      # the server, not the address
          if ($try -eq 2) { $out[$p.address] = 1; "$($o.Name) refuses $($p.address) for $($p.client): $why"; $row += @(Get-Risk $o.Name @($p.address)).Count }
        }
      }
      if ($row -gt 10) { throw "STOP, $($o.Name) refuses more than ten in a row. Nothing is kept out for them. Rows of also.csv: take them out of the file. Else it is the server: run Reserve again, or leave it out with -Without" }
    }
  }
  # one refused device must not keep the network dark: its address is given to nobody, and it gets a new one, once
  foreach ($ip in $out.Keys) {
    foreach ($o in $open) { try { if (Get-Risk $o.Name @($ip)) { Add-DhcpServerv4ExclusionRange -ComputerName $o.Name -ScopeId $Scope -StartRange $ip -EndRange $ip } } catch { "$($o.Name) does not keep $ip out: $_" } }
    if (-not @($open | Where-Object { Get-Risk $_.Name @($ip) })) {
      $h = @($open | ForEach-Object { (Get-Held $_.Name)[$ip] } | Where-Object { $_ } | Select-Object -Unique)
      "LEFT: $ip $(if ($h) { "stays with $h, for whom Windows had it reserved before. Nobody else gets it" } else { 'is given to nobody by the servers here (kept out, or outside the pool)' })" }
  }
  foreach ($o in $open) { $m = @(Get-Missing $want $o.Name); "$(Now) $($o.Name): $($want.Count - $m.Count) of $($want.Count) are reserved or given to nobody, $($out.Count) of them left"; if ($m) { throw "STOP, the cards stay off. Missing on $($o.Name): $($m -join ', ')" } }
}
function Complete-Back {
  if ($full) {
    Assert-Running; $also = Get-Also; $also.Say; $want = @(Get-Want $also)
    foreach ($o in $open) {
      $m = @(Get-Missing $want $o.Name); if ($m) { throw "STOP, run Reserve first. Missing on $($o.Name): $($m -join ', ')" }
      if (-not (Test-Fence $o.Name $o.Note.first $o.Note.last)) { throw "STOP, run Reserve first. $($o.Name) does not keep $($o.Note.first) to $($o.Note.last) out: devices use those addresses from Tenko" }
    }
  }
  foreach ($o in $open) { "$($o.Name): cards on: $(Get-Clear ($o.Mine.cards -join ', ')). Its service: Running, $($o.Mine.start)" }
  if (-not $Go) { return $dry }
  $dark = @(); $home2 = @()
  foreach ($o in $open) { try { Start-One $o.Name $o.Mine.start; Set-Card $o.Name $o.Mine.cards $true; $home2 += $o } catch { $dark += $o.Name; "$(Now) STILL SILENT: $($o.Name): $_" } }
  foreach ($o in $home2) { Close-Evening $o.Name "evening-$(if ($full) { 'home' } else { 'undone' })-$($o.Note.stamp)" }
  Wait-Pair @($home2 | ForEach-Object { $_.Name })
  if ($dark) { throw "STOP, still silent: $($dark -join ', '). Mend that, then run Cards again. It takes long: the runbook, 'STILL SILENT'" }
  "$(Now) back: done with $(@($open | ForEach-Object { $_.Name }) -join ' and ')$(if ($Without) { ". $Without is not home: when it lives again, run Look, Start, Reserve and Cards once more without -Without" })"
}

# ---- one step at a time
function Test-Held($s) {      # a step holds step.lock open to its end. Any other answer than a sharing violation: none runs there
  try { [IO.File]::Open("$(At $s)\step.lock", 'Open', 'Write', 'ReadWrite').Close(); $false } catch { $_.Exception.InnerException.HResult -eq 0x80070020 }
}
function Open-Lock {      # this server's own lock first, then a look at the partner's: two starts in one moment can both refuse, never both run
  $mine = $env:COMPUTERNAME; $far = @(@(Get-Pair) + $W1 + $W2 | Where-Object { $_ -and "$_".Split('.')[0] -notin $mine, "$Without".Split('.')[0] } | Select-Object -Unique)
  try { $file = [IO.File]::Open("$dir\step.lock", 'Create', 'Write', 'Read') }
  catch { throw "STOP, $(if (Test-Held $mine) { "a step runs already on $mine" } else { "$dir\step.lock cannot be written: $_" }). Nothing is changed" }
  $text = [Text.Encoding]::ASCII.GetBytes("$Step`r`n$(Get-Date -Format s)`r`n$PID`r`n$env:TENKO_MOVE_WORDS`r`n"); $file.Write($text, 0, $text.Length); $file.Flush()
  foreach ($s in $far) { if (Test-Held $s) { $file.Close(); throw "STOP, a step runs already on $s. Nothing is changed" } }
  $file
}

# ---- the guide: it reads, asks, and starts the steps above, each in a hidden window of its own. By itself it changes one thing in DHCP: the reservations that Add-Early asks for
$short = "powershell -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
$anew = 'everything is read anew'      # thrown to begin again from what Windows says now
$here = $env:COMPUTERNAME; $partner = $agreed = $warn = ''; $evening = $homeward = $mute = $shown = $false; $left = @{}      # evening: one is open. warn: what stands before a reason when a step has named a switch of this file. shown: the short line stands last already, or must not stand there. left: home, but the folder evening keeps its name
function Say($text) {      # folded at 100 cells, and what goes on stands four blanks further in than its line, but never a command: somebody pastes it. The window itself folds without a blank
  foreach ($line in "$text" -split '\r?\n') {
    $whole = $line -match '^ (powershell|icacls|rmdir) |^ +by hand, '; $in = "$([regex]::Match($line, '^(  ){0,9}'))    "
    while (-not $whole -and $line.Length -gt ($to = [math]::Max(50, 100 - ($line.Substring(0, [math]::Min(100, $line.Length)) -replace '[ -~]').Length))) {      # a sign outside ASCII can take two cells (measured)
      $at = $line.LastIndexOf(' ', $to); if ($at -le $in.Length) { $at = $to }; Write-Host $line.Substring(0, $at); $line = "$in$($line.Substring($at + ($line[$at] -eq ' ')))"
    }
    Write-Host $line
  }
}
function Show-Short { Say " $short"; $script:shown = $true }
function Write-Log($text) {
  $line = "$(Get-Date -Format s) $([Security.Principal.WindowsIdentity]::GetCurrent().Name) $text"
  foreach ($try in 1..5) { try { Add-Content -LiteralPath "$dir\log.txt" -Value $line -Encoding UTF8; return } catch { $why = $_; Start-Sleep -Milliseconds 200 } }      # another guide may write just now
  if (-not $evening) { throw "STOP, $dir\log.txt cannot be written: $why" }
  if (-not $mute) { $script:mute = $true; Say "log.txt cannot be written: $why. The guide goes on without it." }
}
function Ask($question) {
  try { $Host.UI.RawUI.FlushInputBuffer() } catch { $null = $_ }      # a key pressed while a step ran is no answer
  $script:shown = $false; $answer = "$(Read-Host $question)".Trim(); Write-Log "asked: $question. Answered: $answer"; $answer
}
function Get-Writer($f) {      # who may write in this folder, or in the script in it, but SYSTEM, Administrators, Windows' installer and the CREATOR OWNER of Program Files
  $write = [int][Security.AccessControl.FileSystemRights]'Write, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership' -bor 0x50000000      # and the two generic rights
  foreach ($p in $f, "$f\$(Split-Path $PSCommandPath -Leaf)" | Where-Object { Test-Path -LiteralPath $_ }) {
    foreach ($r in (Get-Acl -LiteralPath $p).Access | Where-Object { "$($_.AccessControlType)" -eq 'Allow' -and ([int]$_.FileSystemRights -band $write) }) {
      $sid = try { $r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { "$($r.IdentityReference)" }
      if ($sid -notin 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' -and -not ($sid -eq 'S-1-3-0' -and $r.IsInherited)) { [pscustomobject]@{ Sid = $sid; Name = "$($r.IdentityReference)"; Path = $p } }
    }
  }
}
function Protect-Folder($s) {      # SYSTEM and Administrators alone write here, the signed-in account reads: File Explorer runs without the administrator's rights
  $who = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; $f = At $s; $stop = ''
  if ((Get-Item -LiteralPath $f -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { $stop = "STOP, $f is a link. This line takes it away, in the Command Prompt:`n rmdir `"$f`"" }
  else {
    $may = @(Get-Writer $f); $other = @($may | Where-Object { $_.Sid -ne $who })[0]      # /reset alone brings back what Program Files gives
    if ($other) { $stop = "STOP, $($other.Name) may write in $($other.Path). This line mends it, in the Command Prompt:`n icacls `"$f`" /reset /T & icacls `"$f`" /inheritance:r /grant *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F" }
  }
  if ($stop) { $script:shown = $true; throw "$stop`nThen begin with the line of the release notes: it checks the file, which somebody can have changed" }      # so no short line: that one checks nothing
  $acl = New-Object Security.AccessControl.DirectorySecurity; $acl.SetAccessRuleProtection($true, $false)
  foreach ($r in @('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'), @($who, 'ReadAndExecute')) {
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule ([Security.Principal.SecurityIdentifier]$r[0]), $r[1], 'ContainerInherit, ObjectInherit', 'None', 'Allow')) }
  $own = New-Object Security.AccessControl.FileSecurity; $own.SetAccessRuleProtection($false, $false); $file = "$f\$(Split-Path $PSCommandPath -Leaf)"      # the script has what its folder has, and no more
  try { Set-Acl -LiteralPath $f -AclObject $acl; if (Test-Path -LiteralPath $file) { Set-Acl -LiteralPath $file -AclObject $own } } catch { Say "The rights of $f could not be set: $_" }      # nobody else can write there, so the way home goes on
  if ($may) { Say "Your own account could write in ${f}: File Explorer gives itself that right. It $(if (Get-Writer $f) { 'could not be' } else { 'is' }) taken back." }
}

# ---- the guide and a step
function Show-Words($file, $ended, $id) {      # shows the words of a step as they come, until it has ended, and gives them back
  $n = 0; $heard = Get-Date
  do {
    $end = & $ended; $raw = "$(Get-Content -LiteralPath $file -Raw -Encoding UTF8 -ErrorAction SilentlyContinue)"
    if (-not $end) { $raw = $raw.Substring(0, $raw.LastIndexOf("`n") + 1) }      # half a line waits
    $lines = @($raw -split '\r?\n' | Where-Object { $_ })
    if ($lines.Count -gt $n) { $lines | Select-Object -Skip $n | ForEach-Object { Say "  $_" }; $n = $lines.Count; $heard = Get-Date }
    if (-not $end -and $id -and ((Get-Date) - $heard).TotalMinutes -ge 5) {
      if ((Ask 'Five minutes without a new word. E = end this step, Enter = wait on') -eq 'E' -and -not (& $ended)) { try { Stop-Process -Id $id -Force } catch { Say "$_" } }; $heard = Get-Date }      # it can have ended while the question stood, and its number can be another program's by now
    if (-not $end) { Start-Sleep 1 }
  } until ($end)
  $lines
}
function Show-Running {      # a step runs on one of the two: its words to its end, and then everything is read anew
  foreach ($s in @($here, $partner) | Where-Object { $_ -and (Test-Held $_) }) {
    $what, $since, $of, $words = Get-Content -LiteralPath "$(At $s)\step.lock"
    Say "A step runs already: $what, since $since, on $s. Its words follow. Nothing new is started."
    $null = Show-Words "$(At $s)\words\$words" { -not (Test-Held $s) -or @(Get-Content -LiteralPath "$(At $s)\step.lock" -ErrorAction SilentlyContinue)[2] -ne $of } $(if ($s -eq $here) { $of }); throw $anew      # or another step has the lock by now
  }
}
function Show-Cut {      # the newest step that changes something, on either server, was cut off, by a sign-out or a power cut: no last line of a step, and no reason beside it. Its words are kept
  $f = @($here, $partner | Where-Object { $_ } | ForEach-Object { Get-ChildItem -Path "$(At $_)\words\*.txt" -ErrorAction SilentlyContinue } | Where-Object { $_.Name -match '-(Fence|Silence|Start|Reserve|Cards)\.txt$' } | Sort-Object LastWriteTime -Descending)[0]
  if (-not $f) { return }; $step = $f.BaseName -replace '^.*-'; $lines = @(Get-Content -LiteralPath $f.FullName -Encoding UTF8); $last = $(if ($lines) { $lines[-1].Trim() } else { 'none' })
  if (-not (Test-Done $step $lines) -and -not (Get-Stop ($f.FullName -replace '\.txt$', '-stop.txt'))) { Say "The step $step was cut off at $($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')). Its last line: $last" }
}
function Get-Stop($file) {      # an error: Windows folds it at the window's width, in the middle of a word, and adds the place in this file
  $all = @(Get-Content -LiteralPath $file -Encoding UTF8 -ErrorAction SilentlyContinue); $wide = ($all | Measure-Object Length -Maximum).Maximum; $text = ''
  foreach ($l in $all) { if ($l -match '^\s*\+ |\.ps1:\d+ ') { break }; $text += $l; if ($l.Length -lt $wide) { $text += "`n" } }
  $text.Trim() -replace '(?<=^STOP, also\.csv .+Nothing is changed)(?=\w)', "`n"      # that line is as long as the window is wide, by chance
}
function Test-Done($step, $lines) {      # exit 0 is not enough: the step's own last words
  $open = @($lines | ForEach-Object { if ($_ -match '^(\S+): evening \d') { $Matches[1] } })
  $each = @{ Look = '^{0}: service '; Start = ' {0}: service on, cards off$'; Reserve = ' {0}: \d+ of \d+ are reserved or given to nobody' }[$step]
  if ($each -and ($open -or $step -ne 'Look')) { return $open -and -not @($open | Where-Object { -not ($lines -match ($each -f [regex]::Escape($_))) }) }
  @($lines)[-1] -match @{ Look = '^Pool '; Fence = ' fence: done'; Silence = '^silent since '; Cards = ' back: done' }[$step]
}
function Invoke-Step($step, $alone) {
  $null = New-Item -ItemType Directory -Path "$dir\words" -Force; $name = "$(Get-Date -Format yyyyMMdd-HHmmssfff)-$step"; $env:TENKO_MOVE_WORDS = "$name.txt"
  $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Scope', $Scope, '-Prefix', $Prefix, '-W1', $here, '-W2', $partner, '-Step', $step)
  if ($step -in 'Fence', 'Silence') { $a += '-First', $First, '-Last', $Last }
  if ($step -in 'Start', 'Reserve', 'Cards') { $a += '-TenkoIsSilent' }
  if ($step -ne 'Look') { $a += '-Go' }
  if ($alone) { $a += '-Without', $partner }
  Say "`n$step, $(Now):"
  $p = Start-Process "$PSHOME\powershell.exe" -ArgumentList $a -WindowStyle Hidden -PassThru -RedirectStandardOutput "$dir\words\$name.txt" -RedirectStandardError "$dir\words\$name-stop.txt"
  $null = $p.Handle; $env:TENKO_MOVE_WORDS = ''      # without the first its exit code is lost. The name was for that process alone
  $lines = @(Show-Words "$dir\words\$name.txt" { $p.HasExited } $p.Id); $stop = Get-Stop "$dir\words\$name-stop.txt"
  if ($stop) { Say "  $stop" }; if (@($lines) + $stop -match ' -(Go|Step|W1|W2|First|Last|TenkoIsSilent|Without)\b') { $script:warn = 'Never type the switches named above. ' }
  $r = [pscustomobject]@{ Step = $step; Done = $p.ExitCode -eq 0 -and (Test-Done $step $lines); Lines = $lines; Stop = $stop }
  Write-Log "$step, exit $($p.ExitCode), done: $($r.Done)`r`n$($lines -join "`r`n")`r`n$stop"
  if ($stop -match '^STOP, a step runs already') { Show-Running; throw $anew }      # the step's own look at the two locks is the only one here
  if (-not $r.Done -and -not $stop) { $r.Stop = "STOP, the step $step ended before its last line" }
  $r
}

# ---- the guide, what is so now
function Get-Why($e) {      # Windows' reason in one line, and the whole of it in log.txt: a server that cannot be read gives seven lines
  $all = ("$e" -replace '\s+', ' ').Trim(); $one = ($all -replace '^.* error message : ' -split '(?<=\.) ')[0]; if ($one.Length -gt 70) { $one = "$($one.Substring(0, 70))..." }
  if ($one -eq $all) { return $all }; Write-Log $all; "$one More in log.txt"
}
function Read-Server($s) {      # Read: Windows on that server answered. Open: its port 67. Shut: it answers nobody, whatever its service and its pair say
  $is = 'not known'; $why = ''; $read = $true; $x = $null
  try {
    $x = Get-Service67 $s
    if ($x.Port67) {      # and open is not enough: the pair must be in a state that answers, as in Wait-Pair
      $p = try { Get-State $s } catch { $why = Get-Why $_ }
      if ($p -in 'Normal', 'CommunicationInterrupted', 'PartnerDown', 'ResolutionInterrupted', 'ConflictDone') { $is = 'ANSWERS DEVICES' } elseif ($p) { $is = 'starting, answers nobody yet' } elseif (-not $why) { $why = 'this network is in no pair there' }
    } elseif ($x.Status -eq 'Running') { $is = 'RUNS, ANSWERS NOBODY' }
    elseif ($x.Status -eq 'Stopped' -and $x.Start -eq 'Disabled') { $is = 'silent' } else { $why = "its service is $($x.Status), $($x.Start)" }
    $null = Test-Path -LiteralPath (At $s)      # measured: folders that Windows refuses are an error here, a dead server is not
  } catch { $read = $false; $why = Get-Why $_ }
  [pscustomobject]@{ Name = $s; Is = $is; Why = $why; Read = $read; Open = [bool]$x.Port67; Text = "${s}: $is$(if ($why) { " ($why)" })." }
}
function Test-Open($s) { $s -and (Test-Path -LiteralPath "$(At $s)\evening" -ErrorAction SilentlyContinue) }      # refused: whoever needs the partner's folders says so
function Test-Evening { (Test-Open $here) -or (Test-Open $partner) }
function Test-Serves($s) { (Read-Server $s).Is -eq 'ANSWERS DEVICES' }
function Get-Dark { @($here, $partner | Where-Object { -not (Test-Serves $_) }) -join ' and ' }
function Get-Note($s, $like = 'evening*') {      # the newest note on that server, in the order of Get-Pair
  foreach ($f in @(Get-ChildItem -Path "$(At $s)\$like\note.json" -ErrorAction SilentlyContinue | Sort-Object { $_.Directory.Name -eq 'evening' }, { $_.Directory.Name -replace '^.*?-(\d+-\d+)$', '$1' } -Descending)) {
    try { $n = Get-Content -LiteralPath $f.FullName -Raw | ConvertFrom-Json; if ($n.servers) { return $n } } catch { $null = $_ } }
}
function Show-Off {      # no move is open, and a server is off: two steps at once can leave it so, or somebody turned it off. The guide turns nothing on by itself. Gives back if there was one
  $note = @($here, $partner | ForEach-Object { Get-Note $_ } | Sort-Object stamp -Descending)[0]
  $say = @(foreach ($s in $here, $partner) {
    try {
      $x = Get-Service67 $s; $off = $x.Status -ne 'Running' -or $x.Start -eq 'Disabled'; if ($x.Port67 -or (-not $off -and (Get-Card $s))) { continue }
      $cards = @($note.servers | Where-Object { $_.name -eq $s } | ForEach-Object { $_.cards }); if (-not $cards -and -not $off) { $cards = @(Get-DhcpServerv4Binding -ComputerName $s | ForEach-Object { "$($_.InterfaceAlias)" }) }
    } catch { continue }      # whoever needs that server says so
    # each line works in the Command Prompt and in Windows PowerShell, where `$true between quotation marks is no switch any more
    $line = 'Set-Service DHCPServer -StartupType Automatic; Start-Service DHCPServer'; if ($s -ne $here) { $line = "Invoke-Command $s { $line }" }
    "$s ANSWERS NOBODY, and no move is open. Turn it on, in this window:"
    if ($off) { " powershell -NoProfile -Command `"$line`"" }
    Get-CardLine $s $cards " powershell -NoProfile -Command `"Set-DhcpServerv4Binding -ComputerName $s -InterfaceAlias '<card>' -BindingState 1`""
  })
  if ($say) { if (Test-Evening) { throw $anew }; $say = $say -join "`n"; Write-Log $say; Say "`nTenko serves this network already? Then turn nothing on. See the page, `"ANSWERS NOBODY`".`n$say`nThen start this again."; Show-Short; $true }
}
function Read-Network {      # from this server alone. Gives the network's name and the partner's
  try { $on = @(Get-DhcpServerv4Scope -ComputerName $here | Where-Object { "$($_.State)" -eq 'Active' }); $pairs = @(Get-DhcpServerv4Failover -ComputerName $here) }
  catch { throw "STOP, the DHCP service on $here does not answer: $_. Is a move open? Then start this on the other server" }
  if ($on.Count -ne 1) { throw "STOP, $here has $($on.Count) active networks$(if ($on) { ": $(@($on | ForEach-Object { "$($_.ScopeId)" }) -join ', ')" }). This moves exactly one" }
  $script:Scope = "$($on[0].ScopeId)"; $script:Prefix = [Convert]::ToString((ToInt $on[0].SubnetMask), 2).Replace('0', '').Length; $script:servers = @($here)
  $with = @($pairs | Where-Object { @($_.ScopeId | ForEach-Object { "$_" }) -contains $Scope } | ForEach-Object { Get-Clear $_.PartnerServer })
  if ($with.Count -ne 1) { throw "STOP, $here shares $Scope in failover with $(if ($with) { $with -join ' and ' } else { 'no other server' }). It must be one" }
  if ($with[0] -as [ipaddress]) { throw "STOP, the partner of $Scope is $($with[0]). Windows knows the partner by an address. Make the pair with its name" }      # the steps refuse such a pair, too: there is no way by hand
  if ($with[0] -notmatch '^([a-z0-9-]{1,15})(\.[a-z0-9-]+)*\.?\z') { throw "STOP, the partner of $Scope is written '$($with[0])' in the failover pair. It must be a plain computer name" }
  [pscustomobject]@{ Name = Get-Clear $on[0].Name; Partner = $Matches[1].ToUpperInvariant() }      # as Windows writes this server's name
}
function Get-Plan($found) {      # this server's plan, if Windows still matches it. Else it is put aside
  if (-not (Test-Path -LiteralPath "$dir\plan.json")) { return }
  $p = try { Get-Content -LiteralPath "$dir\plan.json" -Raw | ConvertFrom-Json } catch { $null }; $range = Get-Pool $here
  if ($p -and "$($p.scope)/$($p.prefix)" -eq "$Scope/$Prefix" -and $p.servers -contains $found.Partner -and (ToInt $p.first) -ge $range.From -and (ToInt $p.last) -le $range.To) { return $p }
  $as = "plan-aside-$(Get-Date -Format yyyyMMdd-HHmmss).json"; Rename-Item -LiteralPath "$dir\plan.json" -NewName $as
  Say "Windows has another network, partner or pool than the plan. The plan is put aside, as $as."
}

# ---- the guide, before the evening
function Send-File {      # the partner gets the folder and this file. No evening is open on either
  $to = At $partner; $file = "$to\$(Split-Path $PSCommandPath -Leaf)"
  try { $null = Get-Service67 $partner } catch { throw "STOP, $partner does not answer, or refuses this account: $(Get-Why $_). $here $(if (Test-Serves $here) { 'answers' } else { 'is not known to answer' }) devices" }
  try {
    if (-not (Test-Path -LiteralPath $to)) { $null = New-Item -ItemType Directory -Path $to }
    Protect-Folder $partner
    if (-not (Test-Path -LiteralPath $file) -or (Get-FileHash $file).Hash -ne (Get-FileHash $PSCommandPath).Hash) { Copy-Item -LiteralPath $PSCommandPath -Destination $file; Say "$partner has this file now." }
  } catch { if ("$_" -like 'STOP,*') { throw }; throw "STOP, $partner does not take the file: $_" }
}
function Read-Look([switch]$Planned) {      # with a plan, two devices at one address stop nothing here: Start-Evening asks
  $r = Invoke-Step Look; $stops = @($r.Lines | Where-Object { $_ -like 'STOP*' -and -not ($Planned -and $_ -like 'STOP, two devices for one address*') })
  if (Test-Evening) { throw $anew }      # another guide typed MOVE while Look ran
  if ($r.Done) {
    $x, $y = @($here, $partner | ForEach-Object { $p = Get-Pool $_; "$(ToIp $p.From) to $(ToIp $p.To)" })
    if ($x -ne $y) { $stops += "STOP, the pool is $x on $here, and $y on $partner. Make the two servers equal in Windows first" }
  } else { $stops += $r.Stop }
  $dark = Get-Dark; if ($dark) { $stops += "STOP, no move is open, and not known to answer devices: $dark. See the page, `"One server is dead`"" }
  if ($stops) { throw ($stops -join "`n") }; $r
}
function Find-T($look) {      # the T of the newest evening, if both still keep it out. Else the end of the longest free run
  $n = @($here, $partner | ForEach-Object { Get-Note $_ } | Where-Object { "$($_.scope)/$($_.prefix)" -eq "$Scope/$Prefix" } | Sort-Object stamp -Descending)[0]
  if ($n -and (Test-Fence $here $n.first $n.last) -and (Test-Fence $partner $n.first $n.last)) { return $n.first, $n.last }
  if (Test-Path -LiteralPath "$(At $partner)\plan.json") { throw "STOP, the move was prepared on $partner, and its plan is there: start this on $partner" }
  if (@($look.Lines)[-1] -notmatch ' to (\S+), (\d+) addresses$' -or [int]$Matches[2] -lt 2) { throw 'STOP, too few addresses of the pool are free on both servers: none can be set aside for Tenko' }
  $to = ToInt $Matches[1]; $size = $(if ([int]$Matches[2] -ge 510) { 255 } else { [math]::Floor([int]$Matches[2] / 2) })
  (ToIp ($to - $size + 1)), (ToIp $to)
}
function Get-FreeCount($from, $to) {      # what Windows can still give to a new device when it keeps these out
  $range = Get-Pool $here; $taken = @{}
  foreach ($s in $here, $partner) {
    foreach ($r in @(Get-DhcpServerv4Lease -ComputerName $s -ScopeId $Scope -AllLeases) + @(Get-DhcpServerv4Reservation -ComputerName $s -ScopeId $Scope)) { if ($r) { $taken[(ToInt $r.IPAddress)] = 1 } }
    foreach ($x in @(Get-Fence $s) + [pscustomobject]@{ From = ToInt $from; To = ToInt $to }) { for ($n = $x.From; $n -le $x.To; $n++) { $taken[$n] = 1 } }
  }
  $range.To - $range.From + 1 - @($taken.Keys | Where-Object { $_ -ge $range.From -and $_ -le $range.To }).Count
}
function Assert-NoMain($look, $from, $to) {      # Tenko would give it to a new device
  $in = @($look.Lines | ForEach-Object { if ($_ -match '^  (server|scope): [36] .* = ([\d. ]+)$') { $Matches[2].Split(' ') } } | Where-Object { $_ -as [ipaddress] -and (ToInt $_) -ge (ToInt $from) -and (ToInt $_) -le (ToInt $to) } | Select-Object -Unique)
  if ($in) { throw "STOP, Tenko will give $from to $to to new devices, and a router or a DNS server of Windows' options stands there: $($in -join ', '). Keep it out in Windows by itself: DHCP, the scope, Address Pool, New Exclusion Range. Are $from to $to kept out already? Then first the page, `"Taking the preparations back`"" }
}
function New-Plan($look) {
  $from, $to = Find-T $look; Assert-NoMain $look $from $to
  Say @"

Windows will stop giving out $from to $to ($((ToInt $to) - (ToInt $from) + 1) addresses, nobody has one now).
Later Tenko gives them to devices that are new. Every device you have keeps its address.
Until the move Windows has $(Get-FreeCount $from $to) other free addresses for new devices.
"@
  if ((Ask 'Set these addresses aside? [y/N]') -ne 'y') { return }
  $p = [pscustomobject]@{ scope = $Scope; prefix = $Prefix; servers = @($here, $partner); first = $from; last = $to }
  Set-Content -LiteralPath "$dir\plan.json" -Value ($p | ConvertTo-Json) -Encoding UTF8
  if ((Get-Content -LiteralPath "$dir\plan.json" -Raw | ConvertFrom-Json).last -ne $to) { throw "STOP, $dir\plan.json cannot be read back" }; $p
}
function Test-T { (Test-Fence $here $First $Last) -and (Test-Fence $partner $First $Last) }
function Add-T {
  Say "`nSetting them aside takes about a minute, and the step is silent meanwhile."; $r = Invoke-Step Fence; if ($r.Done) { return }
  if ($r.Stop -match 'T is in use(?: now)?: ([\d., ]*\d)' -and -not (Test-Fence $here $First $Last) -and -not (Test-Fence $partner $First $Last)) {
    Remove-Item -LiteralPath "$dir\plan.json"; throw "These addresses are in use, though Windows does not know it: $($Matches[1])`nKeep them out in Windows first: DHCP, the scope, Address Pool, New Exclusion Range" }
  throw $r.Stop
}
function Get-CleanUp($s) {      # Windows' own clean-up of old names there. Its interval decides: $false alone stops nothing
  try { On-Server $s { $env:PSModulePath = "$PSHOME\Modules"; if (Get-Service DNS -ErrorAction SilentlyContinue) { Get-DnsServerScavenging -ErrorAction Stop } } } catch { "not read: $_" -replace '\s+', ' ' }
}
function Show-CleanUp {      # one line on what is so now. Gives back the servers where it still runs
  $x = @{}; foreach ($s in $here, $partner) { $x[$s] = Get-CleanUp $s }
  $say = @($here, $partner | ForEach-Object { "$_ $(if (-not $x[$_]) { 'has no DNS service' } elseif ($x[$_] -is [string]) { $x[$_] } elseif ("$($x[$_].ScavengingInterval)" -eq '00:00:00') { 'off' } else { 'STILL ON' })" })
  Say "The clean-up of old DNS names: $($say -join ', ')."; @($here, $partner | Where-Object { $x[$_] -and "$($x[$_].ScavengingInterval)" -notin '', '00:00:00' })
}
function Stop-CleanUp {
  $on = @(Show-CleanUp); if (-not $on) { return }
  Say @"

Windows deletes DNS names that nobody has renewed for some days (often 14).
While Tenko gives the addresses, nobody renews the names of phones and things.
The clean-up stops on $($on -join ' and '), for ALL $(if ($on.Count -gt 1) { 'their' } else { 'its' }) DNS zones, until YOU turn it on again
at the end of the move. This script does not do that by itself.
"@
  if ((Ask 'Stop the clean-up? [y/N]') -ne 'y') { Say 'The clean-up goes on: the names of phones and things begin to go some days after the move.'; return }
  foreach ($s in $on) {
    try {
      $x = Get-CleanUp $s; $f = "$(At $s)\scavenging-before.xml"
      if (-not (Test-Path -LiteralPath $f)) { $x | Export-Clixml -LiteralPath $f -NoClobber; if ("$((Import-Clixml -LiteralPath $f).ScavengingInterval)" -ne "$($x.ScavengingInterval)") { throw "$f cannot be read back" } }
      On-Server $s { $env:PSModulePath = "$PSHOME\Modules"; Set-DnsServerScavenging -ScavengingState $false -ScavengingInterval 00:00:00 -ErrorAction Stop }
      $x = Get-CleanUp $s; if ($x.ScavengingState -or "$($x.ScavengingInterval)" -ne '00:00:00') { throw 'Windows still says that it is on' }
    } catch { Say "The clean-up on $s is not stopped: $_" }
  }
  $null = Show-CleanUp
}
function Get-Unreserved {      # what each server has no reservation for: the living leases of both, one for each device, so that the two stay equal. An address with two devices is nobody's. Half: the other server has it
  $live = @{}; $held = @{}
  foreach ($s in $here, $partner) {
    $held[$s] = Get-Held $s
    Get-DhcpServerv4Lease -ComputerName $s -ScopeId $Scope -AllLeases | Where-Object { "$($_.AddressState)" -eq 'Active' } | ForEach-Object { $live["$($_.IPAddress) $($_.ClientId)"] = 1 }
  }
  foreach ($p in (Resolve-Row @(Get-Row)).Keep) { if ($live["$($p.address) $($p.client)"]) { foreach ($s in $here, $partner) { if (-not $held[$s][$p.address]) {
    [pscustomobject]@{ Server = $s; Address = $p.address; Client = $p.client; Half = $held[$here][$p.address] -or $held[$partner][$p.address] } } } } }
}
function Add-Early {      # every device's address reserved in Windows now, so that a way home takes no name away. Each start asks for what is left: only what is new
  if (-not @($here, $partner | Where-Object { "$((Get-DhcpServerv4DnsSetting -ComputerName $_ -ScopeId $Scope).DynamicUpdates)" -ne 'Never' })) { return }
  $todo = @(Get-Unreserved); if (-not $todo) { return }; $m = @($todo | ForEach-Object { $_.Address } | Select-Object -Unique).Count; $n = (Resolve-Row @(Get-Row)).Keep.Count
  Say @"

A way home normally takes the DNS names of devices away for a while. It does not, if each
device's address is reserved in Windows some days before the move.
Doing it now takes each name away until the device renews: at most half a lease ($(Get-Lease -Half)).
A Windows PC that is set not to register its own name does not get it back by itself: see the page.$(if ($n -ne $m) { "`n$n devices, $m with a lease now and not yet reserved on both servers." })
"@
  if ((Ask "Reserve all $m addresses now? [y/N]") -ne 'y') { return }
  if (Test-Evening) { throw $anew }
  $todo = @(Get-Unreserved); $all = @{}; foreach ($d in $todo) { $all[$d.Address] = $d.Client }      # read again: the question can have stood for hours, and Windows takes a reservation of an address that another device has by now
  Say "Reserving on $here and $partner. Thousands of devices take some minutes."; $no = @{}; $say = @()
  foreach ($d in $todo) {      # each device on both servers, before the next one: Look refuses a reservation on one server alone
    if ($no[$d.Address]) { continue }
    try {
      if (-not $no.Contains($d.Address)) {      # asked just before its first reservation: with many devices this loop takes minutes, and Windows serves meanwhile. Of both, for one can know it later than the other
        $rows = @(foreach ($s in $here, $partner) {
          $row = @(Get-DhcpServerv4Lease -ComputerName $s -IPAddress $d.Address -ErrorAction SilentlyContinue)
          if (-not $row) { try { $row = @(Get-DhcpServerv4Lease -ComputerName $s -ScopeId $Scope -AllLeases | Where-Object { "$($_.IPAddress)" -eq $d.Address }) } catch { throw "STOP, $s does not answer any more: $_" } }      # no row, or the question was missed: that looks the same above. Here no row is no error
          $row | Where-Object { "$($_.AddressState)" -eq 'Active' } })
        $other = @($rows | Where-Object { "$($_.ClientId)" -ne $d.Client -and (-not $_.LeaseExpiryTime -or $_.LeaseExpiryTime -gt (Get-Date)) })      # an ended lease can still read Active
        $no[$d.Address] = $other -or -not @($rows | Where-Object { "$($_.ClientId)" -eq $d.Client }); if ($no[$d.Address]) { continue }      # its device has it no more: left for the next start
      }
      Add-DhcpServerv4Reservation -ComputerName $d.Server -ScopeId $Scope -IPAddress $d.Address -ClientId $d.Client -Description 'Tenko move'
    }
    catch { if ("$_" -like 'STOP*') { throw }; $why = $_; try { $null = Get-Pool $d.Server } catch { throw "STOP, $($d.Server) does not answer any more: $_" }; $no[$d.Address] = 1; $say += "$($d.Server) refuses $($d.Address) for $($d.Client): $why" }
  }
  foreach ($s in $here, $partner) { $held = Get-Held $s; $say += "${s}: $(@($all.Keys | Where-Object { $held[$_] -eq $all[$_] }).Count) of $($all.Count) addresses are reserved." }
  $say = $say -join "`n"; Write-Log $say; Say $say
}
function Test-Renewed {      # every device has its reservation, and has asked again since: until then its row reads InactiveReservation (measured in the lab)
  $is = @($here, $partner | ForEach-Object { Get-DhcpServerv4Lease -ComputerName $_ -ScopeId $Scope -AllLeases } | ForEach-Object { "$($_.AddressState)" })
  $is -contains 'ActiveReservation' -and -not @($is | Where-Object { $_ -notin 'ActiveReservation', 'Declined' })
}
function Get-Lease([switch]$Half) { $t = (Get-Pool $here).Lease; if ($Half) { $t = [timespan]::FromTicks($t.Ticks / 2) }; ('{0} days {1} hours {2} minutes' -f $t.Days, $t.Hours, $t.Minutes) -replace '\b0 \w+ ?' -replace ' $' }
function Get-Octets($type, $values) {      # in hexadecimal, what Windows sends for the text it writes of a value. The forms are measured, and those of crates/tenko-migrate/src/mirror/diff.rs. Another form: nothing, never a guess
  $hex = @(foreach ($v in $values) { switch ($type) {
    'IPv4Address' { if ($v -cmatch '^[0-9]+(\.[0-9]+){3}\z' -and "$($v -as [ipaddress])" -eq $v) { '{0:x8}' -f (ToInt $v) } }
    { $_ -in 'Byte', 'BinaryData' } { if ($v -cmatch '^0x([0-9A-Fa-f]{2})\z') { $Matches[1].ToLower() } }
    'Word' { if ($v -cmatch '^[0-9]{1,5}\z' -and [long]$v -le 65535) { '{0:x4}' -f [long]$v } }
    'DWord' { if ($v -cmatch '^[0-9]{1,10}\z' -and [long]$v -le 4294967295) { '{0:x8}' -f [long]$v } }
    'String' { if ($v -cmatch '^[\x00-\x7F]+\z') { -join ([Text.Encoding]::ASCII.GetBytes($v) | ForEach-Object { '{0:x2}' -f $_ }) } }
  } })
  if ($hex.Count -eq $values.Count) { -join $hex }
}
function Read-Option($look) {      # the options that every device of the network gets, the scope's before the server's, and what is left. It holds no list of Tenko's codes
  $def = @{}; Get-DhcpServerv4OptionDefinition -ComputerName $here -All | Where-Object { -not $_.VendorClass } | ForEach-Object { $def["$($_.OptionId)"] = $_ }
  $plain = [ordered]@{}; $left = [ordered]@{}
  foreach ($level in 'server', 'scope') {
    $by = @{}; if ($level -eq 'scope') { $by.ScopeId = $Scope }
    foreach ($o in @(Get-DhcpServerv4OptionValue -ComputerName $here -All @by) | Where-Object { $_ -and $_.OptionId -ne 81 }) {
      if ($o.VendorClass -or $o.UserClass) { $left["$($o.OptionId) $level class"] = 1 } elseif ($o.OptionId -ne 51) { $plain["$($o.OptionId)"] = $o, $level } } }
  Get-Policy | ForEach-Object { foreach ($c in $_.Codes) { $left["$c $($_.Level) class"] = 1 } }
  $options = @(foreach ($code in $plain.Keys) {
    $o, $level = $plain[$code]; $d = $def[$code]; $type = "$($o.Type)"; $v = @($o.Value | ForEach-Object { "$_" }); $hex = ''; $why = $(if ($type -in 'BinaryData', 'EncapsulatedData') { 'binary' } else { 'unreadable' })
    # a value can be of another type than its definition, and is sent as it was (measured): BinaryData is the octets themselves. One without a type, a list of texts, and an address that is none, cannot be told
    if (($type -eq 'BinaryData' -or ($type -eq $d.Type -and ($v.Count -eq 1 -or ($d.MultiValued -and $type -ne 'String')))) -and ($code -notin '3', '6' -or $type -eq 'IPv4Address')) { $hex = Get-Octets $type $v }
    if ($hex -and $hex.Length -le 510 -and [int]$code -in 1..254) { [pscustomobject]@{ code = [int]$code; data = $hex } } else { $left["$code $level $why"] = 1 }
  })
  $look.Lines | ForEach-Object { if ($_ -match '^  reservation \S+: (\d+) ' -and $Matches[1] -ne '81') { $left["$($Matches[1]) reservation reservation"] = 1 } }
  $options, @($left.Keys | ForEach-Object { $x = $_.Split(' '); [pscustomobject]@{ code = [int]$x[0]; level = $x[1]; reason = $x[2] } })
}
function Write-Prepare($look, $name) {      # the file for Tenko's page "Move from Windows", within the bounds that the page takes. Gives back why there is none
  try {
    $options, $left = Read-Option $look; $lease = (Get-Pool $here).Lease.TotalSeconds
    if ($lease -lt 60 -or $lease -gt 31536000 -or $Prefix -notin 8..30 -or $options.Count -gt 64 -or $left.Count -gt 256) { throw 'it takes a network of /8 to /30, a lease of one minute to 365 days, at most 64 options and at most 256 that are left out' }
    $all = [pscustomobject]@{ format = 'tenko-dhcp-move/1'; made = "$((Get-Date).ToUniversalTime().ToString('s'))Z"; network = "$Scope/$Prefix"; name = $name.Substring(0, [math]::Min(64, $name.Length)); pool = [pscustomobject]@{ first = $First; last = $Last }
      lease_secs = [int]$lease; options = $options; left = $left }
    Set-Content -LiteralPath "$dir\tenko-prepare.json" -Value ($all | ConvertTo-Json -Depth 4) -Encoding UTF8
  } catch { Get-Clear $_ }
}
function Show-TenkoSide($look, $name) {
  $no = Write-Prepare $look $name; $begin = $(if ($no) { "tenko-prepare.json is not written: $no. Do points 1 and 2 by hand." } else { 'Tenko 0.0.20 or later: DHCP, Scopes, Move from Windows, choose tenko-prepare.json. It does points 1 and 2.' })
  $n = "$($look.Lines -match '^\d+ devices, in pins-preview')".Split(' ')[0]; $f = "$dir\tenko-side.txt"
  $options = @($look.Lines | Where-Object { $_ -match '^  (server|scope|reservation \S+): (\d+) ' -and $Matches[2] -notin '51', '81' } | ForEach-Object { $_.Trim() } | Select-Object -Unique); if (-not $options) { $options = 'none' }
  $text = @"
IN TENKO, BEFORE THE EVENING (also in $f)
Nodes, This controller: the role DHCP must be ticked. Else tick it, Save roles: Tenko restarts.
$begin
 1. IPAM: network $Scope/$Prefix, "Reverse zones" Off. In it ONE range with the role DHCP pool:
    $First to $Last.
 2. DHCP, a scope for $Scope/${Prefix}: "Serve clients" OFF. "Authoritative" OFF. Names in DNS off.
    All three lease times $(Get-Lease). These options (one stands twice: the scope's counts):
      $($options -join "`r`n      ")
 3. The machine that runs Tenko has an address in $Scope/$Prefix, or a relay sends to it: see the page.
 4. The scope's Settings, "Requests from this network", shows a request.
 5. Import: pins-preview.csv, only to the preview: $n to create or unchanged, 0 to update. Then
    discard it. A device that you have reserved in Tenko yourself, at the same address with the
    same MAC address, may stand at "to update". Any other row there: see the page.
"@
  Set-Content -LiteralPath $f -Value $text -Encoding UTF8; Say "`n$text"
}

# ---- the guide, the evening
function Start-Evening {
  Say "`nREADY FOR THE EVENING, when Tenko's points are done.`n Q = quit, change nothing (Enter)     M = move now: shows what happens, then asks once more"
  if ((Ask 'Q or M') -ne 'M') { return }
  if (Test-Evening) { throw $anew }      # another guide typed MOVE meanwhile
  $plan = Get-Plan (Read-Network); if (-not $plan) { throw $anew }
  $script:First = $plan.first; $script:Last = $plan.last; $script:servers = @($here, $partner); $look = Read-Look -Planned
  if (-not (Test-T)) { throw "STOP, $here and $partner do not both keep $First to $Last out" }
  $two = @($look.Lines -like 'STOP, two devices for one address*')
  if ($two) { Say "`n$($two -replace '^STOP, ' -replace ' Mend it in Windows first$' -join "`n")`nBoth devices of such an address get a new one, once."; if ((Ask 'Go on? [y/N]') -ne 'y') { Say 'Nothing is changed.'; return } }
  $n = "$($look.Lines -match '^\d+ devices, in pins-preview')".Split(' ')[0]; Say ''; $null = Show-CleanUp; $new = @((Resolve-Row @(Get-Row)).Keep | Where-Object { $_.kind -ne 'reserved' }).Count      # only a new reservation takes a name
  Say @"

FIRST LOOK IN TENKO. Sign in there now.
 1. DHCP, Scopes, $Scope/${Prefix}: the scope says Inactive. Its only pool is $First to $Last.
 2. Its Settings, "Requests from this network": a request from today.
    None? Turn the network of one device off and on.
 3. pins-preview.csv has been through Import, to the preview: 0 to update, but for devices that
    you have reserved in Tenko yourself, at the same address with the same MAC address.
Is one of them not so: press Enter. Nothing is changed.

WHEN YOU TYPE MOVE
 Both Windows servers stop giving addresses, for all $n devices. It takes about 20 seconds.
 Stay signed in until this window says WINDOWS IS SILENT. Signing out stops it halfway.
 Devices keep the address they have. You then have 30 minutes to make Tenko serve.
 You can always go home. $(if (Test-Renewed) { 'Going home then takes no DNS names away.' } else { "Going home then takes the DNS names of $(if ($new) { "$new of $n " })devices away,`n for up to most of a lease ($(Get-Lease))." })
WRITE THIS LINE DOWN OR TAKE A PICTURE. It is the way home, on $here or $partner, also when Tenko is dead:
 $short
"@
  if ((Ask 'Type MOVE to begin') -cne 'MOVE') { Say 'Nothing is changed.'; return }
  $script:evening = $true      # from here on a log that cannot be written stops nothing
  $since = Get-Date; $r = Invoke-Step Silence; $script:evening = Test-Evening
  if ($r.Done) { $null = $r.Lines[-1] -match ', (\d+) devices'; Show-Silent $since $Matches[1] $r.Lines; return }
  if ($evening) { Show-Evening $r; return }
  $last = @($r.Lines -match 'STILL SILENT|MAY ANSWER NOBODY') -join "`n"
  $dark = Get-Dark; if (-not $dark) { throw "Nothing has moved. Windows serves on $here and $partner. The reason: $($r.Stop)`n$last" }
  throw "No move is open. Not known to answer devices: $dark. The reason: $($r.Stop)`n$last"
}
function Show-Silent($since, $n, $lines) {      # $since: when the step began. The time shown is the one in its last words, if they are there
  if ("$(@($lines) -match '^silent since ')" -match '\d\d:\d\d:\d\d') { $at = $since.Date + [timespan]$Matches[0]; $since = $(if ($at -lt $since.AddMinutes(-1)) { $at.AddDays(1) } else { $at }) }
  $pins = @($lines | ForEach-Object { if ($_ -match '^OLD PIN: delete the host (\S+) ') { $Matches[1] } })
  $new = @($lines | ForEach-Object { if ($_ -match '^LEFT OUT, two devices for one address: (.+?)\. Neither|^Note: (.+), once$') { "$($Matches[1])$($Matches[2])" } })
  Say "`nWINDOWS IS SILENT since $($since.ToString('yyyy-MM-dd HH:mm')), $n devices.  ${here}: silent.  ${partner}: silent."
  if ((Get-Date) -lt $since.AddMinutes(30)) { Say "Tenko not serving by $($since.AddMinutes(30).ToString('HH:mm')): go home (H)." }
  if ((Get-Date) -gt $since.AddMinutes(1)) { Say 'Tenko serves already? Then skip 1 to 3, and delete nothing.' }      # a later start: the list can be in Tenko since long
  if ($pins) { Say " [OLD PIN]   FIRST delete these hosts in Tenko, IPAM, Hosts, with what they contain: $($pins -join ', ')" }
  if ($new) { Say " [LEFT OUT]  These get a new address, once: $($new -join '; ')" }
  $lines | Where-Object { $_ -like 'Note:*' -and $_ -notlike '*, once' } | ForEach-Object { Say " $_" }
  Say @"
 1. In Tenko, Import: $dir\evening\pins.csv
    It must say to create + unchanged = $n, and to update 0. Then Apply.
    A row at "to update": Tenko has that address already. Did you reserve it there yourself, for
    the same MAC address? Take the row out of the copy, with Notepad, and the sum above is one
    less for each. Else delete the host that has it (IPAM, Addresses), with what it contains.
    Then import again.
 2. DHCP, Scopes, $Scope/$Prefix, Settings: tick "Serve clients". Save.
 3. Turn the network of two devices off and on. BOTH must appear in Tenko, DHCP, Leases.
    An address on the device itself proves nothing. One is missing: try a third. Two are: go home.
"@
  if (Ask-Home 'F = open the folder    H = go home to Windows    Q = close this window. Windows stays silent.') { return Go-Home }
  $off = @($here, $partner | ForEach-Object { Get-Item -LiteralPath "$(At $_)\scavenging-before.xml" -ErrorAction SilentlyContinue } | ForEach-Object { $_.LastWriteTime } | Sort-Object)[0]
  Say @"

A device that you reserve in Tenko from now on is unknown to Windows. Going home gives it a new
address, once, unless also.csv has it: see the page.
"@
  if ($off) { Say "The clean-up of old DNS names is off since $($off.ToString('yyyy-MM-dd')): the page, `"The end of the move`"." }
  Show-Short
}
function Ask-Home($keys) {
  do { $k = Ask $keys; if ($k -eq 'F' -and $keys -like 'F*') { try { Start-Process explorer.exe "/select,`"$dir\evening\pins.csv`"" } catch { Say "The folder does not open: $_" } } } until ($k -in 'H', 'Q', ''); $k -eq 'H'
}
function Show-Evening($failed) {      # an evening is open on one of the two. $failed: the step that has just failed, its reason stands last
  $note = @(Get-Note $here 'evening') + @(Get-Note $partner 'evening') | Select-Object -First 1
  if (-not $note) { throw "STOP, a folder evening is open, but no note in it can be read. Copy note.json there from the other server. Neither has one: see the page, `"That does not work either`"" }
  $script:Scope = $note.scope; $script:Prefix = $note.prefix; $script:servers = @($here, $partner); $since = [datetime]::ParseExact($note.stamp, 'yyyyMMdd-HHmmss', $null)
  $a = Read-Server $here; $b = Read-Server $partner; $both = $a, $b; $when = $since.ToString('yyyy-MM-dd HH:mm')
  if (-not $b.Read -and -not (Test-Open $here)) { Say $b.Text; return Show-End }
  if ($b.Read -and (Test-Path -LiteralPath (At $partner))) { Protect-Folder $partner }
  $look = Invoke-Step Look (-not $b.Read); $whole = "$($look.Lines)" -match 'the whole way back'
  if (-not $look.Done) { Say "`n${warn}Mend this before a way home: $($look.Stop)" }
  if ($homeward) { Say "`nThe way home from this window did NOT happen: another step ran at the same time.`nPress H again, unless the window on the other server is going home." }      # its step was refused, and all is read anew
  $open = @($both | Where-Object { $_.Open }); $on = @($open | ForEach-Object { $_.Name }) -join ' and '      # one that is starting answers in two minutes: Tenko is not to be left beside it
  if ($whole -and $a.Is -eq 'silent' -and $b.Is -eq 'silent') {      # the words of the step that made this evening, by whichever server ran it
    $f = @($here, $partner | ForEach-Object { Get-ChildItem -Path "$(At $_)\words\*-Silence.txt" -ErrorAction SilentlyContinue } | Where-Object { $_.LastWriteTime -ge $since -and (Select-String -LiteralPath $_.FullName -Pattern '^silent since ' -Quiet) } | Sort-Object LastWriteTime -Descending)[0]      # a Silence that was refused has words, too
    $said = $(if ($f) { Get-Content -LiteralPath $f.FullName -Encoding UTF8 } elseif (Get-ChildItem -Path "$(At $here)\evening-home-*", "$(At $partner)\evening-home-*" -ErrorAction SilentlyContinue) { "Note: the words of the silence are gone, so no OLD PIN is named. Compare Tenko's hosts pin-... with pins.csv" })
    $null = "$($look.Lines)" -match ', (\d+) devices, the whole way back'; return Show-Silent $since $Matches[1] $said
  }
  $now = "$($a.Text) $($b.Text)"; $dim = @($both | Where-Object { $_.Is -eq 'not known' }).Count
  if ($whole -and $on) { Say "`n$now`nA MOVE IS OPEN since $when, but $on $(if (@($open | Where-Object { $_.Is -ne 'ANSWERS DEVICES' })) { 'IS ON' } else { 'ANSWERS DEVICES' }). Tenko and $on may both serve.`nSee the page, `"A server woke up`"." }
  elseif ($whole -and $dim -eq 1) { Say "`nA MOVE IS OPEN since $when. $now`nIf Tenko serves already, leave it as it is. If it does not, do not import: go home." }
  else { Say "`n$now`nA MOVE WAS BEGUN $when and not finished. Perhaps NOBODY SERVES.`nDo not import, do not tick `"Serve clients`". Go home." }
  if ($failed) { Say "`n${warn}The reason: $($failed.Stop)"; $failed.Lines -match 'STILL SILENT|MAY ANSWER NOBODY' | ForEach-Object { Say $_ } }
  if (Ask-Home 'H = go home to Windows    Q = close this window, change nothing') { Go-Home }
}

# ---- the guide, the way home
function Confirm-Alone($why) {
  Say @"

$partner $why. Go home with $here alone?
 y = $partner has NO POWER, or is shown above as answering nobody. $here then answers nobody for about
     two minutes, and serves alone after that. When $partner is back, start this again.
 N = anything else (Enter). $partner runs and cannot be read: turn it off first, then start this again.
     $partner is restarting: wait for it, then start this again.
"@
  (Ask 'y or N') -eq 'y'
}
function Go-Home {
  if (-not (Test-Evening)) { throw $anew }      # brought home meanwhile, by a guide on the other server
  $a = Read-Server $here; $b = Read-Server $partner; $alone = -not $b.Read
  if (-not $a.Read) { throw "$($a.Text)`nStart the short line on $partner." }
  if ($alone -and -not (Confirm-Alone "cannot be read: $($b.Why)")) { Say 'Nothing is changed.'; return }
  $look = Invoke-Step Look $alone
  if (-not $look.Done -and -not $alone -and (Get-FailedServer $look) -eq $partner) { $alone = Confirm-Alone 'failed at Look'; if ($alone) { $look = Invoke-Step Look $true } }
  if (-not $look.Done) { throw $look.Stop }      # also a row of also.csv that cannot be used, while Tenko may still serve
  $whole = "$($look.Lines)" -match 'the whole way back'; $list = @($here, $partner | Where-Object { Test-Open $_ })[0]
  $of = @(if ($whole) { Import-Csv "$(At $list)\evening\way-back.csv" }); $new = @($of | Where-Object { $_.kind -ne 'reserved' }).Count; $names = $(if ($new) { "`nDNS names of $new of $($of.Count) devices are away for up to most of a lease." })
  if (-not $whole) { Say "`nTenko never got a list from this evening, so no DNS name is lost on the way home." }
  Say @"

GOING HOME TO WINDOWS. One device without an address is no reason: turn its network off and on,
and look for it in Tenko, DHCP, Leases. Go home when several devices get none.

FIRST make Tenko silent:
 Its page works:  DHCP, Scopes, $Scope/$Prefix, Settings: take away "Serve clients". Save.
                  Tenko's other networks go on.
 It does not:     on the console of Tenko's machine, the first two again until they do as it says:
                   sudo /usr/local/sbin/tenko dhcp shutdown   # says: already stopped
                   sudo systemctl restart tenko               # ends without an error
                   sudo ss -Hulpn 'sport = :67'               # prints nothing: the proof
                  If they never do: as for "No console". ALL its networks stop, also those that
                  Windows never had. "Serve clients" is still on behind it: take it away on the
                  page before anybody types tenko dhcp start.
 No console:      turn off that machine. Start it again only without its network cable, and make
                  Tenko silent as above before the cable goes in.
 Proof:           on any Windows PC that gets its address from this network, ipconfig /renew must
                  END WITH an error: unable to contact your DHCP server. A line about "media
                  disconnected" is no proof. The PC asks for its address again, and keeps it.
                  A phone proves nothing.
Then this takes about one minute.$names
"@
  if ((Ask 'Type TENKO IS OFF to go on') -ne 'TENKO IS OFF') { Say 'Nothing is changed.'; return }
  $script:homeward = $true      # from here on the last words are who serves
  $todo = @(if ($whole) { 'Start', 'Reserve' }) + 'Cards'; $i = 0; $had = @()
  while ($i -lt $todo.Count) {
    $r = Invoke-Step $todo[$i] $alone
    $r.Lines | ForEach-Object { if ($_ -match '^\S+ (\S+) IS ON, but its folder evening .* to (evening-\S+)$') { Rename-Evening $Matches[1] $Matches[2] } }
    if ($r.Done) { $i++; continue }
    if ($r.Stop -match '^STOP, (\S+) had a card on' -and $had -notcontains $Matches[1]) { $had += $Matches[1]; Say "$($Matches[1]) had a card on. It is off again, and Start is run once more."; continue }
    $on = Get-FailedServer $r
    if ($on -eq $partner -and -not $alone -and (Test-Open $here)) { $alone = Confirm-Alone "failed at $($r.Step)"; if ($alone) { continue } }
    throw "$($r.Stop)$(if ($on -eq $here -and -not $alone) { "`nStart the short line on $partner." })"
  }
  Show-End
}
function Get-FailedServer($r) {      # the one that the reason names, else the first one that Start did not finish
  if ($r.Stop -like 'STOP, also.csv*') { return }      # that is a file to mend, no server
  $in = @($here, $partner | Where-Object { $r.Stop -match "(?<![\w\\-])$_(?![\w-])" }); if ($in.Count -eq 1) { return $in[0] }
  if ($r.Step -eq 'Start') { @($r.Lines | ForEach-Object { if ($_ -match '^(\S+): evening ') { $Matches[1] } } | Where-Object { -not ($r.Lines -match " ${_}: service on, cards off") })[0] }
}
function Rename-Evening($s, $as) {      # or the next way home would turn a serving card off
  while (Test-Open $s) {
    Say "`n$s serves, but a file in its folder evening is open. You need not rename it by hand:`nclose pins.csv in every program, on every machine, and press Enter."
    if ((Ask 'Enter = it is closed    Q = leave it') -eq 'Q') { $script:left[$s] = $as; return }
    try { Rename-Item -LiteralPath "$(At $s)\evening" -NewName $as } catch { Say "$_" }
  }
}
function Show-Serving {      # one line, from Windows and from both servers, not only from the step's words
  $on = @($here, $partner | Where-Object { Test-Serves $_ }); $in = @($on | Where-Object { $left[$_] -or $(try { -not (Test-Path -LiteralPath "$(At $_)\evening") } catch { $false }) })
  if ($in.Count -eq 2) { Say "WINDOWS SERVES AGAIN: $here and $partner. Turn your alarm for DHCP on again." }
  elseif ($on) { $one = @($in + $on)[0]; Say "$one SERVES ALONE. $($here, $partner -ne $one) is not home yet: when it is back, start this again." }
  else { Say 'NOT KNOWN THAT ANYBODY SERVES. Do not go to bed. See the page, "One server is dead".' }
  foreach ($s in $left.Keys | Where-Object { Test-Open $_ }) { Say "Rename $(At $s)\evening to $($left[$s]) by hand, before you start this again." }
}
function Show-End {
  Say ''; Show-Serving
  Say "Try a Windows PC: ipconfig /renew must end WITHOUT an error, but for `"media disconnected`". Turn the`nnetwork of another device off and on.`nThey get none: on each server Restart-Service DHCPServer, wait two minutes, try again."
}

# ---- the guide, from the top
function Step-Guide {
  $note = Get-Note $here; if ($note -and -not $partner) { $script:partner = @(@($note.servers | ForEach-Object { $_.name }) -ne $here)[0] }
  Say "Reading $here$(if ($partner) { " and $partner. A server without power can take some minutes" })."
  $script:evening = Test-Evening
  Protect-Folder $here; Write-Log "started, SHA-256 of the file $((Get-FileHash $PSCommandPath).Hash)"; Show-Running; Show-Cut
  if ($evening) { return Show-Evening }
  if ($partner -and $(try { Test-Path -LiteralPath (At $partner) } catch { $false }) -and (Show-Off)) { return }      # its folder cannot be read: nobody knows that no move is open
  $found = Read-Network; $plan = Get-Plan $found
  if (-not $plan -and $agreed -ne "$Scope/$Prefix $($found.Partner)") {
    Say "This prepares only. Every device keeps its address.`nNetwork $Scope/$Prefix `"$($found.Name)`", $((Resolve-Row @(Get-Row)).Keep.Count) devices. Windows servers: $here (this one) and $($found.Partner)."; Show-Policy | ForEach-Object { Say "${_}: see the page." }
    if ((Ask 'Are these the network and the two servers? [y/N]') -ne 'y') { Say 'Nothing is changed.'; return }
    $script:agreed = "$Scope/$Prefix $($found.Partner)"
  }
  $script:partner = $found.Partner; $script:servers = @($here, $partner); if (Test-Open $partner) { throw $anew }
  Send-File; Show-Running; if (Show-Off) { return }
  if ($plan -and @(Get-Unreserved | Where-Object Half)) { Add-Early }      # cut off between the two servers: Look would refuse it
  $look = Read-Look -Planned:([bool]$plan)
  $look.Lines | Where-Object { $_ -like "${partner}: the policy *" -and $look.Lines -notcontains "$here$($_.Substring($partner.Length))" } | ForEach-Object { Say "${_}: see the page." }      # a policy of the partner alone: the question of the network has this server's
  if (-not $plan) { $plan = New-Plan $look; if (-not $plan) { Say 'Nothing is changed.'; return } }
  $script:First = $plan.first; $script:Last = $plan.last; Remove-Item -LiteralPath "$dir\tenko-prepare.json" -ErrorAction SilentlyContinue      # an older one says what was
  Assert-NoMain $look $First $Last; if (-not (Test-T)) { Add-T }
  Say ''; if (Test-Evening) { throw $anew }; Stop-CleanUp; if (Test-Evening) { throw $anew }; Add-Early; if (Test-Evening) { throw $anew }      # another guide typed MOVE while a question stood
  Show-TenkoSide $look $found.Name; Start-Evening
}
function Start-Guide {
  try {
    do {
      $again = $false
      try { Step-Guide } catch {
        if ("$_" -eq $anew -or (-not $evening -and (Test-Evening))) { $again = $true } else {      # another guide typed MOVE meanwhile, whatever the error says. The next pass knows of the move, so this comes once
          $why = "$_"; try { Write-Log "ended: $why" } catch { $null = $_ }
          if (-not $shown) { Say "`n${warn}Mend the reason, then start this again:"; Show-Short }; Say "`n$why"
          if ($homeward) { Show-Serving }
        }
      }
    } while ($again)
  } finally { if (-not $shown) { Say "`nTo go on, and for the way home, as administrator, on either server:"; Show-Short }; Say "The page: deploy/windows/move/README.md in Tenko's repository, at the tag of this release. The release notes have the link." }
}

# ---- how it was started. From another folder: refused below
if (-not $PSBoundParameters.Count -and $PSScriptRoot -eq $dir) { Start-Guide; return }
if ($PSBoundParameters.Count -and -not ($Scope -and $Prefix)) { 'A step needs both -Scope and -Prefix. Without any parameter this file is a guide, and asks for what it needs'; exit 1 }
if ($Go -and -not $stepLock -and $PSScriptRoot -eq $dir) {      # the step runs inside this call, so that its lock is closed at its end, whatever the end is
  $stepLock = Open-Lock; try { & $PSCommandPath @PSBoundParameters } finally { $stepLock.Close() }; return
}

# ---- which way
if ($PSScriptRoot -ne $dir -or ((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "STOP, this file runs from $dir, a real folder that only administrators can write" }
$servers = @(Get-Pair); if (-not $servers) { $servers = @($W1, $W2 | Where-Object { $_ }) }
if (-not $servers) { $servers = @($env:COMPUTERNAME) }
if ($Without -and $servers -notcontains $Without) { throw "STOP, -Without names one of $($servers -join ', ')" }
if ($servers -notcontains $env:COMPUTERNAME -or $env:COMPUTERNAME -eq $Without) { throw "STOP, this machine is ${env:COMPUTERNAME}. Run it on a server that is alive: $(@($servers | Where-Object { $_ -ne $Without }) -join ' or ')" }
$all = @(Read-Evening); $open = @($all | Where-Object { $_.Note })
if (-not $open -and $W1 -and $W2) { $servers = @($W1, $W2); $all = @(Read-Evening); $open = @($all | Where-Object { $_.Note }) }      # what is typed counts on the way forward
if (-not $open) {
  if ($Step -notin 'Look', 'Fence', 'Silence') { throw "STOP, no evening is open on $(@($all | ForEach-Object { $_.Name }) -join ' or '). Nothing is changed" }
  if ($Step -ne 'Look' -and -not ($First -and $Last)) { throw 'STOP, -First and -Last are needed' }
  try {
    Assert-Forward; (Get-Also).Say      # a bad also.csv is found before the silence, not at night
    switch ($Step) { 'Look' { Show-Look | ForEach-Object { Get-Clear $_ } } 'Fence' { Add-Fence } 'Silence' { Start-Silence } }
  } catch { if ("$_" -like 'STOP, also.csv*') { throw }; throw (Get-Clear $_) }      # a reason is one line, that of Windows, too. Only also.csv gives one for each row
  return
}
if ($Step -in 'Fence', 'Silence') { throw "STOP, an evening is open on $(@($open | ForEach-Object { $_.Name }) -join ' and '): the way back first. Nothing is changed" }
$stamp = @($open | ForEach-Object { $_.Note.stamp } | Select-Object -Unique); if ($stamp.Count -ne 1) { throw "STOP, the servers have two different evenings open: $stamp" }
# No list on one of them, or an evening that was undone: the script never said "silent since", so Tenko never served
$full = -not @($open | Where-Object { -not $_.HasList }) -and -not @($all | Where-Object { $_.Undone -contains "evening-undone-$stamp" })
foreach ($a in $all) { "$($a.Name): $(if (-not $a.Note) { 'home already, left alone' } elseif ($full) { "evening $stamp, $(@(Import-Csv $a.List).Count) devices, the whole way back" } else { "evening $stamp was never finished: only the cards" })" }
if ($Go -and $Step -ne 'Look' -and -not $TenkoIsSilent) { throw 'STOP, make Tenko silent first and say so with -TenkoIsSilent. Nothing is changed' }
switch ($Step) {
  'Look' { foreach ($o in $open) { $x = Get-Service67 $o.Name; "$($o.Name): service $($x.Status), $($x.Start), port 67 open: $($x.Port67), clock $($x.Off) s from this machine's" }; if ($full) { $also = Get-Also; $also.Say; Show-Double @(Get-Want $also) } }
  'Start' { Start-Windows } 'Reserve' { Add-Back } 'Cards' { Complete-Back } }
