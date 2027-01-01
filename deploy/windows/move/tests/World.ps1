# Two Windows DHCP servers in failover, as stand-ins, for the tests of Move-Dhcp.ps1. Every DHCP, DNS, service, network,
# rights and process command here is a function that shadows the real one, so the tests prove the script's own logic and our
# reading of Windows, never Windows. The files and folders are real, in a scratch directory.
#
# TENKO_MOVE_SCRIPT names another file to test than ..\Move-Dhcp.ps1.
#
#   $w.W1, $w.W2       what each server has; Reset-World makes both new
#   M <step>           one step, started with parameters in this process
#   Guide <answers>    the guide: the same file without a parameter. What it shows is kept, Read-Host answers from the list
#   dieAt, errAt       a change of the world, by its number or its name: the window is dead after it, or it answers with an error
#
# A letter and a number at the start of a test's name are the requirement it proves: A the start, B before the evening, P one step
# at a time, C the evening, D the way home, L the log.

$global:Source = if ($env:TENKO_MOVE_SCRIPT) { $env:TENKO_MOVE_SCRIPT } else { Join-Path (Split-Path $PSScriptRoot) 'Move-Dhcp.ps1' }
$global:Fixtures = Join-Path $PSScriptRoot 'fixtures'
$global:Root = Join-Path ([IO.Path]::GetTempPath()) "tenko-move-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
$global:apart = New-Module { }      # the script sees global names alone, as in a process of its own
$global:real = @{ name = $env:COMPUTERNAME; files = $env:ProgramFiles; modules = $env:PSModulePath; errors = $global:ErrorActionPreference }
$global:own = [Security.Principal.WindowsIdentity]::GetCurrent()

# ---- the world
function global:Row($ip, $client, $min, $state = 'Active') { [pscustomobject]@{ IPAddress = [ipaddress]$ip; ClientId = $client; AddressState = $state; LeaseExpiryTime = (Get-Date).AddMinutes($min); HostName = "h$ip"; Name = "r$ip" } }
# at: 'server', 'scope' or the address of a reservation; without it 6 is the server's and every other the scope's. type: the value's own, without it that of the definition; 'none': Windows names none
function global:Opt($id, $value, $vendor, $at, $user = '', $type) { [pscustomobject]@{ OptionId = $id; Name = "o$id"; Type = $type; Value = $value; VendorClass = $vendor; UserClass = $user; At = $(if ($at) { $at } elseif ($id -eq 6) { 'server' } else { 'scope' }) } }
# Measured: a policy stands on the server or on the scope, and is read only there. Neither its object nor -All shows what it gives: its range and its options are asked for by its name. Not measured: that a row has that name with -All too, so it has none here
function global:Pol($name, $at = 'scope', [object[]]$opt = @(), $range, $lease = '00:00:00', [bool]$on = $true) { [pscustomobject]@{ Name = $name; At = $at; Opt = $opt; Range = $range; LeaseDuration = [timespan]$lease; Enabled = $on } }
# and for the option of a user class Windows makes one by itself, with the name of the class and at the option's level
function global:Get-Pol($x, $at) { $own = @($x.policy | Where-Object { $_ -and $_.At -eq $at }); $own; $x.opt | Where-Object { $_.UserClass -and $_.At -eq $at -and $own.Name -notcontains $_.UserClass } | ForEach-Object { $_.UserClass } | Select-Object -Unique | ForEach-Object { Pol $_ $at } }
function global:Def($id, $type, [bool]$many, $vendor = '') { [pscustomobject]@{ OptionId = $id; Name = "o$id"; Type = $type; MultiValued = $many; VendorClass = $vendor } }
function global:Folder($s) { "$global:Root\$s\Program Files\TenkoMove" }
function global:Get-Short { "powershell -NoProfile -ExecutionPolicy Bypass -File `"$(Folder $env:COMPUTERNAME)\Move-Dhcp.ps1`"" }      # the short line of the server that this machine is now
function global:Use-Server($s) { $env:COMPUTERNAME = $s; $env:ProgramFiles = "$global:Root\$s\Program Files" }
function global:Stop-All { foreach ($p in @($global:procs.Values)) { $p.hang = $false; while (-not $p.ended) { Step-On $p } } }      # every step that still runs comes to its end
function global:Reset-World {
  if ($global:procs) { Stop-All }
  $global:net = '192.0.2.0'; $global:me = '192.0.2.5', 24; $global:pool = '192.0.2.100', '192.0.2.219'; $global:naked = 0
  $global:w = @{}; $global:calls = @(); $global:hook = $null; $global:spy = $null; $global:tick = 0; $global:dieAt = 0; $global:errAt = 0; $global:dead = $false; $global:dies = ''; $global:inStep = $false
  # some of the definitions that Windows has from the start. 119 and 249 have none (measured), and 1 has one more for a class
  $global:defs = @((Def 1 'DWord' $false 'Microsoft Options'), (Def 2 'DWord'), (Def 3 'IPv4Address' $true), (Def 6 'IPv4Address' $true), (Def 15 'String'), (Def 19 'Byte'), (Def 26 'Word'), (Def 42 'IPv4Address' $true), (Def 43 'BinaryData'), (Def 46 'Byte'), (Def 51 'DWord'), (Def 66 'String'), (Def 121 'BinaryData'))
  $global:late = [timespan]::Zero; $global:contacts = @(); $global:near = @(); $global:steps = [Collections.ArrayList]@(); $global:procs = @{}
  $global:tamper = $null; $global:hang = ''; $global:leave = ''; $global:onAsk = $null; $global:g = $null; $global:tenko = $false; $global:given = @(); $global:never = @(); $global:dummy = $null
  # a folder under Program Files as Windows makes it: TrustedInstaller, SYSTEM, Administrators, Users (read), CREATOR OWNER
  $ti = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
  $global:sddl = "O:BAG:SYD:AI(A;ID;FA;;;$ti)(A;CIIOID;GA;;;$ti)(A;ID;FA;;;SY)(A;OICIIOID;GA;;;SY)(A;ID;FA;;;BA)(A;OICIIOID;GA;;;BA)(A;ID;0x1200a9;;;BU)(A;OICIIOID;GXGR;;;BU)(A;OICIIOID;GA;;;CO)"
  if (Test-Path -LiteralPath $global:Root) { [IO.Directory]::GetDirectories($global:Root) | ForEach-Object { Clear-Folder $_ } }
  foreach ($s in 'W1', 'W2') {
    $global:w[$s] = @{ up = $true; why = ''; run = $true; start = 'Automatic'; card = 'Ethernet'; on = $true; broken = ''; res = @{}; lease = @(); out = @(); refuse = @(); skew = 0; gone = 0; slow = 0; shut = $false; states = @(); v6 = $null; policy = $null; filter = $false
      opt = @((Opt 6 @('192.0.2.5', '192.0.2.6'))); pool = $null; scopes = $null; paired = $true; partner = ''; acl = $global:sddl; file = ''; names = 'Always'; dns = $true; tools = $true; stuck = $false
      scav = [pscustomobject]@{ ScavengingState = $true; ScavengingInterval = [timespan]'7.00:00:00'; RefreshInterval = [timespan]'7.00:00:00'; NoRefreshInterval = [timespan]'7.00:00:00' } }
    Install $s
  }
  Use-Server W1
}
function global:Clear-Folder($path) {      # a link is taken away, never what it leads to
  $i = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue; if (-not $i) { return }
  if ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) { [IO.Directory]::Delete($path); return }
  if ($i.PSIsContainer) { [IO.Directory]::GetFileSystemEntries($path) | ForEach-Object { Clear-Folder $_ }; [IO.Directory]::Delete($path) } else { [IO.File]::Delete($path) }
}
function global:Remove-World { Clear-Folder $global:Root; $env:COMPUTERNAME = $global:real.name; $env:ProgramFiles = $global:real.files; $env:PSModulePath = $global:real.modules; $global:ErrorActionPreference = $global:real.errors }
# the file as it is, but for the way to the partner's folder and the check of who starts it
function global:Install($s) {
  if (-not $global:installed) {
    $t = [IO.File]::ReadAllText($global:Source) -replace '(?m)^#Requires -RunAs.*$', ''; $at = '"\\$s\$($dir.Replace('':'', ''$''))"'
    if (-not $t.Contains($at)) { throw "not found in ${Source}: $at" }; $global:installed = $t.Replace($at, '"$(Get-Share $s)"')
  }
  $null = [IO.Directory]::CreateDirectory((Folder $s)); [IO.File]::WriteAllText("$(Folder $s)\Move-Dhcp.ps1", $global:installed)
}
function global:Get-Share($s) { $n = "$s".Split('.')[0]; if ($n -ne $env:COMPUTERNAME) { $global:contacts += $n }; Folder $n }
function global:Srv($s, [switch]$NoService) {
  $n = $(if ($s) { "$s".Split('.')[0] } else { $env:COMPUTERNAME }); if ($n -ne $env:COMPUTERNAME) { $global:contacts += $n }
  $x = $global:w[$n]; if (-not $x) { throw "$s does not answer" }
  if (-not $x.up -or (-not $x.run -and -not $NoService)) { throw $(if ($x.why) { $x.why } else { "$s does not answer" }) }
  if (-not $NoService -and $x.gone -gt 0) { $x.gone--; throw "$s does not answer just now" }; $x
}
function global:Hide($s, $why) { $global:w[$s].up = $false; $global:w[$s].why = $why; [IO.Directory]::Move("$global:Root\$s", "$global:Root\$s-off") }      # it runs on, and cannot be read
function global:Unhide($s) { $global:w[$s].up = $true; $global:w[$s].why = ''; [IO.Directory]::Move("$global:Root\$s-off", "$global:Root\$s") }
# It answers remoting, and refuses its folders to this account. Measured on a refused folder: Test-Path then has an error, where a dead server gives False
function global:Set-Share($s, [switch]$Refused) { $global:w[$s].shut = [bool]$Refused; $f = "$global:Root\$s\Program Files"; $a = [IO.Directory]::GetAccessControl($f, 'Access'); $no = [Security.AccessControl.FileSystemAccessRule]::new($global:own.User, 'ReadAndExecute, Write', 'ContainerInherit, ObjectInherit', 'None', 'Deny')
  if ($Refused) { $a.AddAccessRule($no) } else { $null = $a.RemoveAccessRule($no) }; [IO.Directory]::SetAccessControl($f, $a) }
function global:Test-Path { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath, $PathType)
  foreach ($s in 'W1', 'W2') { if ($global:w[$s].shut -and $s -ne $env:COMPUTERNAME -and "$Path$LiteralPath".StartsWith((Folder $s), 'OrdinalIgnoreCase')) { Write-Error -Exception ([UnauthorizedAccessException]'Access is denied'); return $false } }
  Microsoft.PowerShell.Management\Test-Path @PSBoundParameters }
function global:Cut-Power($s) { Hide $s; $global:w[$s].run = $false }      # no power
function global:Give-Power($s) { Unhide $s; $global:w[$s].run = $global:w[$s].start -eq 'Automatic' }
# Every change of the world passes here, with a name
function global:Changed($name) {
  if ($global:dies -eq 'step' -and -not $global:inStep) { return }      # the step alone is cut: what the guide itself changes does not count
  $global:tick++; if ($global:tick -eq $global:dieAt -or ($name -and $name -eq $global:dieAt)) { $global:dead = $true }
  if ($global:dead) { if ($global:dies) { break $global:dies }; throw 'cut off here' }      # a dead process runs no catch block, so the label. With no label an error stands for the death, as catch blocks may then run
  if ($global:tick -eq $global:errAt -or ($name -and $name -eq $global:errAt)) { $global:errAt = 0; throw 'cut off here' }
}
function global:Alive { if ($global:dead) { if ($global:dies) { break $global:dies }; throw 'the window is dead' } }
foreach ($n in 'New-Item', 'Set-Content', 'Copy-Item', 'Rename-Item', 'Remove-Item') {
  Set-Item "function:global:$n" ([scriptblock]::Create("Alive; if (`$MyInvocation.ExpectingInput) { `$input | Microsoft.PowerShell.Management\$n @args } else { Microsoft.PowerShell.Management\$n @args }; Changed"))
}
function global:Export-Csv { Alive; $input | Microsoft.PowerShell.Utility\Export-Csv @args; if ("$args" -notmatch 'preview') { Changed } }
function global:Get-Date {      # late: how far this world is ahead of the machine
  if ($MyInvocation.ExpectingInput) { $input | Microsoft.PowerShell.Utility\Get-Date @args }
  elseif ($args -contains '-Date' -or ($args.Count -and $args[0] -isnot [string])) { Microsoft.PowerShell.Utility\Get-Date @args }
  else { Microsoft.PowerShell.Utility\Get-Date ([datetime]::Now + $global:late) @args }
}

# ---- DHCP
function global:New-Scope($id, $mask, $from, $to, $state = 'Active', $name = 'Office') { [pscustomobject]@{ ScopeId = [ipaddress]$id; SubnetMask = [ipaddress]$mask; Name = $name; State = $state; StartRange = [ipaddress]$from; EndRange = [ipaddress]$to; LeaseDuration = [timespan]'00:30:00' } }
function global:Get-DhcpServerv4Scope { param($ComputerName, $ScopeId) $x = Srv $ComputerName; $p = $(if ($x.pool) { $x.pool } else { $global:pool })
  $all = $(if ($null -ne $x.scopes) { $x.scopes } else { New-Scope $global:net $(if ($global:me[1] -eq 16) { '255.255.0.0' } else { '255.255.255.0' }) $p[0] $p[1] }); $all | Where-Object { -not $ScopeId -or "$ScopeId" -eq "$($_.ScopeId)" } }
function global:Get-DhcpServerv6Scope { param($ComputerName) if ($x = (Srv $ComputerName).v6) { $x } }
function global:Get-DhcpServerv4MulticastScope { param($ComputerName) $null = Srv $ComputerName }
# states: what the pair says, one a reading, the last one stays. Empty: Normal
function global:Get-DhcpServerv4Failover { param($ComputerName, $ScopeId) $x = Srv $ComputerName; if (-not $x.paired) { return }
  $is = @($x.states)[0]; if ("$is" -eq 'unread') { $x.states = @($x.states | Select-Object -Skip 1); throw 'WIN32 1722' }; if ($x.states.Count -gt 1) { $x.states = @($x.states | Select-Object -Skip 1) }
  $n = $(if ($ComputerName) { "$ComputerName".Split('.')[0] } else { $env:COMPUTERNAME })
  [pscustomobject]@{ ScopeId = @([ipaddress]$global:net); Name = 'p'; State = $(if ($is) { $is } else { 'Normal' }); PartnerServer = $(if ($x.partner) { $x.partner } elseif ($n -eq 'W2') { 'W1.corp.example.test' } else { 'w2.corp.example.test' }) } }
function global:Get-DhcpServerv4Binding { param($ComputerName) $x = Srv $ComputerName; foreach ($n in $x.card) { [pscustomobject]@{ InterfaceAlias = $n; BindingState = $x.on; IPAddress = [ipaddress]'192.0.2.5' } } }
function global:Set-DhcpServerv4Binding { param($ComputerName, $InterfaceAlias, $BindingState) Alive; $x = Srv $ComputerName; if (@($x.card) -cnotcontains $InterfaceAlias) { throw 'no such interface alias' }; $x.on = $BindingState; $global:calls += "card $ComputerName $BindingState"; if ($global:hook) { & $global:hook $ComputerName $BindingState }; if ($BindingState) { Watch-Answer "$ComputerName".Split('.')[0] }; Changed "card $ComputerName $BindingState" }
function global:Get-DhcpServerv4Reservation { param($ComputerName, $ScopeId) $r = (Srv $ComputerName).res; foreach ($k in @($r.Keys)) { [pscustomobject]@{ IPAddress = [ipaddress]$k; ClientId = $r[$k]; Name = 'n' } } }
function global:Add-DhcpServerv4Reservation { param($ComputerName, $ScopeId, [ipaddress]$IPAddress, $ClientId, $Description) Alive; $x = Srv $ComputerName; $ip = "$IPAddress"
  if ($x.res[$ip] -or $x.refuse -contains $ip -or -not (InPool $ip)) { throw 'Failed to reserve IP address' }; $x.res[$ip] = $ClientId; if ($x.lease.Count -in 1..99) { foreach ($l in $x.lease) { if ("$($l.IPAddress)" -eq $ip) { $l.AddressState = 'InactiveReservation'; $l.LeaseExpiryTime = $null } } }; $global:calls += "reserve $ComputerName $ip"; Changed "reserve $ComputerName $ip" }
# measured: the row of a lease that became a reservation reads InactiveReservation, with no end, until its device asks again. This is when they do
function global:Renew-All { foreach ($s in 'W1', 'W2') { foreach ($l in $global:w[$s].lease) { if ($l.AddressState -eq 'InactiveReservation') { $l.AddressState = 'ActiveReservation' } } } }
function global:InPool($ip) { [version]"$ip" -ge [version]$global:pool[0] -and [version]"$ip" -le [version]$global:pool[1] }
# By a network or by one address, never both, as Windows' own command. Measured: a server that does not answer is an error that -ErrorAction can silence. That no row at the address is one too is assumed
function global:Get-DhcpServerv4Lease { [CmdletBinding(DefaultParameterSetName = 'net')] param($ComputerName, [Parameter(ParameterSetName = 'net')]$ScopeId, [Parameter(ParameterSetName = 'net')][switch]$AllLeases, [Parameter(ParameterSetName = 'ip')][ipaddress]$IPAddress)
  try { $rows = @((Srv $ComputerName).lease | Where-Object { -not $IPAddress -or "$($_.IPAddress)" -eq "$IPAddress" }); if ($IPAddress -and -not $rows) { throw "Failed to get lease information for IPAddress $IPAddress" }; $rows } catch { Write-Error "$_" } }
function global:Get-DhcpServerv4ExclusionRange { param($ComputerName, $ScopeId) (Srv $ComputerName).out | ForEach-Object { [pscustomobject]@{ StartRange = [ipaddress]$_.StartRange; EndRange = [ipaddress]$_.EndRange } } }
function global:Add-DhcpServerv4ExclusionRange { param($ComputerName, $ScopeId, [ipaddress]$StartRange, [ipaddress]$EndRange) Alive; $x = Srv $ComputerName; if (-not (InPool $StartRange)) { throw 'the range is not in the scope' }; $x.out += [pscustomobject]@{ StartRange = "$StartRange"; EndRange = "$EndRange" }; Changed "keep out $ComputerName" }
function global:Remove-DhcpServerv4ExclusionRange { param($ComputerName, $ScopeId, $StartRange, $EndRange) Alive; $x = Srv $ComputerName; $x.out = @($x.out | Where-Object { $_.StartRange -ne "$StartRange" }); Changed "let in $ComputerName" }
function global:Get-DhcpServerSetting { param($ComputerName) [pscustomobject]@{ ConflictDetectionAttempts = 0 } }
function global:Get-DhcpServerv4DnsSetting { param($ComputerName, $ScopeId) [pscustomobject]@{ DynamicUpdates = (Srv $ComputerName).names; NameProtection = $true; DeleteDnsRROnLeaseExpiry = $true } }
function global:Get-DhcpServerv4Policy { param($ComputerName, $ScopeId) Get-Pol (Srv $ComputerName) $(if ($ScopeId) { 'scope' } else { 'server' }) | Select-Object Name, LeaseDuration, Enabled }
function global:Get-DhcpServerv4PolicyIPRange { param($ComputerName, [Parameter(Mandatory)]$ScopeId, $Name) $p = @(Get-Pol (Srv $ComputerName) 'scope' | Where-Object { $_.Name -eq $Name }); if (-not $p) { throw "Failed to get the policy $Name in $ScopeId" }; if ($p[0].Range) { [pscustomobject]@{ Name = $Name; StartRange = [ipaddress]$p[0].Range; EndRange = [ipaddress]$p[0].Range } } }
function global:Get-DhcpServerv4FilterList { param($ComputerName) [pscustomobject]@{ Allow = (Srv $ComputerName).filter; Deny = $false } }
function global:Get-DhcpServerv4OptionValue { param($ComputerName, $ScopeId, $ReservedIP, $PolicyName, [switch]$All) $at = $(if ($ReservedIP) { "$ReservedIP" } elseif ($ScopeId) { 'scope' } else { 'server' }); $x = Srv $ComputerName; $rows = @($x.opt | Where-Object { $_.At -eq $at })
  if ($PolicyName) { $p = @(Get-Pol $x $at | Where-Object { $_.Name -eq $PolicyName }); if (-not $p) { throw "Failed to get the policy $PolicyName" }; $rows = @($p[0].Opt) + @($rows | Where-Object { $_.UserClass -eq $PolicyName }) }
  foreach ($o in $rows) { if ($o) { $o = $o.PSObject.Copy(); $o | Add-Member PolicyName $(if (-not $All) { "$PolicyName" }); if ($PolicyName) { $o.UserClass = '' }; if ($o.Type -eq 'none') { $o.Type = '' } elseif (-not $o.Type) { $o.Type = @($global:defs | Where-Object { $_.OptionId -eq $o.OptionId -and -not $_.VendorClass })[0].Type }; $o } } }
function global:Get-DhcpServerv4OptionDefinition { param($ComputerName, $OptionId, $VendorClass, [switch]$All) $null = Srv $ComputerName; $global:defs | Where-Object { $All -or -not $_.VendorClass } }

# ---- the network, the services, the clean-up, the rights
function global:Get-NetIPAddress { param($AddressFamily) $net, $last = $global:me[0] -split '\.(?=\d+$)'; [pscustomobject]@{ IPAddress = "$net.$([int]$last + ($env:COMPUTERNAME -eq 'W2'))"; PrefixLength = $global:me[1]; InterfaceAlias = 'Ethernet' } }
function global:Get-NetNeighbor { param($AddressFamily) $global:near | ForEach-Object { [pscustomobject]@{ IPAddress = $_; State = 'Reachable' } } }
function global:Test-Connection { param($ComputerName, $Count, [switch]$AsJob) }
function global:Wait-Job { param([Parameter(ValueFromPipeline)]$x) }
function global:Receive-Job { param([Parameter(ValueFromPipeline)]$x) }
# A service command speaks of the machine it runs on. The script reaches its own without remoting
function global:Get-Service { [CmdletBinding()] param([Parameter(Position = 0)]$Name) $x = $global:w[$env:COMPUTERNAME]
  if ($Name -eq 'DHCPServer') { [pscustomobject]@{ Name = $Name; Status = $(if ($x.run) { 'Running' } else { 'Stopped' }); StartType = $x.start } }
  elseif ($Name -eq 'DNS' -and $x.dns) { [pscustomobject]@{ Name = $Name; Status = 'Running'; StartType = 'Automatic' } }
  else { Write-Error "Cannot find any service with service name '$Name'." } }
function global:Get-NetUDPEndpoint { [CmdletBinding()] param($LocalPort) $x = $global:w[$env:COMPUTERNAME]; if ($x.run -and $x.on) { [pscustomobject]@{ LocalPort = 67 } } }
function global:Set-Service { param($Name, $StartupType, $ErrorAction) Alive; $global:w[$env:COMPUTERNAME].start = "$StartupType"; if ("$StartupType" -eq 'Disabled') { Changed "disable $env:COMPUTERNAME" } }
function global:Stop-Service { param($Name, [switch]$Force, $ErrorAction) Alive; $global:w[$env:COMPUTERNAME].run = $false; Changed "stop $env:COMPUTERNAME" }
function global:Start-Service { param($Name, $ErrorAction) Alive; $x = $global:w[$env:COMPUTERNAME]; if ($x.broken) { throw $x.broken }; if (-not $x.run) { $x.run = $true; $x.gone = $x.slow }; Watch-Answer $env:COMPUTERNAME; Changed "start $env:COMPUTERNAME" }
# measured: without the DNS role the command itself is not found. tools: the DNS service is there, and its commands are not
function global:Get-DnsServerScavenging { param($ComputerName) $x = Srv $ComputerName -NoService; if (-not $x.dns -or -not $x.tools) { throw [Management.Automation.CommandNotFoundException]"The term 'Get-DnsServerScavenging' is not recognized as the name of a cmdlet." }; $x.scav }
function global:Set-DnsServerScavenging { param($ComputerName, [bool]$ScavengingState, [timespan]$ScavengingInterval, [switch]$ApplyOnAllZones, [switch]$PassThru, [switch]$Force, $Confirm)
  Alive; $x = Srv $ComputerName -NoService; if (-not $x.dns) { throw 'no DNS server' }; $new = $x.scav.PSObject.Copy()
  if ($PSBoundParameters.ContainsKey('ScavengingState')) { $new.ScavengingState = $ScavengingState }; if ($PSBoundParameters.ContainsKey('ScavengingInterval')) { $new.ScavengingInterval = $ScavengingInterval }
  if ($ApplyOnAllZones) { $global:calls += 'the zones too' }; if (-not $x.stuck) { $x.scav = $new }; Changed 'clean-up' }
# acl: the folder's rights. file: what the script file in it has beside what it inherits
function global:Get-Acl { param($LiteralPath) foreach ($s in 'W1', 'W2') {
  if ((Folder $s) -eq $LiteralPath) { $a = [Security.AccessControl.DirectorySecurity]::new(); $a.SetSecurityDescriptorSddlForm($global:w[$s].acl); return $a }
  if ("$(Folder $s)\Move-Dhcp.ps1" -eq $LiteralPath) { $a = [Security.AccessControl.FileSecurity]::new(); $a.SetSecurityDescriptorSddlForm("O:BAG:SYD:AI$($global:w[$s].file)(A;ID;FA;;;SY)(A;ID;FA;;;BA)"); return $a } }
  throw "nobody gave $LiteralPath any rights" }
function global:Set-Acl { param($LiteralPath, $AclObject) Alive; foreach ($s in 'W1', 'W2') {
  if ((Folder $s) -eq $LiteralPath) { $global:w[$s].acl = $AclObject.GetSecurityDescriptorSddlForm('All'); Changed "rights $s" }
  if ("$(Folder $s)\Move-Dhcp.ps1" -eq $LiteralPath) { if ($AclObject.AreAccessRulesProtected) { throw 'the file inherits no more' }; $global:w[$s].file = $AclObject.GetSecurityDescriptorSddlForm('Access') -replace '^D:[A-Z]*'; Changed "rights of the file on $s" } } }
# A block for the partner runs here with the partner's name, sees nothing of the script that sent it, and is refused by the machine itself. Windows adds the server's name to each text that comes back
function global:Invoke-Command { param($ComputerName, $ScriptBlock, $ArgumentList) $n = "$ComputerName".Split('.')[0]; if ($n -eq $env:COMPUTERNAME) { throw 'Access is denied' }
  $x = Srv $n -NoService; $t = "$ScriptBlock"; if ($t -notmatch 'PSModulePath') { $global:naked++ }; if ($t -match 'Stop-Service' -and $t -notmatch "(?s)Stop-Service DHCPServer.*OpenSubKey\('SYSTEM'\).*RegFlushKey.*throw") { $global:naked++ }
  $here = $env:COMPUTERNAME; $modules = $env:PSModulePath
  try { Use-Server $n; & $global:apart { param($b, $with) & $b @with } ([scriptblock]::Create($t)) @($ArgumentList) | ForEach-Object { if ($_.PSObject.Properties['Utc']) { $_.Utc += $x.skew * 10000000L }; if ($_ -is [string]) { $_ | Add-Member PSComputerName $n -PassThru } else { $_ } } }
  finally { Use-Server $here; $env:PSModulePath = $modules } }

# ---- one step by its parameters
function global:M { param($Step = 'Look', [switch]$Go, [switch]$Say, $Without, $Prefix = $global:me[1], $W2 = 'W2', $First = '192.0.2.200', $Last = '192.0.2.219', [switch]$All)
  $a = @{ Scope = $global:net; Prefix = $Prefix; W1 = 'W1'; W2 = $W2; First = $First; Last = $Last; Step = $Step; Go = $Go; TenkoIsSilent = $Say }; if ($Without) { $a.Without = $Without }
  if ($All) { $seen = @(); try { Invoke-File $a | ForEach-Object { $seen += "$_" } } catch { $seen += "THROWN $_" }; $seen -join "`n" }      # what was said before a STOP, too
  else { try { Invoke-File $a | Out-String -Width 4096 } catch { "THROWN $_" } } }
function global:Invoke-File($a, $file = "$(Folder $env:COMPUTERNAME)\Move-Dhcp.ps1") {
  if ($a.Step -eq 'Silence') { $global:late += [timespan]::FromSeconds(2) }      # a stamp of its own for each evening
  $modules = $env:PSModulePath; $errors = $global:ErrorActionPreference; $env:PSModulePath = $global:real.modules; $global:ErrorActionPreference = 'Continue'
  # What a process sets is its own, and its files are let go at its end: so the file runs as the one scope of a new module, whose variables can be read afterwards
  $global:LASTEXITCODE = 0; try { . (New-Module { }) { param($__file, $__with) try { . $__file @__with } finally { foreach ($__v in @(Get-Variable -Scope 0) + @(Get-Variable -Scope Global)) { if ($__v.Value -is [IO.FileStream]) { $__v.Value.Dispose() } } } } $file $a }
  finally { $env:PSModulePath = $modules; $global:ErrorActionPreference = $errors }
}
function global:Test-Held($s) { $f = "$(Folder $s)\step.lock"; if (-not [IO.File]::Exists($f)) { return $false }; try { [IO.File]::Open($f, 'Open', 'Write', 'ReadWrite').Close(); $false } catch { $true } }
function global:Back($without) { $a = @{ Go = $true; Say = $true }; if ($without) { $a.Without = $without }; (M Start @a) + (M Reserve @a) + (M Cards @a) }

# ---- a step in a process of its own: it runs here and at once, and its words reach the file line by line, one each time the guide looks
function global:Start-Process { param([Parameter(Position = 0)]$FilePath, [Parameter(Position = 1)]$ArgumentList, $WindowStyle, $RedirectStandardOutput, $RedirectStandardError, $WorkingDirectory, [switch]$PassThru, [switch]$Wait, [switch]$NoNewWindow)
  if ("$FilePath" -match '(^|\\)explorer(\.exe)?$') { $global:g.explorer += "$ArgumentList"; return }
  $line = @($ArgumentList) -join ' '      # as Windows gets it: a path with a blank and no quotation marks falls apart
  $t = @([regex]::Matches($line, '"([^"]*)"|(\S+)') | ForEach-Object { if ($_.Groups[1].Success) { $_.Groups[1].Value } else { $_.Value } })
  $i = [array]::IndexOf(@($t | ForEach-Object { $_.ToLower() }), '-file'); if ($i -lt 0) { throw "a step is started with -File: $line" }
  $a = @{}; for ($j = $i + 2; $j -lt $t.Count; $j++) { $n = $t[$j].TrimStart('-'); if ($j + 1 -lt $t.Count -and -not $t[$j + 1].StartsWith('-')) { $j++; $a[$n] = $t[$j] } else { $a[$n] = $true } }
  $say = [bool]$a.TenkoIsSilent; $null = $global:steps.Add([pscustomobject]@{ Step = "$($a.Step)"; Go = [bool]$a.Go; Say = $say; Without = "$($a.Without)"; First = "$($a.First)"; Last = "$($a.Last)"; Line = $line; Exe = "$FilePath"; Window = "$WindowStyle"; Words = $RedirectStandardOutput; Server = $env:COMPUTERNAME; Plan = Test-Path -LiteralPath "$(Folder $env:COMPUTERNAME)\plan.json"; Shown = $global:g.screen.Count })
  $p = @{ id = [int]::MaxValue - $global:steps.Count; code = -1; why = ''; queue = [Collections.Queue]::new(); touched = $false; ended = $false; hang = $global:hang -eq $a.Step; polls = 0
    out = [IO.File]::Open($RedirectStandardOutput, 'Create', 'Write', 'ReadWrite'); err = [IO.File]::Open($RedirectStandardError, 'Create', 'Write', 'ReadWrite') }
  $global:procs[$p.id] = $p; $back = $false
  try {
    $global:inStep = $true; :step do { try { Invoke-File $a $t[$i + 1] | ForEach-Object { $p.queue.Enqueue("$_") }; $p.code = [int]$global:LASTEXITCODE } catch { $p.why = "$_"; $p.code = 1 } } while ($false); $global:inStep = $false
    if ($global:dies -eq 'step') { $global:dead = $false; $global:dieAt = 0 }
    if ($global:tamper) { & $global:tamper $a.Step $p }
    if ($global:leave -eq $a.Step) { $global:leave = ''; break window }      # the window is closed, and the step goes on to its end
    $back = $true
  } finally { $global:inStep = $false; if (-not $back) { $p.hang = $false; while (-not $p.ended) { Step-On $p } } }
  if ($Wait) { while (-not $p.ended) { Step-On $p } }
  if (-not $PassThru) { return }
  $o = [pscustomobject]@{ Id = $p.id; P = $p }
  $o | Add-Member ScriptProperty Handle { $this.P.touched = $true; 1 }
  $o | Add-Member ScriptProperty HasExited { Step-On $this.P; $this.P.ended }
  $o | Add-Member ScriptProperty ExitCode { if ($this.P.ended -and $this.P.touched) { $this.P.code } }      # measured: nothing at all, when nobody asked for Handle while it ran
  $o
}
function global:Step-On($p) {
  if ($p.ended) { return }; $enc = New-Object Text.UTF8Encoding $false; $p.polls++
  if ($p.queue.Count) { $b = $enc.GetBytes("$($p.queue.Dequeue())`r`n"); $p.out.Write($b, 0, $b.Length); $p.out.Flush(); return }
  if ($p.hang -and $p.polls -lt 5000) { return }
  # measured: an error is wrapped at 119 characters, in the middle of a word, and followed by where it was thrown
  if ($p.why) { $b = $enc.GetBytes("$("$($p.why)`r`nAt $(Folder $env:COMPUTERNAME)\Move-Dhcp.ps1:1 char:1" -replace '([^\r\n]{119})(?=[^\r\n])', "`$1`r`n")`r`n+ throw`r`n+ ~~~~~`r`n    + CategoryInfo          : OperationStopped: (:) [], RuntimeException`r`n    + FullyQualifiedErrorId : x`r`n `r`n"); $p.err.Write($b, 0, $b.Length) }
  $p.out.Close(); $p.err.Close(); $p.ended = $true; [IO.File]::SetLastWriteTime($p.out.Name, (Get-Date))      # by the clock of this world, as every other time here
}
function global:Stop-Process { [CmdletBinding()] param($Id, [switch]$Force) $global:calls += "ended $Id"; if ($p = $global:procs[[int]$Id]) { if ($p.ended) { throw "Cannot find a process with the process identifier $Id." }; $p.queue.Clear(); $p.why = ''; $p.code = -1; $p.hang = $false; Step-On $p } elseif ($global:dummy -and $global:dummy.Id -eq $Id) { $global:dummy.Kill(); $null = $global:dummy.WaitForExit(30000) } }
function global:Start-Sleep { param([Parameter(Position = 0)]$Seconds = 0, $Milliseconds = 0) if ($global:spy) { & $global:spy }; if (-not $global:g) { return }
  if ($global:hang) { $global:late += [timespan]::FromSeconds($Seconds) + [timespan]::FromMilliseconds($Milliseconds) }
  $global:g.sleeps++; if ($global:g.sleeps -gt 5000) { $global:g.wrong = 'the guide waits without an end'; break window } }

# ---- the person in front of the guide
$global:questions = [ordered]@{      # each question by its own words
  Net = 'Are these the network and the two servers\?'; T = 'Set these addresses aside\?'; Clean = 'Stop the clean-up\?'; Ready = 'M = move now'; Move = 'Type MOVE to begin'
  Reserve = 'Reserve all \d+ addresses now\?'; Home = 'H = go home to Windows'; Off = 'Type TENKO IS OFF to go on'; Alone = 'Go home with \S{1,15} alone\?' }
function global:Show($text) { if ($global:g.screen.Count -gt 20000) { $global:g.wrong = 'the guide writes without an end'; $global:g.screen.Clear(); break window }; foreach ($l in "$text" -split "`r?`n") { if ($global:g.half) { $global:g.screen[$global:g.screen.Count - 1] += $l; $global:g.half = $false } else { $global:g.screen.Add($l) } } }
function global:Write-Host { param([Parameter(Position = 0, ValueFromPipeline, ValueFromRemainingArguments)]$Object, [switch]$NoNewline, $Separator = ' ', $ForegroundColor, $BackgroundColor) process { if ($global:g) { Show (@($Object) -join $Separator); $global:g.half = [bool]$NoNewline } } }
function global:Read-Host { param([Parameter(Position = 0)]$Prompt, [switch]$AsSecureString)
  if ($Prompt) { Show $Prompt }; $global:g.half = $false; $since = @($global:g.screen | Select-Object -Skip $global:g.from) -join "`n"; $global:g.from = $global:g.screen.Count
  $at = -1; $name = '?'; foreach ($k in $global:questions.Keys) { $m = @([regex]::Matches($since, $global:questions[$k])); if ($m -and $m[-1].Index -gt $at) { $at = $m[-1].Index; $name = $k } }
  if ($name -eq '?') { $end = @($since -split "`n" | Where-Object { $_.Trim() } | Select-Object -Last 3) -join "`n"; if ($end -cmatch '\bE\b') { $name = 'E' } elseif ($end -match '\by/N\b') { $name = 'YesNo' } elseif ($end -match 'Enter|Quit') { $name = 'Enter' } }
  $global:g.asked += $name; if ($global:onAsk) { & $global:onAsk $name $since }
  if ($global:g.asked.Count -gt 30) { $global:g.wrong = 'the guide asks without an end'; break window }
  $a = $null
  if ($global:g.person) { if ($global:g.person.ContainsKey($name)) { $v = @($global:g.person[$name]); $a = $v[0]; if ($v.Count -gt 1) { $global:g.person[$name] = $v[1..($v.Count - 1)] } } }
  else { while ($null -eq $a -and $global:g.next.Count) { $k, $v = $global:g.next.Peek().Split('=', 2); if ($k.TrimEnd('?') -eq $name) { $null = $global:g.next.Dequeue(); $a = $v } elseif ($k.EndsWith('?')) { $null = $global:g.next.Dequeue() } else { break } } }
  if ($null -eq $a) { if ($name -in 'Enter', 'Reserve') { $a = '' } else { $global:g.wrong = "the guide asked '$name', and the person had $(if ($global:g.next.Count) { "an answer to '$($global:g.next.Peek())'" } else { 'no answer left' })"; break window } }
  if ($name -eq 'Off' -and $a -eq 'TENKO IS OFF') { $global:tenko = $false }; Show "==== $name = '$a'"; $global:g.from = $global:g.screen.Count; $a
}
# Guide 'Net=y', 'T=y': the questions in this order, each asked; 'Clean?=' may be asked. Reserve is asked in most worlds: a test that says nothing of it presses Enter. Guide @{ Home = 'H' }: any order, any number of times
function global:Guide { param([Parameter(Position = 0)]$Answers = @(), $On, $From, $With = @{})
  if ($On) { Use-Server $On }; $was = $global:g; $first = $global:steps.Count; $here = $env:COMPUTERNAME
  $global:g = @{ screen = [Collections.Generic.List[string]]::new(); half = $false; from = 0; asked = @(); person = $(if ($Answers -is [hashtable]) { $Answers.Clone() }); next = [Collections.Queue]@($(if ($Answers -isnot [hashtable]) { $Answers })); wrong = ''; sleeps = 0; explorer = @(); died = $true; code = -1 }
  try {
    :window do {
      try { Invoke-File $With $(if ($From) { $From } else { "$(Folder $here)\Move-Dhcp.ps1" }) | ForEach-Object { Show "$_" }; $global:g.code = [int]$global:LASTEXITCODE } catch { Show "$_"; $global:g.code = 1 }
      $global:g.died = $false
    } while ($false)
  } finally { Stop-All; $r = $global:g; $global:g = $was; $global:dead = $false; $global:dieAt = 0; $global:dies = ''; Use-Server $here }
  $text = $r.screen -join "`n"; $left = @($r.next | Where-Object { $_ -notmatch '^\w+\?=' })
  if ($r.wrong) { throw "$($r.wrong). The screen:`n$text" }
  if ($left -and -not $r.died) { throw "the guide ended and never asked '$($left[0].Split('=')[0])'. The screen:`n$text" }
  [pscustomobject]@{ Text = $text; Lines = @($r.screen); Asked = $r.asked; Explorer = $r.explorer; Died = $r.died; Code = $r.code; Steps = @($global:steps | Select-Object -Skip $first) }
}

# ---- what the tests ask of the world
function global:Serving { @(foreach ($s in 'W1', 'W2') { if ($global:w[$s].run -and $global:w[$s].on -and $global:w[$s].start -eq 'Automatic') { $s } }) -join ' ' }
function global:Evenings($s, $like = 'evening') { @(Get-ChildItem (Folder $s) -Directory -Filter $like).Count }
function global:Pins($s) { $d = @(Get-ChildItem (Folder $s) -Directory -Filter evening* | Sort-Object LastWriteTime)[-1]; @(Import-Csv "$($d.FullName)\pins.csv") }
function global:Also($text, $on = @('W1', 'W2')) { foreach ($s in $on) { [IO.File]::WriteAllText("$(Folder $s)\also.csv", $text) } }
function global:Leases([scriptblock]$rows) { foreach ($s in 'W1', 'W2') { $global:w[$s].lease = @(& $rows) } }
# A card's name: every character that may stand in a line to paste, and others that may not. The last ones are letters that a code page can write as a sign
$global:usual = @('AZ', 'az', '09', 'a b', 'a-b', 'a_b', 'a.b', 'a(1)', 'a #2', "N$([char]0xE4)t", "$([char]0xD6)st", 'vEthernet (Intel(R) Ethernet Connection (17) I219-LM - Virtual Switch)', ('a' * 79))
$global:unusual = @(@(0, 7, 9, 10, 13) + (33..126 | Where-Object { [char]$_ -notmatch '[A-Za-z0-9_.()#-]' }) + 127, 0xA0, 0x85, 0xAD, 0x2018, 0x2019, 0x201A, 0x201B, 0x201C, 0x201D, 0x2028, 0x2029, 0x202E, 0x1C0, 0x2B9, 0x2BA, 0x2BC | ForEach-Object { "a$([char]$_)b" }) + "az`n" + '' + 'a' * 80
$global:a = 'aa-aa-aa-aa-aa-01'; $global:b = 'bb-bb-bb-bb-bb-02'; $global:c = 'cc-cc-cc-cc-cc-03'; $global:d = 'dd-dd-dd-dd-dd-04'; $global:duid = '11-22-33-44-00-02-00-00-ab-11-01-02'
function global:Evening { Reset-World; Leases { Row 192.0.2.101 $global:a 20; Row 192.0.2.102 $global:b 25 }; $null = M Fence -Go; $r = M Silence -Go; if ($r -notmatch 'silent since') { throw "NO EVENING: $r" } }
function global:Get-Windows { foreach ($s in 'W1', 'W2') { $x = $global:w[$s]; "$s $($x.run) $($x.start) $($x.on) | $(@($x.res.Keys | Sort-Object | ForEach-Object { "$_ $($x.res[$_])" }) -join ',') | $(@($x.out | ForEach-Object { "$($_.StartRange)-$($_.EndRange)" }) -join ',') | $($x.scav.ScavengingState) $($x.scav.ScavengingInterval)" } }

# ---- the words, and the three things that must never be
function global:Read-Words($name) {      # one block of fixtures\words.txt
  $on = $false; foreach ($l in [IO.File]::ReadAllLines("$global:Fixtures\words.txt")) { if ($l -like '== *') { $on = $l -ceq "== $name" } elseif ($on) { $l } }
}
# No line of the guide's own but a command is over 100 characters: it goes on at a blank, on the next line after four blanks. How many lines from $i on are the one line $x, 0 for none
function global:Measure-Line($lines, $i, $x) {
  $l = "$($lines[$i])"; $found = 0
  for ($n = 1; ; $n++) {
    if ($l -cmatch $x) { $found = $n }
    if ($i + $n -ge $lines.Count -or $lines[$i + $n] -cnotmatch '^ {4}(\S+)' -or $lines[$i + $n - 1].Length + 1 + $Matches[1].Length -le 100) { return $found }
    $l += ' ' + $lines[$i + $n].Substring(4)
  }
}
# The rows of the screen that the window itself would fold: over 100 cells, two for a sign outside ASCII. A line to paste is whole
function global:Get-Wide($r) { $r.Lines | Where-Object { $_.Length + ($_ -replace '[ -~]').Length -gt 100 -and $_ -notmatch '^ (powershell|icacls|rmdir) |^  by hand, ' } }
# The block stands on the screen, line after line, with its values. A value that is not given may be anything
function global:Assert-Words($r, $name, $values = @{}) {
  $v = @{ W1 = 'W1'; W2 = 'W2'; net = '192.0.2.0/24'; name = 'Office'; N = 2; short = Get-Short } + @{}; foreach ($k in $values.Keys) { $v[$k] = $values[$k] }
  $want = @(Read-Words $name | ForEach-Object {
    $maybe = $_.StartsWith('?'); $l = $_.TrimStart('?').TrimEnd(' ', ':'); $x = [regex]::Replace([regex]::Escape($l), '<([^>]+)>', { param($m) $k = $m.Groups[1].Value.Replace('\ ', ' '); if ($null -ne $v[$k]) { "(?i:$([regex]::Escape("$($v[$k])")))" } elseif ($k -eq 'end') { '.*' } else { '.+' } })
    $x = $x -replace '\\\[(OLD\\ PIN|LEFT\\ OUT)\]\s*(\\ )+', '(\[?$1\]?)?\s*'      # with the brackets or without: the words do not say
    @{ line = $l; maybe = $maybe; any = $l -eq '...'; x = "^$x[ :]*$" } })
  if (-not $want) { throw "no words $name" }; $best = -1; $miss = ''
  for ($i = 0; $i -lt $r.Lines.Count; $i++) {
    $j = $i; $ok = $true
    for ($k = 0; $k -lt $want.Count; $k++) { $q = $want[$k]
      if ($q.any) { while ($j -lt $r.Lines.Count -and $j -lt $i + 30 -and -not (Measure-Line $r.Lines $j $want[$k + 1].x)) { $j++ } }
      elseif ($j -lt $r.Lines.Count -and ($n = Measure-Line $r.Lines $j $q.x)) { $j += $n } elseif (-not $q.maybe) { $ok = $false; if ($k -gt $best) { $best = $k; $miss = "$($q.line)`nand there stands:`n$($r.Lines[$j])" }; break } }
    if ($ok) { $long = @($r.Lines[$i..($j - 1)] | Where-Object { $_.Length -gt 100 -and $_.LastIndexOf(' ', 100) -gt 4 -and $_ -notmatch '^ (powershell|icacls|rmdir) ' }); if ($long) { throw "$name has a line over 100 characters: $long" }; return }
  }
  throw "the words of $name are not on the screen as they stand in words.txt. Missing: $miss`n---- the screen`n$($r.Text)"
}
function global:Assert-ShortLine($r) { @($r.Lines | Where-Object { $_.Trim() } | Select-Object -Last 4 | ForEach-Object { $_.Trim() }) | Should -Contain (Get-Short) -Because "the guide ends with the short line`n$($r.Text)"
  [regex]::Matches(($r.Text -replace '\n {4}(?=\S)', ' '), 'deploy/windows/move/README\.md').Count | Should -Be 1 -Because "each end says once where the page is`n$($r.Text)" }
function global:Assert-Order($text, [string[]]$parts) { $at = -1; foreach ($p in $parts) { $i = $text.IndexOf($p, $at + 1, [StringComparison]::Ordinal); $i | Should -BeGreaterThan $at -Because "'$p' stands after what comes before it in: $text"; $at = $i } }
function global:Split-At($r, $name, $answer) {      # what stands before an answer, and what after it
  $i = [array]::IndexOf($r.Lines, "==== $name = '$answer'"); if ($i -lt 0) { throw "the guide never asked '$name', or got another answer than '$answer'. The screen:`n$($r.Text)" }
  @{ before = @($r.Lines | Select-Object -First $i) -join "`n"; after = @($r.Lines | Select-Object -Skip ($i + 1)) -join "`n" } }
function global:Get-Plan($s = 'W1') { $f = "$(Folder $s)\plan.json"; if ([IO.File]::Exists($f)) { [IO.File]::ReadAllText($f) } }
# Tenko serves: every pin of the list, and a new device on the first address of T
function global:Start-Tenko { $global:tenko = $true; $global:given = @(Pins W1 | ForEach-Object { @{ ip = $_.address; client = $(if ($_.mac) { $_.mac } else { $_.client_id.Substring(3) }) } }) + @{ ip = @($global:w.W1.out)[0].StartRange; client = $d } }
function global:Watch-Answer($s) {      # called when a card goes on and when a service starts: what this server can now give away
  $x = $global:w[$s]; if (-not ($x.run -and $x.on)) { return }; if ($global:tenko) { $global:never += "$s answers while Tenko serves" }
  foreach ($p in $global:given) { $n = [version]$p.ip; if ((InPool $p.ip) -and $x.res[$p.ip] -ne $p.client -and -not @($x.out | Where-Object { [version]$_.StartRange -le $n -and [version]$_.EndRange -ge $n })) { $global:never += "$s can give $($p.ip) of $($p.client) to another device" } }
}
$global:claims = [ordered]@{ 'WINDOWS SERVES AGAIN: (W\d) and (W\d)' = 1; 'Nothing has moved\. Windows serves on (W\d) and (W\d)' = 1; '(W\d) SERVES ALONE' = 1; 'READY FOR THE EVENING' = 1; 'NOT KNOWN THAT ANYBODY SERVES' = 0; 'WINDOWS IS SILENT since' = 0; 'A MOVE IS OPEN' = 0; 'A MOVE WAS BEGUN' = 0 }
function global:Get-Claim($text) { $at = -1; $c = $null; foreach ($k in $global:claims.Keys) { $m = @([regex]::Matches($text, "(?i)$k")); if ($m -and $m[-1].Index -gt $at) { $at = $m[-1].Index; $c = @{ says = $m[-1].Value; serves = [bool]$global:claims[$k]; who = @($m[-1].Groups | Select-Object -Skip 1 | ForEach-Object { $_.Value }) } } }; $c }
function global:Get-Never($r) {      # after a start of the guide that came to its end
  $bad = @($global:never); $c = Get-Claim $r.Text; $is = Serving; $who = $(if ($c.who) { $c.who } else { 'W1', 'W2' })
  if ($c.serves -and @($who | Where-Object { $is -notmatch $_ })) { $bad += "the last screen says '$($c.says)', and '$is' serves" }
  if ($is -ne 'W1 W2' -and -not ($r.Text -match 'H = go home' -or $r.Text.Contains((Get-Short)))) { $bad += "'$is' serves, and no way home is offered" }
  if (-not $is -and -not $c) { $bad += 'nobody serves, and the person is told nothing of it' }
  $bad
}
# the common courses
function global:New-Office { Reset-World; Leases { Row 192.0.2.101 $a 20; Row 192.0.2.103 $b 25 } }      # 104 to 219 is free: T is 162 to 219
function global:Prepare($clean = '') { Guide 'Net=y', 'T=y', "Clean=$clean", 'Ready=' }
function global:Move-Now { Guide 'Net?=y', 'T?=y', 'Clean?=', 'Ready=M', 'Move=MOVE', 'Home=Q' }
$global:goHome = @{ Net = 'y'; Home = 'H'; Off = 'TENKO IS OFF' }

# The window or the step dead after each change of the world, for GuideCut*.Tests.ps1. Runs the guide cut after its change number
# 1, 2, 3 ... until a run is not cut; after each, $after starts it again
function global:Test-Every([scriptblock]$make, $answers, $who, [scriptblock]$after, [int]$least) {
  $wrong = @(); for ($k = 1; $k -le 80; $k++) {
    & $make; $global:tick = 0; $global:dieAt = $k; $global:dies = $who; $r = Guide $answers; if ($global:tick -lt $k) { break }
    if ($who -eq 'step' -and -not $r.Died) { $wrong += @(Get-Never $r | ForEach-Object { "change ${k}, the guide lives: $_`n$($r.Text)" }) }
    try { & $after } catch { $wrong += "change ${k}: $_" } }
  $wrong | Should -BeNullOrEmpty -Because "each of the $($k - 1) changes was cut"; $k | Should -BeGreaterThan $least -Because 'the run was really cut'; $k | Should -BeLessThan 80
}
# The person starts the short line again, reads, and answers: until the servers of $until serve, or the person is told that nobody does
function global:Start-Again($answers, $on = 'W1', $until = 'W1 W2') {
  for ($i = 0; $i -lt 2; $i++) { $r = Guide $answers -On $on; $bad = @(Get-Never $r); if ($bad) { throw "$($bad -join '; ')`n$($r.Text)" }; if ((Serving) -eq $until) { return } }
  if ((Get-Claim $r.Text).says -notmatch 'NOT KNOWN') { throw "'$(Serving)' serves after two starts, and the person is told: $((Get-Claim $r.Text).says)`n$($r.Text)" }
}
# Whoever finds a mess goes home, whoever finds none quits; alone: and the partner has no power; move: goes on to MOVE; part: and stays there
$global:person = @{ quiet = @{ Net = 'y'; T = 'y'; Clean = 'y'; Ready = ''; Home = 'H'; Off = 'TENKO IS OFF'; Alone = '' } }
$global:person.alone = $global:person.quiet.Clone(); $global:person.alone.Alone = 'y'; $global:person.move = $global:person.quiet + @{ Move = 'MOVE' }; $global:person.move.Ready = 'M', ''; $global:person.part = $global:person.move.Clone(); $global:person.part.Home = 'Q'
