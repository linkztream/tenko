# Moving a network from two Windows DHCP servers to Tenko

`Move-Dhcp.ps1` moves one network from two Windows DHCP servers in failover to Tenko, and
back. Windows falls silent, the script writes a list of who has which address, you import the
list in Tenko, and Tenko begins to answer. Every known device keeps its address. The way home
needs the list and the two servers, not Tenko.

Print this page before the evening. The script calls it "the page", and in some places "the
runbook".

**It fits when**

- both servers run Windows PowerShell 5.1 and share the network in a failover pair, and each
  has that network as its only active IPv4 scope;
- the pair was made with the partner's name. `Get-DhcpServerv4Failover` shows an address as
  *PartnerServer*: no step takes such a pair. Make it anew with the name first. Removing the
  pair deletes the scope on the other server: make the two equal first, and remove it on the
  server that shall keep the scope;
- your account is an administrator of both, and **both servers have the same administrators**:
  whoever can change the script on one of them acts on the other through you;
- the servers reach each other with PowerShell remoting and the administrative share `C$`.

It refuses an IPv6 or multicast scope that is on, a filter list that is on, and a DHCP policy that
is on and has an address range, a lease time or DNS settings of its own.

**Words.** *T*: the addresses that Windows keeps out and only Tenko gives, to devices that are
new. *Pin*: a reservation in Tenko of the address that a device has now. *Cards*: the network
cards that the DHCP service answers on. With its cards off a server answers nobody.

## Start

1. On one of the two servers, at its console or by Remote Desktop, open the **Command Prompt
   as administrator**.
2. Paste the **first line** from the notes of the Tenko release. It makes the folder
   `C:\Program Files\TenkoMove`, fetches the script if it is not there, checks its SHA-256
   and starts the guide.
3. Every later start, on either server, is the **short line**, in the Command Prompt or in
   Windows PowerShell, opened as administrator. It is also the way home:

   ```bat
   powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\TenkoMove\Move-Dhcp.ps1"
   ```

**The first line says that the SHA-256 is another one:** another version is in the folder
already. No move is open: `del "C:\Program Files\TenkoMove\Move-Dhcp.ps1"`, and paste the line
again. A move is open: go on with the short line, but not when the guide sent you here because
somebody else may write in the folder. Then delete the file and paste the line again anyway.

The guide finds the network, the partner and the free addresses in Windows. You type no value,
only yes or no, and Enter alone changes nothing. Each step runs in a hidden window of its own,
so you can close the guide at any time: the step goes on, and the short line shows how far it
came. **Do not sign out while a step runs:** that ends it in its middle. The next start names
the step and its last line, and goes on from what Windows says. The folder is written by
administrators alone and holds a log, `log.txt`.

**`<server> ANSWERS NOBODY, and no move is open`:** two steps ran at once, or somebody turned
that server off. Tenko serves the network already: turn nothing on, or both serve. For a way
home, give the newest folder `evening-home-<time>` the name `evening` on each server. Tenko does
not serve: paste the lines that stand there, wait two minutes, and start the short line.

## Days before

The guide keeps T out in Windows, offers to stop the clean-up of old DNS names and to reserve
every device's address, and prints five points for Tenko, also in `tenko-side.txt`. T can stand
for weeks. More about the points:

- **First the role.** In Tenko, *Nodes*, *This controller*: tick *DHCP* and press *Save roles*.
  Tenko restarts. A new node does not have the role, and hears nothing without it.
- **Points 1 and 2, from Tenko 0.0.20.** Copy `tenko-prepare.json` from the script's folder to
  the machine with the browser, and choose it in Tenko: *DHCP*, *Scopes*, *Move from Windows*.
  Look at the router and the DNS servers that it shows, for every device gets them. Then press
  *Prepare*: that makes the network, the range and the scope. The page lists what it did not take
  along, and why. Type those that you need by hand. One of a reservation: on the host of the
  device, after the evening's import. One of a vendor class: Tenko wants the text that the devices
  send as option 60, not Windows' name of the class. The DHCP console shows it as ASCII data:
  *IPv4*, *Define Vendor Classes*, *Edit*.
- **Point 1 by hand, the network.** Make it with *Reverse zones* Off, or with
  `tenko prefix create <network> --dns-reverse off` (from Tenko 0.0.20). Otherwise a Tenko that
  holds DNS zones can make an empty reverse zone, and answer "no such name" for the reverse names
  of the network. Tenko has the network already: run
  `tenko prefix update <network> --dns-reverse off`, and then delete the empty reverse zone if
  Tenko has made one. The setting alone does not take it away.
- **Point 2 by hand, the options.** One that the server and the scope both have: the scope's
  counts.
- **Point 3, Tenko must hear the devices.** Tenko's machine has an address in the network:
  mode `direct` in `[dhcp] listen` ([dhcp.md](../../../docs/dhcp.md), sections 10.2 and
  10.4). It has none: let the router relay to Tenko *beside* the relay that Windows may use
  today, and trust that relay in Tenko (section 9.8). Tenko answers nobody while the scope is
  off.
- **Point 5, the preview.** Copy `pins-preview.csv` to another machine and open Tenko there,
  not in a browser on the server. *Discard the upload* ends it. A row at *to update*: Tenko
  knows that address or device already. You have reserved it there yourself since the last
  evening: leave it. Else mend it now.
- Turn off an alarm that watches the Windows DHCP servers. Tell your colleagues that from now
  on nobody sets a DHCP server back to a backup.

### Reserving every device beforehand

A way home reserves every device in Windows, and that takes its names out of DNS until it
renews. The guide offers to do it some days before the move instead. Then going home takes no
name away. The price is the same, at a time that you choose: each name is away until its device
renews, half a lease at most.

- **Every device must renew once before the evening.** The guide says before `MOVE` if a way
  home takes no name away. It does not say so while one device sleeps: only that one is at stake.
- **Devices that came later:** start the short line again the day before, and answer `y`. Only
  they are added.
- The guide was closed in its middle, or it says that fewer than all are reserved: start the short
  line again. Windows refused a device, or a device has another address now.
- **A Windows PC that is set not to register its own name** does not get it back. On the PC,
  `reg query HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters /v DisableDynamicUpdate`
  says `0x1`. Mend it first: set the value to 0, restart the PC, delete its old records (A,
  DHCID and the reverse name) in DNS, and run `ipconfig /registerdns` on it.
- The reservations are named `Tenko move`. Leave them in Windows.

### RAW OPTION 43

Windows sends option 43 to every device. Tenko sends it only to a device that asks for it, or
to a network boot client that gets a boot file. The guide shows a line `RAW OPTION 43`, often
the address of a controller for access points: look at the request of one such device
(`tcpdump -vni <card> udp port 67` on Tenko's machine). Its list of wanted options does not
have 43: set the controller's address on the device itself before the evening.

### A policy that gives options

The guide names a policy that gives some devices other options, such as a boot file for one kind
of device. Tenko gives them what the whole network gets. Look at it in the DHCP console, under
*Policies* of the server or of the scope: which devices, and which options? Nobody needs it: turn
it off, and the guide does not name it any more. Somebody does: make a policy for those devices in
Tenko, *DHCP*, *Policies*, after *Prepare*.

## The evening

Start the short line and type `M`. The guide reads everything anew, tells what will happen,
and asks for the word `MOVE`. Both servers are silent about 20 seconds later. A device keeps
its address until its lease ends, for most of them hours, for a few half an hour. So aim at
ten minutes for the rest, and go home when Tenko does not serve after 30.

1. **Import** `pins.csv` in Tenko, on another machine. The screen says where the file is, and `F`
   opens its folder. A row at *to update* is a device that Tenko has under another host, such as
   one that you have reserved there yourself: take the row out of the file and import again.
2. **Serve clients** on, on the scope's *Settings*.
3. **Two devices**: their network off and on. Both must stand in Tenko's list of leases.

Then delete `pins.csv` from the other machine, for it lists your devices. Look at the list of
leases the next day: every device that is awake is there.

The guide does not say `WINDOWS IS SILENT`: do not import, and do what it says. When it can,
it has turned Windows on again by itself.

## While Tenko serves

- Do not start the DHCP service on the two servers, and do not turn on a card.
- **A new device with a fixed address:** reserve it in Tenko on an address inside T, and add
  it to `C:\Program Files\TenkoMove\also.csv` on both servers, or the way home gives it a new
  address. Only an administrator can write there, so open the two files from the Command Prompt
  as administrator:

  ```bat
  notepad "C:\Program Files\TenkoMove\also.csv"
  notepad "\\<partner>\C$\Program Files\TenkoMove\also.csv"
  ```

  Write with commas, and without a `01` before the hardware address:

  ```text
  address,client
  192.0.2.201,00-00-5e-00-53-01
  ```

  Start the short line after each change. It says how many devices each file has and names a
  row that cannot be used. Then `Q`.
- A new device has no name in DNS.

### A server woke up

The guide says that a server `ANSWERS DEVICES`, or `IS ON`, while a move is open. One that starts
beside a silent partner answers nobody for about two minutes, and then it does. There are two
reasons.

- **You were on the way home,** and one server is home while the other is not: go on with `H`.
- **A server serves by itself,** after a power cut or because somebody started it. On that
  server, in the elevated Command Prompt:

  ```bat
  powershell -NoProfile -Command "Set-Service DHCPServer -StartupType Disabled; Stop-Service DHCPServer -Force"
  ```

  Start the short line: both servers are `silent`. A known device got the same address from
  both. A new one can have an address outside T, which may belong to a device that sleeps:
  find it in `C:\Windows\System32\dhcp\DhcpSrvLog-<day>.log` on that server, a line that
  begins with 10, and turn its network off and on. Do not start the service to read leases.

## The way home

One device without an address is no reason to go home. Several are. On either server: the
short line, `H`, make Tenko silent as the guide says, type `TENKO IS OFF`. It takes about a
minute. Then try two devices.

- **Tenko's page does not answer.** On the console of its machine, in this order, and the first two
  again until they do what stands beside them:

  ```sh
  sudo /usr/local/sbin/tenko dhcp shutdown   # says: already stopped
  sudo systemctl restart tenko               # ends without an error
  sudo ss -Hulpn 'sport = :67'               # prints nothing: the proof
  ```

  All of Tenko's networks stop. *Serve clients* is still on behind it: take it away on the page
  before anybody types `tenko dhcp start`, or Tenko and Windows both serve. More in [dhcp.md](../../../docs/dhcp.md), section 17.6, "When
  you cannot follow the order", point 1.
- **The names of devices go out of DNS** when the reservations are made, and come back when
  each device renews: after a minute, or after most of a lease. A second way home takes no
  name away, nor does one with every device reserved beforehand.
- A device that came while Tenko served, and is not in `also.csv`, gets a new address, once.
- The first leases of Windows can be 5 minutes long. They grow by themselves.
- Leave the reservations `Tenko move` in Windows. Without them the devices lose their
  addresses.
- Both servers are home: delete `also.csv` on both, from the Command Prompt as administrator:
  `del "C:\Program Files\TenkoMove\also.csv" "\\<partner>\C$\Program Files\TenkoMove\also.csv"`
- **T stays kept out** in Windows, for devices can still have those addresses. It may be taken
  away one Tenko lease time after Tenko last served, at the earliest.

**Nobody gets an address, though Windows serves:** a DHCP service that starts before the
directory answers can say `Running` and refuse everybody. `Restart-Service DHCPServer` on each
server, wait two minutes, try again.

### One server is dead

Start the short line on the one that lives and answer `y` to "Go home with <server> alone?", but only
when the other has no power or is shown as answering nobody. The living server looks for its
partner for about two minutes and answers nobody meanwhile. Then it serves alone.

- **`MAY ANSWER NOBODY`, or not known that a server answers devices:** try two devices. They
  get an address: all is well. They get none: restart the DHCP service, wait two minutes, try
  again.
  Still none, and Tenko works: stop the DHCP service on both servers with the line of "A server
  woke up", rename the newest folder `evening-home-<time>` to `evening` on each server, and only
  then tick *Serve clients* in Tenko again. The short line has the way home again. This last way
  has not been tried as a whole. It is not for a move that never came to `WINDOWS IS SILENT`:
  Tenko has no pins then.
- **The dead server is back:** it can serve by itself. Look at it first ("A server woke up").
  Then start the short line once more, with Tenko silent, and bring it home too.

### STILL SILENT

The cards of the named server did not come on, though its service runs.

- **The other server serves:** stop the service of the silent one with the line of "A server
  woke up". Else some devices wait for it.
- **No other server serves:** leave the service on.

Mend the network card, then start the short line and go home once more.

### That does not work either

The guide finds a folder `evening`, but no note in it that can be read.

1. The other server's `C:\Program Files\TenkoMove\evening\note.json` can be read: copy it over
   the broken one, and start the short line.
2. Neither can be read, **and Tenko has never served:** on each server start the service
   and turn its cards on. Look printed the line for each card, and `log.txt` has it:

   ```powershell
   Set-Service DHCPServer -StartupType Automatic; Start-Service DHCPServer
   Set-DhcpServerv4Binding -ComputerName <server> -InterfaceAlias '<card>' -BindingState $true
   ```

   Then delete the folder `evening` on both.

## A second evening

Prepare and move again in the same way. Delete nothing in Tenko first: the pins are still
right.

- **`OLD PIN`** on the silent screen names hosts that must be deleted in Tenko before the
  import, with *Also delete what it contains*. Else a device can go back to its old address.
- Less than one lease time since Tenko last served: an address that has another device now is
  still on lease in Tenko, and the new one gets an address of T, once.
- Tenko lost its data meanwhile: wait one Tenko lease time first.
- One of the two servers has been replaced since: move the old folders `evening-...` out of
  `C:\Program Files\TenkoMove` first, or the script looks for the old server.

## The end of the move

When you are sure, and at the latest after four weeks or when most of T is in use. Use an
elevated PowerShell on a server with a DNS service.

1. **Look at what would go.** For the forward and the reverse zone, 14 days being Windows'
   standard:

   ```powershell
   Get-DnsServerResourceRecord -ZoneName <zone> | Where-Object { $_.Timestamp -and $_.Timestamp -lt (Get-Date).AddDays(-14) }
   ```

   Nobody has renewed the names that Windows' DHCP wrote since the evening. Make each name
   that shall live again by hand: a name without a time stamp is never cleaned up.
2. **Give every name a new period,** for both zones:
   `Set-DnsServerZoneAging -Name <zone> -Aging $false`, then the same line with `$true`. Windows
   warns that *aging was not enabled and hence the settings are ineffective*: harmless.
3. **Last, the clean-up,** on each server that has `scavenging-before.xml`. Windows cleans
   within a minute of it:

   ```powershell
   $f = 'C:\Program Files\TenkoMove\scavenging-before.xml'; $o = Import-Clixml $f
   Set-DnsServerScavenging -ScavengingState $o.ScavengingState -ScavengingInterval $o.ScavengingInterval -ErrorAction Stop
   "Before: $($o.ScavengingInterval)"; Get-DnsServerScavenging
   ```

   The two intervals are the same: `Remove-Item $f`. Else leave the file: nothing else knows the
   old setting.
4. **Widen the pool in Tenko** to the rest of the Windows pool, less every other address that
   Windows keeps out. From now on the list on the servers is not enough for a way home: a new
   device can have any address. Before one, write Tenko's leases that are not in
   `evening\way-back.csv` into `also.csv`.

The two servers stay as they are, with the service disabled, for as long as you want a way
home.

## Taking the preparations back

No move is open, and T may be taken away (see "The way home"). In an elevated PowerShell:

```powershell
foreach ($s in '<server>', '<server>') { Remove-DhcpServerv4ExclusionRange -ComputerName $s -ScopeId <network> -StartRange <first of T> -EndRange <last of T> }
```

Then the clean-up, step 3 of "The end of the move", only where `scavenging-before.xml` is still
there: without it the old setting is back already. Last, on each server,
`Remove-Item 'C:\Program Files\TenkoMove' -Recurse`. The reservations `Tenko move` can stay. To
prepare again, begin with the first line.

## The steps with parameters

The guide starts these steps, and they can be started by hand when it cannot. Without `-Go` a
step changes nothing and says what it would do. Only one step with `-Go` runs at a time.

```bat
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\TenkoMove\Move-Dhcp.ps1" -Scope 192.0.2.0 -Prefix 24 -W1 <this server> -W2 <partner> -Step Look
```

| Step | Add | Does | It is done when it says |
|---|---|---|---|
| `Look` | | Reads both servers. A line `STOP` is something to mend first | `Pool ...`, or a line `service ...` for each server |
| `Fence` | `-First <address> -Last <address> -Go` | Both servers keep T out | `fence: done` |
| `Silence` | `-First <address> -Last <address> -Go` | The evening: cards off, the list, services stopped | `silent since` |
| `Start` | `-TenkoIsSilent -Go` | The way home: services on, cards off | `service on, cards off` for each |
| `Reserve` | `-TenkoIsSilent -Go` | Every device gets a reservation in Windows | `are reserved or given to nobody` for each |
| `Cards` | `-TenkoIsSilent -Go` | Cards on. Alone when Look says `only the cards` | `back: done` |

`-TenkoIsSilent` is your word that Tenko answers nobody. `-Without <server>` leaves out a dead
one on the way home.
