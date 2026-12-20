# The Tenko vision

You should be able to design a network in one place, put that design into effect
and see whether it works. Tenko brings DNS, DHCP and IP address management (IPAM)
together so that a decision you make in IPAM carries through to the equipment
that connects your devices.

Tenko (天狐), the celestial fox of Japanese folklore, watches over everything in
its domain. For a network administrator, that means being able to ask where a
device belongs, where it actually is and why the two might differ. Tenko should
give one consistent answer across every site, including an honest account of
what it cannot yet verify.

For every change, Tenko should always be able to show what you intended, what was
approved, what was carried out, what was actually observed and what is still
unknown.

This document describes where Tenko is going. The [roadmap](ROADMAP.md) tracks
what has shipped and what remains.

## Who Tenko serves

- **A family at home** wants dependable names and addresses for everyday devices.
  One small machine should be enough to take over DNS and DHCP from the internet
  router or a Windows server. Home Assistant can help identify the devices the
  family already knows by name.
- **A home lab operator** wants to try a new network layout, separate IoT devices
  from servers and see what changed without maintaining a separate spreadsheet.
- **A small or midsize business** needs reliable service across offices. As it
  grows, it should be able to add sites, share load across a cluster and keep
  serving clients when a node fails.
- **A global enterprise** needs a consistent view across many sites while keeping
  administrative authority separate. The Hardened profile should support tiered
  administration, microsegmentation and strict control over who can see, approve
  and apply a change.

The same everyday tasks should make sense at every scale. A household can run
all roles on one machine. An administrator responsible for one branch should be
able to work within that branch without gaining authority over the rest.

## What moving a device should feel like

Imagine moving a kitchen sensor off the family network onto a new IoT network.
Today that might mean copying addresses and VLAN IDs between several consoles,
then guessing whether the sensor has reconnected. Here is how it should work
in Tenko.

1. **Design the network in IPAM.** Choose a subnet, a VLAN and a wireless network
   (WLAN). Tenko shows the corresponding DHCP scope, DNS changes and the work
   the network controller will need to do.
2. **Review and apply the change.** Tenko reads the controller's current settings
   and shows what would change. With the necessary permissions and approval,
   it configures DHCP and DNS and asks the controller plugin to create the VLAN
   and WLAN.
3. **Drag the sensor to its new network.** Tenko shows how its address, reservation,
   DNS records and network connection will change. If the sensor needs to join
   a new Wi-Fi network manually, Tenko explains what you need to do.
4. **Check the result.** Tenko shows whether the sensor has appeared on the new
   VLAN, acquired the expected address and become reachable by name. If the
   controller accepted the change but the sensor does not arrive in time, Tenko
   rolls the move back and shows that it did. Where an automatic rollback is not
   possible, the move stays visibly incomplete.

Drag and drop expresses a decision. The same permission checks, safeguards and
audit trail apply however the change starts. A move across a security boundary
may need another person's approval. A move that would cut off access to Tenko
or the controller must stop before it does so.

## One source of truth, with room for direct administration

IPAM records the intended design for the parts of the network Tenko manages.
DHCP leases, DNS records, scans and equipment inventories provide evidence of
what is happening. Tenko continually compares the two and makes differences
visible. Anyone relying on an observation should be able to tell how fresh it is.

Administrators must remain free to work directly on their equipment. Suppose
someone changes a switch port during an outage. Tenko should pick up the change
on its next inventory pass. If a move touches that port sooner, Tenko must read
it again before writing, show any conflict and avoid silently undoing the repair.
An administrator can then decide whether to adopt the change or restore the
intended configuration within the rules for that network.

Discovery also works in the other direction. When a new device appears, Tenko
should show where it was seen and what is known about it. Taking responsibility
for its configuration requires an explicit decision or a rule the administrator
has already set.

## A common model across vendors

People should be able to choose their equipment independently of how they
organize their networks in IPAM. UniFi is the first network controller plugin.
Administrators should be able to enable it or install a plugin for another vendor
as support becomes available. Home Assistant and hypervisors can contribute
inventory even when a different system controls the network.

Each plugin should make clear what it can read, what it can change and what it
can verify. Tenko should explain any manual steps before the user commits to a
change. If only part of a change succeeds, the user needs to know what took
effect, what remains uncertain and how to recover.

## Recovery when Tenko is broken

The administrator of a host should be able to bring Tenko on it back to a known,
working state when Tenko itself is broken. That has to work without the API, a
sign-in, a trusted clock or a controller, because any of those may be the part
that failed.

The way back is a command. It says what is wrong, what it will do and what that
may cost, and it asks before it acts. Nobody should need to know Tenko's files
to recover it. Recovery gives a person no right they did not already hold on
that host, it leaves a record of what was done, and it never needs Tenko to hold
more rights over the operating system than it has in normal service.

## How we judge a design

Usability starts with how much work a person has to do to make a correct change.
Can they enter a decision once, understand its consequences and verify the
outcome without reconstructing events from several systems? Can they still do
that when a site is offline or a device fails to reconnect?

When goals compete, the [engineering priorities](../CONTRIBUTING.md) guide the
decision. Correctness comes first, followed by security, performance, usability
and features. The [requirements](REQUIREMENTS.md) and the
[IPAM architecture decision](adr/0005-ipam-intent-hub.md) describe how those
principles translate into product behavior.
