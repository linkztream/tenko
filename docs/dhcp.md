# DHCP

This page describes how Tenko DDI configures DHCP, reads and writes DHCP messages and, as Phase 3 lands, how the `dhcp` role serves them. It is for operators who set up scopes, pools and options, for builders of the DHCP server, and for those who want to know what a node accepts on the wire. Section 1 describes the DHCPv4 wire codec in `crates/tenko-dhcp` (`tenko_dhcp::v4`); sections 2 to 7 the configuration: the model, scopes and pools, options and the catalog, classes and policies, MAC filters, and the API and command line (`tenko_dhcp::config` and the `/dhcp` routes). Where this page and the code differ, the code is right. The requirements are DHCP-01 to DHCP-08 and DHCP-13 in [REQUIREMENTS.md](REQUIREMENTS.md); the RFCs and their status are in [CONFORMANCE.md](CONFORMANCE.md); the contracts every Phase 3 package builds on are in [dhcp-contracts.md](dhcp-contracts.md).

Contents:

1. [The wire format](#1-the-wire-format)
8. [Leases](#8-leases)
9. [The engine](#9-the-engine)
10. [The role](#10-the-role)
12. [Reservations, the move step and observations](#12-reservations-the-move-step-and-observations)
13. [DDNS](#13-ddns)
2. [The model](#2-the-model)
3. [Scopes and pools](#3-scopes-and-pools)
4. [Options and the catalog](#4-options-and-the-catalog)
5. [Classes and policies](#5-classes-and-policies)
6. [MAC filters](#6-mac-filters)
7. [The API and the command line](#7-the-api-and-the-command-line)
14. [Conflict detection and DECLINE](#14-conflict-detection-and-decline)
16. [Classes, policies, PXE and UEFI](#16-classes-policies-pxe-and-uefi)
15. [Fingerprinting and the reconciliation view](#15-fingerprinting-and-the-reconciliation-view)
17. [The home cut-over](#17-the-home-cut-over)
18. [The Kea export](#18-the-kea-export)
19. [DHCPv6](#19-dhcpv6)

## 1. The wire format

The codec reads a received DHCPv4 message as a view over the datagram's buffer and writes a reply into a buffer the caller owns. Neither side allocates, in the style of the DNS codec ([dns.md, section 12](dns.md#12-the-engine)): the server keeps one receive buffer and one reply buffer per worker, and `crates/tenko-dhcp/tests/alloc.rs` fails when parsing, reading an option or building a reply allocates. The codec has no sockets, no lease logic and no store; it is the layer the server is built on.

### 1.1 The view

`Message::parse` accepts a datagram of at least 240 octets: the 236 octets of the fixed header of RFC 2131, section 2, and the magic cookie `63 82 53 63`. Nothing else is checked when the message is parsed; the fields and the options are read from the buffer when the server asks for them.

| Field | Accessor | Notes |
|---|---|---|
| `op`, `htype`, `hlen`, `hops` | `op()`, `htype()`, `hlen()`, `hops()` | `op` 1 is BOOTREQUEST, 2 BOOTREPLY |
| `xid`, `secs` | `xid()`, `secs()` | |
| `flags` | `flags()`, `broadcast()` | The broadcast bit is 0x8000 |
| `ciaddr`, `yiaddr`, `siaddr`, `giaddr` | the same names, as `Ipv4Addr` | |
| `chaddr` | `chaddr()`, `mac()`, `chaddr_field()` | `chaddr()` is the first `hlen` octets (an error above 16); `mac()` is the Ethernet address and an error unless `htype` is 1 and `hlen` 6; `chaddr_field()` is all 16 octets |
| `sname`, `file` | `server_name()`, `boot_file()` and their `_str` forms; `sname_field()`, `file_field()` | The name up to its zero octet, or `None` when option 52 lends the field to options; an error when a malformed option in the options field hides whether option 52 is there; the `_field` forms are the raw octets |

### 1.2 The option areas and overload

Options live in up to three areas. `Message::options()` walks them in the order of RFC 2131, section 4.1, and yields every instance with its code, its value and the area it came from:

1. the options field after the magic cookie, up to the end option or the end of the datagram;
2. `file`, when option 52 (RFC 2132, section 9.3) has the value 1 or 3;
3. `sname`, when option 52 has the value 2 or 3.

Option 52 is only read in the options field; an instance in `file` or `sname` is yielded but changes nothing. Pad (0) is skipped and end (255) ends its area. An options field without an end option ends at the end of the datagram, which many clients rely on; octets after the end option are padding and not read.

### 1.3 Split options (RFC 3396)

An option longer than 255 octets is sent as several instances of the same code, which the receiver joins in the order of the walk: the options field, then `file`, then `sname`. Clients also split shorter options, the domain search list of RFC 3397 above all. The codec handles this in two steps, so that the common reads never copy:

- The typed accessors read the one instance of an option. When the message carries several instances of it they return `DecodeError::Split`.
- `Message::option_data(code, &mut buf)` joins every instance into the caller's buffer and returns the joined value (one instance is returned from the message itself, without a copy). The type's `parse` then reads it: `DomainSearch::parse(message.option_data(119, &mut buf)?)`.
- `Message::join(&mut buf)` joins every option sent in several instances at once and returns the message, whose accessors then read the joined values. The server joins each request before it reads it (the engine, the proxy DHCP worker and the conflict probe), so no two of its parts read different values of one option; its buffer is the 4,096-octet receive buffer (`MAX_DATAGRAM_LEN`), which holds the joined values of any datagram it reads. A request that repeats no option costs one walk over its options, and no buffer is filled. Option 61 or 82 joined to more than the 255 octets a lease keeps of it makes the request malformed: cut, the client identifier would be another client's identity and the relay data would no longer parse. Option 52 in several instances makes the request malformed: it says where the options are and is never joined. A fixed-length option sent twice, such as 53, joins to a value of the wrong length, and the request is dropped as malformed.

The builder splits on its side (section 1.5).

### 1.4 The typed options

Every typed value is a view that checks its format once in `parse` and then reads without failing. A value with the wrong length or format returns `DecodeError::BadLength` or `DecodeError::BadValue` with the option code; the walk and the other options are not affected.

| Code | Option | RFC | Read as | Written by |
|---|---|---|---|---|
| 1 | Subnet mask | 2132, 3.3 | `subnet_mask()`: `Ipv4Addr` | `subnet_mask` |
| 3 | Routers | 2132, 3.5 | `routers()`: `AddrList` | `routers` |
| 6 | Domain name servers | 2132, 3.8 | `domain_name_servers()`: `AddrList` | `domain_name_servers` |
| 12 | Host name | 2132, 3.14 | `host_name()`: octets | `host_name` |
| 15 | Domain name | 2132, 3.17 | `domain_name()`: octets | `domain_name` |
| 26 | Interface MTU | 2132, 5.1 | `interface_mtu()`: `u16` | `interface_mtu` |
| 28 | Broadcast address | 2132, 5.3 | `broadcast_address()`: `Ipv4Addr` | `broadcast_address` |
| 42 | NTP servers | 2132, 8.3 | `ntp_servers()`: `AddrList` | `ntp_servers` |
| 43 | Vendor-specific information | 2132, 8.4 | `vendor_specific()`: octets | `vendor_specific` (raw) |
| 50 | Requested IP address | 2132, 9.1 | `requested_address()`: `Ipv4Addr` | |
| 51 | Lease time | 2132, 9.2 | `lease_time()`: `u32` seconds | `lease_time` |
| 52 | Overload | 2132, 9.3 | `overload()`: 0 to 3 | the builder itself |
| 53 | Message type | 2132, 9.6 | `message_type()`: `MessageType` | `message_type`, first in every reply |
| 54 | Server identifier | 2132, 9.7 | `server_identifier()`: `Ipv4Addr` | `server_identifier` |
| 55 | Parameter request list | 2132, 9.8 | `parameter_request_list()`: the codes | |
| 57 | Maximum message size | 2132, 9.10 | `max_message_size()`: `u16`; `max_reply_len()` | |
| 58, 59 | Renewal (T1) and rebinding (T2) time | 2132, 9.11, 9.12 | `renewal_time()`, `rebinding_time()`: `u32` | `renewal_time`, `rebinding_time` |
| 60 | Vendor class identifier | 2132, 9.13 | `vendor_class_identifier()`: octets | `vendor_class_identifier` (`PXEClient`) |
| 61 | Client identifier | 2132, 9.14; 4361 | `client_identifier()`: `ClientId` | |
| 66, 67 | TFTP server name, boot file name | 2132, 9.4, 9.5 | `tftp_server_name()`, `bootfile_name()` | `tftp_server_name`, `bootfile_name` |
| 77 | User class | 3004 | `user_class()`: `UserClass` | |
| 81 | Client FQDN | 4702 | `client_fqdn()`: `ClientFqdn` | `client_fqdn` |
| 82 | Relay agent information | 3046; 3527, 3993, 5107, 6925 | `relay_agent_info()`: `RelayAgentInfo` | `relay_agent_info` (echoed) |
| 93 | Client system architecture | 4578, 2.1 | `client_architectures()`: `Architectures` | |
| 94 | Client network interface identifier | 4578, 2.2 | `network_interface()`: `NetworkInterfaceId` | |
| 97 | Client machine identifier | 4578, 2.3 | `machine_id()`: `MachineId` | |
| 116 | Auto-configure | 2563 | `auto_configure()`: `u8` | |
| 118 | Subnet selection | 3011 | `subnet_selection()`: `Ipv4Addr` | |
| 119 | Domain search | 3397 | `domain_search()`: `DomainSearch` | `domain_search` |
| 121 | Classless static routes | 3442 | `classless_routes()`: `Routes` | `classless_routes` |
| 124 | Vendor-identifying vendor class | 3925, 3 | `vendor_classes()`: `VendorClasses` | |
| 125 | Vendor-identifying vendor-specific information | 3925, 4 | `vendor_infos()`: `VendorInfos` | |
| 249 | Classless static routes (Microsoft's code) | 3442 format | `ms_classless_routes()`: `Routes` | `option` with `encode_classless_routes` |

Any other option is read with `Message::option(code)` and written with `MessageBuilder::option(code, value)`.

Notes on the types:

- **Message type.** `MessageType` names the eight types of RFC 2131 (DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE, INFORM); every other value, among them FORCERENEW (RFC 3203) and the leasequery types of RFC 4388 and RFC 6926, is `Other(value)`.
- **Client identifier.** `ClientId::as_bytes()` is the whole value, the key a reservation by client identifier compares. Type 0 is any identifier, types 1 to 254 a hardware type and address (`hardware()`), type 255 the RFC 4361 form with an IAID and a DHCPv6 DUID (`iaid_duid()`, with the DUID's type, enterprise number and link-layer address). Linux clients with systemd-networkd send the RFC 4361 form; Windows and dhclient send type 1 with the MAC.
- **Client FQDN.** `ClientFqdn` gives the flags S, O, E and N, the two deprecated RCODE octets and the name as a `WireName`: in the canonical wire encoding when E is set, else in the deprecated ASCII encoding (a trailing zero octet, which some clients send, is ignored). A name without the root label is a partial name the server completes; an empty name leaves the name to the server. The builder answers with both RCODEs 255 (RFC 4702, section 2.2) and in the encoding the flags give, so the server answers in the client's encoding by passing on E.
- **Names.** `WireName` holds a name of at most 255 octets inline in its uncompressed wire form; `Display` writes the dotted text without a trailing dot, escaping `.` and `\` inside a label and octets outside printable ASCII as `\DDD`. The domain search list is compressed (RFC 1035, section 4.1.4); a pointer must point before the name it is in, and every further pointer before the one followed last, so a loop is refused, not followed.
- **Relay agent information.** `RelayAgentInfo` reads the sub-options in order and by code: circuit ID (1), remote ID (2), link selection (5, RFC 3527), subscriber ID (6, RFC 3993), server identifier override (11, RFC 5107) and relay agent identifier (12, RFC 6925). A link selection or server identifier override that is not four octets is a malformed option. `as_bytes()` is the value the server echoes.
- **User class.** RFC 3004 defines a list of length-prefixed classes; Windows and iPXE send one plain string. `UserClass::as_bytes()` is the value as sent and `classes()` the RFC form when the value follows it, so class matching can use either.
- **Classless static routes.** A route is a prefix length, the significant octets of the destination and the router (RFC 3442, section 3). The reader clears the destination bits after the prefix length, as the writer does; a prefix length above 32 is a malformed option.

### 1.5 The builder and its size rules

`MessageBuilder::reply(buf, &request, kind)` starts a reply: `op` BOOTREPLY, `htype`, `hlen`, `xid`, `flags`, `giaddr` and `chaddr` copied from the request, `hops` and `secs` zero, option 53 written first. The server sets `ciaddr`, `yiaddr` and `siaddr` as RFC 2131, table 3, asks for the message type, then appends options with the typed setters or `option(code, value)`, and `finish()` writes the end option and returns the length. `MessageBuilder::new(buf, limit)` builds any message, a request included.

- **The limit.** A reply stays within `Message::max_reply_len()` of the request: option 57 less the 28 octets of the IP and UDP headers when the option is at least 576, else 548 octets (576 less the headers, RFC 2131, section 4.1). A shorter buffer is a tighter bound; the server passes one to stay below its interface MTU. One octet is kept for the end option.
- **Nothing is truncated.** An option that does not fit returns `EncodeError::NoRoom` and leaves the message as it was before the call, a split option included; the server decides whether to answer without it.
- **Splitting.** A value longer than 255 octets is written as instances of 255 octets and a last shorter one (RFC 3396), each in the same area as the part before it or a later one. A value of 255 octets or less is never split, so clients without RFC 3396 support read it as they expect.
- **Overload.** After `allow_overload()`, three more octets of the options field are kept for option 52, and an option that does not fit into the options field goes into `file` (127 octets of options and its own end option) and then `sname` (63 and an end option). Each option goes into the first area with room, so a short option can still land in the options field after a long one went to `file`. A field the server set (`file` with a boot file name, `sname` with a server name) is not used for options, and setting a field that carries options already is `EncodeError::FieldInUse`. `finish()` writes option 52 with the areas used.
- **Padding.** `pad_to(300)` pads the finished message with zeros to the 300 octets that BOOTP relays and clients expect (RFC 1542, section 2.1); the padding counts against the limit.
- **Option 82.** `relay_agent_info` copies the request's option unchanged; the server writes it last (RFC 3046, section 2.2).
- **Longer values.** The typed setters for lists assemble the value on the stack, up to 2,048 octets; a longer domain search list or route list is encoded with `encode_domain_search` or `encode_classless_routes` into a buffer of the caller and written with `option`.

### 1.6 Errors and malformed messages

`DecodeError` names what went wrong: `TooShort` and `NoCookie` from `parse`; `Truncated` (an option's length octet or value runs past the end of its area, with the area); `BadLength` and `BadValue` (an option whose length or content its type does not allow, option 52 with a value other than 1 to 3 among them); `Split` (several instances, see section 1.3); `BufferTooSmall` (the caller's buffer for a joined option); `Hardware` (`hlen` above 16, or not Ethernet for `mac()`). No input makes the codec panic.

A malformed option ends the walk at that option and nowhere else:

- `options()` yields the options before it, then the error once, then nothing.
- An accessor returns the option it looks for when the option comes before the malformed one, and the error when it does not: the option may lie behind it.
- `validate()` walks every option and returns the first error.

The server decides. A request whose message type, client identifier and requested address are readable can be served even when an option after them is broken, which is what many servers do with buggy clients; a server that wants to refuse such messages calls `validate()` first. A malformed typed value (a bad client FQDN, say) is an error of that accessor only.

### 1.7 Tests and the fuzz target

The fixtures in `crates/tenko-dhcp/fixtures/` are annotated hex, one line per field or option, written independently of the builder: a DHCPDISCOVER of a Windows client, a DHCPDISCOVER of a Linux client with a DUID, a relayed DHCPREQUEST with option 82, a DHCPINFORM, a UEFI PXE DHCPDISCOVER, the RFC 3397 example of a split search list, and the malformed cases (a short message, no cookie, a truncated option, a bad option 52, a truncated option in `file`). Client messages are reconstructed by hand on documentation addresses and MACs. The tests:

- read every field and typed option of each fixture, and write every well-formed fixture again through the builder, octet for octet;
- build three replies with the typed setters and compare them octet for octet with their fixtures: the DHCPACK with a client FQDN, a compressed search list and option 82 echoed, a DHCPOFFER overloaded into `file` and `sname`, and a DHCPACK with a route list split over two instances;
- check the malformed cases with their exact errors and the options still readable before them;
- run loops over generated input (every truncation, octet flips, random option areas) that must not panic and must round-trip when they walk;
- count allocations (`tests/alloc.rs`): none in parsing, reading and building.

The fuzz target `dhcp_v4` (`fuzz/fuzz_targets/dhcp_v4.rs`, seeds in `fuzz/seeds/dhcp_v4/`, the fixtures as binary) parses arbitrary octets, walks every option, joins split ones, calls every typed accessor, decodes and encodes again the search list and the routes, and builds an OFFER for every message that parses, which must read back with option 53 first and within the limit.

## 2. The model

There is one register of networks and hosts, IPAM's (decision P3-Q4). DHCP adds rows to it in the `dhcp` namespace of the replicated store and never copies what IPAM holds:

| Object | Table | Keyed by | What it adds |
|---|---|---|---|
| Server settings | `dhcp.settings` | one row | lease times of scopes that set none, authority, the DDNS settings new scopes start from, conflict detection, the lease history retention, the trusted relay agents (section 9.8), the limits per client and per scope and the renewal cache (section 14.9) |
| Scope | `dhcp.scopes` | the IPAM prefix | enabled, lease times, authority, server identifier, DDNS, shared network, restricted, admitted classes |
| Shared network | `dhcp.shared_networks` | its id | a name and an optional listener interface |
| Pool settings | `dhcp.pools` | the IPAM range | admitted classes and lease times |
| Exclusion | `dhcp.exclusions` | scope and id | an explicit range of addresses never leased |
| Option definition | `dhcp.option_defs` | its id | a custom code with a name and a type |
| Option set | `dhcp.option_sets` | its owner | the options of one level |
| Class, policy, filter | `dhcp.classes`, `dhcp.policies`, `dhcp.filters` | their ids | matches on requests, rules, MAC allow and deny entries |

A pool is an IPAM range of role `dhcp_pool`; a reservation is an IPAM host of mode `reserved` with an interface that has a MAC address or a client identifier and an address in a served network. Neither has a DHCP table of its own: the role derives them from IPAM's rows.

Every change is planned against a read view, checked with the rules of the model and committed as one inline job `dhcp.edit` (step `dhcp.write`) together with its audit record (`dhcp.scope.create`, `dhcp.option.set`, ...). The batch expects the versions it read, so a concurrent change makes it stale and the service plans again. A read of one object carries its store revision as the `ETag`; a change or deletion with `If-Match` is refused with 412 when the object has moved on. Deleting an owner deletes its option set in the same batch.

The `dhcp` role serves from a configuration image built from these rows and IPAM's, never from the store (`tenko_dhcp::config::image::build`). The build:

- takes every enabled scope whose prefix is a live IPv4 network; its lease times are its own, else the server's; it is authoritative as it says, else as the server says;
- takes the prefix's live ranges of role `dhcp_pool` as pools, each with the lease times of its settings, else the range's `lease_secs` as one fixed time, else the scope's;
- excludes the scope's exclusion ranges, the prefix's `reserved` and `infrastructure` ranges and every live address of the prefix that does not belong to a host of mode `dynamic` (a static server inside a pool is never offered);
- merges the options of the server, the scope's shared network and the scope, the later level winning per code;
- derives a reservation for every live address of status `active` or `planned` of every interface of every live `reserved` host in a served scope, keyed by the client identifier when the interface has one, else by its MAC address, with the interface's option set. An interface with neither gives the IPAM-18 warning `no_identity` and no reservation; when two hosts reserve one address or one client in a scope, the first (by host, interface and address id) wins and the warning names both (IPAM-23).

A reservation may lie inside a pool (IPAM-23). Two layers keep its address from every other client, each enough alone: the build excludes it from the pools, and the allocator refuses an address reserved for another client. A lease another client held at the address before it was reserved stands to its end (for a reservation keyed by MAC, a lease of the same hardware address is the reserved client's, section 9.1): that client's renewal is refused (a NAK in an authoritative scope, no answer otherwise), and until that lease ends the reserved client is served from the pools like a dynamic client (it keeps or gets another address), as the DHCPv6 allocator does; it moves to its reserved address at its next renewal after the end (a NAK moves it), or in a scope that is not authoritative when its current lease ends, since its renewals are not answered. `HeldByOther` stays the last guard.

The build is checked against a reference that puts the same image together the slow way (marking each address of a network, merging levels code by code) over 512 random configurations per run with supernets, deleted rows, disabled scopes, IPv6 prefixes, ranges of every role, hosts of every mode, interfaces without identity and colliding reservations (`config/image_tests.rs`).

## 3. Scopes and pools

A scope serves exactly one IPAM prefix of role network and is keyed by it; `POST /dhcp/scopes` names the prefix. A supernet is refused (`dhcp.scope.not_network`), a prefix that has a scope already too (`dhcp.scope.exists`). The scope's batch expects the prefix's version, and IPAM, on its side, refuses to delete a prefix a scope serves or to turn it into a supernet (`dhcp.scope.attached`, 409; the rule of reverse zones). Delete the scope first; that deletes its exclusions, the settings and options of its pools, its policies with their options and its own options, and leaves the prefix and its ranges alone.

| Setting | Default | Notes |
|---|---|---|
| `enabled` | true | a disabled scope stays in the store and is not served; its leases keep the DNS names they hold until they end (section 13.3). A client with an address of a disabled scope of a shared network gets no NAK on the link of an enabled sibling: its INIT-REBOOT, its REBINDING and its INFORM through the relay are ignored (section 9.2), so it keeps a lease another server may hold and moves when that lease ends; such a request counts as `ignored` in the request counter and leaves no log line. To move such clients at once, delete the scope, or shorten its lease time before you disable it. The web UI's **New scope** dialog starts with it off |
| `lease` | the server's | `default_secs`, `min_secs`, `max_secs`, optional `t1_secs` and `t2_secs` (half and seven eighths when absent); `0 < min <= default <= max <= one year`, `t1 < t2 < default` |
| `authoritative` | the server's (true) | NAK for addresses of other networks |
| `server_id` | the listener's address | of the prefix's family |
| `ddns` | the server's DDNS settings | ADR 0020; the DDNS path is WP8.3's |
| `shared_network` | none | the nil UUID in a `PATCH` leaves the shared network |
| `restricted` | false, true under Hardened | only clients an allow filter matches are served (TGL-17) |
| `classes` | none | only clients of these classes are served |

Pools are created, moved and deleted through the IPAM range routes with role `dhcp_pool`; IPAM keeps them inside the network and away from each other; a pool may hold reserved addresses, which it never offers to another client (IPAM-23). `PUT /dhcp/pools/{range}` sets what DHCP adds (classes, lease times) for a pool of a prefix with a scope (`dhcp.pool.not_pool` for another role, `dhcp.scope.not_found` without a scope); `DELETE` removes the settings and the pool's options, not the range.

Exclusions are explicit ranges inside the scope's network (`dhcp.exclusion.invalid` when unordered or outside). They may overlap; the image merges them.

`GET /dhcp/scopes/{prefix}/utilization` counts, over the pools: `pool_size`, the addresses a client can hold (the dynamic ones, neither excluded nor the network or broadcast address, and the reserved ones); `reserved`, the pool addresses of reservations; `leased` and `abandoned`, the dynamic addresses with an active (unexpired) or abandoned lease; `free`, what is left; and `utilization`, the used share. The scope list shows the pools and active leases of each scope, the pool list the size and active leases of each pool.

Shared networks group scopes on one link (Windows superscopes, Kea shared networks). A name is 1 to 64 characters of `a-z`, `0-9` and `-` and unique; a shared network that scopes name is not deleted (`dhcp.shared_network.in_use`). Shared networks are server-wide configuration. The rows of a DHCPv6 scope (`bindings_per_scope`, section 14.9) count per scope, not per shared network: a new DHCPv6 client takes its address from the first scope of the link whose pool has a free address, the one its request selects first, and when that scope is full the client is refused rather than given an address of a sibling. An address a client puts in its request (a hint) counts in the scope whose network holds it, so a client, or a host that sends hints, can fill each scope of the link one after the other.

## 4. Options and the catalog

`GET /dhcp/option-catalog` lists the built-in DHCPv4 options of RFC 2132 and its successors with Kea's names and their types, and the codes the server sets itself (`server_managed`: the requested address, lease and renewal times, overload, message type, server identifier, parameter list, message, maximum size, client identifier, client FQDN, relay agent information, client architecture and machine identifier, subnet selection), which no option set holds (`dhcp.option.code_reserved`).

A custom definition (`/dhcp/option-defs`) gives a code a name and a type: `ipv4_address`, `ipv6_address`, `ipv6_prefix`, `u8`, `u16`, `u32`, `i32`, `bool`, `string`, `fqdn`, `classless_routes`, `binary` or `empty`, with `array` for a list of a repeating type. In `dhcp4` a catalog code is refused; codes 224 to 254 are the site-specific range (RFC 3942). A vendor space (`space` other than `dhcp4` and `dhcp6`) holds the option 43 sub-options of its `vendor_class` (section 4.1). A space and code are defined once (`dhcp.option_def.exists`), a name once per space. The type of a definition an option set uses does not change, and a used definition is not deleted (`dhcp.option_def.in_use`).

Options are set per owner: `server`, `shared_network:<id>`, `scope:<prefix>`, `pool:<range>`, `policy:<id>` and `host:<interface>` (a reservation's options, on the IPAM interface). `PUT /dhcp/option-sets/{owner}` replaces the whole set; each value is given in wire form (`data`, hexadecimal) or typed (`typed`, for example `{"ipv4": {"values": ["192.0.2.53"]}}`, `{"text": "example.test"}`, `{"unsigned": [1500]}`, `{"names": ["example.test"]}`) and stored in wire form after it has been checked against the type of its code: `dhcp.option.unknown` for a code without a type, `dhcp.option.invalid` for data that does not fit or a code given twice. An `ipv6_prefix` value is a prefix length and the prefix's network address (the form of RFC 3633's prefix option): a prefix with a bit set beyond its length is refused, in wire form and typed alike, rather than cut, so that every value reads back as it was given. A `classless_routes` value reads with the destination bits after each route's width cleared, as RFC 3442's reader and the encoding clear them. An owner without options reads as an empty set at revision 0. Every value reads back with its name and its typed view.

The options a client gets merge the levels from the least to the most specific, the later level winning per code in the order the codes first appear: the server, the scope's shared network, the scope, the policies that match the client (the first in order wins per code), and the client's reservation. `GET /dhcp/scopes/{prefix}/effective-options?mac=&client_id=&vendor_class=&user_class=&architecture=&host_name=` (the client's MAC, option 61 in hexadecimal, options 60, 77, 93 and 12) shows the result, each option with its level and owner, and the reservation the client has. Pool options depend on the address the allocator picks and are shown on the pool. Which classes and policies match a client is the compiled matcher the engine uses (section 16), so the route shows the classes and policies the client is in and the options they give it. A value of a vendor space is shown only when the client gets it in option 43 (section 4.1); the route lists it as its space and code, not as the encoded option 43.

### 4.1 Vendor spaces in option 43

A client gets the values of a vendor space as the sub-options of option 43 (RFC 2132, section 8.4: a code octet, a length octet, the value) when its option 60 equals the `vendor_class` of the space's definition, octet for octet and case included. The definition names one vendor class, as a Windows DHCP vendor class holds one value (`ClassData`) and the Kea export tests an exact vendor class with `option[60].hex == '...'` (section 18); a prefix match is a class and a policy with a raw option 43 (section 5). The rules (`tenko_dhcp::class::vendor`):

| Question | Rule |
|---|---|
| Which values | Each code of the spaces whose definitions name the client's vendor class, by space name and then code. Of two spaces of one vendor class that send the same code (stored before the write refused it), the first by name does. |
| Which level | Per code, the most specific level's value, as for every option: the reservation, the first matching policy whose set holds the space and code, the pool, the scope, the shared network, the server. A policy that sets one sub-option keeps the scope's others. |
| When | When the client lists 43 in option 55, as every option that is not sent unasked (section 9.5); an option to send it unasked is not built. A boot client gets 43 unasked (section 16.2). |
| Raw option 43 | A raw option 43 (`dhcp4` code 43) and the vendor space meet as two values of one option: the more specific level wins, and at the same level the raw option. The vendor space's level is its most specific sub-option's. So a raw option 43 at the server does not hide a vendor space at the reservation, a raw option 43 on a pool replaces a vendor space of the scope, and a configuration with only a raw option 43 sends what it sent before. A client of another vendor class gets the raw option. |
| PXE | A PXE client with a boot file gets option 43 by the rule above, else the PXE default `06 01 08 ff`. |
| Length | Option 43 longer than its room in the reply is left out whole and split above 255 octets (RFC 3396), as any option. |
| Write | A value that could never be sent is refused with `dhcp.option.invalid` and its `space`, `code` and `reason`: a value of a space whose definition names no vendor class, a value longer than 255 octets (one length octet), and a value of a vendor space on a DHCPv6 scope or pool. A definition that would send a code another space sends to the same vendor class is refused with `dhcp.option.invalid` (`field` `vendor_class`), and the class of a definition an option set uses is not removed (`dhcp.option_def.in_use`). A value stored before these rules reads as it is; the next save of its set is refused with its space and code, and the set saves once it is removed. No other path writes option sets: the import and the takeover read them. |

Option 43 is put together at reply time in a buffer of the worker; the codes per vendor class are compiled when the image is built, and so are the levels of a scope's merged options where a raw option 43 and a vendor value meet in them, so a server without vendor spaces pays one lookup in an empty table per option 43 it writes, and the reply allocates nothing (`tests/alloc.rs`). The effective view applies the same rule over the levels it shows; a pool's raw option 43 or vendor value is shown on the pool, as every pool option, and can change the answer for an address in that pool. DHCPv6 has no vendor spaces: its vendor options (option 17, RFC 8415 section 21.17) are not built.

## 5. Classes and policies

A class (`/dhcp/classes`) is a named match on the request that holds when any of its matches holds: vendor class (option 60, exact or prefix), user class (option 77), MAC address with wildcards, client identifier, relay agent circuit-id and remote-id, client architecture (option 93) and host name (exact or prefix). A name is unique; a class needs 1 to 64 matches. A class a scope, a pool or a policy names is not deleted (`dhcp.class.in_use`, parameter `by` with `scope:<prefix>`, `pool:<range>` and `policy:<id>`).

A policy (`/dhcp/policies`) belongs to a scope or, without one, to the server, where it applies after the scope's own. Its condition joins 1 to 64 terms with `and` or `or`: a class, a class negated, a match, a match negated (P3-Q12, the shape of Windows DHCP policies). Its action restricts the clients to an address range inside the scope's network (`dhcp.pool.outside` otherwise), sets lease times and DDNS settings; its options are the option set of `policy:<id>`. The name is unique in the scope; without `order` a new policy goes after the last of its scope. Policies apply in order, the first matching policy per action winning. How requests are matched, what each action does and how the class lists of scopes and pools admit clients is section 16.

## 6. MAC filters

A filter entry (`/dhcp/filters`) allows or denies a MAC pattern server-wide (DHCP-08): six octets in hexadecimal separated by `:` or `-`, any of them `*`, or a prefix ending in `*` (`00:00:5e:00:53:*`), stored lowercase with colons. A pattern has one entry (`dhcp.filter.exists`). A deny entry drops the client on every scope; on a scope marked restricted only clients an allow entry matches are served, and deny wins over allow.

## 7. The API and the command line

The routes are under `/api/v1/dhcp` and belong to the DHCP module (OPS-25): a server without it registers none of them (404 `sys.route_not_found`). The scopes are `dhcp.read` and `dhcp.write`; a scope is the object `dhcp_scope` with its prefix's identifier, so a scoped grant on the prefix reaches it (IAM-01), and lists show only the scopes, pools and option sets the caller may read. A pool and a pool's options are checked on the pool's scope. Settings, shared networks and the server's options are server-wide, on the `dhcp_scope` singleton, which only global roles reach; classes, policies, option definitions and filters are global-only kinds. Only a principal whose `dhcp.write` reaches every network (a session or an unscoped token of a global administrator or operator; a scoped token is limited whoever owns it) creates a DHCP scope switched on, switches a scope, its DDNS or its PTRs on, changes its shared network, Interface-Id, DDNS zone or conflict rule or options 15 and 24 of its option set, or resizes a prefix that has a scope: the DHCP server picks a scope by address, or by a relay's Interface-Id, whatever VRF the grants cover. Any other principal gets 403 `auth.out_of_scope` and nothing is written; a value sent back unchanged passes. A scope's create or change is refused before its body is validated or a shared network is looked up, and the detail names what needs the right. An option set's values are parsed first (a malformed value answers 400 as before), then the refusal comes, with the same detail. A resize is planned first and the plan is refused with the plain denial, whose detail names the prefix and no reason; an administrator resizes such a network. Lists are pages with a cursor (`limit` up to 1,000).

| Route | What |
|---|---|
| `GET`, `PUT /dhcp/settings` | the settings, with `effective_conflict_detection`, `effective_history_days` and `effective_trust_any_relay` from the security profile for the values left to it (TGL-16: on except under Lab; P3-Q13: 30 days under Home, 90 under Standard and Hardened, 7 under Lab; TGL-40: no relay trusted except under Lab). `trusted_relays` replaces the list of trusted relay agents, each with the links it may name; `clear_trusted_relays` unsets it (section 9.8). `limits` replaces the limits per client and per scope whole, a field left out of them following the profile, and the answer has `effective_limits` (section 14.9) |
| `GET`, `POST /dhcp/scopes`; `GET`, `PATCH`, `DELETE /dhcp/scopes/{prefix}` | scopes |
| `GET /dhcp/scopes/{prefix}/utilization`, `GET /dhcp/scopes/{prefix}/effective-options` | how full a scope is; a client's options |
| `GET`, `POST /dhcp/scopes/{prefix}/exclusions`; `DELETE /dhcp/scopes/{prefix}/exclusions/{id}` | exclusions |
| `GET`, `POST /dhcp/shared-networks`; `GET`, `PATCH`, `DELETE /dhcp/shared-networks/{id}` | shared networks |
| `GET /dhcp/pools`; `GET`, `PUT`, `DELETE /dhcp/pools/{range}` | pools and their settings |
| `GET /dhcp/option-catalog`; `/dhcp/option-defs`; `/dhcp/option-sets/{owner}` | the catalog of both spaces (`space=dhcp4` or `dhcp6` keeps one), definitions, option sets |
| `/dhcp/classes`, `/dhcp/policies`, `/dhcp/filters` | classes, policies, filters |

`GET /dhcp/reservations` and `GET /dhcp/reservations/{interface}` answer 501 `sys.not_implemented`: read the reservations with `tenko dhcp reservation`, or from `GET /hosts?mode=reserved`. The error codes are those of [dhcp-contracts.md](dhcp-contracts.md) section 6. When the server runs no configuration service the configuration routes answer 409 `dhcp.module.disabled`.

The command line has a command per object, each checking what it can without the server before it sends (a mistake is a usage error, status 2) and printing the API's problems with their code (status 5):

```
tenko dhcp settings show | set [--lease-default S --lease-min S --lease-max S] [--authoritative BOOL] [--history-days N] [--conflict-detection BOOL] [--trusted-relays PREFIXES | --clear-trusted-relays] [--leases-per-mac N] [--addresses-per-duid N] [--prefixes-per-duid N] [--bindings-per-scope N] [--offers-per-second N] [--renew-cache-percent P | --profile-limits]
tenko dhcp scope list | show PREFIX | create PREFIX [...] | set PREFIX [...] | delete PREFIX | utilization PREFIX | options PREFIX [--mac MAC] [--client-id HEX]
tenko dhcp exclusion list PREFIX | add PREFIX FIRST LAST | delete PREFIX ID
tenko dhcp shared-network list | show ID | create NAME | set ID | delete ID
tenko dhcp pool list [--scope PREFIX] | show RANGE | set RANGE [--class ID] [--lease-...] | clear RANGE
tenko dhcp option catalog | defs | define --code N --name NAME --kind KIND [--array] [--space S] | undefine ID | show OWNER | set OWNER CODE=HEXDATA... | clear OWNER
tenko dhcp class list | show ID | create NAME --match JSON... | set ID [--name NAME] [--match JSON...] [--description TEXT] | delete ID
tenko dhcp policy list | show ID | create --file POLICY.json | set ID [--file CHANGE.json] [--name NAME] [--order N] [--enabled BOOL] [--description TEXT] | delete ID
tenko dhcp filter list | add MAC-PATTERN --allow|--deny [--note TEXT] | delete ID
tenko dhcp reservation list [--scope PREFIX] | show INTERFACE
```

Every command takes `--json` for the API's answer as is. `tenko dhcp reservation` builds its answer from the addresses, the hosts and the scopes (section 12.1), one of `items` per address, also in a scope that is off. `show` lists all that the server knows the device by; `list` names the device by its MAC address, or by its other identifier when it has none. Neither marks an address that DHCP never gives (section 12.1): the host page does. `crates/tenko/tests/acceptance_dhcp_config.rs` runs the configuration through the real binary: a scope, an exclusion, a pool's lease times, options from `CODE=HEXDATA` at two levels, a custom definition, a class, a filter and the settings, the effective options of a client, and the prefix that IPAM keeps while the scope exists.

The web UI's DHCP area (`/dhcp`) has the scope list with utilization, the scope page with its pools, exclusions, options and effective options, the shared networks, the options with the catalog and the custom definitions, the classes and policies, the MAC filters, and the DHCP section of the settings (`/settings/dhcp`). The options of each level are edited where the level is shown: the server's on the options page, a scope's on the scope page's options tab, a policy's in the policy editor, and those of a shared network, an address pool, a delegation pool and a reservation in a dialog that the row action Options opens. A reservation's options belong to its interface (`host:<interface>`): all reservations of the interface share them, they stay when a reservation ends, and the dialog warns when a takeover run made the interface and was the last to change it, since options set there stop an open takeover from rebuilding or removing the scope. WP8.6 completes it: the scope page's DDNS tab (every field of the scope's DDNS settings, the server's settings it starts from and what the security profile does; a scope's own settings cannot be cleared back to the server's through the API, so the tab offers to copy the server's) and network boot tab (the boot server and file options 66, 67, 150 and 209 to 211, the scope's boot policies per client type and a dialog that adds one as a class, a policy and its option 67); the policy editor's four actions (options, range, lease time, DDNS) and an architecture picker for option 93 matches; the effective view that takes a client's MAC, client identifier, vendor class, user class, architecture and host name and says, per option, which level and which policy gave it; the lease list's live strip (the chosen scope's utilization, or a bar per scope, and the leases granted since the page was opened); the host page's DHCP reservations block (each address of a `reserved` host with the identity it is keyed by, the scope it falls in, whether the role serves it and its lease); the action Reserve in DHCP on the IPAM address page and in the row menus of the address list and of a network's addresses, and Reserve this address in the lease list's row menu (section 12.1): offered where the address's prefix has a scope (served or not, which the dialog says with a link to the scope) to a principal who may write IPAM there and DHCP, it opens a dialog with the address, the host (the address's, the host IPAM knows for the lease's client, or a new one named after the address's DNS name, the lease's host name or what discovery saw), the interface (one of the host's or a new one), the MAC address (prefilled from the interface, the lease on the address or the observations), an optional client identifier (prefilled from the lease) and the status, says in sentences what the save changes ("Host printer-1 becomes reserved (it is static now)", "Interface eth0 gets the MAC address ...", "The address 192.0.2.30 stays active", what the reservation is keyed by, whether the scope serves it), reserves an address inside a DHCP pool as any other (IPAM-23), shows the plan's warnings after the save (another client's lease at the address, with its end), saves with one request, and then shows the reservation as the host page's block does with links to the scope and the host; the address page of a `reserved` host shows that block too, and a lease that is its client's reservation says Reserved with a link to the host and offers to open it instead; and the first-run wizard's DHCP step (the first scope and the listener, written after setup, with the `[dhcp]` section on the result step; the scope is switched on last, after its router and DNS servers, and stays off when they cannot be written).

WP9.4 adds DHCPv6 to the area (section 19.8). The scope list tags each scope DHCPv4 or DHCPv6 and the create dialog offers IPv6 networks. The page of a DHCPv6 scope has a DHCPv6 tab with the preferred lifetime (empty means five eighths of the valid lifetime, and the tab says the value that gives for the scope's lease time; a value above the valid lifetime is refused), Rapid Commit (on by default) and the relay Interface-Id, saved as the whole `v6` object, and Use the defaults, which sends `clear_v6`. The DHCPv4-only parts of the page are left out with a line saying why: the network boot tab, the server identifier, the admitted classes and the effective options view, which asks for DHCPv4 facts. The options tab edits the scope's `dhcp6` options with the DHCPv6 catalog, typed as the catalog says (an address list for 23, a domain list for 24), and the server's options page holds both spaces. A pool of 2^32 addresses or more is shown as a power of two. The lease list and the history page have a family filter and a DUID filter in the URL, a family column, the kind of a lease (an address, or a delegated prefix shown as `prefix/length`), the client's MAC address where it is known and the DUID and IAID of a DHCPv6 client, and a lease whose client has a lease of the other family with the same MAC address links to it. The node strip counts the listeners, scopes and active leases of both families. The host page's reservations block lists the IPv6 addresses of a reserved host beside the IPv4 ones, keyed by the interface's DUID, else its MAC address, with the lease on the address and a warning when another client holds it. Reserve this address in the lease list's row menu stays DHCPv4 only; a DHCPv6 reservation is made on the host. The start page's DHCP tiles count both families: the active leases, the grants per second (DHCPv6 REQUESTs, RENEWs and REBINDs answered beside the DHCPv4 REQUESTs) and the fullest scopes.

The second half of WP9.4 adds prefix delegation (sections 19.10 to 19.12). The IPAM range form offers the role Delegation pool on an IPv6 network only, with a delegated length that the form checks as IPAM does (longer than the network's length, at most 64, the first and last address on that length's boundaries) and the server's `ipam.validation` errors on the length and the role; a network's ranges show a delegation pool's length and its size in prefixes. The pools tab of a DHCPv6 scope lists the address pools and, in a section of their own, the delegation pools with their range, delegated length, prefixes, bound prefixes and lease time, and adds one through its own dialog (an IPAM range of role `dhcp_pd_pool`); the settings tab gives the delegated prefixes bound beside the address figures. In the lease list a delegated prefix is `prefix/length` with Holds Prefix, the filter Holds (`kind=na|pd` in the URL) keeps addresses or prefixes, the address filter takes an IPv6 prefix and finds the leases inside it and the delegated prefixes that hold an address, and a delegated prefix links to the address lease of the same router (Router address); the history shows a prefix the same way. The leases page's node strip gives the server DUID and a panel of the router advertisement check: whether it runs, the links heard with their routers, the M and O flags, the advertised prefixes and the scopes, and each finding in words; the Nodes page shows the `dhcp.ra.*` health rows in the same words.

## 8. Leases

A lease is a row of `dhcp.leases` in the replicated store, committed before the ACK (decision P3-Q1, [ADR 0019](adr/0019-dhcp-data-model-and-lease-path.md)); there is no lease file. The `dhcp` role serves from a lease table in memory that equals the rows, and never reads the store while it answers. The code is `tenko_dhcp::lease` (WP7.2); the contracts it implements are in [dhcp-contracts.md](dhcp-contracts.md), section 3.

### 8.1 The lease change

The engine builds a lease change (`PendingChange`: every field inline, no heap) for a REQUEST, a renewal, a rebind, a release or a decline, and hands it to the lease store (`StoreLeases::submit`). The hand-off copies the change into a queue made before the DORA path runs, with room for a change per address the image can lease (section 10.8: at least 256, at most 4,096 changes), and returns at once; it never allocates and never waits for the disk (`tests/lease_alloc.rs`). A full queue drops the request (`tenko_dhcp_dropped_total{reason="queue"}`); the client retries. A DISCOVER writes nothing: the offered address is held in memory for the offer lifetime (`[dhcp] offer_secs`, 10 s) in the offer hold (`OfferTable`), which has room for the offers the image can need and allocates nothing either.

The committer, a task of the role, turns each change into two store batches ([ADR 0030](adr/0030-durability-classes-of-the-lease-path.md), [ADR 0031](adr/0031-the-lease-table-is-the-observation-source.md)): the synchronous one, committed before the ACK with one revision, and the derived one, the history row, written by the asynchronous writer within a second (section 8.8):

| Batch | Table | Key | What the batch writes |
|---|---|---|---|
| synchronous | `dhcp.leases` | VRF, address | The row after the change; fields the change does not carry (DDNS state, partner times) come from the row held before, for the same client; the grant time `granted` is kept by a renewal, a rebind or a repeated request of a live binding (the same client's active row whose end has not passed) and by a release, a decline or an expiry of the same client, which keep it on the ended row; a new grant after the binding ended (the same client's released or expired row, or an active row past its end) is a new binding and sets it to the change's client transaction time, as does a grant to another client |
| synchronous | `dhcp.leases.by_client` | scope, client identity | The client's lease in the scope (its active row, then the latest client transaction time, then the highest address; section 8.1); when the address was another client's, that client's entry moves to its next row or is removed |
| derived | `dhcp.history` | time, VRF, address | The event (`granted`, `renewed`, `rebound`, `released`, `declined`, `reclaimed`) as a lean row of about 60 octets: the state after it and its end, the scope, the client identity, the node and the lease row's revision (section 8.5) |

One lease commit writes 2 rows and about 670 bytes, and the derived batch is one row of about 125 bytes, so a lease change costs 3 rows where the versions up to 0.0.9 wrote 13 (2 and 11). `tests/lease_table.rs` covers the grant time (`a_grant_after_the_binding_ended_sets_the_grant_time_again` covers a release and an expiry). A renewal writes the lease row, no client index entry and one history row (555 bytes synchronous, 125 derived). `tests/lease_write_cost.rs` caps all three. The IPAM facts of a lease are no rows: the lease row is the observation (section 12.3, [ADR 0031](adr/0031-the-lease-table-is-the-observation-source.md)). The batches are written as the system component `dhcp`; lease commits are not audited one by one, the history is their record. A change that would take an address another client still holds (an unexpired binding or an abandoned address) is refused before it reaches the store: it is the last guard of "no address on two clients", behind the allocator and the offer hold. An operator's reclaim may take it.

Batches are proposed concurrently, up to 512 at a time, so that the store's coalescer folds what waits into one Raft entry and one fsync. Two changes that touch the same address, or the same client as new or as previous holder, are proposed one after another, each built from the table after the one before has applied, so the rows and the index never depend on the order in which commits finish.

A row never moves back in client time, and a change never keeps it: a change stamped at or before the client time of the row it replaces (the clock stepped back, or two workers stamped changes of one address that commit in the other order) takes a client time one nanosecond after that row's last event: its client time, or for an `expired` or `released` row the later of its end and one nanosecond after its client time, where its last event was written. Every writer at an address keys its event so: a commit, the end of a client's other row, the expiry rounds of DHCPv4 and DHCPv6, and an operator's release (`dhcp.lease.release`, event `reclaimed`), which ends the row at its event. So the table's rule (the later client time wins) and the store agree, and its history row, keyed by that time, never replaces the older event. The end stays the one the client was told. DHCPv6 rows follow the same rule, with one limit: an ended DHCPv6 row is deleted one round period after its end, and then the address keeps no record of its last event, so a grant there after the clock stepped back by more than that period can key its event before the old one.

A client holds one bound row in a scope. A DHCPv4 change that leaves its client active at an address ends every other active row of the client in the scope in the same commit: each becomes `expired` as expiry makes it, its end the change's client time or its told end if that is earlier, and its `expired` history row (written in the same batch) at that end, or one nanosecond after its client time when that is not later. So an ended row's end is when it was ended, never later than the client was told, and the end told to a bound row never moves. The batch expects each ended row at the revision that wrote it, read from the store when the batch goes out (the table's revision of a row is its image's or its delta's after a start or on a promoted follower, not that one), and only while the store holds the row as the table does: if the expiry round (or another commit) wrote it first, the batch fails like any refused commit, the client gets no answer and retries, so a row is never ended twice. The client index names a client's lease in a scope: its active row, then the latest client time, then the highest address. The rank reads only the rows, never the clock, so the table, a rebuild and a follower agree, and the new row keeps its own client time. The stored index is written by lease changes (the client's own, and another client's grant at an address the client held) and by the takeover's adoption, and names the client's active row; the expiry round and an operator's release do not write it, so once one of them ended that row the entry keeps naming it until the next such write for the client. Nothing reads the stored entry of a client without an active row. This covers a client whose renewal was NAKed and that then got another address, a retry at another address after a commit that outlasted the 2-second wait and still landed, and data that already held two active rows of one client. Such a commit writes 4 rows. The DDNS worker then removes the old address's PTR and writes the new one; the name's A record moves to the new address and keeps its DHCID. Another identity form of the same MAC address (with or without option 61) is another client and keeps its row. Two cases stay open: a client that moves to a sibling scope of a shared network keeps its row in the first scope until it ends, and a commit that lands after the store's own write timeout reaches the table only through the feed, after a newer row was built without it, so both rows stay bound until the older one ends. The rule has these limits too:

- It is DHCPv4 only. A DHCPv6 client that gets another address keeps its old binding active in the store, the API and IPAM until its valid end, also when the server answered that address with lifetimes of zero.
- An operator's release (`dhcp.lease.release`) does not wait for the client's changes in flight: a renewal committed just after it can overwrite the released row.
- A lease adopted from a Windows server under Windows' key form is not found by the client's own identity, so a client that moves under its own option 61 form keeps the adopted lease until it ends.

After an upgrade: the rule changes no stored row and no data format. In a cluster, a member of an earlier version ranks a client's rows by the latest client time until it is upgraded; the two ranks differ only after the clock stepped back.

### 8.2 When the ACK leaves

The ACK waits for the synchronous batch only: the lease row and the client index. The history row of the change is queued for the writer before the ticket completes, and written after it.

The ticket of a change completes, and the worker sends the ACK, only after the store has answered the batch (on one node: its log entry is on disk and applied) and the committer has applied the row to the role's table at the commit's revision. A change that has not committed within 2 seconds of its hand-off completes as failed and the request is dropped, as the DNS update path answers SERVFAIL when its index wait passes ([dns.md](dns.md)); a commit that lands later still reaches the table, and the client's retry finds its lease. The time from the hand-off to the completion is `tenko_dhcp_commit_duration_seconds`.

### 8.3 The table

The table (`LeaseIndex`) holds every row by VRF and address and, per scope, by client identity, with each client's rows beside its index entry. It takes rows from two sides: the committer's own commits at once, and the feed's copy of every row (`DhcpFeed`: an image at a revision, then the deltas in revision order, a new image after a snapshot install). A row replaces the one held unless the held one is newer: written at a later revision when both revisions are known, else with a later client transaction time. So the feed's copy of an own commit changes nothing, an older copy never overwrites a newer row, and a new image keeps the rows of commits after its revision until the deltas bring them. A delta that does not follow the revision held is a gap, and the role reads a new image.

At start the table is rebuilt from the store, page by page (`rebuild_from_view`). The measured figures are in `bench/phase3-dhcp/results/` (E24, M32): a table of 100,000 leases rebuilds well within the 5 seconds the plan sets.

The table keeps a compact row per lease, not the store's row (E32, M30; `tenko_dhcp::lease::row`): inline in the hash map only what the DORA path reads (the scope, the binding state, the client transaction time and the end of the state) and what the table needs itself (the revision that wrote the row, the node), 88 octets; the client (hardware type, `chaddr`, client identifier) and only the fields the row has of the rest (the partner times, the pool share, the names and option 81 flags, the DDNS policy and outcome, the fingerprint, the relay, the grant time) in one boxed byte string per row. The DORA path reads the client from the start of that string without allocating (`LeaseTable::get` and `by_client` return a `LeaseView`); the whole row is decoded only off the DORA path (`LeaseTable::lease`: the committer's batch, the node commands, the comparisons with the store). The client index is a hash map by a keyed hash of the scope and the client identity whose entries list that client's rows; two clients whose hashes collide share an entry and a lookup keeps only the rows of the client asked for. The store's rows and the wire format are unchanged. A table of 100,000 leases holds about 20 MiB resident where it held about 97 MiB (section 10.8).

### 8.4 Expiry

Expiry is a leader service (`dhcp.expiry`, every 10 s). It finds the rows whose state has ended (an active binding past its end, an abandoned address past its hold) and writes them as `expired`, with a history row each, in batches of 256 rows. A DHCPv4 row ends at the end its client was told and its event is keyed there (or one nanosecond after its client time when that is not later, section 8.1); a DHCPv6 row ends at the round's time, because the deletion of ended DHCPv6 rows waits a round period from the end. Each batch carries the leader fence and a version precondition per row: a renewal committed in between makes the batch fail and the row is looked at again in the next round, and a controller that has lost the leadership writes nothing. The client index does not move. The same round drops ended offers from the offer hold. Expiry does not decide whether an address is free (the allocator already treats a binding past its end as free); it makes the row say so, records the event and lets DDNS remove the records (WP8.3). It counts `tenko_dhcp_expired_total`. While the node's clock guard holds its clock (on a controller the findings `sys.clock.jumped` and `sys.clock.held` show it, a node without the controller role only logs it; how such a hold ends: [cluster.md](cluster.md) section 12.8), a round expires nothing and removes no `dhcp.moving` row, and the DDNS worker treats every active row as holding its address. From the guard's next look (once a second) the allocator and the commit judge a binding whose client time is not later than the look that saw the last step, nor than a start since, earlier by the distance to the clock's lowest place in the hold, also after the clock came back. So the step frees no address before its time, and its own client still finds it as its lease; such a binding is kept longer than needed by at most that distance. A binding written since is judged by the clock as it is for as long as the hold lasts. Once the clock is trusted again the next round expires what is due.

### 8.5 History retention

`dhcp.history` is bounded by a retention in days (P3-Q13): the node's `[dhcp.history] days` if set, else the replicated `history_days` of the DHCP settings, else the security profile's default.

| Profile | Days |
|---|---|
| Home | 30 |
| Standard | 90 |
| Hardened | By policy; 90 unless set, and every purge is in the audit export |
| Lab | 7 |

A leader service (`dhcp.history.purge`, hourly, and not while the clock guard holds the clock) deletes the rows older than the retention in batches of 1,000 under the leader fence, each batch with one audit record `dhcp.history.purge` that names the cut-off and the count. `tenko_dhcp_history_purged_total` counts the purged rows and `tenko_dhcp_history_rows` the rows held (counted once per term of office, then kept from the writes and the purges). Every lease change writes one row, renewals included: a network of 100,000 clients on one-hour leases writes about 55 rows a second, so at that size the retention is a setting to choose with care.

**The row.** Since [ADR 0031](adr/0031-the-lease-table-is-the-observation-source.md) a row of `dhcp.history` is a CBOR byte string of about 60 octets, versioned by its first octet: the event, the state after it and its end, the scope, the client identity (hardware type, `chaddr` and, when there is one, the client identifier), the node and the revision of the lease row the change wrote (absent when the row is written in the lease row's own batch: the expiry and the operator's release). The host name, the fingerprint and the DDNS state are not copied. The history read (`GET /api/v1/dhcp/history`) joins the host name from the lease row and says where it came from in the item's `names`: `lease` (the row is still the one the change wrote), `lease_now` (the row has changed since but belongs to the same client, so the name is the row's as it is now), `unknown` (another client holds the address or the row is gone) and `stored` (a row written before [ADR 0031](adr/0031-the-lease-table-is-the-observation-source.md) holds the name itself; it is a CBOR map and still decodes). For a row a takeover adopted, the lease view shows the stored client and the history shows the sender of each change; an event under the same Windows key is joined as the row's while the row is active and carries the adoption mark, so after a release or an expiry older events in another form read `unknown`, and an event rebuilt after a power cut names the stored client (WP14.2). `dhcp.history6` keeps the whole event.

### 8.6 While the store refuses

On one node the store refuses a write only when its disk fails, or through the test hook `TENKO_TEST_REFUSE_WRITES_FILE`; in Phase 5 also when a node loses its quorum. The role then promises nothing it has not committed (P3-Q14):

- a renewal, a rebind or a request for the address a client holds is answered with an ACK for the time the lease has left: no extension, nothing written;
- every other request is dropped, and the client retries; it counts `tenko_dhcp_dropped_total{reason="store_refused"}`;
- every refused write counts `tenko_dhcp_store_refused_total`, and the health finding `dhcp.role.store_refused` is raised with the time of the first refusal and the counts since.

After a refusal the role tries the store again after one second: the next change goes to the store, a commit clears the finding, and another refusal waits another second. No probe write is made.

### 8.7 Tests and the crash test

The tests are in `crates/tenko-dhcp/tests/`: `lease_table.rs` (the table against the reference table on random sequences, the index moves, the feed, own commits against older copies), `lease_store.rs` (the batches against the reference lease store, a burst of concurrent changes, another client's binding, the queue, a slow commit, a refusing store), `lease_services.rs` (expiry, its fence and its race with a renewal, the offer hold, the retention and the purge), `lease_refusal.rs` (the refusal path on the Raft store with the hook, in a child process), `lease_alloc.rs` (no allocation on the hand-off, the lookups, the offer hold and the refusal gate), `lease_rebuild.rs` (the rebuild of a large table and the commit latency) and `lease_crash.rs`.

The crash test (E24, M32) kills a node under load and restarts it, again and again. The node is a child process of the test: it opens the Raft store, rebuilds its table and runs 200 clients that request, renew and release through the allocator, the offer hold and the lease store, and it prints a line for an ACK only after its ticket completed. The test kills it at a random moment (SIGKILL on Unix, TerminateProcess on Windows), opens the data directory and checks that every ACK received is in the rows at its revision or later, that its history row is there once the start's catch-up has run (section 8.8; an ACK that a later change of its address superseded within the lost interval is counted as lost instead), that the rebuilt table equals the rows and the client index, and that the history never gives an address to a second client while the first one's binding had not ended. `bench/phase3-dhcp/scripts/crash-test.sh` runs it 20 times with the rebuild and the latency measurement; the results, and the procedure of the power-off runs on the lab VM, are in `bench/phase3-dhcp/results/`. Until the `dhcp` role exists in the binary (WP7.5), the crash test drives the lease path through this test entry point rather than through `tenko serve`.

### 8.8 The derived rows: the asynchronous writer and the guard

What derives from a lease row is its history row, and it is eventually consistent within one second ([ADR 0030](adr/0030-durability-classes-of-the-lease-path.md)); the lease row alone is committed before the ACK. The IPAM facts of a lease are not derived rows: since [ADR 0031](adr/0031-the-lease-table-is-the-observation-source.md) they are a view of the lease table (section 12.3). The writer (`tenko_dhcp::lease::derived`, one per family) works like this:

- the committer pushes a committed change's history row into a queue of 65,536 changes, a lock and an append that never waits;
- the flusher writes everything queued every 250 ms, or at once when 1,000 changes wait, in waves of up to 32 store batches of at most 16 KiB proposed at once in the store's background class (two batches in flight together never write the same row): the coalescer packs the lease commits waiting first and carries one such batch beside them per entry, so a lease commit waits behind at most 24 KiB of history rows, and a background batch never waits longer than 250 ms; a store that refuses keeps the queue, and the flusher tries again every interval;
- a push to a full queue drops the change's history row and counts `tenko_dhcp_derived_dropped_total`; a queue that stays full for longer than one second raises the health finding `dhcp.role.derived_dropped` until a flush succeeds. `tenko_dhcp_derived_written_total` counts the changes written, `tenko_dhcp_derived_queue` the changes waiting;
- shutdown flushes the queue. After a crash the start rebuilds the history rows of the last seconds from the lease table (`derived::catch_up`): every lease row changed within ten seconds of the newest history row gets its history row when it is missing; `tenko_dhcp_derived_rebuilt_total` counts them. An earlier change of the same address within the lost second keeps no history row.

The history API shows a change within the interval. The reconciler and the move step do not wait for the writer: they read the lease view (section 12.3).

The gate guard holds the lease path to its measured cost on the workstation: `bench/phase3-dhcp/scripts/guard.sh --binary <tenko> --example <dhcp_server>` starts a fresh `tenko serve` on loopback under the Lab profile, runs the example's load client for 10 s at 1,000 exchanges per second and 10 s closed loop, and compares the commit average, the closed-loop rate and the store bytes per lease with `bench/phase3-dhcp/guard.toml`. A change that costs commit time must raise the thresholds in the same commit.

## 9. The engine

The DHCPv4 engine (`tenko_dhcp::v4::engine`, WP7.3) is a pure function: `engine::handle` takes the configuration image, the lease table, the offers held, the request with the listener it arrived on, and the clock, and returns what to do, with the reply and the lease change written into the worker's buffers. It reads no store and does no I/O; the listeners and workers (`tenko_dhcp::server`) wrap it in sockets and the commit. From the parse of the request to the hand-off of the lease change to the `LeaseStore` it allocates nothing (`crates/tenko-dhcp/tests/alloc.rs` runs it over the fixtures and the request corpus and fails on one allocation).

### 9.1 The client and the scope

The client is its client identifier (option 61) when it sends one, else its hardware type and `chaddr` (RFC 2131 section 4.2, RFC 4361, RFC 6842); its leases and offers are kept under that identity, except at the address of a reservation keyed by MAC, where a lease or offer of the same `htype` and `chaddr` is the reserved client's whatever its option 61 (RFC 4361 section 6.3 allows a server to identify a client by the hardware address an administrator gave for its fixed address). Option 61 is echoed in every reply. A reservation is looked up by the client identifier (option 61) first, then by Windows' key of a reservation a takeover imported (below), then by the hardware address (WP8.4, WP14.2): a reservation keyed by MAC holds for a client whose `chaddr` it names whether or not the client sends option 61 (Windows sends one of type 1 with the MAC, some Linux clients a DUID), and keeps it across those forms: a network boot without option 61, then the operating system with one, or a dual-boot machine, gets its reserved address in each form, unless the machine also has a reservation by Windows' key (below). The form that asks takes the address over: its commit replaces the other form's row at that address, with no end event for the old identity (the address's history shows the change), and each REQUEST that replaces a row of another identity at that address, in any state, takes one offer of the scope's `offers_per_second` (section 14.9). A DECLINE or RELEASE still needs the exact identity that holds the row, except at a row a takeover adopted: such a row keeps Windows' key, option 61 without its type octet, else the `chaddr`, stored in the form the type code of Windows' DHCID record at its name shows, else as option 61 of type 01, and while it is bound a request whose key is the same is its client on every path, DECLINE and RELEASE included, whatever its type octet, `htype` or `chaddr`, as on Windows; of several such rows the one at the address asked for, else the latest, and with such rows in two sibling scopes of a shared network the scope order decides which is the client's, as for exact identities; the row's identity is never rewritten and the history event names the sender (WP14.2, an owner decision; [CONFORMANCE.md](CONFORMANCE.md), RFC 2131 row). A declined address (which belongs to no hardware address) stays held from every form for the decline hold. Two machines that share one MAC address in one shared network take that address from each other the same way, and a reservation of the all-zero MAC address keeps only the exact identity of its lease. A reservation keyed by a client identifier holds only for that identifier, and where a client has both kinds the client identifier's wins. A reservation imported from Windows by its key S (option 61 without its type octet, else the `chaddr`) holds for every request whose key is S and wins over the reservation of the `chaddr`, as on Windows: a request with option 61 matches it by identifier, and it loses only to a reservation of the exact option 61; a request without option 61 has no exact identifier, so its key, the `chaddr`, is tried before its MAC address's reservation. A reservation by key S equal to the `chaddr` does not hold for a request whose option 61 carries another key, and a reservation by a key that is not the `chaddr` never holds for a request without option 61. An option 61 of one octet has no key. Each step searches the scope and every sibling of its shared network before the next. Since the reservation by key comes before the hardware address's, a client whose key has a reservation by key and whose `chaddr` has a reservation by MAC holding another address moves to the address reserved by key, with or without option 61: in an authoritative scope its next renewal gets one NAK, then it takes that address; in a scope that is not authoritative (a takeover's scopes are not) its renewals get no answer, so it keeps the old address unrenewed until that lease ends and then takes the address reserved by key; the commit of that address ends its old lease when both are in one scope, but in the usual case the two reservations are in sibling scopes of a shared network, and there the old lease and its PTR record stay until that lease ends (section 8.1). A machine with a reservation by key equal to its MAC address and a reservation by that MAC address (in sibling scopes of a shared network, since IPAM refuses a reservation by key beside a reservation of the same MAC address in one scope, IPAM-23) gets the key's address in both forms, its network boot without option 61 and its operating system with option 61, as a Windows server gave it; its network boot also gets the host options of the key's reservation (the boot file, the next server and the rest), not those of the MAC reservation's host, so boot options kept on the MAC reservation's host must move to the key's. With a key that is not its MAC address the firmware's request has no key match: the network boot gets the MAC's address, the operating system the key's, and the address changes at every boot, as Windows split such a machine; keep one of the two reservations. Until WP8.4 a reservation was looked up by the client identity only, so a client that sent option 61 missed the reservation of its MAC. A MAC address the deny list matches is dropped (`filtered`, DHCP-08). A scope marked restricted serves only clients the allow list matches and clients with a reservation in it (TGL-17); everyone else is dropped as `filtered`.

The scope is the one of the network the request came from, and how the request arrived says which network that is: no field a client fills in by itself selects a network the request did not come from (`crates/tenko-dhcp/src/v4/engine/select.rs` reads as this table):

| Client state (RFC 2131 4.3.2) | How the request arrives | What selects the scope | What is checked |
|---|---|---|---|
| Any | Relayed (`giaddr` set) | The link selection sub-option of option 82 (RFC 3527), else option 118 (RFC 3011), else `giaddr` | The sender is a trusted relay agent bound to that link (section 9.8); `ciaddr` (REBINDING) or option 50 (INIT-REBOOT, SELECTING) lies on that network, else a NAK through the relay (SELECTING always; INIT-REBOOT and REBINDING on an authoritative scope) |
| INIT, SELECTING, INIT-REBOOT; DECLINE | Not relayed, without `ciaddr` (a broadcast on the listener's link) | The listener's address | The request comes from no address or from one on that network, else it is dropped as `wrong_network` and its sender named in `dhcp.client.wrong_network`; option 50 lies on that network, else a NAK (SELECTING; INIT-REBOOT on an authoritative scope) or nothing (DECLINE) |
| REBINDING; RELEASE, INFORM | Not relayed, with `ciaddr`, from no address (`0.0.0.0`, a broadcast on the listener's link) | The listener's address | `ciaddr` lies on that network, else a NAK on an authoritative scope (a client that moved to this link) |
| RENEWING, REBINDING; RELEASE, INFORM | Not relayed, with `ciaddr`, from an address (a unicast renewal, or a broadcast on the listener's link from the client's address) | `ciaddr` | The source address lies on `ciaddr`'s network, else the request is dropped as `wrong_network` and its sender named in `dhcp.client.wrong_network`. When that network is not the listener's (a renewal routed to the server from behind a relay agent), only a lease the client holds there is renewed or released: anything else is ignored, without a NAK, and the client rebinds through its relay agent at T2 |

A client sends from its address once it has one, and from no address before (RFC 2131 section 4.1): the source address is what says which network a request that was not relayed came from, and its reply goes there (section 9.3). A host with several addresses may renew from any of its addresses on that network. The most specific network that holds an address is its network: a scope of a shared network brings its siblings into the choice of address and into "lies on the network", and a scope nested inside another is a network of its own. DHCP does not authenticate clients (RFC 2131 section 7): the server cannot tell a forged source address from a real one, so a host that forges a client's address and knows its identity speaks for that client; what it cannot do is reach a network other than the one the source address names, and a renewal answered for that client goes to that client, never to the sender. A broadcast that a client sends from its address of another network on the listener's link (a client that moved without noticing) looks like a renewal routed to the server, since the listener does not see whether a datagram was a broadcast (section 9.6): it is answered for the old lease, to the old address, where the client does not hear it, and the client gets its NAK when it reboots (INIT-REBOOT) or starts over at the end of the lease. DHCPv6 applies the same rule: a message that is not relayed is a client of the listener's link, whatever its `IA_NA` names, and must come from a link-local address (RFC 8415 section 13.1; this server sends no Server Unicast option) or an address of that link, else it is dropped as `wrong_network` and its sender named in the same row (section 19). The server identifier (option 54) is the relay's override (RFC 5107, sub-option 11, from a trusted relay), else the scope's, else the listener's address; a client's option 54 names this server when it is any of these.

**The server does not tell VRFs apart yet.** The scope is chosen by address alone, among the enabled scopes of every VRF; the VRF only keys the lease rows. So do not enable DHCP for the same addresses, or for a network inside another, in two VRFs on one node: which scope then answers a client is not what the VRFs say, and for two equal networks it is not defined. Until the server chooses by VRF, serve overlapping address space of different VRFs from different nodes.

A request whose hardware type is Ethernet (1) or IEEE 802 (6) must have a `chaddr` of six octets (`hlen` 6), else it is dropped as `malformed`: the MAC filters read those six octets for both types, so that a client cannot hide its MAC from the deny list behind another length or the other type. A client of another hardware type (InfiniBand, RFC 4390) has no MAC for the filters and is served as before.

### 9.2 The messages

| Request | State (RFC 2131 4.3.2) | Answer | Written |
|---|---|---|---|
| DISCOVER | | OFFER with the allocator's address; dropped as `pool_full` without one | Nothing; the address is held in memory for `offer_secs` (10 s) |
| REQUEST with option 54 and 50 | SELECTING | Option 54 of another server: ignored. The requested address, when the allocator gives it to this client: ACK after the commit. Otherwise NAK | The lease (`granted`, or `renewed` for the client's own bound lease) |
| REQUEST with option 50, no 54, no `ciaddr` | INIT-REBOOT | An address of a disabled scope of the shared network: ignored (RFC 2131 section 4.3.2: no record, and another server may hold it). An address outside the network: NAK on an authoritative scope, else ignored. No reservation and no lease of the client: ignored (RFC 2131 says the server stays silent). The client's address: ACK after the commit; another address: NAK (authoritative) | The lease |
| REQUEST with `ciaddr`, not relayed | RENEWING | From an address of another network than `ciaddr`'s: dropped (`wrong_network`). On the listener's network: the client's address, or a free pool address it holds without a record (a lost lease is taken back): ACK to the source address after the commit; another client's address: NAK (authoritative), else ignored (another identity form of a reservation keyed by MAC is the same client, section 9.1). On another network (routed to the server): the client's own lease only, else ignored (section 9.1) | `renewed`, or `granted` |
| REQUEST with `ciaddr`, relayed | REBINDING | An address of a disabled scope of the shared network: ignored. Otherwise as RENEWING on the listener's network, to the relay | `rebound`, or `granted` |
| DECLINE | | The client's address: no reply. Another client's address or another server's: ignored | The address `abandoned` for `[dhcp.decline] hold_secs` (86,400) with no client, so that it is offered to nobody, the decliner included, until the hold ends |
| RELEASE | | The client's active lease, from its network (section 9.1): no reply; beyond ten an hour per client dropped as `rate_limited` (section 14.9). Otherwise ignored | The lease `released`, ending now |
| INFORM | | From its network (section 9.1): ACK with the options and no lease times, `yiaddr` 0, to the source address. Through a relay from an address of a disabled scope of the shared network: ignored | Nothing |
| Any other type, a BOOTREPLY, BOOTP without option 53 | | Ignored | Nothing |

A NAK carries option 53, 54, a message (option 56), option 61 and option 82 and nothing else; through a relay it has the broadcast bit set so that the relay broadcasts it (RFC 2131 section 4.3.2). In SELECTING a NAK is sent on every scope, since the client chose this server; in the other states only on an authoritative scope, and never for an address of a disabled scope of the selected scope's shared network (that address is on the client's link, and another server may hold it; an address of a deleted scope is NAKed).

While the store refuses lease writes (P3-Q14), a REQUEST for a bound lease of the client is answered with an ACK for the time the lease still has and nothing is written, a DISCOVER is answered only for a client with a bound lease, and everything else is dropped as `store_refused`; a commit that fails after the hand-off drops its ACK the same way.

### 9.3 Where replies go

RFC 2131 section 4.1: to the relay at `giaddr` on port 67 when the request was relayed (only a trusted relay's request is answered, section 9.8); else a NAK is broadcast; else, for a client with `ciaddr`, to the address the request came from on port 68, which is `ciaddr` for every client that follows the RFC, and a broadcast on the listener's link when the request came from no address; else broadcast when the client set the broadcast flag; else to the client's hardware address with `yiaddr` as the destination. A reply never goes to an address the request only names: a host that writes a third party's address into `ciaddr` or `giaddr` gets the reply itself, or none. That last case needs a link-layer socket (`AF_PACKET` with `CAP_NET_RAW` on Linux), which the role adds in WP7.5; until then, and always on Windows, such a reply is broadcast on the listener's link, which every client accepts. The relay port and the client port are settings of the engine so that tests and benches can use others.

### 9.4 The allocator and the offers

The order is the plan's (section 2.3): the client's reservation, its bound lease, the address it asks for when that one is free, then a free pool address. The engine's allocator (`HashedAllocator`) walks a pool from a start that the hash of the client's identity gives and wraps at its end, instead of from the lowest address: two nodes of a Phase 5 pair do not reach for the same address, and a client whose lease ended finds its old address first when nobody took it. Free means in a pool, not excluded (the network and broadcast addresses always are), not reserved for another client, no other client's binding (active or abandoned), no other client's unexpired offer, and owned by this node (`PoolOwnership`, `SingleNode` on one node). The tests check it against the reference allocator over random scopes, leases, reservations and offers (`tests/engine_allocator.rs`).

The offers held (`OfferTable`) are a fixed table of stripes with a mutex each and a bounded probe, made when the role starts for the addresses the image can offer and grown with a new image (section 10.8): holding and looking up an offer never allocates, and a full table forgets the offers that end first. A worker claims the address it offers, and a claim fails when another worker holds it for another client, so that one address is never offered to two clients at once; an ACK claims its address the same way while its commit is in flight. An offer is not withdrawn when the client chooses another server; it ends after `offer_secs`.

The lease time is `grant_time` of the times of the address's pool (else the scope's) for the time the client asks for in option 51, with T1 and T2 from the same times.

### 9.5 The options

The value of a code is the most specific level's: the reservation's (host), the first matching policy's that holds it (section 16), the pool's, then the scope's, which the image holds already merged with the shared network's and the server's. The reply carries option 53, 54 and the lease times first, then the subnet mask (configured, else the scope's prefix length; RFC 2132 wants it before the routers), then every option the client lists in option 55 in the client's order (a split option 55 is joined first; option 43 as section 4.1 builds it), then the routers, the DNS servers and the domain name when they are set and were not asked for (as Kea sends them), then option 61, option 81 and option 82 unchanged and last (RFC 3046). Codes the server manages (`SERVER_MANAGED_V4`) never come from an option set. Room for the closing options is kept; an option that does not fit within the client's size (option 57, else 548 octets) is left out whole, and a later option that fits is still written. Every configured option an OFFER, an ACK, an ADVERTISE or a REPLY leaves out for want of room, the proxy path's included, is counted in `tenko_dhcp_options_left_out_total{family}` and named in the health row `dhcp.options.left_out` with its scope (section 10.6); an option the client did not ask for, and that the server does not send unasked, is not left out. The room depends on the client's request, so the row appears after the first client that is hit, not when the option is saved. The sub-options of a vendor space that are longer than any reply count as option 43, also when a less specific raw option 43 or the PXE default goes out in their place. Options 81 (DHCPv4) and 39 (DHCPv6) are not counted, nor is a request dropped because its reply has no room for option 53, 54, the lease times, 61 or 82 (`malformed`). A value above 255 octets goes out as consecutive instances (RFC 3396). Overload into `file` and `sname` stays off until the scope has a switch for it. A boot client with a boot file gets the boot options and the `file` and `siaddr` fields of section 16.2.

Option 81 is answered as a server that performs no DNS update (RFC 4702 section 4): N set, S clear, O set when the client asked for S, E as the client sent it, the client's name echoed. DDNS (WP8.3) changes the flags when it writes the records.

### 9.6 The listeners and workers

`DhcpServer::start` binds every `[dhcp] listen` entry through `socket2`, the safe socket API of the DNS role, and starts the workers of ADR 0009: one `SO_REUSEPORT` socket per worker on Linux, one shared socket on Windows. `socket2` 0.6 has no safe way to ask for `IP_PKTINFO`, so the receiving interface and address come from the binding instead:

| Mode | Linux | Windows |
|---|---|---|
| `relay` | Binds the unicast address on port 67; only relayed and unicast traffic arrives. Needs `CAP_NET_BIND_SERVICE` only | The same |
| `direct` | Binds `0.0.0.0` on port 67 with `SO_BINDTODEVICE` to the entry's interface and `SO_REUSEADDR`, so that each interface has its socket and its broadcasts; without an interface name one socket hears every link. Replies to a hardware address go out through the link-layer socket of the interface (section 10.3), else as broadcasts | Binds the interface's address, on which Windows delivers that interface's broadcasts; replies to a hardware address are always broadcast |

A worker runs the engine and sends an OFFER, a NAK or an INFORM's ACK at once. For an ACK it copies the lease change and the reply into a slot of a fixed table (sized from the image, section 10.8) under a ticket and hands the change to the `LeaseStore`; it never waits for the disk. The committer thread takes the store's completions: a committed change is applied to the lease table at once (the feed's copy of the row changes nothing later, `LeaseTable::apply`) and its ACK is sent; a refused one is dropped and counted. A full slot table or store queue drops the request as `queue`.

The counters are per worker, relaxed atomics: `tenko_dhcp_packets_total` by type and outcome, `tenko_dhcp_dropped_total` by reason, the NAKs, the DECLINEs, the refused commits, and the histograms of DISCOVER to OFFER, REQUEST to ACK and the commit; `DhcpServer::metrics` sums them, and the role registers them (section 10.6). The metrics switch of M33 is not a configuration key: a node always counts, and only the example server can switch the DHCPv4 counters off to measure their cost.

### 9.7 Tests and measurements

- `tests/client_address.rs`: the table of section 9.1: a sender on another network than the address it names binds, renews and releases nothing and is named in the health row, as is a request without `ciaddr` routed to the listener from another network, a renewal routed to the server acts only on the client's own lease, a release or decline on the listener's link cannot name a lease of another network, a client behind a relay renews by unicast and rebinds through the relay, a client on the listener's link takes a lost lease back, a moved client gets its NAK on the link it is on, a host with several addresses renews from another one of them, and a nested scope is a network of its own. `tests/client_address6.rs`: a DHCPv6 message that is not relayed grants, renews, releases and declines nothing on another link, and one from a global address of another link is dropped and reported.
- `tests/engine.rs`: a table of RFC 2131 cases (every message type and REQUEST state, the NAK rules, the server identifier, the broadcast flag, every destination) and the cases around it (lease times and the commit, DECLINE's hold, RELEASE, the NAK's options, the order of option 55 and the split routes, reservation options, option 81, link selection with the server identifier override and option 118, the store refusal, restricted scopes, a full pool).
- `tests/engine_corpus.rs`: the corpus `fixtures/requests/*.hex` (requests of Windows, ISC dhclient, systemd-networkd, Android, macOS and PXE firmware modeled by hand on the option order and the parameter request lists these clients send, relays with option 82, renewals, INIT-REBOOT, DECLINE, RELEASE, INFORM; documentation addresses and MACs) answered octet for octet as recorded in `fixtures/requests/expected/`, every reply decoded by `dhcproto` and checked for option 53 first, option 61 and option 82 echoed, option 82 last, the size limit and the order of option 55. `TENKO_BLESS=1` rewrites the recorded answers after a deliberate change. WP7.6 adds requests captured in the lab.
- `tests/options_left_out.rs`: what a full reply leaves out, for both engines and the proxy path: a later option that fits is written, no option takes the room of options 61, 81 and 82, the count per reply and family, the health row with its times, a full log, more DHCPv6 codes than a reply holds, and option 43 of a vendor space longer than any reply.
- `tests/engine_allocator.rs` and `tests/engine_server.rs`: the allocator against the reference, and a relay listener on loopback running DORA, a renewal, a release and a refused commit through `MemLeaseStore`.
- `crates/tenko-dhcp/examples/dhcp_server.rs` serves the engine on a port for perfdhcp and carries a load client; `bench/phase3-dhcp` runs M26 to M28 with it on loopback.

What the engine left to later packages came with them: the conflict probe before an offer and the DECLINE rules (section 14, WP8.5), DDNS (section 13, WP8.3), and the classes, policies, class restrictions and boot options (section 16, WP8.4).

### 9.8 Trusted relay agents

A relay agent tells the server which network a client is on, and the server believes it. So relay data counts only from a relay agent the operator trusts, and only for the links the operator says it serves (TGL-40; RFC 3046 section 2.1, RFC 3527 section 4, RFC 3011 section 5). `dhcp.settings.trusted_relays` lists the relay agents, at most 256, each with two parts:

- `relay`: the prefix of the addresses the relay agent sends its requests from, IPv4 or IPv6, without host bits (`192.0.2.1/32`, `198.51.100.0/28`, `2001:db8:100::2/128`).
- `links`: the links it may name, 1 to 64 prefixes of the relay's address family, without host bits (`198.51.100.0/24`, `2001:db8:10::/48`). A scope counts as one of the relay's links when its network lies inside a link, or when it is the scope a link's address selects (the most specific scope that holds it): a link given as the relay's `giaddr` (`198.51.100.1/32`) names the scope around that address, and not a wider scope around that one. `0.0.0.0/0` or `::/0`, or links that add up to the whole family (`0.0.0.0/1` and `128.0.0.0/1`), name every link of the family.

```json
"trusted_relays": [
  {"relay": "192.0.2.1/32", "links": ["198.51.100.0/24", "203.0.113.0/24"]},
  {"relay": "2001:db8:100::2/128", "links": ["2001:db8:10::/48"]}
]
```

- **What a trusted relay may do.** `giaddr` selects the scope and receives the reply; option 82 selects by its link selection sub-option, overrides the server identifier (sub-option 11) and gives the classes its circuit-id and remote-id; option 118 selects the scope; a DHCPv6 RELAY-FORW selects by its Interface-Id and link address and gives the Client Link-Layer Address (RFC 6939) to the MAC filters. All of it holds only within the relay's links: the scope that `giaddr`, the link selection sub-option, option 118, the link address or the Interface-Id selects must be one of them. A request without a `giaddr` from a trusted relay's address (one that the relay did not relay) is served as a client of the scope its `ciaddr` or the listener selects, and the sender's option 82 counts (classes, server identifier) only when that scope is one of its links.
- **Why the links.** The server knows a relay agent only by the source address of its datagrams, and it cannot tell a forged source address from a real one. A trusted relay's word therefore counts only for the links it is bound to: whoever sends with a relay's address reaches no scope that relay does not serve. Filter forged source addresses where you can as well: source address validation at the network's edge (BCP 38) and reverse path filtering on the server (`net.ipv4.conf.*.rp_filter=1` on Linux) refuse a datagram from a relay's address that arrives from the wrong side.
- **A relay outside its links.** A request whose relay data selects a scope outside the relay's links is dropped as `untrusted_relay` and goes to the relay log with the link it named; the health row `dhcp.relay.link_refused` names the relay and the link. If the relay serves that link, add the link to the relay; if it does not, the request did not come from that relay.
- **A sender in two entries.** The most specific relay prefix that holds the sender decides its links: with `192.0.2.0/24` for the access routers and `192.0.2.9/32` for one router of its own, `192.0.2.9` may name only the links of the `/32` entry.
- **What an untrusted sender gets.** A DHCPv4 request with a `giaddr`, and a DHCPv6 RELAY-FORW, from a sender outside the list is dropped (`tenko_dhcp_dropped_total{reason="untrusted_relay"}`) and its sender goes to the relay log. A request that is not relayed is served as a client of the listener's link: its option 82 and option 118 select no scope, no class and no server identifier, and option 82 is still echoed in the reply (RFC 3046 section 2.2), so that a switch that inserts option 82 without a `giaddr` still finds its port. A trusted relay's `giaddr` must be a unicast address (not a broadcast, multicast, `0/8` or `240/4` address), else the request is dropped as `malformed`.
- **DHCPv6 chains.** The outermost relay is trusted by the datagram's source; an IPv6 link-local source needs an entry of its own address (`/128`). Each inner relay is trusted by the peer address its enclosing relay recorded, which is where that relay's message came from: list the inner relay's address too. Every trusted relay of the chain must be bound to the client's link: the outermost one included, since a sender that forges its address can write any inner relay it likes. Only the data of trusted relays counts: the link address, the Interface-Id and the Remote-Id that select a scope, and the client's link-layer address (RFC 6939) that the MAC filters and the limits read. An inner relay that is not trusted and names a link is refused; one of the form of a lightweight relay (RFC 6221, link address `::`) is passed through and its data ignored, so the trusted relay's link serves the client. The relay log names the outermost relay of the chain that is not trusted, also when the one that named the link stands below it: list that one if you run it. Where lightweight relays sit below a trusted relay and their Interface-Id should select scopes, list `fe80::/10`: a lightweight relay keeps the client's link-local address as the source, and the list's `fe80::/10` trusts such inner relays without making any link-local sender a relay of its own. Give `fe80::/10` the links `::/0`: the trusted relay above the lightweight relays is bound to its own links, and those bound what they may name. A link-local prefix shorter than `/128` is the one entry for every link that raises no health row and that the Hardened profile accepts.
- **The profiles.** The list unset follows the security profile: under Lab every sender is trusted, as before the list existed, and the node says so (the health row `dhcp.relay.trust_any` and a log line at each start); under Home, Standard and Hardened no relay is trusted until one is listed, and only clients on the node's own links are served. A list that is set, even an empty one, applies under every profile.
- **Which address to list.** The address the relay agent sends from, which is often not its `giaddr`: many routers send relayed requests from the address of their interface toward the server and put the address of the client's interface in `giaddr`. The health row names both. Trust relay agents that refuse what their clients send as relay data of their own (a request that already carries option 82 or a `giaddr`, a RELAY-FORW from a client port); most do by default.
- **The relay log** (`tenko_dhcp::relay`). The node keeps the senders it refused since it started (32 of them, the ones refused most often stay when it is full), with the relay address each named, for a trusted relay refused outside its links the link it named, how often and when. A sender that was not trusted leaves the log when it is trusted, by the list or by the profile, and one that is untrusted again begins anew with its next request; `tenko_dhcp_dropped_total` keeps every drop. The node also reads the networks its lease rows say were served through a relay, with the relay addresses they name (`giaddr`, or the DHCPv6 link address of the relay closest to the client). While no list is set, those networks are shown from the first start on, before any client is refused; they are information only and trust nothing. `GET /nodes/{id}/dhcp` has both in `relays`; the health row `dhcp.relay.untrusted` names the networks, then the refused senders, and says which sender is a relay address of the lease rows; the DHCP settings page lists them with a Trust step that puts the sender into the list being edited, bound to the link around the relay address it named, and an Add link step for a trusted relay refused outside its links; neither saves: what a refusal names is what the sender wrote, so check that the relay serves the link before saving.
- **After an upgrade.** An installation whose clients reached it through relay agents before the list existed keeps serving the clients that renew by unicast (a renewal comes from the client's own address, not through the relay), and stops answering new and rebooting clients behind a relay until the relay agents are listed. The node names those networks and relays at its first start (`dhcp.relay.untrusted` in `GET /system/status`, the log, the DHCP settings page): list the relays then, by the Trust step, `tenko dhcp settings set --trusted-relays 192.0.2.1/32=198.51.100.0/24,2001:db8:100::2/128=2001:db8:10::/48` (each relay, `=`, its links joined by `+`), or `PUT /dhcp/settings` with `trusted_relays`. `--clear-trusted-relays` (`clear_trusted_relays`) gives the choice back to the profile.
- **Relays listed before relays had links.** A list stored by a release whose relays had no links holds plain prefixes. Each reads as that relay with every link of its family (`0.0.0.0/0` or `::/0`), which is what it meant then: nothing that worked stops, and nothing is trusted that was not. The health row `dhcp.relay.any_link` and a log line at each start name those relays, with the networks the lease rows show each of them served; give each relay the links it serves (the DHCP settings page, `--trusted-relays`, or `PUT /dhcp/settings`). The list is written in the new shape at its next change.
- **Every link, on purpose.** A new relay for every link must be written out (`0.0.0.0/0`, `::/0`), and it raises `dhcp.relay.any_link` like an old one. The Hardened profile refuses it (400 `dhcp.settings.relay_any_link`); a relay the stored list already holds for every link (from before relays had links, or from before the switch to Hardened) keeps working, can be saved again unchanged and its health row says that Hardened would refuse it as new.
- **Not bound: the listener.** Binding a relay to the listener the request arrives on was weighed and left out: the trusted relays are one setting for every node of a cluster, while listeners are each node's own (`[dhcp] listen`), and on a host with several interfaces reverse path filtering does part of that job: it refuses a forged source address that arrives on another interface than the route back to it.

Tests: `crates/tenko-dhcp/tests/relay_trust.rs` and `relay_trust6.rs` (the profiles with and without a list, a relay refused and reported, option 82 and option 118 of a client that is no relay, the destinations, the hardware length, inner relays and the lightweight relay), `tests/role.rs` (an upgraded node names its relays before it refuses and serves them once listed), `src/relay.rs` (the log and the health rows) and the lab rows `relay.untrusted` and `link-selection` (section 11.1).

### 9.9 Which networks the node hears

Before a scope is switched on, its page shows whether the requests of its network reach Tenko: **Requests from this network** on the scope's **Settings** tab, and the same for every scope on the DHCP settings page. The block reads `heard` of `GET /nodes/{id}/dhcp`, which has a row for each scope of either family, on or off: when a request of the network last reached the node (`last`), the relay agent that sent it (`relay`, the address it sends from; absent when the request came directly), since when the node counts (`since`) and whether it serves the scope (`served`). An open page shows a new request within five seconds.

- **What counts.** A message of a type the server answers, for the scope that takes it, or that would take it if it were on. A relay agent counts when it is trusted and the scope is one of its links (section 9.8); without a relay agent, a client counts for the scope of the listener's address when it sends from no address (DHCPv6: a link-local one) or from that network. A device the MAC filters deny counts: its request came the right way. Under Lab without a relay list every relay agent counts, as it is served.
- **What does not.** A renewal, or another message that a device sends straight to the server from its own address: it passes no relay agent and proves no broadcast. A request to a proxy DHCP listener, a DHCPv6 message to another server, and a relay agent that was refused. When the node refused a relay agent of the network after the last request it counted, the page says so. The relay log keeps one entry per sender, with the address it named last (section 9.8), so a gateway that relays several networks shows there with one of them. While nothing was counted, the page therefore also says so for an unlisted relay agent that was refused more than once with another network's address, until it is trusted.
- **No request proves nothing.** A device that has an address renews it straight with its server, which does not count, so a network can be quiet for days. Turn a device's network off and on, and look again. While the node cannot be read, an open page keeps the last time and says nothing else. The times are kept in memory: a restart, a new scope and a scope whose network changed begin at a new `since`, and switching the scope on or off keeps the time.
- **One request, one scope.** In a shared network only the scope that holds the address counts, so look at the other scopes too. When the address lies in several scopes that are off (the same network in two VRFs), none counts.
- **A listed relay agent outside its links** that names a scope that is off is dropped as `no_scope`, and it goes to the relay log with the link, so the DHCP settings page offers Add link before the switch.
- **A hint, and each node's own.** A host that forges a trusted relay's address can set the time, and nothing in Tenko decides on it. A device can also, without forging an address: when its relay agent may name several networks and passes on the subnet selection option (option 118) that the device wrote, the request counts for the network the option names, as the server would also answer it from there. The page names the node it asked. A direct listener on Linux without `interface` hears every link of the host, so a request of another link counts for the scope of its address, as that scope would also answer it.

The image holds one cell per scope, which the server makes when it takes the image; a request makes none, so a stranger grows nothing. Noting costs a lookup and a relaxed load, and once a second and scope a lock that is tried and never waited for (`tenko_dhcp::heard`). Tests: `crates/tenko-dhcp/tests/heard.rs` (what counts, both engines), `tests/role.rs` (the switch, a new scope, another network, a snapshot install, a restart), `tests/alloc.rs` and `alloc6.rs` (nothing allocated).

## 10. The role

The `dhcp` role runs in the controller's process, as the `dns` role does (ADR 0004, plan sections 2.10 and 2.12): `roles = "controller,dhcp"` (or `controller,dns,dhcp`) in `tenko.toml` or `--roles`, with the DHCP module on. A role list without the controller is refused with status 2 until Phase 5 brings nodes of their own. `crates/tenko-dhcp/src/role.rs` is the role; `crates/tenko/src/serve/dhcp.rs` is its start step.

### 10.1 The start order

The step `dhcp` is the fifteenth of `tenko serve`, after the API and the `dns` role, before the leader services start. On a node where root stopped the role (`sudo /usr/local/sbin/tenko dhcp shutdown`, [cluster.md](cluster.md) section 13.6) the step starts nothing. No lease is released; expiry, the history purge and the DDNS worker wait with the role, and at `sudo /usr/local/sbin/tenko dhcp start` the role rebuilds its table from the rows and expiry ends what ran out meanwhile. Otherwise:

1. The role's metric families join the process registry (section 10.6).
2. The in-process feed registers with the store (`tenko_dhcp::store_feed`, the derived index `dhcp.serving` over the tables of `NODE_TABLES` and `NODE_IPAM_TABLES`) and gives the first image of the rows: the configuration, the leases and the IPAM prefixes, ranges, hosts, interfaces and addresses.
3. The configuration image (section 3) and the lease table (`LeaseIndex` in a `SharedLeases`, section 8) are built from that image.
4. The lease store on the replicated store (`StoreLeases`) and its committer start, with the refusal gate of P3-Q14 in front of it.
5. The listeners of `[dhcp] listen` bind and the workers start over the image and the shared table. Only now does the node answer, from complete tables; the ready line says `dhcp role answering on <address>:<port> (<mode>), <n> scope(s) at revision <r>, <m> lease row(s)`.
6. The leader services `dhcp.expiry` (over the role's table) and `dhcp.history.purge` (the retention of P3-Q13 with `[dhcp.history] days`) are registered; a follower keeps the retention's profile and the probe expectation current when the security profile changes.

While it runs, the follower takes the feed's events. A delta's lease rows go into the table at the delta's revision: the role's own commits are there already (the committer applies a row before the ACK leaves), so the copy changes nothing, and an older copy never overwrites a newer row. A delta's configuration rows go into the kept rows, from which the image is rebuilt and swapped whole. After a snapshot install the store builds the index aside and hands the feed a new image: the role builds the image and the table from it aside, carries over the rows it committed after the image's revision, and swaps both under the table's write guard (`DhcpServer::swap`). A worker takes the table's read guard before it looks at the image, so no request is answered from a new image and an old table or the reverse. A feed that fails is read again whole after a second; the role keeps serving the rows it holds meanwhile (OPS-02).

The role stops first when the process stops, with the `dns` role: the listeners close and the workers end, then the follower and the committer, whose queued changes are failed so that no ACK leaves for them; then the leader services and the store. A change of the module set stops the process with status 12 for a restart, as for every role.

### 10.2 Configuration

The node-local keys (`docs/dhcp-contracts.md` section 9, `deploy/tenko.example.toml`):

| Key | Default | Meaning |
|---|---|---|
| `[dhcp] listen` | none | Listeners: `{ address, mode = "relay" or "direct", interface }`, or an address alone for relay mode; an IPv6 address is a DHCPv6 listener on `[dhcp.v6] port` (section 19.7). Empty: the role builds its tables and answers nothing (the health row `dhcp.role.not_serving`) |
| `[dhcp] port` | 67 | The server port |
| `[dhcp] workers` | one per CPU, at most 8 | UDP workers per listener, 0 to 64 |
| `[dhcp] offer_secs` | 10 | How long an offer holds its address in memory, 1 to 300 |
| `[dhcp] relay_port`, `client_port` | 67, 68 | Where replies to relay agents and to clients go (tests and labs use other ports) |
| `[dhcp] proxy`, `proxy_port` | none, 4011 | Proxy DHCP listeners for boot clients (WP8.4, section 16.3): unicast IPv4 addresses, each listed once, not on `port` where `listen` holds the same address |
| `[dhcp.probe] timeout_ms`, `cache_secs` | 300, 600 | The conflict probe (WP8.5) |
| `[dhcp.decline] hold_secs` | 86,400 | How long a declined address stays abandoned |
| `[dhcp.ddns] retries`, `backoff_ms` | 5, 1,000 | The DDNS worker (WP8.3) |
| `[dhcp.history] days` | the installation's setting, else the profile's | A node-local retention of the lease history, 1 to 3,650 days |
| `[dhcp.moves] short_lease_secs`, `prepare_limit_secs`, `margin_secs`, `deadline_limit_secs`, `extend_window_secs`, `extend_secs`, `verify_secs` | 120, 3,600, 60, 172,800, 15, 60, 90 | The DHCP timing of moves (section 12.5, [moves.md](moves.md) section 5.5): read by the controller's move jobs; the short lease is carried in each moving client's row, so the role needs no copy |

`tenko config check` refuses an entry that is not a unicast address, an interface on a relay listener, an address listed twice, and values outside the ranges above.

### 10.3 The listeners per platform and mode

| | Relay mode | Direct mode |
|---|---|---|
| Linux | Binds the unicast address on port 67; only relayed and unicast traffic arrives. One `SO_REUSEPORT` socket per worker | Binds `0.0.0.0:67` with `SO_BINDTODEVICE` to the interface, one socket that the workers share: Linux hands a broadcast to every socket of a `SO_REUSEPORT` group, so a socket per worker would answer each broadcast once per worker. A reply to a client without an address that did not ask for a broadcast goes to its hardware address through an `AF_PACKET` socket of the interface (`pnet_datalink`, the scanner's safe link-layer API; Ethernet, IPv4 and UDP headers framed by the role, UDP checksum zero); without `CAP_NET_RAW`, or without an interface name, it goes out as a broadcast |
| Windows | Binds the unicast address with the same bind call as direct mode, so the interface's broadcasts should arrive here too: this rests on the shared call and is not measured with a real client. One socket shared by the workers | Binds the interface's address, on which Windows delivers that interface's broadcasts; replies to a hardware address are broadcast |

The receiving address comes from the binding, not from `IP_PKTINFO`: `socket2` 0.6 has no safe way to ask for that control message, and every binding above names its interface or address, so none needs it; the configuration check refuses a wildcard listener for that reason. The reference topology (P3-Q5, E23) runs relay mode only: the gateway relays every network, the node's own included, to the node's address, so the node never answers a broadcast and a request never arrives twice (R56).

### 10.4 Capabilities and deployment

| Platform | Relay mode | Direct mode |
|---|---|---|
| systemd (`deploy/systemd/tenko.service`) | Nothing new: port 67 is covered by the unit's `CAP_NET_BIND_SERVICE` | The drop-in `deploy/systemd/dhcp-direct.conf`: `CAP_NET_RAW` (`SO_BINDTODEVICE` and the link-layer socket) and the address families `AF_NETLINK` (the interface list) and `AF_PACKET` |
| Unprivileged LXC | Works: the container's root may bind port 67 | Needs `CAP_NET_RAW` and `AF_PACKET` in the container, which an unprivileged container usually withholds; use relay mode |
| Containers | A published UDP port (`-p 67:67/udp`); the gateway relays to the host's address. The datagrams must reach the node with their source address unchanged, since relay trust and renewals are judged by it (sections 9.1 and 9.8): Docker Engine's published ports keep it, a user-space port proxy (such as Docker Desktop's) does not | `network_mode: host` or macvlan, with `CAP_NET_RAW` |
| Windows (MSI) | The firewall rule for UDP 67 is added when `TENKO_ROLES` holds `dhcp` (or `all`) | The same rule; broadcast replies |

UDP 547 (DHCPv6, section 19.7) needs nothing more in relay mode. The installer (`deploy/install.sh`) offers `controller,dhcp` and `controller,dns,dhcp`, checks that no other process holds UDP 67, and reminds that `[dhcp] listen` must be set. `deploy/README.md` has the walk-through.

### 10.5 The status route and the node commands

`GET /nodes/{id}/dhcp` is the role's report `dhcp.status`: whether it answers (`serving`: it runs and has a listener of `[dhcp] listen`), whether the store takes its lease writes (`accepting`, P3-Q14), whether a probe role runs (`probe`), the listeners with their address, port, mode, interface and workers (the table below), the scopes the image serves, the leases by binding state, the last commit's time from the hand-off to the durable commit (`last_commit_ms`) and the revision of the image. `heard` says when a request of each scope's network last reached the node (section 9.9), with the scopes the caller may read, and `unready` why the node could not answer a request now, the reason the readiness probe gives (section 10.6). The report also carries, for the health view, the refusal finding, the probe expectation, the lag behind the store and the number of images installed since the start.

| `mode` | Listener | Port | Workers |
|---|---|---|---|
| `relay` | `[dhcp] listen` in relay mode: the unicast address, relayed traffic only | `[dhcp] port` (67) | `[dhcp] workers` |
| `direct` | `[dhcp] listen` in direct mode: the interface, its broadcasts as well | `[dhcp] port` (67) | `[dhcp] workers` |
| `proxy` | `[dhcp] proxy`: a proxy DHCP listener answering PXE clients with boot information and no address (section 16.2) | `[dhcp] proxy_port` (4011) | 1 |

The leases, the release and the history go through the node-command interface (`tenko_dhcp::role::DhcpNode`): local on the one node of Phase 3, the same kinds over the command stream to a remote `dhcp` node in Phase 5. The API executes a command in place and records it as a row of `cluster.node_commands` in the state it reached, through an inline job, with the audit record in the same write.

| Kind | Route | What the role does |
|---|---|---|
| `dhcp.leases.list` | `GET /dhcp/leases`, `GET /dhcp/leases/{addr}`, `GET /nodes/{id}/dhcp/leases` | A page of the lease table in VRF and address order, by scope, address text, MAC, name or state, with each row's revision, whether it is the client's reservation and the reservation's host; audited `dhcp.lease.read` |
| `dhcp.lease.release` | `POST /dhcp/leases/{addr}/release`, `POST /nodes/{id}/dhcp/leases/{addr}/release` | An active lease becomes `released` now with a history row of kind `reclaimed`, under a version precondition, so that a commit of the role in between makes the release fail with `dhcp.lease.state` instead of being overwritten; `dhcp.lease.not_found`, `dhcp.store_refused` (503); audited `dhcp.lease.release` with the reason |
| `dhcp.history.read` | `GET /dhcp/history`, `GET /nodes/{id}/dhcp/history` | A page of `dhcp.history`, newest first, by address, MAC, scope, kind and time (both ends inclusive); audited `dhcp.lease.read` |
| `dhcp.stats` | | The engine's counters, the committer's, the queue, the offers held, the table's size |

A list shows only the leases and events of the scopes the caller may read. A server without the role answers 409 `dhcp.node.not_dhcp`. A released client keeps its address until it renews, is refused and starts again; the address is free for the allocator at once.

### 10.6 Health rows and metrics

`GET /system/status` carries the role's health rows:

| Code | When |
|---|---|
| `dhcp.role.not_serving` | The role answers no request: `[dhcp] listen` is empty, or it stopped |
| `dhcp.role.worker_ended` | A thread or task of the role ended by a fault while its listeners stay bound (`dhcp_worker_ended` below): restart the service |
| `dhcp.role.scope_unreachable` | Scopes are served, but no trusted relay agent and no listener that hears its own link reaches any of them (`dhcp_scope_unreachable` below). It is read from the configuration, for all scopes together: for one network, see section 9.9 |
| `dhcp.role.store_refused` | The store refuses the role's lease writes (P3-Q14): renewals are answered for the time they have left, new requests are dropped; cleared at the next commit |
| `dhcp.role.lagging` | The role decides on rows the store has left: the oldest change of its tables (DHCPv6 included) that it has not applied, a pending reset included, waited more than 60 s (`behind_secs`, 0 when only the fence raised the warning), or the lease fence refused one scope's leases decided on an old row of it for 5 s within the last 600 s (`scopes`, each scope by its network). A lease decided on a scope that changed after the decision is refused, and its client gets an answer from the new scope when it retries, once the role holds the scope's new row; so scopes changed since then lease nothing new. The fence covers the scope's own row; an edit of a pool or of the prefix has its own row and is not covered. Read the log for the dhcp role's lines and restart the service. The warning ends by itself, and nothing about it is stored |
| `dhcp.probe.missing` | The Hardened profile expects conflict detection (TGL-16) and no `probe` role runs in the process |
| `dhcp.relay.trust_any` | No trusted relays are set and the profile is Lab, so every sender is trusted as a relay agent (section 9.8) |
| `dhcp.limit.refused` | A limit per client or per scope refused requests since the start (up to five named: the client, the scope, the limit, what it held and how often; section 14.9) |
| `dhcp.options.left_out` | Replies had no room for every option since the start (up to five options named, the most frequent first: the scope, the code, how often, the first and the last time; section 9.5). A DHCPv4 client accepts 548 octets unless it sends option 57. Shorten or remove the option or another one at a level the scope uses. A repaired option stays in the row until the role restarts; that its last time no longer moves is the sign that it is repaired. For DHCPv4 option 43 the row says that it can stand for the values of a vendor space, and that a less specific option 43 may have gone out in their place. The node keeps 32 options, by scope and code; a full log gives up an entry an hour old, else one counted once, and the row says how many options left out it did not keep |
| `dhcp.relay.untrusted` | Relay agents that are not trusted now were refused (up to five named, with the relay address each named and whether it is a relay of the lease rows; one that becomes trusted leaves the row at once, section 9.8; `refused` counts the refusals of the senders the log holds, and `relays.unlogged` of the node's report counts those it did not keep), or, while no list is set, lease rows show networks served through a relay (section 9.8) |
| `dhcp.relay.link_refused` | Trusted relays named links they are not bound to since the start, and those requests were dropped (up to five named, with the link each named; section 9.8) |
| `dhcp.client.wrong_network` | Requests that were not relayed came from a source address outside the network they would be served on since the start, and were dropped (up to five named, with the address each named, `ciaddr` or option 50, and the network; section 9.1). The node keeps 32 such senders, apart from the refused relays, so that a flood of them grows nothing and pushes out no relay |
| `dhcp.relay.any_link` | Trusted relays may name every link (a link of `0.0.0.0/0` or `::/0`, such as an entry stored before relays had links), up to five named with the networks the lease rows show each served; under Hardened it adds that such an entry is refused when it is written (section 9.8) |

**Watching DHCP from another machine.** `GET /api/v1/health/ready?role=dhcp` answers 200 while this node could answer a DHCP request, and needs no account. Ask it each minute, and take every other result for an alarm, no answer included:

```sh
curl -sS --fail-with-body --max-time 10 --cacert ca-root.pem 'https://ddi.example.org:8443/api/v1/health/ready?role=dhcp'
```

`tenko health --role dhcp` asks the same: exit status 0, 5 when DHCP is not ready, 7 when the node cannot be reached. The 503 `sys.not_ready` names the cause in `params.reason` and nothing about the network: `dhcp_not_running` (the module is off, the role is not on this node, was stopped on the machine or is still starting), `dhcp_no_listener`, `dhcp_no_scope` (no scope with **Serve clients** on, of a family that has a listener), `dhcp_worker_ended` (a thread or task of the role ended by a fault while the listeners stay bound: restart the service), `dhcp_scope_unreachable` (scopes are served, but a new client reaches none of them: no trusted relay has a link to one, section 9.8, and no listener that hears its own link, section 10.3, has its address in one; for a relay listener on Windows this rests on what that section has not measured), `dhcp_lagging` and `dhcp_store_refused` (the rows above; the second clears at the next lease that is stored, not when the store works again, so on a quiet network it can outlast the fault), `store_read_only` (no quorum, or the controller stopped writing) and `store_disk_reserve` (the free space is below the store's margin: no new lease, although a renewal can still pass, [cluster.md](cluster.md) section 12.12); or the store's own `starting`, `shutting_down`, `store_stopped` and `store_unavailable`. `dhcp_worker_ended` and `dhcp_scope_unreachable` have a health row from the same source, `dhcp.role.worker_ended` and `dhcp.role.scope_unreachable`; `dhcp_no_scope` has none, since a scope that is off is a choice. The panic of an ended worker goes to the standard error of the service: the journal has it (`journalctl -u tenko`), or the container's log, but not the file of `[log] file`, and on Windows, where the service has no standard error, no log has it. The answer comes from the role's own state, not from a DHCP request: it does not see a full pool or a scope without one, a relay or a firewall outside Tenko that drops the requests, a trusted relay that sends from another address than the listed one (`dhcp.relay.untrusted` names it after the first refusal), one scope of several that is off or that no relay reaches, a whole address family that is out while a scope of the other can be reached, or a direct listener whose interface goes away after the bind (read from the code, not measured). Without `role` the route does not look at DHCP, and neither do the load balancer, the container and the installer that read it. A Tenko of 0.0.14 or earlier ignores `role` and always looks ready here: ask once with `role=x`, which must answer 400. `--fail-with-body` needs curl 7.76 or later and prints the 503 with its reason; `-f` in its place hides it.

The families of `docs/dhcp-contracts.md` section 8 are registered under their names (`tenko_dhcp::role::metrics`): the engine's per-worker counters summed when the registry is read (`tenko_dhcp_packets_total{family="v4",type,outcome}`, `tenko_dhcp_exchange_duration_seconds{step}`, `tenko_dhcp_naks_total`, `tenko_dhcp_declines_total`, `tenko_dhcp_dropped_total{reason}` with the lease path's own drops added), the lazy gauges computed from the table at that time (`tenko_dhcp_leases{state}`, and `tenko_dhcp_pool_utilization{scope}` as the active bindings in the pools over the pools' addresses, by the scope's network), the lease path's `tenko_dhcp_commit_duration_seconds` and `tenko_dhcp_store_refused_total`, and `tenko_dhcp_expired_total`, `tenko_dhcp_history_rows` and `tenko_dhcp_history_purged_total` of WP7.2. The conflict and DDNS families read zero until WP8.5 and WP8.3 count them.

### 10.7 Tests

- `crates/tenko-dhcp/tests/role.rs`: the role over the in-memory store and a relay listener on loopback: the image built before the listener answers, a DORA exchange committed to `dhcp.leases` before the ACK, the four commands and the report, a scope written after the start reaching the image through the feed, and a snapshot install (the store builds the role's index aside and installs it after the role missed a scope and another node's lease) swapping image and table together while a client of the old table renews and a client of the missed scope gets a lease.
- `crates/tenko/tests/acceptance_dhcp.rs`: through the binary with `--roles controller,dhcp`: a DORA exchange relayed from loopback, the report, the lease and history routes and the system status; sixty clients, more than the store's snapshot interval, and a restart after which the renewal of the first lease is acknowledged with its address, a returning client is offered its address again and the table holds every lease; a release through the API; a role without a listener in the health view.
- `crates/tenko-dhcp/tests/direct_linux.rs` (Linux, root, ignored unless `TENKO_TEST_DIRECT_VETH=1`): a veth pair, a direct listener on one end, a client frame broadcast from the other without the broadcast flag; the OFFER arrives as a link-layer unicast to the client's MAC from the listener's address to `yiaddr`, each DISCOVER is answered once, and the link sender alone reaches the other end.
- `crates/tenko-dhcp/src/server/link.rs`: the framing of the link-layer reply against a header checksum worked out by hand.

The relay listeners with a socket per worker, the role test, the acceptance test and the direct-mode test were run on Linux on the lab node VM (Ubuntu 24.04, kernel 6.8) from binaries built in WSL; WSL itself (`networkingMode=VirtioProxy`) drops the first datagram a socket sends to a port bound after it, also outside Tenko, so tests that send a request once fail there and pass on the VM.

### 10.8 Memory: the tables sized from the image

The DORA path allocates nothing (ADR 0019 point 7), so every table it writes is made before it runs. Until E32 these tables were made at their largest whatever the configuration, about 27.5 MiB resident before the first scope existed. They are now sized from the configuration image (`tenko_dhcp::sizing`): no table holds more than about one entry per address the image can lease (an offer claims its address, a client has one request in commit, a probe looks at one offered address), so each holds the pool addresses of every DHCPv4 scope plus the reservations, at least 256 (a role that starts before its first scope, or a scope of a few addresses, still takes a burst) and at most its configured size:

| Table | What a slot holds | Cap |
|---|---|---|
| The workers' pending commits | A lease change and its reply while the change commits | `ServerConfig::pending`, 4,096 |
| The committer's hand-off queue | A lease change waiting for its batch | `CommitSettings::queue`, 4,096 |
| The offer slots | An address offered and its client, for `offer_secs` | `ServerConfig::offers`, 65,536 |
| The conflict probe's pending table | A DISCOVER whose OFFER waits for a probe (section 14.2) | `[dhcp.probe] pending`, 1,024 |
| The probe cache | An address probed clean (section 14.2) | 65,536 |
| The DHCPv6 committer's queue | A DHCPv6 lease change; sized from the DHCPv6 pools, delegation pools and reservations | `CommitSettings::queue`, 4,096 |

The configured sizes are upper bounds; no setting is new. When the role installs an image that can lease more (a delta that changes the configuration, or a new image after a snapshot install), the follower grows the tables before the workers see the image: a larger table is made outside its lock and what it holds moves in under the lock, keeping each slot's index, so every ticket and parked request handed out stays valid and a worker waits at most for one table's move. The tables do not shrink while the role runs; a restart sizes them anew. A full table drops the request as `queue` (or sends the OFFER unprobed) as before, and the client retries. The DDNS queue (section 13.5) is filled after the commit, off the DORA path, so it starts with room for 1,024 requests and grows as it fills, up to its limit.

The lease table keeps a compact row per lease (section 8.3). Measured on the Windows release build (`bench/phase3-dhcp/results/2026-10-26-e32-after-memory.md`): with every role, the three home scopes and 200 leases the process idles at 87.75 MiB where it idled at 110.41 MiB, of which the `dhcp` role with its three scopes is 7.5 MiB (27.5 MiB before); the table of 100,000 leases holds 20.5 MiB where it held about 97 MiB (M30), and about 39 MiB of heap for rows with a host name, the DDNS outcome, a fingerprint and a relay. The DORA path's loopback ceiling (M26) and the rebuild of the table from the store kept their figures. The musl figures are the lab's.

`crates/tenko-dhcp/tests/sizing.rs` checks the room at start and after a larger, a smaller and an empty image, the caps and the queue's growth; `tests/sizing_alloc.rs` counts what the server's tables hold on the heap for the home scopes (below 4 MiB); `tests/lease_memory.rs` what a table of 100,000 leases holds (below 50 MiB); `tests/role.rs` follows the tables through the role as scopes arrive; `tests/lease_table.rs` checks that the compact rows give back the store's rows field for field.

## 11. The lab and the measurements

### 11.1 The lab

`deploy/compose/lab-dhcp` is the topology of E23 on one Docker host: four client networks (`servers`, `lan`, `iot`, `guest`, the /26s of `192.0.2.0/24`) behind one gateway, ISC's `dhcrelay`, which relays every network to one node, the node's own network included, and routes between them. The node listens in relay mode on its unicast address, so it never sees a broadcast; it binds port 67 without a capability because its network namespace opens the low ports to its user. The clients are ISC's `dhclient` and BusyBox's `udhcpc`; the tester runs Kea's `perfdhcp` and `relay-test.py`, a relay agent of a few lines that sends option 82 with a circuit-id and, when asked, the link selection sub-option or option 118. Everything but the node comes from Debian's packages.

`smoke.sh` sets the node up through the API (the four networks as prefixes, a pool and a scope each, options 3, 6, 15 and 42) and checks, one row each: a lease on every network from the right scope with the options of E23; `giaddr` and the circuit-id on the lease row; the link selection sub-option choosing another network's scope with option 82 echoed; perfdhcp and udhcpc; the renewal at T1 through the gateway; a reservation winning over a dynamic lease; a deny filter and its removal; a release reaching the lease row; a restart of the node keeping the leases and the clients' addresses. With `NODE=example` the engine's example server is the node and only the tester's rows run (its one scope is selected by option 118 or link selection only). The weekly CI job `dhcp-lab` runs the smoke with the binary built from `deploy/Dockerfile`. The lab's README lists the services, the addresses and the commands.

### 11.2 The measurements

`bench/phase3-dhcp` holds the procedures and the results of plan section 6. `scripts/run-loopback.sh` (WP7.3) runs the engine's example server against its own load client; `scripts/run-perfdhcp.sh` (WP7.6) runs perfdhcp against the binary (`--kind tenko`, every lease committed to the store before the ACK) or the example (`--kind example`), on loopback or from the load VM to the node VM over the link: M26 as a ladder of offered 4-way rates per worker count with the ceiling at 0.1 percent drops, M27 as a ladder of renewal rates, M28 as the 50th and 99th percentile of DISCOVER to OFFER and REQUEST to ACK at 1,000 and 5,000 per second from perfdhcp's packet timestamps, with DISCOVER to ACK from the own client beside them. Every rung runs twice against a fresh server and the better run counts; the script refuses a dynamically linked binary on Linux, records the machines, the kernel, perfdhcp's version and the sysctls, and raises the load host's UDP sysctls only for the run (`bench/phase2-dns/scripts/tune-udp.sh`). Loopback figures are upper bounds; every figure is a single-node figure; Kea's and ISC's published figures compare only with the caveats of plan section 6, which the bench README repeats. The results files are under `bench/phase3-dhcp/results/`.

The first figures on the lab VMs ([2026-10-22-m26-m28-perfdhcp.md](../bench/phase3-dhcp/results/2026-10-22-m26-m28-perfdhcp.md)): the binary, every lease committed to the store, answers perfdhcp from the load VM at about 10,000 4-way exchanges per second within 0.1 percent drops, with a p99 from REQUEST to ACK of 19 ms at 1,000 per second and about 126 ms at 5,000; the commit is nearly all of that time, and DISCOVER to OFFER stays below a millisecond. Both are clear of the fallback line of P3-Q1 (section 8.2 and [ADR 0019](adr/0019-dhcp-data-model-and-lease-path.md)). The engine without the store answers 20,000 per second to perfdhcp on the same VM and about 106,000 to its own client.

### 11.3 The fuzz targets

Beside `dhcp_v4` (the whole message, WP7.1a), two targets cover the parsers relayed traffic reaches first, with seeds under `fuzz/seeds/` and a place in the weekly fuzz smoke (E31, the DHCPv4 part):

- `dhcp4_options` feeds an options area behind a fixed header (the first octet can put 192 octets into `sname` and `file` for option 52) and checks `Message::option` and `option_data` against the instances the walk yields (one instance, a split, the RFC 3396 concatenation in walk order), then runs every typed parser on the joined value with its invariants: the lengths it counts, the sub-options and length-prefixed instances it walks to the last octet, the routes and the search list encoded again.
- `dhcp4_relay_info` feeds option 82 as a relay sends it, the first octet choosing the request around it (message type, `giaddr`, option 118, `ciaddr`): the sub-option parser walks every octet and its accessors return the first instance of their sub-option, the value reads back from the request also when split, scope selection follows the order of section 9.1 (link selection, option 118, `giaddr`, `ciaddr`, the listener), and a reply carries the value back unchanged.

## 12. Reservations, the move step and observations

WP8.1 joins the `dhcp` role to the IPAM side of plan sections 2.3 and 2.8: reservations come from intent, a move of a `reserved` host gets its DHCP step done by Tenko, and the lease table is an observation source (decision P3-Q8 as [ADR 0031](adr/0031-the-lease-table-is-the-observation-source.md) amends it, DHCP-16, IPAM-18, IPAM-19).

### 12.1 Reservations from intent

A reservation is not a row of its own. The configuration image (section 3, `tenko_dhcp::config::image`) derives it from a host of mode `reserved`: each live interface with a MAC address or a client identifier and each of its live IPv4 addresses of status `active` or `planned` inside a served scope give the reservation of that address for that client. DHCP looks at the interface that holds the address and at no other one of the host: without a MAC address or client identifier on it there is no reservation, and in a network with a scope the plan gives the warning of IPAM-18 (`ipam.host.reservation_identifier`). Changing the host, the interface or the address in IPAM is changing the reservation; the role's image follows the store a moment later (section 10), and the status route reports the revision of the image it serves.

**Reserving an address.** `POST /api/v1/addresses/{id}/reserve` writes the rows a reservation is derived from in one plan, one store batch and one audit record `ipam.address.reserve` (DHCP-01): the host becomes `reserved` (the host named by `host`, a new host named by `new_host` in the default tenant, else the host of the address's interface), the interface gets `mac` and `client_id` (the interface named by `interface`, a new one named by `new_interface`, else the address's interface on that host, else the host's only interface, else a new `eth0`; `client_id: null` removes one), and the address is bound to that interface with `status` `active` or `planned` (an active or planned address keeps its status; IPAM does not take an active address back to planned). `POST /api/v1/addresses/reserve` does the same for an address named by `ip` and `vrf`, for example from a lease, and creates it on the interface when IPAM does not hold it. Each change is pinned to the revision the route read, so a change made in between answers 412 `ipam.revision_mismatch` instead of being overwritten. The plan then checks what the image would find: the address lies in a prefix with a scope, enabled or not (404 `dhcp.scope.not_found` otherwise), the interface has a client identity (409 `dhcp.reservation.no_identity`, IPAM-18), and no other `reserved` host holds the address or presents the same identity in the scope (409 `dhcp.reservation.conflict`, IPAM-23, with `address` or `client` and `hosts`). The address may lie inside a DHCP pool (IPAM-23), and another device may have it on lease: the reservation is saved, waits and warns (see the next paragraph). A delegation pool refuses a reserved address (409 `ipam.address.in_dhcp_pool`). A refusal writes nothing; a request that finds the reservation in place answers `unchanged` and writes nothing either, with the warnings below when the device still does not get the address. The route asks the authorizer for exactly the IPAM writes it makes (`update` on an existing host, interface and address, `create` on a new one; `update` on the address when nothing changes) and no DHCP permission, takes `dry_run` and `acknowledge` like every IPAM write, and takes no `Idempotency-Key`. `tenko ipam address reserve ID_OR_ADDRESS [--vrf ID] [--host ID_OR_NAME | --new-host NAME] [--interface ID | --new-interface NAME] [--mac MAC] [--client-id HEX | --clear-client-id] [--status active|planned] [--dry-run]` calls it.

**An address that another device has on lease.** An address is *fixed* when DHCP gives it to nobody: every live address except one of a `dynamic` host, and except one of status `active` or `planned` of a `reserved` host whose interface has an identity for the address's family. IPAM refuses a plan that makes an address fixed while another device has it on lease, in every way in (an address created, changed, bound or restored, the mode of a host, the identity of an interface, a prefix, an interface or a host restored, an import, a move): 409 `ipam.address.leased` on the field `ip`, with `ip` (at most twenty, separated by commas), `more` (the count of the rest, when there is one) and `until`, the latest end of the leases. Nothing is written, and a dry run answers the same.

| Row at the address, not ended | A fixed address | A new reservation |
|---|---|---|
| none, or the lease of the same device | saved | saved |
| a lease of another device | 409 `ipam.address.leased` | saved, warning `dhcp.reservation.leased` |
| `abandoned`, DHCPv4, with the MAC address of the device that answered a probe | by that MAC address: saved, or 409 | the same device: saved; else saved, warning `ipam.address.abandoned` |
| `abandoned`, names nobody (a DECLINE, a probe without a MAC address, a takeover's hold), and every `abandoned` DHCPv6 row, which names the client that declined | saved, warning `ipam.address.abandoned` | saved, warning `ipam.address.abandoned` |

- The same device has the same MAC address, the same client identifier or, for DHCPv6, the same DUID. For a new reservation the same MAC address counts only when the reservation is keyed by it, that is, when the interface has no client identifier (DHCPv6: no DUID): otherwise DHCP keeps the address from the reserved device until the row at the address ends. A row that a takeover adopted is compared by Windows' key.
- Both warnings carry `ip` and `until` and need no acknowledgment. The web UI's reserve dialog asks before it writes when a dry run answers one of them. A DHCPv6 reservation can wait without a warning: one by MAC address over a lease of that MAC address with another DUID, and one by DUID over a lease of that DUID with another IAID.
- The reserve dialog offers a registered host that has the MAC address typed, and finds one by its name; it chooses neither by itself. For another host it fills in that host's own MAC address and client identifier: the client identifier of a lease goes with the MAC address of that lease alone. From a lease whose identity a takeover guessed (the lease list marks it) it fills in the MAC address and leaves the client identifier empty: a reservation by a guessed identifier holds for that identifier alone.
- The end of a lease is judged as DHCP judges it: a clock that jumped forward does not end it.
- Taking an address off its interface, deleting it or renaming it is never refused. A reinstated host comes back without an address that would be refused (`ipam.host.reinstate_skipped`, `cause` `leased`), and next free passes over an address that another device has on lease and over an `abandoned` one.
- A lease that DHCP decided before the plan and commits after it: when a fixed address is taken in a pool or over a lease row, when a pool loses addresses, and when an address of a scope that is on stops being a reservation, the plan writes the scope's row again with the same content. The DHCPv4 lease commit expects that row, so it fails, the client gets no answer, asks again and gets another address. The scope's `ETag` is new after such a plan. Free many reservations in one plan, not one by one: each plan refuses the leases that are under way in the scope, so a script of thousands of single writes keeps new devices waiting while it runs. While a takeover holds the scope the first two answer 409 `migrate.takeover.running`; the end of a reservation alone is saved. A reservation that gets another client leaves the row alone: DHCP gives the address to one of the two at a time. For DHCPv6 this order is still open: public issue 225.

**A second reserved address in one network.** DHCP gives a client one reserved address in a network. When a host has several there for one identity, DHCP gives the first by interface and address id, not by the time they were saved, and never the others. A plan that makes such a reservation is saved with the warning `dhcp.reservation.duplicate` for each address that is never given (`ip`), with the one the device gets (`gets`) and the `host`; the reserve dialog asks before it writes, and the list of reservations on the host page says which address the device gets, once the scope is on. Remove the address that the device should not have: the device gets the other one at its next renewal, or when its lease ends in a scope that is not authoritative. A move gives no such warning for the new address that it writes beside the old one, since they lie in different networks; it does when the device has a reserved address in the target network already.

**An address that another host has.** Reserving an address that stands on an interface of another live host, of any mode but `reserved`, takes it from that host. The plan is saved with the warning `dhcp.reservation.other_host`, with `ip` and the name of that `host`. If the address is set on the device itself, change it there too: until then two devices can have the same address. If the device has it on a lease, and the reservation is for another device, the plan has the warning `dhcp.reservation.leased` too, and the next paragraph says what happens. The warning needs no acknowledgment, and the reserve dialog asks before it writes. The request needs the right to change that host too, so an account without it gets 403 `auth.out_of_scope`, which does not name the host. No other write gives the warning, neither a change of the address itself nor an import.

**A yes holds for what was seen.** Who looks at a dry run first and writes afterwards can say in `expect` what was there. The write is then refused when it is there no longer.

- `address`: the address, when IPAM held it; `null`: it did not. Send it also when the path names the address by its identifier: the row keeps its identifier and its interface when it gets another address.
- `interface`: the interface that the address was on, by its identifier; `null`: none.
- `leased_to`: the client that had the address on lease, by `GET /dhcp/leases/{addr}`: the `client_id` of its `client`, else the `chaddr`; for DHCPv6 its `duid`. Empty (`""`): the address is `abandoned`, a device answered there or declined it, and no client has it. `null`: no lease of state `active` or `abandoned`.

A member that is left out is not compared, and without `expect` nothing is. An account that may not read leases leaves out `leased_to`. The read also answers 404 for a lease in a network that the account may not read. A `null` from it is then refused each time, so leave `leased_to` out there too. The dry run compares too. The answer to a difference is 409 `ipam.plan.stale`. A request without `expect` gets it too when the host that has the address became `reserved` meanwhile. It says whether the address or its lease changed and names no host and no client, and nothing is written. A renewal by the same client is no change. The address and its lease are preconditions of the write, so a change right before the commit makes Tenko plan, and compare, again. The audit record carries what was sent as `expect` in its context. The reserve dialog sends what it showed; on the 409 its box shows the plan as it is now, and what was typed stays. A save without a box is tried once more, and asks only when there is something to ask.

A reservation waits while the other device has the address. That device cannot renew it (a NAK in an authoritative scope, no answer otherwise; for DHCPv6 another address, and lifetime 0 on this one), and the reserved device keeps or gets another address meanwhile. It moves at its next renewal after the other lease has ended: for DHCPv4 when the other device gets another address in the same scope with the same client identity, else at the lease's own end. In a scope that is not authoritative it moves when its own lease ends.

A release (`tenko dhcp lease release`) ends the lease in Tenko, not in the device, which can go on using the address until the end it was promised. Tenko does not see a device whose address was typed by hand and that nobody registered, nor a lease of a Windows server that Tenko has not adopted.

**Imported reservations.** A reservation that the prepare of a Windows takeover imports keeps Windows' key S: the client identifier without its type octet, else the hardware address, as Windows stores it (WP14.2). The prepare writes it as a `reserved` host whose one interface holds S as `windows_key` and no MAC address or client identifier, and the image serves that row to every form of request that carries S: option 61 of any type octet followed by S, or no option 61 and a `chaddr` of S, the same rule Windows applied ([CONFORMANCE.md](CONFORMANCE.md), RFC 2131 row). A key of seven octets that starts with `01` is S itself, never a type octet and a MAC address. A person's existing reserved row whose MAC address is S, or whose client identifier is a type octet and S, is that client's reservation: the prepare keeps it as it is and writes no second row. Where S has six octets, a person's row by client identifier is served only to requests that carry that identifier, never to a request without option 61 from the hardware address S, which Windows served: its diff row asks the person to key the interface by MAC address S instead ([MIGRATION.md](MIGRATION.md)). The rows of the two pre-releases before this one (the run's own row with S as its MAC address, or as a client identifier without a type octet) are converted in place at the next prepare of their scope, with the same host and interface (a scope already switched on is not prepared again, and its rows keep the earlier form until a person re-keys them: a row of the client identifier S without its type octet matches only a client whose option 61 is exactly S); a row a person changed (its host, its interface or its address) is never converted, and one whose client identifier is S, which no client presents, is then a decision of the operator: the prepare and the takeover's first step refuse the scope until it is settled. The key needs data format 11: below it the prepare of a scope with reservations is refused before it writes anything (400 `ipam.validation`, field `windows_key`).

### 12.2 The move step

A move (see [moves.md](moves.md)) writes the new address as `planned` on the interface in its first step and keeps the old one until its cleanup, so during the move the interface holds both addresses and both scopes hold a reservation, as IPAM-19 asks.

| Situation | Step `ipam.move.dhcp` | Preview kind |
|---|---|---|
| `reserved` host, the target prefix has an enabled Tenko scope (IPv4), the interface has a MAC address or client identifier | Automatic: waits until the role's image is at the revision of the new address, then done; at most 60 seconds, else 503 `ipam.move.dhcp_not_served` and the job rolls back | `dhcp.reservation` |
| `reserved` host otherwise | A task for a person, as in Phase 1 | `dhcp.manual` |
| Other modes | No DHCP step | |

The step reaches the role through `tenko_ipam::moves::dhcp::DhcpRolePort` (the role's report `dhcp.status` and the node command `dhcp.lease.release`), which `tenko serve` fills once the role runs. A server without the role in its process has nothing to wait for: the step records that the reservation is intent (`image_revision` empty in its output). The step's output (`MoveDhcpOutput`) keeps the revision of the new address and the image revision that held it.

- **Rollback.** The intent step's compensation removes the new address, and with it the new reservation; the DHCP step's compensation releases a lease the device already took at the new address. The old address and its reservation were never touched, so a canceled move leaves both scopes as they were.
- **Cleanup.** The cleanup removes the old address, which removes the old reservation, and releases the old lease when the moved interface's MAC address still holds it bound, through `dhcp.lease.release` with its version precondition (history kind `reclaimed`). A release that fails is logged and left to the lease's expiry; the cleanup never rolls a confirmed move back. Its output records `released_old_lease`.
- **Timeout.** The migration deadline comes from the client's own lease when Tenko serves its old network, and from the target pools' default lease time otherwise ([moves.md](moves.md) section 5.2). With a Tenko scope a pool's lease time is the longest default time a pool's client gets: the pool's settings, else the range's `lease_secs`, else the scope's lease times, else the server's (one day by default); a scope without a pool counts its own.

### 12.3 Leases as observations

The lease tables are the observation source `dhcp:<node>` ([ADR 0031](adr/0031-the-lease-table-is-the-observation-source.md)): the `dhcp` role writes no IPAM fact rows. It wrote four facts and their index rows with every lease change from WP8.1 up to version 0.0.9, a copy of what the lease row holds. `tenko_ipam::observe::dhcp::LeaseFacts` is a view that presents each row of `dhcp.leases` and `dhcp.leases6` as the facts it stands for and builds them when they are read. The reconciler, the move step, the reconciliation view, the findings, the observation API and the topology read them through it, joined with the stored facts of the other sources ([reconciliation.md](reconciliation.md) section 2.1). A lease change writes no fact: a renewal moves the row's times, and the facts follow.

| Fact | Subject | When |
|---|---|---|
| `Observed::Address` with the address and the client's MAC address | `address:<vrf>/<ip>` | The lease binds |
| `Observed::Name` with the FQDN of option 81, else the host name of option 12 | `name:<ip>` | The lease binds and the client sent a name |
| `Observed::Address` with the MAC address that answered the conflict probe (an ARP answer), else none (ICMP, a DECLINE) | `address:<vrf>/<ip>` | The row is `abandoned` (a conflict of WP8.5), until its hold ends |

`Observed::Os` and `Observed::Vendor` from the fingerprint and option 60 are section 15.3. A fact's `last_seen` is the lease's client transaction time, its `first_seen` the grant time (`granted`, the time the current binding was first granted; a row without it reads as granted at its client transaction time) and its revision the lease row's. A fact is current while the binding holds (an `active` row before its end), so a binding that runs out takes its facts with it and nothing is written. A released, expired or reset row stands for facts that expired at its client transaction time or its end, whichever came first; an `abandoned` row stands for the conflict's address fact until its hold ends; a `free` or `backup` row stands for none. A row whose facts ended longer ago than the observation retention (`ObserveConfig::retention`, 30 days by default) is not presented by the view at all, so ghost addresses and "seen since" age out as they did with stored facts; the reconciler hands the setting in force to the view (`LeaseFacts::set_retention`) before every run and purge, the build at start applies the same cut, and a DHCPv4 lease row is never deleted (section 8.4). An ended DHCPv6 row is deleted once the DDNS worker has taken in any names it holds (section 19.5) and its entry leaves the view at once, so IPAM stops showing such an address as seen recently when its lease ends, not 30 days later; for an address of intent the last sighting (`ipam.obs.last_seen`) stays, and since the reconciler writes it at most once per refresh interval (15 minutes), such an address is proposed as orphaned at most one interval sooner than before. The operator's release (`dhcp.lease.release`) writes the row and has no fact to write.

The rules of `observe::ingest` became the rules of the view: the lease row is the fact. A sighting counts once per refresh interval (15 minutes) between the grant and the last transaction, so a binding counts one sighting plus one per interval in between. The observation id is a hash of the source, the subject, the grant time and the attributes: another client on the address, or a new grant, starts the fact again. Two rows of one node that give the same subject (the name of one address in two VRFs) give one fact, the current one, else the most recently seen. `observe::ingest` refuses observations of a `dhcp:*` source (counted as skipped) and never expires the facts of one.

The view keeps one compact entry per lease row in memory and builds the facts on read: 185 octets inline per row (152 of entry and 33 of key), about 220 with the map's spare buckets, and about 300 with the host name, the vendor class and the OS guess on the heap for an office client, so about 30 MB at 100,000 leases and about 300 MB at 1,000,000. It runs in the IPAM service of every node that runs the IPAM module (the controller role), leader or not, with or without the `dhcp` role, since the reconciler's leader, the API, the findings and the topology on every controller read it; a node with the `dhcp` role alone has none, and the role keeps no index of facts. The bound of M30 is for the role's lease table on the `dhcp` node and is not touched. It is built from the lease tables when the server starts and follows the store's change stream (`Store::watch`, the stream the API's event stream reads) off the store's apply path; when the stream ends with `Lagged` or `Compacted` (a follower that fell behind, a snapshot install) it is built again from the tables. A reader with a read view waits for the view to reach the revision of its read view (`caught_up`, at most one second), so it sees the leases of its own read view. A reader whose wait times out reads the view as it is, a little behind its read view: the request never fails, and the wait is logged at debug with the lag in revisions. A reader without a follower builds the view from its own view. It covers the rows of every node, since the source of a fact is the row's node. The OS guess comes from the fingerprint rule table, which the server hands the view at start (`tenko_dhcp::fingerprint::classify_leases`, through `LeaseClassifier`).

Fact rows of a `dhcp:*` source that earlier versions wrote are not read (the stored-facts source skips them) and are not removed at start, which would be a write of up to four rows and their index rows per lease on the data path: the retention (30 days since their last sighting) removes them. After the view has taken a lease change in, it wakes the reconciler (`LeaseFacts::changes`): a light run, batched as before, that confirms a move waiting at its observation step when a current lease fact comes from the moved interface's MAC address at any address of the target network ([reconciliation.md](reconciliation.md) section 7).

### 12.4 Tests

- `crates/tenko-ipam/src/observe/dhcp/tests.rs`: the facts of an active lease, a renewal that keeps the grant time and counts a sighting per refresh interval, a row without a grant time, a conflict that names the answering MAC address, released and expired rows whose facts are not current, the view built from the rows that exist and rebuilt after a compacted or lagging stream, and the follower that follows a lease change and a deleted row.
- `crates/tenko-ipam/tests/move_dhcp.rs`: the preview kind and the timeout from the scope, the step that waits for the image (and the rollback when the image stays behind), the cleanup that releases the device's old lease and no other, the compensation that releases a new lease, and the lease of a dynamic device in the target's pool that confirms its move.
- `crates/tenko/tests/acceptance_move.rs`, E25: the five-device lab through the binary with the role in relay mode on loopback.
- `crates/tenko-ipam/tests/move_lease.rs` (section 12.5): the preview's two times and how they were chosen, the job that marks the client, waits for its short lease, changes the network and is verified by the new lease, the rollback that removes the marker before it undoes the network change, the deadline from the client's lease with its verification window and its single extension, and the stale marker.

### 12.5 Moving clients and the short lease

Before a move changes a client's network, the job marks the client as moving (ADR 0027, [moves.md](moves.md) sections 4 and 5): its first step writes a row of `dhcp.moving` (`MovingClient`, keyed by the job) with the client's MAC address, its old lease (VRF and address; none for "move now"), the short lease's time, the target scope and the job's deadline (`until`). The table belongs to the `dhcp` node role (`NODE_TABLES`); the feed carries it and the configuration image serves it (`tenko_dhcp::moving`). The lease rows and their format are unchanged.

- **The short lease.** A REQUEST of the client for the address of its old lease, and the OFFER before it, is granted at most the row's short lease (`[dhcp.moves] short_lease_secs`, 120 by default), with T1 and T2 derived from it as for any grant (half and seven eighths, or the configured T1 and T2 scaled to it). The client's next renewal on its old network therefore gets two minutes, and after the network change the client rebinds through the new network's relay within them, gets its NAK there (the address is not on that network) and DISCOVERs.
- **The activity.** Every message of a moving client's MAC address is noted with its time, and apart when its scope is the move's target: two relaxed atomic stores on the image's row. The move job reads them through the role (`DhcpRolePort::activity`) to extend its deadline once when the client is in the middle of an exchange and to start its verification window when the client reconnects on the target scope. A new image takes the activity of the rows it keeps from the image it replaces.
- **Only while the job is active.** The engine ignores a row past its `until`. The job removes its row when it confirms the move and first thing in its rollback; the leader service `dhcp.expiry` removes rows whose job is gone or ended and rows past their `until` in every round.
- **Cost.** Without moves the engine checks one empty list per message; with moves, a binary search over the clients moving at the moment. Nothing allocates (`tests/alloc.rs`, section `moving_section`); the M26 loopback ceiling with the queue store and four workers did not move (`bench/phase3-dhcp/results/2026-10-26-moves-short-lease.md`).
- **Tests.** `crates/tenko-dhcp/tests/engine_moves.rs`: a marked renewal gets the short lease with its own T1 and T2, an unmarked one, another client's and an ended marker do not, the rebinding through the new network's relay is NAKed to that relay and noted as the reconnection, and why no NAK at T1 reaches a moved client; `tests/engine.rs` has the NAK row (`ciaddr` of scope A, `giaddr` of scope B); `tests/lease_services.rs` the expiry's removal of stale rows; `src/moving.rs` the image's rows and the activity across images.

## 13. DDNS

Tenko DHCP writes the names of its clients into the zones Tenko serves (DHCP-13, ADR 0020, plan section 2.9). The update is a change set through the zone service with the RRset origin `dhcp`; no RFC 2136 message and no TSIG key are involved, and TGL-09 (dynamic updates from external clients) does not govern it. Updates to Windows DNS or another server are Phase 4 (CONN-13, DNS-28). This section is for operators who turn DDNS on and for reviewers of `tenko_dhcp::ddns`.

### 13.1 Turning it on

DDNS needs the DNS module next to the DHCP module. Per scope, the DDNS settings (`ddns` of the scope, defaulting to the server's `dhcp.settings.ddns`); a policy can set its own for the clients it matches (section 16), and those win:

| Field | Default | Meaning |
|---|---|---|
| `enabled` | off | Whether the server writes names for the scope's clients |
| `forward_zone` | none | The zone the names go under; none: the zone whose apex is the scope's domain name (option 15), if Tenko serves it as a primary zone |
| `reverse` | on | Whether PTR records are written, where Tenko answers the address's reverse name: the plain name in a primary zone, or the RFC 2317 zone its CNAME names (the rule IPAM uses, [dns.md](dns.md)); a delegation, DNAME or other CNAME in the way gives the reason on the lease, as does a forward or stub zone that answers the reverse name when no RFC 2317 zone takes the address. With two RFC 2317 zones and nothing to choose, the PTR the lease holds in one of them, to its current name, stays. The worker does not watch record sets: a change of a CNAME, NS or DNAME moves a lease's PTR at the lease's next pass; a change of IPAM's prefixes, VRFs or tenants that freezes or unfreezes an RFC 2317 zone plans every lease again at once. Every lease is planned each time the worker starts (also after an upgrade) |
| `ttl` | none | The TTL of the records; none: a third of the lease time |
| `conflict` | `protect` | `protect`: a name that belongs to another client is refused (RFC 4703); `replace`: the last client wins. Hardened always protects, and refuses `replace` at the write |
| `client_may_update_a` | off | A client that asks to write its A record itself (option 81 with S clear, or N set) does so; the server writes the PTR only |
| `legacy_clients` | on | Clients without option 81 get their option 12 host name ("update for legacy clients") |
| `refuse_foreign` | off | A name outside the forward zone is refused instead of cut to its first label under the zone |

Each zone decides whether it takes DHCP updates: the zone's update policy has `dhcp` (true, false, or unset to follow the security profile, P3-Q6).

| Profile | A zone with `dhcp` unset | Name protection |
|---|---|---|
| Home | takes DHCP updates | per scope |
| Standard | does not; set `dhcp: true` on the zone | per scope |
| Hardened | does not; set `dhcp: true` on the zone | always: the configuration service refuses `replace` in a scope's, a policy's or the server's DDNS settings (`dhcp.ddns.invalid`, field `ddns.conflict` or `action.ddns.conflict`), and the worker treats a `replace` stored before the profile changed as `protect` |
| Lab | takes DHCP updates | per scope |

The rule applies to the forward zone and to the reverse zone alike. A refused zone shows on the lease as the reason and in `tenko_dhcp_ddns_total{outcome="refused"}`.

### 13.2 Names

The name of a lease, in this order:

1. The name of option 81 (RFC 4702), lowercase. A single label goes under the forward zone (`laptop` becomes `laptop.lan.example.test`); a name below the zone stays as it is; a name outside the zone (or the apex itself) is cut to its first label under the zone, or refused with `refuse_foreign`. A name below the apex that lies in a child zone Tenko serves (of any kind: Tenko answers the names of a secondary, forward or stub child from that child, so they are the child's as a primary child's are) (a PTR that such a child of the reverse zone answers is not written either, and `last_error` names the child), or below a delegation of the forward zone (an NS set between the name and the apex), is outside the forward zone as well and follows the same rule (`lies in the zone <zone>`, `lies below the delegation <name>` when refused): a name is written into the zone that holds it, and the forward zone never holds a child zone's name.
2. Without option 81, the host name of option 12, when `legacy_clients` is on; a host name with dots counts by its first label.
3. Otherwise no name.

Every label keeps to the host-name rules (letters, digits and hyphens, 1 to 63 octets, no hyphen at either end); a name with another label (an underscore, say) is refused rather than rewritten. A name whose first label the forward zone protects, in any case (`wpad.branch.<zone>` too), is refused (`is a protected name that no client may claim`), as a dynamic update refuses it to anyone not privileged: the built-in service names (`wpad`, `isatap`, `autodiscover` and the others) and the zone's `protected_labels` ([dns.md](dns.md) section 13.2). The lease is granted without a name.

### 13.3 What is written

For a lease with a name, as soon as its commit is durable:

| Record | Where | Data |
|---|---|---|
| A | the forward name | the lease's address |
| DHCID | the forward name | RFC 4701: identifier type, digest type 1 (SHA-256), and the SHA-256 of the client's identifier followed by the name in wire form; the identifier is `htype` and `chaddr` (type 0), option 61 (type 1), or the DUID of an RFC 4361 option 61 (type 2) |
| PTR | the reverse name of the address | the forward name |

The A and DHCID sets are one change set in the forward zone; the PTR is a change set of the reverse zone, written once the forward name is. A forward name that is refused gets no PTR. Where the client writes its A record itself (`client_may_update_a`), only the PTR is written. The lease row keeps the option 81 flags the client sent (`fqdn_flags`) for this decision.

The DDNS settings a lease is written by are those its reply's option 81 used: the first matching policy's that sets them (WP8.4's matcher at the REQUEST), else the scope's. The engine records the policy's settings on the lease row at the commit (`ddns_policy`; absent when the scope's apply, and kept on a release or an expiry for the same client), and the worker takes them from the row, so a policy that turns DDNS off for a vendor class keeps its clients out of the zones while the scope has it on, and one that turns it on writes names where the scope has it off. A policy edited later applies from the client's next REQUEST.

Names live as long as their lease. A disabled scope is not served, but the worker still plans its leases: by the row's policy, else by the scope's current stored DDNS settings and its domain option (15, or 24 for DHCPv6, merged over the server's and the shared network's levels as for a served scope). It plans them keep only: a lease keeps each name those settings still want until the lease ends, loses a name they no longer want (a changed forward zone or name rule; DDNS turned off on the scope for the leases that take the scope's settings), and is never given a name, a PTR or a moved name, also when its row carries a policy's settings or its address held an earlier client's names. A policy that turns DDNS on keeps its leases' names as on a served scope; since its settings are recorded on the row at the commit and a disabled scope answers no REQUEST, a later edit of the policy does not reach them, and the way out for those names is the lease's end (its expiry, or the operator's release of that one lease) or deleting the scope. Enabling the scope writes the missing names. A deleted scope's leases lose their names, whatever their policy.

The reply's option 81 says what the server does (RFC 4702 section 4): S when the server writes the A record (and O when that overrides the client's wish), none of S, O and N when the client writes it, N when DDNS is off for the scope. The reply leaves before the update runs, so a name refused later shows on the lease, not in the reply.

### 13.4 Who may replace what

A name is one owner's whatever the types and the address family of its records (RFC 4703 section 5, ADR 0020 point 2): a name that holds any record of another origin is refused to a client whose DHCID does not stand there. The rows apply to every RRset at the name, the DHCID aside:

| What is at the name | A (or AAAA) and DHCID | PTR |
|---|---|---|
| nothing | written | written |
| `dhcp`, the client's DHCID | replaced | replaced |
| `dhcp`, another client's DHCID, or `dhcp` records without one, of any type | refused (`protect`), taken over with the other client's records of both families (`replace`) | replaced: the PTR belongs to the address |
| `ipam`, of any type | taken over only where the zone's `may_replace_ipam` allows it, else refused | the same |
| `manual`, `dynamic`, `transfer`, `dnssec`, `ad`, of any type | refused (`holds <type> records of the origin <origin>`) | refused |
| a CNAME | refused | refused |
| a name IPAM gives one of its addresses, at any address | refused unless the zone's `may_replace_ipam` allows it (`IPAM manages <name>`) | the same |

So a manual A refuses the AAAA of a DHCPv6 client, a manual MX or TXT refuses an A, and a host IPAM names with only an IPv4 address keeps its name against a DHCPv6 client. A client whose DHCID stands at the name keeps updating its own records beside data an operator added later, and never touches that data. The zone service checks the rule once more at the write (`crates/tenko-dns/src/zone/records.rs`): a `dhcp` change adds nothing at a name that holds data of another origin unless a `dhcp` DHCID already stands there, or the data is `ipam` in a zone that lets dynamic writers replace it.

An address that IPAM names (an IPAM address object with a DNS name, such as a `reserved` host's) gets no DDNS at all: the DNS actuator writes its records with the origin `ipam`.

On release (a DHCPRELEASE or an operator's release), on expiry, and when a lease's name or client changes, the names the lease wrote are removed: the lease's A record (and the DHCID with the last address of the set) only while the DHCID at the name is still the client's, and a `dhcp` PTR that points at the lease's name. The removal looks for the client's DHCID in the zone that holds the name first, then in the zones above it, so a name an earlier version wrote into a parent zone is removed from there. Another client's records and records of another origin are never touched. A client refused by name protection gets the name on its next renewal after the holder's names are gone.

### 13.5 The worker

The DDNS worker is the leader service `dhcp.ddns`, registered by the `dhcp` role (one per cluster; on one controller it runs at once). It follows `dhcp.leases` by a store watch, so every committed change reaches it after the commit and the DORA path is not involved: a client is never kept waiting for DNS, and a name appears a moment after the ACK. Each changed row puts its address in the worker's queue of waiting leases, once however often it changes, so the queue is bounded by the lease rows (`tenko_dhcp_ddns_queue` counts the waiting leases, `tenko_dhcp_ddns_oldest_seconds` how long the oldest has waited, a failed lease waiting for its retry included). The worker takes the leases in batches, reads the rows of at most 10,000 of them a batch, and writes one change set per zone, forward zones first.

A batch starts when its first change has waited 100 ms for others to join, but never sooner than 5 s after the end of the last batch that proposed a change set, on a monotonic clock. So a zone gets at most one change set, and one `dns.record.change` audit record, in any 5 s: at most 12 a minute, however fast clients come and go and however long a batch takes, and a lone client after 5 s of quiet gets its name 100 ms plus the batch after its ACK. Each set goes to the zone's journal and, per secondary, to one NOTIFY, one IXFR and one `dns.zone.transfer_out` record, so with a forward zone, two reverse zones and two secondaries a flood writes at most 108 records a minute on the node, for as long as it runs. A restart may write one set before the 5 s apply again. A batch takes the waiting leases in the order they changed and stops before the first lease whose changes would take a zone's set past the zone service's limit of 10,000 changes; that lease and the ones after it wait at the front for the next batch, so a real client behind a backlog of N leases gets its name within about ⌈4N / 10,000⌉ + 1 batches. A lease is written whole or waits whole, with one exception: a set the store finds too large is halved by its leases, its first half is written and the other leases wait at the front, while their parts in the zones already written stay written and recorded. Until the next batch completes such a lease, it may have a forward name without its PTR, or its old name removed before the new one is written; a new holder's name is never removed by it, because a removal and the claim it frees are in the same zone's set and the halving keeps the first part of that set.

The zone service checks each lease's part of a set (its name rules, the origin and the zone switch) on the view the set is written against, leaves out the parts it refuses and writes the rest, so a lease cannot hold up the others and a client cannot make the worker write lease by lease; a forward name refused inside the write takes its PTR along, as the reverse zones are written after the forward ones. Only a zone write the store could not take at all (no quorum, a timeout, the store shutting down or stopped, a storage failure) is retried inside the batch, with a doubling pause (`[dhcp.ddns] retries`, default 5, and `backoff_ms`, default 1,000, so up to about 31 s); a refused write commits nothing, so the retries write no second set, and the 5 s count from the end of the batch. After the last retry the leases of that write fail and are tried again after 30 s, and the zones the batch has not written yet fail with them at once, so a store outage costs one zone's retries a batch. Any other failure fails that zone's leases at once, without a retry in the batch, and leaves the other zones to their own tries: a zone write still losing to other writers after the zone service planned it again (16 times), a write refused because the store's disk is short (`sys.store.disk_reserve`; the journals it would have appended to are trimmed), and a write the store refuses for its data; those leases are tried again after 30 s. A failed lease is tried again after 30 s; a refused one on its next change. A change of the DHCP configuration or of a zone makes the worker read every lease again, so turning DDNS on or allowing a zone takes effect for the leases already held.

What the worker wrote is recorded per address in the table `dhcp.ddns_names`, in the same store batch as the names of each zone set, so a name and its record commit together or not at all: a write that times out and commits later, a restart, a change of leader and a set halved for its size leave no name off the record. Each set is fenced to the worker's term of office: a controller that has lost it writes no set, and its worker ends the batch and stops. The worker keeps nothing in memory and plans each lease from its record. Every name there that the lease no longer wants (another name, another client at the address, a release or expiry, DDNS turned off, the zone's DHCP updates withdrawn) is removed one RRset at a time, each by its exact data: the lease's address from a `dhcp` A or AAAA record at the name, unless another client's `dhcp` DHCID holds the name; the client's DHCID once no `dhcp` address record of either family keeps an address that this batch does not remove (so a dual-stack client whose two leases end together leaves no DHCID); a `dhcp` PTR only while it points at the recorded name, since two VRFs with overlapping addresses share a PTR's name. An entry leaves the record only with its own name and DHCID, or its own PTR and target, so a new client that took the same name keeps its entry, and a written name replaces only the same entry. Where an earlier lease of the same batch claims or removes the name, the entry waits for the next batch, which plans it on what that lease's set left. A removal the zone refuses met data of another origin, which is no longer the lease's, so where an operator, IPAM or a dynamic update took over a name's A record or its DHCID, the lease's other record is still removed; an entry whose data is all gone leaves the record without a change set. A PTR is written once its forward name is: a PTR whose forward name waits or failed waits with it. While a client has two names waiting for their removal (in a zone held by a flood of dynamic updates, for as long as the flood lasts), a new name of its own waits for one of them to go, and its PTR with it; so does any new name while the record holds four, so the next client at the address gets its name while the last one left at most three. A write that committed late and names taken in from an earlier version add one each without the check, so a record holds at most six.

A record reads through to the names an earlier version left on the lease row (`ddns`, with its `last_error` and `updated`), and takes them in the first time the worker handles the address, also for a lease that does not change; the lease row keeps them across a new client at the address until then. A record goes once it holds no name and its lease row is gone, or it holds no error and the lease row names nothing, and a DHCPv6 lease row with such names is deleted only once the record has taken them in. Not removed: names an earlier version wrote and recorded on no row, and a PTR it wrote that points elsewhere than the name recorded with it. During a rolling upgrade a member of an earlier version that leads the worker does not read `dhcp.ddns_names`, so it removes no name only the table records; a member of this version removes them once it leads again. After a downgrade they stay in DNS until the next upgrade, or until an operator removes the `dhcp` records. Not covered: two VRFs with overlapping addresses where an earlier version recorded a PTR without its forward name (its removal takes any `dhcp` PTR at that name), and a forward zone that changes under a name the record holds, for example a child zone created for it: the rule above cuts or refuses the name, and the old name is removed, only when the lease row is next written (a renewal, a new name, the release or the expiry). After a new client takes an address, `ddns` of its lease can show the last client's names until the worker has removed them. `ddns` in `GET /dhcp/leases/{addr}` shows the record: `forward` and `dhcid` (the forward name written last), `reverse`, `last_error` (the refusal, the failure, or why there is no name, in English) and `updated` (when the worker last changed the record); the Kea export's lease files read it too. `tenko_dhcp_ddns_total{outcome}` counts `written`, `removed`, `refused`, `failed` and `skipped` (no name to write: IPAM names the address, the scope names no zone). Each change set is audited by the zone service (`dns.record.change`, principal `system:dhcp`) and journalled, so IXFR to secondaries carries it; a signed zone is signed again by the signer's incremental pass. A change set writes no job: a client can take lease after lease under new MAC addresses, and a job per change set would grow without bound, while what it would show is already on the record (one per address, with the last refusal or failure), in the counter and in the audit record. The jobs page therefore lists no name updates; the `dns.edit` jobs of `system:dhcp` that earlier versions wrote stay there as finished jobs.

### 13.6 Tests and measurements

- `crates/tenko-dhcp/src/ddns/`: the RFC 4701 examples of section 3.6 for the three identifier types, the name rules, the reply flags, and the planner's rules: records of another origin of any type and either family, the holder's own updates, `replace` across the families, the names of child zones and delegations, and the removal from the zone that holds the name.
- `crates/tenko-dhcp/tests/ddns.rs`: the worker over the in-memory store and the job engine: no job row and no job audit record after four rounds of new clients at every address of a pool, each change set audited at the time it was written (an operator's edit through the same zone service, and a name update on behalf of a user or by another component, still is a job), a stale name update planned again, an update the store refuses on the lease and in the counter, names on commit, name protection, removal on release and expiry, the zone switch under Standard, IPAM's names, a manual record, a manual MX or TXT at the name, `replace` and the client that writes its own A record, Hardened's forced protection, a policy's DDNS settings winning over the scope's both ways, and a name below a child zone or a delegation. The budget: a refused lease leaving its window one set per zone round after round, a set too large for the store or for `max_changes` written in part with the rest waiting whole, a lease that does not fit waiting whole, a forward name refused inside the write taking its PTR also when the batch opens with a release in the reverse zone, a real client behind a backlog with no batch reading more lease rows than the zone service takes changes, a store refusing every set (one zone's retries a batch, the oldest-wait gauge counting the lease while it waits for its retry and 0 once it is written), a restart, the 5 s counted from the end of a slow batch, and a name update below the disk margin of a Raft store failing once a batch and written once there is room. `tests/ddns6.rs` adds the DHCPv6 side: a manual A refusing a DHCPv6 claim, a manual AAAA refusing a DHCPv4 claim, an IPAM host with only an IPv4 address keeping its name, the holder updating its name beside an operator's record, and a steady flow of DHCPv4 and DHCPv6 leases writing one set a spacing to each zone, then a lone lease after a quiet spacing in one set of its own. `tests/classes.rs` checks that the engine records the policy's settings on the lease row; the configuration service's tests (`src/config/tests.rs`) the refusal of `replace` under Hardened. The zone service's own check is in `crates/tenko-dns/src/zone/tests.rs`.
- `crates/tenko/tests/acceptance_dhcp_ddns.rs` (E26 through the binary): a client with option 81 and a legacy client get their A, DHCID and PTR records served by the DNS role on ACK, a second client claiming the first one's name is refused, and the records go on DHCPRELEASE and on expiry. The lab rows of E26 (dhclient, Playwright) wait for WP7.6's lab.
- M31 (the DDNS rate end to end): `bench/phase3-dhcp/scripts/run-m31-ddns.sh` with the load client `crates/tenko-dhcp/examples/ddns_load.rs`; results in `bench/phase3-dhcp/results/`.

## 14. Conflict detection and DECLINE

Before the role offers an address that no client has had from it, it asks whether a host already uses the address, and it holds back an address a client declines (DHCP-06, TGL-16, plan section 2.7, decision P3-Q7). The code is `tenko_dhcp::conflict`; the probe contract is `tenko_dhcp::probe::ConflictProbe` (`docs/dhcp-contracts.md` section 3).

### 14.1 When an offer is probed

Only a DISCOVER's OFFER is ever probed, and only when its address has no lease history for this client and no probe found it clean within the probe cache's time. The worker that built the OFFER looks at the lease table and the cache (`conflict::rules::candidate`) and sends the OFFER at once when:

- the table holds a row of this client for the address, in any state: its own binding, an address it had and that expired or was released, its reservation once it uses it;
- the client's lease in the scope (its index entry, section 8.1), or in a sibling of the scope's shared network, is the address (its previous address);
- a probe found the address clean within `[dhcp.probe] cache_secs` (600 seconds).

A renewal or rebind is a REQUEST and is never probed; neither is an INIT-REBOOT or the REQUEST that follows an OFFER. A reservation its owner has not used yet is probed, and offered even when a host answers (no other address is the client's); the answer is counted and logged, and IPAM-23 reports the squatter.

### 14.2 The pending table and the cap

A DISCOVER whose OFFER waits for a probe waits in the pending table, not in a worker: the worker copies the request, the OFFER it built and where the OFFER goes into a free slot and goes on with the next datagram. The table has a slot per address the image can offer, at least 256 and at most `[dhcp.probe] pending` (1,024), made at start and grown with a new image (section 10.8), with its free list and its queue reserved, so parking allocates nothing (`tests/alloc.rs` measures it). A full table, or a request longer than a slot (1,472 octets), sends its OFFER unprobed and counts it.

One thread of the server, the dispatcher, with a single-threaded runtime of its own, starts a probe per parked request with the time left to the request's deadline: its arrival plus `[dhcp.probe] timeout_ms` (300 ms). The OFFER goes out:

| The probe | What happens |
|---|---|
| answered nobody within its time, or the cap cut it | The address enters the probe cache; the OFFER goes out |
| cannot run (`Unavailable`) | The OFFER goes out |
| heard the client's own MAC address | No conflict; the OFFER goes out |
| heard another host | The address is marked (14.3); the engine runs again on the same request and offers the next free address, which is probed with the time left; after three further answers the next OFFER goes out unprobed |

The dispatcher takes one timer tick off the cap (`conflict::TIMER_TICK`: 16 ms on Windows, whose system timer ticks at 15.6 ms, and 5 ms elsewhere), so no OFFER leaves later than the cap after its DISCOVER arrived. A client that sends its DISCOVER again gets the same address from the offer hold, and the cache lets it through at once.

### 14.3 A conflict

An answer from another host marks the address at once: the offer table holds it for no client (so no other worker offers it in the meantime), and a lease change of kind `conflict` writes an `abandoned` row that ends after `[dhcp.decline] hold_secs` (86,400 seconds, Kea's default probation period) with the answering MAC address as the row's hardware address when ARP gave one. Two bounds keep one host from abandoning a pool this way (`tenko_dhcp::limits::ConflictBudget`): one answering MAC address abandons at most two addresses an hour, and the conflicts of a scope abandon at most an eighth of its pool's addresses within a day. Beyond either an answer only holds the address away from that offer (`offer_secs`), the next DISCOVER probes it again, and the refusal counts `tenko_dhcp_limited_total{limit="conflicts_per_mac"}` or `{limit="conflict_share"}` and shows in `dhcp.limit.refused` (section 14.9). The allocator skips the address until the row ends, the history shows the event, and the counters `tenko_dhcp_conflicts_total` and the role's log line (`the conflict probe found an address in use before an offer`) say so.

The abandoned row is the conflict observation of IPAM-23: `conflict::observation::conflict_observation` gives the fact of the source `dhcp:<node>`, `Observed::Address` with the address, its VRF and the answering MAC address when known, valid until the hold ends. It has the subject of the address's lease fact, so it replaces it; IPAM's reconciler compares it with the other sources and with intent and never resolves the conflict on its own. Since [ADR 0031](adr/0031-the-lease-table-is-the-observation-source.md) nothing stores the fact: the abandoned row is the observation and the lease view presents it, so the fact is exactly as durable as the row.

### 14.4 The probe

`conflict::scan::ScanProbe` uses the methods of the `probe` role in the same process, so the `dhcp` role needs no privilege of its own:

- **ARP** where this node sits on the address's link, that is, an interface with an IPv4 network that holds the address: an ARP request through `tenko-scan`'s raw link (`AF_PACKET`, Linux with `CAP_NET_RAW`, `docs/scanning.md` section 9), sent again halfway to the deadline and at most 100 ms in. Any ARP frame whose sender is the address, from a usable MAC address other than this node's, is an answer. The link of an interface opens on the first probe and closes after ten idle seconds.
- **ICMP echo** otherwise (relayed scopes, no `CAP_NET_RAW`, Windows): `tenko-scan`'s pinger, an unprivileged ICMP datagram socket on Linux when `net.ipv4.ping_group_range` admits the process, else the `ping` command; `ping.exe` on Windows. A reply is an answer without a MAC address; a host that drops ICMP is not seen.

The role says once per start which it uses (`the dhcp role probes an address never leased to the client before it offers it`, with the method), or that conflict detection is off.

### 14.5 When it runs (TGL-16)

| Profile | Default | Without a probe role |
|---|---|---|
| Home | On | Off, one log line per start |
| Standard | On | Off, one log line per start |
| Hardened | On | Off, one log line per start and the health row `dhcp.probe.missing` |
| Lab | Off | Off, one log line per start |

"On" means on when a `probe` role runs in the process and can use ICMP or ARP; the setting `conflict_detection` of `PUT /dhcp/settings` overrides the profile's default and takes effect without a restart. The profile's default is read when the role starts.

An installation made by `deploy/install.sh` gets the role from the installer's question or from `--roles` (any combination of `controller` with `dns`, `dhcp` and `probe`), and the installer puts the drop-in `deploy/systemd/probe.conf` (`CAP_NET_RAW`, for ARP and the raw scan methods; ICMP needs nothing) in `/etc/systemd/system/tenko.service.d/` with the role and removes it when `--reconfigure --roles` drops the role. By hand: add `probe` to `roles` in `tenko.toml` and install the drop-in as that file (or run the installer again, which reads the kept roles and installs it), then restart the service.

### 14.6 DECLINE

A DECLINE from the client that holds the address abandons it for `[dhcp.decline] hold_secs` (the engine, section 9.2): the row belongs to no client, so the allocator offers it to nobody, the decliner included, and the client gets another address on its next DISCOVER. The probe cache forgets the address, the abandoned row is the conflict observation (14.3, without a MAC address: the client does not say who answered it), and the role writes the audit record `dhcp.decline` with the scope, the address, the client's MAC address and the hold time (principal `system:dhcp`).

A client may decline at most `[dhcp.decline] limit` addresses per `window_secs` (3 per hour). A DECLINE beyond the limit is dropped (`tenko_dhcp_dropped_total{reason="rate_limited"}`) and the client keeps the lease it holds, so a broken client that declines every address it is offered cannot drain a pool. The limit is a fixed table of clients made at start; it allocates nothing. DHCPv6 has the same limit in a table of its own, per DUID and declined address: a DECLINE of eight addresses abandons as many as the limit leaves and the others stay the client's; a DECLINE with none left is dropped as `rate_limited`.

### 14.7 Metrics and settings

| Key | Default | Meaning |
|---|---|---|
| `[dhcp.probe] timeout_ms` | 300 | The cap from the DISCOVER to the OFFER, 10 to 1,000 ms |
| `[dhcp.probe] cache_secs` | 600 | How long a clean result is kept, 0 to 86,400 s |
| `[dhcp.probe] pending` | 1,024 | Offers that may wait for a probe at once at most, 16 to 65,536; the table holds as many as the image can offer up to this (section 10.8) |
| `[dhcp.decline] hold_secs` | 86,400 | How long a declined or squatted address stays abandoned |
| `[dhcp.decline] limit`, `window_secs` | 3, 3,600 | DECLINEs per client and window |

`tenko_dhcp_conflicts_total` counts the answers from other hosts, `tenko_dhcp_probe_duration_seconds` each probe from its start to its outcome, `tenko_dhcp_declines_total` the DECLINEs received and `tenko_dhcp_dropped_total{reason="rate_limited"}` those dropped by the limit. `DhcpServer::conflicts().stats()` has the finer counters (parked, unparked, clear, capped, unavailable, own MAC, reserved, cached, limited).

### 14.9 Limits per client and per scope, and the renewal cache

Starvation is in the nature of DHCP: a client that makes up new identities gets new addresses. These limits make it cost many identities and keep it visible, and they stay out of the way of normal clients (`dhcp.settings.limits`, TGL-41, `tenko_dhcp::limits`):

| Limit | What it counts | Home | Standard | Hardened | Lab |
|---|---|---|---|---|---|
| `leases_per_mac` | DHCPv4 active bindings one MAC address holds in a scope and its shared network, across its client identifiers (option 61) | 16 | 16 | 8 | off |
| `addresses_per_duid` | DHCPv6 address bindings (`IA_NA`) one DUID holds in a scope, across its IAIDs and messages | 16 | 16 | 8 | off |
| `prefixes_per_duid` | DHCPv6 delegated prefixes (`IA_PD`) one DUID holds in a scope | 8 | 8 | 4 | off |
| `bindings_per_scope` | Rows of `dhcp.leases6` one DHCPv6 scope holds, addresses and delegated prefixes together: active, abandoned (declined or a conflict, for the hold), ended and waiting for their names to be removed, and ended and waiting for the next expiry round | 4,096 | 65,536 | 16,384 | off |
| `offers_per_second` | New bindings without an offer of their own a scope makes per second, with a burst of ten seconds' worth: a DISCOVER of a client with no bound lease in the scope, a REQUEST for a new address that no DISCOVER came before, a new `IA_NA` or `IA_PD` of a SOLICIT or of a REQUEST without one; no reservation, except a DHCPv4 REQUEST that replaces a row of another identity at its reserved address, in any state (section 9.1), whether or not an offer is held | 100 | 200 | 100 | off |
| `renew_cache_percent` | The renewal cache below | 25 | 25 | 25 | 25 |

- **The rows of a DHCPv6 scope.** In IPv4 a pool bounds the rows; a DHCPv6 pool of a /64 has 2^64 addresses and a client may invent a DUID for every request, so nothing in the network bounds them, and without a bound a host on a served link could fill the node's memory and then its disk at the offer rate. `bindings_per_scope` is that bound, a number per profile (a home has a few hundred devices; 65,536 is the largest IPv4 network, a /16, anyone runs on one link; Hardened keeps a quarter of it). It counts every row of the scope's home in the role's table, whatever its state, until expiry deletes it (section 19.5), so a flood of REQUEST and DECLINE under new DUIDs stops at it too. A new address or prefix that would add a row past it gets `NoAddrsAvail` or `NoPrefixAvail`, as from a full pool; one at an address whose row is still there (a returning client's own ended row) adds none and is given. The count is of the rows the table holds, so changes the workers answered and the store has not committed yet can pass it: on a node at most 4,096 changes are in flight (the workers' pending commits, section 10.8), each of at most 8 bindings, so at most 32,768 rows past the ceiling across the node's scopes; how many land depends on the commit latency and the offer rate, and the next new binding sees them. A declined address is held for `[dhcp.decline] hold_secs` (a day by default) while its scope is below its ceiling; in a scope at its ceiling the hold yields, and the next expiry round after the decline (10 s) deletes the declined rows that hold no name, so a burst of DECLINEs under invented DUIDs keeps no new client out once the host has gone. The address itself stays held for no client in the DHCPv6 offer table until its hold would have ended, so neither another client that names it nor a pool walk gets it meanwhile; such a hold takes only a free slot of the table (131,072 slots for the default 65,536 offers) and yields to any client's offer, so it never costs a client its offer; under pressure, as after a restart, it is not kept and the address can be offered again, and a client that is given it detects the conflict and declines it. A RENEW or REBIND of a binding the server holds no row of, which a full scope will not create, gets `NoAddrsAvail` or `NoPrefixAvail` for the IA (RFC 8415 sections 18.3.4 and 18.3.5): an address or prefix the client may still use is left out, so the client keeps it until its own lifetimes end, and one it may no longer use (off the link, excluded, another client's) comes back at lifetimes of zero, as without the limit. `bindings_per_scope` takes 0 (off: the protection of memory and disk is gone, as on Lab) to 1,048,576, sixteen times Standard's, so that a mistyped digit is refused. A row of a relayed client with a name costs about 1,400 bytes in the role's table, 950 in IPAM's lease view and 670 stored (`tests/lease6_memory.rs`), so a full Standard scope holds about 90 MB in the table, 62 MB in the view and 44 MB of rows. In a full scope a client that holds a binding renews and rebinds as before, and one that restarts with its stored DUID gets its binding back; a new client, and a client whose binding ended and whose row was deleted, gets no address until rows are deleted, and a host that keeps renewing its bindings keeps the scope full: find the relay port the refusals name, then restrict the scope or cut the port; a client on the listener's own link has no relay to name. DHCPv4 and the other scopes are not affected. Each refusal names the DUID, the scope and the relay it came through (the link address and the Interface-Id of the relay closest to the client) in `dhcp.limit.refused` and the limit log. While the clock guard holds the clock nothing ends or is deleted, so a scope near its bound stays as full as new clients make it until the clock is trusted again; the bound itself is a count and holds throughout.
- **RELEASE.** A client (a DHCPv4 identity, a DHCPv6 DUID) releases at most ten times an hour (`tenko_dhcp::guard::RELEASES_PER_HOUR`, no setting); one more RELEASE is dropped as `rate_limited` and the client keeps its lease, so that a loop of RELEASE and REQUEST does not turn into store writes.
- **What a client over a limit sees.** No new binding: a DISCOVER is dropped, a REQUEST for a new address is dropped, an `IA_NA` or `IA_PD` of a SOLICIT or REQUEST gets `NoAddrsAvail` or `NoPrefixAvail`, and so does one of a RENEW or REBIND for a binding the server would have to create. Every binding it holds keeps renewing, also when it holds more than the limit because the limit came after (an upgrade, or a lower value set later). A client that gets its reservation is never limited, except that each DHCPv4 REQUEST that replaces a row of another identity at its reserved address, in any state, takes one offer of the scope's rate (its DISCOVER takes none, and the takeover replaces a row, so it never counts in `leases_per_mac`); a client served from the pool while another client holds its reserved address (IPAM-23) is limited like any client. The counts per client are of the rows in the active state, so a binding that ended counts until the expiry job moves it (within its interval); `bindings_per_scope` counts every row of the scope, whatever its state. Each refusal counts `tenko_dhcp_dropped_total{reason="limited"}` and `tenko_dhcp_limited_total{limit}`, and the node keeps the last 32 (the client's MAC address or DUID, the scope, the limit, what it held, how often, and for DHCPv6 the relay it came through): `GET /nodes/{id}/dhcp` (`limits`), the health row `dhcp.limit.refused`, and the DHCP settings page.
- **The defaults.** A legitimate client never reaches them: a network boot chain takes up to four DHCPv4 bindings of one MAC address (the firmware's PXE client, a second-stage loader, an installer, the installed system), a dual-boot machine one more, and a wireless client bridge or repeater that forwards its clients' requests from its own MAC address one per client behind it. Raise `leases_per_mac` for a bridge with more than 8 (Hardened) or 16 clients. The offer rate lets a power cut's burst of new clients through at once (1,000 or 2,000 within the first second) and then the rate; past it a DISCOVER waits for the client's next try, and `dhcp.limit.refused` says that the bucket, not the pool, slowed them. The Lab profile sets no limit so that the load tools of `bench/phase3-dhcp`, which send 100,000 clients from 256 MAC addresses, run unhindered: never copy Lab's values to production.
- **Setting them.** `PUT /dhcp/settings` with `limits` replaces them whole: a field given is set (0 turns the limit off), a field left out follows the profile, `limits: {}` puts every one back to the profile; the answer's `effective_limits` gives the values in force. `tenko dhcp settings set --leases-per-mac 32` (the others then follow the profile) or `--profile-limits`; the DHCP settings page.
- **The renewal cache.** A DHCPv4 REQUEST for the client's own bound lease that comes within `renew_cache_percent` of the lease's time, counted from its last commit, is answered with an ACK for the time the lease has left (T1 and T2 from that time) and nothing is written: no commit, no history row, no store write. With 25 percent the client gets at least three quarters of its lease. A renewal later than that, one the server would now grant a shorter time (a policy, a move job's short lease), or one whose stored client time is later than now (the clock stepped back), commits as before. What a client is promised does not change: an answer from the cache never runs past the end the store holds, so after a restart, or on a failover peer that holds the replicated row, the client's lease is exactly what it was told. A changed host name or FQDN in an early renewal reaches the lease row, and DDNS, at the next renewal that commits. `tenko_dhcp_renewals_cached_total` counts the answers; `renew_cache_percent: 0` commits every renewal. DHCPv6 renewals commit every time.

Tests: `crates/tenko-dhcp/tests/limits.rs` (a MAC address at its limit from a stored state above it, the boot chain under every profile's default, the offer rate and its burst, a reserved client, the identifiers of a reserved MAC address served from the pool, a takeover of a reserved address by another identity form, also of a released row, paying the offer rate and not `leases_per_mac`, the renewal cache with its promise checked against the stored end and a table rebuilt from the row), `tests/limits6.rs` (the DUID limits from a state above them, DHCPv6 DECLINEs in the DHCPv4 limit, a flood of new DUIDs, of REQUEST and DECLINE and of prefixes stopping at the rows of a scope, a holder renewing, rebinding and restarting in a full scope, a returning client's address, a full scope of a shared network), `tests/lease6_ended.rs` (the deletion of ended DHCPv6 rows, the role's table and IPAM's view after it, its delete-only batch, the held clock), `tests/conflict.rs` (one answering MAC address), `src/limits.rs` (the profiles, the bucket, the conflict budget, the log and the health row), `tests/alloc.rs` (the DORA path under Standard, with the limits and the relay list, allocates nothing).

### 14.8 Tests and measurements

- `crates/tenko-dhcp/tests/conflict.rs`: over loopback with a fake probe that answers at once, late or never: the OFFER on the answer and at the cap, a late answer that marks nothing, an answer that abandons the address with the squatter's MAC and offers the next, every address answering, the client's own MAC, the rules of when (renewals, the client's lease, its previous address, a reservation in use), a reservation that answers, no probe and the setting off, a full pending table, the DECLINE hold, the audit report and the limit, forty DISCOVERs on one worker all answered at about the cap, M35's first half, and the production probe over ICMP on the host.
- `crates/tenko-dhcp/tests/alloc.rs`: the worker's step (the rules, the park, the DECLINE limit and its report) allocates nothing.
- The unit tests of the probe cache and the DECLINE limit in `src/conflict/`.

M35 (plan section 6) is in `bench/phase3-dhcp/results/2026-10-22-m35-conflict-probe.md`: the offer delay for new addresses stays at most the cap and renewals are not delayed, and a squatter on the node's link is found in 20 of 20 tries, by ARP and by ICMP.
What the engine leaves to later packages: the conflict probe before an offer and the DECLINE rate limit and observation (WP8.5); classes and policies, the class restrictions of scopes and pools included (WP8.4: the image carries them and the engine does not match them yet); DDNS (WP8.3); the link-layer reply and the role's wiring, configuration and metrics registration (WP7.5).

## 15. Fingerprinting and the reconciliation view

WP8.2 reads what a client's request says about its system (DHCP-14) and joins the leases to the reconciliation view of IPAM-21, where they meet intent, the DNS records and the scans (decisions P3-Q8 and P3-Q15).

### 15.1 The fingerprint

A fingerprint is what a request shows of the client's DHCP stack (`tenko_core::dhcp::Fingerprint`): the parameter request list of option 55 in the client's order, the vendor class of option 60, and whether the client sent options 77 (user class), 81 (client FQDN) and 93 (client architecture, its first value). The DORA path copies these into the fixed-capacity change (`PendingFingerprint`) without allocating; the committer builds the owned fingerprint of the lease row (`fingerprint` on `Lease`). A row the feed copies without a fingerprint keeps the one it had. `tenko_dhcp::fingerprint::fingerprint_of` reads the same from a parsed message.

### 15.2 The rule table

The rule table (`crates/tenko-dhcp/src/fingerprint/table.rs`, `table::ENTRIES`) is written in the project, offline, from captured requests and published descriptions of client behavior (P3-Q15; p0f's signatures describe TCP/IP stacks, not DHCP requests, and were set aside). An entry says what a fingerprint must show and what it means:

| Field | Meaning |
|---|---|
| `list` | `Exact` (the list in the client's order), `Prefix` (the list starts with these codes), `Any` |
| `vendor` | `Exact`, `Prefix`, `Contains`, `Absent` (no option 60), `Any` |
| `user_class`, `client_fqdn`, `architecture` | the presence of option 77, 81 or 93 required or excluded, or not looked at |
| `family`, `version` | the guess; a version can take the rest of the vendor class after its prefix (`android-dhcp-13` gives Android 13, `udhcp 1.35.0` gives BusyBox udhcpc 1.35.0) |
| `confidence` | 0 to 100; below 50 a family guess, not a version |
| `provenance` | `Captured` in the lab, `Modeled` in the WP7.3 corpus, `Published` |

`RuleTable::builtin` tries the entries with an exact list first, then those with a list prefix, then those without a list, each group in the order of the table, and the first that matches wins: a known release is named exactly, a later release of a known stack falls to its family, and a vendor class alone gives the weakest guess.

The table has 38 entries:

| Family | Entries | Source |
|---|---|---|
| Windows | 10 and 11 (and Server 2016 and later), 7 and 8 (and Server 2008 R2 to 2012 R2), XP (and Server 2003), a list prefix for later releases, `MSFT 5.0` alone | the WP7.3 corpus (modeled) and published lists |
| macOS, iOS and iPadOS | macOS 13 and later, 11 and 12, 10.x; iOS 15 and later, 14, 10 to 13; a list prefix for Apple | the corpus (macOS 14) and published lists |
| Android | Android 13, 11 and 12, 9 and 10 by their lists, a list prefix, the vendor class `android-dhcp-` alone, each with the release from the vendor class | the corpus (Android 13) and published lists |
| Linux | ISC dhclient (Debian and Ubuntu), systemd-networkd, NetworkManager (Fedora and RHEL), BusyBox udhcpc with and without its vendor class, dhcpcd, a dhcpcd host with a Proxmox VE kernel, a list prefix for dhclient | dhclient and udhcpc captured in the lab, networkd modeled, NetworkManager from its source |
| ChromeOS, PlayStation, Xbox | one entry each, with low confidence for the PlayStation's short list | published |
| Printers | HP JetDirect by its vendor class | published |
| Embedded | lwIP (ESP8266, ESP-IDF, Tasmota, ESPHome) with and without DNS and SNTP | lwIP's `dhcp.c` |
| Boot firmware | iPXE (QEMU and Proxmox VMs boot through it), UEFI HTTP boot, UEFI PXE x64, BIOS PXE, by option 60 with option 93 | the corpus (both PXE requests) and published |

The captured requests are fixtures in `crates/tenko-dhcp/src/fingerprint/captured/`: the first DHCPDISCOVER of Debian 12's ISC dhclient 4.4.3-P1 with the package's configuration and with the lab's own `dhclient.conf`, and of BusyBox 1.35.0's udhcpc, received by a UDP listener in containers of the lab's tools image on a throwaway bridge. A request list a configuration file sets (the lab's `dhclient.conf`) matches no entry, as it should.

What the table cannot tell it does not claim. Windows Server sends the request of the desktop release it shares a kernel with, iPadOS that of iOS, and a Proxmox or VMware guest that of the system inside it; only the guest's boot firmware (iPXE, PXE) and a dhcpcd host whose kernel release ends in `-pve` show more. The MAC address's vendor (OUI), which the probes report, is the better hint for virtual machines, and the reconciliation view shows it beside the guess.

### 15.3 The OS and vendor facts

The lease facts of section 12.3 gain two subjects, built by the same rules (a binding that runs out takes them along; a release makes them not current, and a decline replaces the address fact by the conflict fact):

| Fact | Subject | When |
|---|---|---|
| `Observed::Os` with the guess as text (`Windows 10 or 11 (or Server 2016 and later)`) and the confidence | `os:<ip>` | the lease binds and the rule table knows the fingerprint |
| `Observed::Vendor` with the vendor class | `vendor:<mac>` | the lease binds, the client has a MAC address and sent option 60 |

The server hands the lease view the rule table at start (`tenko_dhcp::fingerprint::classify_leases`, through `tenko_ipam::observe::dhcp::LeaseClassifier`); matching runs when the facts are read, never on a worker.

### 15.4 The OS field

The reconciliation view picks the OS of a device by precedence ([reconciliation.md](reconciliation.md) section 11): an inventory's own statement first (a hypervisor or Home Assistant says what it runs), then an active scan's guess (a probe's OS fingerprint), then the DHCP fingerprint's guess; within a rank the higher confidence, then the newer sighting. So a lease's options 55 and 60 fill the OS field of a host nothing else describes, an unmanaged one included, and an active scan outranks it as soon as it reports.

### 15.5 Tests

- `crates/tenko-dhcp/src/fingerprint/tests.rs`: the lab's captures and the corpus's modeled requests (Windows, macOS, Android, dhclient, networkd, PXE) classified, requests made up for other purposes not classified, an exact list before a prefix before the vendor class, every entry reachable (none shadowed by an earlier one), the families the plan names present.
- `crates/tenko-dhcp/tests/contracts.rs`: the contract's first-match rule, also as a property test.
- `crates/tenko-ipam/src/observe/dhcp/tests.rs`: the OS and vendor facts given by a classifier and by option 60, no OS fact without a classifier.
- `crates/tenko-ipam/tests/reconcile_view.rs` and E28 in `crates/tenko/tests/acceptance_reconcile.rs`: the view and the OS field (section 11 of reconciliation.md).

## 16. Classes, policies, PXE and UEFI

WP8.4 makes the classes and policies of section 5 decide what a client gets, and adds network boot: PXE firmware, iPXE, UEFI HTTP boot and PXELINUX, and proxy DHCP for the boot server discovery of PXE (DHCP-03, DHCP-05, decisions P3-Q12 and P3-Q16). This section is for operators who set up classes, policies and boot files, and for reviewers of `tenko_dhcp::class` and `tenko_dhcp::v4::engine::boot`.

### 16.1 How a request is matched

The classes and enabled policies are compiled into the configuration image when it is built (`tenko_dhcp::class::Matcher`); the DORA path reads no store and parses no condition. For each request the engine takes the fields a class can test from the message in one walk over its options and evaluates the policies of the selected scope, then the server's:

| Match | Field | Holds when |
|---|---|---|
| `vendor_class` | option 60 | it equals the text, or starts with it (`prefix`) |
| `user_class` | option 77 | the whole value equals the text, or one of its RFC 3004 instances does (Windows and iPXE send one plain string, ISC dhclient the plain text of `send user-class`) |
| `mac` | `chaddr` of an Ethernet client | the pattern matches, `*` for any octet (`00:00:5e:00:*:45`) |
| `client_id` | option 61 | the octets are equal, type octet included |
| `circuit_id`, `remote_id` | option 82, sub-options 1 and 2 | the octets are equal |
| `architecture` | option 93 | one of the client's architecture types is the code |
| `host_name` | option 12 | it equals the name or starts with it, ignoring ASCII case |

An option a client sends twice (RFC 3396) or with a bad length counts as absent: a class never matches half a value. A class is in the request when any of its matches holds; a policy's terms are joined by `and` or `or`, a term naming a deleted class is false and its negation true. Each class is evaluated at most once per request.

The first matching policy wins per action:

| Action | Effect |
|---|---|
| Options | An option comes from the first matching policy whose option set (`policy:<id>`) holds its code; the level sits between the pool and the reservation (section 4) |
| `range` | The client gets addresses of this range only (within the pools of the scope); when the range is full the request is dropped as `pool_full`, as Windows DHCP does. An address inside the range of a policy of the scope, or of a server-level policy, goes only to the clients that policy's range applies to |
| `lease` | The lease times of the grant, over the pool's and the scope's |
| `ddns` | The DDNS settings of the client over the scope's, as the matcher and the effective view decide them; the reply's option 81 (section 13) applies them; the DDNS worker writes the names by them (section 13.3) |

Admission comes before the address: a scope that names classes serves only the clients of one of them (a sibling of its shared network may serve the client instead), a pool that names classes gives addresses only to the clients of one of them, and a restricted scope only clients the allow list admits (section 6). A client with a reservation is always served and always gets its reserved address; classes and policy ranges do not apply to it, its options and lease times do.

The cost per request is a comparison of a few octets per match of the classes the scope's policies name, on the worker's stack: the decision allocates nothing (`tests/alloc.rs`) and keeps the first 64 matching policies. `GET /dhcp/scopes/{prefix}/effective-options` uses the same matcher, so the classes, the policies and the options it shows for a client are those the engine applies.

### 16.2 Network boot

A boot client is one whose option 60 starts with `PXEClient` (PXE firmware and iPXE) or `HTTPClient` (UEFI HTTP boot). The boot settings are options of the levels a reply merges, so that they inherit and can be set per scope, per policy and per reservation like any other:

| Option | Meaning |
|---|---|
| 67 `boot-file-name` | The boot file: a TFTP path, or a URL for iPXE and UEFI HTTP boot |
| 66 `tftp-server-name`, 150 `tftp-server-address` | The TFTP server; the reply's `siaddr` (the next server) is the first address of option 150, else option 66 when it is a dotted IPv4 address |
| 43 `vendor-encapsulated-options` | PXE's vendor information; when no level sets it and no vendor space of the client's vendor class gives it (section 4.1), a PXE client gets discovery control 8 (`06 01 08 ff`: boot from the file of this reply, no boot server discovery) |
| 209 `pxelinux-configfile`, 210 `pxelinux-pathprefix`, 211 `pxelinux-reboottime` | PXELINUX (RFC 5071); 208, the old magic option, needs a custom definition and goes out only when set |

When the levels give a boot client a boot file, the reply also carries the file in the `file` field (when shorter than 128 octets; PXE firmware reads the field, iPXE and UEFI either), `siaddr`, option 60 echoed as `PXEClient` or `HTTPClient` unless a level sets option 60 (UEFI HTTP boot ignores an offer without it), and options 66, 67 and 208 to 211 when set, asked for or not. A boot client without a boot file is answered as any other client, and a client that is not a boot client gets option 67 only when it asks for it.

The boot file per architecture is a policy per class of option 93 (RFC 4578 and the IANA registry: 0 BIOS, 6 UEFI x86, 7 and 9 UEFI x64, 10 UEFI ARM 32, 11 UEFI ARM 64, 15 and 16 UEFI HTTP boot x86 and x64, 19 UEFI HTTP boot ARM 64). iPXE's chain detection is a policy over the user class `iPXE`, ordered first, so that firmware gets iPXE and iPXE gets its script instead of loading itself again. A typical scope:

| Order | Policy | Condition | Option 67 |
|---|---|---|---|
| 1 | `ipxe` | class `ipxe` (`user_class` `iPXE`) | `http://boot.example.test/boot.ipxe` |
| 2 | `http-boot` | class `http-boot` (`vendor_class` prefix `HTTPClient`) | `http://boot.example.test/ipxe.efi` |
| 3 | `uefi` | class `uefi` (`architecture` 7 or 9) | `ipxe.efi` |
| 4 | `bios` | class `bios` (`architecture` 0) | `undionly.kpxe` |

with option 150 (or 66) on the scope naming the TFTP server. With the command line:

```
tenko dhcp class create ipxe --match '{"user_class":{"value":"iPXE"}}'
tenko dhcp class create uefi --match '{"architecture":{"code":7}}' --match '{"architecture":{"code":9}}'
tenko dhcp policy create --file ipxe-policy.json      # {"name":"ipxe","scope":"<prefix>","order":1,"condition":{"join":"or","terms":[{"class":"<id>"}]}}
tenko dhcp option set policy:<id> 67=<hex of the URL>
tenko dhcp policy set <id> --order 1 --enabled true
tenko dhcp class set <id> --match '{"architecture":{"code":7}}'
```

### 16.3 Proxy DHCP

A listener in `[dhcp] proxy` (an address, on `proxy_port`, 4011 by default) answers boot clients only and hands out no address (P3-Q16): a DISCOVER gets an OFFER with `yiaddr` 0 and the boot information, a REQUEST or INFORM (the boot server discovery of PXE 2.1, from a client that has its address from whichever server) gets an ACK with the same, sent back to the address and port it came from; option 97 (the client's machine identifier) is echoed. The scope is selected as for every request (section 9.1: by `giaddr`, by `ciaddr` of a request from an address, else by the listener's address) and must exist in Tenko for its boot options and policies to apply; its pools are not used and nothing is written. A request from a client that is not a boot client, or that its scope gives no boot file, is ignored (`not_boot_client`). One worker serves each proxy listener.

```toml
[dhcp]
listen = [{ address = "192.0.2.10", mode = "relay" }]
proxy = ["192.0.2.10"]
proxy_port = 4011
```

### 16.4 Tests and the lab

- `crates/tenko-dhcp/src/class/tests.rs`: every kind of match on the facts of a message, the plain user class of iPXE, AND and OR with negation and a deleted class, the scope's policies before the server's, the first match per action and per option, the admission of scopes, pools and policy ranges.
- `crates/tenko-dhcp/tests/classes.rs` (in the world of `tests/class_world`): through the engine, a vendor-class policy selects its range and options, a MAC-wildcard policy its lease time, a scope and a pool admit their classes only; PXE BIOS and UEFI clients get the boot file of their architecture with `siaddr`, `file`, option 60 and option 43; iPXE is chained to its script; a UEFI HTTP boot client gets its URL and option 60; PXELINUX's options go out unasked; proxy DHCP answers without an address, also through a listener on loopback; and the reservation identity of section 9.1.
- `crates/tenko-dhcp/tests/policy_range.rs`: through the engine, what a policy that is switched on does to clients that hold an address: a client on the wrong side of its range is not renewed and moves when its lease ends, a client of the policy gets nothing while the range is full, a reserved address stays, a second range for the same clients goes to nobody, and in a shared network the policies of the scope that a request selects count.
- `crates/tenko-dhcp/src/image.rs` (unit test) and the corpus case `requests/windows-reserved-discover.hex`: a Windows-style request (option 61 of type 1 with the MAC) gets the reservation keyed by its MAC.
- `crates/tenko-dhcp/tests/vendor_options.rs` (in the world of `tests/vendor_world`): vendor spaces in option 43 through the engine: two vendors on one scope, an exact vendor class, the merge per sub-option over a policy and a reservation, a raw option 43 first, a value too long for a sub-option, DISCOVER, REQUEST, INFORM, PXE and proxy DHCP. `crates/tenko-api/tests/dhcp_options.rs` (`a_vendor_space_reaches_the_packet_of_its_vendor_class_only`): from the API through the effective view to the engine's packet.
- `crates/tenko-dhcp/tests/alloc.rs`: the decision, the admission, the boot options, option 43 of the vendor spaces and the proxy path allocate nothing.
- E27's class and PXE rows in the compose lab (`deploy/compose/lab-dhcp`, section 11): a vendor-class policy and a MAC-wildcard policy select their options and ranges, a user-class client gets its policy's options, QEMU with its iPXE ROM boots in BIOS mode and OVMF in UEFI mode from the lab's TFTP and HTTP server, a UEFI HTTP boot client gets its URL and fetches it, and the proxy DHCP listener answers the boot server discovery.

## 17. The home cut-over

**Do not switch a network by this section now: the procedure is being rewritten. Step 1 of section 17.3 deactivates the old server's scope, and a Windows server then refuses the next renewal of each client, which drops its address at once. Do not leave step 1 out and set the relay either: both servers then give out the same addresses, and two devices can get one address.**

**If you have already switched a network, you can leave it with Tenko: while the old server's scope stays deactivated, only Tenko gives out addresses there. If you go back, go back by section 17.6 and in its order. The gateway's setting alone is not enough, and never set the old server back to a snapshot or a backup: two devices can get one address.**

The procedure of exit criterion E23 (WP8.7, decisions P3-Q5 and P3-Q18) and of check E80a of the Windows takeover: the reference home network runs DHCPv4 through one Tenko node for all four of its networks. For E23 and so for the Phase 3 exit, one network without clients that depend on Active Directory (an IoT network) is enough (the owner's decision of 2026-11-20); the four networks are the cut-over of the takeover, E80a of [windows-takeover-plan.md](plans/windows-takeover-plan.md). The gateway relays each network to the node's address, giaddr (and option 82 where the gateway adds it) selects the scope, the clients keep their addresses across the switch, options 6 and 42 reach them, and the way back is section 17.6 (DHCP-01, DHCP-02, DHCP-04, DHCP-15). Until the gateway relays to the node, nothing in the network changes; the old DHCP server stays installed with its scopes deactivated until the cut-over has held for a while.

Every name and address below is a placeholder. Put in your own:

| Placeholder | Stands for |
|---|---|
| `192.0.2.10` | The node's fixed address, the one the gateway relays to |
| `192.0.2.5` | The DHCP server the networks use today (a Windows DHCP server in the reference environment); it keeps running with its scopes deactivated |
| `192.0.2.0/26`, `192.0.2.64/26`, `198.51.100.0/24`, `203.0.113.0/25` | The four networks: two LANs, the IoT network and the DMZ |
| `192.0.2.1`, `192.0.2.65`, `198.51.100.1`, `203.0.113.1` | The gateway's address in each network (the router of option 3, and the giaddr of each network's relayed requests) |
| `192.0.2.53`, `192.0.2.123` | The DNS server of option 6 and the NTP server of option 42 |
| `home.example.test` | The domain name of option 15 and the zone DDNS writes into, if it is used |
| `00:00:5e:00:53:01` | A client with a reservation |

### 17.1 Before the day

Each row is done and checked before the relay changes, in this order.

| What | How | Checked by |
|---|---|---|
| A node with the `dhcp` role in relay mode | `roles = "controller,dhcp"` (or `controller,dns,dhcp`) and `[dhcp] listen = [{ address = "192.0.2.10", mode = "relay" }]` in `tenko.toml` (section 10.2; the first-run wizard's DHCP step writes this section); UDP 67 open in the host's firewall from the gateway; the node itself on a fixed address, not a lease of the server it replaces | `tenko serve` prints `dhcp role answering on 192.0.2.10:67 (relay) ...`; `GET /api/v1/nodes/{id}/dhcp` has `"serving": true` and the listener in relay mode |
| The gateway as a trusted relay agent | Under Home, Standard and Hardened the node answers relayed requests only from the relay agents it trusts, each for the links it serves (section 9.8). The gateway sends its relayed requests from its address on the node's network, here `192.0.2.1`, whatever the giaddr: list it with the four networks as its links, on the DHCP settings page or with `tenko dhcp settings set --trusted-relays 192.0.2.1/32=192.0.2.0/26+192.0.2.64/26+198.51.100.0/24+203.0.113.0/25`. A gateway that sends from another address is named by the node at its first refused request | `GET /api/v1/dhcp/settings` lists the relay with its four links; after the first network is switched (section 17.3), `GET /api/v1/system/status` has no `dhcp.relay.untrusted` row (one names the address the gateway sends from: list that one instead) and no `dhcp.relay.link_refused` row |
| The four networks in IPAM | Each network a prefix of role network: from the spreadsheet import, or entered | The IPAM tree lists the four |
| The scopes | A scope per network (`/dhcp`, or `tenko dhcp scope create PREFIX --disabled`), made switched off, each with a pool as an IPAM range of role `dhcp_pool` that covers the same addresses as the old server's scope, and the old scope's exclusions as exclusions. Equal pools let the clients keep their addresses (section 17.2) | The scope list shows four scopes with pools; each scope's utilization reads its pool size |
| The options | Option 6 (`192.0.2.53`), 42 (`192.0.2.123`) and 15 (`home.example.test`) on the server's set where they are the same everywhere, option 3 (the gateway's address of the network) on each scope; whatever else the old server set per scope (`Get-DhcpServerv4OptionValue -ScopeId 192.0.2.0 -All` lists them) | The scope's options tab shows, for a client's MAC, every option with the level it comes from |
| The reservations | Every reservation of the old server as an IPAM host of mode `reserved` with the interface's MAC address (or client identifier) and its address (section 12.1); the host page shows the reservation, the scope it falls in and whether the role serves it, and the IPAM-18 warning for a host without one | `/ipam/reconcile` and each host page's DHCP reservations block: no "no identity" row, every reservation in its scope |
| The scopes switched on | A scope that is off answers nobody. With its options and reservations in place, switch each scope on: the tick at **Serve clients** on its **Settings** tab, or `tenko dhcp scope set PREFIX --enabled` | The scope list shows each scope **Active**; each host page's DHCP reservations block shows every reservation as **Served** |
| Classes and policies | Only where the old server had policies that matter on day one (most homes need none, section 16) | The policy list |
| DDNS | Optional: turned on per scope on the scope's DDNS tab, with the zone taking DHCP updates (section 13.1) | The DDNS tile of the start page counts names written once clients renew |
| The lease time on the old server | A few days before, shorten the lease time of the old scopes to an hour (`Set-DhcpServerv4Scope -ScopeId 192.0.2.0 -LeaseDuration 01:00:00`), so that on the day every client renews within half an hour and none holds a lease of days that the old server would still answer for. Wait one old lease time for the change to reach every client | A client's `ipconfig /all` shows a lease that expires within the hour |
| The relay | Know where each network's DHCP relay is set on the gateway (the DHCP mode of the network: server or relay, and the relay's server address). The classic controller API shows no relay targets to check (P3-Q18), so the relay is set and checked by hand (section 17.3) | Each network's setting found |

### 17.2 What the clients do

A client with a reservation gets its reserved address from the first answer. A dynamic client asks for the address it had: renewing, it asks the old server by unicast, and a Windows server whose scope is deactivated refuses it with a DHCPNAK, so the client drops its address and its default route at once, although its lease has time left, and starts over with DISCOVER (measured on Windows Server 2025 with a Windows 11 client on the server's own network, [windows-takeover-plan.md](plans/windows-takeover-plan.md) section 2.17); rebinding, it broadcasts, the gateway relays, and Tenko grants the address when it is free in its pool; a client that restarts (INIT-REBOOT) and gets no answer goes back to DISCOVER with its old address as the requested one and is offered it when it is free. Tenko holds no leases of the old server, so with equal pools a client keeps its address unless another client took it in between; the verification rows check a few. A client of a network whose scope is deactivated and whose relay is not set yet is refused in the same way at its next renewal, and then has no address until the relay is set.

### 17.3 The switch

For each network, one at a time, the node's own network last:

1. (Do not do steps 1 and 2 now: see the head of section 17.) Deactivate the old server's scope of the network: `Set-DhcpServerv4Scope -ScopeId 192.0.2.0 -State InActive` (on Windows; elsewhere the scope's on/off setting). The old server must never answer on a network the gateway relays to the node: two servers answering give clients conflicting offers.
2. On the gateway, set the network's DHCP to relay with the server `192.0.2.10`. The gateway then relays each network's requests to the node, giaddr naming the gateway's address in that network (`192.0.2.1` for `192.0.2.0/26`); where the gateway adds option 82, its circuit-id and remote-id go on the lease row. The node's own network is relayed too, so the node never answers a broadcast (section 2.5 of the plan, R56).
3. Check from one client of the network (section 17.4); then go on with the next network.

Where a probe node or any Linux host sits in a network, the relay can be checked without taking a lease: `nmap --script broadcast-dhcp-discover -e eth0` (or `sudo dhclient -v -d -sf /bin/true eth0`, stopped after the first offer) shows an offer whose server identifier is `192.0.2.10` and whose router is the gateway's address of that network. Without a host in the network, the scope's page in Tenko shows whether the network's requests reach the node, also while the scope is off, so that you can look before you switch it on: **Requests from this network** on its **Settings** tab (section 9.9). An offer from `192.0.2.5` means the old scope still answers; no offer at all means the relay is not set, UDP 67 does not reach the node, or the gateway is not a trusted relay agent for that network (`dhcp.relay.untrusted` or `dhcp.relay.link_refused` in `GET /api/v1/system/status` names it, section 17.1).

### 17.4 The check from one client per network

| Client | Command | Expected |
|---|---|---|
| Windows | `ipconfig /release` then `ipconfig /renew`, then `ipconfig /all` | The address (the same as before for a reserved client), `DHCP Server . . . : 192.0.2.10`, the gateway, `DNS Servers` `192.0.2.53`, the lease time of the Tenko scope |
| Linux | `sudo dhclient -r eth0; sudo dhclient -v eth0` | `DHCPOFFER of 192.0.2.40 from 192.0.2.1` (the relay) and `DHCPACK ... from 192.0.2.1`; `ip addr` and `resolvectl status` show the address and the DNS server |
| A phone | Wi-Fi off and on, then the network details | The address, the router and the DNS server of the scope |
| The node | `/dhcp/leases` with the network's scope chosen | The client's lease, `active`, its MAC, its name, the relay's giaddr; the history shows `granted` |
| DNS | `dig @192.0.2.53 laptop.home.example.test` for a client whose name DDNS writes | The client's address; the lease's DDNS state on the lease row |

### 17.5 The first hour

The DHCP tiles of the start page show the node live (OPS-20), next to the controller's tiles:

| Tile | Healthy | When it is not |
|---|---|---|
| Leases granted | Rises as the networks are switched and the clients renew, then settles at the renewals of an hour's lease (a home of 100 clients: a few a minute) | Nothing after a network was switched: its relay does not reach the node (section 17.3) |
| REQUEST to ACK, p99 | A few milliseconds: the commit of the lease is in it | Hundreds of milliseconds: the store is slow (the controller's commit tile) |
| Active leases | Grows towards the number of clients | |
| Fullest pool | The three fullest scopes, each well below 100 percent | A pool near full: widen it in IPAM before clients are refused (`pool_full` drops) |
| NAKs and DECLINEs | Near zero; a few NAKs at the switch from clients that ask for an address of another network | Many DECLINEs: an address in a pool is used by a device with a fixed address; the conflict and reconcile views name it |
| DDNS names written | Names as clients renew, when DDNS is on | Refusals: the zone takes no DHCP updates, or a name belongs to another client (section 13.4) |

The lease list's live strip shows how full the chosen scope's pools are and how many leases were granted since the page was opened; `/ipam/reconcile` lists rogues (a lease without intent), conflicts (two MACs on one address) and ghosts; `GET /api/v1/system/status` warns with `dhcp.role.not_serving` or `dhcp.role.store_refused` when the role stops answering or the store refuses its writes: go to section 17.6 at once.

### 17.6 The rollback

This is for a network that has been switched: the gateway relays it to the node and the old server's scope is deactivated. Two things decide the order:

- The old server does not know which addresses Tenko has given out: nothing tells it, and a snapshot or a backup of it does not know them either. It can give an address that a device still has from Tenko to another device.
- A device that has its address from Tenko does not come back by itself when the gateway is set back. It renews straight with the node, not through the gateway, and the node renews its lease as long as Tenko's scope is on. Where a firewall stops that, it keeps the address and asks through the gateway only when seven eighths of its lease have passed.

So Tenko's leases end first, and only then does the old server start.

**The order, one network at a time.** First see that the old server runs, enter in it now what step 5 lists, and find the network's DHCP setting on the gateway: from step 3 to step 6 no server answers this network, a little over five minutes. In that time a device loses its address when its lease ends, and a new device gets none. If another scope that is on in Tenko shares this scope's shared network (in Windows a superscope), or has a network around or inside it, take both through every step together: Tenko can still answer from the other one.

1. **Short leases in Tenko.** Write down the scope's lease times, then set all three to five minutes: on the scope's **Settings** tab, or with `tenko dhcp scope set PREFIX --lease-default 300 --lease-min 300 --lease-max 300` (`tenko dhcp scope list` shows `PREFIX`, the prefix's identifier). A pool, its range in IPAM or a policy with a lease time of its own wins over the scope: shorten that too. Tenko goes on serving, and each device gets the short lease when it next renews or restarts.
2. **Wait until every lease is short.** `tenko dhcp lease list --scope PREFIX --state active` shows each lease with its end in UTC (`ENDS`); the page `/dhcp/leases` shows the time left, and the end in your own time zone. Keep a copy of this first list, with names and MAC addresses, for step 7. Go on when no lease ends more than five minutes from now. A device that is on renews by itself, after half its old lease time or later; turn its network off and on, and it asks at once. A device that is off stays in the list until its lease ends: with Tenko's default lease times within a day, or seven days if it asked for a longer lease. Turn it on, wait, or leave it out (see below). Do not release a lease by hand to empty the list: the device keeps the address.
3. **Tenko silent.** Switch the scope off: take away the tick at **Serve clients**, or `tenko dhcp scope set PREFIX --disabled`. Check that the node has taken it in: the `revision` of `GET /api/v1/nodes/{id}/dhcp` is at or above that of `GET /api/v1/dhcp/scopes/PREFIX`. Tenko now answers nobody in this network, renewals included.
4. **Wait until the list of step 2 holds only the devices you decided to leave out**, about five minutes. Write down their MAC address, address and `ENDS`. No other device has an address from Tenko any more.
5. **The old server.** On each server that holds the scope, both servers of a failover pair included, first enter each address of its pool that Tenko holds back and it does not. It can give one that is missing to another device.
   - As reservations: Tenko's reservations.
   - As exclusions: Tenko's exclusions; IPAM's ranges of role `reserved` and `infrastructure`; every other address in IPAM that does not belong to a host of mode `dynamic`, such as a printer with a fixed address; and the part you took away, if you made the pool smaller.

   Then `Set-DhcpServerv4Scope -ScopeId 192.0.2.0 -State Active`, and set its lease time back.
6. **The gateway.** Set the network's DHCP back to what it was (the old server, or the relay to `192.0.2.5`).
7. **Check.** Turn one device's network off and on: it gets an address and shows the old server as its DHCP server (`ipconfig /all`), `192.0.2.5` or the other server of a pair. After some minutes compare your copy of step 2 with the old server's list, `Get-DhcpServerv4Lease -ScopeId 192.0.2.0`, and turn the network of each device that is not back off and on. A device is back when its row is `Active` and ends later than a lease from before the switch could: later than the time of the switch plus the lease time the old scope had then. If the address of that row also answers a `ping`, the device uses it. The row of a reservation has no end and proves nothing, but no other device gets its address. A device that still shows the node (`192.0.2.10`) was left out, see below. Leave Tenko's scope off, and set its lease times back.

If you must stop before step 5, switch Tenko's scope on again (`--enabled`) and set its lease times back: Tenko serves as before. If the old server gives nobody an address in step 7, deactivate its scope again, set the gateway to relay to the node, and only then switch Tenko's scope on.

**A device that was left out**, because it was off or you did not wait for it, goes on using its address, and its lease runs until the time under `ENDS`. Tenko does not answer it any more, and the old server can in that time give the same address to another device: two devices then have one address. Turn its network off and on until it shows the old server (either one of a pair) and no longer the node.

**If only the gateway is set back** and the old server's scope is still deactivated, set the gateway to relay to the node again and follow the order.

**When you cannot follow the order**: Tenko does not answer or its store refuses writes, the network cannot wait, or the old server's scope is on already while Tenko's scope is still on. If Tenko can be repaired soon, repair it and follow the order: a device that has an address keeps it until its lease ends. Otherwise the old server can serve at once, but **two devices can have one address until every device is through point 3 of this list**, and longer if the old server lacks an address that step 5 lists:

1. Keep a copy of the list of step 2, which names the devices to go through, and of what step 5 lists, if Tenko still shows them. Then make Tenko silent as in step 3 above. If its API does not answer or refuses the change, stop DHCP on the node: `sudo /usr/local/sbin/tenko dhcp shutdown`, on Windows `& "C:\Program Files\Tenko\tenko.exe" dhcp shutdown` in an elevated PowerShell ([cluster.md](cluster.md) section 13.6).
   - It worked if it ends with `the service restarted` or `applies at its next start`.
   - Anything else (`already stopped`, an error, a call broken off, over a minute of waiting, then Ctrl+C): run it again until it says `already stopped`. If it never does, the next start can serve again, and a stopped service is no proof: go to the last of these points.
   - After `already stopped`, a start older than the stop can still open the port later. Run `sudo systemctl restart tenko` (`Restart-Service tenko`) until that ends without an error; Windows refuses it while the service starts. If the restart never does, `sudo systemctl stop tenko` (`Stop-Service tenko`) must.
   - Only then look at port 67: `sudo ss -Hulpn 'sport = :67'` prints nothing (`Get-NetUDPEndpoint -LocalPort 67` finds nothing).
   - You cannot sign in to the node, or a proof is missing: power it off, and go through these points at its console before you connect it to the network again.

   That stops DHCP for every network of the node, also after a restart, so go back with all of them. The container image does not have the command: stop the container, and see that it does not start again by itself. A node that comes back with the scope on renews its leases beside the old server. Switch the scopes off before you lift the stop with `dhcp start`.
2. On each old server run `Set-DhcpServerSetting -ConflictDetectionAttempts 2`: it then pings an address before it offers it. That helps, but a device that sleeps does not answer. Then do steps 5 and 6 above.
3. Turn the network of every device off and on, and check it as in step 7. A device you do not reach is a device that was left out.

Roll back when a network's clients get no address, when the role stops answering, when NAKs or DECLINEs keep rising, or when the household asks for it.

### 17.7 Verification rows of E23

E23 is met when every row holds for the one network; E80a asks for every network. Tick each with the date.

| Done | Requirement | Command | Expected |
|---|---|---|---|
| [ ] | E23: all four networks through one node | `/dhcp/leases`, one scope at a time | Leases in each of the four scopes, written by the node |
| [ ] | DHCP-04: giaddr selects the scope | `GET /api/v1/dhcp/leases/{addr}` for a client of each network | `relay.giaddr` is the gateway's address of that network and `scope` the network's scope |
| [ ] | DHCP-04: option 82, where the gateway adds it | The same lease rows | `relay.circuit_id` and `relay.remote_id` present; otherwise giaddr alone selected, which is enough for one scope per network |
| [ ] | DHCP-01: reservations | `ipconfig /all` on a reserved client (`00:00:5e:00:53:01`) after `/renew` | The reserved address; the lease row says `reserved: true` |
| [ ] | E23: clients keep their addresses | A few dynamic clients, before and after their network's switch | The same address |
| [ ] | DHCP-02: option 6 | `ipconfig /all`, `resolvectl status` | `192.0.2.53` |
| [ ] | DHCP-15: option 42 | `w32tm /query /configuration` on a client that takes NTP from DHCP, or `dhclient -v` with `ntp-servers` requested | `192.0.2.123` |
| [ ] | E23: the rollback is one setting | None now | Not to be ticked while the procedure is rewritten: the way back of section 17.6 is more than one setting |
| [ ] | The relay check without the controller (P3-Q18) | Section 17.3, the offer from a host in each network | Server identifier `192.0.2.10`, the network's router |

Record the date, the lease times used and the findings in the Phase 3 status (`docs/plans/phase-3-status.md`).

## 18. The Kea export

WP9.3 writes Tenko's DHCPv4 and DHCPv6 configuration and leases in the form ISC Kea 2.6 reads (MIG-16, decisions P3-Q10 and P3-Q17 (a)), so that leaving Tenko is never blocked by a format only Tenko reads: `kea-dhcp4` and `kea-dhcp6` start from the export and keep the clients' addresses. This section is for operators who leave Tenko or keep a Kea server as a fallback, and for reviewers of `tenko_dhcp::export::kea`. Sections 18.2 to 18.4 cover the `Dhcp4` document, section 18.5 the `Dhcp6` document of the DHCPv6 server of section 19, section 18.6 the tests of both.

### 18.1 Running it

```sh
tenko dhcp export --format kea --leases --out kea/   # the files below, in kea/
tenko dhcp export                                    # the whole answer as JSON, no leases
```

| File | What |
|---|---|
| `kea-dhcp4.json` | `{"Dhcp4": {..}}`, the configuration `kea-dhcp4 -c` reads; check it with `kea-dhcp4 -t kea-dhcp4.json` |
| `kea-leases4.csv` | with `--leases`: the memfile lease file; copy it to `/var/lib/kea/kea-leases4.csv` before Kea starts (Kea 2.6 accepts a lease file only in its data directory) |
| `kea-export-report.json` | the loss report, `{"entries": [..]}` with `location`, a stable `code` and an English `detail` per item, the shape the migration imports report in (`tenko_core::ir::LossReport`) |
| `kea-dhcp6.json` | when a scope is on an IPv6 prefix or the role has a DHCPv6 listener: `{"Dhcp6": {..}}`, the configuration `kea-dhcp6 -c` reads; check it with `kea-dhcp6 -t kea-dhcp6.json` (section 18.5) |
| `kea-leases6.csv` | with `--leases`, beside `kea-dhcp6.json`: the DHCPv6 memfile lease file, for `/var/lib/kea/kea-leases6.csv` |
| `kea-dhcp-ddns.json` | when a scope of either family writes names: a `{"DhcpDdns": {..}}` skeleton for `kea-dhcp-ddns`, which both servers send their name changes to |

Kea runs one daemon per family, each with its own file, so the export writes one document per family rather than one file with both; the loss report and the DDNS skeleton cover both. The route is `GET /api/v1/dhcp/export?format=kea` (`leases=false` leaves the lease files out; `leases` is true when absent): `dhcp4`, `dhcp6` (absent without DHCPv6), `leases4_csv`, `leases6_csv`, `dhcp_ddns` and `losses`. An unknown format answers 400 `dhcp.export.format`, a server without the DHCP configuration service 409 `dhcp.module.disabled`. The export is server-wide configuration and the leases are personal data: the caller needs `dhcp.read` on the `dhcp_scope` singleton (global roles only), and every export writes the audit record `dhcp.export` with the format, whether the leases were included, the number of scopes, lease rows and report entries. It reads every row at one revision; the listeners of both families come from the `dhcp` role when it runs in the process. The route writes `server-id` from the server DUID of the role's status; the lab node's default is a DUID-UUID, which Kea cannot hold, so its export reports `export.kea.v6.server_id.type` (section 18.5).

### 18.2 What translates

| Tenko | Kea 2.6 |
|---|---|
| Server lease times, T1 and T2 | Global `valid-lifetime`, `min-valid-lifetime`, `max-valid-lifetime`; `calculate-tee-times` with `t1-percent` 0.5 and `t2-percent` 0.875 (half and seven eighths), `renew-timer` and `rebind-timer` where T1 and T2 are set |
| `authoritative` | Global and per subnet; one value per shared network |
| Server, shared network, scope, pool and reservation options | `option-data` at the global, shared-network, subnet, pool and reservation levels, with Kea's names; text where Kea reads text (addresses, integers, booleans, names, printable strings without a comma), else hexadecimal wire data (`csv-format` false); option 54 from the scope's server identifier |
| Custom definitions | `option-def`; the catalog codes Kea 2.6 does not define (150 `tftp-server-address`, 209 to 211, 249, 252 `wpad`) get one when used |
| Scopes | `subnet4` entries numbered from 1 in network order, with `user-context` naming the Tenko prefix; a scope of a shared network inside its `shared-networks` entry |
| Pools | The `dhcp_pool` ranges without the exclusions (explicit ones, the `reserved` and `infrastructure` ranges, addresses of hosts that are not `dynamic`), split where a policy range begins or ends |
| Reservations | Per subnet, by `client-id` when the interface has one, else `hw-address`, with `ip-address`, the host name as `hostname`, the reservation's options; `host-reservation-identifiers` client identifier first, as Tenko looks up |
| Classes | A client class per class, `test` the OR of its matches (below) |
| Policies | A class per enabled policy (`policy.<name>`, `policy.<network>.<name>` for a scope's) with its condition as `test` and its lease times; its options in a second class `<policy>.options`, `only-if-required`, named in the `require-client-classes` of every subnet the policy applies to, in Tenko's order (the scope's policies by order, then the server's) |
| Policy ranges, pool and scope classes, restricted scopes | The `client-class` of each pool piece: the client of a range policy only from its range, other clients never from a policy's range, scope and pool classes, the allow class `tenko.allow` for restricted scopes; a combination is a class `admit.<n>` |
| Deny filters | Kea's `DROP` class, the OR of the patterns |
| Boot | `next-server` from option 150 (else 66 when it is an address), `boot-file-name` from option 67, at each level; options 66, 67 and 208 to 211 of a policy `always-send`; when any level sets option 67 the class `tenko.pxe` echoes option 60 `PXEClient` and sends option 43 `06 01 08 ff` (unless an option set holds 43), `tenko.http-boot` echoes `HTTPClient` |
| DDNS (ADR 0020) | Per subnet `ddns-send-updates`, `ddns-qualifying-suffix` (the forward zone, else the scope's option 15), `ddns-conflict-resolution-mode` (`check-with-dhcid` for `protect`, `no-check-with-dhcid` for `replace`), `ddns-override-client-update` and `ddns-override-no-update` (true unless `client_may_update_a`), `ddns-replace-client-name` `never`; global `ddns-send-updates` false and `dhcp-ddns` pointing at `kea-dhcp-ddns` on 127.0.0.1:53001; the skeleton lists the forward domains and the reverse domains of the scopes with PTR records on, with the scope's first option 6 server |
| Listeners | `interfaces-config`: relay listeners as `udp` sockets with `outbound-interface` `use-routing`, direct ones as `raw`; an interface name where the listener has one, else `*` |
| Leases | `kea-leases4.csv` (below) |

The match expressions of Kea's classification language:

| Match | `test` |
|---|---|
| Vendor class | `option[60].hex == 'PXEClient'`, a prefix `substring(option[60].hex,0,9) == 'PXEClient'` |
| User class | `option[77].hex == 'iPXE' or substring(option[77].hex,0,5) == 0x0469505845`: the whole value or its first RFC 3004 instance |
| MAC pattern | `pkt4.mac == 0x00005e005301`; with wildcards one `substring(pkt4.mac,i,n) == 0x..` per run of fixed octets |
| Client identifier | `option[61].hex == 0x01..` |
| Circuit-id, remote-id | `relay4[1].hex == ..`, `relay4[2].hex == ..` |
| Architecture | `substring(option[93].hex,0,2) == 0x0007 or ..` over the first four entries of option 93 |
| Host name | `lcase(option[12].text) == 'name'`, a prefix with `substring` |

A literal is quoted text when it is printable ASCII without a quote or a backslash, else hexadecimal. `and`, `or` and `not` join the terms of a policy; a term naming a deleted class is false (`not member('ALL')`), as in Tenko. Classes come in the order Kea needs (`member()` names only classes above it): `DROP`, `tenko.allow`, the boot classes, Tenko's classes by name, the policies, their option classes, then the pool and scope classes the subnets add.

**Precedence.** Kea ranks options host, pool, subnet, shared network, class, global; Tenko ranks host, policy, pool, scope, shared network, server. Where a policy that applies to a subnet sets a code the scope or its shared network also sets, the export moves that code from the subnet (and from the shared network, keeping it on the members that do not conflict) into the class `scope.<network>.defaults`, which the subnet requires after its policies' option classes: the first matching policy wins, then the scope's value, as in Tenko. Kea evaluates required classes after the address is chosen, so a policy's lease times and range sit on its first class, which Kea evaluates on arrival.

**The lease file.** Kea 2.6's memfile columns `address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id`. An `active` lease is state 0 with its client's hardware address and client identifier, the time from `cltt` to `ends` and the end; an `abandoned` one is state 1 (declined) without a client until its end; the other states hold no address and are left out. `fqdn_fwd` and `fqdn_rev` say whether the DDNS worker wrote the A and PTR records, `hostname` is the name written, else the client's; a comma is written `&#x2c` as Kea writes it.

### 18.3 The loss report

Every item Kea does not express as Tenko does is one entry; `location.sheet` names the item (`policy printers (192.0.2.64/26)`, `scope 192.0.2.128/26`).

| Code | What |
|---|---|
| `export.kea.scope.disabled` | A disabled scope is left out |
| `export.kea.scope.duplicate` | A second VRF's scope on the same network (Kea has no VRFs) |
| `export.kea.scope.restricted` | A restricted scope: its pools require `tenko.allow`, but Kea still answers other clients with a NAK or an INFORM reply |
| `export.kea.pool.lease` | A pool's own lease times (Kea's pools have none) |
| `export.kea.pool.precedence` | A pool option a policy also sets: Kea's pool level wins |
| `export.kea.class.partial`, `export.kea.policy.partial` | A user class matched beyond the first RFC 3004 instance |
| `export.kea.policy.disabled` | A disabled policy is left out |
| `export.kea.policy.class_missing` | A term names a deleted class |
| `export.kea.policy.ddns` | A policy's DDNS settings (Kea 2.6 sets DDNS per subnet) |
| `export.kea.policy.timers` | A policy's T1 and T2 |
| `export.kea.policy.lease_everywhere` | A scope policy's lease times also apply to matching clients of other subnets |
| `export.kea.policy.range` | A scope policy's range outside the scope's pools |
| `export.kea.filter.deny` | Deny filters became `DROP` |
| `export.kea.option.vendor_space` | Values of a vendor space (option 43 sub-options per vendor class) |
| `export.kea.option.subnet_mask` | Option 1 (Kea derives it) |
| `export.kea.reservation.dropped`, `export.kea.reservation.no_identity` | A reservation the image drops (IPAM-23) or cannot make (IPAM-18) |
| `export.kea.reservation.windows_key`, `.windows_key_partial` | A reservation by Windows' key (WP14.2). The role looks a client's reservation up in the order of section 9.1: its client identifier, then Windows' key (option 61 without its type octet, else the `chaddr`), then its MAC address, each step over every scope of the shared network first. Kea has no identifier for "any type octet": a key of six octets becomes a `hw-address`, which only a client of that hardware address gets (`windows_key_partial`); a key of another length is left out (`windows_key`), and so is a MAC reservation of the scope whose address bytes are a six-octet key there, since Kea refuses two hosts of one `hw-address` and the role serves the key's reservation first (`windows_key`, at the MAC reservation) |
| `export.kea.shared_network.authoritative` | Scopes of a shared network that differ in `authoritative` |
| `export.kea.interfaces.unknown`, `.address`, `.proxy` | No listeners known (the role does not run in the process), a relay listener bound to an address (Kea binds interfaces: write `<interface>/<address>`), a proxy DHCP listener |
| `export.kea.conflict_detection` | Conflict detection before an offer (Kea's core has none; its ping_check hook does) |
| `export.kea.history` | The lease history is not exported |
| `export.kea.ddns.ttl`, `.legacy_clients`, `.refuse_foreign`, `.reverse`, `.zone`, `.d2` | A TTL in seconds (Kea takes a share of the lease time), legacy clients off, foreign names refused, PTR records off in a shared reverse domain, no zone to name, and the `kea-dhcp-ddns` skeleton to complete (DNS servers, TSIG keys) |
| `export.kea.lease.scope` | Leases of scopes the export left out (either family) |

The codes of the `Dhcp6` document are in section 18.5; the scope, pool, reservation, listener, DDNS and lease codes above apply to DHCPv6 scopes too.

### 18.4 Verification

The unit tests in `crates/tenko-dhcp/src/export/kea/` cover the expressions, the options, the pools, the lab-shaped configuration with every level, class, policy and filter kind (including that every class a test, pool or subnet names is defined before it), the lease file and the report; `crates/tenko-api/tests/dhcp_export.rs` the route, its audit record and its errors; `crates/tenko/tests/acceptance_kea_export.rs` the command line through the binary. E30's DHCPv4 rows run in the compose lab (section 11, `deploy/compose/lab-dhcp`, profile `kea`, `kea.Dockerfile` with Kea 2.6 from Debian 13): after the other rows the smoke adds a policy with a DDNS action, exports with the leases, and checks:

| Row | Checks |
|---|---|
| `export.kea` | `kea-dhcp4 -t` accepts `kea-dhcp4.json` |
| `export.kea.report` | the report names the DDNS policy (`export.kea.policy.ddns`) |
| `export.kea.reservation` | with the node stopped, Kea on the node's address from the export gives client-lan its reservation `192.0.2.80` with options 3 and 6 |
| `export.kea.lease` | client-iot asks again (INIT-REBOOT) and keeps the address of its exported lease |

The DHCPv6 rows and tests are in section 18.6.

### 18.5 The DHCPv6 half

`tenko_dhcp::export::kea::v6` writes the DHCPv6 scopes of section 19 as the `Dhcp6` document, from the same image the engine serves from, so every address, lifetime and option is the one the engine would give. Classes and policies stay DHCPv4-only in Tenko (section 19), so the document has no client classes from them; the MAC filters, which the engine applies to DHCPv6 clients by their link-layer address, are the only classes it holds.

| Tenko | Kea 2.6 `Dhcp6` |
|---|---|
| Server lease times | Global `valid-lifetime`, `preferred-lifetime` (five eighths of valid), `renew-timer` and `rebind-timer` (half and four fifths of the preferred lifetime unless T1 or T2 is set, then the DHCPv4 rule scaled, both kept below the preferred lifetime), each with `min-` and `max-` set to the same value: the engine grants the configured lifetimes and none a client asks for |
| A scope's lease times and `v6.preferred_secs` | The same eight parameters per subnet, derived as the engine derives them (`v6::engine::alloc::lifetimes`; a property test holds the export's derivation to the engine's) |
| `v6.rapid_commit` | `rapid-commit` per subnet, true unless the scope turns it off (Kea's default is false) |
| `v6.interface_id` | `interface-id` of the subnet (Kea selects by it before the relay's link address, as the engine does); in a shared network on the shared network, the first one when the scopes differ (reported) |
| Relay link addresses | Nothing to write: the engine selects the scope whose network holds the link address of the relay on the client's link, and Kea selects the subnet whose prefix holds it, so no subnet needs Kea's `relay` list |
| A direct DHCPv6 listener | `interface` of the subnet whose network holds the listener's address (on its shared network when it has one; a shared network's own `interface` wins); Kea takes either `interface` or `interface-id`, so an Interface-Id beside an interface is reported |
| Server, shared network, scope, pool and reservation options | `option-data` at the global, shared-network, subnet, pool and reservation levels with Kea's DHCPv6 names (`dns-servers` 23, `domain-search` 24, `sntp-servers` 31, `ntp-server` 56, `bootfile-url` 59, `sol-max-rt` 82 and the rest of the catalog, every one defined by Kea 2.6); 23 and 24 `always-send`, as the engine sends them unasked; option 56 as hexadecimal wire data with one `NTP_SUBOPTION_SRV_ADDR` sub-option per address, the octets the engine sends (Kea defines it as an empty option over `v6-ntp-server-suboptions`); the `dhcp4` and vendor values of an option set are left out |
| Custom definitions of `dhcp6` | `option-def` of `Dhcp6`; the definitions of other spaces go to `Dhcp4` only |
| DHCPv6 scopes | `subnet6` entries numbered from 1 in network order, with `user-context` naming the Tenko prefix; a scope of a shared network inside its `shared-networks` entry |
| Pools | The `dhcp_pool` ranges without the exclusions (the image's merged list) and without the network's first address, the Subnet-Router anycast address the engine never leases; a restricted scope's pools require `tenko.allow` |
| Reservations | Per subnet, by `duid` when the interface has one, else `hw-address`, with `ip-addresses`, the host name as `hostname`, the interface's options; `host-reservation-identifiers` `duid` then `hw-address` and `mac-sources` `client-link-addr-option` then `duid`, so a reservation by MAC matches the address of the relay's option 79 (RFC 6939), else of a DUID-LLT or DUID-LL, as the engine reads it |
| Deny and allow filters | `DROP` and `tenko.allow`, each the OR of its patterns against the client's link-layer address: `relay6[0].option[79].hex` of hardware type 1 when the relay sent option 79, else the address of a DUID-LLT (`substring(option[1].hex,8,6)`) or DUID-LL (`substring(option[1].hex,4,6)`) |
| Server DUID | `server-id`: a DUID-LLT as type `LLT` with `htype`, `time` and `identifier`, a DUID-EN as `EN` with `enterprise-id`, a DUID-LL as `LL`; Kea holds no DUID-UUID, which is the derived default of `[dhcp.v6] server_duid` |
| Listeners | `interfaces-config`: a direct listener's interface; a relay listener bound to an address as `*` (reported: name it `<interface>/<address>`, the only form on which `kea-dhcp6` receives unicast) |
| DDNS | The parameters of section 18.2 per subnet; `ddns-qualifying-suffix` is the forward zone, else the first name of the scope's option 24, as the DDNS worker takes it; the skeleton gains the `ip6.arpa` reverse domain on the nibble boundary at or above the prefix length and the scope's first option 23 server; `Dhcp6` has its own `dhcp-ddns` to the same `kea-dhcp-ddns` |
| Leases | `kea-leases6.csv` (below) |
| Delegation pools (`IA_PD`, WP9.4) | `pd-pools` of the subnet of the pool's scope, each with `prefix`, `prefix-len` and `delegated-len`: the pool's prefixes of the delegated length without every prefix an excluded address lies in (the engine never delegates those), each run of delegable prefixes written as the fewest aligned prefixes that cover it, with the pool's options and, in a restricted scope, `client-class` `tenko.allow`; Kea, like the engine, offers a subnet's `pd-pools` to the clients of every subnet of its shared network |

**The lease file.** Kea 2.6's DHCPv6 memfile columns `address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,iaid,prefix_len,fqdn_fwd,fqdn_rev,hostname,hwaddr,state,user_context,hwtype,hwaddr_source,pool_id`. An `active` address lease is state 0, lease type 0 (`IA_NA`), prefix length 128, with the client's DUID and IAID, the times from `cltt` to `ends` (valid) and to `preferred_ends` (preferred) and the end; the link-layer address the engine learned is `hwaddr` with its hardware type and Kea's source bit (2 from the DUID, 8 from the relay's option); an `abandoned` lease is state 1 (declined) with Kea's empty DUID `00:00:00` until its end; an `active` delegated prefix is lease type 2 (`IA_PD`) with its first address, its delegated length as `prefix_len` and no name; the other states are left out. `fqdn_fwd` and `fqdn_rev` say whether the DDNS worker wrote the AAAA and PTR records, `hostname` is the name written, else the client's option 39 name, a comma written `&#x2c`.

**After the move.** Kea answers a client's RENEW only when it names Kea's server DUID. With `server-id` set from a DUID-LLT, DUID-EN or DUID-LL the clients renew with Kea as they did with Tenko; without it (a DUID-UUID, which is the default, or an export where the role does not run in the process; the route's export takes the role's server DUID since WP9.4) Kea makes a DUID-LLT of its own, the clients' RENEWs go unanswered, and at T2 they REBIND without a server identifier and Kea answers from the lease file, so they keep their addresses. Set `server-id` by hand from `[dhcp.v6] server_duid` to keep the renewals.

The codes of the `Dhcp6` document:

| Code | What |
|---|---|
| `export.kea.v6.classes` | Tenko's classes and policies (and the classes a DHCPv6 scope names) apply to DHCPv4 clients only; `Dhcp6` has no classes from them |
| `export.kea.v6.filters` | The MAC filters as `DROP` and `tenko.allow`: Kea reads option 79 of the relay nearest the server (`relay6[0]`), the engine that of the relay on the client's link, which differs only behind more than one relay |
| `export.kea.v6.server_id.unknown` | The server DUID is not known to the export (the dhcp role does not run in the process, or serves no DHCPv6): no `server-id` |
| `export.kea.v6.server_id.type` | A server DUID Kea's `server-id` cannot hold (DUID-UUID): no `server-id` |
| `export.kea.v6.interface_id` | An Interface-Id beside a direct interface, or several in one shared network |
| `export.kea.v6.interfaces.address` | A relay listener bound to an address: write `<interface>/<address>` in `interfaces-config` |

### 18.6 Verification of the DHCPv6 half

The unit tests in `crates/tenko-dhcp/src/export/kea/v6/tests.rs` export a configuration with every DHCPv6 level and setting (two single scopes, one restricted and selected by Interface-Id; a shared network on a direct link with two Interface-Ids; a disabled scope; reservations by DUID and by MAC with options; options 23, 24, 31, 56 and a custom definition; deny and allow filters; a class; leases active, declined, delegated, released and of a left-out scope) and compare it with the golden files `crates/tenko-dhcp/src/export/kea/fixtures/kea-dhcp6.json` and `kea-leases6.csv` (`KEA_GOLDEN=update` writes them anew for review in the diff); they check each mapping, the report and the server DUID types, and two property tests hold the lifetimes to the engine's and the pools to exactly the addresses the engine may lease. `crates/tenko-api/tests/dhcp_export.rs` checks the `Dhcp6` document and its lease file through the route, `crates/tenko/tests/acceptance_kea_export.rs` the two files through the binary. E30's DHCPv6 rows end the lab's round `dhcp6` (section 19, `ROUNDS=dhcp6`; the kea image holds `kea-dhcp6` too, `kea.sh 6` starts it, the compose service `kea6` of the profile `kea` runs it in the node's network namespace): after the other rows a DUID-EN client takes a lease on iot6 through `relay-test6`, the node exports with the leases, and the rows check:

| Row | Checks |
|---|---|
| `export.kea6` | `kea-dhcp6 -t` accepts `kea-dhcp6.json`, with `interfaces-config` naming the node's interface and address as the report asks |
| `export.kea6.golden` | `kea-dhcp6 -t` accepts the golden file of the unit tests |
| `export.kea6.report` | the report names the relay listener's address (`export.kea.v6.interfaces.address`) and the server DUID Kea cannot hold, the node's default DUID-UUID (`export.kea.v6.server_id.type`) |
| `export.kea6.reservation` | with the node stopped, `kea-dhcp6` on the node's addresses gives client-dhclient6 (dhclient -6 through dhcrelay) its reservation by DUID, `2001:db8:101::80`, with options 23, 24 and 56 |
| `export.kea6.lease` | the DUID-EN client asks again and keeps the address of its exported lease, which was not the pool's first address |

## 19. DHCPv6

WP9.1 adds DHCPv6 (RFC 8415) to the `dhcp` role: stateful addresses in `IA_NA`, relayed and direct clients, the DNS and NTP options, the client FQDN of RFC 4704, DUID reservations from IPAM and the client link-layer address of RFC 6939 for the correlation with the client's DHCPv4 lease (DHCP-09, DHCP-11, DHCP-13). It runs on the same configuration image, the same store and the same lease rules as DHCPv4: a DHCPv6 scope is an IPAM prefix with a DHCP policy, a lease is a row committed before the REPLY, and the role never reads the store while it answers. WP9.2 adds prefix delegation (`IA_PD`, sections 19.10 and 19.11) and the router advertisement check of DHCP-10 (section 19.12); temporary addresses (`IA_TA`) are not served. This section is for operators who serve IPv6 clients and for reviewers of `tenko_dhcp::v6`; the RFCs and their status are in [CONFORMANCE.md](CONFORMANCE.md).

### 19.1 The codec

`tenko_dhcp::v6` reads and writes DHCPv6 messages without allocating, in the manner of the DHCPv4 codec (section 1):

- **The view.** `Message::parse` checks the header of the message's type: the type and the three-octet transaction id of a client or server message, the type, the hop count, the link address and the peer address of a RELAY-FORW or RELAY-REPL (RFC 8415 sections 8 and 9). The options are walked when asked for; a malformed option ends the walk of its area there, the options before it stay readable, and `validate()` walks every option.
- **Nested options.** An `IA_NA` holds its IA Address options and a status, an IA Address its own status, a relay message the message it relays; `IaNa::addresses`, `IaAddress::status` and `Message::relay_message` read them from the same buffer.
- **The relay chain.** `RelayChain::parse` walks a RELAY-FORW inwards to the client's message, at most eight relays deep (`HOP_COUNT_LIMIT`, RFC 8415 section 7.6); a deeper chain or a RELAY-FORW without a Relay Message option is refused. The chain gives the link address of the innermost relay that sends one (a lightweight relay of RFC 6221 sends zero and the relay above it names the link), and the Interface-Id, the Remote-Id (RFC 4649) and the Client Link-Layer Address (RFC 6939) of the innermost relay that sends each.
- **The typed options.** DUIDs of the four types (DUID-LLT, DUID-EN, DUID-LL and DUID-UUID of RFC 6355, with their link-layer address, time, enterprise number or UUID), `IA_NA` and IA Address, `IA_PD` and IA Prefix (written with `begin_ia_pd` and `ia_prefix`, WP9.2), Status Code, the Option Request, Elapsed Time, Rapid Commit, Reconfigure Accept, the Client FQDN of RFC 4704, the Client Link-Layer Address of RFC 6939, the address lists of options 22, 23 and 31, the domain list of option 24 (uncompressed, RFC 3646 section 4), the NTP Server option of RFC 5908 with its sub-options, Remote-Id, User Class and Vendor Class.
- **The builder.** `MessageBuilder` writes the header and the options into a caller's buffer; an option that holds options is opened with `begin` and closed with `end`, which writes its length, so a RELAY-REPL around a RELAY-REPL around a REPLY with its `IA_NA`s is written outside in, in one pass. An option that does not fit returns `EncodeError::NoRoom` and leaves the message as it was; `rewind` takes back an opened option.
- **The flags of option 39.** RFC 4704 has the flags S (0x01), O (0x02) and N (0x04); option 81 of DHCPv4 has S, O, E (0x04) and N (0x08). `ClientFqdn::flags_v4` maps the DHCPv6 flags into the DHCPv4 layout, with E set since the name is always in the wire encoding, so the lease row and the DDNS rules read them one way.

The tests are `crates/tenko-dhcp/tests/dhcp6_codec.rs` (the fixtures in `fixtures/v6/`, annotated hex written from the RFC formats: SOLICITs as ISC dhclient and systemd-networkd send them, a REQUEST, RENEW, REBIND, RELEASE, DECLINE, CONFIRM and INFORMATION-REQUEST, relay chains one and two deep, a REPLY with the DNS and NTP options, a RELAY-REPL chain, and the malformed cases; every fixture written again through the builder octet for octet; loops over truncations, flips and random input), `tests/dhcp6_differential.rs` (the fixtures against `dhcproto`'s DHCPv6 decoder) and `tests/alloc6.rs` (no allocation from the parse to the hand-off of the change). The fuzz targets are `dhcp6_wire` (the whole message, the relay chain, every typed option, the domain list and the NTP option encoded again, and a REPLY built for every message that parses, which must read back) and `dhcp6_relay` (relay chains up to seven deep built from the input, their link address, Interface-Id and link-layer address, and the RELAY-REPL chain back with the Interface-Ids echoed), with seeds in `fuzz/seeds/`, in the weekly fuzz smoke (E31).

### 19.2 Scopes, pools and options

A DHCPv6 scope is a scope (section 3) on an IPAM prefix of role network that is IPv6: `POST /dhcp/scopes` names the prefix as for DHCPv4. Its pools are the prefix's IPAM ranges of role `dhcp_pool`, its exclusions the same as section 2 says (the explicit ones, the `reserved` and `infrastructure` ranges, the addresses of hosts that are not `dynamic`), plus the network's first address, the Subnet-Router anycast address (RFC 4291 section 2.6.1). The lease times are the valid lifetime: the pool's settings, else the range's `lease_secs`, else the scope's, else the server's. A scope on an IPv6 prefix also takes `v6` (refused on an IPv4 prefix, `dhcp.scope.invalid`):

| Field | Default | Meaning |
|---|---|---|
| `preferred_secs` | five eighths of the valid lifetime | The preferred lifetime, never above the valid lifetime |
| `rapid_commit` | true | Whether a SOLICIT with Rapid Commit gets a committed REPLY (RFC 8415 section 18.3.1) |
| `interface_id` | none | The relay Interface-Id (option 18, as text) that selects the scope before its link address does |

T1 and T2 are half and four fifths of the preferred lifetime (RFC 8415 section 21.4), or the scope's `t1_secs` and `t2_secs` scaled as in DHCPv4, and never above the preferred lifetime. `PATCH /dhcp/scopes/{prefix}` replaces `v6` whole, and `clear_v6` drops it; every scope item says its `family` (`v4` or `v6`).

The options of a DHCPv6 client are the values of space `dhcp6` in the same option sets (section 4): the server's, the shared network's and the scope's merged per code, the pool's, the reservation's. The built-in catalog (`tenko_core::dhcp::CATALOG_V6`) has, with Kea's names, 21 `sip-server-dns`, 22 `sip-server-addr`, 23 `dns-servers`, 24 `domain-search`, 27 and 28 the NIS servers, 29 and 30 the NIS domain names, 31 `sntp-servers`, 32 `information-refresh-time`, 41 and 42 the time zones, 56 `ntp-server`, 59 `bootfile-url`, 60 `bootfile-param`, 64 `aftr-name`, 82 `sol-max-rt` and 83 `inf-max-rt`. Option 56 holds the time servers' addresses in the option set; the server writes each as an `NTP_SUBOPTION_SRV_ADDR` sub-option (RFC 5908 section 4.1). The codes the server writes itself (`SERVER_MANAGED_V6`: the identifiers, the IAs and their addresses and prefixes, the option request, preference, elapsed time, relay message, authentication, server unicast, status code, rapid commit, Interface-Id, the reconfigure options, Remote-Id, client FQDN and client link-layer address) are refused in an option set, and a custom definition of a catalog code in `dhcp6` too.

Classes and policies (section 16) are DHCPv4 only. The MAC filters (section 6) hold for DHCPv6 clients by their link-layer address (19.4), and a restricted scope serves only clients an allow entry matches and clients with a reservation.

### 19.3 Reservations

A reservation of a DHCPv6 address is an IPv6 address of status `active` or `planned` of an interface of a `reserved` host inside a served DHCPv6 scope, as for DHCPv4 (section 12.1). It is keyed by the interface's DUID (IPAM's `Interface::duid`) when it has one, else by its MAC address, which the engine matches against the client's link-layer address; an interface with neither gives the IPAM-18 warning `no_identity`, and two reservations of one address or one key in a scope keep the first and report the second (IPAM-23). The reservation wins over the pool, its address is never offered to another client, and its options are the interface's option set. Its findings are the image's own (`Built::warnings6`), apart from the DHCPv4 ones.

### 19.4 The engine

`tenko_dhcp::v6::engine::handle` is a pure function of the image, the DHCPv6 lease table, the offers held, the request and the clock, as section 9 describes for DHCPv4:

- **The client.** Its DUID (option 1), which every message but an INFORMATION-REQUEST must carry; the IAID of each IA with the DUID is the identity of a binding. Its link-layer address comes from the Client Link-Layer Address option the relay on its link added (RFC 6939), else from its DUID-LLT or DUID-LL; a client with a DUID-EN or DUID-UUID behind a relay without RFC 6939 has none. The deny list drops a client whose MAC address it matches (DHCP-08).
- **The Server Identifier** (RFC 8415 section 16). SOLICIT, CONFIRM and REBIND must not carry one; REQUEST, RENEW, RELEASE and DECLINE must carry this server's; an INFORMATION-REQUEST may carry this server's. Any other message is ignored (`other_server` or `incomplete`). The server's DUID is `[dhcp.v6] server_duid`, else a DUID-UUID derived from the node identifier, which stays the same across restarts and differs between nodes.
- **The limits.** A DUID holds at most `addresses_per_duid` address bindings and `prefixes_per_duid` delegated prefixes in a scope, a scope holds at most `bindings_per_scope` rows, a scope answers at most `offers_per_second` SOLICITs of new clients a second, and a DECLINE counts in the DHCPv4 limit per client (sections 14.6 and 14.9).
- **The relays.** A RELAY-FORW is served only from a trusted relay agent, an inner relay that names a link only when the relay above it received its message from a trusted address, and only when every trusted relay of the chain is bound to the link of the scope selected (section 9.8); otherwise it is dropped as `untrusted_relay`.
- **The scope.** The relay's Interface-Id when a scope names it (the innermost relay that sends one first), else the link address of the innermost relay with one (RFC 6221), else, for a client on the listener's link, the listener's address. A message that is not relayed must come from a link-local address or an address of the listener's network, else it is dropped as `wrong_network` and named in `dhcp.client.wrong_network` (section 9.1). A scope of a shared network brings its siblings into the choice.
- **The address of an IA.** The client's reservation, its bound lease of the IA, an address it put in the IA when that one is free, then the pool: the walk starts where the hash of the IAID and the DUID points and looks at no more than 4,096 addresses from there, which in a pool of 2^64 addresses finds a free one at once. Free means inside a pool and not excluded, not another client's reservation, binding or offer, not an abandoned address (offered to nobody, the decliner included, until its hold ends), and not given to another IA of the same message.

| Request | Answer | Written |
|---|---|---|
| SOLICIT | ADVERTISE with an address per `IA_NA`, `NoAddrsAvail` for an IA without one; when no IA gets one, an ADVERTISE with the identifiers and a top-level `NoAddrsAvail` only (RFC 8415 section 18.3.9) | Nothing; the addresses are held for `[dhcp] offer_secs` |
| SOLICIT with Rapid Commit, where the scope allows it | REPLY with Rapid Commit after the commit | The bindings (`granted`, or `renewed` for the client's own) |
| REQUEST | REPLY after the commit; an IA that names an address off the link gets `NotOnLink` and no address, and binds nothing; a malformed IA Address option drops the message as `malformed`, as for CONFIRM (section 16); an IA without an address gets `NoAddrsAvail` and holds no address, not even its hint (RFC 8415 section 18.3.2) | `granted` or `renewed` |
| RENEW | REPLY after the commit with the binding's new lifetimes; an address of the IA that is not the client's binding or not on the link comes back with lifetimes of zero (RFC 8415 section 18.3.4); an IA without addresses and without a binding gets `NoBinding` | `renewed`, or `granted` for a lost binding taken back |
| REBIND | As RENEW, without a Server Identifier | `rebound` or `granted` |
| CONFIRM | REPLY with `Success` when every address of every IA is on the link, else `NotOnLink`, whatever the number of IAs; no reply without an address (RFC 8415 section 18.3.3), and none for a malformed IA or IA Address option (dropped as `malformed`, section 16) | Nothing |
| RELEASE | REPLY with `Success` after the commit; an IA the client holds nothing of gets `NoBinding` | `released`, ending now |
| DECLINE | As RELEASE | The address `abandoned` for `[dhcp.decline] hold_secs` |
| INFORMATION-REQUEST | REPLY with the options; one that carries an IA is ignored | Nothing |
| ADVERTISE, REPLY, RECONFIGURE, RELAY-REPL, other types | Ignored | Nothing |

A message changes at most eight bindings, its first eight IAs; the change of one message is one commit. The reply carries the server's DUID, the client's, the `IA_NA`s in the client's order with their addresses, one T1 and one T2 in every IA that holds an address or a prefix (the smallest of their own, RFC 8415 sections 18.1 and 18.3.2), a status where the table says, Rapid Commit, the Client FQDN (19.6), and the options the client asks for in its Option Request in its order from the most specific level that holds them, with 23 and 24 also when the client does not ask for them; an option that does not fit within 1,452 octets is left out whole, counted and named as in section 9.5, and each code goes out once. Through relays the reply is a RELAY-REPL per RELAY-FORW from the outermost in, each with the hop count, the link address and the peer address of its RELAY-FORW and its Interface-Id echoed (RFC 8415 section 19.3), sent to the address the outermost RELAY-FORW came from on `[dhcp.v6] relay_port` (547); a client on the listener's link gets the reply at its link-local address on `[dhcp.v6] client_port` (546).

While the store refuses lease writes (P3-Q14), a REQUEST, RENEW or REBIND of a binding the client holds is answered with the time the binding has left and nothing is written, a SOLICIT is answered only for a client with a bound lease, and everything else is dropped as `store_refused`. A client that sends to the server's unicast address without the Server Unicast option is served, not answered with `UseMulticast`: the listener does not learn whether a datagram was multicast (no `IPV6_PKTINFO`, as `IP_PKTINFO` in section 10.3), and in relay mode every request arrives unicast from the relay.

The tests are `crates/tenko-dhcp/tests/engine6.rs` (every message type, the lifetimes and T1 and T2, rapid commit allowed and refused, relay chains two deep with a lightweight relay, the Interface-Id selection, reservations by DUID and by MAC through RFC 6939, the filters, the Server Identifier rules, two IAs in one commit, the options 23, 24 and 56, option 39, the store refusal), `tests/engine6_server.rs` (a relay on loopback), `tests/image6.rs` (the image of the rows) and `tests/role6.rs` (the role with both families over the in-memory store).

### 19.5 Leases

A DHCPv6 lease is a row of `dhcp.leases6`, keyed by VRF and address (`tenko_core::dhcp::Lease6`): the address and its prefix length (128 for an address, the delegated length for a prefix keyed by its first address), `na` or `pd` (section 19.11), the scope, the IAID and the DUID, the link-layer address and its type, the binding state, the client's last transaction time, the ends of the valid and preferred lifetimes, the name of RFC 4704 and its flags (in the layout of option 81), the relay closest to the client (link address, peer address, hops, Interface-Id, Remote-Id), the grant time and the DDNS outcome. Each event is a row of `dhcp.history6` (key time, VRF, address), purged by the retention of section 8.5 with `dhcp.history`. Both tables are additive in data format 4; there is no `by_client` table, the role derives its client index from the rows.

The lease path is the one of section 8 for the other table: the engine's change (`PendingChange6`, every field inline) goes to `StoreLeases6`, whose committer builds one batch per change (the lease row; the history row follows from the family's asynchronous writer, section 8.8), proposes the batches concurrently with the changes that touch the same address or client one after another, applies a committed batch to the role's DHCPv6 table and only then completes the ticket; the worker sends the REPLY then. The DHCPv6 store shares the refusal gate of the DHCPv4 store, so one refusal closes both and one commit opens both. The leader service `dhcp.expiry6` writes the bindings past their valid lifetime and the abandoned addresses past their hold as `expired`, in batches under the leader fence, as `dhcp.expiry` does.

Unlike a DHCPv4 row, an ended DHCPv6 row is deleted. Nothing in an IPv6 network bounds the rows (section 14.9), and the role's table, the DDNS worker and IPAM's lease view each keep one entry per row. Each round of `dhcp.expiry6` deletes the released and expired rows, addresses and delegated prefixes, and the declined rows of a scope at its `bindings_per_scope` (section 14.9), whose names the DDNS worker holds on its own record (section 13.5: a row of an earlier version that still names some is deleted once the record took them in, and the worker removes them after the row is gone) and ended at least one round period (10 s) ago, which gives the worker the time to record names it was still writing when the row ended. A declined address is first held for `[dhcp.decline] hold_secs`, then expired, then deleted; in a scope at its ceiling its hold yields and it is deleted in the first round one period after the decline, its address then held for no client in the offer table until the hold would have ended. Each batch holds only the deletes, with the leader fence and the version of every row as preconditions, so a commit in between keeps its row and a deposed leader deletes nothing; it writes no history row and no audit record, and holds at most 1,024 deletes (`DELETES_PER_BATCH`), under 256 KiB. The history keeps the whole event of every binding (`dhcp.history6`, section 8.5), so `GET /dhcp/history` still shows it; the lease list, the Kea export (active and abandoned rows only) and the metric `tenko_dhcp_leases{state}` show the rows that are left. The deletion reaches the role's table at once, the DDNS worker's memory of the address when it reads the deleted row, and IPAM's lease view when it follows the change. A client that comes back gets its address from the hash of its IAID and DUID as before, the same address when no other client took it. While the clock guard holds the clock nothing is deleted.

The lease rows are the source of the IPAM facts of `dhcp:<node>` (section 12.3): the lease view gives the address fact of the IPv6 address with the client's MAC address from its link-layer address, and the name fact of RFC 4704. A device whose DHCPv4 lease and DHCPv6 lease name one MAC address shows both addresses in IPAM under that MAC (`GET /observations?mac=`), which is the correlation of DHCP-11; a client without a link-layer address (a DUID-EN behind a relay without RFC 6939) is not correlated.

### 19.6 DDNS

DHCPv6 leases take the path of section 13 through the same worker, `dhcp.ddns`, which follows `dhcp.leases6` beside `dhcp.leases`. A DHCPv6 lease with a name writes an AAAA record where a DHCPv4 lease writes an A record, a DHCID of identifier type 2 (the DUID, RFC 4701 section 3.3) at the forward name, and the PTR under `ip6.arpa` in the most specific reverse zone Tenko serves for the address. The name is the one of option 39 (RFC 4704), under the scope's forward zone; a DHCPv6 scope that names no forward zone takes the zone of the first name of its option 24. The reply's option 39 carries the flags of section 13.3 in the RFC 4704 layout: S when the server writes the AAAA record, none of S, O and N when the client writes it, N when DDNS is off. A client whose DHCPv4 identity is the RFC 4361 form of the same IAID and DUID gets the same DHCID for both families and holds one name with an A and an AAAA record; the DHCID goes with the last address record of either family. A dual-stack client whose DHCPv4 client identifier is its MAC address has another DHCID for each family, and name protection gives the name to whichever writes it first (RFC 4703 section 5.4 recommends RFC 4361 identifiers for dual-stack clients).

### 19.7 The listeners and the role

A `[dhcp] listen` entry with an IPv6 address is a DHCPv6 listener on `[dhcp.v6] port` (547):

| Mode | Linux | Windows |
|---|---|---|
| `relay` | Binds the unicast address on port 547: relay agents send their RELAY-FORW there. One `SO_REUSEPORT` socket per worker | The unicast address; one socket shared by the workers |
| `direct` | Binds `[::]:547` with `SO_BINDTODEVICE` to the entry's interface and joins `All_DHCP_Relay_Agents_and_Servers` (`ff02::1:2`) on it; the entry's address selects the scope of the link. One socket the workers share, since a multicast reaches every socket of a reuse-port group | Binds `[::]:547` and joins `ff02::1:2` on the system's default interface |

| Key | Default | Meaning |
|---|---|---|
| `[dhcp.v6] port` | 547 | The DHCPv6 server port |
| `[dhcp.v6] relay_port`, `client_port` | 547, 546 | Where replies to relay agents and to clients go |
| `[dhcp.v6] server_duid` | a DUID-UUID of the node | The server's DUID in hexadecimal, 3 to 130 octets |

`[dhcp] workers`, `offer_secs` and `[dhcp.decline] hold_secs` apply to both families. Port 547 is below 1024 like 67 and needs nothing more than `CAP_NET_BIND_SERVICE` in relay mode; direct mode needs the drop-in of section 10.4 for `SO_BINDTODEVICE`.

The role starts the DHCPv6 server after the DHCPv4 one, over the same image (a change of the configuration swaps the image of both, a snapshot install both tables with the images), and stops it with the DHCPv4 one. The ready line lists the DHCPv6 listeners. `GET /nodes/{id}/dhcp` reports the role; its report (`DhcpStatus`) holds `listeners6`, `scopes6` and `leases6` beside the DHCPv4 figures, and `serving` counts the listeners of both families; the API's answer carries the three as `listeners6`, `scopes6` and `leases6`, and (WP9.4) the router advertisement check as `ra` (section 19.12) and the DHCPv6 server's DUID in hexadecimal as `server_duid`. The metrics: `tenko_dhcp_packets_total{family="v6",type,outcome}` with the types `solicit`, `request`, `confirm`, `renew`, `rebind`, `release`, `decline`, `information-request` and `other`; `tenko_dhcp_leases{state}` counts the rows of both tables; `tenko_dhcp_dropped_total`, `tenko_dhcp_declines_total`, `tenko_dhcp_commit_duration_seconds` and `tenko_dhcp_exchange_duration_seconds` (`offer`: SOLICIT to ADVERTISE; `ack`: to a committed REPLY) count both families.

### 19.8 What the API and the UI show

The routes of section 7 read and write DHCPv6 scopes, pools (IPAM ranges, delegation pools among them: `GET /dhcp/pools` lists a `dhcp_pd_pool` range with its size in prefixes), exclusions and `dhcp6` option sets. The lease, history and utilization routes read the DHCPv4 tables only: a DHCPv6 scope's utilization reads zero, and the DHCPv6 leases are in the store, in the role's report counts, in the metrics and as IPAM observations. WP9.4 adds the DHCPv6 leases and history to the routes and the UI, the `v6` settings and the DHCPv6 catalog to the scope page and the option editor, and the DUID reservations to the host page. WP9.4 completes the read side for both families:

| Route | DHCPv6 |
|---|---|
| `GET /dhcp/leases`, `GET /nodes/{id}/dhcp/leases` | The DHCPv4 leases in address order, then the DHCPv6 leases of `dhcp.leases6`; each item says its `family`. A DHCPv6 item has `kind` (`na`; `pd` with WP9.2), `prefix_len`, `iaid`, `duid`, `link_layer`, `preferred_ends` and `relay6`, a DHCPv4 item its `client`; both have `mac` where the client's MAC address is known and `peer`, the client's lease of the other family with the same MAC address (an active one first, else the one that ends last: the correlation of DHCP-11). Filters `family` (`v4`, `v6`) and `duid` (hexadecimal) beside the others; `addr` matches the text of either family. Each family keeps its own cursor position: a page that ends in the DHCPv4 leases goes on there, and the DHCPv6 part starts once they are read |
| `GET /dhcp/leases/{addr}`, `POST /dhcp/leases/{addr}/release`, `POST /nodes/{id}/dhcp/leases/{addr}/release` | The address is either family; a DHCPv6 lease is released by the node command `dhcp.lease6.release` (the row `released`, a history row `reclaimed`, the IPAM facts expired in the same batch), audited as `dhcp.lease.release` as a DHCPv4 release is |
| `GET /dhcp/history`, `GET /nodes/{id}/dhcp/history` | `dhcp.history` and `dhcp.history6` merged newest first by the node command `dhcp.history.read`; a row of one table is answered only when no unread row of the other can be newer, so the order holds across pages. A DHCPv6 row has `duid`, `iaid` and `prefix_len`, and `mac` when the DUID is a DUID-LLT or DUID-LL (and, since WP9.4, the RFC 6939 address the row keeps). Filters `family`, `duid`, and `addr` of either family |
| `GET /dhcp/scopes/{prefix}/utilization` | A DHCPv6 scope counts its DHCPv6 leases over its pools (the Subnet-Router anycast address and the exclusions taken out); `family` says which, `pool_size` and `free` stop at 2^64 - 1, and `pool_bits` gives a pool of 2^32 addresses or more as a power of two. The scope items' `leases` count the active DHCPv6 leases of a DHCPv6 scope |
| `GET /nodes/{id}/dhcp` | `listeners6`, `scopes6` and `leases6` beside the DHCPv4 figures; `ra` and `server_duid` (WP9.4) |
| `GET /dhcp/leases` (WP9.4, `IA_PD`) | `kind` (`na`, `pd`) keeps one kind of DHCPv6 lease and leaves the DHCPv4 part out; `addr` that is an IPv6 address or prefix (`2001:db8:180::/48`, host bits ignored) also finds the DHCPv6 leases whose address or delegated prefix lies inside it and the delegated prefixes that hold it; a `pd` item has `address_lease`, the address lease (`na`) of the same DUID in the same VRF, active first |
| `GET /dhcp/history` (WP9.4) | A DHCPv6 row keeps the client's link-layer address (`Lease6Event::link_layer`, a serde default: a row written before reads as none), so `mac` names and the `mac` filter finds a client with a DUID-EN or DUID-UUID behind an RFC 6939 relay |
| `GET /dhcp/pools`, `GET /dhcp/scopes/{prefix}/utilization` (WP9.4) | Section 19.10 |
| `GET /dhcp/option-catalog` | Both spaces, `dhcp4` first, each by code: the DHCPv6 catalog and the server-managed DHCPv6 codes with Kea's names; `space` keeps one, another value answers 400 `sys.invalid_query`. An option set's `dhcp6` values are named by the catalog and typed as it says |

Every page read stays one node command row and one audit record `dhcp.lease.read`, with the new filters (`family`, `exact6`, `addr6`, `duid`) in its context. `tenko dhcp lease list` and `tenko dhcp history` take `--family v4|v6` and `--duid HEX` (and, WP9.4, `tenko dhcp lease list` takes `--kind na|pd`) and show the family and the MAC address; `lease show` and `lease release` take an IPv6 address. The tests are `crates/tenko-api/tests/dhcp_leases.rs` (both families through the routes over a role on the in-memory store: the correlation, the filters, the cursors across the two parts, the merged history and its pages, the utilization of a DHCPv6 scope and of a /64 pool, the node report, the release and its audit, the catalog and a typed `dhcp6` option set) and `crates/tenko-dhcp/tests/history_both.rs` (pages of every size over interleaved rows of both tables). Section 7 says what the UI shows.

### 19.9 The lab round `dhcp6`

`ROUNDS=dhcp6 bash deploy/compose/lab-dhcp/smoke.sh` runs E29's IA_NA, relay and correlation rows on a dual-stack topology of its own (`compose.dhcp6.yml`, `dhcp6.sh`; the lab's README has the commands): ISC's `dhcrelay -6` and `-4` relay the links `lan6` (`2001:db8:101::/64`) and `iot6` (`2001:db8:102::/64`) to the node's `2001:db8:100::10` and `192.0.2.10`; the clients are ISC's `dhclient -6` with a DUID-LL, systemd-networkd run on its own with Rapid Commit, and `relay-test6.py`, a relay agent written against RFC 8415 that sends chains two deep with a lightweight relay, the Client Link-Layer Address of RFC 6939 and option 39.

| Row | Checks |
|---|---|
| `v6.lease.dhclient` | dhclient -6 on lan6 gets an address of the pool through dhcrelay, with options 23, 24 and 56 |
| `v6.lease.iot` | dhclient -6 on iot6 gets an address of the iot6 pool: the relay's link address selects the scope |
| `v6.lease.networkd` | systemd-networkd gets an address of the pool with the DNS and NTP servers |
| `v6.rapid-commit` | networkd's SOLICIT is answered with a committed REPLY and no REQUEST follows |
| `v6.renew` | dhclient renews at T1 and keeps its address |
| `v6.interface-id` | a chain two deep whose outer link has no scope gets an address of the scope its Interface-Id names, the Interface-Id echoed |
| `v6.reservation` | an IPAM host of mode `reserved` with dhclient's DUID gets its reserved address |
| `v6.correlation.rfc6939`, `v6.correlation.duid` | the DHCPv4 and the DHCPv6 lease of one MAC address are both IPAM facts of that MAC, by RFC 6939 and by DUID-LL |
| `v6.fqdn` | option 39 gives the AAAA, the DHCID and the `ip6.arpa` PTR in Tenko's zones, of origin `dhcp` |
| `v6.release` | a RELEASE is answered and removes the names |
| `v6.pd` | dhclient -6 -P on lan6 gets a /60 of the delegation pool `2001:db8:180:100::/56` (the scope of `2001:db8:180::/48`, in lan6's shared network) through dhcrelay, and IPAM holds it as a `network` fact of source `dhcp:<node>` (WP9.2) |
| `v6.pd.release` | dhclient -6 -P -r: a RELEASE is answered and the fact of the prefix ends |
| `v6.ra.flags_off` | radvd on servers6, the node's own link, with M and O off and a scope on `2001:db8:100::/64`: the health view has `dhcp.ra.flags_off` naming the scope |
| `v6.ra.managed` | radvd with M on: the finding is gone and no other `dhcp.ra.*` finding names the link |
| `v6.ra.without_scope` | the scope disabled while M stays on: the health view has `dhcp.ra.managed_without_scope` |

For the RA rows the node runs the roles controller, dhcp and probe from `probe.Dockerfile`'s image: the binary of the Tenko image, the same bytes, with the file capability `cap_net_raw+ep` (Docker gives a container's non-root user no effective capability, so the lab does what `deploy/systemd/probe.conf` says for a system without systemd), `NET_RAW` in the container's bounding set and `no-new-privileges` off for that one container.

### 19.10 Delegation pools

A delegation pool (WP9.2, RFC 8415 section 6.3) is an IPAM range of role `dhcp_pd_pool` with a `delegated_len`: the length of the prefixes it hands to requesting routers. It is made and changed through the IPAM range routes (`POST /prefixes/{id}/ranges`, `PATCH /ranges/{id}`), like an address pool, and IPAM checks it there (`ipam.validation`, field `delegated_len` unless noted):

| Rule | Why |
|---|---|
| The range belongs to an IPv6 network (field `role` otherwise) | Ranges belong to networks (IPAM-02, `ipam.range.not_in_network`); delegation is DHCPv6 only |
| `delegated_len` is set, longer than the network's length and at most 64 | A pool hands out parts of its network; a /64 is one link (RFC 4291 section 2.5.1), and a /65 or longer prefix cannot carry SLAAC |
| The range starts on a boundary of `delegated_len` and ends at the last address of a prefix | Every delegated prefix is a whole prefix of the pool; the pool of a whole CIDR is the simple case |
| No overlap with another range of the network (`ipam.range.overlap`), no reservation inside it (`ipam.range.covers_reservation`, and `ipam.address.in_dhcp_pool` for a reserved address made inside it) | A delegated prefix never holds a pool's address or a reserved one (IPAM-23) |
| `delegated_len` on any other role is refused | A length means nothing for an address pool |

**What the API and the UI show** (WP9.4). `GET /dhcp/pools` lists a delegation pool with `role` `dhcp_pd_pool` and its `delegated_len` beside the address pools (`role` `dhcp_pool`); its `size` is the number of prefixes it may delegate, the prefixes an excluded address lies in taken out (`Scope6Image::delegable`, which a property test holds to the engine's `is_delegable`), and `leased` the active `pd` rows of the scope that are prefixes of the pool. The utilization of a DHCPv6 scope with delegation pools has a `pd` block with `pools`, `pool_size`, `leased`, `free` and `utilization` in prefixes; the address figures leave the delegated prefixes out. Section 7 says what the UI shows.

An address of IPAM inside a delegation pool is warned about (`ipam.address.in_range`) and its prefix is not delegated while the address is there; the scope's exclusions and its `reserved` and `infrastructure` ranges keep the prefixes they touch out the same way. The pool's settings (`PUT /dhcp/pools/{range}`: the lease times; its classes are kept and, like every class, DHCPv4 only) and its option set (owner `pool:<range>`) are those of an address pool, and its lease times give the valid lifetime of a prefix in the order of section 19.2.

**Where a pool is reached.** The pool serves the scope of its network and every scope of that scope's shared network. A link whose scope is a /64 therefore reaches a delegation network of its own (for example a /48 network with a scope and a pool, and no address pool) by putting both scopes in one shared network; a scope on a shorter network can hold its address pool and its delegation pool side by side. The scope that holds the pool is the binding's scope (`Lease6::scope`) and gives the DDNS settings (none apply to a prefix) and the options of the reply when no address was granted.

**Why a range.** The plan named a table `dhcp.pd_pools`. A range is the IPAM object for a part of a network that a service hands out: the IPAM tree, the overlap and reservation rules, the range routes, the pool settings and option sets of `dhcp.pools` and the Kea export's pool walk all take it as it is, and the UI shows it where the operator plans the space. A separate table would have needed its own routes, its own overlap rules against IPAM and its own place in the tree. The delegated length is a property of the pool's shape, so it lives on the range (`Range::delegated_len`, a serde default: a stored range without it reads as none) rather than in `dhcp.pools`, where a range without settings would have had no length.

Changing the delegated length of a pool with live bindings is allowed: a binding of the old length is no longer a prefix of the pool, so a renewal gets it back with lifetimes of zero and a prefix of the new length, and until the old bindings end the allocator does not see a new prefix that only overlaps an old one (it checks the prefix's first address). Change the length of a pool without bindings, or shrink the lifetimes first.

### 19.11 Prefix delegation in the engine

The engine reads the `IA_PD`s of a message after its `IA_NA`s; both share the eight bindings of a message (`MAX_BINDINGS`), and an IA past that is not answered. The prefix of an `IA_PD` (`alloc::pick_pd`) is the client's bound prefix of that IA, a prefix it put in the IA (an IA Prefix) when that one is a free prefix of a pool, then a walk over the pools that starts where the hash of the IAID and the DUID points and looks at no more than 4,096 prefixes per pool, the pools of a hinted length first (an IA Prefix of `::` with a length is a hint of the length only, RFC 8415 section 18.3.9). Free means: a prefix of a pool and not excluded, no other client's binding, no binding of an address, no abandoned row and no other client's offer at its first address, and not given to another IA of the message. There are no reservations of a delegated prefix: IPAM holds no intent that ties a prefix to an interface, so a router that must keep its prefix keeps it by renewing; a reservation of a prefix needs that intent first.

| Request | `IA_PD` answer | Written |
|---|---|---|
| SOLICIT | ADVERTISE with an IA Prefix per `IA_PD`, `NoPrefixAvail` inside an `IA_PD` without one; when no IA of a message with an `IA_PD` gets anything, an ADVERTISE with every IA and its status (RFC 8415 section 18.3.9) | Nothing; the prefixes are held for `[dhcp] offer_secs` |
| SOLICIT with Rapid Commit | REPLY after the commit | `granted` or `renewed`, kind `pd` |
| REQUEST | REPLY after the commit; `NoPrefixAvail` for an `IA_PD` without a prefix, which holds no prefix, not even its hint | `granted` or `renewed` |
| RENEW, REBIND | The binding's new lifetimes; a prefix of the IA that is not the client's binding comes back with lifetimes of zero (RFC 8415 section 18.3.4); an `IA_PD` with no prefix that cannot be served gets `NoBinding` | `renewed` or `rebound`, `granted` for a new one |
| RELEASE | `NoBinding` for an `IA_PD` the client holds nothing of | `released`, ending now |
| DECLINE, CONFIRM | The `IA_PD`s are left alone: both concern addresses (RFC 8415 sections 18.3.3 and 18.3.8) | Nothing for the prefixes |

A delegated prefix's lifetimes are the valid lifetime of the pool's lease times and the preferred lifetime and T1 and T2 of the scope that holds the pool (section 19.2); the `IA_PD` carries them as an `IA_NA` does. While the store refuses lease writes, a RENEW or REBIND of a bound prefix is answered for the time it has left and nothing is written, as for an address. The name of option 39 goes with an address: a message with `IA_PD`s only writes no name and answers no option 39.

**The binding.** A delegated prefix is a row of `dhcp.leases6` of kind `pd`, keyed by its VRF and its first address, with `prefix_len` the delegated length; its history rows, its commit before the REPLY through `StoreLeases6`, the refusal gate and `dhcp.expiry6` are those of an address. The role's client index is kept per kind (`Lease6Table::by_client(scope, kind, identity)`): RFC 8415 section 12 makes an IAID unique among the IAs of one type only, so a router's `IA_NA` and `IA_PD` may share IAID 1, and one never finds the other. The store refuses a change that would give one kind's row to the other.

**What IPAM shows.** The lease view gives, for a bound prefix, the fact `Observed::Network` of source `dhcp:<node>` with the prefix as its subnet, named `delegated to <MAC>` (or `delegated to DUID <hex>` without a link-layer address), under the subject `network:dhcp-pd/<vrf>/<prefix>/<len>`; it ends when the binding ends and at once on a release. An address fact would have told the reconciler that the prefix's first address is in use by the router's MAC, which it is not, and its rules would have proposed a host for it; the reconciler reads network facts of network controllers only, so the delegation stays an observation under the delegation network in `GET /observations?type=network` and opens no proposal. The DDNS worker leaves rows of kind `pd` alone.

### 19.12 The router advertisement check (DHCP-10)

IPv6 hosts learn from the router advertisements of their link (RFC 4861 section 4.2) whether to ask DHCPv6 at all: the M flag (managed address configuration) for addresses, the O flag (other configuration) for the other options only. A DHCPv6 scope on a link whose routers set neither serves nobody, and a router that sets M on a link without a scope sends its hosts to a server that does not answer. **DHCPv6 never sets a default route:** the default route comes from the advertisements' router lifetime, so a host needs the advertisements even when DHCPv6 gives its address; Tenko has no option for a route and sends none.

**What runs.** With a `probe` role in the process the `dhcp` role starts `tenko_dhcp::ra::run`: a raw ICMPv6 socket (`tenko_scan::ra::RaSocket`, Linux) hears every advertisement the host receives, with the interface it came in on, and a Router Solicitation on every link with an IPv6 address at the start and every ten minutes asks the routers to answer at once. The socket needs `CAP_NET_RAW`, which `deploy/systemd/probe.conf` grants with the probe role (as for ARP); an unprivileged ICMPv6 datagram socket receives echo replies only and cannot replace it. Without the capability the role says so once in its log, the check is `unavailable`, and while DHCPv6 scopes exist the health view shows `dhcp.ra.unchecked`. No other capability is used, and without a probe role the check is `off` and shows nothing. On Windows the check is unavailable.

**What it keeps.** Per link and router the last advertisement's flags, router lifetime and prefixes (the prefix information options; prefixes shorter than /16 are left out), and the node's own IPv6 networks on the link; at most 16 routers per link and 1,024 in all, the oldest going first, so a host that sends advertisements from many addresses cannot grow it; a router not heard for an hour is forgotten (RFC 4861 allows at most 1,800 seconds between unsolicited advertisements). The parser (`tenko_scan::ra::RouterAdvert`) allocates nothing and refuses what RFC 4861 section 6.1.2 says a host discards: a message shorter than its fixed part, a code other than 0, an option of length zero or past the end, a source that is not link-local. It has the fuzz target `scan_ra`.

**What it finds.** A link's flags are those of any of its routers; its scopes are the enabled DHCPv6 scopes whose network overlaps a prefix its routers advertise or a network of the node's own addresses on it. The findings are health rows of `GET /system/status`, with the parameters `node`, `interface`, `routers` and `scopes` or `prefixes`:

| Code | When | Severity |
|---|---|---|
| `dhcp.ra.flags_off` | The link has a scope and its advertisements set neither M nor O | warning |
| `dhcp.ra.other_only` | O without M while a scope of the link has address pools: hosts ask for options only (stateless DHCPv6 may be meant) | info |
| `dhcp.ra.managed_without_scope` | M is set and no enabled scope covers the link | warning |
| `dhcp.ra.unchecked` | The socket cannot be opened (no `CAP_NET_RAW`, or not Linux) and DHCPv6 scopes exist | info |

The role's report carries the check's state (`off`, `unavailable`, `watching`), the links heard with their routers, flags, prefixes and scopes, and the findings (`DhcpStatus::ra`); `GET /nodes/{id}/dhcp` answers them as `ra` (`check`, `reason` when unavailable, `links` with `interface`, `routers`, `managed`, `other`, `prefixes`, `scopes` and `seen`, `findings` with `code`, `interface`, `detail` and `params`), and the UI shows them on the leases page and the health rows on the Nodes page (section 7). The check sees the links this node is on: a relayed link's advertisements reach a probe on that link, which in this phase is a probe in the same process as the `dhcp` role. A delegating router's own `IA_PD` request does not depend on the flags of its upstream link (RFC 7084 requests prefixes either way), so the check does not judge delegation pools.

The tests are `crates/tenko-scan/tests/ra.rs` (the fixtures in `tests/fixtures/ra/`: advertisements as radvd and home routers send them, with RDNSS, DNSSL, MTU and the source link-layer option, and the malformed cases; truncations and every octet flipped), `crates/tenko-dhcp/tests/ra.rs` (every finding and its counter-case, the limits and the forgetting of the watch, the report of a check that cannot run), `crates/tenko-api/tests/system_dhcp_ra.rs` (the health rows and their severities), `crates/tenko-dhcp/tests/engine6_pd.rs` (every message with `IA_PD`, hints, exhaustion, exclusions, shared networks, the store refusal), `tests/lease6_index.rs` (the client index per kind), `crates/tenko-ipam/tests/delegation.rs` (the range rules), the delegation pools of the reference image in `src/config/image_tests.rs`, and the network fact in `crates/tenko-ipam/src/observe/dhcp/tests.rs`; the lab rows of section 19.9.
