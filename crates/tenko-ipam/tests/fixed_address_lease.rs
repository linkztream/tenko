//! A fixed address is never written over another device's lease: the refusal
//! `ipam.address.leased`, the warnings `ipam.address.abandoned` and `dhcp.reservation.leased`,
//! next free and a host's reinstatement, through `IpamService` over the real tables. Judged from
//! the rule's own tables, which stand here as text: one line, one case. And
//! `dhcp.reservation.duplicate`: a device with two addresses reserved in a network gets one.
//!
//! Device 1 is the one IPAM registers, device 9 another one. The time is the request's own, so no
//! case depends on the machine's clock. Documentation addresses (RFC 5737, RFC 3849) and MACs
//! (RFC 7042).

mod common;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use common::{fetch, person, revision_of, service};
use serde_json::{Value, json};
use tenko_core::{
    AddressId, HostId, InterfaceId, MirrorId, ObjectRef, PrefixId, RangeId, RequestCtx, Timestamp,
    VrfId,
    clock::testing::hold_jump,
    dhcp::{
        DdnsPolicy, Lease, Lease6,
        tables::{LEASES, LEASES6, SCOPES},
    },
    ipam::{Address, Host, Prefix, Stamp},
};
use tenko_ipam::{
    Applied, IpamCommand, IpamError, IpamService, PlanOptions, reserve::ReservationCheck,
};
use tenko_store::{MemStore, ReadViewExt as _, Store as _, StoreError, WriteBatch};

const LEASED: &str = "ipam.address.leased";
const ABANDONED: &str = "ipam.address.abandoned";
const RESERVED_OVER: &str = "dhcp.reservation.leased";
const DUPLICATE: &str = "dhcp.reservation.duplicate";

/// `secs` from the time of every request.
fn at(secs: i64) -> Timestamp {
    let now: Timestamp = "2026-12-28T12:00:00Z".parse().expect("time");
    Timestamp::from_unix_nanos(now.unix_nanos() + i128::from(secs) * 1_000_000_000).expect("time")
}

fn cx() -> RequestCtx {
    person().at(at(0))
}

/// The value of `key=value` in `words`.
fn word<'a>(words: &'a str, key: &str) -> Option<&'a str> {
    (words.split(' ').filter_map(|word| word.split_once('=')))
        .find_map(|(k, v)| (k == key).then_some(v))
}

/// The identity `words` give an interface: `mac=` and `duid=` name a device, `id=` is a client
/// identifier.
fn identity(words: &str) -> Value {
    json!({
        "mac": word(words, "mac").map(|k| format!("00:00:5e:00:53:0{k}")),
        "duid": word(words, "duid").map(|k| format!("0003000100005e00530{k}")),
        "client_id": word(words, "id"),
    })
}

/// The verbs of the cases: the name, the operation and its arguments.
const VERBS: &str = r#"
    host          create_host        {"id": "$HOST", "name": "nas01", "mode": "$WORD", "interfaces": [{"id": "$INTERFACE", "name": "eth0", $IDENTITY}]}
    second-host   create_host        {"name": "nas02", "mode": "$WORD", "interfaces": [{"id": "$OTHER", "name": "eth0", $IDENTITY}]}
    unbound       create_address     {"id": "$ADDRESS", "ip": "$IP"}
    bound         create_address     {"id": "$ADDRESS", "ip": "$IP", "interface": "$INTERFACE"}
    second        create_address     {"id": "$SECOND", "ip": "$IP", "interface": "$INTERFACE"}
    port          create_interface   {"id": "$OTHER", "host": "$HOST", "name": "eth1", $IDENTITY}
    on-port       create_address     {"id": "$SECOND", "ip": "$IP", "interface": "$OTHER"}
    move          update_address     {"id": "$ADDRESS", "patch": {"ip": "$IP"}}
    bind          update_address     {"id": "$ADDRESS", "patch": {"interface": "$INTERFACE"}}
    rebind        update_address     {"id": "$ADDRESS", "patch": {"interface": "$OTHER"}}
    unbind        update_address     {"id": "$ADDRESS", "patch": {"interface": null}}
    status        update_address     {"id": "$ADDRESS", "patch": {"status": "$WORD"}}
    dns           update_address     {"id": "$ADDRESS", "patch": {"dns_name": "$WORD"}}
    describe      update_address     {"id": "$ADDRESS", "patch": {"description": "$WORD"}}
    identity      update_interface   {"id": "$INTERFACE", "patch": {$IDENTITY}}
    rename        update_host        {"id": "$HOST", "patch": {"name": "$WORD"}}
    patch-mode    update_host        {"id": "$HOST", "patch": {"mode": "$WORD"}}
    mode          set_mode           {"host": "$HOST", "mode": "$WORD"}
    decommission  decommission_host  {"host": "$HOST"}
    reinstate     reinstate_host     {"host": "$HOST"}
    delete        delete             {"object": $OBJECT, "cascade": true}
    restore       restore            {"object": $OBJECT}
    next          allocate_address   {"prefix": "$PREFIX"}
    next-in-pool  allocate_address   {"prefix": "$PREFIX", "range": "$POOL"}
"#;

/// A network with a scope and a pool `.100` to `.199` (`::100` to `::199` with `six`), a second
/// one without a scope, and the identifiers the lines use.
struct World {
    six: bool,
    service: Arc<IpamService>,
    store: MemStore,
    vrf: VrfId,
    prefix: PrefixId,
    pool: RangeId,
    apart: PrefixId,
    host: HostId,
    interface: InterfaceId,
    /// The interface of the second host, or the second one of the first; its id is the later one.
    other: InterfaceId,
    address: AddressId,
    /// The later id.
    second: AddressId,
}

impl World {
    async fn new(six: bool) -> Self {
        let (service, store) = service();
        let mut interfaces = [(); 2].map(|()| InterfaceId::generate());
        let mut addresses = [(); 2].map(|()| AddressId::generate());
        interfaces.sort_unstable();
        addresses.sort_unstable();
        let mut world = Self {
            six,
            service,
            store,
            vrf: VrfId::generate(),
            prefix: PrefixId::generate(),
            pool: RangeId::generate(),
            apart: PrefixId::generate(),
            host: HostId::generate(),
            interface: interfaces[0],
            other: interfaces[1],
            address: addresses[0],
            second: addresses[1],
        };
        let prefix = world.prefix;
        let bits = if six { 64 } else { 24 };
        let [net, other] = ["0", "apart0"].map(|last| format!("{}/{bits}", world.ip(last)));
        let setup = json!([
            { "op": "create_prefix", "args": { "id": prefix, "cidr": net } },
            { "op": "create_prefix", "args": { "id": world.apart, "cidr": other } },
            { "op": "create_range", "args": { "id": world.pool, "prefix": prefix, "role": "dhcp_pool",
                "first": world.ip("100"), "last": world.ip("199") } },
        ]);
        let setup: Vec<IpamCommand> = serde_json::from_value(setup).expect("commands");
        world.execute(&setup).await.expect("the networks");
        world.vrf = fetch::<Prefix>(&world.service, prefix).await.vrf;
        let stamp = Stamp::new(at(0), cx().principal);
        let scope = json!({ "prefix": prefix, "ddns": DdnsPolicy::default(), "created": stamp, "updated": stamp });
        let scope = serde_json::from_value(scope).expect("a scope");
        let mut batch = WriteBatch::for_request(&cx());
        batch.put_typed(&SCOPES, &prefix, &scope).expect("a row");
        world.store.propose(batch).await.expect("the scope");
        world
    }

    /// The address that ends in `last`, in the second network after `apart`.
    fn ip(&self, last: &str) -> String {
        match (self.six, last.strip_prefix("apart")) {
            (false, None) => format!("192.0.2.{last}"),
            (false, Some(last)) => format!("198.51.100.{last}"),
            (true, None) => format!("2001:db8:1::{last}"),
            (true, Some(last)) => format!("2001:db8:2::{last}"),
        }
    }

    /// The command of one line of a case: a verb of [`VERBS`] and what it names or sets.
    fn command(&self, line: &str) -> IpamCommand {
        let (verb, rest) = line.split_once(' ').unwrap_or((line, ""));
        let word = rest.split(' ').next().unwrap_or_default();
        let known = |line: &&str| line.trim().split(' ').next() == Some(verb);
        let template = VERBS.lines().find(known).expect(line).trim();
        let (_, template) = template.split_once(' ').expect("an operation");
        let (op, args) = template.trim().split_once(' ').expect("arguments");
        let object = match word {
            "address" => ObjectRef::from(self.address),
            "interface" => self.interface.into(),
            "host" => self.host.into(),
            _ => self.apart.into(),
        };
        let identity = identity(rest).to_string();
        let args = [
            ("$ADDRESS", self.address.to_string()),
            ("$SECOND", self.second.to_string()),
            ("$INTERFACE", self.interface.to_string()),
            ("$OTHER", self.other.to_string()),
            ("$HOST", self.host.to_string()),
            ("$PREFIX", self.prefix.to_string()),
            ("$POOL", self.pool.to_string()),
            ("$OBJECT", json!(object).to_string()),
            ("$IDENTITY", identity.trim_matches(['{', '}']).to_owned()),
            ("$IP", self.ip(word)),
            ("$WORD", word.to_owned()),
        ]
        .iter()
        .fold(args.to_owned(), |args, (name, value)| {
            args.replace(name, value)
        });
        serde_json::from_str(&format!(r#"{{ "op": "{op}", "args": {args} }}"#)).expect(line)
    }

    async fn execute(&self, commands: &[IpamCommand]) -> Result<Applied, IpamError> {
        let options = PlanOptions::default();
        self.service.execute(commands, &cx(), &options).await
    }

    /// Runs the lines, each in a plan of its own; what the last one wrote.
    async fn run(&self, lines: &str) -> Option<Applied> {
        let mut last = None;
        for line in lines.split("; ").filter(|line| !line.is_empty()) {
            last = Some(self.execute(&[self.command(line)]).await.expect(line));
        }
        last
    }

    /// Writes the lease row at `ip`.
    async fn row(&self, ip: &str, client: &str, ends: i64) {
        let batch = self.lease(ip, client, ends);
        self.store.propose(batch).await.expect("the lease");
    }

    /// The write of the lease row at `ip`: `client` is its state and its device's `mac=`, `duid=`
    /// and `id=`, with `adopted` a takeover's mark; it is an hour old and ends `ends` seconds from
    /// now.
    fn lease(&self, ip: &str, client: &str, ends: i64) -> WriteBatch {
        let state = client.split(' ').next().expect("a state");
        let device = identity(client);
        let hardware = (device["mac"].as_str()).map(|mac| mac.replace(':', ""));
        let mut batch = WriteBatch::for_request(&cx());
        if self.six {
            // A row without `duid=` is of a client whose DUID names no MAC address.
            let duid = device["duid"].as_str().unwrap_or("0002000000090a0b");
            let row: Lease6 = serde_json::from_value(json!({
                "addr": ip, "prefix_len": 128, "kind": "na", "vrf": self.vrf, "scope": self.prefix,
                "iaid": 1, "duid": duid, "link_layer": hardware, "link_layer_type": 1, "state": state,
                "cltt": at(-3_600), "ends": at(ends), "preferred_ends": at(ends), "node": 1,
            }))
            .expect("a row");
            batch.put_typed(&LEASES6, &(self.vrf, row.addr6()), &row)
        } else {
            let mark = json!({ "mirror": MirrorId::generate(), "sequence": 1, "guessed": true });
            let row: Lease = serde_json::from_value(json!({
                "addr": ip, "vrf": self.vrf, "scope": self.prefix, "state": state,
                "client": { "htype": u8::from(hardware.is_some()), "chaddr": hardware.unwrap_or_default(),
                    "client_id": device["client_id"] },
                "cltt": at(-3_600), "ends": at(ends), "node": 1,
                "adopted": client.ends_with(" adopted").then_some(mark),
            }))
            .expect("a row");
            batch.put_typed(&LEASES, &(self.vrf, row.addr), &row)
        }
        .expect("a row");
        batch
    }

    /// How `act` ends over the row at `ip` that ends in `ends` seconds: `saved`, the code of the
    /// rule's warning, or `refused` as the contract says it, by a dry run and for real, with
    /// nothing written. Anything else is told as it is.
    async fn end(&self, act: &str, ip: &str, ends: i64) -> String {
        let act = [self.command(act)];
        let before = revision_of(&self.store);
        let (cx, options) = (cx(), PlanOptions::default());
        let dry = self.service.preview(&act, &cx, &options, None).await;
        let (dry, real) = (dry.map(drop), self.execute(&act).await);
        let named = [("ip", ip.to_owned()), ("until", at(ends).to_string())];
        let named = BTreeMap::from(named.map(|(name, value)| (name.to_owned(), value)));
        let told = |error: &IpamError| {
            let e = error.coded();
            let fields: Vec<_> = e.errors.iter().map(|e| e.field.as_str()).collect();
            e.code == LEASED && e.status == 409 && e.params == named && fields == ["ip"]
        };
        match (&dry, &real) {
            (Err(dry), Err(real)) if told(dry) && told(real) => {
                assert_eq!(revision_of(&self.store), before, "refused, and written");
                "refused".to_owned()
            }
            (Ok(()), Ok(applied)) => {
                let ours = |code: &str| [ABANDONED, RESERVED_OVER].contains(&code);
                let warnings: Vec<_> = applied.warnings.iter().filter(|w| ours(&w.code)).collect();
                match warnings[..] {
                    [] => "saved".to_owned(),
                    [w] if w.params == named && !w.requires_ack => w.code.clone(),
                    _ => format!("{warnings:?}"),
                }
            }
            _ => format!("dry run {dry:?}, then {real:?}"),
        }
    }
}

/// Runs every case of `table`, one a line: the family, what stands before the lease row, the
/// write, the row's client and its end in seconds, and how it ends, separated by `|`. The address
/// is the one that ends in 150.
async fn judge(table: &str) {
    let mut wrong = Vec::new();
    for line in table.lines().filter(|line| line.contains('|')) {
        let cells: Vec<_> = line.split('|').map(str::trim).collect();
        let [family, setup, act, client, ends, expected] = cells[..] else {
            panic!("six cells: {line}");
        };
        let world = World::new(family == "v6").await;
        let ip = world.ip(["150", "apart150"][usize::from(setup.contains("apart"))]);
        let ends = ends.parse().expect("seconds");
        world.run(setup).await;
        world.row(&ip, client, ends).await;
        let end = world.end(act, &ip, ends).await;
        if end != expected {
            wrong.push(format!("{}: {end}", line.trim()));
        }
    }
    let count = wrong.len();
    assert!(wrong.is_empty(), "{count} cases:\n{}", wrong.join("\n"));
}

/// The ways in: what stands before, and the write that takes the address. `ID` is an identity of
/// the family, `NONE` what leaves the interface none for it (in IPv4 a DUID alone is none).
const TAKES: &str = "
                                                | unbound 150
    host static ID                              | bound 150
    host unmanaged ID                           | bound 150
    host static ID; bound 20                    | move 150
    host static ID; unbound 150                 | bind
    host dynamic ID; bound 150                  | mode static
    host dynamic ID; bound 150                  | patch-mode static
    host reserved ID; bound 150                 | mode unmanaged
    unbound 150; delete address                 | restore address
    host static ID; bound 150; delete interface | restore interface
    host static ID; bound 150; delete host      | restore host
    host reserved ID; bound 150                 | identity NONE
    host reserved ID; bound 150                 | status deprecated
    unbound apart150; delete prefix             | restore prefix
";

/// Every way in, of both families, over the lease of device 9, with the cells after the client.
fn takes(end: &str) -> String {
    let mut table = Vec::new();
    for (family, id, none) in [("v4", "mac=1", "duid=1"), ("v6", "duid=1", "")] {
        let ways = TAKES.replace("ID", id).replace("NONE", none);
        for way in ways.lines().filter(|way| way.contains('|')) {
            table.push(format!("{family} | {way} | active duid=9 mac=9 | {end}"));
        }
    }
    table.join("\n")
}

#[tokio::test]
async fn t1_no_way_in_takes_an_address_another_device_has_on_lease() {
    judge(&takes("3600 | refused")).await;
}

/// `ip` names at most twenty addresses, `more` counts the rest, `until` is the latest end.
#[tokio::test]
async fn t1_a_plan_names_all_the_addresses_it_is_refused_for() {
    let create = |ip: &String| json!({ "op": "create_address", "args": { "ip": ip } });
    for (count, more) in [(3_u8, None), (20, None), (22, Some("2"))] {
        let world = World::new(false).await;
        let mut ips: Vec<_> = (150..150 + count)
            .map(|n| world.ip(&n.to_string()))
            .collect();
        for (ends, ip) in (3_600..).zip(&ips) {
            world.row(ip, "active mac=9", ends).await;
        }
        ips.push(world.ip("20"));
        let act = serde_json::from_value(ips.iter().map(create).collect());
        let act: Vec<IpamCommand> = act.expect("commands");
        let error = world.execute(&act).await.expect_err("leased addresses");
        assert_eq!(error.code_str(), LEASED, "{error:?}");
        let params = &error.coded().params;
        let named: BTreeSet<_> = params["ip"].split(',').map(str::trim).collect();
        assert_eq!(named.len(), usize::from(count.min(20)), "{named:?}");
        let leased = |ip: &&str| *ip != world.ip("20") && ips.iter().any(|known| known == ip);
        assert!(named.iter().all(leased), "{named:?}");
        assert_eq!(params.get("more").map(String::as_str), more);
        assert_eq!(params["until"], at(3_599 + i64::from(count)).to_string());
    }
}

#[tokio::test]
async fn t1b_next_free_skips_an_address_another_device_has_on_lease() {
    let next = async |world: &World, line: &str| {
        let applied = world.run(line).await.expect("a next free address");
        let id = AddressId::from(applied.results[0].id);
        fetch::<Address>(&world.service, id).await.ip.to_string()
    };
    for (six, line) in [false, true]
        .into_iter()
        .flat_map(|six| [(six, "next"), (six, "next-in-pool")])
    {
        let free = World::new(six).await;
        let (first, second) = (next(&free, line).await, next(&free, line).await);
        let world = World::new(six).await;
        world.row(&first, "active duid=9 mac=9", 3_600).await;
        assert_eq!(
            next(&world, line).await,
            second,
            "{line}: {first} is leased"
        );
    }
}

/// A new reservation, and one whose client is another one, over each row; the last way changes
/// nothing of the reservation. In DHCPv6 an abandoned row names the client that declined, so it
/// warns for that one too.
#[tokio::test]
async fn t2_a_new_reservation_over_anothers_row_is_saved_and_warns() {
    let mut table = Vec::new();
    for (family, client, end) in [
        ("v4", "active mac=9", RESERVED_OVER),
        ("v4", "active mac=1", "saved"),
        ("v4", "abandoned", ABANDONED),
        ("v4", "abandoned mac=1", "saved"),
        ("v6", "active duid=9 mac=9", RESERVED_OVER),
        ("v6", "active duid=1 mac=1", "saved"),
        ("v6", "abandoned duid=9 mac=9", ABANDONED),
        ("v6", "abandoned duid=1 mac=1", ABANDONED),
    ] {
        for (way, end) in [
            ("host reserved mac=1 | bound 150", end),
            ("host reserved mac=3; bound 150 | identity mac=1", end),
            ("host dynamic mac=1; bound 150 | mode reserved", end),
            (
                "host reserved mac=1; bound 150 | dns a.example.test",
                "saved",
            ),
        ] {
            table.push(format!("{family} | {way} | {client} | 3600 | {end}"));
        }
    }
    judge(&table.join("\n")).await;
}

/// DHCP keys a reservation by the client identifier (IPv6: the DUID) when the interface has one,
/// and gives it no address that a row of its MAC address alone holds. A reservation by MAC address
/// is given it.
#[tokio::test]
async fn t2_the_mac_address_counts_for_a_reservation_that_is_keyed_by_it() {
    let cases = "
        v4 | host reserved mac=1 id=ff00aa | bound 150 | active mac=1                   | 3600 | dhcp.reservation.leased
        v4 | host reserved mac=1 id=ff00aa | bound 150 | active mac=1 id=ff00bb         | 3600 | dhcp.reservation.leased
        v4 | host reserved mac=1 id=ff00aa | bound 150 | abandoned mac=1                | 3600 | ipam.address.abandoned
        v4 | host reserved mac=1 id=ff00aa | bound 150 | active id=0100005e005301 adopted | 3600 | dhcp.reservation.leased
        v6 | host reserved mac=1 duid=1    | bound 150 | active mac=1 duid=9            | 3600 | dhcp.reservation.leased
        v4 | host reserved mac=1 id=ff00aa | bound 150 | active mac=1 id=ff00aa         | 3600 | saved
        v6 | host reserved mac=1 duid=1    | bound 150 | active mac=1 duid=1            | 3600 | saved
        v4 | host reserved mac=1           | bound 150 | active mac=1 id=ff00bb         | 3600 | saved
        v6 | host reserved mac=1           | bound 150 | active mac=1 duid=9            | 3600 | saved
    ";
    judge(cases).await;
}

#[tokio::test]
async fn t3_a_device_takes_the_address_it_has_on_lease_itself() {
    let cases = "
        v4 | host static mac=1           | bound 150 | active mac=1           | 3600 | saved
        v4 | host static mac=1           | bound 150 | active mac=1 id=ff00bb | 3600 | saved
        v4 | host static id=ff00aa       | bound 150 | active mac=9 id=ff00aa | 3600 | saved
        v4 | host static mac=1 id=ff00aa | bound 150 | active mac=1           | 3600 | saved
        v6 | host static duid=1          | bound 150 | active duid=1          | 3600 | saved
        v6 | host static mac=1           | bound 150 | active mac=1           | 3600 | saved
    ";
    judge(cases).await;
}

/// A row a takeover adopted names its client by `01` and the MAC address alone. Without the mark
/// the same row names no MAC address, so it is another device's.
#[tokio::test]
async fn t4_an_adopted_row_is_its_own_devices() {
    let cases = "
        v4 | host static mac=1   | bound 150 | active id=0100005e005301 adopted | 3600 | saved
        v4 | host static mac=1   | bound 150 | active id=0100005e005309 adopted | 3600 | refused
        v4 | host static mac=1   | bound 150 | active id=0100005e005301         | 3600 | refused
        v4 | host reserved mac=1 | bound 150 | active id=0100005e005301 adopted | 3600 | saved
    ";
    judge(cases).await;
}

#[tokio::test]
async fn t5_an_abandoned_row_that_names_a_mac_address_is_that_devices() {
    let cases = "
        v4 | host static mac=1           | bound 150 | abandoned mac=1 | 3600 | saved
        v4 | host static mac=1 id=ff00aa | bound 150 | abandoned mac=1 | 3600 | saved
        v4 | host static mac=1           | bound 150 | abandoned mac=9 | 3600 | refused
    ";
    judge(cases).await;
}

#[tokio::test]
async fn t6_an_abandoned_row_that_names_nobody_warns() {
    let cases = "
        v4 | host static mac=1  | bound 150 | abandoned        | 3600 | ipam.address.abandoned
        v4 | host static mac=1  | bound 150 | abandoned        | -1   | saved
        v6 | host static duid=1 | bound 150 | abandoned duid=1 | 3600 | ipam.address.abandoned
        v6 | host static duid=1 | bound 150 | abandoned duid=9 | 3600 | ipam.address.abandoned
    ";
    judge(cases).await;
}

/// The end itself is over. With an ended lease every way in is saved: in T1 the lease alone
/// refuses it.
#[tokio::test]
async fn t7_a_lease_that_is_over_refuses_nothing() {
    let cases = "
        v4 | host static mac=1 | bound 150 | active mac=9   | 1    | refused
        v4 | host static mac=1 | bound 150 | active mac=9   | 0    | saved
        v4 | host static mac=1 | bound 150 | expired mac=9  | 3600 | saved
        v4 | host static mac=1 | bound 150 | released mac=9 | 3600 | saved
        v6 | host static mac=1 | bound 150 | active mac=9   | 1    | refused
        v6 | host static mac=1 | bound 150 | active mac=9   | 0    | saved
        v6 | host static mac=1 | bound 150 | expired mac=9  | 3600 | saved
        v6 | host static mac=1 | bound 150 | released mac=9 | 3600 | saved
    ";
    judge(&format!("{cases}\n{}", takes("-1 | saved"))).await;
}

#[tokio::test]
async fn t8_freeing_and_renaming_an_address_another_device_leases_is_saved() {
    let acts = "unbind|decommission|dns b.example.test|rename nas02|delete address|delete host";
    let mut table = Vec::new();
    for (family, mode) in ["v4", "v6"]
        .into_iter()
        .flat_map(|family| ["static", "reserved", "dynamic"].map(|mode| (family, mode)))
    {
        for act in acts.split('|') {
            let host = format!("host {mode} duid=1 mac=1; bound 150");
            table.push(format!(
                "{family} | {host} | {act} | active duid=9 mac=9 | 3600 | saved"
            ));
        }
    }
    judge(&table.join("\n")).await;
}

#[tokio::test]
async fn t9_a_host_comes_back_without_the_address_another_device_leases() {
    for six in [false, true] {
        let world = World::new(six).await;
        let leaves = "host static duid=1 mac=1; bound 150; second 151; decommission";
        world.run(leaves).await.expect("the host leaves");
        let leased = world.ip("150");
        world.row(&leased, "active duid=9 mac=9", 3_600).await;
        let applied = world.run("reinstate").await.expect("the host comes back");
        let skipped: Vec<_> = (applied.warnings.iter())
            .filter(|w| w.code == "ipam.host.reinstate_skipped")
            .map(|w| (w.params["ip"].as_str(), w.params["cause"].as_str()))
            .collect();
        assert_eq!(skipped, [(leased.as_str(), "leased")]);
        let host = fetch::<Host>(&world.service, world.host).await;
        assert!(!host.is_decommissioned());
        let bound: Vec<_> = (common::all_of::<Address>(&world.service).await.into_iter())
            .filter(|address| address.interface == Some(world.interface))
            .map(|address| address.ip.to_string())
            .collect();
        assert_eq!(bound, [world.ip("151")]);
    }
}

/// The clock jumped 60 s forward: a lease from before the jump that ended 30 s ago by the wall
/// clock still lives, as DHCP judges it.
#[tokio::test]
async fn t10_a_clock_that_jumped_forward_does_not_end_a_lease() {
    let cases = "
        v4 | host static mac=1   | bound 150 | active mac=9 | -30 | refused
        v4 | host reserved mac=1 | bound 150 | active mac=9 | -30 | dhcp.reservation.leased
    ";
    judge("v4 | host static mac=1 | bound 150 | active mac=9 | -30 | saved").await;
    let _hold = hold_jump(60_000, at(-60));
    judge(cases).await;
}

/// A pool over the address commits between the plan and its apply. The plan judged the address
/// outside every pool, so it is stale, by every way in; planned again it writes the scope's row,
/// and a lease that was decided on the pool before that fails its commit.
#[tokio::test]
async fn a_pool_made_meanwhile_makes_every_way_in_stale() {
    let ways = format!("{TAKES}\nhost static ID; bound 150; decommission | reinstate");
    let ways = (ways.replace("ID", "mac=1").replace("NONE", "duid=1")).replace("150", "50");
    let mut wrong = Vec::new();
    // No pool is made in a deleted prefix.
    let ways = ways.lines().filter(|way| !way.contains("restore prefix"));
    for (way, (setup, act)) in ways.filter_map(|way| Some((way, way.split_once('|')?))) {
        let world = World::new(false).await;
        world.run(setup.trim()).await;
        let (act, cx, options) = ([world.command(act.trim())], cx(), PlanOptions::default());
        let plan = world.service.preview(&act, &cx, &options, None).await;
        let plan = plan.expect(way);
        let (first, last) = (world.ip("40"), world.ip("60"));
        let pool = json!([{ "op": "create_range", "args": {
            "prefix": world.prefix, "role": "dhcp_pool", "first": first, "last": last } }]);
        let pool: Vec<IpamCommand> = serde_json::from_value(pool).expect("a command");
        world.execute(&pool).await.expect("the pool");
        let view = world.service.view(None).await.expect("a view");
        let scope = view.get_typed(&SCOPES, &world.prefix).expect("read");
        let (_, scope) = scope.expect("the scope");

        let applied = match world.service.apply(&plan, &cx).await {
            Ok(_) => "committed",
            Err(error) => {
                assert_eq!(error.code_str(), "ipam.plan.stale", "{way}");
                world.execute(&act).await.expect(way);
                "stale"
            }
        };
        // As a lease commit: it expects the scope's row alone.
        let mut lease = world.lease(&world.ip("50"), "active mac=9", 3_600);
        lease.expect_typed(&SCOPES, &world.prefix, Some(scope));
        let lease = match world.store.propose(lease).await {
            Ok(_) => "committed",
            Err(StoreError::PreconditionFailed(_)) => "refused",
            Err(error) => panic!("{way}: {error:?}"),
        };
        if (applied, lease) != ("stale", "refused") {
            wrong.push(format!("{}: plan {applied}, lease {lease}", way.trim()));
        }
    }
    let count = wrong.len();
    assert!(wrong.is_empty(), "{count} ways:\n{}", wrong.join("\n"));
}

/// The writes on the reservation at `.50`, outside every pool: device 1, on the first host. `ENDS`
/// leave the address no reservation, so a later write may give it to anybody; `STAYS` leave it
/// one, also another device's.
const ENDS: &str = "rebind; mode static; mode dynamic; mode unmanaged; identity; status deprecated; \
    move 51; unbind; decommission; delete address; delete interface; delete host";
const STAYS: &str = "describe rack-2; dns a.example.test; rename nas03; status active; \
    identity mac=1; identity mac=3";

/// A first grant of a reservation that was decided before the write expects the scope's row alone,
/// and the address has neither a pool nor a lease row for a later plan to see. So the write that
/// ends the reservation writes the row again, with the same content. A write that leaves one does
/// not: no lease under way fails for nothing.
#[tokio::test]
async fn the_end_of_a_reservation_writes_the_scope_row_again() {
    let mut wrong = Vec::new();
    for (six, acts, again) in [false, true]
        .into_iter()
        .flat_map(|six| [(six, ENDS, true), (six, STAYS, false)])
    {
        for act in acts.split("; ") {
            let world = World::new(six).await;
            let setup = "host reserved mac=1; second-host static mac=2; bound 50";
            world.run(setup).await;
            let row = async || {
                let view = world.service.view(None).await.expect("a view");
                let row = view.get_typed(&SCOPES, &world.prefix).expect("read");
                row.expect("the scope")
            };
            let (before, old) = row().await;
            world.run(act).await;
            let (after, new) = row().await;
            assert_eq!(after, before, "{act}: the same content");
            if (new != old) != again {
                wrong.push(format!("{act} (IPv6: {six})"));
            }
        }
    }
    assert!(wrong.is_empty(), "against the rule: {wrong:?}");
}

/// What stands, the write, and how it ends: `served/never`, the last parts of the address that the
/// device gets and of the one that the write tells it never gets, or `silent`. The ids decide, not
/// the order in time.
const TWICE: &str = "
    v4 | host reserved mac=1; bound 50                               | second 102       | 50/102
    v4 | host reserved mac=1; second 102                             | bound 50         | 50/102
    v4 | host reserved id=ff00aa mac=1; bound 50                     | second 102       | 50/102
    v6 | host reserved duid=1; bound 50                              | second 102       | 50/102
    v6 | host reserved mac=1; second 102                             | bound 50         | 50/102
    v4 | host static mac=1; bound 50; second 102                     | mode reserved    | 50/102
    v4 | host reserved mac=1; bound 50; status deprecated; second 102 | status active   | 50/102
    v4 | host reserved mac=1; port mac=1; bound 50                   | on-port 102      | 50/102
    v4 | host reserved mac=2; port mac=1; bound 50; on-port 102      | identity mac=1   | 50/102
    v4 | host reserved mac=1; port mac=2; bound 50                   | on-port 102      | silent
    v4 | host reserved mac=1; bound 50; status deprecated            | second 102       | silent
    v4 | host static mac=1; bound 50                                 | second 102       | silent
    v4 | host dynamic mac=1; bound 50                                | second 102       | silent
    v4 | host reserved mac=1; bound 50                               | second apart102  | silent
    v4 | host reserved mac=1; bound apart50                          | second apart102  | silent
    v4 | host reserved mac=1; bound 50                               | move 51          | silent
    v4 | host reserved mac=1; bound 50; second 102                   | describe rack-2  | silent
    v4 | host reserved mac=1; bound 50; second 102                   | delete address   | silent
";

/// Issue 236: a second address reserved for the same device in one network is saved, and the
/// answer, a dry run's too, says which of the two DHCP gives it.
#[tokio::test]
async fn a_second_reserved_address_of_a_device_in_a_network_is_saved_and_warns() {
    let mut wrong = Vec::new();
    for line in TWICE.lines().filter(|line| line.contains('|')) {
        let cells: Vec<_> = line.split('|').map(str::trim).collect();
        let [family, setup, act, expected] = cells[..] else {
            panic!("four cells: {line}");
        };
        let world = World::new(family == "v6").await;
        world.run(setup).await;
        let act = [world.command(act)];
        let (cx, options) = (cx(), PlanOptions::default());
        let dry = world.service.preview(&act, &cx, &options, None).await;
        let dry = dry.expect(line).warnings;
        let real = world.execute(&act).await.expect(line).warnings;
        assert_eq!(dry, real, "{line}");
        let told: Vec<_> = real.iter().filter(|w| w.code == DUPLICATE).collect();
        let end = match (expected.split_once('/'), &told[..]) {
            (None, []) => true,
            (Some((gets, never)), [w]) => {
                let params = [
                    ("gets", world.ip(gets)),
                    ("host", "nas01".to_owned()),
                    ("ip", world.ip(never)),
                ];
                let params = params.map(|(name, value)| (name.to_owned(), value));
                w.params == BTreeMap::from(params) && !w.requires_ack
            }
            _ => false,
        };
        if !end {
            wrong.push(format!("{}: {told:?}", line.trim()));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Issue 249: a reservation asked for again writes nothing, and says again why the device does not
/// get the address.
#[tokio::test]
async fn a_reservation_that_is_in_place_warns_again() {
    let world = World::new(false).await;
    let setup = "host reserved mac=1; bound 50; second 102";
    world.run(setup).await;
    world.row(&world.ip("102"), "active mac=9", 3_600).await;
    let options = PlanOptions {
        reservation: vec![ReservationCheck {
            address: world.second,
        }],
        ..PlanOptions::default()
    };
    let applied = world.service.execute(&[], &cx(), &options).await;
    let applied = applied.expect("nothing to write");
    assert_eq!(applied.job_id, None);
    let codes: Vec<_> = applied.warnings.iter().map(|w| w.code.as_str()).collect();
    assert_eq!(codes, [RESERVED_OVER, DUPLICATE]);
}

/// Issue 241: DHCP looks at the interface that holds the address, so a MAC address or a DUID on
/// another interface of the host makes no reservation. In a network without a scope there is none
/// to make, and a second port of a reserved host warns of nothing.
#[tokio::test]
async fn an_identity_on_another_interface_reserves_nothing() {
    let cases = "
        v4 | host reserved; port mac=1      | bound 50     | MAC address
        v4 | host reserved mac=1; port      | bound 50     | silent
        v4 | host reserved mac=1; bound 50  | port         | silent
        v4 | host reserved mac=1; port      | on-port 50   | MAC address
        v4 | host reserved mac=1; port      | on-port apart50 | silent
        v4 | host reserved mac=1; port; bound 50; rebind; status deprecated | rename nas01 | silent
        v4 | host reserved; bound 50; status deprecated | rename nas01 | MAC address
        v4 | host reserved                  | bound apart50 | MAC address
        v6 | host reserved; port duid=1     | bound 50     | DUID
        v6 | host reserved duid=1; port     | bound 50     | silent
        v4 | host reserved                  | rename nas01 | MAC address or DUID
        v4 | host reserved; port mac=1      | rename nas01 | silent
    ";
    for line in cases.lines().filter(|line| line.contains('|')) {
        let cells: Vec<_> = line.split('|').map(str::trim).collect();
        let world = World::new(cells[0] == "v6").await;
        world.run(cells[1]).await;
        let warnings = world.run(cells[2]).await.expect(line).warnings;
        let told = (warnings.iter())
            .filter(|w| w.code == "ipam.host.reservation_identifier")
            .map(|w| w.params["missing"].as_str());
        let told = told.collect::<Vec<_>>().join(", ");
        assert_eq!(told, cells[3].replace("silent", ""), "{line}");
    }
}
