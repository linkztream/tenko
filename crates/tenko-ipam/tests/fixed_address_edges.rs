//! What the tests of a fixed address over a DHCP lease (`fixed_address_lease.rs`,
//! `range_held_scope.rs`) leave open: a binding that races a new mode, next free over an
//! abandoned row, a pool that grows, and rows compared by another device's MAC address.
//! Documentation addresses (RFC 5737) and MACs (RFC 7042).

mod common;

use std::{sync::Arc, time::Duration};

use common::{fetch, host, person, prefix, range, revision_of, run, run_err, service};
use serde_json::{Value, json};
use tenko_core::{
    InterfaceId, MirrorId, PrefixId, RequestCtx,
    dhcp::{
        DdnsPolicy, Lease,
        tables::{LEASES, SCOPES},
    },
    ipam::{Address, AssignmentMode, Prefix, RangeRole, Stamp},
};
use tenko_ipam::{IpamCommand, IpamService, PlanOptions};
use tenko_store::{MemStore, ReadViewExt as _, Store as _, WriteBatch};

const MAC: &str = "00:00:5e:00:53:01";

/// 192.0.2.0/24 with a scope, a pool .100 to .199 and a host with the MAC address [`MAC`].
struct World {
    ipam: Arc<IpamService>,
    store: MemStore,
    prefix: PrefixId,
    interface: InterfaceId,
    host: tenko_core::HostId,
    cx: RequestCtx,
}

impl World {
    async fn new(mode: AssignmentMode) -> Self {
        let (ipam, store) = service();
        let network = prefix(None, "192.0.2.0/24");
        let id = network.id.expect("an id");
        let (device, interface) = host("nas01", mode, Some(MAC));
        let host = device.id.expect("an id");
        let pool = range(id, "192.0.2.100", "192.0.2.199", RangeRole::DhcpPool);
        run(
            &ipam,
            vec![
                IpamCommand::CreatePrefix(network),
                IpamCommand::CreateRange(pool),
                IpamCommand::CreateHost(device),
            ],
        )
        .await;
        let cx = person();
        let stamp = Stamp::new(cx.now, cx.principal.clone());
        let scope = json!({ "prefix": id, "ddns": DdnsPolicy::default(), "created": stamp, "updated": stamp });
        let scope = serde_json::from_value(scope).expect("a scope");
        let mut batch = WriteBatch::for_request(&cx);
        batch.put_typed(&SCOPES, &id, &scope).expect("a row");
        store.propose(batch).await.expect("the scope");
        Self {
            ipam,
            store,
            prefix: id,
            interface,
            host,
            cx,
        }
    }

    /// Writes a row of a day at `ip`, with the members of `row` over an active one's.
    async fn lease(&self, ip: &str, row: Value) {
        let ends = self.cx.now.checked_add(Duration::from_secs(86_400));
        let vrf = fetch::<Prefix>(&self.ipam, self.prefix).await.vrf;
        let mut lease = json!({
            "addr": ip, "vrf": vrf, "scope": self.prefix, "state": "active", "node": 1,
            "client": { "htype": 1, "chaddr": "00005e005309" },
            "cltt": self.cx.now, "ends": ends.expect("a time")
        });
        for (key, value) in row.as_object().expect("members") {
            lease[key] = value.clone();
        }
        let lease: Lease = serde_json::from_value(lease).expect("a lease");
        let mut batch = WriteBatch::for_request(&self.cx);
        (batch.put_typed(&LEASES, &(vrf, lease.addr), &lease)).expect("a row");
        self.store.propose(batch).await.expect("the lease");
    }

    fn command(op: &str, args: &Value) -> IpamCommand {
        serde_json::from_value(json!({ "op": op, "args": args })).expect("a command")
    }

    fn bind(&self, ip: &str) -> IpamCommand {
        Self::command(
            "create_address",
            &json!({ "ip": ip, "interface": self.interface }),
        )
    }
}

/// The plan of a new mode judged the host without the address bound meanwhile.
#[tokio::test]
async fn an_address_bound_meanwhile_makes_the_plan_of_a_new_mode_stale() {
    let world = World::new(AssignmentMode::Dynamic).await;
    world.lease("192.0.2.150", json!({})).await;
    let fixed = [World::command(
        "set_mode",
        &json!({ "host": world.host, "mode": "static" }),
    )];
    let options = PlanOptions::default();
    let plan = world.ipam.preview(&fixed, &world.cx, &options, None).await;
    let plan = plan.expect("the host has no address yet");
    run(&world.ipam, vec![world.bind("192.0.2.150")]).await;
    let stale = world.ipam.apply(&plan, &world.cx).await;
    assert_eq!(stale.expect_err("stale").code_str(), "ipam.plan.stale");
    run_err(&world.ipam, fixed.to_vec(), "ipam.address.leased").await;
}

/// Tenko chooses no address where a device answered, and takes the interface's own lease.
#[tokio::test]
async fn next_free_passes_over_an_abandoned_row_and_takes_the_devices_own_lease() {
    let world = World::new(AssignmentMode::Static).await;
    let nobody = json!({ "state": "abandoned", "client": { "htype": 0, "chaddr": "" } });
    world.lease("192.0.2.1", nobody).await;
    world.lease("192.0.2.2", json!({})).await;
    let own = json!({ "client": { "htype": 1, "chaddr": "00005e005301" } });
    world.lease("192.0.2.3", own).await;
    let next = World::command(
        "allocate_address",
        &json!({ "prefix": world.prefix, "interface": world.interface }),
    );
    let applied = run(&world.ipam, vec![next]).await;
    let given = fetch::<Address>(&world.ipam, applied.results[0].id.into()).await;
    assert_eq!(given.ip.to_string(), "192.0.2.3");
}

/// A pool that grows takes no address out, so no lease under way fails for it.
#[tokio::test]
async fn a_pool_that_grows_leaves_the_scope_row_alone() {
    let world = World::new(AssignmentMode::Static).await;
    let row = async || {
        let view = world.ipam.view(None).await.expect("a view");
        (view.get_typed(&SCOPES, &world.prefix).expect("read"))
            .expect("the scope")
            .1
    };
    let before = row().await;
    let view = world.ipam.view(None).await.expect("a view");
    let ranges = view.scan_typed(
        &tenko_ipam::tables::RANGES,
        tenko_store::KeyRange::all(),
        usize::MAX,
        false,
    );
    let pool = ranges.expect("read")[0].0;
    for (patch, again) in [
        (json!({ "last": "192.0.2.210" }), false),
        (json!({ "first": "192.0.2.101" }), true),
    ] {
        let update = World::command("update_range", &json!({ "id": pool, "patch": patch }));
        run(&world.ipam, vec![update]).await;
        assert_eq!(row().await != before, again, "{patch}");
    }
}

/// A row is the device's by its MAC address also when its interface has a client identifier; an
/// abandoned one that names another MAC address refuses a fixed address and warns a reservation.
#[tokio::test]
async fn a_row_is_compared_by_the_mac_address_too() {
    let mark = json!({ "mirror": MirrorId::generate(), "sequence": 1, "guessed": true });
    let adopted = json!({
        "client": { "htype": 0, "chaddr": "", "client_id": "0100005e005301" }, "adopted": mark
    });
    let world = World::new(AssignmentMode::Static).await;
    let with_id = json!({ "id": world.interface, "patch": { "client_id": "ff00aa" } });
    run(
        &world.ipam,
        vec![World::command("update_interface", &with_id)],
    )
    .await;
    world.lease("192.0.2.150", adopted).await;
    run(&world.ipam, vec![world.bind("192.0.2.150")]).await;

    let probed = json!({ "state": "abandoned" });
    world.lease("192.0.2.151", probed.clone()).await;
    let before = revision_of(&world.store);
    run_err(
        &world.ipam,
        vec![world.bind("192.0.2.151")],
        "ipam.address.leased",
    )
    .await;
    assert_eq!(revision_of(&world.store), before, "nothing is written");
    let world = World::new(AssignmentMode::Reserved).await;
    world.lease("192.0.2.151", probed).await;
    let applied = run(&world.ipam, vec![world.bind("192.0.2.151")]).await;
    let codes: Vec<_> = applied.warnings.iter().map(|w| w.code.as_str()).collect();
    assert_eq!(codes, ["ipam.address.abandoned"]);
}
