//! The IPAM writes of a scope's reservation rows ([`super::reservations`]): each [`Change`]
//! of the run's own objects becomes commands of IPAM's one reservation path
//! ([`tenko_ipam::reserve::commands`]), pinned to the revisions read, and the commands are
//! cut into chunks, each one IPAM plan and one store batch.
//!
//! - A new host gets the reservation's name, Windows' key (alone on its interface) and
//!   description; the run's own interface follows the key; a person's host never
//!   gets a description from the mirror (a person's object is never written here).
//! - Deletions go first, so a reservation the mirror moved to another address of the run's
//!   own interface is written after its old address is gone.
//! - A chunk is all or nothing. A failed chunk keeps the earlier ones, and a rerun's rows
//!   see them, so the rerun writes the rest.

use tenko_core::{
    PrefixId, RequestCtx, dhcp::lease::MAX_CLIENT_ID, ipam::Status, ir::dhcp::IrReservation,
    serde_util::HexBytes,
};
use tenko_ipam::{
    IpamCommand, IpamService, PlanOptions,
    command::{HostPatch, UpdateHost},
    import::job::cut_chunks,
    reserve::{self, ReservationCheck, ReserveInput, ReserveTarget},
};
use tenko_store::ReadView;

use super::{
    MirrorError,
    reservations::{self, Change},
};

/// The estimated bytes one command adds to a batch with its history and audit rows, besides
/// a description: the importer's estimate of an address (`import::reconcile`).
const COMMAND_BYTES: usize = 3_584;

/// The bytes one octet of Windows' key or one character of a host name adds to a batch: it
/// stands in the command, the history and the audit record. Measured on the real store: about
/// 6 for either, rounded up.
const OCTET_BYTES: usize = 7;

/// The most one key adds: the history of an update or a delete carries a key this write does
/// not read.
const KEY_MOST: usize = (MAX_CLIENT_ID - 1) * OCTET_BYTES;

/// The commands of one change, the reservation check they need, and their estimated bytes.
pub(super) struct Write {
    commands: Vec<IpamCommand>,
    check: Option<ReservationCheck>,
    bytes: usize,
}

/// The commands of `change`, read against `view`.
///
/// # Errors
///
/// An IPAM error building the commands.
pub(super) fn write(view: &dyn ReadView, change: Change) -> Result<Write, MirrorError> {
    // Windows' key alone: the row is served to every form of request that carries it.
    let input = |reservation: &IrReservation| ReserveInput {
        ip: Some(reservation.ip),
        client_id: Some(None),
        windows_key: reservations::key(reservation).map(HexBytes),
        ..ReserveInput::default()
    };
    // A description appears in the command, the history and the audit record: measured on
    // the real store, 4,096 characters add about 16 KiB to one reservation's batch.
    let weigh = |description: &Option<String>| 4 * description.as_ref().map_or(0, String::len);
    let keyed = |r: &IrReservation| OCTET_BYTES * reservations::key(r).map_or(0, |key| key.len());
    let named = |name: &tenko_core::net::HostName| OCTET_BYTES * name.as_str().len();
    let (commands, check, described) = match change {
        Change::Create(name, reservation) => {
            let described = weigh(&reservation.description) + keyed(&reservation) + named(&name);
            let input = ReserveInput {
                new_host: Some(name),
                status: Some(Status::Active),
                ..input(&reservation)
            };
            let mut made = reserve::commands(view, ReserveTarget::ByValue, &input)?;
            if let Some(IpamCommand::CreateHost(host)) = made.commands.first_mut() {
                host.description = reservation.description;
            }
            (made.commands, Some(made.check), described)
        }
        Change::Own {
            host,
            interface,
            rename,
            reservation,
        } => {
            // The history holds the key and the name before as well as after.
            let renamed = rename
                .as_ref()
                .map_or(0, |name| named(name) + named(&host.name));
            let described =
                weigh(&reservation.description) + keyed(&reservation) + KEY_MOST + renamed;
            let input = ReserveInput {
                host: Some(host.id),
                interface: Some(interface),
                ..input(&reservation)
            };
            let mut made = reserve::commands(view, ReserveTarget::ByValue, &input)?;
            // An earlier build's row of `mac` S loses it in the patch that sets the key: the
            // planner checks the interface after the patch.
            for command in &mut made.commands {
                if let IpamCommand::UpdateInterface(update) = command {
                    update.patch.mac = Some(None);
                }
            }
            let description = reservation.description;
            // The history and the audit record hold the text before as well as after; counted
            // always, which only over-estimates.
            let described = described + weigh(&host.meta.description);
            let patch = HostPatch {
                name: rename,
                description: (description != host.meta.description).then_some(description),
                ..HostPatch::default()
            };
            let expected = Some(host.meta.revision);
            let changed = patch != HostPatch::default();
            let update = IpamCommand::UpdateHost(UpdateHost {
                id: host.id,
                expected,
                patch,
            });
            let update = changed.then_some(update);
            (
                update.into_iter().chain(made.commands).collect(),
                Some(made.check),
                described,
            )
        }
        Change::Delete(objects) => {
            // A deleted interface's key stands in its history and audit record.
            let weight = (objects.iter())
                .map(|(object, meta)| {
                    let interface = object.kind == tenko_core::ObjectKind::Interface;
                    weigh(&meta.description) + if interface { KEY_MOST } else { 0 }
                })
                .sum();
            let delete = |(object, meta): (tenko_core::ObjectRef, tenko_core::ipam::Meta)| {
                IpamCommand::Delete {
                    object,
                    expected: Some(meta.revision),
                    cascade: false,
                }
            };
            (objects.into_iter().map(delete).collect(), None, weight)
        }
    };
    let bytes = commands.len() * COMMAND_BYTES + described;
    Ok(Write {
        commands,
        check,
        bytes,
    })
}

/// Applies `writes` of the scope of `prefix` as `cx`, deletions first, in chunks under IPAM's
/// command limit and half of the store's batch bytes ([`cut_chunks`]); each chunk checks the
/// reservations it makes, and is refused while a takeover holds the scope
/// ([`PlanOptions::hold`]), also when the takeover started after the writes were read.
///
/// # Errors
///
/// The IPAM error of the first chunk that fails; the earlier chunks stay written.
pub(super) async fn apply(
    cx: &RequestCtx,
    ipam: &IpamService,
    hold: (PrefixId, bool),
    mut writes: Vec<Write>,
) -> Result<(), MirrorError> {
    writes.retain(|write| !write.commands.is_empty());
    writes.sort_by_key(|write| write.check.is_some());
    let sizes = writes
        .iter()
        .map(|write| (write.bytes, write.commands.len()));
    let limits = (ipam.store().max_batch_bytes(), ipam.config().max_commands);
    for chunk in cut_chunks(sizes, limits.0, limits.1) {
        let Some(chunk) = writes.get(chunk).filter(|chunk| !chunk.is_empty()) else {
            continue;
        };
        let commands: Vec<_> = chunk.iter().flat_map(|w| w.commands.clone()).collect();
        let options = PlanOptions {
            reservation: chunk.iter().filter_map(|write| write.check).collect(),
            hold: vec![hold],
            ..PlanOptions::default()
        };
        ipam.execute(&commands, cx, &options).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;
    use tenko_core::{
        PrefixId, Principal, RequestCtx, SessionId, SystemComponent, Timestamp, UserId,
        dhcp::{DdnsPolicy, Scope, tables::SCOPES},
        ipam::Stamp,
        ir::dhcp::{IrClientId, IrReservation, IrScope},
        migrate::Snapshot,
        net::{HostName, MacAddr},
        serde_util::HexBytes,
    };
    use tenko_dhcp::config::load;
    use tenko_ipam::{
        DirectJobs, IpamCommand, IpamConfig, IpamService, PlanOptions, reserve::WINDOWS_KEY_FORMAT,
        tables,
    };
    use tenko_store::{
        CoalescerConfig, MemStore, MemStoreConfig, ReadViewExt, Store, WriteBatch,
        format::{self, StoredFormat},
    };

    use super::{Write, apply, write};
    use crate::mirror::{body, reservations};

    const FIXTURE: &str = include_str!("../../../tenko-core/tests/fixtures/mirror/snapshot.json");

    fn person() -> RequestCtx {
        RequestCtx::new(Principal::User {
            id: UserId::generate(),
            session: SessionId::generate(),
            strength: tenko_core::AuthStrength::Passkey,
            delegation: None,
        })
    }

    /// IPAM over a store with `max_batch_bytes`, limited to `max_commands` a plan, with the
    /// scope 192.0.2.0/24.
    async fn ipam(max_batch_bytes: usize, max_commands: usize) -> (Arc<IpamService>, PrefixId) {
        let config = MemStoreConfig {
            coalescer: CoalescerConfig {
                max_batch_bytes,
                ..CoalescerConfig::default()
            },
            ..MemStoreConfig::default()
        };
        let store: Arc<dyn Store> = Arc::new(MemStore::new(config));
        let jobs = Arc::new(DirectJobs::new(Arc::clone(&store)));
        let config = IpamConfig {
            max_commands,
            ..IpamConfig::default()
        };
        let ipam = IpamService::new(Arc::clone(&store), jobs, config).expect("IPAM");
        let prefix = PrefixId::generate();
        let create: Vec<IpamCommand> = serde_json::from_value(json!([
            { "op": "create_prefix", "args": { "id": prefix, "cidr": "192.0.2.0/24" } }
        ]))
        .expect("a command");
        ipam.execute(&create, &person(), &PlanOptions::default())
            .await
            .expect("the prefix");
        let stamp = Stamp::new(Timestamp::now(), Principal::system(SystemComponent::Api));
        let scope = Scope {
            prefix,
            enabled: false,
            lease: None,
            authoritative: None,
            server_id: None,
            ddns: DdnsPolicy::default(),
            shared_network: None,
            restricted: false,
            classes: Vec::new(),
            description: None,
            v6: None,
            created: stamp.clone(),
            updated: stamp,
        };
        let mut batch = WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now());
        batch.put_typed(&SCOPES, &prefix, &scope).expect("a scope");
        let format = StoredFormat {
            version: WINDOWS_KEY_FORMAT,
            written_by: String::new(),
        };
        format::stage_stored(&mut batch, None, &format).expect("the data format");
        store.propose(batch).await.expect("committed");
        (ipam, prefix)
    }

    /// The scope with a new reservation `h<n>` at 192.0.2.(10 + n) for each `n` below `count`.
    fn scope(count: u8) -> (Snapshot, IrScope) {
        let envelope = body::decode(FIXTURE.as_bytes(), false).expect("the fixture");
        let mut ir = envelope.dhcp.scopes[0].clone();
        ir.reservations = (0..count)
            .map(|n| IrReservation {
                ip: format!("192.0.2.{}", 10 + n).parse().expect("an address"),
                client: IrClientId {
                    mac: Some(MacAddr::new([0, 0, 0x5e, 0, 0x53, n])),
                    client_id: None,
                },
                name: Some(HostName::new(&format!("h{n}")).expect("a name")),
                source_name: None,
                description: Some("rack 2".to_owned()),
                bootp: false,
                options: Vec::new(),
                origin: tenko_core::ir::SourceLocation::default(),
            })
            .collect();
        let snapshot = Snapshot {
            mirror: tenko_core::MirrorId::generate(),
            sequence: 1,
            hash: HexBytes(Vec::new()),
            received: envelope.taken_at,
            envelope,
        };
        (snapshot, ir)
    }

    /// The prepare's write of `ir` against IPAM as it is now.
    /// The prepare's writes of `ir` against IPAM as it is now.
    async fn writes_of(
        ipam: &IpamService,
        prefix: PrefixId,
        (snapshot, ir): &(Snapshot, IrScope),
    ) -> Vec<Write> {
        let view = ipam.view(None).await.expect("a view");
        let data = load::scope_data(view.as_ref(), prefix).expect("the scope");
        let reads = reservations::RunReads::read(view.as_ref(), snapshot, None).expect("reads");
        let planned =
            reservations::planned(view.as_ref(), &reads, snapshot, ir, &data).expect("rows");
        let changes = planned.into_iter().filter_map(|planned| planned.change);
        changes
            .map(|change| write(view.as_ref(), change).expect("commands"))
            .collect()
    }

    /// The prepare's write of `ir` against IPAM as it is now.
    async fn prepare(
        ipam: &IpamService,
        prefix: PrefixId,
        reserved: &(Snapshot, IrScope),
    ) -> Result<(), crate::mirror::MirrorError> {
        let writes = writes_of(ipam, prefix, reserved).await;
        apply(&person(), ipam, (prefix, true), writes).await
    }

    async fn hosts(ipam: &IpamService) -> Vec<String> {
        let view = ipam.view(None).await.expect("a view");
        let rows = view.scan_typed(
            &tables::HOSTS,
            tenko_store::KeyRange::all(),
            usize::MAX,
            false,
        );
        let mut names: Vec<_> = (rows.expect("read").into_iter())
            .filter(|(_, host, _)| !host.meta.is_deleted())
            .map(|(_, host, _)| host.name.to_string())
            .collect();
        names.sort();
        names
    }

    /// A large scope is cut into chunks under IPAM's command limit and the store's batch
    /// limit: a plan of more commands, or a batch of more bytes, would be refused whole.
    #[tokio::test]
    async fn a_large_scope_is_cut_into_chunks_under_the_batch_limit() {
        let (ipam, prefix) = ipam(16 * 1024 * 1024, 4).await;
        let reserved = scope(10);
        prepare(&ipam, prefix, &reserved)
            .await
            .expect("under the command limit");
        assert_eq!(hosts(&ipam).await.len(), 10);

        let (ipam, prefix) = ipam_with_small_batches().await;
        let reserved = scope(120);
        prepare(&ipam, prefix, &reserved)
            .await
            .expect("under the batch limit");
        assert_eq!(hosts(&ipam).await.len(), 120);
    }

    /// A store whose batches hold at most 256 KiB, which 120 new reservations exceed.
    async fn ipam_with_small_batches() -> (Arc<IpamService>, PrefixId) {
        ipam(256 * 1024, IpamConfig::default().max_commands).await
    }

    /// A chunk that fails keeps the chunks before it, and the next prepare writes the rest:
    /// here a person takes the third host's name between the rows and the write.
    #[tokio::test]
    async fn a_failed_chunk_keeps_the_earlier_chunks_and_the_rerun_completes() {
        let (ipam, prefix) = ipam(16 * 1024 * 1024, 2).await;
        let reserved = scope(3);
        let writes = writes_of(&ipam, prefix, &reserved).await;
        let theirs: Vec<IpamCommand> = serde_json::from_value(json!([
            { "op": "create_host", "args": { "name": "h2" } }
        ]))
        .expect("a command");
        ipam.execute(&theirs, &person(), &PlanOptions::default())
            .await
            .expect("a person's host");
        apply(&person(), &ipam, (prefix, true), writes)
            .await
            .expect_err("the third chunk fails");
        assert_eq!(
            hosts(&ipam).await,
            ["h0", "h1", "h2"],
            "the first two chunks stay"
        );
        prepare(&ipam, prefix, &reserved).await.expect("the rerun");
        assert_eq!(hosts(&ipam).await, ["dhcp-192-0-2-12", "h0", "h1", "h2"]);
    }

    /// A warning of the plan stops no write. The rows never take the address of a person's host
    /// (`Context::classify`); this write does, and the plan warns that it does.
    #[tokio::test]
    async fn a_warning_of_the_plan_stops_no_write() {
        let (ipam, prefix) = ipam(16 * 1024 * 1024, 1_000).await;
        let interface = tenko_core::InterfaceId::generate();
        let theirs: Vec<IpamCommand> = serde_json::from_value(json!([
            { "op": "create_host", "args": { "name": "nas01", "mode": "unmanaged",
                "interfaces": [{ "id": interface, "name": "eth0" }] } },
            { "op": "create_address", "args": { "ip": "192.0.2.10", "interface": interface } }
        ]))
        .expect("commands");
        (ipam
            .execute(&theirs, &person(), &PlanOptions::default())
            .await)
            .expect("a host");
        let reserved = scope(1);
        assert!(
            writes_of(&ipam, prefix, &reserved).await.is_empty(),
            "a person decides about the address of an unmanaged host"
        );

        let row = Box::new(reserved.1.reservations[0].clone());
        let change = reservations::Change::Create(HostName::new("h0").expect("a name"), row);
        let view = ipam.view(None).await.expect("a view");
        let write = write(view.as_ref(), change).expect("commands");
        let options = PlanOptions {
            reservation: write.check.into_iter().collect(),
            ..PlanOptions::default()
        };
        let plan = tenko_ipam::plan(view.as_ref(), &person(), &options, &write.commands);
        let codes: Vec<_> = (plan.expect("a plan").warnings.into_iter())
            .map(|warning| warning.code)
            .collect();
        assert_eq!(codes, ["dhcp.reservation.other_host"]);
        apply(&person(), &ipam, (prefix, true), vec![write])
            .await
            .expect("written");
        assert_eq!(hosts(&ipam).await, ["h0", "nas01"]);
    }

    /// One write per run host that goes: its address, interface and host deletions travel
    /// together, so a chunk that fails leaves the host whole, never an empty run host that no
    /// later row cleans up. Here a person changes the second host between the plan and the
    /// write, and its chunk fails.
    #[tokio::test]
    async fn a_failed_deletion_chunk_leaves_no_empty_run_host() {
        let (ipam, prefix) = ipam(16 * 1024 * 1024, 3).await;
        let run = tenko_core::DelegationId::generate();
        let script = RequestCtx::new(Principal::User {
            id: UserId::generate(),
            session: SessionId::generate(),
            strength: tenko_core::AuthStrength::Passkey,
            delegation: Some(run),
        });
        let ids = [
            tenko_core::HostId::generate(),
            tenko_core::HostId::generate(),
        ];
        let mut made = Vec::new();
        for (n, host) in ids.iter().enumerate() {
            let interface = tenko_core::InterfaceId::generate();
            let mac = format!("00:00:5e:00:53:{n:02x}");
            let eth0 = json!({ "id": interface, "name": "eth0", "mac": mac });
            let args = json!({ "id": host, "name": format!("h{n}"), "mode": "reserved", "interfaces": [eth0] });
            made.push(json!({ "op": "create_host", "args": args }));
            let args = json!({ "ip": format!("192.0.2.{}", 10 + n), "interface": interface });
            made.push(json!({ "op": "create_address", "args": args }));
        }
        for made in made.chunks(2) {
            let made: Vec<IpamCommand> = serde_json::from_value(json!(made)).expect("commands");
            (ipam.execute(&made, &script, &PlanOptions::default()).await).expect("a run host");
        }
        let view = ipam.view(None).await.expect("a view");
        let (stored, _) =
            (view.get_typed(&tables::PREFIXES, &prefix).expect("read")).expect("the prefix");
        let addresses = load::addresses_of(view.as_ref(), &stored).expect("the addresses");
        let changes = reservations::removal(view.as_ref(), run, &addresses).expect("changes");
        let writes: Vec<Write> = (changes.into_iter())
            .map(|change| write(view.as_ref(), change).expect("commands"))
            .collect();
        let sizes: Vec<_> = writes.iter().map(|write| write.commands.len()).collect();
        assert_eq!(
            sizes,
            [3, 3],
            "one write per host: address, interface, host"
        );
        let theirs: Vec<IpamCommand> = serde_json::from_value(json!([{
            "op": "update_host", "args": { "id": ids[1], "patch": { "description": "theirs" } }
        }]))
        .expect("a command");
        (ipam
            .execute(&theirs, &person(), &PlanOptions::default())
            .await)
            .expect("a change");
        apply(&script, &ipam, (prefix, true), writes)
            .await
            .expect_err("the second host's chunk fails");
        assert_eq!(hosts(&ipam).await, ["h1"], "the first host is gone whole");
        let view = ipam.view(None).await.expect("a view");
        let left = load::addresses_of(view.as_ref(), &stored).expect("the addresses");
        assert_eq!(left.len(), 1, "the second host keeps its address");
    }

    /// The largest reservation the push and IPAM let through: a key of 254 octets of
    /// `fill`, a host name of 253 characters and a description at IPAM's maximum.
    fn largest(fill: u8) -> IrReservation {
        let (_, ir) = scope(1);
        let name = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        IrReservation {
            client: IrClientId {
                mac: None,
                client_id: Some(HexBytes(vec![fill; 254])),
            },
            name: Some(HostName::new(&name).expect("a name of 253 characters")),
            description: Some("x".repeat(4096)),
            ..ir.reservations[0].clone()
        }
    }

    /// Each write's batch, as IPAM's planner makes it, fits the write's estimate.
    async fn fits(ipam: &IpamService, writes: &[Write]) {
        let view = ipam.view(None).await.expect("a view");
        for write in writes {
            let options = PlanOptions {
                reservation: write.check.into_iter().collect(),
                ..PlanOptions::default()
            };
            let plan =
                (ipam.plan(view.as_ref(), &person(), &options, &write.commands)).expect("a plan");
            let size = plan.to_batch().payload_size();
            assert!(
                size <= write.bytes,
                "{size} bytes over the estimate of {}",
                write.bytes
            );
        }
    }

    /// The one row of `table`, with its revision.
    fn only<K: tenko_core::codec::KeyCodec, T>(
        view: &dyn tenko_store::ReadView,
        table: &tenko_core::table::TableDef<K, T>,
    ) -> T
    where
        T: tenko_ipam::Entity + serde::Serialize + serde::de::DeserializeOwned,
    {
        let rows = view.scan_typed(table, tenko_store::KeyRange::all(), usize::MAX, false);
        let mut rows = rows.expect("read");
        assert_eq!(rows.len(), 1);
        let (_, mut row, revision) = rows.remove(0);
        row.meta_mut().revision = revision;
        row
    }

    /// The write estimate holds for the largest reservation on every path: a create, a
    /// changed key, the conversion of an earlier build's row, and a delete.
    #[tokio::test]
    async fn the_estimate_holds_for_the_largest_reservation() {
        let (ipam, prefix) = ipam(16 * 1024 * 1024, 64).await;
        let (snapshot, mut ir) = scope(1);
        ir.reservations = vec![largest(0xab)];
        // A description of `"` and `\`, which a JSON text would escape: measured, it weighs
        // as much as one of plain characters.
        let (quoting, at) = self::ipam(16 * 1024 * 1024, 64).await;
        let mut quoted = ir.clone();
        quoted.reservations[0].description = Some("\"\\".repeat(2048));
        fits(
            &quoting,
            &writes_of(&quoting, at, &(snapshot.clone(), quoted)).await,
        )
        .await;
        let created = writes_of(&ipam, prefix, &(snapshot, ir)).await;
        fits(&ipam, &created).await;
        apply(&person(), &ipam, (prefix, true), created)
            .await
            .expect("created");

        let view = ipam.view(None).await.expect("a view");
        let host = only(view.as_ref(), &tables::HOSTS);
        let interface: tenko_core::ipam::Interface = only(view.as_ref(), &tables::INTERFACES);
        let own = |host, reservation| reservations::Change::Own {
            host: Box::new(host),
            interface: interface.id,
            rename: None,
            reservation: Box::new(reservation),
        };
        let changed = write(view.as_ref(), own(host.clone(), largest(0xcd))).expect("commands");
        fits(&ipam, &[changed]).await;

        let address: tenko_core::ipam::Address = only(view.as_ref(), &tables::ADDRESSES);
        let objects = vec![
            (address.id.into(), address.meta.clone()),
            (interface.id.into(), interface.meta.clone()),
            (host.id.into(), host.meta.clone()),
        ];
        let delete = reservations::Change::Delete(objects);
        fits(&ipam, &[write(view.as_ref(), delete).expect("commands")]).await;

        // An earlier build's row of the MAC address S, converted to a key of 254 octets.
        let (older, _) = self::ipam(16 * 1024 * 1024, 64).await;
        let old: Vec<IpamCommand> = serde_json::from_value(json!([
            { "op": "create_host", "args": { "name": "old", "mode": "reserved",
                "interfaces": [{ "name": "eth0", "mac": "00:00:5e:00:53:01" }] } }
        ]))
        .expect("commands");
        (older
            .execute(&old, &person(), &PlanOptions::default())
            .await)
            .expect("the old row");
        let view = older.view(None).await.expect("a view");
        let host = only(view.as_ref(), &tables::HOSTS);
        let interface: tenko_core::ipam::Interface = only(view.as_ref(), &tables::INTERFACES);
        let converted = reservations::Change::Own {
            host: Box::new(host),
            interface: interface.id,
            rename: None,
            reservation: Box::new(largest(0xab)),
        };
        fits(
            &older,
            &[write(view.as_ref(), converted).expect("commands")],
        )
        .await;

        // An earlier build's row of the raw client identifier S, converted to the key.
        let (raw, _) = self::ipam(16 * 1024 * 1024, 64).await;
        let old: Vec<IpamCommand> = serde_json::from_value(json!([
            { "op": "create_host", "args": { "name": "old", "mode": "reserved",
                "interfaces": [{ "name": "eth0", "client_id": "ab".repeat(254) }] } }
        ]))
        .expect("commands");
        (raw.execute(&old, &person(), &PlanOptions::default()).await).expect("the old row");
        let view = raw.view(None).await.expect("a view");
        let interface: tenko_core::ipam::Interface = only(view.as_ref(), &tables::INTERFACES);
        let converted = reservations::Change::Own {
            host: Box::new(only(view.as_ref(), &tables::HOSTS)),
            interface: interface.id,
            rename: None,
            reservation: Box::new(largest(0xab)),
        };
        fits(&raw, &[write(view.as_ref(), converted).expect("commands")]).await;
    }
}
