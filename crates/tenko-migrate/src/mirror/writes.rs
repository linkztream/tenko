//! The IPAM writes of a scope's reservation rows ([`super::reservations`]): each [`Change`]
//! of the run's own objects becomes commands of IPAM's one reservation path
//! ([`tenko_ipam::reserve::commands`]), pinned to the revisions read, and the commands are
//! cut into chunks, each one IPAM plan and one store batch.
//!
//! - A new host gets the reservation's name, identity and description; a person's host never
//!   gets a description from the mirror (an attach is never written here).
//! - Deletions go first, so a reservation the mirror moved to another address of the run's
//!   own interface is written after its old address is gone.
//! - A chunk is all or nothing. A failed chunk keeps the earlier ones, and a rerun's rows
//!   see them, so the rerun writes the rest.

use tenko_core::{RequestCtx, ipam::Status, ir::dhcp::IrReservation};
use tenko_ipam::{
    IpamCommand, IpamService, PlanOptions,
    command::{HostPatch, UpdateHost},
    import::job::cut_chunks,
    reserve::{self, ReservationCheck, ReserveInput, ReserveTarget},
};
use tenko_store::ReadView;

use super::{MirrorError, reservations::Change};

/// The estimated bytes one command adds to a batch with its history and audit rows, besides
/// a description: the importer's estimate of an address (`import::reconcile`).
const COMMAND_BYTES: usize = 3_584;

/// The commands of one change, the reservation check they need, and their estimated bytes.
pub(super) struct Write {
    commands: Vec<IpamCommand>,
    check: Option<ReservationCheck>,
    bytes: usize,
}

/// The commands of `change`, read against `view`; `reservation` is the mirror's row, none
/// for a deletion.
///
/// # Errors
///
/// An IPAM error building the commands.
pub(super) fn write(
    view: &dyn ReadView,
    reservation: Option<&IrReservation>,
    change: Change,
) -> Result<Write, MirrorError> {
    let input = reservation.map(|reservation| ReserveInput {
        ip: Some(reservation.ip),
        mac: reservation.client.mac,
        client_id: Some(reservation.client.client_id.clone()),
        ..ReserveInput::default()
    });
    let description = reservation.and_then(|reservation| reservation.description.clone());
    // A description may appear in the command, the history and the audit record.
    let described = 3 * description.as_ref().map_or(0, String::len);
    let (commands, check) = match (change, input) {
        (Change::Create(name), Some(input)) => {
            let input = ReserveInput {
                new_host: Some(name),
                status: Some(Status::Active),
                ..input
            };
            let mut made = reserve::commands(view, ReserveTarget::ByValue, &input)?;
            if let Some(IpamCommand::CreateHost(host)) = made.commands.first_mut() {
                host.description = description;
            }
            (made.commands, Some(made.check))
        }
        (
            Change::Own {
                host,
                interface,
                rename,
            },
            Some(input),
        ) => {
            let input = ReserveInput {
                host: Some(host.id),
                interface: Some(interface),
                ..input
            };
            let made = reserve::commands(view, ReserveTarget::ByValue, &input)?;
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
            )
        }
        (
            Change::Delete {
                address,
                interface,
                host,
            },
            _,
        ) => {
            let delete = |object: tenko_core::ObjectRef, expected| IpamCommand::Delete {
                object,
                expected: Some(expected),
                cascade: false,
            };
            let mut commands = vec![delete(address.id.into(), address.meta.revision)];
            commands.extend(interface.map(|i| delete(i.id.into(), i.meta.revision)));
            commands.extend(host.map(|h| delete(h.id.into(), h.meta.revision)));
            (commands, None)
        }
        (Change::Create(_) | Change::Own { .. }, None) => (Vec::new(), None),
    };
    let bytes = commands.len() * COMMAND_BYTES + described;
    Ok(Write {
        commands,
        check,
        bytes,
    })
}

/// Applies `writes` as `cx`, deletions first, in chunks under IPAM's command limit and half of
/// the store's batch bytes ([`cut_chunks`]); each chunk checks the reservations it makes.
///
/// # Errors
///
/// The IPAM error of the first chunk that fails; the earlier chunks stay written.
pub(super) async fn apply(
    cx: &RequestCtx,
    ipam: &IpamService,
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
    use tenko_ipam::{DirectJobs, IpamCommand, IpamConfig, IpamService, PlanOptions, tables};
    use tenko_store::{CoalescerConfig, MemStore, MemStoreConfig, ReadViewExt, Store, WriteBatch};

    use super::{apply, write};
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
    async fn prepare(
        ipam: &IpamService,
        prefix: PrefixId,
        (snapshot, ir): &(Snapshot, IrScope),
    ) -> Result<(), crate::mirror::MirrorError> {
        let view = ipam.view(None).await.expect("a view");
        let data = load::scope_data(view.as_ref(), prefix).expect("the scope");
        let planned = reservations::planned(view.as_ref(), snapshot, ir, &data).expect("rows");
        let mut writes = Vec::new();
        for planned in planned {
            let reservation = planned.index.and_then(|i| ir.reservations.get(i));
            if let Some(change) = planned.change {
                writes.push(write(view.as_ref(), reservation, change).expect("commands"));
            }
        }
        apply(&person(), ipam, writes).await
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
        let view = ipam.view(None).await.expect("a view");
        let data = load::scope_data(view.as_ref(), prefix).expect("the scope");
        let planned =
            reservations::planned(view.as_ref(), &reserved.0, &reserved.1, &data).expect("rows");
        let mut writes = Vec::new();
        for planned in planned {
            let reservation = planned.index.and_then(|i| reserved.1.reservations.get(i));
            writes.extend(
                planned
                    .change
                    .map(|change| write(view.as_ref(), reservation, change).expect("commands")),
            );
        }
        let theirs: Vec<IpamCommand> = serde_json::from_value(json!([
            { "op": "create_host", "args": { "name": "h2" } }
        ]))
        .expect("a command");
        ipam.execute(&theirs, &person(), &PlanOptions::default())
            .await
            .expect("a person's host");
        apply(&person(), &ipam, writes)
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
}
