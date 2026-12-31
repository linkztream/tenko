//! The lease rows a DHCP takeover adopts (WP14.2 package T1, design note section 2.4),
//! through the real components: IPAM and the scope written by `IpamService` and
//! `ConfigService` on an in-memory store, the existing rows put in the store, the changes
//! of `adopt::adopt` committed to it and read back. Documentation addresses (RFC 5737), MACs
//! (RFC 7042) and names (`example.test`).

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::Arc,
};

use tenko_core::{
    HostId, InterfaceId, JobId, MacAddr, MirrorId, NodeId, PrefixId, Principal, RequestCtx,
    Revision, SessionId, Timestamp, UserId, VrfId,
    dhcp::{
        Adopted, BindingState, ClientKey, DdnsNames, DdnsPolicy, DdnsState, Lease, LeaseTimes,
        lease::windows_key,
        tables::{LEASES, LEASES_BY_CLIENT},
    },
    dns::{DnsName, ZoneId},
    ipam::{AssignmentMode, RangeRole},
    ir::{
        LossReport, MirrorOrigin, MirrorSnapshot, SourceKindLabel, SourceLocation,
        dhcp::{DhcpIr, IrClientId, IrLease, IrLeaseState},
        mirror::FORMAT,
    },
    migrate::{
        ImageKind, Snapshot, TakeoverImage,
        codes::{MIRROR_INVALID, skip},
        tables::TAKEOVER_IMAGES,
    },
    serde_util::HexBytes,
};
use tenko_dhcp::{
    adopt::{Admit, Adoption, Input, Names, Scope, admit, end, identity, plan, restore, stage},
    config::{ConfigError, ConfigService, scopes::NewScope},
    ddns::{dhcid::dhcid, worker::ipam_named},
    lease::{ADOPTED_FORMS, PendingChange, expiry::expired},
    v4::ClientFqdn,
};
use tenko_ipam::{
    IpamCommand, IpamService, PlanOptions,
    command::{
        AddressInput, HostInput, InterfaceInput, InterfacePatch, PrefixInput, RangeInput,
        UpdateInterface,
    },
};
use tenko_store::{MemStore, ReadConsistency, ReadViewExt as _, Store};

const HOUR: u32 = 3_600;
/// A Windows key that is not a MAC address.
const SEVEN: [u8; 7] = [0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10];
const HOLD: u32 = 600;

fn ip(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, last)
}

fn mac(k: u8) -> [u8; 6] {
    [0x00, 0x00, 0x5e, 0x00, 0x53, k]
}

fn secs(at: Timestamp, by: i64) -> Timestamp {
    Timestamp::from_unix_nanos(at.unix_nanos() + i128::from(by) * 1_000_000_000).expect("a time")
}

fn person() -> RequestCtx {
    RequestCtx::new(Principal::User {
        id: UserId::generate(),
        session: SessionId::generate(),
        strength: tenko_core::AuthStrength::Passkey,
        delegation: None,
    })
}

/// The guessed key of client `k`: option 61 of type 1 with its MAC address.
fn guessed(k: u8) -> ClientKey {
    identity(&mirrored(k), None).0
}

/// The client of a hold row: none.
fn nobody() -> ClientKey {
    ClientKey {
        htype: 0,
        chaddr: HexBytes::default(),
        client_id: None,
    }
}

fn mirrored(k: u8) -> IrClientId {
    IrClientId {
        mac: Some(MacAddr::new(mac(k))),
        client_id: None,
    }
}

/// `192.0.2.0/24` with the pool .50 to .99, a disabled scope of one-hour leases with DDNS
/// on, client :20 reserved by its MAC address at .60, the key [`SEVEN`] reserved as option 61
/// data at .97 (as the import keeps Windows' reservations), and IPAM naming .20.
fn nic(
    id: InterfaceId,
    name: &str,
    mac: Option<MacAddr>,
    client_id: Option<HexBytes>,
) -> InterfaceInput {
    InterfaceInput {
        id: Some(id),
        host: None,
        name: name.to_owned(),
        mac,
        duid: None,
        client_id,
        windows_key: None,
        tags: BTreeSet::new(),
        custom: BTreeMap::new(),
        description: None,
    }
}

struct Lab {
    store: Arc<dyn Store>,
    scope: PrefixId,
    vrf: VrfId,
    now: Timestamp,
    mirror: MirrorId,
}

impl Lab {
    async fn new() -> Self {
        let store: Arc<dyn Store> = Arc::new(MemStore::default());
        let ipam = IpamService::with_direct_jobs(Arc::clone(&store)).expect("ipam");
        let scope = PrefixId::generate();
        let (interface, by_id) = (InterfaceId::generate(), InterfaceId::generate());
        let commands = vec![
            IpamCommand::CreatePrefix(PrefixInput {
                id: Some(scope),
                vrf: None,
                cidr: "192.0.2.0/24".parse().expect("cidr"),
                role: None,
                status: None,
                vlan: None,
                site: None,
                alarm: None,
                alloc: None,
                dns_reverse: None,
                tags: BTreeSet::new(),
                custom: BTreeMap::new(),
                description: None,
            }),
            IpamCommand::CreateRange(RangeInput {
                id: None,
                prefix: scope,
                first: ip(50).into(),
                last: ip(99).into(),
                role: RangeRole::DhcpPool,
                status: None,
                lease_secs: None,
                delegated_len: None,
                tags: BTreeSet::new(),
                custom: BTreeMap::new(),
                description: None,
            }),
            IpamCommand::CreateHost(HostInput {
                id: Some(HostId::generate()),
                tenant: None,
                name: "printer".parse().expect("name"),
                mode: Some(AssignmentMode::Reserved),
                lock: None,
                site: None,
                interfaces: vec![
                    nic(interface, "eth0", Some(MacAddr::new(mac(0x20))), None),
                    nic(by_id, "eth1", None, Some(HexBytes(SEVEN.to_vec()))),
                ],
                tags: BTreeSet::new(),
                custom: BTreeMap::new(),
                description: None,
            }),
            address(ip(60), Some(interface), None),
            address(ip(97), Some(by_id), None),
            address(ip(20), None, Some("nas.example.test")),
        ];
        ipam.execute(&commands, &person(), &PlanOptions::default())
            .await
            .expect("IPAM rows");
        ConfigService::with_direct_jobs(Arc::clone(&store))
            .create_scope(
                &person(),
                NewScope {
                    prefix: scope,
                    enabled: Some(false),
                    lease: Some(LeaseTimes::fixed(HOUR)),
                    authoritative: None,
                    server_id: None,
                    ddns: Some(DdnsPolicy {
                        enabled: true,
                        ..DdnsPolicy::default()
                    }),
                    shared_network: None,
                    restricted: false,
                    classes: Vec::new(),
                    description: None,
                    v6: None,
                },
                true,
            )
            .await
            .expect("scope");
        let view = store.read(ReadConsistency::Local).await.expect("view");
        let vrf = view
            .get_typed(&tenko_ipam::tables::PREFIXES, &scope)
            .expect("read")
            .expect("prefix")
            .0
            .vrf;
        Self {
            store,
            scope,
            vrf,
            now: Timestamp::now(),
            mirror: MirrorId::generate(),
        }
    }

    /// A push of `leases`, read `skew` seconds off Tenko's clock and received at `received`.
    fn push(
        &self,
        mirror: MirrorId,
        sequence: u64,
        received: Timestamp,
        skew: i64,
        leases: Vec<IrLease>,
    ) -> Snapshot {
        Snapshot {
            mirror,
            sequence,
            hash: HexBytes::default(),
            received,
            envelope: MirrorSnapshot {
                format: FORMAT,
                sequence,
                taken_at: secs(self.now, skew),
                source: MirrorOrigin {
                    kind: SourceKindLabel::new(SourceKindLabel::WINDOWS_DHCP).expect("label"),
                    server: "dc1.example.test".to_owned(),
                    adapter: "Tenko-DhcpMirror.ps1".to_owned(),
                    adapter_version: "0.1.0".to_owned(),
                },
                dhcp: DhcpIr {
                    leases,
                    ..DhcpIr::default()
                },
                losses: LossReport::default(),
            },
        }
    }

    /// Client `k`'s lease at `last`, ending `left` seconds after `taken_at` of a push with
    /// `skew`.
    fn lease(&self, last: u8, k: u8, skew: i64, left: i64) -> IrLease {
        IrLease {
            ip: ip(last).into(),
            scope: "192.0.2.0/24".parse().expect("cidr"),
            client: mirrored(k),
            hostname: Some(format!("host{k}")),
            expires: Some(secs(self.now, skew + left)),
            state: IrLeaseState::Active,
            origin: SourceLocation::default(),
        }
    }

    /// A stored row for `client` at `last` in `state` until `ends`.
    async fn put(&self, last: u8, client: &ClientKey, state: BindingState, ends: Timestamp) {
        self.write(self.stored(last, client, state, ends)).await;
    }

    fn stored(&self, last: u8, client: &ClientKey, state: BindingState, ends: Timestamp) -> Lease {
        PendingChange::new(
            tenko_core::dhcp::LeaseEventKind::Granted,
            self.vrf,
            self.scope,
            ip(last),
            client.htype,
            &client.chaddr.0,
            client.client_id.as_ref().map(|id| id.0.as_slice()),
            state,
            secs(self.now, -60),
            ends,
        )
        .to_lease(NodeId(1), None)
    }

    async fn write(&self, row: Lease) {
        let mut batch = tenko_store::WriteBatch::new(
            Principal::system(tenko_core::SystemComponent::Dhcp),
            self.now,
        );
        batch
            .put_typed(&LEASES, &(self.vrf, row.addr), &row)
            .expect("row");
        self.store.propose(batch).await.expect("put");
    }

    async fn try_adopt(
        &self,
        pushes: &[Snapshot],
        names: &BTreeMap<Ipv4Addr, Names>,
        own: &BTreeSet<Ipv4Addr>,
    ) -> Result<Adoption, ConfigError> {
        self.adopt_at(pushes, names, &BTreeMap::new(), own).await
    }

    /// The takeover job's steps in one view: [`plan`], per lease [`identity`] against the
    /// DHCID Windows wrote at its adopted name (`records`, by address), [`admit`] and the
    /// tally, then [`stage`].
    async fn adopt_at(
        &self,
        pushes: &[Snapshot],
        names: &BTreeMap<Ipv4Addr, Names>,
        records: &BTreeMap<Ipv4Addr, Vec<u8>>,
        own: &BTreeSet<Ipv4Addr>,
    ) -> Result<Adoption, ConfigError> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        let input = self.input(pushes, own);
        let plan = plan(view.as_ref(), &input, self.now)?;
        let mut scope = Scope::read(view.as_ref(), self.scope)?;
        let mut out = Adoption::default();
        let mut entries = Vec::new();
        for lease in &plan.leases {
            let at = names.get(&lease.addr).cloned().unwrap_or(Names::None);
            let at_name = match (&at, records.get(&lease.addr)) {
                (Names::Adopted { forward, .. }, Some(record)) => {
                    Some((forward, record.as_slice()))
                }
                _ => None,
            };
            let id = (lease.client.as_ref()).map(|client| identity(client, at_name));
            let admit = admit(view.as_ref(), &scope, &input, lease, id.as_ref(), self.now)?;
            out.tally(
                lease,
                admit,
                id.as_ref().is_some_and(|(_, guessed)| *guessed),
            );
            if matches!(admit, Admit::Write { .. }) {
                entries.push((lease.clone(), id, at));
            }
        }
        out.changes = stage(view.as_ref(), &mut scope, &input, &plan, &entries, self.now)?;
        Ok(out)
    }

    async fn adopt(
        &self,
        pushes: &[Snapshot],
        names: &BTreeMap<Ipv4Addr, Names>,
        own: &BTreeSet<Ipv4Addr>,
    ) -> Adoption {
        self.try_adopt(pushes, names, own).await.expect("adoption")
    }

    /// Adopts one push of the lab's mirror and commits every change.
    async fn run(&self, leases: Vec<IrLease>, names: &BTreeMap<Ipv4Addr, Names>) -> Adoption {
        let adoption = self
            .adopt(
                &[self.push(self.mirror, 7, self.now, 0, leases)],
                names,
                &BTreeSet::new(),
            )
            .await;
        self.commit(&adoption).await;
        adoption
    }

    async fn commit(&self, adoption: &Adoption) {
        for change in &adoption.changes {
            self.store
                .propose(change.batch.clone())
                .await
                .expect("commit");
        }
    }

    async fn row(&self, last: u8) -> Option<Lease> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        view.get_typed(&LEASES, &(self.vrf, ip(last)))
            .expect("read")
            .map(|(row, _)| row)
    }

    async fn index(&self, client: &ClientKey) -> Option<Ipv4Addr> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        view.get_typed(&LEASES_BY_CLIENT, &(self.scope, client.identity()))
            .expect("read")
            .map(|(entry, _)| entry.addr)
    }
}

fn address(ip: Ipv4Addr, interface: Option<InterfaceId>, name: Option<&str>) -> IpamCommand {
    IpamCommand::CreateAddress(AddressInput {
        id: None,
        vrf: None,
        ip: ip.into(),
        status: None,
        interface,
        dns_name: name.map(|name| name.parse().expect("fqdn")),
        tags: BTreeSet::new(),
        custom: BTreeMap::new(),
        description: None,
    })
}

fn codes(adoption: &Adoption) -> Vec<(String, String)> {
    adoption
        .skipped
        .iter()
        .map(|item| (item.item.clone(), item.code.clone()))
        .collect()
}

fn unnamed(lease: IrLease) -> IrLease {
    IrLease {
        hostname: None,
        ..lease
    }
}

fn none() -> BTreeMap<Ipv4Addr, Names> {
    BTreeMap::new()
}

/// No row: put, expected absent. The end is the source's remaining time from Tenko's
/// reception, whatever the source's clock says, also beyond the scope's longest lease.
#[tokio::test]
async fn a_free_address_gets_the_adopted_row_with_its_end_on_tenkos_clock() {
    let lab = Lab::new().await;
    // The source's clock runs an hour behind; one lease has 600 s left, one ten hours.
    let leases = vec![
        lab.lease(51, 1, -3_600, 600),
        lab.lease(52, 2, -3_600, 36_000),
    ];
    let adoption = lab
        .adopt(
            &[lab.push(lab.mirror, 7, lab.now, -3_600, leases)],
            &none(),
            &BTreeSet::new(),
        )
        .await;
    assert!(adoption.changes[0].images[0].before.is_none());
    lab.commit(&adoption).await;
    let row = lab.row(51).await.expect("adopted");
    assert_eq!(
        (row.state, row.client.clone()),
        (BindingState::Active, guessed(1))
    );
    assert_eq!(row.ends, secs(lab.now, 600));
    assert_eq!(row.granted, Some(lab.now));
    assert_eq!(row.hostname.as_deref(), Some("host1"));
    let adopted = row.adopted.expect("adopted");
    assert_eq!(
        (adopted.mirror, adopted.sequence, adopted.guessed),
        (lab.mirror, 7, true)
    );
    assert_eq!(
        lab.row(52).await.expect("row").ends,
        secs(lab.now, 36_000),
        "never cut to Tenko's maximum"
    );
    assert_eq!(lab.index(&guessed(1)).await, Some(ip(51)));
    assert_eq!(
        (
            adoption.counts.leases_adopted,
            adoption.counts.leases_guessed
        ),
        (2, 2)
    );
}

/// The end mapping: reception plus the source's remaining time, `received + max_secs` for
/// a reservation's lease without an end, and never before reception (an end that has
/// passed is not adopted).
#[tokio::test]
async fn the_end_is_the_reception_plus_the_sources_remaining_time() {
    let lab = Lab::new().await;
    let received = secs(lab.now, -300);
    let mut reservation = lab.lease(51, 1, -300, 0);
    (reservation.state, reservation.expires) = (IrLeaseState::ActiveReservation, None);
    let leases = vec![
        reservation,
        lab.lease(52, 2, -300, 600),
        lab.lease(53, 3, -300, -100),
    ];
    let adoption = lab
        .adopt(
            &[lab.push(lab.mirror, 7, received, -300, leases)],
            &none(),
            &BTreeSet::new(),
        )
        .await;
    lab.commit(&adoption).await;
    assert_eq!(
        lab.row(51).await.expect("row").ends,
        secs(received, i64::from(HOUR))
    );
    assert_eq!(lab.row(52).await.expect("row").ends, secs(lab.now, 300));
    // An end before `taken_at` maps to `received`, which has passed: no row.
    assert!(lab.row(53).await.is_none());
}

/// Each row the change writes is expected as it was read: a row written or changed since
/// fails the commit.
#[tokio::test]
async fn a_row_changed_after_the_adoption_fails_its_commit() {
    let lab = Lab::new().await;
    lab.put(53, &guessed(9), BindingState::Expired, lab.now)
        .await;
    let push = lab.push(
        lab.mirror,
        7,
        lab.now,
        0,
        vec![lab.lease(51, 1, 0, 600), lab.lease(53, 3, 0, 600)],
    );
    let adoption = lab.adopt(&[push], &none(), &BTreeSet::new()).await;
    lab.put(51, &guessed(9), BindingState::Expired, lab.now)
        .await;
    lab.put(53, &guessed(8), BindingState::Expired, lab.now)
        .await;
    for change in &adoption.changes {
        let error = lab
            .store
            .propose(change.batch.clone())
            .await
            .expect_err("a changed row");
        assert!(
            matches!(error, tenko_store::StoreError::PreconditionFailed(_)),
            "{error:?}"
        );
    }
}

/// Ended rows are replaced, each with its image.
#[tokio::test]
async fn ended_rows_are_replaced_with_their_images() {
    let lab = Lab::new().await;
    let past = secs(lab.now, -10);
    lab.put(53, &guessed(9), BindingState::Expired, secs(lab.now, 300))
        .await;
    lab.put(54, &guessed(9), BindingState::Released, secs(lab.now, 300))
        .await;
    lab.put(55, &guessed(9), BindingState::Active, past).await;
    lab.put(56, &nobody(), BindingState::Abandoned, past).await;
    let leases = (53..=56)
        .map(|last| lab.lease(last, last, 0, 600))
        .collect();
    let adoption = lab.run(leases, &none()).await;
    assert!(adoption.skipped.is_empty(), "{:?}", adoption.skipped);
    for (change, last) in adoption.changes.iter().zip(53..) {
        assert!(change.images[0].before.is_some(), "image of .{last}");
        assert_eq!(lab.row(last).await.expect("row").client, guessed(last));
    }
}

/// The same client's active row is replaced; another client's, or a hold that has not
/// ended, is skipped `held_other`; the job's own row is replaced by the push.
#[tokio::test]
async fn an_active_row_is_replaced_only_for_its_own_client_or_the_jobs_own() {
    let lab = Lab::new().await;
    let later = secs(lab.now, 900);
    lab.put(57, &guessed(57), BindingState::Active, later).await;
    lab.put(58, &guessed(9), BindingState::Active, later).await;
    lab.put(59, &nobody(), BindingState::Abandoned, later).await;
    let mut marked = lab.stored(61, &guessed(9), BindingState::Active, later);
    marked.adopted = Some(Adopted {
        mirror: lab.mirror,
        sequence: 6,
        guessed: true,
    });
    lab.write(marked).await;
    // In `own`, but the row no longer carries the job's mark: another client's binding.
    lab.put(64, &guessed(9), BindingState::Active, later).await;
    let leases: Vec<_> = [57, 58, 59, 61, 64]
        .iter()
        .map(|&last| lab.lease(last, last, 0, 600))
        .collect();
    let own = BTreeSet::from([ip(61), ip(64)]);
    let adoption = lab
        .adopt(
            &[lab.push(lab.mirror, 7, lab.now, 0, leases)],
            &none(),
            &own,
        )
        .await;
    lab.commit(&adoption).await;
    assert_eq!(
        codes(&adoption),
        [
            ("192.0.2.58".to_owned(), skip::HELD_OTHER.to_owned()),
            ("192.0.2.59".to_owned(), skip::HELD_OTHER.to_owned()),
            ("192.0.2.64".to_owned(), skip::HELD_OTHER.to_owned())
        ]
    );
    // The same client's binding is not shortened to the push's end.
    assert_eq!(lab.row(57).await.expect("row").ends, later);
    assert_eq!(lab.row(58).await.expect("row").client, guessed(9), "left");
    assert_eq!(
        lab.row(61).await.expect("row").client,
        guessed(61),
        "the push wins"
    );
    assert_eq!(adoption.counts.leases_skipped, 3);
}

/// A hold row (declined, or two clients) never replaces a row that still blocks: another
/// client's binding or a hold that has not ended.
#[tokio::test]
async fn a_hold_row_never_replaces_a_row_that_blocks() {
    let lab = Lab::new().await;
    let later = secs(lab.now, 900);
    lab.put(57, &guessed(9), BindingState::Active, later).await;
    lab.put(58, &nobody(), BindingState::Abandoned, later).await;
    let mut declined = lab.lease(57, 4, 0, 600);
    declined.state = IrLeaseState::Declined;
    let ours = lab.push(
        lab.mirror,
        7,
        lab.now,
        0,
        vec![declined, lab.lease(58, 1, 0, 1_200)],
    );
    let theirs = lab.push(
        MirrorId::generate(),
        4,
        lab.now,
        0,
        vec![lab.lease(58, 2, 0, 600)],
    );
    let adoption = lab.adopt(&[ours, theirs], &none(), &BTreeSet::new()).await;
    lab.commit(&adoption).await;
    assert_eq!(
        codes(&adoption),
        [
            ("192.0.2.57".to_owned(), skip::HELD_OTHER.to_owned()),
            ("192.0.2.58".to_owned(), skip::HELD_OTHER.to_owned())
        ]
    );
    assert_eq!(lab.row(57).await.expect("row").client, guessed(9));
    assert_eq!(lab.row(58).await.expect("row").ends, later);
}

/// The same client's later end survives a re-run with the address in `own`: the row is
/// not rewritten with the push's shorter end.
#[tokio::test]
async fn a_rerun_keeps_the_same_clients_later_end() {
    let lab = Lab::new().await;
    let later = secs(lab.now, 900);
    lab.put(67, &guessed(67), BindingState::Active, later).await;
    let push = lab.push(lab.mirror, 7, lab.now, 0, vec![lab.lease(67, 67, 0, 600)]);
    let first = lab
        .adopt(std::slice::from_ref(&push), &none(), &BTreeSet::new())
        .await;
    lab.commit(&first).await;
    assert_eq!(lab.row(67).await.expect("row").ends, later);
    let again = lab.adopt(&[push], &none(), &BTreeSet::from([ip(67)])).await;
    assert!(again.changes.is_empty(), "the row already holds the lease");
    lab.commit(&again).await;
    assert_eq!(lab.row(67).await.expect("row").ends, later);
}

/// WP14.2: a guessed row its client renewed under either form keeps its identity and mark,
/// so a later pass of the same job still finds it the job's own, and the push never
/// shortens the end the renewal wrote.
#[tokio::test]
async fn a_guessed_row_renewed_under_either_form_stays_the_jobs_own() {
    for client_id in [None, Some([&[1][..], &mac(68)].concat())] {
        let lab = Lab::new().await;
        let push = lab.push(lab.mirror, 7, lab.now, 0, vec![lab.lease(68, 68, 0, 600)]);
        let first = lab
            .adopt(std::slice::from_ref(&push), &none(), &BTreeSet::new())
            .await;
        lab.commit(&first).await;
        let adopted = lab.row(68).await.expect("row");
        assert!(adopted.adopted.is_some_and(|mark| mark.guessed));
        // The client's renewal as the committer writes it.
        let later = secs(lab.now, 1_800);
        let renewal = PendingChange::new(
            tenko_core::dhcp::LeaseEventKind::Renewed,
            lab.vrf,
            lab.scope,
            ip(68),
            1,
            &mac(68),
            client_id.as_deref(),
            BindingState::Active,
            secs(lab.now, 10),
            later,
        )
        .to_lease(NodeId(1), Some(&adopted));
        assert_eq!(renewal.client, adopted.client, "{client_id:?}");
        lab.write(renewal).await;
        let again = lab.adopt(&[push], &none(), &BTreeSet::from([ip(68)])).await;
        lab.commit(&again).await;
        let row = lab.row(68).await.expect("row");
        assert_eq!(
            (&row.client, row.ends),
            (&adopted.client, later),
            "{client_id:?}"
        );
        assert_eq!(
            row.adopted, adopted.adopted,
            "{client_id:?}: still the job's own"
        );
    }
}

/// A lease that ran out between the push and the adoption is the source's expired lease:
/// no row, no skip, and the client's other bound row is not ended.
#[tokio::test]
async fn a_lease_run_out_since_the_push_is_not_adopted() {
    let lab = Lab::new().await;
    let bound = secs(lab.now, 900);
    lab.put(71, &guessed(7), BindingState::Active, bound).await;
    let push = lab.push(
        lab.mirror,
        7,
        secs(lab.now, -700),
        0,
        vec![lab.lease(70, 7, 0, 600)],
    );
    let adoption = lab.adopt(&[push], &none(), &BTreeSet::new()).await;
    assert!(adoption.changes.is_empty());
    assert_eq!(adoption.skipped, []);
    assert!(lab.row(70).await.is_none());
    let other = lab.row(71).await.expect("row");
    assert_eq!((other.state, other.ends), (BindingState::Active, bound));
}

/// A pushed lease at an address the scope cannot lease refuses the whole adoption.
#[tokio::test]
async fn a_lease_at_an_address_the_scope_cannot_lease_refuses_the_adoption() {
    let lab = Lab::new().await;
    for bad in ["192.0.2.0", "192.0.2.255", "198.51.100.5"] {
        let mut lease = lab.lease(51, 1, 0, 600);
        lease.ip = bad.parse().expect("ip");
        let push = lab.push(
            lab.mirror,
            7,
            lab.now,
            0,
            vec![lab.lease(52, 2, 0, 600), lease],
        );
        let error = lab
            .try_adopt(&[push], &none(), &BTreeSet::new())
            .await
            .expect_err(bad);
        assert!(error.is(MIRROR_INVALID), "{bad}: {error:?}");
        assert_eq!(
            error.coded().params.get("path").map(String::as_str),
            Some("dhcp.leases[1].ip")
        );
    }
}

/// A row without an adopted name keeps the names recorded at the address, so the worker
/// still removes them under the last client's DHCID.
#[tokio::test]
async fn a_row_without_an_adopted_name_keeps_the_names_recorded_at_the_address() {
    let lab = Lab::new().await;
    let mut old = lab.stored(69, &guessed(9), BindingState::Expired, lab.now);
    old.ddns.forward = Some(DnsName::new("old.example.test").expect("name"));
    let recorded = old.ddns.clone();
    lab.write(old).await;
    lab.run(vec![lab.lease(69, 1, 0, 600)], &none()).await;
    assert_eq!(lab.row(69).await.expect("row").ddns, recorded);
}

/// The scope's rows are read up to its last address: a client's bound row there is ended.
#[tokio::test]
async fn the_last_address_of_the_scope_is_read() {
    let lab = Lab::new().await;
    lab.put(255, &guessed(5), BindingState::Active, secs(lab.now, 900))
        .await;
    lab.run(vec![lab.lease(65, 5, 0, 600)], &none()).await;
    assert_eq!(
        lab.row(255).await.expect("row").state,
        BindingState::Expired
    );
}

/// A Tenko reservation for another client skips the lease `reserved_other`; its own client
/// is adopted. Two clients at one address in the pushes give one hold row and `conflict`.
#[tokio::test]
async fn a_reservation_and_a_conflict_are_skipped_apart() {
    let lab = Lab::new().await;
    let partner = MirrorId::generate();
    let ours = lab.push(
        lab.mirror,
        7,
        lab.now,
        0,
        vec![
            lab.lease(60, 0x21, 0, 600),
            lab.lease(62, 1, 0, 600),
            lab.lease(63, 3, 0, 600),
            unnamed(lab.lease(66, 6, 0, 1_200)),
        ],
    );
    // The partner's later lease of client :03 carries no host name; its earlier lease of
    // client :06 does.
    let later = unnamed(lab.lease(63, 3, 0, 1_200));
    let theirs = lab.push(
        partner,
        4,
        lab.now,
        0,
        vec![lab.lease(62, 2, 0, 900), later, lab.lease(66, 6, 0, 600)],
    );
    let adoption = lab
        .adopt(&[ours.clone(), theirs.clone()], &none(), &BTreeSet::new())
        .await;
    lab.commit(&adoption).await;
    assert_eq!(
        codes(&adoption),
        [
            ("192.0.2.60".to_owned(), skip::RESERVED_OTHER.to_owned()),
            ("192.0.2.62".to_owned(), skip::CONFLICT.to_owned())
        ]
    );
    assert!(lab.row(60).await.is_none());
    let hold = lab.row(62).await.expect("hold row");
    assert_eq!(
        (hold.state, hold.client.identity()),
        (BindingState::Abandoned, vec![0, 0])
    );
    assert_eq!(hold.ends, secs(lab.now, 900), "the later end");
    assert!(hold.adopted.is_some(), "the rollback finds it");
    let same = lab.row(63).await.expect("row");
    assert_eq!(
        (same.ends, same.adopted.expect("adopted").mirror),
        (secs(lab.now, 1_200), partner)
    );
    assert_eq!(same.hostname.as_deref(), Some("host3"), "not erased");
    let kept = lab.row(66).await.expect("row");
    assert_eq!(
        (kept.ends, kept.hostname.as_deref()),
        (secs(lab.now, 1_200), Some("host6")),
        "the later end keeps the earlier push's host name"
    );
    // The reservation's own client is adopted at its address.
    let adoption = lab
        .adopt(
            &[lab.push(lab.mirror, 8, lab.now, 0, vec![lab.lease(60, 0x20, 0, 600)])],
            &none(),
            &BTreeSet::new(),
        )
        .await;
    assert_eq!(adoption.skipped, []);
    assert_eq!(adoption.counts.leases_adopted, 1);
    // So is the client of a reservation that holds its key as option 61 data.
    let mut keyed = lab.lease(97, 7, 0, 600);
    keyed.client = pushed(&SEVEN);
    let adoption = lab
        .adopt(
            &[lab.push(lab.mirror, 8, lab.now, 0, vec![keyed])],
            &none(),
            &BTreeSet::new(),
        )
        .await;
    assert_eq!(
        (adoption.skipped, adoption.counts.leases_adopted),
        (vec![], 1)
    );
}

// WP14.2: a reservation imported from Windows keeps Windows' key.
/// A lease at a reservation by Windows' key S is adopted when its key is S, in any form the
/// push gives, and skipped `reserved_other` for another key.
#[tokio::test]
async fn a_lease_at_a_windows_reservation_is_adopted_for_its_key() {
    const KEY: [u8; 7] = [0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60];
    let lab = Lab::new().await;
    // A key is stored from data format 11 on, as a migration's bump records it.
    let mut batch = tenko_store::WriteBatch::for_request(&person());
    let record = tenko_store::format::StoredFormat {
        version: tenko_ipam::reserve::WINDOWS_KEY_FORMAT,
        written_by: String::new(),
    };
    tenko_store::format::stage_stored(&mut batch, None, &record).expect("stage");
    lab.store.propose(batch).await.expect("the format record");
    let marked = InterfaceId::generate();
    let commands = vec![
        IpamCommand::CreateHost(HostInput {
            id: Some(HostId::generate()),
            tenant: None,
            name: "laptop".parse().expect("name"),
            mode: Some(AssignmentMode::Reserved),
            lock: None,
            site: None,
            interfaces: vec![InterfaceInput {
                windows_key: Some(HexBytes(KEY.to_vec())),
                ..nic(marked, "eth0", None, None)
            }],
            tags: BTreeSet::new(),
            custom: BTreeMap::new(),
            description: None,
        }),
        address(ip(96), Some(marked), None),
    ];
    IpamService::with_direct_jobs(Arc::clone(&lab.store))
        .expect("ipam")
        .execute(&commands, &person(), &PlanOptions::default())
        .await
        .expect("the marked reservation");
    let mut other = lab.lease(96, 8, 0, 600);
    other.client = pushed(&SEVEN);
    let adoption = lab
        .adopt(
            &[lab.push(lab.mirror, 7, lab.now, 0, vec![other])],
            &none(),
            &BTreeSet::new(),
        )
        .await;
    assert_eq!(
        codes(&adoption),
        [("192.0.2.96".to_owned(), skip::RESERVED_OTHER.to_owned())]
    );
    let mut own = lab.lease(96, 8, 0, 600);
    own.client = pushed(&KEY);
    let adoption = lab
        .adopt(
            &[lab.push(lab.mirror, 8, lab.now, 0, vec![own])],
            &none(),
            &BTreeSet::new(),
        )
        .await;
    assert_eq!(
        (adoption.skipped, adoption.counts.leases_adopted),
        (vec![], 1)
    );
}

/// A duplicate address within one push follows the union rule: the same client keeps the
/// later end in one row, two clients give one hold row and `conflict`.
#[tokio::test]
async fn a_duplicate_address_within_one_push_follows_the_union_rule() {
    let lab = Lab::new().await;
    let leases = vec![
        lab.lease(70, 7, 0, 600),
        lab.lease(70, 7, 0, 1_200),
        lab.lease(71, 1, 0, 1_500),
        lab.lease(71, 2, 0, 900),
    ];
    let adoption = lab.run(leases, &none()).await;
    assert_eq!(adoption.changes.len(), 2);
    let same = lab.row(70).await.expect("row");
    assert_eq!((same.client, same.ends), (guessed(7), secs(lab.now, 1_200)));
    let hold = lab.row(71).await.expect("hold row");
    assert_eq!(
        (hold.state, hold.client.identity(), hold.ends),
        (BindingState::Abandoned, vec![0, 0], secs(lab.now, 1_500))
    );
    assert_eq!(
        codes(&adoption),
        [("192.0.2.71".to_owned(), skip::CONFLICT.to_owned())]
    );
    assert_eq!(
        (
            adoption.counts.leases_adopted,
            adoption.counts.leases_skipped
        ),
        (1, 1)
    );
}

/// The public check reads IPAM's name by address.
#[tokio::test]
async fn the_ipam_check_reads_the_address() {
    let lab = Lab::new().await;
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    assert!(ipam_named(view.as_ref(), lab.vrf, ip(20).into()).expect("read"));
    assert!(!ipam_named(view.as_ref(), lab.vrf, ip(60).into()).expect("read"));
}

/// A declined lease becomes a hold row for the decline hold time.
#[tokio::test]
async fn a_declined_lease_is_held_for_the_decline_hold() {
    let lab = Lab::new().await;
    let mut declined = lab.lease(64, 4, 0, 600);
    declined.state = IrLeaseState::Declined;
    let adoption = lab.run(vec![declined], &none()).await;
    let row = lab.row(64).await.expect("row");
    assert_eq!(
        (row.state, row.ends),
        (BindingState::Abandoned, secs(lab.now, i64::from(HOLD)))
    );
    assert_eq!(adoption.counts.leases_declined, 1);
}

/// The client's other bound row in the scope is ended in the same change, so its index
/// entry points at the adopted row.
#[tokio::test]
async fn the_same_clients_other_row_is_ended_in_the_same_change() {
    let lab = Lab::new().await;
    lab.put(80, &guessed(5), BindingState::Active, secs(lab.now, 900))
        .await;
    let adoption = lab.run(vec![lab.lease(65, 5, 0, 600)], &none()).await;
    let change = &adoption.changes[0];
    assert_eq!(change.images.len(), 2);
    assert!(change.images[1].before.is_some());
    let ended = lab.row(80).await.expect("row");
    assert_eq!((ended.state, ended.ends), (BindingState::Expired, lab.now));
    assert_eq!(lab.index(&guessed(5)).await, Some(ip(65)));
}

/// Creates the host `name` of `mode` with an `eth0` of client `k`'s MAC address, at the address
/// `at` gives, with the DNS name beside it.
async fn host(
    lab: &Lab,
    (name, mode): (&str, AssignmentMode),
    k: u8,
    at: (Ipv4Addr, Option<&str>),
) -> InterfaceId {
    let interface = InterfaceId::generate();
    let commands = vec![
        IpamCommand::CreateHost(HostInput {
            id: Some(HostId::generate()),
            tenant: None,
            name: name.parse().expect("name"),
            mode: Some(mode),
            lock: None,
            site: None,
            interfaces: vec![nic(interface, "eth0", Some(MacAddr::new(mac(k))), None)],
            tags: BTreeSet::new(),
            custom: BTreeMap::new(),
            description: None,
        }),
        address(at.0, Some(interface), at.1),
    ];
    IpamService::with_direct_jobs(Arc::clone(&lab.store))
        .expect("ipam")
        .execute(&commands, &person(), &PlanOptions::default())
        .await
        .expect("the host");
    interface
}

/// The DDNS fields per row kind: an adopted name carries the scope's policy with the zone
/// and the names in the legacy `ddns` block under Tenko's DHCID of the identity Windows'
/// DHCID names; no name carries no policy; a skipped name and an address IPAM names carry
/// DDNS off. The legacy block reads through as the names the worker sees.
#[tokio::test]
async fn each_row_kind_carries_its_ddns_fields() {
    let lab = Lab::new().await;
    let zone = ZoneId::generate();
    let forward = DnsName::new("host6.example.test").expect("name");
    let reverse = DnsName::new("66.2.0.192.in-addr.arpa").expect("name");
    // Windows wrote the DHCID of the client without option 61: that identity is taken.
    let hardware = ClientKey {
        htype: 1,
        chaddr: HexBytes(mac(6).to_vec()),
        client_id: None,
    };
    let names = BTreeMap::from([
        (
            ip(66),
            Names::Adopted {
                zone,
                forward: forward.clone(),
                reverse: Some(reverse.clone()),
            },
        ),
        (ip(67), Names::Skipped),
    ]);
    // A device that IPAM observes holds an address of the pool, which stays dynamic.
    host(
        &lab,
        ("camera", AssignmentMode::Dynamic),
        9,
        (ip(88), Some("camera.example.test")),
    )
    .await;
    let records = BTreeMap::from([(ip(66), dhcid(&hardware, &forward))]);
    let leases = vec![
        lab.lease(66, 6, 0, 600),
        lab.lease(67, 7, 0, 600),
        lab.lease(68, 8, 0, 600),
        lab.lease(88, 9, 0, 600),
    ];
    let push = lab.push(lab.mirror, 7, lab.now, 0, leases);
    let adoption = (lab
        .adopt_at(&[push], &names, &records, &BTreeSet::new())
        .await)
        .expect("adoption");
    lab.commit(&adoption).await;

    let with_name = lab.row(66).await.expect("row");
    assert_eq!(with_name.client, hardware);
    assert!(!with_name.adopted.expect("adopted").guessed);
    let policy = with_name.ddns_policy.expect("the scope's policy");
    assert_eq!((policy.enabled, policy.forward_zone), (true, Some(zone)));
    assert_eq!(
        (with_name.fqdn.as_deref(), with_name.fqdn_flags),
        (Some("host6.example.test"), Some(ClientFqdn::FLAG_S))
    );
    let id = HexBytes(dhcid(&hardware, &forward));
    assert_eq!(with_name.ddns.forward.as_ref(), Some(&forward));
    assert_eq!(with_name.ddns.reverse.as_ref(), Some(&reverse));
    assert_eq!(with_name.ddns.dhcid.as_ref(), Some(&id));
    assert_eq!(with_name.ddns.updated, Some(lab.now));
    // Pinned: the worker reads the adopted names through the legacy block.
    let through = DdnsNames::through(None, &with_name.ddns);
    assert_eq!(through.forward, [(forward.clone(), id)]);
    assert_eq!(through.ptr, Some((reverse, Some(forward))));

    let skipped = lab.row(67).await.expect("row");
    assert_eq!(
        skipped.ddns_policy.map(|policy| policy.enabled),
        Some(false)
    );
    assert_eq!(skipped.ddns, DdnsState::default());
    let plain = lab.row(68).await.expect("row");
    assert_eq!(
        (plain.ddns_policy, plain.ddns),
        (None, DdnsState::default())
    );
    // IPAM names .88 by address: DDNS off, the lease adopted, the name listed.
    let ipam = lab.row(88).await.expect("adopted");
    assert_eq!(ipam.ddns_policy.map(|policy| policy.enabled), Some(false));
    assert_eq!(
        codes(&adoption),
        [("192.0.2.88".to_owned(), skip::IPAM_NAME.to_owned())]
    );
    assert_eq!(
        (
            adoption.counts.leases_adopted,
            adoption.counts.names_skipped
        ),
        (4, 1)
    );
}

/// A client's lease at an address Tenko would not lease is skipped `outside_pool`, and nothing
/// is written there: outside the pool, in an exclusion, and at an address that IPAM holds, in
/// the pool or outside it. The lease beside them, in the pool, is adopted.
#[tokio::test]
async fn a_lease_at_an_address_tenko_does_not_lease_is_skipped() {
    let lab = Lab::new().await;
    ConfigService::with_direct_jobs(Arc::clone(&lab.store))
        .create_exclusion(&person(), lab.scope, ip(90).into(), ip(91).into(), None)
        .await
        .expect("exclusion");
    let scanner = ("scanner", AssignmentMode::Static);
    host(&lab, scanner, 0x30, (ip(92), None)).await;
    let leases = vec![
        // The address of `nas.example.test` in IPAM.
        lab.lease(20, 1, 0, 600),
        lab.lease(30, 2, 0, 600),
        lab.lease(90, 3, 0, 600),
        lab.lease(92, 4, 0, 600),
        lab.lease(93, 5, 0, 600),
    ];
    let adoption = lab.run(leases, &none()).await;
    let skipped = |last: u8| (ip(last).to_string(), skip::OUTSIDE_POOL.to_owned());
    assert_eq!(codes(&adoption), [20, 30, 90, 92].map(skipped));
    assert_eq!(
        (
            adoption.counts.leases_adopted,
            adoption.counts.leases_skipped
        ),
        (1, 4)
    );
    for last in [20, 30, 90, 92] {
        assert!(lab.row(last).await.is_none(), "nothing at .{last}");
    }
    assert_eq!(lab.row(93).await.expect("adopted").client, guessed(5));
}

/// A reservation outside the pool is leased to its own client, so that client's lease is
/// adopted there; another client's is skipped as reserved for another, not as outside the pool.
#[tokio::test]
async fn a_lease_at_its_own_reservation_outside_the_pool_is_adopted() {
    let lab = Lab::new().await;
    let gate = ("gate", AssignmentMode::Reserved);
    host(&lab, gate, 0x31, (ip(40), None)).await;
    let push = |sequence, k| {
        let leases = vec![lab.lease(40, k, 0, 600)];
        lab.push(lab.mirror, sequence, lab.now, 0, leases)
    };
    let other = lab.adopt(&[push(7, 0x32)], &none(), &BTreeSet::new()).await;
    assert_eq!(
        codes(&other),
        [("192.0.2.40".to_owned(), skip::RESERVED_OTHER.to_owned())]
    );
    let own = lab.adopt(&[push(8, 0x31)], &none(), &BTreeSet::new()).await;
    lab.commit(&own).await;
    assert_eq!(own.skipped, []);
    assert_eq!(own.counts.leases_adopted, 1);
    assert_eq!(lab.row(40).await.expect("adopted").client, guessed(0x31));
}

/// A hold row belongs to no client and only keeps the address from others, so it is not judged:
/// a declined address outside the pool is held as one inside it.
#[tokio::test]
async fn a_hold_row_outside_the_pool_is_written() {
    let lab = Lab::new().await;
    let mut declined = lab.lease(30, 2, 0, 600);
    declined.state = IrLeaseState::Declined;
    let adoption = lab.run(vec![declined], &none()).await;
    assert_eq!(adoption.skipped, []);
    assert_eq!(adoption.counts.leases_declined, 1);
    assert_eq!(
        lab.row(30).await.expect("held").state,
        BindingState::Abandoned
    );
}

/// A second run of the job with the same push skips the same leases again and writes nothing.
#[tokio::test]
async fn a_second_run_skips_the_same_leases_outside_the_pool() {
    let lab = Lab::new().await;
    let leases = vec![lab.lease(30, 2, 0, 600), lab.lease(93, 5, 0, 600)];
    let push = lab.push(lab.mirror, 7, lab.now, 0, leases);
    let pushes = std::slice::from_ref(&push);
    let outside = [("192.0.2.30".to_owned(), skip::OUTSIDE_POOL.to_owned())];
    let first = lab.adopt(pushes, &none(), &BTreeSet::new()).await;
    lab.commit(&first).await;
    assert_eq!(codes(&first), outside);
    assert_eq!(first.changes.len(), 1);
    let again = lab.adopt(pushes, &none(), &BTreeSet::from([ip(93)])).await;
    assert_eq!(codes(&again), outside);
    assert!(again.changes.is_empty(), "nothing more to write");
    assert!(lab.row(30).await.is_none());
    assert_eq!(lab.row(93).await.expect("adopted").client, guessed(5));
}

/// The address of a lease the job adopted is judged again: a host a person registers there in
/// IPAM after step 3 takes it from the client, so the delta lists the lease, also when the push
/// gives the end the row holds. A reservation for the client itself changes nothing. IPAM refuses
/// the address to a static host of another device (`ipam.address.leased`), so the host is the
/// client's first and then gets the MAC address of `k`.
#[tokio::test]
async fn a_lease_the_job_adopted_is_judged_again() {
    let own = BTreeSet::from([ip(93)]);
    for (mode, k, code) in [
        (AssignmentMode::Static, 0x30, Some(skip::OUTSIDE_POOL)),
        (AssignmentMode::Reserved, 0x30, Some(skip::RESERVED_OTHER)),
        (AssignmentMode::Reserved, 5, None),
    ] {
        let lab = Lab::new().await;
        let push = lab.push(lab.mirror, 7, lab.now, 0, vec![lab.lease(93, 5, 0, 600)]);
        let pushes = std::slice::from_ref(&push);
        let first = lab.adopt(pushes, &none(), &BTreeSet::new()).await;
        lab.commit(&first).await;
        assert_eq!(first.counts.leases_adopted, 1, "step 3");

        let interface = host(&lab, ("later", mode), 5, (ip(93), None)).await;
        let patch = InterfacePatch {
            mac: Some(Some(MacAddr::new(mac(k)))),
            ..InterfacePatch::default()
        };
        let update = IpamCommand::UpdateInterface(UpdateInterface {
            id: interface,
            expected: None,
            patch,
        });
        IpamService::with_direct_jobs(Arc::clone(&lab.store))
            .expect("ipam")
            .execute(&[update], &person(), &PlanOptions::default())
            .await
            .expect("another MAC address");
        let delta = lab.adopt(pushes, &none(), &own).await;
        let skipped = code.map(|code| ("192.0.2.93".to_owned(), code.to_owned()));
        assert_eq!(codes(&delta), Vec::from_iter(skipped), "{mode:?} {k:#x}");
        assert_eq!(delta.counts.leases_adopted, u32::from(code.is_none()));
        assert!(delta.changes.is_empty(), "the row stands: {mode:?} {k:#x}");
    }
}

/// Windows' key S as the exporter sends it: six octets as a MAC address, else the octets.
fn pushed(key: &[u8]) -> IrClientId {
    let mac = <[u8; 6]>::try_from(key).ok().map(MacAddr::new);
    IrClientId {
        mac,
        client_id: mac.is_none().then(|| HexBytes(key.to_vec())),
    }
}

/// The stored form of S with the type octet `kind` (0: no option 61, `htype` 1, `chaddr` S).
fn form(kind: u8, key: &[u8]) -> ClientKey {
    match kind {
        0 => ClientKey {
            htype: 1,
            chaddr: HexBytes(key.to_vec()),
            client_id: None,
        },
        _ => ClientKey {
            htype: 0,
            chaddr: HexBytes::default(),
            client_id: Some(HexBytes([&[kind][..], key].concat())),
        },
    }
}

/// The contract with the engine's lookups: whatever Windows' record at the name, every
/// identity the adoption stores is one of [`ADOPTED_FORMS`] with Windows' key S, carries a
/// `chaddr` only in the form without option 61, and is not guessed exactly when the record
/// verifies for it: a record of type code 0, 1 or 2 for that form (an S too long for a
/// `chaddr` has no type 0 form; one too short for an IAID has no type 2 one).
#[test]
fn restore_then_key_gives_s_back() {
    let name = DnsName::new("pc.corp.example.test").expect("a name");
    let keys: [Vec<u8>; 6] = [
        vec![7],
        mac(3).to_vec(),
        // An IAID starting ff, then a DUID: the type comes from the record, not the shape.
        [&[0xff, 0, 0, 1][..], &[0, 1, 0, 1, 0x2b, 0x2c]].concat(),
        (0..16).collect(),
        (0..17).collect(),
        // The longest S a push carries (`ir::mirror`): `01` and S still fit option 61.
        (0..254).collect(),
    ];
    for key in &keys {
        let records: Vec<Vec<u8>> = [0u8, 1, 0xff]
            .map(|kind| dhcid(&form(kind, key), &name))
            .into();
        let verified: Vec<&Vec<u8>> = (records.iter().zip([0, 1, 2]))
            .filter(|(record, code)| record[1] == *code && (*code != 0 || key.len() <= 16))
            .map(|(record, _)| record)
            .collect();
        let others = [None, Some(Vec::new()), Some(vec![0, 3, 1])].into_iter();
        for record in others.chain(records.iter().cloned().map(Some)) {
            let (stored, guessed) = identity(&pushed(key), record.as_deref().map(|r| (&name, r)));
            let id = stored.identity();
            let what = format!("{key:02x?} {record:02x?}");
            assert!(ADOPTED_FORMS.contains(&[id[0], id[1]]), "{what}");
            assert_eq!(windows_key(&id), Some(key.as_slice()), "{what}");
            assert_eq!(stored.chaddr.0.is_empty(), id[0] == 1, "{what}");
            let matched = record.as_ref().is_some_and(|r| verified.contains(&r));
            assert_eq!(guessed, !matched, "{what}");
            if matched {
                assert_eq!(Some(dhcid(&stored, &name)), record, "{what}");
            } else {
                assert_eq!(stored, form(1, key), "{what}: no record is 01 and S");
            }
        }
    }
}

/// The lab's measured clients (fixture bytes of the WP14.2 lab order): the identity restored
/// from Windows' DHCID gives that DHCID back. The engine's side of these rows is
/// `engine_guessed.rs`, which builds its rows through [`identity`] too.
#[test]
fn identity_restores_the_type_octet_from_the_record() {
    for (key, fqdn, record, kind) in [
        (
            "504c35420000000a",
            "pl5b-a",
            "00010106b3e493aad0cb0d4d23742fdcc90d1bdebf6272237c5588371a37b78298835c",
            1,
        ),
        (
            "0b0c0d0e00020000ab11504c3542",
            "pl5b-b",
            "000201851c257d85306868a3802efcd7c42a9d9149b5fa94281389fbbbc79fabd02264",
            0xff,
        ),
        (
            "02504cff0001",
            "pl5b-c",
            "0001019f752c50e5a372b1a9743d967e97c0072b253f13cd391800d71da50e4e3a3a44",
            1,
        ),
        (
            "0a0b0c0d0e0f",
            "pl5b-d",
            "00010140e53c0a80522a577300ae2048acd83a3d7a31267c077752e7d7733b8d81ee22",
            1,
        ),
        (
            "02504c000114",
            "pl5c-g",
            "0000017fe5ccba822bd62b8886a7de31eb9eff0634e4580be85f3711b67cddaf0e8c6e",
            0,
        ),
        (
            "0a1b2c3d4e5f",
            "pl5c-i2",
            "000101d256324b56bf00e666abc398bf62d65fd9c52154aa5fb6384100c84e80a766dd",
            1,
        ),
    ] {
        let (key, record) = (unhexed(key), unhexed(record));
        let name = DnsName::new(&format!("{fqdn}.corp.example.test")).expect("a name");
        let (stored, guessed) = identity(&pushed(&key), Some((&name, &record)));
        assert_eq!(
            (stored.clone(), guessed),
            (form(kind, &key), false),
            "{fqdn}"
        );
        assert_eq!(dhcid(&stored, &name), record, "{fqdn}");
    }
}

fn unhexed(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

// ---------------------------------------------------------------------------------------
// T1b: the steps the takeover job runs per chunk, and the rollback's restore.

impl Lab {
    fn input<'a>(&self, pushes: &'a [Snapshot], own: &'a BTreeSet<Ipv4Addr>) -> Input<'a> {
        Input {
            scope: self.scope,
            pushes,
            own,
            decline_hold_secs: HOLD,
            node: NodeId(1),
        }
    }

    /// Writes the images of `adoption`'s changes for `job` as the job does on a first write,
    /// and returns them as `restore` takes them.
    async fn imaged(
        &self,
        job: JobId,
        adoption: &Adoption,
    ) -> Vec<(bytes::Bytes, TakeoverImage, Revision)> {
        let mut batch = tenko_store::WriteBatch::new(
            Principal::system(tenko_core::SystemComponent::Dhcp),
            self.now,
        );
        for change in &adoption.changes {
            for image in &change.images {
                let row = TakeoverImage {
                    before: image.before.as_ref().map(|bytes| HexBytes(bytes.to_vec())),
                    after_hash: TakeoverImage::row_hash(Some(&image.after)),
                    push_seq: change.push_seq,
                };
                batch
                    .put_typed(
                        &TAKEOVER_IMAGES,
                        &(job, ImageKind::Lease, image.key.to_vec()),
                        &row,
                    )
                    .expect("image");
            }
        }
        self.store.propose(batch).await.expect("images");
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        let mut out = Vec::new();
        for change in &adoption.changes {
            for image in &change.images {
                let key = (job, ImageKind::Lease, image.key.to_vec());
                let (row, revision) = view
                    .get_typed(&TAKEOVER_IMAGES, &key)
                    .expect("read")
                    .expect("image");
                out.push((image.key.clone(), row, revision));
            }
        }
        out
    }

    async fn restore(
        &self,
        job: JobId,
        mirrors: &BTreeSet<MirrorId>,
        images: &[(bytes::Bytes, TakeoverImage, Revision)],
    ) -> Vec<Ipv4Addr> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        let mut scope = Scope::read(view.as_ref(), self.scope).expect("scope");
        let (changes, left) = restore(&mut scope, job, mirrors, images, self.now).expect("restore");
        for change in changes {
            self.store.propose(change.batch).await.expect("restored");
        }
        left
    }

    async fn raw(&self, last: u8) -> Option<bytes::Bytes> {
        let view = self.store.read(ReadConsistency::Local).await.expect("view");
        view.get(LEASES.name(), &LEASES.key(&(self.vrf, ip(last))))
            .expect("read")
            .map(|stored| stored.value)
    }
}

/// `stage` builds exactly the identity it is given and sets `guessed` from it; it never
/// decides one itself.
#[tokio::test]
async fn stage_takes_the_given_identity_never_its_own() {
    let lab = Lab::new().await;
    let pushes = [lab.push(lab.mirror, 7, lab.now, 0, vec![lab.lease(70, 7, 0, 600)])];
    let own = BTreeSet::new();
    let input = lab.input(&pushes, &own);
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let plan = plan(view.as_ref(), &input, lab.now).expect("plan");
    let hardware = ClientKey {
        htype: 1,
        chaddr: HexBytes(mac(7).to_vec()),
        client_id: None,
    };
    for (given, guessed) in [(hardware, false), (guessed(7), true)] {
        let mut scope = Scope::read(view.as_ref(), lab.scope).expect("scope");
        let lease = plan.leases[0].clone();
        let entries = [(lease, Some((given.clone(), guessed)), Names::None)];
        let changes =
            stage(view.as_ref(), &mut scope, &input, &plan, &entries, lab.now).expect("stage");
        let row = tenko_core::dhcp::tables::LEASES
            .decode(&changes[0].images[0].after)
            .expect("row");
        assert_eq!(row.client, given);
        assert_eq!(row.adopted.expect("mark").guessed, guessed);
        assert_eq!(changes[0].addr, ip(70));
    }
}

/// An entry `admit` would skip is refused by `stage`: in one view they agree.
#[tokio::test]
async fn stage_refuses_an_entry_admit_skips() {
    let lab = Lab::new().await;
    lab.put(58, &guessed(9), BindingState::Active, secs(lab.now, 900))
        .await;
    let pushes = [lab.push(lab.mirror, 7, lab.now, 0, vec![lab.lease(58, 58, 0, 600)])];
    let own = BTreeSet::new();
    let input = lab.input(&pushes, &own);
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let plan = plan(view.as_ref(), &input, lab.now).expect("plan");
    let mut scope = Scope::read(view.as_ref(), lab.scope).expect("scope");
    let id = Some((guessed(58), true));
    let lease = plan.leases[0].clone();
    assert_eq!(
        admit(view.as_ref(), &scope, &input, &lease, id.as_ref(), lab.now).expect("admit"),
        Admit::Skip(skip::HELD_OTHER)
    );
    let error = stage(
        view.as_ref(),
        &mut scope,
        &input,
        &plan,
        &[(lease, id, Names::None)],
        lab.now,
    )
    .expect_err("not admitted");
    assert!(error.is(tenko_core::error::codes::INTERNAL), "{error:?}");
}

/// The partners' merge goes by the pushed identifier: a MAC address on one partner and the
/// same MAC as option 61 on the other are two clients, a `conflict` hold row.
#[tokio::test]
async fn partners_mac_vs_client_id_conflict() {
    let lab = Lab::new().await;
    let ours = lab.push(lab.mirror, 7, lab.now, 0, vec![lab.lease(72, 7, 0, 600)]);
    let mut typed = lab.lease(72, 7, 0, 900);
    typed.client = IrClientId {
        mac: None,
        client_id: Some(HexBytes([&[1][..], &mac(7)].concat())),
    };
    let theirs = lab.push(MirrorId::generate(), 4, lab.now, 0, vec![typed]);
    let adoption = lab.adopt(&[ours, theirs], &none(), &BTreeSet::new()).await;
    lab.commit(&adoption).await;
    assert_eq!(
        codes(&adoption),
        [("192.0.2.72".to_owned(), skip::CONFLICT.to_owned())]
    );
    assert_eq!(
        lab.row(72).await.expect("hold").state,
        BindingState::Abandoned
    );
}

/// `end` ends only this job's rows at the addresses no push holds any more.
#[tokio::test]
async fn end_only_absent_own_rows() {
    let lab = Lab::new().await;
    lab.run(
        vec![lab.lease(61, 1, 0, 600), lab.lease(62, 2, 0, 600)],
        &none(),
    )
    .await;
    // .63 is someone else's binding, in `own` but without the job's mark.
    lab.put(63, &guessed(3), BindingState::Active, secs(lab.now, 900))
        .await;
    let pushes = [lab.push(lab.mirror, 8, lab.now, 0, vec![lab.lease(61, 1, 0, 600)])];
    let own = BTreeSet::from([ip(61), ip(62), ip(63), ip(64)]);
    let input = lab.input(&pushes, &own);
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let plan = plan(view.as_ref(), &input, lab.now).expect("plan");
    assert_eq!(plan.absent, BTreeSet::from([ip(62), ip(63), ip(64)]));
    let mut scope = Scope::read(view.as_ref(), lab.scope).expect("scope");
    let changes = end(&mut scope, &input, &plan, lab.now).expect("end");
    assert_eq!(
        changes.iter().map(|change| change.addr).collect::<Vec<_>>(),
        [ip(62)]
    );
    for change in changes {
        lab.store.propose(change.batch).await.expect("ended");
    }
    let ended = lab.row(62).await.expect("row");
    assert_eq!((ended.state, ended.ends), (BindingState::Expired, lab.now));
    assert_eq!(lab.row(61).await.expect("row").state, BindingState::Active);
    assert_eq!(lab.row(63).await.expect("row").state, BindingState::Active);
}

/// A rollback puts back every row still as the job wrote it, byte for byte, deletes the
/// rows it created, moves the client index back, deletes every image, and leaves a row
/// changed since.
#[tokio::test]
async fn restore_by_hash_rebuilds_by_client() {
    let lab = Lab::new().await;
    let job = JobId::generate();
    lab.put(53, &guessed(9), BindingState::Expired, lab.now)
        .await;
    let before = lab.raw(53).await;
    let adoption = lab
        .run(
            vec![
                lab.lease(51, 1, 0, 600),
                lab.lease(53, 3, 0, 600),
                lab.lease(54, 4, 0, 600),
            ],
            &none(),
        )
        .await;
    let images = lab.imaged(job, &adoption).await;
    assert_eq!(lab.index(&guessed(3)).await, Some(ip(53)));
    // A person changed .54 since.
    lab.put(54, &guessed(8), BindingState::Active, secs(lab.now, 900))
        .await;
    let left = lab
        .restore(job, &BTreeSet::from([lab.mirror]), &images)
        .await;
    assert_eq!(left, [ip(54)]);
    assert_eq!(lab.raw(53).await, before, "byte for byte");
    assert!(lab.row(51).await.is_none(), "created, so deleted");
    assert_eq!(lab.row(54).await.expect("left").client, guessed(8));
    assert_eq!(lab.index(&guessed(1)).await, None);
    assert_eq!(lab.index(&guessed(3)).await, None);
    assert_eq!(lab.index(&guessed(9)).await, Some(ip(53)));
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    for (key, ..) in &images {
        let key = (job, ImageKind::Lease, key.to_vec());
        assert!(
            view.get_typed(&TAKEOVER_IMAGES, &key)
                .expect("read")
                .is_none()
        );
    }
}

/// The job's row ended by the expiry service since is still the job's: it is restored by
/// the image's mark. A mark of another mirror is left.
#[tokio::test]
async fn restore_an_expired_row_with_the_mark() {
    let lab = Lab::new().await;
    let job = JobId::generate();
    let adoption = lab.run(vec![lab.lease(55, 5, 0, 600)], &none()).await;
    let images = lab.imaged(job, &adoption).await;
    let aged = expired(&lab.row(55).await.expect("row"), NodeId(1), lab.now);
    lab.write(aged).await;
    let left = lab
        .restore(job, &BTreeSet::from([MirrorId::generate()]), &images)
        .await;
    assert_eq!(left, [ip(55)], "another mirror's mark is not the job's");
    let adoption = lab.run(vec![lab.lease(56, 6, 0, 600)], &none()).await;
    let images = lab.imaged(job, &adoption).await;
    lab.write(expired(
        &lab.row(56).await.expect("row"),
        NodeId(1),
        lab.now,
    ))
    .await;
    let left = lab
        .restore(job, &BTreeSet::from([lab.mirror]), &images)
        .await;
    assert!(left.is_empty(), "{left:?}");
    assert!(lab.row(56).await.is_none());
}

// ---------------------------------------------------------------------------------------
// T1b fix round 1.

/// The job's own row taken by a new client keeps the names recorded at the address, so the
/// worker still removes the old client's name: with no name, a skipped one, a hold row, and
/// an adopted name other than the recorded one (one row holds one name). Only the recorded
/// name adopted again takes the new block.
#[tokio::test]
async fn own_row_new_client_keeps_the_recorded_names() {
    let host1 = DnsName::new("host1.example.test").expect("name");
    let host2 = DnsName::new("host2.example.test").expect("name");
    let adopted = |forward: &DnsName| Names::Adopted {
        zone: ZoneId::generate(),
        forward: forward.clone(),
        reverse: None,
    };
    for (case, names, state) in [
        ("no name", Names::None, IrLeaseState::Active),
        ("skipped", Names::Skipped, IrLeaseState::Active),
        ("hold row", Names::None, IrLeaseState::Declined),
        ("another name", adopted(&host2), IrLeaseState::Active),
        ("the same name", adopted(&host1), IrLeaseState::Active),
    ] {
        let lab = Lab::new().await;
        let mut old = lab.stored(73, &guessed(1), BindingState::Active, secs(lab.now, 900));
        old.ddns.forward = Some(host1.clone());
        old.adopted = Some(Adopted {
            mirror: lab.mirror,
            sequence: 7,
            guessed: true,
        });
        let recorded = old.ddns.clone();
        lab.write(old).await;
        let mut lease = lab.lease(73, 2, 0, 600);
        lease.state = state;
        let pushes = [lab.push(lab.mirror, 8, lab.now, 0, vec![lease])];
        let names = BTreeMap::from([(ip(73), names)]);
        let adoption = lab.adopt(&pushes, &names, &BTreeSet::from([ip(73)])).await;
        lab.commit(&adoption).await;
        let row = lab.row(73).await.expect("row");
        assert_ne!(row.client, guessed(1), "{case}");
        if case == "the same name" {
            assert_eq!(row.ddns.forward, Some(host1.clone()), "{case}");
            assert_eq!(
                row.ddns.dhcid,
                Some(HexBytes(dhcid(&guessed(2), &host1))),
                "{case}"
            );
        } else {
            assert_eq!(row.ddns, recorded, "{case}");
        }
    }
}

/// A `Scope` read serves one `stage` or `restore`: a second one on it is refused, so a
/// stale read never ends a row again at its old revision.
#[tokio::test]
async fn a_scope_read_serves_one_stage() {
    let lab = Lab::new().await;
    lab.put(75, &guessed(5), BindingState::Active, secs(lab.now, 900))
        .await;
    let pushes = [lab.push(
        lab.mirror,
        7,
        lab.now,
        0,
        vec![lab.lease(76, 5, 0, 600), lab.lease(77, 6, 0, 600)],
    )];
    let own = BTreeSet::new();
    let input = lab.input(&pushes, &own);
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let plan = plan(view.as_ref(), &input, lab.now).expect("plan");
    let mut scope = Scope::read(view.as_ref(), lab.scope).expect("scope");
    let entry = |at: usize, k: u8| {
        (
            plan.leases[at].clone(),
            Some((guessed(k), true)),
            Names::None,
        )
    };
    stage(
        view.as_ref(),
        &mut scope,
        &input,
        &plan,
        &[entry(0, 5)],
        lab.now,
    )
    .expect("first");
    for error in [
        stage(
            view.as_ref(),
            &mut scope,
            &input,
            &plan,
            &[entry(1, 6)],
            lab.now,
        )
        .expect_err("second"),
        restore(
            &mut scope,
            JobId::generate(),
            &BTreeSet::new(),
            &[],
            lab.now,
        )
        .expect_err("restore"),
        end(&mut scope, &input, &plan, lab.now).expect_err("end"),
    ] {
        assert!(error.is(tenko_core::error::codes::INTERNAL), "{error:?}");
    }
}

/// `stage` refuses an identity that does not match the lease: one for a hold row, or none
/// for a client.
#[tokio::test]
async fn stage_refuses_an_identity_of_the_wrong_shape() {
    let lab = Lab::new().await;
    let pushes = [lab.push(lab.mirror, 7, lab.now, 0, vec![lab.lease(78, 8, 0, 600)])];
    let own = BTreeSet::new();
    let input = lab.input(&pushes, &own);
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let plan = plan(view.as_ref(), &input, lab.now).expect("plan");
    let mut scope = Scope::read(view.as_ref(), lab.scope).expect("scope");
    let entries = [(plan.leases[0].clone(), None, Names::None)];
    let error = stage(view.as_ref(), &mut scope, &input, &plan, &entries, lab.now)
        .expect_err("a client without an identity");
    assert!(error.is(tenko_core::error::codes::INTERNAL), "{error:?}");
    let mut declined = lab.lease(79, 9, 0, 600);
    declined.state = IrLeaseState::Declined;
    let pushes = [lab.push(lab.mirror, 7, lab.now, 0, vec![declined])];
    let input = lab.input(&pushes, &own);
    let held = tenko_dhcp::adopt::plan(view.as_ref(), &input, lab.now).expect("plan");
    let mut scope = Scope::read(view.as_ref(), lab.scope).expect("scope");
    let entries = [(
        held.leases[0].clone(),
        Some((guessed(9), true)),
        Names::None,
    )];
    let error = stage(view.as_ref(), &mut scope, &input, &held, &entries, lab.now)
        .expect_err("a hold row with an identity");
    assert!(error.is(tenko_core::error::codes::INTERNAL), "{error:?}");
}

/// A host name longer than option 12 holds is never cut: the row gets none and the name is
/// listed `invalid_name`; the lease is adopted.
#[tokio::test]
async fn a_host_name_too_long_is_dropped_and_listed() {
    let lab = Lab::new().await;
    let mut lease = lab.lease(74, 4, 0, 600);
    lease.hostname = Some("€".repeat(100));
    let adoption = lab.run(vec![lease], &none()).await;
    assert_eq!(lab.row(74).await.expect("row").hostname, None);
    assert_eq!(
        codes(&adoption),
        [("192.0.2.74".to_owned(), skip::INVALID_NAME.to_owned())]
    );
    assert_eq!(
        (
            adoption.counts.leases_adopted,
            adoption.counts.names_skipped
        ),
        (1, 1)
    );
}

/// The client's other row that `stage` ended is put back by the restore, and its index
/// entry moves back to it.
#[tokio::test]
async fn restore_puts_back_the_other_row_stage_ended() {
    let lab = Lab::new().await;
    let job = JobId::generate();
    lab.put(80, &guessed(3), BindingState::Active, secs(lab.now, 900))
        .await;
    let before = lab.raw(80).await;
    let adoption = lab.run(vec![lab.lease(81, 3, 0, 600)], &none()).await;
    assert_eq!(
        lab.row(80).await.expect("ended").state,
        BindingState::Expired
    );
    let images = lab.imaged(job, &adoption).await;
    let left = lab
        .restore(job, &BTreeSet::from([lab.mirror]), &images)
        .await;
    assert!(left.is_empty(), "{left:?}");
    assert_eq!(lab.raw(80).await, before, "byte for byte");
    assert!(lab.row(81).await.is_none());
    assert_eq!(lab.index(&guessed(3)).await, Some(ip(80)));
}

/// Rows the restore leaves: an expired row whose mark is of another push, a row deleted
/// since, and an own row a person released. Every image is deleted all the same, so a
/// second restore from the same images is refused and changes nothing.
#[tokio::test]
async fn restore_leaves_what_is_no_longer_the_jobs() {
    let lab = Lab::new().await;
    let job = JobId::generate();
    let adoption = lab
        .run(
            vec![
                lab.lease(82, 2, 0, 600),
                lab.lease(83, 3, 0, 600),
                lab.lease(84, 4, 0, 600),
            ],
            &none(),
        )
        .await;
    let mut images = lab.imaged(job, &adoption).await;
    lab.write(expired(
        &lab.row(82).await.expect("row"),
        NodeId(1),
        lab.now,
    ))
    .await;
    images[0].1.push_seq = 99;
    let mut batch = tenko_store::WriteBatch::new(
        Principal::system(tenko_core::SystemComponent::Dhcp),
        lab.now,
    );
    batch.delete(LEASES.name().clone(), LEASES.key(&(lab.vrf, ip(83))));
    lab.store.propose(batch).await.expect("deleted");
    let mut released = lab.row(84).await.expect("row");
    released.state = BindingState::Released;
    lab.write(released).await;
    let left = lab
        .restore(job, &BTreeSet::from([lab.mirror]), &images)
        .await;
    assert_eq!(left, [ip(82), ip(83), ip(84)]);
    let rows = (lab.raw(82).await, lab.raw(84).await);
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let mut scope = Scope::read(view.as_ref(), lab.scope).expect("scope");
    let (changes, _) = restore(
        &mut scope,
        job,
        &BTreeSet::from([lab.mirror]),
        &images,
        lab.now,
    )
    .expect("restore");
    for change in changes {
        lab.store
            .propose(change.batch)
            .await
            .expect_err("its image is gone");
    }
    assert_eq!((lab.raw(82).await, lab.raw(84).await), rows);
}

/// `end` passes over an own row that no longer blocks (expired, released) and ends the
/// job's own hold row.
#[tokio::test]
async fn end_passes_over_ended_rows_and_ends_a_hold_row() {
    let lab = Lab::new().await;
    let mut declined = lab.lease(85, 5, 0, 600);
    declined.state = IrLeaseState::Declined;
    lab.run(
        vec![lab.lease(86, 6, 0, 600), lab.lease(87, 7, 0, 600), declined],
        &none(),
    )
    .await;
    lab.write(expired(
        &lab.row(86).await.expect("row"),
        NodeId(1),
        lab.now,
    ))
    .await;
    let mut released = lab.row(87).await.expect("row");
    released.state = BindingState::Released;
    lab.write(released).await;
    let pushes = [lab.push(lab.mirror, 8, lab.now, 0, Vec::new())];
    let own = BTreeSet::from([ip(85), ip(86), ip(87)]);
    let input = lab.input(&pushes, &own);
    let view = lab.store.read(ReadConsistency::Local).await.expect("view");
    let plan = plan(view.as_ref(), &input, lab.now).expect("plan");
    let mut scope = Scope::read(view.as_ref(), lab.scope).expect("scope");
    let changes = end(&mut scope, &input, &plan, lab.now).expect("end");
    assert_eq!(
        changes.iter().map(|change| change.addr).collect::<Vec<_>>(),
        [ip(85)]
    );
}
