//! Step 3 of the takeover job and its rollback (WP14.2 note sections 2.3.3 and 2.6, package
//! T4b) over the real components: IPAM, the scope and the zones written by their services
//! on an in-memory store, Windows' records as a flip leaves them, the lease and record
//! adoption of `tenko_dhcp::adopt` and `tenko_dns::zone::adopt`, and the job engine. A
//! store in front of the writer counts the proposals, fails one, or lets another writer in.
//! Documentation addresses (RFC 5737), MACs (RFC 7042) and names (`example.test`).

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use tenko_core::{
    ApiTokenId, DelegationId, JobId, MacAddr, MirrorId, NodeId, ObjectRef, PrefixId, Principal,
    RequestCtx, Revision, SessionId, SystemComponent, TableName, Timestamp, UserId,
    audit::AuditRecord,
    dhcp::{
        BindingState, ClientKey, DdnsPolicy, LeaseTimes,
        tables::{LEASES, LEASES_BY_CLIENT, SCOPES},
    },
    dns::{
        DnsName, NameOwner, NameOwnerKey, Origin, OwnerSource, Rdata, RecordData, RrSet, RrSetKey,
        Rtype, ScopeName, SerialPolicy, SoaDefaults, ZoneId, ZoneKind,
        tables::{NAME_OWNERS, RRSETS, ZONES},
    },
    ipam::{RangeRole, Stamp},
    ir::{
        LossReport, MirrorOrigin, MirrorSnapshot, SourceKindLabel, SourceLocation,
        dhcp::{DhcpIr, IrClientId, IrLease, IrLeaseState},
        mirror::FORMAT,
    },
    migrate::{
        ImageKind, Mirror, Snapshot, Takeover, TakeoverCounts, TakeoverId, TakeoverState, audit,
        codes::skip,
        run::{RunMirror, RunRecord, RunWindow, WindowMirror},
        tables::{MIRRORS, RUNS, SNAPSHOTS, TAKEOVER_IMAGES, TAKEOVERS},
    },
    serde_util::HexBytes,
};
use tenko_dhcp::{
    config::{
        ConfigService,
        scopes::{NewScope, ScopeChange},
    },
    ddns::{DdnsProfile, DdnsService, DdnsSettings, dhcid::dhcid, plan::DHCID},
    lease::expiry::expired,
};
use tenko_dns::zone::{NewZone, ZoneConfig, ZoneService};
use tenko_ipam::{
    IpamCommand, IpamService, PlanOptions,
    command::{PrefixInput, RangeInput},
};
use tenko_jobs::{
    JobState, MockClock, StepContext, StepHandler, StepState, TAKEOVER_SILENCE,
    tables::JOBS,
    testing::{TestEngine, manual},
};
use tenko_migrate::{
    mirror::service::NewestLeases,
    takeover::{
        check::Checked,
        images::{self, Writer, adopt_pass, restore_job},
        job::{self, CheckFn, NewestFn, Params, TakeoverSteps},
    },
};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, FailedPrecondition, KeyRange, Leadership, MemStore,
    ReadConsistency, ReadView, ReadViewExt as _, Store, StoreError, StoreStatus, WatchFilter,
    WriteBatch, tables::AUDIT,
};

const FORWARD: &str = "lan.example.test";
const REVERSE: &str = "2.0.192.in-addr.arpa";
const NET: &str = "192.0.2.0/24";
const WINDOWS_TTL: u32 = 1_200;

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

fn ip(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, last)
}

fn mac(k: u8) -> [u8; 6] {
    [0x00, 0x00, 0x5e, 0x00, 0x53, k]
}

/// Client `k` as Windows names it in DNS: by its MAC address, without option 61.
fn hardware(k: u8) -> ClientKey {
    ClientKey {
        htype: 1,
        chaddr: HexBytes(mac(k).to_vec()),
        client_id: None,
    }
}

fn person() -> RequestCtx {
    RequestCtx::new(Principal::User {
        id: UserId::generate(),
        session: SessionId::generate(),
        strength: tenko_core::AuthStrength::Passkey,
        delegation: None,
    })
}

fn key(zone: ZoneId, owner: &DnsName, rtype: Rtype) -> RrSetKey {
    RrSetKey {
        zone,
        scope: ScopeName::DEFAULT,
        name: owner.clone(),
        rtype,
    }
}

type Hook = Box<dyn FnOnce(&MemStore) -> WriteBatch + Send>;

/// The writer's store: counts proposals and their sizes, fails the proposal with a given
/// number, and lets another writer in before the next ones.
#[derive(Default)]
struct Probe {
    inner: MemStore,
    sizes: Mutex<Vec<usize>>,
    fail_at: Mutex<Option<(usize, StoreError)>>,
    before: Mutex<Vec<Hook>>,
    pause: Mutex<Option<Pause>>,
}

/// Before proposal `.0` the probe says so on `.1` and waits for `.2`.
type Pause = (
    usize,
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

impl Probe {
    fn sizes(&self) -> Vec<usize> {
        self.sizes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Proposal `proposal` fails with `Stopped`, as when the store stops before it.
    fn fail_at(&self, proposal: usize) {
        self.refuse_at(proposal, StoreError::Stopped);
    }

    /// Proposal `proposal` fails with `error`, and nothing of it is applied.
    fn refuse_at(&self, proposal: usize, error: StoreError) {
        *self.fail_at.lock().unwrap_or_else(PoisonError::into_inner) = Some((proposal, error));
    }

    fn pause(&self, pause: Pause) {
        *self.pause.lock().unwrap_or_else(PoisonError::into_inner) = Some(pause);
    }

    /// Before each of the next proposals, one hook's batch lands first.
    fn interfere(&self, hooks: Vec<Hook>) {
        *self.before.lock().unwrap_or_else(PoisonError::into_inner) = hooks;
    }
}

/// A batch that writes the stored value of `key` in `table` again: only its revision moves.
fn rewrite(store: &MemStore, table: &TableName, key: &Bytes) -> WriteBatch {
    let view = futures_lite(store.read(ReadConsistency::Local)).expect("view");
    let row = view.get(table, key).expect("read").expect("a row");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dns), Timestamp::now());
    batch.put(table.clone(), key.clone(), row.value);
    batch
}

/// A read of a memory store is ready at once.
fn futures_lite<T>(future: impl std::future::Future<Output = T>) -> T {
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let mut future = std::pin::pin!(future);
    match future.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(value) => value,
        std::task::Poll::Pending => panic!("a memory store read waited"),
    }
}

#[async_trait::async_trait]
impl Store for Probe {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let number = {
            let mut sizes = self.sizes.lock().unwrap_or_else(PoisonError::into_inner);
            sizes.push(batch.payload_size());
            sizes.len()
        };
        let pause = {
            let mut pause = self.pause.lock().unwrap_or_else(PoisonError::into_inner);
            pause
                .take_if(|(at, ..)| *at == number)
                .map(|(_, reached, go)| (reached, go))
        };
        if let Some((reached, go)) = pause {
            reached.send(()).expect("the test waits");
            go.await.expect("the test lets it go");
        }
        if let Some((at, error)) = &*self.fail_at.lock().unwrap_or_else(PoisonError::into_inner)
            && *at == number
        {
            return Err(error.clone());
        }
        let hook = {
            let mut hooks = self.before.lock().unwrap_or_else(PoisonError::into_inner);
            (!hooks.is_empty()).then(|| hooks.remove(0))
        };
        if let Some(hook) = hook {
            self.inner
                .propose(hook(&self.inner))
                .await
                .expect("the other writer");
        }
        self.inner.propose(batch).await
    }

    async fn read(&self, consistency: ReadConsistency) -> Result<Arc<dyn ReadView>, StoreError> {
        self.inner.read(consistency).await
    }

    fn watch(
        &self,
        from: Option<Revision>,
        filter: WatchFilter,
    ) -> Result<ChangeStream, StoreError> {
        self.inner.watch(from, filter)
    }

    fn register_index(&self, index: Arc<dyn DerivedIndex>) -> Result<(), StoreError> {
        self.inner.register_index(index)
    }

    fn status(&self) -> StoreStatus {
        self.inner.status()
    }

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<Leadership>> {
        self.inner.leadership()
    }
}

/// `192.0.2.0/24`, a disabled scope of one-hour leases with DDNS on, the primary zones
/// `lan.example.test` and `2.0.192.in-addr.arpa` as a flip leaves them, and the window
/// mirror of the scope.
struct Lab {
    store: MemStore,
    probe: Arc<Probe>,
    writer: Writer,
    zones: Arc<ZoneService>,
    scope: PrefixId,
    forward: ZoneId,
    reverse: ZoneId,
    mirror: MirrorId,
    now: Timestamp,
}

impl Lab {
    async fn new() -> Self {
        Self::on(MemStore::default()).await
    }

    async fn on(store: MemStore) -> Self {
        let shared: Arc<dyn Store> = Arc::new(store.clone());
        let ipam = IpamService::with_direct_jobs(Arc::clone(&shared)).expect("ipam");
        let scope = PrefixId::generate();
        let commands = vec![
            IpamCommand::CreatePrefix(PrefixInput {
                id: Some(scope),
                vrf: None,
                cidr: NET.parse().expect("cidr"),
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
                first: ip(1).into(),
                last: ip(254).into(),
                role: RangeRole::DhcpPool,
                status: None,
                lease_secs: None,
                delegated_len: None,
                tags: BTreeSet::new(),
                custom: BTreeMap::new(),
                description: None,
            }),
        ];
        ipam.execute(&commands, &person(), &PlanOptions::default())
            .await
            .expect("IPAM rows");
        ConfigService::with_direct_jobs(Arc::clone(&shared))
            .create_scope(
                &person(),
                NewScope {
                    prefix: scope,
                    enabled: Some(false),
                    lease: Some(LeaseTimes::fixed(3_600)),
                    authoritative: Some(false),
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
        let zones = ZoneService::with_direct_jobs(shared, None, ZoneConfig::default());
        let forward = zone(&zones, FORWARD).await;
        let reverse = zone(&zones, REVERSE).await;
        let probe = Arc::new(Probe {
            inner: store.clone(),
            ..Probe::default()
        });
        let writer = Writer::new(Arc::clone(&probe) as Arc<dyn Store>, Arc::clone(&zones));
        Self {
            store,
            probe,
            writer,
            zones,
            scope,
            forward,
            reverse,
            mirror: MirrorId::generate(),
            now: Timestamp::now(),
        }
    }

    async fn view(&self) -> Arc<dyn ReadView> {
        self.store.read(ReadConsistency::Local).await.expect("view")
    }

    /// What step 1 returns for the lab, at the stored revisions.
    async fn checked(&self) -> Checked {
        let view = self.view().await;
        let revision = |table: &TableName, key: Bytes| {
            view.get(table, &key).expect("read").expect("row").revision
        };
        Checked {
            scope: self.scope,
            scope_rev: revision(SCOPES.name(), SCOPES.key(&self.scope)),
            forward: Some((
                self.forward,
                name(FORWARD),
                revision(ZONES.name(), ZONES.key(&self.forward)),
            )),
            reverse: BTreeMap::from([(
                self.reverse,
                revision(ZONES.name(), ZONES.key(&self.reverse)),
            )]),
            frozen: BTreeSet::new(),
            writers: BTreeSet::from([tenko_core::dns::PrincipalName::parse(
                "dhcp1$@LAN.EXAMPLE.TEST",
            )
            .expect("principal")]),
            mirrors: vec![self.mirror],
            decline_hold_secs: 600,
            node: NodeId(1),
        }
    }

    fn cx(&self) -> RequestCtx {
        RequestCtx::system(SystemComponent::Jobs).at(self.now)
    }

    /// Client `k`'s lease at `last` named `label`, ten minutes left.
    fn lease(&self, last: u8, k: u8, label: &str) -> IrLease {
        IrLease {
            ip: ip(last).into(),
            scope: NET.parse().expect("cidr"),
            client: IrClientId {
                mac: Some(MacAddr::new(mac(k))),
                client_id: None,
            },
            hostname: Some(label.to_owned()),
            expires: self.now.checked_add(Duration::from_secs(600)),
            state: IrLeaseState::Active,
            origin: SourceLocation::default(),
        }
    }

    fn push_of(&self, mirror: MirrorId, sequence: u64, leases: Vec<IrLease>) -> Snapshot {
        Snapshot {
            mirror,
            sequence,
            hash: HexBytes(vec![7; 32]),
            received: self.now,
            envelope: MirrorSnapshot {
                format: FORMAT,
                sequence,
                taken_at: self.now,
                source: MirrorOrigin {
                    kind: SourceKindLabel::new(SourceKindLabel::WINDOWS_DHCP).expect("label"),
                    server: "dhcp1.lan.example.test".to_owned(),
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

    fn push(&self, sequence: u64, leases: Vec<IrLease>) -> Snapshot {
        self.push_of(self.mirror, sequence, leases)
    }

    async fn propose(&self, batch: WriteBatch) {
        self.store.propose(batch).await.expect("written");
    }

    /// The mirror's row, `stored` as its snapshot and `run` with its window bound to the
    /// stored configuration.
    async fn store_run(&self, run: DelegationId, stored: &Snapshot) {
        let record = RunRecord {
            id: run,
            domain: name(FORWARD),
            created_at: self.now,
            sittings: Vec::new(),
            mirrors: vec![RunMirror {
                server: "dhcp1.lan.example.test".parse().expect("fqdn"),
                mirror: self.mirror,
            }],
            window: Some(RunWindow {
                started_by: "admin".to_owned(),
                started_at: self.now,
                mirrors: vec![WindowMirror {
                    mirror: self.mirror,
                    hash: stored.hash.clone(),
                }],
                jobs: Vec::new(),
            }),
        };
        let mut batch = WriteBatch::for_request(&self.cx());
        let mirror = mirror_row(self, ApiTokenId::generate());
        batch
            .put_typed(&MIRRORS, &self.mirror, &mirror)
            .expect("mirror");
        batch
            .put_typed(&SNAPSHOTS, &self.mirror, stored)
            .expect("snapshot");
        batch.put_typed(&RUNS, &run, &record).expect("run");
        self.propose(batch).await;
    }

    /// `job`'s takeover record, silencing.
    async fn silencing(&self, job: JobId) -> TakeoverId {
        let id = TakeoverId::for_job(job);
        let record = Takeover {
            id,
            mirror: self.mirror,
            scope: NET.parse().expect("net"),
            sequence: 7,
            state: TakeoverState::Silencing,
            counts: TakeoverCounts::default(),
            partner: None,
            job,
            at: self.now,
            by: UserId::generate(),
            run: None,
            silencing_at: Some(self.now),
            restore: BTreeMap::new(),
            committed_at: None,
            final_seq: BTreeMap::new(),
        };
        let mut batch = WriteBatch::for_request(&self.cx());
        batch.put_typed(&TAKEOVERS, &id, &record).expect("record");
        self.propose(batch).await;
        id
    }

    /// The commit as the DDNS worker sees it: the scope enabled, and the worker running
    /// until the token is canceled.
    async fn commit(
        &self,
    ) -> (
        tokio_util::sync::CancellationToken,
        tokio::task::JoinHandle<()>,
    ) {
        use tenko_core::cluster::LeaderService as _;
        ConfigService::with_direct_jobs(Arc::new(self.store.clone()))
            .update_scope(
                &person(),
                self.scope,
                ScopeChange {
                    enabled: Some(true),
                    ..ScopeChange::default()
                },
                None,
                true,
            )
            .await
            .expect("commit");
        let worker = DdnsService::new(
            Arc::new(self.store.clone()),
            Arc::clone(&self.zones),
            Arc::new(|_: &dyn ReadView| DdnsProfile::HOME),
            DdnsSettings {
                spacing: Duration::from_millis(10),
                ..DdnsSettings::default()
            },
        );
        let stop = tokio_util::sync::CancellationToken::new();
        let run = tokio::spawn({
            let stop = stop.clone();
            async move { worker.run(0, stop).await.expect("stopped") }
        });
        (stop, run)
    }

    /// The A, DHCID and PTR of `label` at `last`: none left.
    async fn nothing_of(&self, label: &str, last: u8) {
        assert_eq!(self.rrset(label, Rtype::A).await, None);
        assert_eq!(self.rrset(label, DHCID).await, None);
        let ptr = key(
            self.reverse,
            &name(&format!("{last}.{REVERSE}")),
            Rtype::PTR,
        );
        let view = self.view().await;
        assert_eq!(view.get_typed(&RRSETS, &ptr).expect("read"), None);
    }

    /// The A, DHCID and PTR Windows wrote for client `k` at `last` named `label`, frozen by
    /// the flip (`transfer`).
    async fn windows(&self, last: u8, k: u8, label: &str) {
        let owner = name(&format!("{label}.{FORWARD}"));
        let data = [
            (
                self.forward,
                owner.clone(),
                Rtype::A,
                RecordData::A { address: ip(last) },
            ),
            (
                self.forward,
                owner.clone(),
                DHCID,
                RecordData::Unknown {
                    rtype: DHCID,
                    data: HexBytes(dhcid(&hardware(k), &owner)),
                },
            ),
            (
                self.reverse,
                name(&format!("{last}.{REVERSE}")),
                Rtype::PTR,
                RecordData::Ptr { target: owner },
            ),
        ];
        let mut batch = WriteBatch::for_request(&self.cx());
        for (zone, owner, rtype, data) in data {
            let set = RrSet {
                zone,
                scope: ScopeName::DEFAULT,
                name: owner,
                rtype,
                ttl: WINDOWS_TTL,
                rdata: vec![Rdata::from_data(&data)],
                origin: Origin::Transfer,
                key: None,
                principal: None,
                updated: Stamp::new(self.now, Principal::system(SystemComponent::Dns)),
            };
            batch.put_typed(&RRSETS, &set.key(), &set).expect("rrset");
        }
        self.propose(batch).await;
    }

    /// A frozen DHCID set of `records` at `owner` in `zone`, as Windows left one; none
    /// deletes the set.
    async fn dhcid_set(&self, zone: ZoneId, owner: DnsName, records: Vec<Vec<u8>>) {
        let set = RrSet {
            zone,
            scope: ScopeName::DEFAULT,
            name: owner,
            rtype: DHCID,
            ttl: WINDOWS_TTL,
            rdata: (records.into_iter())
                .map(|data| {
                    Rdata::from_data(&RecordData::Unknown {
                        rtype: DHCID,
                        data: HexBytes(data),
                    })
                })
                .collect(),
            origin: Origin::Transfer,
            key: None,
            principal: None,
            updated: Stamp::new(self.now, Principal::system(SystemComponent::Dns)),
        };
        let mut batch = WriteBatch::for_request(&self.cx());
        if set.rdata.is_empty() {
            batch.delete_typed(&RRSETS, &set.key());
        } else {
            batch.put_typed(&RRSETS, &set.key(), &set).expect("rrset");
        }
        self.propose(batch).await;
    }

    /// The lease row at `last` ended now, as the engine ends one.
    async fn expire(&self, last: u8) {
        let row = self.row(last).await.expect("row");
        let mut batch = WriteBatch::for_request(&self.cx());
        let ended = expired(&row, NodeId(1), Timestamp::now());
        batch
            .put_typed(&LEASES, &(row.vrf, ip(last)), &ended)
            .expect("row");
        self.propose(batch).await;
    }

    /// The DHCID cases, one lease each, and their leases: .61 a MAC client and another
    /// client's DHCID; .63 a DUID client and its own DHCID (type 2); .64 a DUID client and a
    /// DHCID by a MAC address; .65 a MAC client's DHCID beside a second record; .66 no DHCID;
    /// .67 its own forward DHCID and another client's at its PTR's name; .68 its own at both.
    async fn dhcid_cases(&self) -> Vec<IrLease> {
        for (last, k, label) in [
            (61, 2, "pc1"),
            (63, 3, "pc3"),
            (64, 4, "pc4"),
            (65, 5, "pc5"),
            (66, 6, "pc6"),
            (67, 7, "pc7"),
            (68, 8, "pc8"),
        ] {
            self.windows(last, k, label).await;
        }
        let own = dhcid(&by_duid_key(3), &fqdn("pc3"));
        self.dhcid_set(self.forward, fqdn("pc3"), vec![own]).await;
        let two = [5, 9].map(|k| dhcid(&hardware(k), &fqdn("pc5")));
        self.dhcid_set(self.forward, fqdn("pc5"), two.to_vec())
            .await;
        self.dhcid_set(self.forward, fqdn("pc6"), Vec::new()).await;
        for (last, k) in [(67, 9), (68, 8)] {
            let at = ptr_owner(last);
            self.dhcid_set(self.reverse, at.clone(), vec![dhcid(&hardware(k), &at)])
                .await;
        }
        let by_duid = |last, k, label| IrLease {
            client: duid(k),
            ..self.lease(last, k, label)
        };
        vec![
            self.lease(61, 1, "pc1"),
            by_duid(63, 3, "pc3"),
            by_duid(64, 4, "pc4"),
            self.lease(65, 5, "pc5"),
            self.lease(66, 6, "pc6"),
            self.lease(67, 7, "pc7"),
            self.lease(68, 8, "pc8"),
        ]
    }

    /// The RRsets of the names [`Self::dhcid_cases`] skips as another client's.
    fn others(&self) -> Vec<RrSetKey> {
        let mut keys: Vec<RrSetKey> = ["pc1", "pc4", "pc5"]
            .into_iter()
            .flat_map(|label| [Rtype::A, DHCID].map(|rtype| self.rrset_key(label, rtype)))
            .collect();
        keys.push(key(self.reverse, &ptr_owner(67), Rtype::PTR));
        keys.push(key(self.reverse, &ptr_owner(67), DHCID));
        keys
    }

    fn rrset_key(&self, label: &str, rtype: Rtype) -> RrSetKey {
        key(self.forward, &name(&format!("{label}.{FORWARD}")), rtype)
    }

    async fn rrset(&self, label: &str, rtype: Rtype) -> Option<RrSet> {
        let view = self.view().await;
        view.get_typed(&RRSETS, &self.rrset_key(label, rtype))
            .expect("read")
            .map(|(set, _)| set)
    }

    /// Every lease row, client index entry, RRset, owner row and image, as bytes.
    async fn tables(&self) -> Vec<(String, Vec<u8>, Vec<u8>)> {
        let view = self.view().await;
        [
            LEASES.name(),
            LEASES_BY_CLIENT.name(),
            RRSETS.name(),
            NAME_OWNERS.name(),
            TAKEOVER_IMAGES.name(),
        ]
        .into_iter()
        .flat_map(|table| {
            (view
                .scan(table, KeyRange::all(), usize::MAX, false)
                .expect("scan"))
            .into_iter()
            .map(move |(key, row)| (table.to_string(), key.to_vec(), row.value.to_vec()))
        })
        .collect()
    }

    /// The same without the zones' SOA, whose serial a rollback steps again.
    async fn data(&self) -> Vec<(String, Vec<u8>, Vec<u8>)> {
        let soa = [
            RRSETS.key(&key(self.forward, &name(FORWARD), Rtype::SOA)),
            RRSETS.key(&key(self.reverse, &name(REVERSE), Rtype::SOA)),
        ];
        (self.tables().await.into_iter())
            .filter(|(_, key, _)| !soa.iter().any(|soa| soa[..] == key[..]))
            .collect()
    }

    async fn images(&self, job: JobId) -> usize {
        let view = self.view().await;
        let range = KeyRange::prefix(tenko_core::codec::encode_key(&job));
        view.scan(TAKEOVER_IMAGES.name(), range, usize::MAX, false)
            .expect("scan")
            .len()
    }

    async fn audits(&self, action: &str) -> Vec<AuditRecord> {
        let view = self.view().await;
        (view
            .scan_typed(&AUDIT, KeyRange::all(), usize::MAX, false)
            .expect("audit"))
        .into_iter()
        .map(|(_, record, _)| record)
        .filter(|record| record.draft.action.as_str() == action)
        .collect()
    }

    async fn row(&self, last: u8) -> Option<tenko_core::dhcp::Lease> {
        let view = self.view().await;
        let vrf = (view.get_typed(&tenko_ipam::tables::PREFIXES, &self.scope))
            .expect("read")
            .expect("prefix")
            .0
            .vrf;
        view.get_typed(&LEASES, &(vrf, ip(last)))
            .expect("read")
            .map(|(row, _)| row)
    }

    async fn pass(
        &self,
        job: JobId,
        pushes: &[Snapshot],
    ) -> Result<images::Pass, tenko_jobs::StepError> {
        self.pass_until(job, pushes, deadline(60)).await
    }

    async fn pass_until(
        &self,
        job: JobId,
        pushes: &[Snapshot],
        until: Timestamp,
    ) -> Result<images::Pass, tenko_jobs::StepError> {
        let checked = self.checked().await;
        let (cx, fence) = (self.cx(), (&[][..], until));
        adopt_pass(
            &self.writer,
            (&cx, None),
            (job, tenko_core::DelegationId::generate()),
            &checked,
            pushes.to_vec(),
            fence,
        )
        .await
    }

    async fn restore(&self, job: JobId) {
        let checked = self.checked().await;
        let (scope, mirrors) = (checked.scope, &checked.mirrors);
        let job = (job, Some(tenko_core::DelegationId::generate()));
        restore_job(&self.writer, &self.cx(), job, scope, mirrors, deadline(60))
            .await
            .expect("restored");
    }
}

/// `secs` from now on the system clock, the lab writer's.
fn deadline(secs: u64) -> Timestamp {
    Timestamp::now()
        .checked_add(Duration::from_secs(secs))
        .expect("time")
}

async fn zone(zones: &ZoneService, apex: &str) -> ZoneId {
    let new = NewZone {
        name: name(apex),
        kind: ZoneKind::Primary,
        tenant: None,
        scopes: Vec::new(),
        serial: SerialPolicy::Counter,
        soa: SoaDefaults::new(name("ns1.example.test"), name("hostmaster.example.test")),
        name_servers: vec![name("ns1.example.test")],
        transfer: tenko_core::dns::TransferPolicy::default(),
        update: tenko_core::dns::UpdatePolicy::default(),
        dnssec: tenko_core::dns::DnssecPolicy::default(),
        source: None,
        description: None,
        reverse_of: None,
        catalog: false,
    };
    let cx = RequestCtx::system(SystemComponent::Jobs);
    zones.create(&cx, new).await.expect("zone").zone.id
}

/// A new client B at an address the job adopted for client A, named otherwise: after the
/// commit the DDNS worker removes A's name, which only the job's conversion made Tenko's,
/// keeps B's, and touches no third party's record.
#[tokio::test]
async fn a_new_client_at_an_adopted_address_leaves_no_name_of_the_old_one() {
    let lab = Lab::new().await;
    lab.windows(51, 1, "pc1").await;
    lab.windows(99, 9, "other").await;
    let job = JobId::generate();
    lab.pass(job, &[lab.push(7, vec![lab.lease(51, 1, "pc1")])])
        .await
        .expect("pass");
    assert_eq!(
        lab.rrset("pc1", DHCID).await.expect("DHCID").origin,
        Origin::Dhcp
    );
    // Before the final push A's lease ends at Windows and B takes .51 under its own name.
    lab.windows(51, 2, "pc2").await;
    lab.pass(job, &[lab.push(8, vec![lab.lease(51, 2, "pc2")])])
        .await
        .expect("delta");
    let other = |rows: &[(String, Vec<u8>, Vec<u8>)]| {
        let key = RRSETS.key(&lab.rrset_key("other", Rtype::A)).to_vec();
        rows.iter().find(|(_, k, _)| *k == key).cloned()
    };
    let third = other(&lab.data().await);
    let (stop, run) = lab.commit().await;
    tenko_core::testing::wait_until_async("the old client's name removed", async || {
        lab.rrset("pc1", Rtype::A).await.is_none()
    })
    .await;
    stop.cancel();
    run.await.expect("worker");
    assert_eq!(lab.rrset("pc1", DHCID).await, None);
    let ptr = (lab.view().await)
        .get_typed(
            &RRSETS,
            &key(lab.reverse, &name(&format!("51.{REVERSE}")), Rtype::PTR),
        )
        .expect("read")
        .expect("PTR")
        .0;
    assert_eq!(
        ptr.rdata,
        [Rdata::from_data(&RecordData::Ptr {
            target: name(&format!("pc2.{FORWARD}"))
        })]
    );
    let pc2 = name(&format!("pc2.{FORWARD}"));
    let dhcid_set = lab.rrset("pc2", DHCID).await.expect("B's DHCID");
    assert_eq!(
        (dhcid_set.origin, dhcid_set.rdata),
        (
            Origin::Dhcp,
            vec![Rdata::from_data(&RecordData::Unknown {
                rtype: DHCID,
                data: HexBytes(dhcid(&hardware(2), &pc2)),
            })]
        )
    );
    assert_eq!(
        lab.rrset("pc2", Rtype::A).await.expect("B's A").rdata,
        [Rdata::from_data(&RecordData::A { address: ip(51) })]
    );
    assert_eq!(other(&lab.data().await), third, "a third party's record");
}

/// A second push gives an adopted address to another client under the same name: the
/// name's DHCID is still the first client's, Windows' bytes, so the name is skipped
/// `dhcid_mismatch` and keeps them. The row keeps the names recorded for the first client,
/// so after the commit the worker removes them, and nothing is left after the release.
#[tokio::test]
async fn a_second_push_for_another_client_leaves_the_name() {
    let lab = Lab::new().await;
    lab.windows(53, 1, "pc1").await;
    let job = JobId::generate();
    lab.pass(job, &[lab.push(7, vec![lab.lease(53, 1, "pc1")])])
        .await
        .expect("pass");
    let delta = lab
        .pass(job, &[lab.push(8, vec![lab.lease(53, 2, "pc1")])])
        .await
        .expect("delta");
    let listed: Vec<_> = (delta.skipped.iter())
        .map(|item| (item.item.clone(), item.code.as_str()))
        .collect();
    assert_eq!(listed, [(fqdn("pc1").to_string(), skip::DHCID_MISMATCH)]);
    let windows = dhcid(&hardware(1), &fqdn("pc1"));
    let stored = lab.rrset("pc1", DHCID).await.expect("the DHCID");
    assert_eq!(
        stored.rdata.iter().map(Rdata::as_bytes).collect::<Vec<_>>(),
        [&windows[..]]
    );
    let (stop, run) = lab.commit().await;
    let row = lab.row(53).await.expect("row");
    let mut batch = WriteBatch::for_request(&lab.cx());
    let released = expired(&row, NodeId(1), Timestamp::now());
    batch
        .put_typed(&LEASES, &(row.vrf, ip(53)), &released)
        .expect("row");
    lab.propose(batch).await;
    tenko_core::testing::wait_until_async("the name removed", async || {
        lab.rrset("pc1", Rtype::A).await.is_none()
    })
    .await;
    stop.cancel();
    run.await.expect("worker");
    lab.nothing_of("pc1", 53).await;
}

/// Windows' key S of client `k` that sends an RFC 4361 identifier (option 61 of type 255):
/// the IAID and the DUID, the type octet dropped.
fn duid_key(k: u8) -> Vec<u8> {
    vec![0, 0, 0, 1, 0, 1, 0, 1, 0x2b, k]
}

/// Client `k` of [`duid_key`] as the exporter pushes it.
fn duid(k: u8) -> IrClientId {
    IrClientId {
        mac: None,
        client_id: Some(HexBytes(duid_key(k))),
    }
}

/// The identity restored for client `k` of [`duid_key`] from a type 2 DHCID.
fn by_duid_key(k: u8) -> ClientKey {
    ClientKey {
        htype: 0,
        chaddr: HexBytes::default(),
        client_id: Some(HexBytes([&[0xff][..], &duid_key(k)].concat())),
    }
}

fn fqdn(label: &str) -> DnsName {
    name(&format!("{label}.{FORWARD}"))
}

fn ptr_owner(last: u8) -> DnsName {
    name(&format!("{last}.{REVERSE}"))
}

/// RFC 4703 section 5: a name whose DHCID is not the pushed client's one record (by
/// another key, or beside a second record) is skipped `dhcid_mismatch`, listed and counted,
/// and gets no image; its lease is adopted with DDNS off, guessed as with no DHCID (skipped
/// `no_dhcid`), and its PTR is adopted for the worker to remove. A PTR beside an adopted name
/// whose DHCID is another client's is listed, not counted. A DUID client's own type 2 record
/// restores option 61 of type 255. The rollback leaves the skipped names as they were.
#[tokio::test]
async fn another_clients_dhcid_leaves_its_name_and_the_lease_is_adopted() {
    let lab = Lab::new().await;
    let leases = lab.dhcid_cases().await;
    let before = lab.data().await;
    let job = JobId::generate();
    let pass = lab.pass(job, &[lab.push(7, leases)]).await.expect("pass");
    let listed: BTreeSet<(String, &str)> = (pass.skipped.iter())
        .map(|item| (item.item.clone(), item.code.as_str()))
        .collect();
    let other = skip::DHCID_MISMATCH;
    assert_eq!(
        listed,
        BTreeSet::from([
            (fqdn("pc1").to_string(), other),
            (fqdn("pc4").to_string(), other),
            (fqdn("pc5").to_string(), other),
            (fqdn("pc6").to_string(), skip::NO_DHCID),
            (ptr_owner(67).to_string(), other),
        ])
    );
    assert_eq!(
        pass.counts,
        TakeoverCounts {
            leases_adopted: 7,
            leases_guessed: 4,
            names_adopted: 3,
            ptrs_adopted: 5,
            names_skipped: 4,
            ..TakeoverCounts::default()
        }
    );
    for last in [61, 63, 64, 65, 66, 67, 68] {
        let row = lab.row(last).await.expect("adopted");
        let guessed = row.adopted.map(|mark| mark.guessed);
        assert_eq!(guessed, Some([61, 64, 65, 66].contains(&last)), "{last}");
    }
    assert_eq!(lab.row(63).await.expect("row").client, by_duid_key(3));
    for last in [61, 64, 65] {
        let row = lab.row(last).await.expect("row");
        let off = row.ddns_policy.is_some_and(|policy| !policy.enabled);
        let names = (row.ddns.dhcid, row.ddns.reverse);
        assert_eq!(
            (off, names),
            (true, (None, Some(ptr_owner(last)))),
            "{last}"
        );
    }
    let view = lab.view().await;
    for set in lab.others() {
        let image = (job, ImageKind::RrSet, RRSETS.key(&set).to_vec());
        let found = view.get_typed(&TAKEOVER_IMAGES, &image).expect("read");
        assert_eq!(found, None, "{set:?}: no image");
        let stored = (view.get_typed(&RRSETS, &set).expect("read")).expect("stands");
        assert_eq!(stored.0.origin, Origin::Transfer, "{set:?}");
    }
    drop(view);
    lab.restore(job).await;
    assert_eq!(lab.data().await, before);
}

/// The leases of the skipped names end: the DDNS worker removes the names and the PTRs it
/// adopted with their leases and leaves the names of another client as they were.
#[tokio::test]
async fn a_skipped_name_outlives_its_lease() {
    let lab = Lab::new().await;
    let leases = lab.dhcid_cases().await;
    lab.pass(JobId::generate(), &[lab.push(7, leases)])
        .await
        .expect("pass");
    let sets = async || {
        let view = lab.view().await;
        (lab.others().iter())
            .map(|set| view.get_typed(&RRSETS, set).expect("read"))
            .collect::<Vec<_>>()
    };
    let kept = sets().await;
    let (stop, run) = lab.commit().await;
    for last in [61, 64, 65, 67] {
        lab.expire(last).await;
    }
    lab.expire(68).await;
    let ptrs_gone = async || {
        let view = lab.view().await;
        [61, 64, 65].into_iter().all(|last| {
            let ptr = key(lab.reverse, &ptr_owner(last), Rtype::PTR);
            view.get_typed(&RRSETS, &ptr).expect("read").is_none()
        })
    };
    tenko_core::testing::wait_until_async("the adopted names removed", async || {
        lab.rrset("pc7", Rtype::A).await.is_none()
            && lab.rrset("pc8", Rtype::A).await.is_none()
            && ptrs_gone().await
    })
    .await;
    stop.cancel();
    run.await.expect("worker");
    assert_eq!(sets().await, kept);
}

/// Step 1 stores `Checked` as CBOR, which steps 2 and 3 and the rollback read back whole.
#[tokio::test]
async fn checked_round_trips_in_cbor() {
    let lab = Lab::new().await;
    let mut checked = lab.checked().await;
    checked.frozen.insert(lab.reverse);
    let bytes = tenko_core::codec::to_cbor(&checked).expect("encoded");
    let back: Checked = tenko_core::codec::from_cbor(&bytes).expect("decoded");
    assert_eq!(back, checked);
}

/// A check that returns `checked`.
fn fixed(checked: Checked) -> CheckFn {
    Arc::new(move |_| {
        let checked = checked.clone();
        Box::pin(async move { Ok(checked) })
    })
}

fn version_failure(error: &tenko_jobs::StepError) -> Vec<String> {
    match error {
        tenko_jobs::StepError::Store(StoreError::PreconditionFailed(failed)) => failed
            .iter()
            .filter_map(|failed| match failed {
                FailedPrecondition::Version { table, .. } => Some(table.to_string()),
                FailedPrecondition::Counter { .. } => None,
            })
            .collect(),
        other => panic!("not a precondition failure: {other:?}"),
    }
}

/// A pass adopts the leases, converts Windows' names with Tenko's DHCID, writes an image
/// of every row it changes and one audit per chunk, and counts.
#[tokio::test]
async fn a_pass_adopts_rows_names_and_images() {
    let lab = Lab::new().await;
    lab.windows(51, 1, "pc1").await;
    let job = JobId::generate();
    let pass = lab
        .pass(
            job,
            &[lab.push(7, vec![lab.lease(51, 1, "pc1"), lab.lease(52, 2, "pc2")])],
        )
        .await
        .expect("pass");
    let row = lab.row(51).await.expect("row");
    assert_eq!(
        row.client,
        hardware(1),
        "Windows' DHCID decided the identity"
    );
    assert_eq!(row.ddns.forward, Some(name(&format!("pc1.{FORWARD}"))));
    let dhcid_set = lab.rrset("pc1", DHCID).await.expect("DHCID");
    assert_eq!(dhcid_set.origin, Origin::Dhcp);
    assert!(
        lab.row(52).await.is_some(),
        "no name at pc2: the lease is adopted"
    );
    assert_eq!(
        pass.counts,
        TakeoverCounts {
            leases_adopted: 2,
            // pc2 has no DHCID to tell its identity: guessed.
            leases_guessed: 1,
            names_adopted: 1,
            ptrs_adopted: 1,
            ..TakeoverCounts::default()
        }
    );
    // Two rows, A, DHCID, PTR and the owner row's image.
    assert!(lab.images(job).await >= 5);
    assert_eq!(lab.audits(audit::TAKEOVER_ADOPT.as_str()).await.len(), 1);
}

/// The chunks are the plan's leases in address order, fixed before the zone side runs: a
/// name the zone side skips stays in its chunk, which the audit lists whole.
#[tokio::test]
async fn chunk_sets_fixed_before_t3() {
    let mut lab = Lab::new().await;
    lab.writer.chunk = 2;
    for (last, label) in [(61, "a"), (62, "b"), (63, "c"), (64, "d"), (65, "e")] {
        lab.windows(last, last, label).await;
    }
    // A TXT beside b's records: the zone side skips the name `mixed_name`.
    let mut txt = lab.rrset("b", Rtype::A).await.expect("A");
    txt.rtype = Rtype::TXT;
    txt.rdata = vec![Rdata::from_data(&RecordData::Txt {
        strings: vec![tenko_core::dns::TextBytes(b"x".to_vec())],
    })];
    let mut batch = WriteBatch::for_request(&lab.cx());
    batch.put_typed(&RRSETS, &txt.key(), &txt).expect("txt");
    lab.propose(batch).await;
    let leases = [(65, "e"), (61, "a"), (63, "c"), (62, "b"), (64, "d")]
        .map(|(last, label)| lab.lease(last, last, label));
    let pass = lab
        .pass(JobId::generate(), &[lab.push(7, leases.to_vec())])
        .await
        .expect("pass");
    let groups: Vec<String> = (lab.audits(audit::TAKEOVER_ADOPT.as_str()).await.iter())
        .map(|record| record.draft.details.context["addresses"].clone())
        .collect();
    assert_eq!(
        groups,
        [
            "192.0.2.61,192.0.2.62",
            "192.0.2.63,192.0.2.64",
            "192.0.2.65"
        ]
    );
    assert_eq!(
        pass.skipped
            .iter()
            .map(|item| item.code.as_str())
            .collect::<Vec<_>>(),
        [skip::MIXED_NAME]
    );
    assert_eq!(
        (pass.counts.leases_adopted, pass.counts.names_adopted),
        (5, 4)
    );
    let row = lab.row(62).await.expect("adopted without its name");
    assert_eq!(row.ddns_policy.map(|policy| policy.enabled), Some(false));
}

/// A lease the lease side skips changes no record: a conflict between the partners, an
/// address another client holds, and a lease run out.
#[tokio::test]
async fn skipped_leases_change_no_rrset() {
    let lab = Lab::new().await;
    for (last, label) in [(71, "x"), (72, "y"), (73, "z")] {
        lab.windows(last, last, label).await;
    }
    // Another client's binding at .72.
    let view = lab.view().await;
    let vrf = (view.get_typed(&tenko_ipam::tables::PREFIXES, &lab.scope))
        .expect("read")
        .expect("prefix")
        .0
        .vrf;
    let other = tenko_dhcp::lease::PendingChange::new(
        tenko_core::dhcp::LeaseEventKind::Granted,
        vrf,
        lab.scope,
        ip(72),
        1,
        &mac(99),
        None,
        BindingState::Active,
        lab.now,
        lab.now.checked_add(Duration::from_secs(900)).expect("time"),
    )
    .to_lease(NodeId(1), None);
    let mut batch = WriteBatch::for_request(&lab.cx());
    batch
        .put_typed(&LEASES, &(vrf, ip(72)), &other)
        .expect("row");
    lab.propose(batch).await;
    let before = lab.data().await;
    let mut run_out = lab.lease(73, 73, "z");
    run_out.expires = lab.now.checked_sub(Duration::from_secs(1));
    let ours = lab.push(
        7,
        vec![lab.lease(71, 71, "x"), lab.lease(72, 72, "y"), run_out],
    );
    let theirs = lab.push_of(MirrorId::generate(), 3, vec![lab.lease(71, 9, "x")]);
    let pass = lab
        .pass(JobId::generate(), &[ours, theirs])
        .await
        .expect("pass");
    let codes: BTreeSet<&str> = pass.skipped.iter().map(|item| item.code.as_str()).collect();
    assert_eq!(codes, BTreeSet::from([skip::CONFLICT, skip::HELD_OTHER]));
    for label in ["x", "y", "z"] {
        assert_eq!(
            lab.rrset(label, DHCID).await.expect("DHCID").origin,
            Origin::Transfer,
            "{label}"
        );
    }
    let rrsets = |rows: &[(String, Vec<u8>, Vec<u8>)]| {
        rows.iter()
            .filter(|(table, ..)| table == RRSETS.name().as_str())
            .cloned()
            .collect::<Vec<_>>()
    };
    let after = lab.data().await;
    assert_eq!(rrsets(&after), rrsets(&before));
}

/// A re-run, or another job, reads Windows' DHCID from the set the takeover converted, which
/// keeps Windows' bytes: the identity, the rows and the names stay.
#[tokio::test]
async fn a_rerun_or_another_job_reads_windows_dhcid_again() {
    let lab = Lab::new().await;
    lab.windows(81, 1, "pc1").await;
    let job = JobId::generate();
    let push = [lab.push(7, vec![lab.lease(81, 1, "pc1")])];
    lab.pass(job, &push).await.expect("first");
    let first = lab.data().await;
    let again = lab.pass(job, &push).await.expect("again");
    assert_eq!(lab.data().await, first, "a re-run writes nothing new");
    assert_eq!(
        (again.counts.leases_adopted, again.counts.leases_guessed),
        (1, 0)
    );
    // Another job finds Tenko's `dhcp` DHCID and no image of its own.
    let other = lab.pass(JobId::generate(), &push).await.expect("other job");
    assert_eq!(other.counts.leases_guessed, 0, "the row already holds it");
    let row = lab.row(81).await.expect("row");
    assert_eq!(row.client, hardware(1));
}

/// A crash between chunks leaves the landed chunks; the rollback puts back every lease row,
/// client index entry, RRset and owner row byte for byte, deletes every image and marks the
/// takeover record rolled back.
#[tokio::test]
async fn rollback_after_crash_between_chunks_restores_all() {
    let mut lab = Lab::new().await;
    lab.writer.chunk = 2;
    for last in 90..95 {
        lab.windows(last, last, &format!("h{last}")).await;
    }
    let job = JobId::generate();
    let takeover = lab.silencing(job).await;
    let before = lab.data().await;
    lab.probe.fail_at(3);
    let leases = (90..95)
        .map(|last| lab.lease(last, last, &format!("h{last}")))
        .collect();
    let error = lab
        .pass(job, &[lab.push(7, leases)])
        .await
        .expect_err("crashed");
    assert!(matches!(
        error,
        tenko_jobs::StepError::Store(StoreError::Stopped)
    ));
    assert!(
        lab.row(93).await.is_some() && lab.row(94).await.is_none(),
        "two chunks landed"
    );
    lab.restore(job).await;
    assert_eq!(lab.data().await, before);
    assert_eq!(lab.images(job).await, 0);
    let view = lab.view().await;
    let (record, _) = view
        .get_typed(&TAKEOVERS, &takeover)
        .expect("read")
        .expect("row");
    assert_eq!(record.state, TakeoverState::RolledBack);
    let audits = lab.audits(audit::TAKEOVER_RESTORE.as_str()).await;
    let state = |record: &AuditRecord| record.draft.details.context.get("state").cloned();
    assert_eq!(
        audits.last().and_then(state).as_deref(),
        Some("rolled_back"),
        "the record's change is audited"
    );
}

/// Step 3 twice, then the delta's end of a lease no push holds, then the rollback: the
/// first before-image of each row is kept through every write, so the restore gives the
/// state before the first pass. An expired row the expiry service ended is the job's too.
#[tokio::test]
async fn step3_twice_end_then_rollback_restores_the_first_before() {
    let lab = Lab::new().await;
    lab.windows(101, 1, "one").await;
    lab.windows(102, 2, "two").await;
    let before = lab.data().await;
    let job = JobId::generate();
    let both = [lab.push(7, vec![lab.lease(101, 1, "one"), lab.lease(102, 2, "two")])];
    lab.pass(job, &both).await.expect("first");
    lab.pass(job, &both).await.expect("again");
    // The delta: .102 is gone from the source.
    lab.pass(job, &[lab.push(8, vec![lab.lease(101, 1, "one")])])
        .await
        .expect("delta");
    let ended = lab.row(102).await.expect("row");
    assert_eq!(ended.state, BindingState::Expired);
    // The next delta finds .102 absent but ended already: its audit names nothing ended.
    lab.pass(job, &[lab.push(9, vec![lab.lease(101, 1, "one")])])
        .await
        .expect("delta again");
    let ends: Vec<String> = (lab.audits(audit::TAKEOVER_ADOPT.as_str()).await.iter())
        .filter_map(|record| record.draft.details.context.get("ended").cloned())
        .collect();
    assert_eq!(ends, ["192.0.2.102", ""]);
    // The expiry service ends .101 since.
    let aged = expired(&lab.row(101).await.expect("row"), NodeId(1), lab.now);
    let view = lab.view().await;
    let vrf = aged.vrf;
    drop(view);
    let mut batch = WriteBatch::for_request(&lab.cx());
    batch
        .put_typed(&LEASES, &(vrf, ip(101)), &aged)
        .expect("row");
    lab.propose(batch).await;
    lab.restore(job).await;
    assert_eq!(lab.data().await, before);
}

/// Another writer that moves a row a chunk read (the name's DHCID set) is waited out as
/// long as the deadline allows: five losses, then the chunk lands and counts once; past
/// the deadline the pass fails.
#[tokio::test]
async fn another_writer_is_retried_until_the_deadline() {
    let dhcid_set = |lab: &Lab| {
        let key = RRSETS.key(&lab.rrset_key("pc1", DHCID));
        move |store: &MemStore| rewrite(store, RRSETS.name(), &key)
    };
    let lab = Lab::new().await;
    lab.windows(111, 1, "pc1").await;
    lab.probe
        .interfere((0..5).map(|_| Box::new(dhcid_set(&lab)) as Hook).collect());
    let pass = lab
        .pass(
            JobId::generate(),
            &[lab.push(7, vec![lab.lease(111, 1, "pc1")])],
        )
        .await
        .expect("the sixth attempt lands");
    assert_eq!(lab.probe.sizes().len(), 6);
    assert_eq!(
        (pass.counts.leases_adopted, pass.counts.names_adopted),
        (1, 1)
    );

    // Each loss moves the writer's clock 300 ms: the fourth one is past a deadline 1 s on.
    let mut lab = Lab::new().await;
    let clock = MockClock::new(lab.now);
    lab.writer.clock = Arc::new(clock.clone());
    lab.windows(111, 1, "pc1").await;
    let hooks = (0..100).map(|_| {
        let (clock, set) = (clock.clone(), dhcid_set(&lab));
        Box::new(move |store: &MemStore| {
            clock.advance(Duration::from_millis(300));
            set(store)
        }) as Hook
    });
    lab.probe.interfere(hooks.collect());
    let until = lab.now.checked_add(Duration::from_secs(1)).expect("time");
    let error = lab
        .pass_until(
            JobId::generate(),
            &[lab.push(7, vec![lab.lease(111, 1, "pc1")])],
            until,
        )
        .await
        .expect_err("past the deadline");
    assert_eq!(version_failure(&error), [RRSETS.name().to_string()]);
    assert_eq!(lab.probe.sizes().len(), 4);
}

/// The restore waits out other writers as long as its deadline allows: four record batches
/// refused on a moved image, and the takeover record moved before its write, still end in
/// a full restore and a record rolled back.
#[tokio::test]
async fn the_restore_waits_out_other_writers() {
    let lab = Lab::new().await;
    lab.windows(161, 1, "pc1").await;
    let job = JobId::generate();
    let takeover = lab.silencing(job).await;
    let before = lab.data().await;
    lab.pass(job, &[lab.push(7, vec![lab.lease(161, 1, "pc1")])])
        .await
        .expect("pass");
    let view = lab.view().await;
    let range = KeyRange::prefix(tenko_core::codec::encode_key(&(job, ImageKind::RrSet)));
    let (image, _) = (view
        .scan(TAKEOVER_IMAGES.name(), range, 1, false)
        .expect("scan"))
    .into_iter()
    .next()
    .expect("an image");
    drop(view);
    let moved = move |store: &MemStore| rewrite(store, TAKEOVER_IMAGES.name(), &image);
    let record = TAKEOVERS.key(&takeover);
    let nothing =
        |_: &MemStore| WriteBatch::new(Principal::system(SystemComponent::Jobs), Timestamp::now());
    let mut hooks: Vec<Hook> = (0..4).map(|_| Box::new(moved.clone()) as Hook).collect();
    hooks.extend([Box::new(nothing) as Hook, Box::new(nothing)]);
    hooks.push(Box::new(move |store: &MemStore| {
        rewrite(store, TAKEOVERS.name(), &record)
    }));
    lab.probe.interfere(hooks);
    lab.restore(job).await;
    assert_eq!(lab.data().await, before);
    let view = lab.view().await;
    let (record, _) = (view.get_typed(&TAKEOVERS, &takeover).expect("read")).expect("row");
    assert_eq!(record.state, TakeoverState::RolledBack);
}

/// A row of `Checked` that moved fails the pass at once, without a retry.
#[tokio::test]
async fn checked_row_moved_fails_at_once() {
    let lab = Lab::new().await;
    let scope = SCOPES.key(&lab.scope);
    lab.probe.interfere(vec![Box::new(move |store: &MemStore| {
        rewrite(store, SCOPES.name(), &scope)
    })]);
    let error = lab
        .pass(
            JobId::generate(),
            &[lab.push(7, vec![lab.lease(121, 1, "pc1")])],
        )
        .await
        .expect_err("the scope moved");
    assert!(version_failure(&error).contains(&SCOPES.name().to_string()));
    assert_eq!(lab.probe.sizes().len(), 1);
}

/// A chunk expects the job record as read when the step started: a cancel (any write of
/// the record) between chunks fails the next chunk at once, so nothing lands after it.
#[tokio::test]
async fn cancel_between_chunks_fences_late_chunk() {
    let engine = TestEngine::new();
    let mut lab = Lab::on(engine.store.clone()).await;
    lab.writer.chunk = 1;
    let spec = tenko_jobs::testing::spec(vec![manual("jobs.test.wait", None, None)]);
    let job = engine
        .engine
        .submit(spec, &engine.ctx())
        .await
        .expect("job");
    let view = lab.view().await;
    let fence = [(
        job,
        images::job_revision(view.as_ref(), job).expect("revision"),
    )];
    drop(view);
    let record = JOBS.key(&job);
    lab.probe.interfere(vec![
        Box::new(|_: &MemStore| {
            WriteBatch::new(Principal::system(SystemComponent::Jobs), Timestamp::now())
        }),
        Box::new(move |store: &MemStore| rewrite(store, JOBS.name(), &record)),
    ]);
    let checked = lab.checked().await;
    let push = [lab.push(7, vec![lab.lease(131, 1, "a"), lab.lease(132, 2, "b")])];
    let cx = lab.cx();
    let error = adopt_pass(
        &lab.writer,
        (&cx, None),
        (job, tenko_core::DelegationId::generate()),
        &checked,
        push.to_vec(),
        (&fence, deadline(60)),
    )
    .await
    .expect_err("fenced");
    assert_eq!(version_failure(&error), [JOBS.name().to_string()]);
    assert_eq!(lab.probe.sizes().len(), 2, "no retry");
    assert!(lab.row(131).await.is_some() && lab.row(132).await.is_none());
}

/// The worst chunk the delta can give: per lease a 250-octet name whose A, DHCID and PTR
/// are converted and whose owner row is cleared, and the client's row at another address
/// ended. Its size, scaled to `CHUNK_LEASES`, stays under 2 MiB, an eighth of the store's
/// batch limit.
#[tokio::test]
async fn the_worst_chunk_stays_under_an_eighth_of_the_limit() {
    // Half of the /24: each lease's client has its other row in the other half.
    const N: u8 = 127;
    let lab = Lab::new().await;
    let long = |last: u8| {
        let label = |c: char| c.to_string().repeat(63);
        format!(
            "{}{last:03}.{}.{}.{}.{FORWARD}",
            "a".repeat(60),
            label('b'),
            label('c'),
            "d".repeat(40)
        )
    };
    let vrf = (lab.view().await)
        .get_typed(&tenko_ipam::tables::PREFIXES, &lab.scope)
        .expect("read")
        .expect("prefix")
        .0
        .vrf;
    let writer = lab
        .checked()
        .await
        .writers
        .into_iter()
        .next()
        .expect("writer");
    let mut batch = WriteBatch::for_request(&lab.cx());
    let mut leases = Vec::new();
    for last in 1..=N {
        let host = long(last);
        let label = host
            .strip_suffix(&format!(".{FORWARD}"))
            .expect("under the zone");
        let k = last + N;
        lab.windows(last, k, label).await;
        let owner = NameOwnerKey {
            zone: lab.forward,
            scope: ScopeName::DEFAULT,
            name: name(&host),
        };
        let held = NameOwner {
            sid: None,
            principal: writer.clone(),
            since: lab.now,
            hold_until: None,
            how: OwnerSource::default(),
        };
        batch.put_typed(&NAME_OWNERS, &owner, &held).expect("owner");
        // The key Windows' DHCID decides for the lease: the same client.
        let client = hardware(k);
        let other = tenko_dhcp::lease::PendingChange::new(
            tenko_core::dhcp::LeaseEventKind::Granted,
            vrf,
            lab.scope,
            ip(k),
            client.htype,
            &client.chaddr.0,
            client.client_id.as_ref().map(|id| id.0.as_slice()),
            BindingState::Active,
            lab.now,
            lab.now.checked_add(Duration::from_secs(900)).expect("time"),
        )
        .to_lease(NodeId(1), None);
        batch
            .put_typed(&LEASES, &(vrf, ip(k)), &other)
            .expect("row");
        leases.push(lab.lease(last, k, &host));
    }
    lab.propose(batch).await;
    let pass = lab
        .pass(JobId::generate(), &[lab.push(7, leases)])
        .await
        .expect("pass");
    assert_eq!(
        (pass.counts.names_adopted, pass.counts.leases_guessed),
        (u32::from(N), 0)
    );
    assert_eq!(
        lab.row(2 * N).await.expect("row").state,
        BindingState::Expired,
        "the client's other row is ended"
    );
    let largest = lab.probe.sizes().into_iter().max().expect("a chunk");
    let per_lease = largest / usize::from(N);
    let scaled = per_lease * images::CHUNK_LEASES;
    println!(
        "largest chunk payload_size: {largest} bytes for {N} leases; {per_lease} a lease; {scaled} for CHUNK_LEASES"
    );
    assert!(scaled < 2 * 1024 * 1024, "{scaled}");
}

/// Step 3 adopts only from pushes this node holds with the configuration the run's window
/// bound, in the stored snapshot's frame; with another configuration or none held there is
/// nothing to adopt from, never the stored snapshot's leases.
#[tokio::test]
async fn final_pushes_take_only_held_pushes_of_the_bound_configuration() {
    let lab = Lab::new().await;
    let run = DelegationId::generate();
    lab.store_run(run, &lab.push(5, vec![lab.lease(141, 1, "a")]))
        .await;
    let view = lab.view().await;
    let starts = BTreeMap::from([(lab.mirror, 5)]);
    let pushes = |newest: NewestFn| {
        job::final_pushes(view.as_ref(), &newest, (run, &starts), &[lab.mirror]).expect("read")
    };
    let fresh = lab.push(6, vec![lab.lease(141, 1, "a"), lab.lease(142, 2, "b")]);
    let got = pushes(held(&fresh)).expect("held");
    assert_eq!((got[0].sequence, got[0].envelope.dhcp.leases.len()), (6, 2));
    let mut other = fresh.clone();
    other.hash = HexBytes(vec![1; 32]);
    assert!(pushes(held(&other)).is_none(), "another configuration");
    assert!(pushes(Arc::new(|_, _| None)).is_none(), "no push held");
    let mut old = fresh.clone();
    old.sequence = 5;
    assert!(
        pushes(held(&old)).is_none(),
        "not newer than the job's start"
    );
}

/// After a restart between chunks this node holds no push: step 3 run again waits for the
/// next one and changes no row.
#[tokio::test]
async fn step3_after_a_restart_waits_for_a_push_and_changes_nothing() {
    let mut engine = TestEngine::new();
    let (lab, spec, _) = takeover_job(&mut engine, held).await;
    let id = engine
        .engine
        .submit(spec.clone(), &engine.ctx())
        .await
        .expect("job");
    // Step 1 finished, and the first chunk landed before the restart.
    let view = lab.view().await;
    let (mut record, _) = (view.get_typed(&JOBS, &id).expect("read")).expect("job");
    drop(view);
    let output = tenko_core::codec::to_cbor(&lab.checked().await).expect("cbor");
    record.steps[0].output = Some(HexBytes(output.to_vec()));
    let mut batch = WriteBatch::for_request(&lab.cx());
    batch.put_typed(&JOBS, &id, &record).expect("job");
    lab.propose(batch).await;
    lab.pass(id, &[lab.push(6, vec![lab.lease(151, 1, "a")])])
        .await
        .expect("the first chunk");
    let before = lab.data().await;
    let steps = Arc::new(TakeoverSteps {
        writer: lab.writer.clone(),
        newest: Arc::new(|_, _| None),
        check: fixed(lab.checked().await),
        poll: Duration::from_millis(10),
    });
    let adopt = (steps.handlers().into_iter())
        .find(|handler| handler.kind() == job::ADOPT)
        .expect("step 3");
    let cx = step_cx(&lab, id, 2);
    let waited = tokio::time::timeout(
        // test-lint: allow deadline the step not ending in time is what this test checks
        Duration::from_millis(300),
        adopt.execute(&spec.steps[2].params.0, &cx),
    )
    .await;
    // test-lint: allow is-err the only error is the timeout's Elapsed, which carries nothing
    assert!(waited.is_err(), "step 3 waits: {waited:?}");
    assert_eq!(lab.data().await, before);
}

/// Step 3 run by its handler writes the causes of the items it skipped in its output: another
/// client's binding at .152 skips that lease with `held_other`, and every position is under
/// a code.
#[tokio::test]
async fn step3_writes_the_causes_of_its_skipped_items() {
    let mut engine = TestEngine::new();
    let (lab, spec, _) = takeover_job(&mut engine, held).await;
    let id = engine
        .engine
        .submit(spec.clone(), &engine.ctx())
        .await
        .expect("job");
    let view = lab.view().await;
    let (mut record, _) = (view.get_typed(&JOBS, &id).expect("read")).expect("job");
    let vrf = (view.get_typed(&tenko_ipam::tables::PREFIXES, &lab.scope))
        .expect("read")
        .expect("prefix")
        .0
        .vrf;
    drop(view);
    let output = tenko_core::codec::to_cbor(&lab.checked().await).expect("cbor");
    record.steps[0].output = Some(HexBytes(output.to_vec()));
    let other = tenko_dhcp::lease::PendingChange::new(
        tenko_core::dhcp::LeaseEventKind::Granted,
        vrf,
        lab.scope,
        ip(152),
        1,
        &mac(99),
        None,
        BindingState::Active,
        lab.now,
        lab.now.checked_add(Duration::from_secs(900)).expect("time"),
    )
    .to_lease(NodeId(1), None);
    let mut batch = WriteBatch::for_request(&lab.cx());
    batch.put_typed(&JOBS, &id, &record).expect("job");
    batch
        .put_typed(&LEASES, &(vrf, ip(152)), &other)
        .expect("row");
    lab.propose(batch).await;
    let push = lab.push(6, vec![lab.lease(151, 1, "a"), lab.lease(152, 2, "b")]);
    let steps = Arc::new(TakeoverSteps {
        writer: lab.writer.clone(),
        newest: held(&push),
        check: fixed(lab.checked().await),
        poll: Duration::from_millis(10),
    });
    let adopt = (steps.handlers().into_iter())
        .find(|handler| handler.kind() == job::ADOPT)
        .expect("step 3");
    let done = adopt
        .execute(&spec.steps[2].params.0, &step_cx(&lab, id, 2))
        .await
        .expect("step 3 done");
    let tenko_jobs::StepOutcome::Done {
        output: Some(output),
    } = done
    else {
        unreachable!("step 3 ends with an output: {done:?}");
    };
    let adopted: job::Adopted = tenko_core::codec::from_cbor(&output).expect("output");
    let at = (adopted.skipped.iter())
        .position(|item| *item == ip(152).to_string())
        .expect("the lease at .152 skipped");
    let causes = adopted.causes.expect("causes written");
    let at = u32::try_from(at).expect("position");
    assert_eq!(causes.get(skip::HELD_OTHER), Some(&vec![at]), "{causes:?}");
    let mut seen: Vec<u32> = causes.values().flatten().copied().collect();
    seen.sort_unstable();
    seen.dedup();
    let all = u32::try_from(adopted.skipped.len()).expect("items");
    assert_eq!(
        seen,
        (0..all).collect::<Vec<u32>>(),
        "each item under a code"
    );
}

/// Step 1's compensation without its output (step 1 never finished) writes nothing.
#[tokio::test]
async fn compensation_without_a_check_writes_nothing() {
    let lab = Lab::new().await;
    let steps = Arc::new(TakeoverSteps {
        writer: lab.writer.clone(),
        newest: Arc::new(|_, _| None),
        check: fixed(lab.checked().await),
        poll: Duration::from_millis(10),
    });
    let check = (steps.handlers().into_iter())
        .find(|handler| handler.kind() == job::CHECK)
        .expect("step 1");
    let cx = step_cx(&lab, JobId::generate(), 0);
    check
        .compensate(&[], None, &cx)
        .await
        .expect("nothing to restore");
    assert_eq!(lab.probe.sizes(), Vec::<usize>::new());
}

/// A cancel while step 3 runs: the next chunk fails on the job record, the step ends as
/// the engine's cancel, and the job ends canceled with every row restored.
#[tokio::test]
async fn a_cancel_during_step3_ends_canceled_and_restores() {
    let mut engine = TestEngine::new();
    let (lab, spec, before) = takeover_job(&mut engine, held).await;
    let (reached, at) = tokio::sync::oneshot::channel();
    let (go, wait) = tokio::sync::oneshot::channel();
    lab.probe.pause((2, reached, wait));
    let id = engine
        .engine
        .submit(spec, &engine.ctx())
        .await
        .expect("job");
    let driver = engine.engine.clone();
    let drive = tokio::spawn(async move { driver.drive_once(id).await });
    at.await.expect("the second chunk");
    engine
        .engine
        .cancel(id, &engine.ctx())
        .await
        .expect("cancel");
    go.send(()).expect("the chunk waits");
    let job = drive.await.expect("drive").expect("driven");
    assert_eq!(job.state, JobState::Canceled, "{:?}", job.error);
    assert_eq!(lab.images(id).await, 0);
    assert_eq!(lab.data().await, before);
}

/// A cancel while step 3 waits for a push ends the job canceled at once, not at the step's
/// timeout, and changes no row.
#[tokio::test]
async fn a_cancel_while_step3_waits_ends_canceled_at_once() {
    canceled_in_the_wait(false).await;
}

/// A cancel while step 3 waits, then a push: the step reads the cancel with the push, and
/// no chunk is proposed under a fence that already holds the cancel.
#[tokio::test]
async fn a_push_after_a_cancel_in_the_wait_adopts_nothing() {
    canceled_in_the_wait(true).await;
}

/// Step 2 sees a push at its first look; step 3 then holds none until the test cancels the
/// job and, with `push`, holds one again.
async fn canceled_in_the_wait(push: bool) {
    let mut engine = TestEngine::new();
    let (on, waiting) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(tokio::sync::Notify::new()),
    );
    let (switch, waits) = (Arc::clone(&on), Arc::clone(&waiting));
    let (lab, spec, before) = takeover_job(&mut engine, move |newer| {
        let (inner, looks) = (held(newer), AtomicUsize::new(0));
        Arc::new(move |mirror, token| {
            if looks.fetch_add(1, Ordering::SeqCst) == 0 || switch.load(Ordering::SeqCst) {
                return inner(mirror, token);
            }
            waits.notify_one();
            None
        })
    })
    .await;
    let id = engine
        .engine
        .submit(spec, &engine.ctx())
        .await
        .expect("job");
    let driver = engine.engine.clone();
    let drive = tokio::spawn(async move { driver.drive_once(id).await });
    waiting.notified().await;
    engine
        .engine
        .cancel(id, &engine.ctx())
        .await
        .expect("cancel");
    on.store(push, Ordering::SeqCst);
    // Far below step 3's timeout (`ADOPT_SECS`, 600 s).
    let job = tokio::time::timeout(Duration::from_secs(30), drive)
        .await
        .expect("ends before the step's timeout")
        .expect("drive")
        .expect("driven");
    assert_eq!(job.state, JobState::Canceled, "{:?}", job.error);
    assert_eq!(lab.probe.sizes(), Vec::<usize>::new(), "no chunk proposed");
    assert_eq!(lab.data().await, before);
}

/// The context a step of `job` runs with on the lab's store, without a deadline.
fn step_cx(lab: &Lab, job: JobId, step: u16) -> StepContext {
    StepContext {
        job,
        step,
        attempt: 1,
        request: lab.cx(),
        store: Arc::new(lab.store.clone()),
        deadline: None,
    }
}

/// The newest push this node holds for every mirror: `push`'s leases and configuration.
fn held(push: &Snapshot) -> NewestFn {
    let newest = Arc::new(NewestLeases {
        sequence: push.sequence,
        hash: push.hash.0.clone(),
        taken_at: push.envelope.taken_at,
        received: push.received,
        leases: push.envelope.dhcp.leases.clone(),
        losses: Vec::new(),
        bindings: None,
    });
    Arc::new(move |_, _| Some(Arc::clone(&newest)))
}

/// A takeover job of the lab's mirror on `engine`, one lease a chunk: Windows' records of
/// .151 and .152, the mirror, its stored snapshot of both, the run with its window bound
/// to it, a newer push of both as `newest` holds it, the steps registered; with the job's spec and the
/// data before it.
async fn takeover_job(
    engine: &mut TestEngine,
    newest: impl FnOnce(&Snapshot) -> NewestFn,
) -> (Lab, tenko_jobs::JobSpec, Vec<(String, Vec<u8>, Vec<u8>)>) {
    let mut lab = Lab::on(engine.store.clone()).await;
    lab.writer.chunk = 1;
    lab.writer.clock = Arc::new(engine.clock.clone());
    lab.windows(151, 1, "a").await;
    lab.windows(152, 2, "b").await;
    let run = DelegationId::generate();
    let stored = lab.push(5, vec![lab.lease(151, 1, "a"), lab.lease(152, 2, "b")]);
    lab.store_run(run, &stored).await;
    let before = lab.data().await;
    let mut newer = stored.clone();
    newer.sequence = 6;
    let steps = Arc::new(TakeoverSteps {
        writer: lab.writer.clone(),
        newest: newest(&newer),
        check: fixed(lab.checked().await),
        poll: Duration::from_millis(10),
    });
    for handler in steps.handlers() {
        engine.register(handler);
    }
    let params = Params {
        run,
        mirror: lab.mirror,
        scope: NET.parse().expect("net"),
        starts: BTreeMap::from([(lab.mirror, 5)]),
    };
    let mut spec = no_plan_spec(&lab, &params);
    spec.targets
        .extend([ObjectRef::from(lab.forward), ObjectRef::from(lab.reverse)]);
    (lab, spec, before)
}

fn mirror_row(lab: &Lab, token: ApiTokenId) -> Mirror {
    let stamp = Stamp::new(lab.now, Principal::system(SystemComponent::Jobs));
    Mirror {
        id: lab.mirror,
        name: "dhcp1".to_owned(),
        kind: SourceKindLabel::new(SourceKindLabel::WINDOWS_DHCP).expect("label"),
        enabled: true,
        token,
        account: UserId::generate(),
        interval_secs: 300,
        last_sequence: Some(5),
        last_hash: Some(HexBytes(vec![7; 32])),
        leases_hash: None,
        last_push: Some(lab.now),
        last_change: None,
        change_reserve_full_at: None,
        stored_at: Some(lab.now),
        server: Some("dhcp1.lan.example.test".to_owned()),
        partner: None,
        created: stamp.clone(),
        updated: stamp,
    }
}

/// The job's spec targets the scope, the run's domain zone and the reverse zones near the
/// scope, and no other zone.
#[tokio::test]
async fn spec_targets_the_scope_and_the_zones_it_can_write() {
    let lab = Lab::new().await;
    let run = DelegationId::generate();
    let plan: tenko_core::migrate::plan::TakeoverPlan = {
        let mut plan: tenko_core::migrate::plan::TakeoverPlan =
            serde_json::from_value(tenko_auth::testing::approval::plan()).expect("plan");
        plan.domain = name(FORWARD);
        plan
    };
    let mut batch = WriteBatch::for_request(&lab.cx());
    batch
        .put_typed(&tenko_core::migrate::tables::RUN_PLANS, &run, &plan)
        .expect("plan");
    lab.propose(batch).await;
    let params = Params {
        run,
        mirror: lab.mirror,
        scope: NET.parse().expect("net"),
        starts: BTreeMap::new(),
    };
    let view = lab.view().await;
    let spec = job::spec(view.as_ref(), &params, lab.scope, Duration::from_secs(60)).expect("spec");
    let targets: BTreeSet<_> = spec.targets.into_iter().collect();
    assert_eq!(
        targets,
        BTreeSet::from([lab.scope.into(), lab.forward.into(), lab.reverse.into()])
    );
    assert_eq!(spec.steps.len(), 4);
    assert_eq!(spec.steps[3].kind, TAKEOVER_SILENCE);
}

/// The whole job, step 3 failing with its own error after a chunk landed: the engine does
/// not compensate a step that failed so, but step 1's compensation restores the job's
/// images, so the job ends rolled back with nothing of it left.
#[tokio::test]
async fn own_error_failure_still_restores() {
    let mut engine = TestEngine::new();
    let (lab, spec, before) = takeover_job(&mut engine, held).await;
    // The second chunk's proposal is refused: step 3's own error, neither an abort nor an
    // unknown outcome (which runs the idempotent step again).
    lab.probe
        .refuse_at(2, StoreError::DiskReserve { free: 0, needed: 1 });
    let id = engine
        .engine
        .submit(spec, &engine.ctx())
        .await
        .expect("job");
    let job = engine.engine.drive_once(id).await.expect("driven");
    assert_eq!(job.state, JobState::RolledBack, "{:?}", job.error);
    assert!(lab.probe.sizes().len() >= 2);
    assert_eq!(lab.images(id).await, 0);
    assert_eq!(lab.data().await, before);
}

/// A chunk's proposal answered with an outcome the adopt step does not retry itself (the
/// store stopped): the engine runs the step again and the job goes on.
#[tokio::test]
async fn an_unknown_outcome_past_the_adopts_own_retry_runs_the_step_again() {
    let mut engine = TestEngine::new();
    let (lab, spec, _) = takeover_job(&mut engine, held).await;
    lab.probe.fail_at(2);
    let id = engine
        .engine
        .submit(spec, &engine.ctx())
        .await
        .expect("job");
    let driven = engine.engine.drive_once(id).await.expect("driven");
    let adopt = driven
        .steps
        .iter()
        .find(|record| record.kind == job::ADOPT)
        .expect("the adopt step");
    assert_eq!(adopt.state, StepState::Done, "{driven:#?}");
    assert_eq!(adopt.attempts, 2, "{driven:#?}");
    assert!(driven.error.is_none(), "{driven:#?}");
}

/// The lab's job has no run plan in the store; its spec is built by hand from the same
/// parts.
fn no_plan_spec(lab: &Lab, params: &Params) -> tenko_jobs::JobSpec {
    let encoded = HexBytes(tenko_core::codec::to_cbor(params).expect("cbor").to_vec());
    let step = |kind: tenko_jobs::StepKind| tenko_jobs::StepSpec {
        kind,
        params: encoded.clone(),
        timeout: None,
    };
    tenko_jobs::JobSpec {
        kind: tenko_jobs::JobKind::from_static(job::TAKEOVER_JOB),
        title: tenko_core::MessageKey::from_static("jobs.title.migrate.takeover"),
        targets: vec![lab.scope.into()],
        steps: vec![
            step(job::CHECK),
            step(job::PUSH),
            step(job::ADOPT),
            step(TAKEOVER_SILENCE),
        ],
        timeout: Duration::from_secs(3_600),
        group: None,
        group_limit: None,
        idempotency: None,
        node: None,
    }
}

/// Step 1 refuses a `Checked` that names a zone outside the job's targets.
#[tokio::test]
async fn check_refuses_a_zone_outside_the_targets() {
    let mut engine = TestEngine::new();
    let lab = Lab::on(engine.store.clone()).await;
    let checked = lab.checked().await;
    let check = fixed(checked);
    let steps = Arc::new(TakeoverSteps {
        writer: lab.writer.clone(),
        newest: Arc::new(|_, _| None),
        check,
        poll: Duration::from_millis(10),
    });
    let handlers: Vec<Arc<dyn StepHandler>> = steps.handlers();
    for handler in handlers {
        engine.register(handler);
    }
    let params = Params {
        run: DelegationId::generate(),
        mirror: lab.mirror,
        scope: NET.parse().expect("net"),
        starts: BTreeMap::new(),
    };
    let id = engine
        .engine
        .submit(no_plan_spec(&lab, &params), &engine.ctx())
        .await
        .expect("job");
    let job = engine.engine.drive_once(id).await.expect("driven");
    assert_eq!(job.state, JobState::RolledBack);
    let error = job.error.expect("an error");
    assert_eq!(
        error.code.as_ref(),
        tenko_core::migrate::codes::TAKEOVER_ZONE,
        "{error:?}"
    );
    let _ = IpAddr::from(ip(1));
}

/// Row P1-1 of the job-kind contract: the takeover's job kinds have one home in tenko-core,
/// which other packages read without depending on this one, and keep their values.
#[test]
fn the_takeover_job_kinds_are_the_core_values() {
    use tenko_core::migrate::jobs;
    use tenko_migrate::takeover::revert::REVERT_JOB;
    assert_eq!(
        (job::TAKEOVER_JOB, REVERT_JOB),
        (jobs::TAKEOVER, jobs::REVERT)
    );
    assert_eq!(
        (jobs::TAKEOVER, jobs::REVERT),
        ("migrate.takeover", "migrate.takeover.revert")
    );
}
