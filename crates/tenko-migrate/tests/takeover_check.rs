//! Step 1 of the takeover job (WP14.2, note section 2.3.2) over the store, the auth service
//! and the mirror service: each refusal, the rows and revisions it returns, the writers with
//! and without the plan's realm, and the IR fields a push carries (hashed only when present,
//! held in memory, never stored).

// The check's error is the job step's coded error, as the step takes it.
#![allow(clippy::result_large_err)]

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use ipnet::IpNet;
use tenko_auth::{clock::Clock, settings::Profile, testing::TestEnv};
use tenko_core::{
    AddressId, AuthStrength, CodedError, DelegationId, HostId, InterfaceId, MacAddr, MirrorId,
    NodeId, PrefixId, Principal, RequestCtx, Revision, SessionId, TenantId, Timestamp, UserId,
    VrfId,
    dhcp::{
        DdnsPolicy, DhcpSettings, Filter, FilterId, FilterKind, MacPattern, OptionKind,
        OptionOwner, OptionSet, OptionValue, Scope, SharedNetworkId, TrustedRelay,
        tables::{FILTERS, OPTION_SETS, SCOPES, SETTINGS},
    },
    dns::{
        DnsName, DnssecMode, DnssecPolicy, Origin, Rdata, RecordData, RrSet, RrSetKey, Rtype,
        ScopeName, SerialPolicy, SoaDefaults, TransferPolicy, UpdatePolicy, Zone, ZoneId, ZoneKind,
        ZoneScope,
        tables::{RRSETS, ZONES},
    },
    ipam::{
        Address, AllocPolicy, AssignmentMode, Host, Interface, Meta, Prefix, PrefixRole, Stamp,
        Status,
    },
    ir::{
        MirrorSnapshot, SourceKindLabel, SourceLocation,
        dhcp::{IrBinding, IrClientId, IrFilter, IrOption, IrOptionDef, IrReservation},
    },
    migrate::{
        codes, losses,
        plan::TakeoverPlan,
        run::{RunMirror, RunRecord, RunWindow, WindowMirror},
        tables::MIRRORS,
    },
    net::HostName,
    serde_util::HexBytes,
};
use tenko_ipam::tables::{
    ADDRESS_IPS, ADDRESSES, HOST_INTERFACES, HOST_NAMES, HOSTS, INTERFACE_ADDRESSES,
    INTERFACE_MACS, INTERFACES, PREFIX_CIDRS, PREFIXES, TENANT_NAMES, VRF_NAMES,
};
use tenko_migrate::{
    mirror::{DiffAction, DiffKind, MirrorPatch, MirrorService, body, service::Decoded},
    takeover::{
        check::{CheckInput, Checked, check},
        job::{Params, check_with},
    },
};
use tenko_store::{KeyRange, ReadConsistency, ReadViewExt, Store, WriteBatch};

mod prepared;

const SCOPE: &str = "192.0.2.0/24";
/// The run's own zone.
const FORWARD: &str = "corp.example.test";
/// The reverse zone of the scope, in the reference plan.
const REVERSE: &str = "2.0.192.in-addr.arpa";
const FIXTURE: &str = include_str!("../../tenko-core/tests/fixtures/mirror/snapshot.json");

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("a name")
}

/// The fixture, its scope bare and without losses so that its diff asks no decision.
fn bare() -> MirrorSnapshot {
    let mut snapshot = body::decode(FIXTURE.as_bytes(), false).expect("the fixture");
    let dhcp = &mut snapshot.dhcp;
    dhcp.server_options.clear();
    dhcp.policies.clear();
    dhcp.filters.clear();
    dhcp.failover.clear();
    dhcp.classes.clear();
    dhcp.scopes[0].options.clear();
    dhcp.scopes[0].reservations.clear();
    snapshot.losses.entries.clear();
    snapshot
}

struct Lab {
    env: TestEnv,
    admin: RequestCtx,
    service: Arc<MirrorService>,
    mirror: MirrorId,
    pusher: RequestCtx,
    run: DelegationId,
    scope: PrefixId,
}

impl Lab {
    /// A mirror with one push, the run's forward zone, the reverse zone of the scope, and
    /// Tenko's scope switched off as the prepare writes it.
    async fn new() -> Self {
        let (env, session) = TestEnv::installed(Profile::Home).await;
        let admin = env.session_ctx(&session).await.expect("a session");
        let clock: Arc<dyn Clock> = env.clock.clone();
        let base: Arc<dyn Store> = env.store.clone();
        let service =
            Arc::new(MirrorService::new(base, Arc::clone(&env.service)).with_clock(clock));
        let lab = Self {
            env,
            admin,
            service,
            mirror: MirrorId::generate(),
            pusher: RequestCtx::system(tenko_core::SystemComponent::Api),
            run: DelegationId::generate(),
            scope: PrefixId::generate(),
        };
        let (mirror, pusher) = lab.create("dhcp1").await;
        let lab = Self {
            mirror,
            pusher,
            ..lab
        };
        lab.put_prefix().await;
        lab.push(1, |_| {}).await;
        lab.put_zone(lab.zone(FORWARD, true)).await;
        lab.put_zone(lab.zone(REVERSE, true)).await;
        lab.put_ranges().await;
        lab.put_scope(|_| {}).await;
        lab
    }

    /// A mirror named `name`, and the context its token pushes with.
    async fn create(&self, name: &str) -> (MirrorId, RequestCtx) {
        let new = tenko_migrate::mirror::service::NewMirror {
            name: name.to_owned(),
            kind: SourceKindLabel::new("windows-dhcp").expect("label"),
            interval_secs: None,
            token: tenko_auth::service::MirrorTokenTerms {
                expires_in_days: Some(30),
                source_prefixes: Vec::new(),
            },
        };
        let (item, _) = self
            .service
            .create(&self.admin, new)
            .await
            .expect("created");
        let pusher = RequestCtx::new(Principal::Token {
            id: item.mirror.token,
            owner: item.mirror.account,
        });
        (item.mirror.id, pusher)
    }

    /// Another mirror with one push.
    async fn second_mirror(&self, name: &str) -> MirrorId {
        let (id, pusher) = self.create(name).await;
        self.push_as(id, &pusher, 1, |_| {}).await;
        id
    }

    /// Binds `id`, named for the plan server `server`, in the run and its window at its
    /// stored configuration.
    async fn bind(&self, run: &mut RunRecord, id: MirrorId, server: &str) {
        let hash = self.service.snapshot(id).await.expect("row").hash.clone();
        let server = server.parse().expect("fqdn");
        run.mirrors.push(RunMirror { server, mirror: id });
        let window = run.window.as_mut().expect("window");
        window.mirrors.push(WindowMirror { mirror: id, hash });
    }

    /// The scope's prefix in the default tenant and VRF, where the diff looks it up.
    async fn put_prefix(&self) {
        let (tenant, vrf) = (TenantId::generate(), VrfId::generate());
        let prefix = Prefix {
            id: self.scope,
            vrf,
            cidr: SCOPE.parse().expect("cidr"),
            role: PrefixRole::Network,
            status: Status::Active,
            vlan: None,
            site: None,
            alarm: None,
            alloc: AllocPolicy::Lowest,
            dns_reverse: None,
            meta: Meta::new(Stamp::new(self.env.now(), self.principal())),
        };
        self.write(|batch| {
            let default = "default".to_owned();
            batch
                .put_typed(&TENANT_NAMES, &default, &tenant)
                .expect("tenant");
            batch
                .put_typed(&VRF_NAMES, &(tenant, default), &vrf)
                .expect("vrf");
            batch
                .put_typed(&PREFIXES, &prefix.id, &prefix)
                .expect("prefix");
            let index = (vrf, prefix.cidr);
            batch
                .put_typed(&PREFIX_CIDRS, &index, &prefix.id)
                .expect("index");
        })
        .await;
    }

    /// A push of the bare fixture read now, with no binding on, changed by `change`.
    async fn push(&self, sequence: u64, change: impl FnOnce(&mut MirrorSnapshot)) {
        self.push_as(self.mirror, &self.pusher, sequence, change)
            .await;
    }

    async fn push_as(
        &self,
        id: MirrorId,
        pusher: &RequestCtx,
        sequence: u64,
        change: impl FnOnce(&mut MirrorSnapshot),
    ) {
        let mut snapshot = bare();
        snapshot.sequence = sequence;
        snapshot.taken_at = self.env.now();
        snapshot.dhcp.bindings = Some(vec![IrBinding {
            address: "192.0.2.21".parse().expect("ip"),
            bound: false,
        }]);
        change(&mut snapshot);
        let decoded = Decoded::of(snapshot).expect("decoded");
        let push = self.service.push(pusher, id, decoded, ());
        push.await.expect("accepted");
    }

    fn principal(&self) -> Principal {
        Principal::User {
            id: UserId::generate(),
            session: SessionId::generate(),
            strength: AuthStrength::Password,
            delegation: Some(self.run),
        }
    }

    /// A primary zone at `apex`, created by the run's session or by a person.
    fn zone(&self, apex: &str, by_run: bool) -> Zone {
        let by = if by_run {
            self.principal()
        } else {
            self.admin.principal.clone()
        };
        let stamp = Stamp::new(self.env.now(), by);
        Zone {
            id: ZoneId::generate(),
            name: name(apex),
            kind: ZoneKind::Primary,
            tenant: None,
            scopes: vec![ZoneScope::default_scope()],
            serial: SerialPolicy::default(),
            soa: SoaDefaults::new(
                name("tenko.corp.example.test"),
                name("hostmaster.example.test"),
            ),
            transfer: TransferPolicy::default(),
            update: UpdatePolicy::default(),
            dnssec: DnssecPolicy::default(),
            source: None,
            reverse_of: None,
            catalog: false,
            served: true,
            description: None,
            created: stamp.clone(),
            updated: stamp,
        }
    }

    async fn write(&self, put: impl FnOnce(&mut WriteBatch)) {
        let mut batch = WriteBatch::for_request(&self.admin);
        put(&mut batch);
        self.env.store.propose(batch).await.expect("written");
    }

    async fn put_zone(&self, zone: Zone) -> ZoneId {
        let id = zone.id;
        self.write(|batch| {
            batch.put_typed(&ZONES, &id, &zone).expect("zone");
        })
        .await;
        id
    }

    /// The fixture's range and exclusion in Tenko's network.
    async fn put_ranges(&self) {
        let stamp = Stamp::new(self.env.now(), self.principal());
        self.write(|batch| {
            prepared::stage_ranges(batch, self.scope, &bare().dhcp.scopes[0], &stamp);
        })
        .await;
    }

    /// Tenko's scope as the prepare writes the fixture's, with the run's zone, when there is
    /// one, as its forward zone, changed by `change`.
    async fn put_scope(&self, change: impl FnOnce(&mut Scope)) {
        let stamp = Stamp::new(self.env.now(), self.principal());
        let zones = self.zones().await;
        let forward = zones.iter().find(|(_, zone, _)| zone.name == name(FORWARD));
        let forward = forward.map(|(id, ..)| *id);
        let mut scope = prepared::scope(self.scope, &bare().dhcp.scopes[0], forward, &stamp);
        change(&mut scope);
        let prefix = self.scope;
        self.write(|batch| {
            batch.put_typed(&SCOPES, &prefix, &scope).expect("scope");
        })
        .await;
    }

    async fn relays(&self, relays: Vec<TrustedRelay>) {
        let settings = DhcpSettings {
            trusted_relays: Some(relays),
            ..DhcpSettings::default()
        };
        self.write(|batch| {
            batch
                .put_typed(&SETTINGS, &(), &settings)
                .expect("settings");
        })
        .await;
    }

    /// The run with its window bound to the stored configuration.
    async fn run(&self) -> RunRecord {
        let hash = self
            .service
            .snapshot(self.mirror)
            .await
            .expect("row")
            .hash
            .clone();
        RunRecord {
            id: self.run,
            domain: name("corp.example.test"),
            created_at: self.env.now(),
            sittings: Vec::new(),
            mirrors: vec![RunMirror {
                server: "dhcp1.corp.example.test".parse().expect("fqdn"),
                mirror: self.mirror,
            }],
            window: Some(RunWindow {
                started_by: "admin".to_owned(),
                started_at: self.env.now(),
                mirrors: vec![WindowMirror {
                    mirror: self.mirror,
                    hash,
                }],
                jobs: Vec::new(),
            }),
        }
    }

    async fn view(&self) -> Arc<dyn tenko_store::ReadView> {
        let view = self.env.store.read(ReadConsistency::Local).await;
        view.expect("view")
    }

    /// Every zone row, with its revision.
    async fn zones(&self) -> Vec<(ZoneId, Zone, Revision)> {
        let view = self.view().await;
        let zones = view.scan_typed(&ZONES, KeyRange::all(), 10, false);
        zones.expect("zones")
    }

    async fn zone_named(&self, apex: &str) -> (ZoneId, Zone, Revision) {
        let zones = self.zones().await.into_iter();
        zones
            .into_iter()
            .find(|(_, zone, _)| zone.name == name(apex))
            .expect("zone")
    }

    async fn check_on(
        &self,
        service: &MirrorService,
        run: &RunRecord,
        plan: &TakeoverPlan,
        scope: &str,
        seen: Option<Timestamp>,
    ) -> Result<Checked, CodedError> {
        let view = self.view().await;
        let relay_seen = move |_: IpNet, _: IpNet| seen;
        let input = CheckInput {
            service,
            run,
            plan,
            mirror: self.mirror,
            scope: scope.parse().expect("net"),
            relay_seen: &relay_seen,
            decline_hold_secs: 3_600,
            node: NodeId(1),
        };
        check(view.as_ref(), &input)
    }

    async fn check_with(
        &self,
        run: &RunRecord,
        plan: &TakeoverPlan,
        seen: Option<Timestamp>,
    ) -> Result<Checked, CodedError> {
        self.check_on(&self.service, run, plan, SCOPE, seen).await
    }

    async fn check(&self) -> Result<Checked, CodedError> {
        let run = self.run().await;
        self.check_with(&run, &plan(), None).await
    }

    fn later(&self, secs: u64) {
        let now = self.env.now();
        let later = now.checked_add(Duration::from_secs(secs)).expect("time");
        self.env.clock.set(later);
    }
}

fn plan() -> TakeoverPlan {
    serde_json::from_value(tenko_auth::testing::approval::plan()).expect("the reference plan")
}

/// The code of a refusal and its params.
fn refused(result: Result<Checked, CodedError>) -> (String, BTreeMap<String, String>) {
    let error = result.expect_err("refused");
    let params = (error.params.iter())
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    (error.code.to_string(), params)
}

fn writer(text: &str) -> tenko_core::dns::PrincipalName {
    tenko_core::dns::PrincipalName::parse(text).expect("a principal")
}

#[tokio::test]
async fn a_ready_scope_returns_its_rows_revisions_and_writers() {
    let lab = Lab::new().await;
    let checked = lab.check().await.expect("ready");
    let (forward, _, forward_rev) = lab.zone_named("corp.example.test").await;
    let (reverse, _, reverse_rev) = lab.zone_named("2.0.192.in-addr.arpa").await;
    let view = lab.view().await;
    let (_, scope_rev) = view
        .get_typed(&SCOPES, &lab.scope)
        .expect("read")
        .expect("scope");
    assert_eq!((checked.scope, checked.scope_rev), (lab.scope, scope_rev));
    assert_eq!(
        checked.forward,
        Some((forward, name("corp.example.test"), forward_rev))
    );
    assert_eq!(checked.reverse, BTreeMap::from([(reverse, reverse_rev)]));
    assert_eq!(checked.mirrors, [lab.mirror]);
    assert_eq!(
        (checked.decline_hold_secs, checked.node),
        (3_600, NodeId(1))
    );
    // The scope's own server in the plan's realm.
    let expected = [writer("DHCP1$@CORP.EXAMPLE.TEST")];
    assert_eq!(
        checked.writers.iter().cloned().collect::<Vec<_>>(),
        expected
    );
    // The job engine stores the step's output as JSON; the zone-keyed map survives it.
    let stored = serde_json::to_string(&checked).expect("encoded");
    assert_eq!(
        serde_json::from_str::<Checked>(&stored).expect("decoded"),
        checked
    );
}

#[tokio::test]
async fn without_kerberos_the_writers_realm_is_the_domain() {
    let lab = Lab::new().await;
    let mut plan = plan();
    plan.kerberos = None;
    let run = lab.run().await;
    let checked = lab.check_with(&run, &plan, None).await.expect("ready");
    let expected = [writer("DHCP1$@CORP.EXAMPLE.TEST")];
    assert_eq!(checked.writers.into_iter().collect::<Vec<_>>(), expected);
}

/// Two plan servers whose names cut to one computer account name neither (it is at most
/// one of them; leaving both out only skips their names).
#[tokio::test]
async fn plan_servers_whose_accounts_collide_are_no_writers() {
    let lab = Lab::new().await;
    let mut plan = plan();
    plan.dhcp_servers[0].name = "dhcp-server-0001.corp.example.test".parse().expect("fqdn");
    plan.dhcp_servers[1].name = "dhcp-server-0002.corp.example.test".parse().expect("fqdn");
    let mut run = lab.run().await;
    run.mirrors[0].server = plan.dhcp_servers[0].name.clone();
    let checked = lab.check_with(&run, &plan, None).await.expect("ready");
    assert!(checked.writers.is_empty(), "{:?}", checked.writers);
}

#[tokio::test]
async fn an_rfc_2317_block_zone_answers_and_a_signed_one_is_refused() {
    let lab = Lab::new().await;
    // Only the block zone of the first 64 addresses: the parent zone goes.
    let (parent, ..) = lab.zone_named("2.0.192.in-addr.arpa").await;
    lab.write(|batch| {
        batch.delete_typed(&ZONES, &parent);
    })
    .await;
    // The plan takes that zone over; the parent zone stays Windows'.
    let mut plan = plan();
    plan.zones = vec![name(FORWARD), name("0/26.2.0.192.in-addr.arpa")];
    let run = lab.run().await;
    let mut block = lab.zone("0/26.2.0.192.in-addr.arpa", false);
    let id = lab.put_zone(block.clone()).await;
    let checked = lab.check_with(&run, &plan, None).await.expect("ready");
    assert_eq!(checked.reverse.keys().copied().collect::<Vec<_>>(), [id]);

    block.dnssec.mode = DnssecMode::Online;
    lab.put_zone(block).await;
    let (code, params) = refused(lab.check_with(&run, &plan, None).await);
    let expected = (codes::TAKEOVER_SIGNED_ZONE, "0/26.2.0.192.in-addr.arpa");
    assert_eq!((code.as_str(), params["zone"].as_str()), expected);
}

/// The classic RFC 2317 delegation: the parent zone answers, and a CNAME there sends the
/// PTR of one address to the block zone.
#[tokio::test]
async fn the_parent_zones_cname_glue_places_a_ptr_in_the_block_zone() {
    let lab = Lab::new().await;
    let (parent, parent_zone, _) = lab.zone_named("2.0.192.in-addr.arpa").await;
    let mut block = lab.zone("0/26.2.0.192.in-addr.arpa", false);
    let id = lab.put_zone(block.clone()).await;
    let owner = name("5.2.0.192.in-addr.arpa");
    let target = name("5.0/26.2.0.192.in-addr.arpa");
    let key = RrSetKey {
        zone: parent,
        scope: ScopeName::DEFAULT.clone(),
        name: owner.clone(),
        rtype: Rtype::CNAME,
    };
    let glue = RrSet {
        zone: parent,
        scope: ScopeName::DEFAULT.clone(),
        name: owner,
        rtype: Rtype::CNAME,
        ttl: 3_600,
        rdata: vec![Rdata::from_data(&RecordData::Cname { target })],
        origin: Origin::Manual,
        key: None,
        principal: None,
        updated: parent_zone.updated,
    };
    lab.write(|batch| {
        batch.put_typed(&RRSETS, &key, &glue).expect("glue");
    })
    .await;
    let checked = lab.check().await.expect("ready");
    let mut expected = vec![parent, id];
    expected.sort();
    assert_eq!(
        checked.reverse.keys().copied().collect::<Vec<_>>(),
        expected
    );

    block.dnssec.mode = DnssecMode::Online;
    lab.put_zone(block).await;
    assert_eq!(refused(lab.check().await).0, codes::TAKEOVER_SIGNED_ZONE);
}

#[tokio::test]
async fn the_forward_zone_is_primary_flipped_by_the_run_and_unsigned() {
    let lab = Lab::new().await;
    let (_, forward, _) = lab.zone_named("corp.example.test").await;
    let mut person = forward.clone();
    person.created.by = lab.admin.principal.clone();
    lab.put_zone(person).await;
    let (code, params) = refused(lab.check().await);
    let reason = (code.as_str(), params["reason"].as_str());
    assert_eq!(reason, (codes::TAKEOVER_ZONE, "not_flipped"));

    let mut secondary = forward.clone();
    secondary.kind = ZoneKind::Secondary;
    lab.put_zone(secondary).await;
    let (code, params) = refused(lab.check().await);
    let reason = (code.as_str(), params["reason"].as_str());
    assert_eq!(reason, (codes::TAKEOVER_ZONE, "not_primary"));

    let mut signed = forward;
    signed.dnssec.mode = DnssecMode::Imported;
    lab.put_zone(signed).await;
    let (code, params) = refused(lab.check().await);
    let zone = (code.as_str(), params["zone"].as_str());
    assert_eq!(zone, (codes::TAKEOVER_SIGNED_ZONE, "corp.example.test"));
}

/// The forward zone is the run's domain zone only: the scope's own DDNS zone is not.
#[tokio::test]
async fn without_the_runs_domain_zone_no_names_are_adopted() {
    let lab = Lab::new().await;
    let (forward, ..) = lab.zone_named("corp.example.test").await;
    lab.write(|batch| {
        batch.delete_typed(&ZONES, &forward);
    })
    .await;
    let other = lab.put_zone(lab.zone("other.example.test", false)).await;
    lab.put_scope(|scope| scope.ddns.forward_zone = Some(other))
        .await;
    assert_eq!(lab.check().await.expect("ready").forward, None);
}

#[tokio::test]
async fn a_scope_switched_on_or_authoritative_is_refused() {
    let lab = Lab::new().await;
    lab.put_scope(|scope| scope.authoritative = None).await;
    let (code, params) = refused(lab.check().await);
    let item = (code.as_str(), params["item"].as_str());
    assert_eq!(item, (codes::TAKEOVER_DIFF, "authoritative"));
    lab.put_scope(|scope| scope.enabled = true).await;
    assert_eq!(refused(lab.check().await).0, codes::TAKEOVER_SCOPE_ENABLED);
}

/// A scope of another VRF switched on around, at or inside the network answers its
/// addresses: refused as Tenko's own scope switched on, `item` the network, the other
/// network named nowhere; off, the check passes.
#[tokio::test]
async fn a_scope_of_another_vrf_answering_the_network_is_refused() {
    for other in ["192.0.2.0/23", SCOPE, "192.0.2.0/25"] {
        let lab = Lab::new().await;
        let id = PrefixId::generate();
        let stamp = Stamp::new(lab.env.now(), lab.principal());
        let prefix = Prefix {
            id,
            vrf: VrfId::generate(),
            cidr: other.parse().expect("cidr"),
            role: PrefixRole::Network,
            status: Status::Active,
            vlan: None,
            site: None,
            alarm: None,
            alloc: AllocPolicy::Lowest,
            dns_reverse: None,
            meta: Meta::new(stamp.clone()),
        };
        let scope = |enabled| Scope {
            prefix: id,
            enabled,
            lease: None,
            authoritative: Some(false),
            server_id: None,
            ddns: DdnsPolicy::default(),
            shared_network: None,
            restricted: false,
            classes: Vec::new(),
            description: None,
            v6: None,
            created: stamp.clone(),
            updated: stamp.clone(),
        };
        lab.write(|batch| {
            batch.put_typed(&PREFIXES, &id, &prefix).expect("prefix");
            batch.put_typed(&SCOPES, &id, &scope(true)).expect("scope");
        })
        .await;
        let error = lab.check().await.expect_err(other);
        assert_eq!(
            error.code.as_ref(),
            codes::TAKEOVER_SCOPE_ENABLED,
            "{other}"
        );
        assert_eq!(error.params.get("item").map(String::as_str), Some(SCOPE));
        assert_eq!(error.params.len(), 1, "{other}: {:?}", error.params);
        if other != SCOPE {
            assert!(!error.detail.contains(other), "{}", error.detail);
        }
        lab.write(|batch| {
            batch.put_typed(&SCOPES, &id, &scope(false)).expect("scope");
        })
        .await;
        lab.check().await.expect(other);
    }
}

#[tokio::test]
async fn an_open_loss_of_the_scope_is_refused() {
    let lab = Lab::new().await;
    let fixture = body::decode(FIXTURE.as_bytes(), false).expect("the fixture");
    lab.push(2, |snapshot| snapshot.losses = fixture.losses)
        .await;
    assert_eq!(refused(lab.check().await).0, codes::TAKEOVER_LOSSES);
}

/// The check reads the diff in its own view: a Tenko edit after the operator's diff (an
/// option of a code Tenko has no definition of) asks a decision, and the check sees it.
#[tokio::test]
async fn a_scope_edited_after_its_diff_is_refused() {
    let lab = Lab::new().await;
    lab.push(2, |snapshot| {
        snapshot.dhcp.scopes[0].options.push(IrOption {
            code: 224,
            vendor_class: None,
            user_class: None,
            values: vec!["0102".to_owned()],
            origin: SourceLocation::default(),
        });
    })
    .await;
    let scope = SCOPE.parse().expect("net");
    let before = lab.service.diff(lab.mirror, scope).await.expect("diff");
    assert!(
        before
            .rows
            .iter()
            .all(|row| row.action != DiffAction::Decide)
    );
    let owner = OptionOwner::Scope(lab.scope);
    let set = OptionSet {
        owner,
        values: vec![OptionValue::v4(224, vec![1, 2])],
        updated: Stamp::new(lab.env.now(), lab.principal()),
    };
    lab.write(|batch| {
        batch
            .put_typed(&OPTION_SETS, &owner, &set)
            .expect("options");
    })
    .await;
    let (code, params) = refused(lab.check().await);
    let item = (code.as_str(), params["item"].as_str());
    assert_eq!(item, (codes::TAKEOVER_DIFF, "scope:224"));
}

#[tokio::test]
async fn the_window_binds_each_mirror_of_the_scope_to_its_configuration() {
    let lab = Lab::new().await;
    let mut run = lab.run().await;
    let bound = run.window.clone();
    run.window = None;
    let (code, params) = refused(lab.check_with(&run, &plan(), None).await);
    let reason = (code.as_str(), params["reason"].as_str());
    assert_eq!(reason, (codes::RUN_BINDING, "missing"));

    run.window = bound;
    let window = run.window.as_mut().expect("window");
    window.mirrors[0].hash.0[0] ^= 1;
    let (code, params) = refused(lab.check_with(&run, &plan(), None).await);
    let reason = (code.as_str(), params["reason"].as_str());
    assert_eq!(reason, (codes::RUN_BINDING, "hash"));

    // The partner of a pair is the scope's mirror too.
    let partner = lab.second_mirror("dhcp2").await;
    let pair = MirrorPatch {
        partner: Some(Some(partner)),
        ..MirrorPatch::default()
    };
    lab.service
        .update(&lab.admin, lab.mirror, pair)
        .await
        .expect("paired");
    let run = lab.run().await;
    let (code, params) = refused(lab.check_with(&run, &plan(), None).await);
    let reason = (code.as_str(), params["reason"].as_str());
    assert_eq!(reason, (codes::RUN_BINDING, "missing"));
}

#[tokio::test]
async fn a_mirror_without_a_push_on_this_node_is_not_fresh() {
    let lab = Lab::new().await;
    let clock: Arc<dyn Clock> = lab.env.clock.clone();
    let base: Arc<dyn Store> = lab.env.store.clone();
    let other = MirrorService::new(base, Arc::clone(&lab.env.service)).with_clock(clock);
    let run = lab.run().await;
    let result = lab.check_on(&other, &run, &plan(), SCOPE, None).await;
    assert_eq!(refused(result).0, codes::TAKEOVER_NOT_FRESH);
}

#[tokio::test]
async fn a_push_read_off_tenko_s_clock_is_refused() {
    let lab = Lab::new().await;
    let at = lab.env.now();
    lab.later(61);
    lab.push(2, |snapshot| snapshot.taken_at = at).await;
    let (code, params) = refused(lab.check().await);
    let expected = (codes::TAKEOVER_CLOCK, lab.mirror.to_string());
    assert_eq!((code.as_str(), params["mirror"].clone()), expected);

    // A source clock ahead of Tenko's.
    let ahead = lab
        .env
        .now()
        .checked_add(Duration::from_secs(61))
        .expect("time");
    lab.push(3, |snapshot| snapshot.taken_at = ahead).await;
    assert_eq!(refused(lab.check().await).0, codes::TAKEOVER_CLOCK);
}

#[tokio::test]
async fn an_active_scope_of_the_window_the_plan_leaves_out_is_refused() {
    let lab = Lab::new().await;
    let mut plan = plan();
    plan.scopes = vec!["198.51.100.0/24".parse().expect("net")];
    let run = lab.run().await;
    let (code, params) = refused(lab.check_with(&run, &plan, None).await);
    let scopes = (code.as_str(), params["scopes"].as_str());
    assert_eq!(scopes, (codes::TAKEOVER_SCOPE_LEFT, SCOPE));
}

#[tokio::test]
async fn an_ipv6_scope_is_refused() {
    let lab = Lab::new().await;
    let run = lab.run().await;
    let result = lab
        .check_on(&lab.service, &run, &plan(), "2001:db8::/64", None)
        .await;
    let (code, params) = refused(result);
    assert_eq!(
        (code.as_str(), params["item"].as_str()),
        (codes::TAKEOVER_DIFF, "family")
    );
}

#[tokio::test]
async fn a_relayed_scope_needs_a_packet_from_its_relay_within_ten_minutes() {
    let lab = Lab::new().await;
    // A relay that may name every link names no scope in particular.
    let any = TrustedRelay::any_link("203.0.113.1/32".parse().expect("relay"));
    lab.relays(vec![any]).await;
    lab.check().await.expect("not relayed");

    let relay = TrustedRelay {
        relay: "198.51.100.1/32".parse().expect("relay"),
        links: vec!["192.0.2.1/32".parse().expect("link")],
    };
    lab.relays(vec![relay]).await;
    let run = lab.run().await;
    let (code, params) = refused(lab.check_with(&run, &plan(), None).await);
    let relays = (code.as_str(), params["relays"].as_str());
    assert_eq!(relays, (codes::TAKEOVER_RELAY, "198.51.100.1/32"));
    // A packet 601 s ago is too old; one 600 s ago passes.
    let ago = |secs| lab.env.now().checked_sub(Duration::from_secs(secs));
    let old = lab.check_with(&run, &plan(), ago(601)).await;
    assert_eq!(refused(old).0, codes::TAKEOVER_RELAY);
    let seen = lab.check_with(&run, &plan(), ago(600)).await;
    assert_eq!(seen.expect("relayed recently").scope, lab.scope);
}

#[test]
fn the_bindings_hash_only_when_present_and_change_the_lease_side_alone() {
    use tenko_migrate::mirror::service::content_hashes;
    // The fixture has no bindings: an older exporter's push keeps the hash it had.
    let plain = body::decode(FIXTURE.as_bytes(), false).expect("the fixture");
    let (configuration, leases) = content_hashes(&plain).expect("hashes");
    let mut read = plain;
    read.dhcp.bindings = Some(Vec::new());
    let (with_configuration, with_leases) = content_hashes(&read).expect("hashes");
    assert_eq!(
        with_configuration, configuration,
        "never the configuration side"
    );
    assert_ne!(with_leases, leases);
}

#[tokio::test]
async fn the_push_holds_the_ir_fields_in_memory_and_stores_none() {
    let lab = Lab::new().await;
    let Principal::Token { id: token, .. } = lab.pusher.principal else {
        unreachable!("the pusher is a token");
    };
    let newest = lab.service.newest(lab.mirror, token).expect("held");
    assert_eq!(newest.bindings.as_ref().map(Vec::len), Some(1));
    let stored = lab.service.snapshot(lab.mirror).await.expect("row");
    assert_eq!(stored.envelope.dhcp.bindings, None);
}

/// F208: nobody names the DNS account; a push says none and is checked like any other. A
/// body that still sends `dhcp.dns_user` decodes as if it did not: the DHCP part of the IR
/// ignores a field it does not know.
#[tokio::test]
async fn a_push_without_a_dns_credential_is_checked() {
    let lab = Lab::new().await;
    lab.check().await.expect("ready");
    let mut json: serde_json::Value = serde_json::from_str(FIXTURE).expect("json");
    json["dhcp"]["dns_user"] = "svc-dns@CORP.EXAMPLE.TEST".into();
    let sent = body::decode(json.to_string().as_bytes(), false).expect("accepted");
    assert_eq!(
        sent,
        body::decode(FIXTURE.as_bytes(), false).expect("the fixture")
    );
}

/// F208: the writers are the computer accounts of the scope's own servers, not of every
/// server of the plan.
#[tokio::test]
async fn writers_are_the_scopes_own_servers_only() {
    let lab = Lab::new().await;
    let mut plan = plan();
    let mut third = plan.dhcp_servers[1].clone();
    third.name = "dhcp3.corp.example.test".parse().expect("fqdn");
    plan.dhcp_servers.push(third);
    let run = lab.run().await;
    let checked = lab.check_with(&run, &plan, None).await.expect("ready");
    let expected = [writer("DHCP1$@CORP.EXAMPLE.TEST")];
    assert_eq!(checked.writers.into_iter().collect::<Vec<_>>(), expected);
}

/// Another plan server's mirror in the window is no writer of the scope until it is the
/// scope's partner.
#[tokio::test]
async fn a_window_mirror_writes_for_the_scope_only_as_its_partner() {
    let lab = Lab::new().await;
    let other = lab.second_mirror("dhcp2").await;
    let mut run = lab.run().await;
    lab.bind(&mut run, other, "dhcp2.corp.example.test").await;
    let checked = lab.check_with(&run, &plan(), None).await.expect("ready");
    let own = writer("DHCP1$@CORP.EXAMPLE.TEST");
    assert_eq!(
        checked.writers.into_iter().collect::<Vec<_>>(),
        std::slice::from_ref(&own)
    );

    let pair = MirrorPatch {
        partner: Some(Some(other)),
        ..MirrorPatch::default()
    };
    lab.service
        .update(&lab.admin, lab.mirror, pair)
        .await
        .expect("paired");
    let checked = lab.check_with(&run, &plan(), None).await.expect("ready");
    let expected = [own, writer("DHCP2$@CORP.EXAMPLE.TEST")];
    assert_eq!(checked.writers.into_iter().collect::<Vec<_>>(), expected);
}

/// Step 1's check as the job runs it reads the run and its plan from the store and returns
/// what `check` returns; a run without its plan is a parameter error.
#[tokio::test]
async fn the_jobs_check_reads_the_run_and_its_plan() {
    use tenko_core::migrate::tables::{RUN_PLANS, RUNS};
    let lab = Lab::new().await;
    let params = Params {
        run: lab.run,
        mirror: lab.mirror,
        scope: SCOPE.parse().expect("net"),
        starts: BTreeMap::new(),
    };
    let store: Arc<dyn Store> = lab.env.store.clone();
    let job = check_with(
        Arc::clone(&lab.service),
        Arc::clone(&store),
        Arc::new(|_, _| None),
        3_600,
        NodeId(1),
    );
    let error = job(params.clone()).await.expect_err("no run");
    assert!(
        matches!(error, tenko_jobs::StepError::InvalidParams(_)),
        "{error:?}"
    );
    let run = lab.run().await;
    let mut batch = WriteBatch::for_request(&lab.admin);
    batch.put_typed(&RUNS, &run.id, &run).expect("run");
    batch.put_typed(&RUN_PLANS, &run.id, &plan()).expect("plan");
    store.propose(batch).await.expect("written");
    assert_eq!(
        job(params).await.expect("ready"),
        lab.check().await.expect("ready")
    );
}

impl Lab {
    /// A host of `mode` stamped by `by`, its `eth0` of the MAC address `00:00:5e:00:53:<k>`
    /// (an earlier build's row of a run), or with `typed` of the client identifier of that
    /// type octet and that MAC address, at `192.0.2.<last>` in the scope's prefix.
    async fn host_at(
        &self,
        by: Principal,
        mode: AssignmentMode,
        (k, typed): (u8, Option<u8>),
        last: u8,
    ) -> InterfaceId {
        let view = self.view().await;
        let default = "default".to_owned();
        let (tenant, _) = (view.get_typed(&TENANT_NAMES, &default).expect("read")).expect("tenant");
        let (prefix, _) = (view.get_typed(&PREFIXES, &self.scope).expect("read")).expect("prefix");
        let meta = || Meta::new(Stamp::new(self.env.now(), by.clone()));
        let host = Host {
            id: HostId::generate(),
            tenant,
            name: HostName::new(&format!("h{k}")).expect("a name"),
            mode,
            lock: false,
            site: None,
            decommissioned: None,
            meta: meta(),
        };
        let mac = MacAddr::new([0, 0, 0x5e, 0, 0x53, k]);
        let interface = Interface {
            id: InterfaceId::generate(),
            host: host.id,
            name: "eth0".to_owned(),
            mac: typed.is_none().then_some(mac),
            duid: None,
            client_id: typed.map(|t| HexBytes([&[t][..], &mac.octets()[..]].concat())),
            windows_key: None,
            meta: meta(),
        };
        let address = Address {
            id: AddressId::generate(),
            vrf: prefix.vrf,
            ip: [192, 0, 2, last].into(),
            prefix: prefix.id,
            status: Status::Active,
            interface: Some(interface.id),
            dns_name: None,
            meta: meta(),
        };
        self.write(|batch| {
            let (h, i, a) = (host.id, interface.id, address.id);
            batch.put_typed(&HOSTS, &h, &host).expect("host");
            let name = (tenant, host.name.clone());
            batch.put_typed(&HOST_NAMES, &name, &h).expect("index");
            batch.put_typed(&INTERFACES, &i, &interface).expect("eth0");
            batch
                .put_typed(&HOST_INTERFACES, &(h, i), &())
                .expect("index");
            if typed.is_none() {
                batch
                    .put_typed(&INTERFACE_MACS, &(mac, i), &())
                    .expect("index");
            }
            batch.put_typed(&ADDRESSES, &a, &address).expect("address");
            let at = (address.vrf, address.ip);
            batch.put_typed(&ADDRESS_IPS, &at, &a).expect("index");
            batch
                .put_typed(&INTERFACE_ADDRESSES, &(i, a), &())
                .expect("index");
        })
        .await;
        interface.id
    }

    /// The diff's (item, action) of the reservation and option rows.
    async fn rows(&self) -> Vec<(String, DiffAction)> {
        let diff = self
            .service
            .diff(self.mirror, SCOPE.parse().expect("net"))
            .await;
        (diff.expect("diff").rows.into_iter())
            .filter(|row| matches!(row.kind, DiffKind::Reservation | DiffKind::Option))
            .map(|row| (row.item, row.action))
            .collect()
    }
}

/// A push of the scope with a reservation of `00:00:5e:00:53:<k>` at each `192.0.2.<last>`.
fn reserving(reserved: &[(u8, u8)]) -> impl FnOnce(&mut MirrorSnapshot) {
    let reservations = (reserved.iter())
        .map(|&(last, k)| IrReservation {
            ip: [192, 0, 2, last].into(),
            client: IrClientId {
                mac: Some(MacAddr::new([0, 0, 0x5e, 0, 0x53, k])),
                client_id: None,
            },
            name: None,
            source_name: None,
            description: None,
            bootp: false,
            options: Vec::new(),
            origin: SourceLocation::default(),
        })
        .collect();
    |snapshot| snapshot.dhcp.scopes[0].reservations = reservations
}

/// D2: step 1 refuses while a reservation row is to create or update (the prepare has not
/// written it, and Windows' silence would leave the client without its address) or is a
/// decision, naming the addresses; a reservation to remove does not block, an option to
/// create does.
#[tokio::test]
async fn takeover_refuses_an_unwritten_reservation_row() {
    let refused_at = |result| {
        let (code, params) = refused(result);
        (code, params["item"].clone())
    };
    let diff = |item: &str| (codes::TAKEOVER_DIFF.to_owned(), item.to_owned());
    let lab = Lab::new().await;
    lab.push(2, reserving(&[(10, 1), (11, 2)])).await;
    assert!(
        lab.rows()
            .await
            .iter()
            .all(|(_, action)| *action == DiffAction::Create)
    );
    assert_eq!(refused_at(lab.check().await), diff("192.0.2.10,192.0.2.11"));

    let lab = Lab::new().await;
    lab.host_at(
        lab.admin.principal.clone(),
        AssignmentMode::Static,
        (1, None),
        10,
    )
    .await;
    lab.push(2, reserving(&[(10, 1)])).await;
    assert_eq!(
        lab.rows().await,
        [("192.0.2.10".to_owned(), DiffAction::Decide)]
    );
    assert_eq!(refused_at(lab.check().await), diff("192.0.2.10"));

    // The run's row of an earlier build, keyed by its MAC address, to convert.
    let lab = Lab::new().await;
    let view = lab.view().await;
    let (mut mirror, _) = (view.get_typed(&MIRRORS, &lab.mirror).expect("read")).expect("row");
    mirror.created = Stamp::new(lab.env.now(), lab.principal());
    lab.write(|batch| {
        batch
            .put_typed(&MIRRORS, &mirror.id, &mirror)
            .expect("mirror");
    })
    .await;
    lab.host_at(lab.principal(), AssignmentMode::Reserved, (1, None), 10)
        .await;
    lab.push(2, reserving(&[(10, 1)])).await;
    assert_eq!(
        lab.rows().await,
        [("192.0.2.10".to_owned(), DiffAction::Update)]
    );
    assert_eq!(refused_at(lab.check().await), diff("192.0.2.10"));

    let lab = Lab::new().await;
    lab.host_at(
        lab.admin.principal.clone(),
        AssignmentMode::Reserved,
        (0x40, None),
        40,
    )
    .await;
    assert_eq!(
        lab.rows().await,
        [("192.0.2.40".to_owned(), DiffAction::Remove)]
    );
    lab.check().await.expect("ready");
    lab.push(2, |snapshot| {
        snapshot.dhcp.scopes[0]
            .options
            .push(option(6, &["192.0.2.53"]));
    })
    .await;
    let rows = lab.rows().await;
    assert!(
        rows.contains(&("scope:6".to_owned(), DiffAction::Create)),
        "{rows:?}"
    );
    assert_eq!(refused_at(lab.check().await), diff("scope:6"));
}

/// The refusal of unwritten reservations says how a person writes them (never to change
/// Windows, and never to prepare again, which a run with a window does not), and names the
/// count and at most the first 20 addresses.
#[tokio::test]
async fn an_unwritten_reservation_refusal_is_bounded_and_says_what_to_do() {
    let lab = Lab::new().await;
    lab.push(2, reserving(&[(10, 1), (9, 2)])).await;
    let error = lab.check().await.expect_err("refused");
    assert_eq!(error.params["item"], "192.0.2.9,192.0.2.10", "by address");

    let lab = Lab::new().await;
    let twenty: Vec<(u8, u8)> = (10..30).map(|last| (last, last)).collect();
    lab.push(2, reserving(&twenty)).await;
    let error = lab.check().await.expect_err("refused");
    assert_eq!(error.params["count"], "20");
    let all: Vec<String> = (10..30).map(|last| format!("192.0.2.{last}")).collect();
    assert_eq!(error.params["item"], all.join(","));

    let lab = Lab::new().await;
    let reserved: Vec<(u8, u8)> = (10..=31).map(|last| (last, last)).collect();
    lab.push(2, reserving(&reserved)).await;
    let error = lab.check().await.expect_err("refused");
    let first: Vec<String> = (10..30).map(|last| format!("192.0.2.{last}")).collect();
    assert_eq!(error.code, codes::TAKEOVER_DIFF);
    assert_eq!(error.params["count"], "22");
    assert_eq!(error.params["item"], first.join(","));
    let detail = &error.detail;
    let act = "make a host with the client's MAC address, which the row in the scope's diff holds";
    assert!(detail.contains(act), "{detail}");
    assert!(detail.contains("192.0.2.29"), "the twentieth: {detail}");
    assert!(!detail.contains("192.0.2.30"), "no more: {detail}");
    assert!(!detail.contains("prepare the scope again"), "{detail}");
    assert!(detail.ends_with(rows::BY_HAND), "{detail}");
}

/// A person's reserved row of a six-octet key by client identifier blocks step 1 until the
/// person keys the interface by that MAC address; then the row is kept and step 1 passes.
#[tokio::test]
async fn a_persons_client_id_row_of_a_mac_key_blocks_step_1_until_keyed_by_mac() {
    let lab = Lab::new().await;
    let person = lab.admin.principal.clone();
    let eth0 = (lab.host_at(person, AssignmentMode::Reserved, (1, Some(1)), 10)).await;
    lab.push(2, reserving(&[(10, 1)])).await;
    let (code, params) = refused(lab.check().await);
    assert_eq!(
        (code.as_str(), params["item"].as_str()),
        (codes::TAKEOVER_DIFF, "192.0.2.10")
    );
    let view = lab.view().await;
    let (mut interface, _) = (view.get_typed(&INTERFACES, &eth0).expect("read")).expect("eth0");
    let mac = MacAddr::new([0, 0, 0x5e, 0, 0x53, 1]);
    (interface.mac, interface.client_id) = (Some(mac), None);
    lab.write(|batch| {
        batch
            .put_typed(&INTERFACES, &eth0, &interface)
            .expect("eth0");
        batch
            .put_typed(&INTERFACE_MACS, &(mac, eth0), &())
            .expect("index");
    })
    .await;
    assert_eq!(lab.rows().await, Vec::<(String, DiffAction)>::new());
    lab.check().await.expect("ready");
}

/// Step 1 refuses the run's row of an earlier build of `client_id` S that a person changed
/// (here its host): it is neither converted nor kept, since no client presents S itself.
#[tokio::test]
async fn step_1_refuses_an_older_raw_row_a_person_changed() {
    let lab = Lab::new().await;
    let view = lab.view().await;
    let (mut mirror, _) = (view.get_typed(&MIRRORS, &lab.mirror).expect("read")).expect("row");
    mirror.created = Stamp::new(lab.env.now(), lab.principal());
    let eth0 = (lab.host_at(lab.principal(), AssignmentMode::Reserved, (1, Some(1)), 10)).await;
    let view = lab.view().await;
    let (interface, _) = (view.get_typed(&INTERFACES, &eth0).expect("read")).expect("eth0");
    let (mut host, _) = (view.get_typed(&HOSTS, &interface.host).expect("read")).expect("host");
    host.meta.updated = Stamp::new(lab.env.now(), lab.admin.principal.clone());
    lab.write(|batch| {
        batch
            .put_typed(&MIRRORS, &mirror.id, &mirror)
            .expect("mirror");
        batch.put_typed(&HOSTS, &host.id, &host).expect("host");
    })
    .await;
    lab.push(2, |snapshot| {
        reserving(&[(10, 1)])(snapshot);
        let client = &mut snapshot.dhcp.scopes[0].reservations[0].client;
        (client.mac, client.client_id) = (
            None,
            Some(HexBytes(interface.client_id.clone().expect("raw").0)),
        );
    })
    .await;
    assert_eq!(
        lab.rows().await,
        [("192.0.2.10".to_owned(), DiffAction::Decide)]
    );
    let (code, _) = refused(lab.check().await);
    assert_eq!(code, codes::TAKEOVER_DIFF);
}

#[path = "takeover_check/answer_set.rs"]
mod answer_set;

#[path = "takeover_check/rows.rs"]
mod rows;

#[path = "takeover_check/zones.rs"]
mod zones;

// ---------------------------------------------------------------------------------------
// The rows under which Tenko would answer or name a client otherwise than Windows did.

/// A plain option of the source, its values in the exporter's text.
fn option(code: u16, values: &[&str]) -> IrOption {
    IrOption {
        code,
        vendor_class: None,
        user_class: None,
        values: values.iter().map(|value| (*value).to_owned()).collect(),
        origin: SourceLocation::default(),
    }
}

/// `(code, k)` on Windows and in Tenko: an address option of the one address `192.0.2.<k>`.
type Given = &'static [(u8, u8)];

fn windows(given: Given) -> Vec<IrOption> {
    (given.iter())
        .map(|(code, k)| option((*code).into(), &[&format!("192.0.2.{k}")]))
        .collect()
}

fn tenko(given: Given) -> Vec<OptionValue> {
    (given.iter())
        .map(|(code, k)| OptionValue::v4(*code, vec![192, 0, 2, *k]))
        .collect()
}

fn mac_pattern(k: u8) -> MacPattern {
    MacPattern::exact([0, 0, 0x5e, 0, 0x53, k])
}

/// The code of a refusal and its `item`; none when the scope is ready.
fn verdict(result: Result<Checked, CodedError>) -> Option<(String, String)> {
    let error = result.err()?;
    Some((
        error.code.to_string(),
        error.params.get("item").cloned().unwrap_or_default(),
    ))
}

fn differs(item: &str) -> (String, String) {
    (codes::TAKEOVER_DIFF.to_owned(), item.to_owned())
}

impl Lab {
    /// Tenko's option set of `owner`.
    async fn set(&self, owner: OptionOwner, values: Vec<OptionValue>) {
        let set = OptionSet {
            owner,
            values,
            updated: Stamp::new(self.env.now(), self.admin.principal.clone()),
        };
        self.write(|batch| {
            batch.put_typed(&OPTION_SETS, &owner, &set).expect("set");
        })
        .await;
    }

    async fn filter(&self, kind: FilterKind, k: u8) {
        let stamp = Stamp::new(self.env.now(), self.admin.principal.clone());
        let filter = Filter {
            id: FilterId::generate(),
            mac: mac_pattern(k),
            kind,
            note: None,
            created: stamp.clone(),
            updated: stamp,
        };
        self.write(|batch| {
            batch
                .put_typed(&FILTERS, &filter.id, &filter)
                .expect("filter");
        })
        .await;
    }

    async fn profile(&self, profile: Profile) {
        let view = self.view().await;
        let settings = view.get_typed(&tenko_auth::model::SETTINGS, &());
        let (mut settings, _) = settings.expect("read").expect("settings");
        settings.profile = profile;
        self.write(|batch| {
            batch
                .put_typed(&tenko_auth::model::SETTINGS, &(), &settings)
                .expect("settings");
        })
        .await;
    }

    /// The zone at `apex` changed by `change`.
    async fn change_zone(&self, apex: &str, change: impl FnOnce(&mut Zone)) {
        let (_, mut zone, _) = self.zone_named(apex).await;
        change(&mut zone);
        self.put_zone(zone).await;
    }
}

/// Step 1 compares what a client gets of each code, the most specific level winning on both
/// sides: a code Tenko lacks, gives with another value or gives alone is refused by the names
/// of its rows, and rows that cancel out are not.
#[tokio::test]
async fn an_option_tenko_would_give_otherwise_is_refused_by_its_rows() {
    // The options of Windows' server and scope, and of Tenko's; the rows refused.
    let cases: [(&str, [Given; 4], Option<&str>); 10] = [
        ("equal", [&[(6, 5)], &[(3, 1)], &[(6, 5)], &[(3, 1)]], None),
        ("no gateway", [&[], &[(3, 1)], &[], &[]], Some("scope:3")),
        (
            "another gateway",
            [&[], &[(3, 1)], &[], &[(3, 2)]],
            Some("scope:3"),
        ),
        (
            "the server's DNS server",
            [&[(6, 5)], &[], &[], &[]],
            Some("server:6"),
        ),
        (
            "the server's value, set on Tenko's scope",
            [&[(6, 5)], &[], &[], &[(6, 5)]],
            None,
        ),
        (
            "another value on Tenko's scope",
            [&[(6, 5)], &[], &[], &[(6, 7)]],
            Some("server:6,scope:6"),
        ),
        (
            "a server's value both scopes replace",
            [&[(6, 5)], &[(6, 8)], &[], &[(6, 8)]],
            None,
        ),
        (
            "the scope's value, set on Tenko's server",
            [&[], &[(6, 8)], &[(6, 8)], &[]],
            None,
        ),
        (
            "an option of Tenko's scope alone",
            [&[], &[], &[], &[(42, 9)]],
            Some("scope:42"),
        ),
        // Tenko's own server options stay (plan section 2.5): no row.
        (
            "an option of Tenko's server alone",
            [&[], &[], &[(42, 9)], &[]],
            None,
        ),
    ];
    for (case, [server, scope, ours, ours_scope], refused) in cases {
        let lab = Lab::new().await;
        lab.push(2, |snapshot| {
            snapshot.dhcp.server_options = windows(server);
            snapshot.dhcp.scopes[0].options = windows(scope);
        })
        .await;
        lab.set(OptionOwner::Server, tenko(ours)).await;
        lab.set(OptionOwner::Scope(lab.scope), tenko(ours_scope))
            .await;
        assert_eq!(verdict(lab.check().await), refused.map(differs), "{case}");
    }

    // A client of the scope gets its shared network's options too. The network itself passes,
    // since the source has a superscope.
    let lab = Lab::new().await;
    lab.push(2, |snapshot| {
        snapshot.dhcp.scopes[0].options = windows(&[(6, 5)]);
        let superscope = rows::loss(losses::SUPERSCOPE, "superscope:Campus");
        snapshot.losses.entries.push(superscope);
    })
    .await;
    lab.acknowledge(lab.mirror).await;
    let network = SharedNetworkId::generate();
    lab.put_scope(|scope| scope.shared_network = Some(network))
        .await;
    assert_eq!(verdict(lab.check().await), Some(differs("scope:6")));
    lab.set(OptionOwner::SharedNetwork(network), tenko(&[(6, 5)]))
        .await;
    assert_eq!(verdict(lab.check().await), None);
}

/// A reservation's option is compared for its own client, and setting it on the interface
/// that holds the reservation is the way past the refusal.
#[tokio::test]
async fn a_reservations_option_is_compared_for_its_own_client() {
    let lab = Lab::new().await;
    let person = lab.admin.principal.clone();
    let eth0 = (lab.host_at(person, AssignmentMode::Reserved, (1, None), 10)).await;
    lab.push(2, |snapshot| {
        reserving(&[(10, 1)])(snapshot);
        snapshot.dhcp.scopes[0].options = windows(&[(3, 1)]);
        snapshot.dhcp.scopes[0].reservations[0].options = windows(&[(3, 254)]);
    })
    .await;
    lab.set(OptionOwner::Scope(lab.scope), tenko(&[(3, 1)]))
        .await;
    assert_eq!(verdict(lab.check().await), Some(differs("192.0.2.10:3")));
    let host = OptionOwner::Host(eth0);
    lab.set(host, tenko(&[(3, 254)])).await;
    assert_eq!(verdict(lab.check().await), None);
    // One that Tenko alone gives that client.
    lab.set(host, tenko(&[(3, 254), (42, 9)])).await;
    assert_eq!(verdict(lab.check().await), Some(differs("192.0.2.10:42")));
}

/// The text of `octets` as Windows writes bytes: one element per octet, `0x05`.
pub(crate) fn bytes(octets: &[u8]) -> Vec<String> {
    octets
        .iter()
        .map(|octet| format!("0x{octet:02X}"))
        .collect()
}

/// The scope of a lab whose push gives option `code` as `values`, defined there as bytes when
/// it is 150: a definition of the operator's own, of an address in Tenko's catalog.
async fn giving(code: u8, values: &[&str]) -> Lab {
    let lab = Lab::new().await;
    lab.push(2, |snapshot| {
        snapshot.dhcp.scopes[0].options = vec![option(code.into(), values)];
        snapshot.dhcp.option_defs.push(IrOptionDef {
            code: 150,
            name: "tftp".to_owned(),
            kind: OptionKind::U8,
            array: true,
            vendor_class: None,
            description: None,
            origin: SourceLocation::default(),
        });
    })
    .await;
    lab
}

/// A value whose text on Windows is octets is compared octet by octet: refused while Tenko
/// lacks the code or holds another value, and without a row once it holds the same.
#[tokio::test]
async fn an_option_windows_writes_as_octets_is_compared_with_tenkos() {
    let routes = [0, 198, 51, 100, 1, 24, 192, 0, 2, 198, 51, 100, 1];
    for (code, right, wrong) in [
        (19, &[1][..], &[0][..]),
        (23, &[64], &[128]),
        (43, &[1, 0xab, 0], &[1, 0xab]),
        (46, &[8], &[4]),
        (249, &routes, &routes[5..]),
        (150, &[192, 0, 2, 7], &[192, 0, 2, 8]),
    ] {
        let text = bytes(right);
        let text: Vec<&str> = text.iter().map(String::as_str).collect();
        let lab = giving(code, &text).await;
        let item = format!("scope:{code}");
        let scope = OptionOwner::Scope(lab.scope);
        assert_eq!(verdict(lab.check().await), Some(differs(&item)), "missing");
        lab.set(scope, vec![OptionValue::v4(code, wrong.to_vec())])
            .await;
        assert_eq!(verdict(lab.check().await), Some(differs(&item)), "{code}");
        lab.set(scope, vec![OptionValue::v4(code, right.to_vec())])
            .await;
        assert_eq!(lab.rows().await, Vec::<(String, DiffAction)>::new());
        assert_eq!(verdict(lab.check().await), None, "{code}");
    }
}

/// A text that cannot be read never compares equal, so its row stays when Tenko's value is
/// right: Tenko lacking the code is refused, a value a person set is not, or nothing Tenko
/// offers would let the takeover start.
#[tokio::test]
async fn an_option_that_cannot_be_read_is_refused_only_while_tenko_lacks_it() {
    let names = b"\x04corp\x07example\x04test\0";
    let cases: [(u8, &[&str], &[u8]); 5] = [
        // A Word in an option that is a Byte.
        (46, &["8"], &[8]),
        // Windows sends one octet for the letter, Tenko two.
        (66, &["caf\u{e9}"], "caf\u{e9}".as_bytes()),
        // Windows sends one zero octet, which no text of Tenko's is.
        (66, &[""], b"boot"),
        (66, &["a.example.test", "b.example.test"], b"a.example.test"),
        (119, &["corp.example.test"], names),
    ];
    for (code, values, ours) in cases {
        let lab = giving(code, values).await;
        let row = format!("scope:{code}");
        assert_eq!(verdict(lab.check().await), Some(differs(&row)));
        let set = vec![OptionValue::v4(code, ours.to_vec())];
        lab.set(OptionOwner::Scope(lab.scope), set).await;
        assert_eq!(lab.rows().await, [(row, DiffAction::Update)]);
        assert_eq!(verdict(lab.check().await), None, "{values:?}");
    }
}

/// The MAC filters that change who is served are refused: a scope restricted on one side
/// alone, an entry to deny, and an entry to allow of a restricted scope. An allow entry
/// decides nothing for a scope that is not restricted.
#[tokio::test]
async fn a_filter_row_that_changes_who_is_served_is_refused() {
    let filter = |kind, k| IrFilter {
        mac: mac_pattern(k),
        kind,
        description: None,
        origin: SourceLocation::default(),
    };
    let lab = Lab::new().await;
    lab.push(2, |snapshot| {
        snapshot.dhcp.scopes[0].restricted = true;
        snapshot.dhcp.filters.push(filter(FilterKind::Allow, 0x20));
    })
    .await;
    let entry = "allow 00:00:5e:00:53:20";
    assert_eq!(
        verdict(lab.check().await),
        Some(differs(&format!("restricted,{entry}")))
    );
    lab.put_scope(|scope| scope.restricted = true).await;
    assert_eq!(verdict(lab.check().await), Some(differs(entry)));
    lab.filter(FilterKind::Allow, 0x20).await;
    assert_eq!(verdict(lab.check().await), None);

    let lab = Lab::new().await;
    lab.push(2, |snapshot| {
        let filters = &mut snapshot.dhcp.filters;
        filters.push(filter(FilterKind::Allow, 0x20));
        filters.push(filter(FilterKind::Deny, 0x21));
    })
    .await;
    assert_eq!(
        verdict(lab.check().await),
        Some(differs("deny 00:00:5e:00:53:21"))
    );
    lab.filter(FilterKind::Deny, 0x21).await;
    assert_eq!(verdict(lab.check().await), None);
    // Tenko's scope serves fewer clients than Windows did.
    lab.put_scope(|scope| scope.restricted = true).await;
    assert_eq!(verdict(lab.check().await), Some(differs("restricted")));
}

/// A difference between the partners is a row to decide, and step 1 refuses it by its name.
#[tokio::test]
async fn a_row_of_the_partner_is_refused() {
    let lab = Lab::new().await;
    let (partner, pusher) = lab.create("dhcp2").await;
    lab.push_as(partner, &pusher, 1, |snapshot| {
        snapshot.dhcp.scopes[0].options = windows(&[(6, 6)]);
    })
    .await;
    let pair = MirrorPatch {
        partner: Some(Some(partner)),
        ..MirrorPatch::default()
    };
    let paired = lab.service.update(&lab.admin, lab.mirror, pair).await;
    paired.expect("paired");
    let mut run = lab.run().await;
    lab.bind(&mut run, partner, "dhcp2.corp.example.test").await;
    assert_eq!(
        verdict(lab.check_with(&run, &plan(), None).await),
        Some(differs("scope:6"))
    );
}

/// Windows writes the names of the scope's clients, and Tenko would write none, no PTR or
/// not every client's: refused as `ddns`. Names Tenko alone would write are no loss.
#[tokio::test]
async fn dns_updates_of_windows_that_tenko_would_not_make_are_refused() {
    let lab = Lab::new().await;
    let off: [fn(&mut DdnsPolicy); 3] = [
        |ddns| ddns.enabled = false,
        |ddns| ddns.reverse = false,
        |ddns| ddns.legacy_clients = false,
    ];
    for off in off {
        lab.put_scope(|scope| off(&mut scope.ddns)).await;
        assert_eq!(verdict(lab.check().await), Some(differs("ddns")));
    }
    lab.put_scope(|_| {}).await;
    assert_eq!(verdict(lab.check().await), None);

    let lab = Lab::new().await;
    lab.push(2, |snapshot| {
        let ddns = snapshot.dhcp.scopes[0].ddns.as_mut();
        ddns.expect("the fixture's").enabled = false;
    })
    .await;
    assert_eq!(verdict(lab.check().await), None);
}

/// A network Tenko has no scope of is refused as that, not as a scope that differs.
#[tokio::test]
async fn a_scope_tenko_lacks_is_refused_as_missing() {
    let lab = Lab::new().await;
    lab.write(|batch| {
        batch.delete_typed(&SCOPES, &lab.scope);
    })
    .await;
    let refused = verdict(lab.check().await).expect("refused");
    assert_eq!(refused.0, "dhcp.scope.not_found");
}

/// Each zone the scope's names go to takes DHCP updates, under the profile when the zone does
/// not say: the forward zone of the scope's domain option or DDNS settings, and the zone that
/// answers its PTRs, which must be a primary zone.
#[tokio::test]
async fn a_zone_the_scopes_names_go_to_must_take_dhcp_updates() {
    let zone = |result: Result<Checked, CodedError>| {
        let error = result.err()?;
        assert_eq!(error.code, codes::TAKEOVER_ZONE, "{}", error.detail);
        Some((error.params["zone"].clone(), error.params["reason"].clone()))
    };
    let refuses = |apex: &str, reason: &str| Some((apex.to_owned(), reason.to_owned()));
    let lab = Lab::new().await;
    lab.push(2, |snapshot| {
        snapshot.dhcp.scopes[0].options = vec![option(15, &[FORWARD])];
    })
    .await;
    let domain = OptionValue::v4(15, FORWARD.as_bytes().to_vec());
    lab.set(OptionOwner::Scope(lab.scope), vec![domain]).await;
    // The option chooses the zone: the scope names none.
    let none = |scope: &mut Scope| scope.ddns.forward_zone = None;
    lab.put_scope(none).await;
    assert_eq!(
        zone(lab.check().await),
        None,
        "Home allows what says nothing"
    );

    let says = |dhcp| move |zone: &mut Zone| zone.update.dhcp = dhcp;
    lab.change_zone(FORWARD, says(Some(false))).await;
    assert_eq!(zone(lab.check().await), refuses(FORWARD, "no_dhcp_updates"));
    lab.change_zone(FORWARD, says(None)).await;
    lab.change_zone(REVERSE, says(Some(false))).await;
    assert_eq!(zone(lab.check().await), refuses(REVERSE, "no_dhcp_updates"));
    lab.change_zone(REVERSE, says(None)).await;

    for profile in [Profile::Standard, Profile::Hardened] {
        lab.profile(profile).await;
        assert_eq!(
            zone(lab.check().await),
            refuses(FORWARD, "no_dhcp_updates"),
            "{profile:?}"
        );
    }
    lab.change_zone(FORWARD, says(Some(true))).await;
    assert_eq!(zone(lab.check().await), refuses(REVERSE, "no_dhcp_updates"));
    lab.change_zone(REVERSE, says(Some(true))).await;
    assert_eq!(zone(lab.check().await), None);

    // The zone the scope's own settings name goes before the domain option's. Windows writes no
    // names now: while it does, another zone than its domain's is a difference (`ddns`).
    lab.push(3, |snapshot| {
        let scope = &mut snapshot.dhcp.scopes[0];
        scope.options = vec![option(15, &[FORWARD])];
        scope.ddns.as_mut().expect("the fixture's").enabled = false;
    })
    .await;
    let other = lab.put_zone(lab.zone("other.example.test", false)).await;
    lab.put_scope(|scope| scope.ddns.forward_zone = Some(other))
        .await;
    assert_eq!(
        zone(lab.check().await),
        refuses("other.example.test", "no_dhcp_updates")
    );
    lab.put_scope(none).await;

    lab.change_zone(REVERSE, |zone| zone.kind = ZoneKind::Secondary)
        .await;
    assert_eq!(zone(lab.check().await), refuses(REVERSE, "not_primary"));

    // No PTR goes to that zone, then no name anywhere: it does not matter.
    let off: [fn(&mut DdnsPolicy); 2] = [|ddns| ddns.reverse = false, |ddns| ddns.enabled = false];
    for (sequence, off) in (4..).zip(off) {
        lab.push(sequence, |snapshot| {
            snapshot.dhcp.scopes[0].options = vec![option(15, &[FORWARD])];
            off(snapshot.dhcp.scopes[0]
                .ddns
                .as_mut()
                .expect("the fixture's"));
        })
        .await;
        lab.put_scope(|scope| {
            none(scope);
            off(&mut scope.ddns);
        })
        .await;
        assert_eq!(zone(lab.check().await), None);
    }
}

/// The refusal names each row, at most twenty, and ends with what the person does next.
#[tokio::test]
async fn the_refusal_of_a_difference_names_its_rows_and_what_to_do() {
    let lab = Lab::new().await;
    lab.push(2, |snapshot| {
        snapshot.dhcp.scopes[0].options = (160..=181).map(|code| option(code, &["a"])).collect();
    })
    .await;
    let error = lab.check().await.expect_err("refused");
    let first: Vec<String> = (160..180).map(|code| format!("scope:{code}")).collect();
    assert_eq!(error.params["item"], first.join(","));
    assert_eq!(error.params["count"], "22");
    assert!(error.detail.contains(&first.join(", ")), "{}", error.detail);
    assert!(error.detail.ends_with(rows::BY_HAND), "{}", error.detail);
}
