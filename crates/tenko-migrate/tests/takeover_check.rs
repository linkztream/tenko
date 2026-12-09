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
    AuthStrength, CodedError, DelegationId, MirrorId, NodeId, PrefixId, Principal, RequestCtx,
    Revision, SessionId, TenantId, Timestamp, UserId, VrfId,
    dhcp::{
        DdnsPolicy, DhcpSettings, OptionOwner, OptionSet, OptionValue, Scope, TrustedRelay,
        tables::{OPTION_SETS, SCOPES, SETTINGS},
    },
    dns::{
        DnsName, DnssecMode, DnssecPolicy, Origin, Rdata, RecordData, RrSet, RrSetKey, Rtype,
        ScopeName, SerialPolicy, SoaDefaults, TransferPolicy, UpdatePolicy, Zone, ZoneId, ZoneKind,
        ZoneScope,
        tables::{RRSETS, ZONES},
    },
    ipam::{AllocPolicy, Meta, Prefix, PrefixRole, Stamp, Status},
    ir::{
        MirrorSnapshot, SourceKindLabel, SourceLocation,
        dhcp::{IrBinding, IrOption},
    },
    migrate::{
        codes,
        plan::TakeoverPlan,
        run::{RunMirror, RunRecord, RunWindow, WindowMirror},
    },
};
use tenko_ipam::tables::{PREFIX_CIDRS, PREFIXES, TENANT_NAMES, VRF_NAMES};
use tenko_migrate::{
    mirror::{DiffAction, MirrorPatch, MirrorService, body, service::Decoded},
    takeover::check::{CheckInput, Checked, check},
};
use tenko_store::{KeyRange, ReadConsistency, ReadViewExt, Store, WriteBatch};

const SCOPE: &str = "192.0.2.0/24";
const FIXTURE: &str = include_str!("../../tenko-core/tests/fixtures/mirror/snapshot.json");

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("a name")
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
    /// A mirror with one push, Tenko's scope switched off, the run's forward zone and the
    /// reverse zone of the scope.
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
        lab.put_scope(|_| {}).await;
        lab.put_zone(lab.zone("corp.example.test", true)).await;
        lab.put_zone(lab.zone("2.0.192.in-addr.arpa", true)).await;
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

    /// Another mirror in the window, of no scope of the check, with its DNS user.
    async fn second_mirror(&self, name: &str, user: Option<&str>) -> MirrorId {
        let (id, pusher) = self.create(name).await;
        self.push_as(id, &pusher, 1, |snapshot| {
            snapshot.dhcp.dns_user = user.map(str::to_owned);
        })
        .await;
        id
    }

    /// Binds `id` in the run and its window at its stored configuration.
    async fn bind(&self, run: &mut RunRecord, id: MirrorId) {
        let hash = self.service.snapshot(id).await.expect("row").hash.clone();
        run.mirrors.push(RunMirror {
            server: "dhcp9.corp.example.test".parse().expect("fqdn"),
            mirror: id,
        });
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

    /// A push of the fixture read now, its scope bare and without losses so that its diff
    /// asks no decision, with no binding on and no DNS credential, changed by `change`.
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
        snapshot.sequence = sequence;
        snapshot.taken_at = self.env.now();
        snapshot.dhcp.bindings = Some(vec![IrBinding {
            address: "192.0.2.21".parse().expect("ip"),
            bound: false,
        }]);
        snapshot.dhcp.dns_user = Some(String::new());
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

    async fn put_scope(&self, change: impl FnOnce(&mut Scope)) {
        let stamp = Stamp::new(self.env.now(), self.principal());
        let mut scope = Scope {
            prefix: self.scope,
            enabled: false,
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
            updated: stamp,
        };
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
    // The plan's two servers in its realm; an empty credential names none.
    let expected = [
        writer("DHCP1$@CORP.EXAMPLE.TEST"),
        writer("DHCP2$@CORP.EXAMPLE.TEST"),
    ];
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
async fn writers_take_the_pushed_credential_and_without_kerberos_the_domain_as_realm() {
    let lab = Lab::new().await;
    lab.push(2, |snapshot| {
        snapshot.dhcp.dns_user = Some("svc-dns@CORP.EXAMPLE.TEST".to_owned());
    })
    .await;
    let mut plan = plan();
    plan.kerberos = None;
    let run = lab.run().await;
    let checked = lab.check_with(&run, &plan, None).await.expect("ready");
    let expected = [
        writer("DHCP1$@CORP.EXAMPLE.TEST"),
        writer("DHCP2$@CORP.EXAMPLE.TEST"),
        writer("svc-dns@CORP.EXAMPLE.TEST"),
    ];
    assert_eq!(checked.writers.into_iter().collect::<Vec<_>>(), expected);
}

/// A compromised server names a controller's computer account, or a principal of another
/// realm, as its DNS user, so that the takeover would treat their names as the source's own.
#[tokio::test]
async fn a_pushed_credential_of_another_computer_or_realm_is_refused() {
    let lab = Lab::new().await;
    // A service principal (`host/<name>`, another computer's alias) is refused at the push
    // already: `mirror_model` and the check's own unit test.
    let users = [
        (2, "DC1$@CORP.EXAMPLE.TEST"),
        (3, "svc-dns@OTHER.EXAMPLE.TEST"),
    ];
    for (sequence, user) in users {
        lab.later(1);
        lab.push(sequence, |snapshot| {
            snapshot.dhcp.dns_user = Some(user.to_owned());
        })
        .await;
        let (code, params) = refused(lab.check().await);
        let expected = (codes::TAKEOVER_WRITERS, lab.mirror.to_string());
        assert_eq!(
            (code.as_str(), params["mirror"].clone()),
            expected,
            "{user}"
        );
    }
    // A plan server's own account, in any case, is a writer already.
    lab.later(1);
    let own = "dhcp2$@CORP.EXAMPLE.TEST";
    lab.push(6, |snapshot| snapshot.dhcp.dns_user = Some(own.to_owned()))
        .await;
    let checked = lab.check().await.expect("a plan server's account");
    assert_eq!(checked.writers.len(), 2);
}

/// A window mirror of another scope names no writer of this one, and its push needs none.
#[tokio::test]
async fn only_the_scopes_own_mirrors_name_its_writers() {
    let lab = Lab::new().await;
    let mut run = lab.run().await;
    let other = lab
        .second_mirror("dhcp2", Some("svc-other@CORP.EXAMPLE.TEST"))
        .await;
    lab.bind(&mut run, other).await;
    let quiet = lab.second_mirror("dhcp3", None).await;
    lab.bind(&mut run, quiet).await;
    let checked = lab.check_with(&run, &plan(), None).await.expect("ready");
    assert!(
        !checked
            .writers
            .contains(&writer("svc-other@CORP.EXAMPLE.TEST"))
    );
}

/// Two plan servers whose names cut to one computer account name neither (it is at most
/// one of them; leaving both out only skips their names).
#[tokio::test]
async fn plan_servers_whose_accounts_collide_are_no_writers() {
    let lab = Lab::new().await;
    let mut plan = plan();
    plan.dhcp_servers[0].name = "dhcp-server-0001.corp.example.test".parse().expect("fqdn");
    plan.dhcp_servers[1].name = "dhcp-server-0002.corp.example.test".parse().expect("fqdn");
    let run = lab.run().await;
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
    let mut block = lab.zone("0/26.2.0.192.in-addr.arpa", false);
    let id = lab.put_zone(block.clone()).await;
    let checked = lab.check().await.expect("ready");
    assert_eq!(checked.reverse.keys().copied().collect::<Vec<_>>(), [id]);

    block.dnssec.mode = DnssecMode::Online;
    lab.put_zone(block).await;
    let (code, params) = refused(lab.check().await);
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
    let partner = lab.second_mirror("dhcp2", Some("")).await;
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
async fn a_push_read_off_tenko_s_clock_or_without_its_credential_is_refused() {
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

    lab.push(4, |snapshot| snapshot.dhcp.dns_user = None).await;
    let (code, params) = refused(lab.check().await);
    let expected = (codes::TAKEOVER_WRITERS, lab.mirror.to_string());
    assert_eq!((code.as_str(), params["mirror"].clone()), expected);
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
fn the_ir_fields_hash_only_when_present_and_change_the_lease_side_alone() {
    use tenko_migrate::mirror::service::content_hashes;
    let plain = body::decode(FIXTURE.as_bytes(), false).expect("the fixture");
    let (configuration, leases) = content_hashes(&plain).expect("hashes");
    let mut read = plain.clone();
    read.dhcp.dns_user = Some(String::new());
    let (with_configuration, with_leases) = content_hashes(&read).expect("hashes");
    assert_eq!(
        with_configuration, configuration,
        "never the configuration side"
    );
    assert_ne!(with_leases, leases);
    read.dhcp.bindings = Some(Vec::new());
    assert_ne!(content_hashes(&read).expect("hashes").1, with_leases);
    // An absent field leaves an older exporter's push with the hash it had.
    let mut older = plain;
    older.dhcp.bindings = None;
    older.dhcp.dns_user = None;
    assert_eq!(content_hashes(&older).expect("hashes").1, leases);
}

#[tokio::test]
async fn the_push_holds_the_ir_fields_in_memory_and_stores_none() {
    let lab = Lab::new().await;
    let Principal::Token { id: token, .. } = lab.pusher.principal else {
        unreachable!("the pusher is a token");
    };
    let newest = lab.service.newest(lab.mirror, token).expect("held");
    assert_eq!(newest.dns_user.as_deref(), Some(""));
    assert_eq!(newest.bindings.as_ref().map(Vec::len), Some(1));
    let stored = lab.service.snapshot(lab.mirror).await.expect("row");
    let fields = (
        &stored.envelope.dhcp.bindings,
        &stored.envelope.dhcp.dns_user,
    );
    assert_eq!(fields, (&None, &None));
}
