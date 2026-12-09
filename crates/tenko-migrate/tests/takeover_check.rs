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
    SessionId, Timestamp, UserId,
    dhcp::{DdnsPolicy, DhcpSettings, Scope, TrustedRelay, tables::SCOPES, tables::SETTINGS},
    dns::{
        DnsName, DnssecMode, DnssecPolicy, SerialPolicy, SoaDefaults, TransferPolicy, UpdatePolicy,
        Zone, ZoneId, ZoneKind, ZoneScope, tables::ZONES,
    },
    ipam::Stamp,
    ir::{
        MirrorSnapshot, SourceKindLabel,
        dhcp::{IrBinding, IrScope},
    },
    migrate::{
        codes,
        plan::TakeoverPlan,
        run::{RunMirror, RunRecord, RunWindow, WindowMirror},
    },
};
use tenko_migrate::{
    mirror::{MirrorService, ScopeDiff, body, service::Decoded},
    takeover::check::{CheckInput, Checked, check},
};
use tenko_store::{ReadConsistency, Store, WriteBatch};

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
        let terms = tenko_auth::service::MirrorTokenTerms {
            expires_in_days: Some(30),
            source_prefixes: Vec::new(),
        };
        let new = tenko_migrate::mirror::service::NewMirror {
            name: "dhcp1".to_owned(),
            kind: SourceKindLabel::new("windows-dhcp").expect("label"),
            interval_secs: None,
            token: terms,
        };
        let (item, _) = service.create(&admin, new).await.expect("created");
        let pusher = RequestCtx::new(Principal::Token {
            id: item.mirror.token,
            owner: item.mirror.account,
        });
        let lab = Self {
            env,
            admin,
            service,
            mirror: item.mirror.id,
            pusher,
            run: DelegationId::generate(),
            scope: PrefixId::generate(),
        };
        lab.push(1, |_| {}).await;
        lab.put_scope(|_| {}).await;
        lab.put_zone(lab.zone("corp.example.test", true)).await;
        lab.put_zone(lab.zone("2.0.192.in-addr.arpa", true)).await;
        lab
    }

    /// A push of the fixture read now, with no binding on and no DNS credential, changed by
    /// `change`.
    async fn push(&self, sequence: u64, change: impl FnOnce(&mut MirrorSnapshot)) {
        let mut snapshot = body::decode(FIXTURE.as_bytes(), false).expect("the fixture");
        snapshot.sequence = sequence;
        snapshot.taken_at = self.env.now();
        snapshot.dhcp.bindings = Some(vec![IrBinding {
            address: "192.0.2.21".parse().expect("ip"),
            bound: false,
        }]);
        snapshot.dhcp.dns_user = Some(String::new());
        change(&mut snapshot);
        let decoded = Decoded::of(snapshot).expect("decoded");
        let push = self.service.push(&self.pusher, self.mirror, decoded, ());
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

    fn diff(&self) -> ScopeDiff {
        ScopeDiff {
            mirror: self.mirror,
            scope: "192.0.2.0/24".parse().expect("net"),
            sequence: 1,
            source_active: true,
            tenko_scope: Some(self.scope),
            tenko_enabled: false,
            partner: None,
            partner_sequence: None,
            rows: Vec::new(),
            losses_open: 0,
        }
    }

    async fn check_with(
        &self,
        run: &RunRecord,
        plan: &TakeoverPlan,
        diff: &ScopeDiff,
        seen: Option<Timestamp>,
    ) -> Result<Checked, CodedError> {
        let view = self
            .env
            .store
            .read(ReadConsistency::Local)
            .await
            .expect("view");
        let relay_seen = move |_: IpNet, _: IpNet| seen;
        let newest = |id, token| self.service.newest(id, token);
        let input = CheckInput {
            run,
            plan,
            diff,
            newest: &newest,
            relay_seen: &relay_seen,
            decline_hold_secs: 3_600,
            node: NodeId(1),
            now: self.env.now(),
        };
        check(view.as_ref(), &input)
    }

    async fn check(&self) -> Result<Checked, CodedError> {
        let run = self.run().await;
        self.check_with(&run, &plan(), &self.diff(), None).await
    }

    fn later(&self, secs: u64) {
        let now = self.env.now();
        self.env
            .clock
            .set(now.checked_add(Duration::from_secs(secs)).expect("time"));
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
    let view = lab
        .env
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("view");
    let zones = tenko_store::ReadViewExt::scan_typed(
        view.as_ref(),
        &ZONES,
        tenko_store::KeyRange::all(),
        10,
        false,
    )
    .expect("zones");
    let revision = |apex: &str| {
        let (id, _, revision) = zones
            .iter()
            .find(|(_, zone, _)| zone.name == name(apex))
            .expect("zone");
        (*id, *revision)
    };
    let (forward, forward_rev) = revision("corp.example.test");
    let reverse = revision("2.0.192.in-addr.arpa");
    assert_eq!(checked.scope, lab.scope);
    assert_eq!(
        checked.forward,
        Some((forward, name("corp.example.test"), forward_rev))
    );
    assert_eq!(checked.reverse.into_iter().collect::<Vec<_>>(), [reverse]);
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
    assert_eq!(checked.writers.into_iter().collect::<Vec<_>>(), expected);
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
    let checked = lab
        .check_with(&run, &plan, &lab.diff(), None)
        .await
        .expect("ready");
    let expected = [
        writer("DHCP1$@CORP.EXAMPLE.TEST"),
        writer("DHCP2$@CORP.EXAMPLE.TEST"),
        writer("svc-dns@CORP.EXAMPLE.TEST"),
    ];
    assert_eq!(checked.writers.into_iter().collect::<Vec<_>>(), expected);
}

#[tokio::test]
async fn an_rfc_2317_block_zone_answers_and_a_signed_one_is_refused() {
    let lab = Lab::new().await;
    let parent = lab.zone("2.0.192.in-addr.arpa", true);
    // Only the block zone of the first 64 addresses: the parent zone goes.
    let view = lab
        .env
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("view");
    let stored = tenko_store::ReadViewExt::scan_typed(
        view.as_ref(),
        &ZONES,
        tenko_store::KeyRange::all(),
        10,
        false,
    )
    .expect("zones");
    let (old, ..) = stored
        .iter()
        .find(|(_, zone, _)| zone.name == parent.name)
        .expect("parent");
    let old = *old;
    lab.write(|batch| {
        batch.delete_typed(&ZONES, &old);
    })
    .await;
    let mut block = lab.zone("0/26.2.0.192.in-addr.arpa", false);
    let id = lab.put_zone(block.clone()).await;
    let checked = lab.check().await.expect("ready");
    assert_eq!(checked.reverse.keys().copied().collect::<Vec<_>>(), [id]);

    block.dnssec = DnssecPolicy {
        mode: DnssecMode::Online,
        ..DnssecPolicy::default()
    };
    lab.put_zone(block).await;
    let (code, params) = refused(lab.check().await);
    assert_eq!(code, codes::TAKEOVER_SIGNED_ZONE);
    assert_eq!(params["zone"], "0/26.2.0.192.in-addr.arpa");
}

#[tokio::test]
async fn the_forward_zone_is_primary_flipped_by_the_run_and_unsigned() {
    let lab = Lab::new().await;
    let view = lab
        .env
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("view");
    let stored = tenko_store::ReadViewExt::scan_typed(
        view.as_ref(),
        &ZONES,
        tenko_store::KeyRange::all(),
        10,
        false,
    )
    .expect("zones");
    let (_, forward, _) = stored
        .into_iter()
        .find(|(_, zone, _)| zone.name == name("corp.example.test"))
        .expect("forward");

    let mut person = forward.clone();
    person.created.by = lab.admin.principal.clone();
    lab.put_zone(person).await;
    let (code, params) = refused(lab.check().await);
    assert_eq!(
        (code.as_str(), params["reason"].as_str()),
        (codes::TAKEOVER_ZONE, "not_flipped")
    );

    let mut secondary = forward.clone();
    secondary.kind = ZoneKind::Secondary;
    lab.put_zone(secondary).await;
    let (code, params) = refused(lab.check().await);
    assert_eq!(
        (code.as_str(), params["reason"].as_str()),
        (codes::TAKEOVER_ZONE, "not_primary")
    );

    let mut signed = forward;
    signed.dnssec.mode = DnssecMode::Imported;
    lab.put_zone(signed).await;
    let (code, params) = refused(lab.check().await);
    assert_eq!(
        (code.as_str(), params["zone"].as_str()),
        (codes::TAKEOVER_SIGNED_ZONE, "corp.example.test")
    );
}

#[tokio::test]
async fn a_scope_switched_on_authoritative_or_with_open_losses_is_refused() {
    let lab = Lab::new().await;
    lab.put_scope(|scope| scope.authoritative = None).await;
    let (code, params) = refused(lab.check().await);
    assert_eq!(
        (code.as_str(), params["item"].as_str()),
        (codes::TAKEOVER_DIFF, "authoritative")
    );
    lab.put_scope(|scope| scope.enabled = true).await;
    assert_eq!(refused(lab.check().await).0, codes::TAKEOVER_SCOPE_ENABLED);

    lab.put_scope(|_| {}).await;
    let run = lab.run().await;
    let mut diff = lab.diff();
    diff.losses_open = 2;
    let result = lab.check_with(&run, &plan(), &diff, None).await;
    assert_eq!(refused(result).0, codes::TAKEOVER_LOSSES);
}

#[tokio::test]
async fn the_window_binds_each_mirror_to_its_configuration() {
    let lab = Lab::new().await;
    let mut run = lab.run().await;
    let bound = run.window.clone();
    run.window = None;
    let result = lab.check_with(&run, &plan(), &lab.diff(), None).await;
    let (code, params) = refused(result);
    assert_eq!(
        (code.as_str(), params["reason"].as_str()),
        (codes::RUN_BINDING, "missing")
    );

    run.window = bound;
    if let Some(window) = &mut run.window {
        window.mirrors[0].hash.0[0] ^= 1;
    }
    let result = lab.check_with(&run, &plan(), &lab.diff(), None).await;
    let (code, params) = refused(result);
    assert_eq!(
        (code.as_str(), params["reason"].as_str()),
        (codes::RUN_BINDING, "hash")
    );
}

#[tokio::test]
async fn a_mirror_without_a_push_on_this_node_is_not_fresh() {
    let lab = Lab::new().await;
    let clock: Arc<dyn Clock> = lab.env.clock.clone();
    let base: Arc<dyn Store> = lab.env.store.clone();
    let other = MirrorService::new(base, Arc::clone(&lab.env.service)).with_clock(clock);
    let run = lab.run().await;
    let view = lab
        .env
        .store
        .read(ReadConsistency::Local)
        .await
        .expect("view");
    let none = |_: IpNet, _: IpNet| None;
    let newest = |id, token| other.newest(id, token);
    let (plan, diff) = (plan(), lab.diff());
    let input = CheckInput {
        run: &run,
        plan: &plan,
        diff: &diff,
        newest: &newest,
        relay_seen: &none,
        decline_hold_secs: 0,
        node: NodeId(1),
        now: lab.env.now(),
    };
    let result = check(view.as_ref(), &input);
    assert_eq!(refused(result).0, codes::TAKEOVER_NOT_FRESH);
}

#[tokio::test]
async fn a_push_read_off_tenko_s_clock_or_without_its_credential_is_refused() {
    let lab = Lab::new().await;
    let at = lab.env.now();
    lab.later(61);
    lab.push(2, |snapshot| snapshot.taken_at = at).await;
    let (code, params) = refused(lab.check().await);
    assert_eq!(
        (code.as_str(), params["mirror"].clone()),
        (codes::TAKEOVER_CLOCK, lab.mirror.to_string())
    );

    lab.later(10);
    lab.push(3, |snapshot| snapshot.dhcp.dns_user = None).await;
    let (code, params) = refused(lab.check().await);
    assert_eq!(
        (code.as_str(), params["mirror"].clone()),
        (codes::TAKEOVER_WRITERS, lab.mirror.to_string())
    );
}

#[tokio::test]
async fn every_active_scope_of_the_window_is_planned_and_one_commit_holds_them() {
    let lab = Lab::new().await;
    let mut plan = plan();
    plan.scopes = vec!["198.51.100.0/24".parse().expect("net")];
    let run = lab.run().await;
    let (code, params) = refused(lab.check_with(&run, &plan, &lab.diff(), None).await);
    assert_eq!(
        (code.as_str(), params["scopes"].as_str()),
        (codes::TAKEOVER_SCOPE_LEFT, "192.0.2.0/24")
    );

    // 257 active scopes: the fixture's and one per address of two documentation ranges.
    lab.later(10);
    lab.push(2, |snapshot| {
        let template = IrScope {
            ranges: Vec::new(),
            exclusions: Vec::new(),
            reservations: Vec::new(),
            options: Vec::new(),
            ..snapshot.dhcp.scopes[0].clone()
        };
        let extra = ["198.51.100", "203.0.113"]
            .into_iter()
            .flat_map(|net| (0..=255).map(move |last| format!("{net}.{last}/32")))
            .take(256)
            .map(|cidr| IrScope {
                cidr: cidr.parse().expect("net"),
                ..template.clone()
            });
        snapshot.dhcp.scopes.extend(extra);
    })
    .await;
    let run = lab.run().await;
    let (code, params) = refused(lab.check_with(&run, &plan, &lab.diff(), None).await);
    assert_eq!(
        (code.as_str(), params["max"].as_str()),
        (codes::TAKEOVER_WINDOW, "256")
    );
}

#[tokio::test]
async fn a_relayed_scope_needs_a_packet_from_its_relay_within_ten_minutes() {
    let lab = Lab::new().await;
    let relay = |links: &[&str]| TrustedRelay {
        relay: "198.51.100.1/32".parse().expect("relay"),
        links: links
            .iter()
            .map(|link| link.parse().expect("link"))
            .collect(),
    };
    // A relay that may name every link names no scope in particular.
    lab.relays(vec![TrustedRelay::any_link(
        "203.0.113.1/32".parse().expect("relay"),
    )])
    .await;
    lab.check().await.expect("not relayed");

    lab.relays(vec![relay(&["192.0.2.1/32"])]).await;
    let run = lab.run().await;
    let (code, params) = refused(lab.check_with(&run, &plan(), &lab.diff(), None).await);
    assert_eq!(
        (code.as_str(), params["relays"].as_str()),
        (codes::TAKEOVER_RELAY, "198.51.100.1/32")
    );
    // A packet 601 s ago is too old; one 600 s ago passes.
    let ago = |secs| lab.env.now().checked_sub(Duration::from_secs(secs));
    let old = lab.check_with(&run, &plan(), &lab.diff(), ago(601)).await;
    assert_eq!(refused(old).0, codes::TAKEOVER_RELAY);
    let seen = lab.check_with(&run, &plan(), &lab.diff(), ago(600)).await;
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
    assert_eq!(
        (
            stored.envelope.dhcp.bindings.clone(),
            stored.envelope.dhcp.dns_user.clone()
        ),
        (None, None)
    );
}

#[tokio::test]
async fn a_scope_wider_than_a_slash_16_is_refused_and_a_slash_16_is_placed() {
    let lab = Lab::new().await;
    let run = lab.run().await;
    let mut diff = lab.diff();
    // The benchmarking range of RFC 2544: no documentation range is this wide.
    diff.scope = "198.18.0.0/15".parse().expect("net");
    let (code, params) = refused(lab.check_with(&run, &plan(), &diff, None).await);
    assert_eq!(
        (code.as_str(), params["item"].as_str()),
        (codes::TAKEOVER_DIFF, "prefix")
    );

    let id = lab.put_zone(lab.zone("18.198.in-addr.arpa", false)).await;
    diff.scope = "198.18.0.0/16".parse().expect("net");
    let started = std::time::Instant::now();
    let checked = lab
        .check_with(&run, &plan(), &diff, None)
        .await
        .expect("placed");
    let took = started.elapsed();
    eprintln!("65,534 PTR placements took {took:?}");
    assert!(took < Duration::from_secs(30), "{took:?}");
    assert_eq!(checked.reverse.keys().copied().collect::<Vec<_>>(), [id]);
}
