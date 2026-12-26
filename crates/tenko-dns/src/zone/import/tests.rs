//! The bounds of a zone file import (the records of a file, the RRsets of a zone, the
//! imports staged at once) and what its writes leave in the store and the journal.

use std::{fmt::Write as _, sync::Arc};

use tenko_core::{
    RequestCtx, SystemComponent,
    cluster::LEADER_EPOCH,
    dns::{
        DnsName, DnssecMode, DnssecPolicy, Rdata, ScopeName, SerialPolicy, SoaDefaults, ZoneKind,
    },
};
use tenko_jobs::{EngineConfig, JobEngine, JobState, RunnerHandle};
use tenko_store::{CoalescerConfig, MemStore, MemStoreConfig, Store};
use tenko_vault::MemVault;

use super::*;
use crate::{
    dnssec::{Signer, SignerConfig, Trigger},
    zone::{
        NewZone, WRITE_RETRIES, ZoneChange, ZoneConfig, ZoneJobs,
        records::{Change, Op},
        tests::{Interloper, Other, change_later, puts_into},
        zonefile::Dialect,
    },
};

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

fn cx() -> RequestCtx {
    RequestCtx::system(SystemComponent::Dns)
}

fn service() -> Arc<ZoneService> {
    let store = Arc::new(MemStore::default());
    let vault = Arc::new(MemVault::with_store(Arc::clone(&store)));
    ZoneService::with_direct_jobs(
        store as Arc<dyn Store>,
        Some(vault as Arc<dyn tenko_vault::Vault>),
        ZoneConfig::default(),
    )
}

async fn zone(service: &ZoneService) -> Zone {
    let apex = "example.test";
    service
        .create(
            &cx(),
            NewZone {
                name: name(apex),
                kind: ZoneKind::Primary,
                tenant: None,
                scopes: Vec::new(),
                serial: SerialPolicy::Counter,
                soa: SoaDefaults::new(
                    name(&format!("ns1.{apex}")),
                    name(&format!("hostmaster.{apex}")),
                ),
                name_servers: vec![name(&format!("ns1.{apex}"))],
                transfer: tenko_core::dns::TransferPolicy::default(),
                update: tenko_core::dns::UpdatePolicy::default(),
                dnssec: tenko_core::dns::DnssecPolicy::default(),
                source: None,
                description: None,
                reverse_of: None,
                catalog: false,
            },
        )
        .await
        .expect("create")
        .zone
}

fn request(zone: &Zone, text: String) -> ImportRequest {
    ImportRequest {
        zone: zone.id,
        scope: ScopeName::DEFAULT,
        text,
        replace: false,
        dialect: Dialect::Rfc1035,
        claim: crate::zone::import::ClaimRequest::default(),
    }
}

/// A few lines of `$GENERATE` cannot become more than a million records: each directive
/// keeps its own bound (65,536), and the file's directives together stop at
/// `MAX_GENERATED`.
#[tokio::test]
async fn generated_records_of_a_file_are_bounded_together() {
    let service = service();
    let zone = zone(&service).await;
    let mut text = String::new();
    for directive in 0..16 {
        let _ = writeln!(text, "$GENERATE 0-65535 h$-{directive} A 192.0.2.1");
    }
    let error = service
        .preview_import(&cx(), &request(&zone, text))
        .await
        .expect_err("more than a million generated records");
    assert_eq!(
        error.coded().code,
        tenko_core::dns::codes::ZONE_FILE_INVALID
    );
    assert!(error.to_string().contains("1000000"), "{error}");
}

/// After an import a zone holds at most the bound of RRsets over all its scopes; a zone
/// with an SOA and an NS set has two.
#[tokio::test]
async fn an_import_past_the_zone_bound_is_refused() {
    let service = service();
    let zone = zone(&service).await;
    let view = service.view(None).await.expect("view");
    let report = |added| ImportReport {
        added,
        ..ImportReport::default()
    };
    let scope = ScopeName::DEFAULT;
    check_zone_bound(view.as_ref(), &zone, &scope, &report(1), None, 3)
        .await
        .expect("3 RRsets");
    let error = check_zone_bound(view.as_ref(), &zone, &scope, &report(2), None, 3)
        .await
        .expect_err("4 RRsets");
    assert!(error.to_string().contains("4 RRsets"), "{error}");
    // A replacing import keeps only what it says of the scope.
    check_zone_bound(view.as_ref(), &zone, &scope, &report(3), Some(0), 3)
        .await
        .expect("the scope is replaced");
}

/// At most `MAX_STAGED` imports hold their files at once, and one per zone; a further one
/// is refused with 429 before its file is read. An import whose job has ended, or whose
/// job is gone, no longer counts.
#[tokio::test]
async fn imports_beyond_the_staging_bound_are_refused() {
    let service = service();
    let zone = zone(&service).await;
    let other = Zone {
        id: ZoneId::generate(),
        ..zone.clone()
    };
    let stage = |zone: &Zone, job: Option<JobId>| {
        let id = Uuid::now_v7();
        service.staging.put(
            id,
            ImportRun {
                request: request(zone, String::new()),
                chunk: 1,
                attempts: 1,
                journal: service.config.journal,
                max_generate: 1,
                state: None,
                approved: None,
                held: (0, Vec::new()),
            },
        );
        if let Some(job) = job {
            service.staging.set_job(id, job);
        }
    };
    // One staged import of the zone: a second of it is refused.
    stage(&zone, None);
    let error = service
        .start_import(
            &cx(),
            request(
                &zone,
                "www A 192.0.2.1
"
                .to_owned(),
            ),
        )
        .await
        .expect_err("the zone is busy");
    assert_eq!(error.coded().code, IMPORT_BUSY);
    assert_eq!(error.coded().status, 429);
    // Two staged imports in all: any further one is refused.
    stage(&other, None);
    let third = Zone {
        id: ZoneId::generate(),
        ..zone.clone()
    };
    assert_eq!(
        service
            .start_import(&cx(), request(&third, String::new()))
            .await
            .expect_err("two are staged")
            .coded()
            .code,
        IMPORT_BUSY
    );
    // Staged imports whose jobs are gone (canceled, failed, ended) are let go.
    service.staging.take_all();
    stage(&zone, Some(JobId::generate()));
    stage(&other, Some(JobId::generate()));
    assert_eq!(service.staging.len(), 2);
    service
        .check_staging(third.id)
        .await
        .expect("the ended imports no longer count");
    assert_eq!(service.staging.len(), 0);
}

/// A set of the A RRset of `owner` to `address`, through the records API.
fn set_a(owner: &str, address: &str) -> Change {
    Change {
        op: Op::Set,
        scope: ScopeName::DEFAULT,
        name: name(owner),
        rtype: Rtype::A,
        ttl: Some(300),
        records: vec![RecordData::A {
            address: address.parse().expect("address"),
        }],
        take_over: false,
        origin: Origin::Manual,
    }
}

/// Stages an import of `text` as [`ZoneService::start_import`] does, without its job.
fn staged(service: &ZoneService, zone: &Zone, text: &str, replace: bool) -> Uuid {
    let id = Uuid::now_v7();
    service.staging.put(
        id,
        ImportRun {
            request: ImportRequest {
                replace,
                ..request(zone, text.to_owned())
            },
            chunk: service.config.import_chunk,
            attempts: service.config.max_attempts,
            journal: service.config.journal,
            max_generate: service.config.max_generate,
            state: None,
            approved: None,
            held: (0, Vec::new()),
        },
    );
    id
}

/// Runs one step of a staged import outside a job engine: its batches are proposed.
async fn step(
    service: &ZoneService,
    handler: &dyn StepHandler,
    import: Uuid,
    chunk: u32,
    chunks: u32,
) -> StepOutcome {
    let context = StepContext {
        job: JobId::generate(),
        step: u16::try_from(chunk).expect("step"),
        attempt: 1,
        request: cx(),
        store: Arc::clone(&service.store),
        deadline: None,
    };
    let params = to_cbor(&StepParams {
        import,
        chunk,
        chunks,
    })
    .expect("params");
    handler.execute(&params, &context).await.expect("step")
}

/// The records of the default scope, SOA included.
type Records = BTreeSet<(DnsName, Rtype, u32, Rdata)>;

async fn scope_records(service: &ZoneService, zone: &Zone) -> Records {
    let view = service.view(None).await.expect("view");
    let range = rrset_range(zone.id, Some(&ScopeName::DEFAULT), None);
    view.scan_typed(&RRSETS, range, usize::MAX, false)
        .expect("scan")
        .iter()
        .flat_map(|(_, rrset, _)| journal_records(rrset))
        .map(|record| (record.name, record.rtype, record.ttl, record.rdata))
        .collect()
}

async fn scope_serial(service: &ZoneService, zone: &Zone) -> u32 {
    let view = service.view(None).await.expect("view");
    let key = RrSetKey {
        zone: zone.id,
        scope: ScopeName::DEFAULT,
        name: zone.name.clone(),
        rtype: Rtype::SOA,
    };
    let (soa, _) = view.get_typed(&RRSETS, &key).expect("read").expect("soa");
    soa_serial(&soa).expect("serial")
}

/// What a secondary holding `records` at the serial `from` holds after it applied every
/// journal entry since (IXFR, RFC 1995); each entry must start where the one before ended.
async fn replay(service: &ZoneService, zone: &Zone, mut records: Records, from: u32) -> Records {
    let view = service.view(None).await.expect("view");
    let list = journal::list(
        view.as_ref(),
        zone.id,
        &ScopeName::DEFAULT,
        None,
        usize::MAX,
    );
    let mut entries = list.expect("journal");
    entries.reverse();
    let mut at = from;
    for entry in entries {
        if !serial::newer(entry.to_serial, at) {
            continue;
        }
        assert_eq!(entry.from_serial, at, "the journal is a chain: {entry:?}");
        for record in entry.removed {
            records.remove(&(record.name, record.rtype, record.ttl, record.rdata));
        }
        for record in entry.added {
            records.insert((record.name, record.rtype, record.ttl, record.rdata));
        }
        at = entry.to_serial;
    }
    records
}

/// The RRsets at `owner` in the default scope, by type.
async fn rrsets_at(service: &ZoneService, zone: &Zone, owner: &str) -> BTreeMap<Rtype, RrSet> {
    let view = service.view(None).await.expect("view");
    node(view.as_ref(), zone.id, &ScopeName::DEFAULT, &name(owner))
        .expect("node")
        .into_iter()
        .map(|(rrset, _)| (rrset.rtype, rrset))
        .collect()
}

/// A name listed again within one chunk is merged into its first listing, and a CNAME listed
/// later beside data of its name is a loss: the groups of one batch are planned on one view,
/// so a second listing ends the batch. The preview counts the same.
#[tokio::test]
async fn one_chunk_with_a_name_listed_twice_keeps_both_listings() {
    let service = service();
    let zone = zone(&service).await;
    let text = "$ORIGIN example.test.
a 300 IN A 192.0.2.1
b 300 IN A 192.0.2.2
a 300 IN A 192.0.2.3
c 300 IN A 192.0.2.4
b 300 IN A 192.0.2.5
c 300 IN CNAME b.example.test.
";
    let (job, preview) = service
        .start_import(&cx(), request(&zone, text.to_owned()))
        .await
        .expect("import");
    let job = service
        .direct_jobs()
        .expect("direct")
        .job(job)
        .expect("job");
    assert_eq!(job.steps.len(), 2, "one chunk and the finish step");
    let report = report_of(&job).expect("report");
    assert_eq!((report.added, report.lost), (3, 1), "{report:?}");
    assert_eq!(report.losses[0].code, zonefile::LOSS_RULE);
    let counts = |report: &ImportReport| (report.added, report.replaced, report.lost);
    assert_eq!(counts(&preview), counts(&report), "{preview:?}");
    for owner in ["a.example.test", "b.example.test"] {
        let rrsets = rrsets_at(&service, &zone, owner).await;
        assert_eq!(rrsets[&Rtype::A].rdata.len(), 2, "{owner}: {rrsets:?}");
    }
    let c = rrsets_at(&service, &zone, "c.example.test").await;
    assert_eq!(c.keys().copied().collect::<Vec<_>>(), [Rtype::A], "{c:?}");
}

/// A name listed twice whose first listing the store already holds keeps both listings: the
/// second is merged into the stored RRset, not written over it.
#[tokio::test]
async fn a_second_listing_of_a_stored_rrset_keeps_the_first() {
    let service = service();
    let zone = zone(&service).await;
    let stored = [set_a("a.example.test", "192.0.2.1")];
    service
        .change_records(&cx(), zone.id, &stored, false)
        .await
        .expect("stored");
    let text = "$ORIGIN example.test.
a 300 IN A 192.0.2.1
b 300 IN A 192.0.2.2
a 300 IN A 192.0.2.3
";
    let (job, preview) = service
        .start_import(&cx(), request(&zone, text.to_owned()))
        .await
        .expect("import");
    let job = service
        .direct_jobs()
        .expect("direct")
        .job(job)
        .expect("job");
    let report = report_of(&job).expect("report");
    assert_eq!((preview.added, preview.replaced), (1, 0), "{preview:?}");
    assert_eq!((report.added, report.replaced), (1, 0), "{report:?}");
    let a = rrsets_at(&service, &zone, "a.example.test").await;
    assert_eq!(a[&Rtype::A].rdata.len(), 2, "{a:?}");
}

/// With `replace`, a CNAME of the file over old data of its name never stands beside it:
/// the chunk deletes the old data in its own batch, so this holds when the import stops
/// before its purge.
#[tokio::test]
async fn replace_import_never_commits_cname_beside_old_data() {
    let service = service();
    let zone = zone(&service).await;
    let old = [set_a("www.example.test", "192.0.2.1")];
    service
        .change_records(&cx(), zone.id, &old, false)
        .await
        .expect("old");
    let id = staged(
        &service,
        &zone,
        "www 300 IN CNAME host.example.test.\n",
        true,
    );
    step(&service, &ChunkStep(Arc::clone(&service.staging)), id, 0, 1).await;
    let www = rrsets_at(&service, &zone, "www.example.test").await;
    assert_eq!(
        www.keys().copied().collect::<Vec<_>>(),
        [Rtype::CNAME],
        "the old A goes with the chunk: {www:?}"
    );
    let finish = FinishStep(Arc::clone(&service.staging));
    let StepOutcome::Done { output } = step(&service, &finish, id, 1, 1).await else {
        panic!("the finish step is done");
    };
    let report: ImportReport = serde_json::from_slice(&output.expect("report")).expect("decode");
    assert_eq!((report.added, report.removed), (1, 1), "{report:?}");
}

/// A records write committed between a one-chunk import's chunk and its finish: a secondary
/// that replays the journal from before the import holds what the store holds.
#[tokio::test]
async fn one_chunk_import_journal_is_right_after_an_interleaved_write() {
    let service = service();
    let zone = zone(&service).await;
    let before = [set_a("www.example.test", "192.0.2.1")];
    service
        .change_records(&cx(), zone.id, &before, false)
        .await
        .expect("before");
    let base = scope_records(&service, &zone).await;
    let from = scope_serial(&service, &zone).await;
    let id = staged(&service, &zone, "www 300 IN A 192.0.2.2\n", false);
    step(&service, &ChunkStep(Arc::clone(&service.staging)), id, 0, 1).await;
    let between = [set_a("www.example.test", "192.0.2.3")];
    service
        .change_records(&cx(), zone.id, &between, false)
        .await
        .expect("between");
    step(
        &service,
        &FinishStep(Arc::clone(&service.staging)),
        id,
        1,
        1,
    )
    .await;
    assert_eq!(
        replay(&service, &zone, base, from).await,
        scope_records(&service, &zone).await
    );
}

// ----- through the job engine ------------------------------------------------------------

/// A zone service on `store` whose jobs run on a job engine under a leader runner, as on a
/// controller that leads; the runner stops when its handle drops. `inner` is the store
/// under `store`.
async fn engine_service(
    inner: &Arc<MemStore>,
    store: Arc<dyn Store>,
    config: ZoneConfig,
) -> (Arc<ZoneService>, Arc<JobEngine>, RunnerHandle) {
    let staging = Arc::new(ImportStaging::default());
    let mut engine = JobEngine::new(Arc::clone(&store), EngineConfig::default());
    for handler in crate::zone::step_handlers(&staging) {
        engine.register(handler);
    }
    let engine = Arc::new(engine);
    let jobs = Arc::clone(&engine) as Arc<dyn ZoneJobs>;
    let service = ZoneService::new(store, jobs, None, staging, config);
    let mut office = WriteBatch::for_request(&cx());
    office.bump(LEADER_EPOCH);
    inner.propose(office).await.expect("office");
    let view = inner.read(ReadConsistency::Local).await.expect("view");
    let epoch = view.counter(&LEADER_EPOCH).expect("epoch");
    let runner = engine.start_leader(epoch).expect("runner");
    (service, engine, runner)
}

/// The job once it has ended; it must have succeeded.
async fn finished(engine: &JobEngine, job: JobId) -> tenko_jobs::Job {
    let job = tenko_core::testing::wait_until_async("the import job ends", move || async move {
        let job = engine.job(job).await.expect("job");
        job.state.is_terminal().then_some(job)
    })
    .await;
    assert_eq!(job.state, JobState::Succeeded, "{job:?}");
    job
}

/// A zone service with direct jobs on `store`.
fn direct(store: &Arc<MemStore>, vault: Option<Arc<MemVault>>) -> Arc<ZoneService> {
    let vault = vault.map(|vault| vault as Arc<dyn tenko_vault::Vault>);
    let store = Arc::clone(store) as Arc<dyn Store>;
    ZoneService::with_direct_jobs(store, vault, ZoneConfig::default())
}

fn puts_an_rrset(batch: &WriteBatch) -> bool {
    puts_into(batch, RRSETS.name())
}

/// Through the job engine, a records write committed between a chunk's read and its commit
/// makes the chunk's batch stale: the chunk plans it again on the new view, the job
/// succeeds, both writes stand, and a secondary that replays the journal holds what the
/// store holds.
#[tokio::test]
async fn an_interleaved_write_makes_a_chunk_plan_again_through_the_engine() {
    let inner = Arc::new(MemStore::default());
    let base = direct(&inner, None);
    let zone = zone(&base).await;
    let records = scope_records(&base, &zone).await;
    let from = scope_serial(&base, &zone).await;
    let write = change_later(&base, zone.id, set_a("other.example.test", "192.0.2.9"));
    let interloper = Interloper::once(&inner, puts_an_rrset, write);
    let store = Arc::clone(&interloper) as Arc<dyn Store>;
    let (service, engine, _runner) = engine_service(&inner, store, ZoneConfig::default()).await;
    // The counters are process-wide: nextest runs each test in a process of its own.
    let retries = WRITE_RETRIES.get();
    let text = "a 300 IN A 192.0.2.1\nb 300 IN A 192.0.2.2\n";
    let (job, _) = service
        .start_import(&cx(), request(&zone, text.to_owned()))
        .await
        .expect("import");
    let job = finished(&engine, job).await;
    assert_eq!(report_of(&job).expect("report").added, 2);
    assert_eq!(
        WRITE_RETRIES.get() - retries,
        1,
        "the chunk planned once more"
    );
    for owner in ["a.example.test", "b.example.test", "other.example.test"] {
        let rrsets = rrsets_at(&base, &zone, owner).await;
        assert!(rrsets.contains_key(&Rtype::A), "{owner}: {rrsets:?}");
    }
    assert_eq!(
        replay(&base, &zone, records, from).await,
        scope_records(&base, &zone).await
    );
}

/// Every batch an import proposes itself under the leader's runner (the chunk's, the purge
/// page's and the finish's) carries the leader fence: an import of a deposed leader writes
/// nothing more.
#[tokio::test]
async fn direct_import_batch_carries_the_leader_fence() {
    let inner = Arc::new(MemStore::default());
    let base = direct(&inner, None);
    let zone = zone(&base).await;
    let old = [set_a("old.example.test", "192.0.2.1")];
    base.change_records(&cx(), zone.id, &old, false)
        .await
        .expect("old");
    let interloper = Interloper::with_hook(&inner, |_| None);
    let store = Arc::clone(&interloper) as Arc<dyn Store>;
    let (service, engine, _runner) = engine_service(&inner, store, ZoneConfig::default()).await;
    // A newer serial makes the finish write the SOA; `replace` makes the purge delete `old`.
    let text = "@ 3600 IN SOA ns1.example.test. hostmaster.example.test. 100 900 600 86400 3600
new 300 IN A 192.0.2.2
";
    let replace = ImportRequest {
        replace: true,
        ..request(&zone, text.to_owned())
    };
    let (job, _) = service.start_import(&cx(), replace).await.expect("import");
    let report = report_of(&finished(&engine, job).await).expect("report");
    assert_eq!((report.added, report.removed), (1, 1), "{report:?}");
    let fenced = interloper.fenced.lock().expect("fenced").clone();
    assert_eq!(
        fenced,
        [true, true, true],
        "the chunk, the purge page, the finish"
    );
}

/// An import while the signer signs the zone before every other batch the import proposes:
/// each batch the signer made stale plans again, the job succeeds, and the journal stays one
/// chain that a secondary replays to the store's records.
#[tokio::test]
async fn an_import_with_the_signer_running_keeps_one_journal() {
    let inner = Arc::new(MemStore::default());
    let vault = Arc::new(MemVault::with_store(Arc::clone(&inner)));
    let base = direct(&inner, Some(Arc::clone(&vault)));
    let zone = zone(&base).await;
    let policy = DnssecPolicy {
        mode: DnssecMode::Online,
        ..DnssecPolicy::default()
    };
    let change = ZoneChange {
        dnssec: Some(policy),
        ..ZoneChange::default()
    };
    base.update(&cx(), zone.id, change, None)
        .await
        .expect("policy");
    let vault = vault as Arc<dyn tenko_vault::Vault>;
    let signer = Signer::new(Arc::clone(&base), vault, SignerConfig::default());
    signer
        .sync(zone.id, Trigger::full(false))
        .await
        .expect("signed");
    let records = scope_records(&base, &zone).await;
    let from = scope_serial(&base, &zone).await;
    let (mut turn, id) = (0u32, zone.id);
    let interloper = Interloper::with_hook(&inner, move |batch| {
        if !puts_an_rrset(batch) {
            return None;
        }
        turn += 1;
        let signer = Arc::clone(&signer);
        (turn % 2 == 1).then(|| -> Other {
            Box::pin(async move {
                signer.sync(id, Trigger::full(false)).await.expect("signed");
            })
        })
    });
    let store = Arc::clone(&interloper) as Arc<dyn Store>;
    let config = ZoneConfig {
        import_chunk: 2,
        ..ZoneConfig::default()
    };
    let (service, engine, _runner) = engine_service(&inner, store, config).await;
    let text = "a 300 IN A 192.0.2.1
b 300 IN A 192.0.2.2
c 300 IN A 192.0.2.3
d 300 IN A 192.0.2.4
e 300 IN A 192.0.2.5
";
    let (job, _) = service
        .start_import(&cx(), request(&zone, text.to_owned()))
        .await
        .expect("import");
    let report = report_of(&finished(&engine, job).await).expect("report");
    assert_eq!(report.added, 5, "{report:?}");
    assert_eq!(
        replay(&base, &zone, records, from).await,
        scope_records(&base, &zone).await
    );
}

/// A chunk whose RRsets with their journal entry would pass the store's batch limit writes
/// in more than one batch, each with its own serial step.
#[tokio::test]
async fn a_chunk_past_the_batch_limit_writes_in_batches() {
    let inner = Arc::new(MemStore::new(MemStoreConfig {
        coalescer: CoalescerConfig {
            max_batch_bytes: 64 * 1024,
            ..CoalescerConfig::default()
        },
        ..MemStoreConfig::default()
    }));
    let service = direct(&inner, None);
    let zone = zone(&service).await;
    let records = scope_records(&service, &zone).await;
    let from = scope_serial(&service, &zone).await;
    // 40 TXT RRsets of 2,000 octets: 80,000 octets of rows, twice that with the journal.
    let strings = vec![format!("\"{}\"", "x".repeat(250)); 8].join(" ");
    let mut text = String::new();
    for owner in 0..40 {
        let _ = writeln!(text, "t{owner} 300 IN TXT {strings}");
    }
    let (job, _) = service
        .start_import(&cx(), request(&zone, text))
        .await
        .expect("import");
    let job = service
        .direct_jobs()
        .expect("direct")
        .job(job)
        .expect("job");
    assert_eq!(job.steps.len(), 2, "one chunk and the finish step");
    let report = report_of(&job).expect("report");
    assert_eq!((report.added, report.lost), (40, 0), "{report:?}");
    let to = scope_serial(&service, &zone).await;
    assert!(
        serial::newer(to, from.wrapping_add(2)),
        "more than two serial steps for one chunk: {from} to {to}"
    );
    assert_eq!(
        replay(&service, &zone, records, from).await,
        scope_records(&service, &zone).await
    );
}

/// Row S7 of the act that makes open names static: `imported` counts the records that an
/// approved Windows import left open, as the job engine writes them. It does not count the
/// record of a flip in 0.0.13 or of a released owner, which a person's request wrote.
#[tokio::test]
async fn the_act_counts_the_open_names_of_an_approved_import() {
    use tenko_core::dns::{
        KerberosUpdate, PrincipalName, Realm, UpdatePolicy, ZoneMakeStatic, ZoneMakeStaticReport,
    };

    use crate::zone::ownership::OwnerAssignment;

    let inner = Arc::new(MemStore::default());
    let base = direct(&inner, None);
    let zone = zone(&base).await;
    let realm = Realm::new("EXAMPLE.TEST").expect("realm");
    let kerberos = ZoneChange {
        update: Some(UpdatePolicy {
            kerberos: Some(KerberosUpdate::for_realm(realm)),
            ..UpdatePolicy::default()
        }),
        ..ZoneChange::default()
    };
    base.update(&cx(), zone.id, kerberos, None)
        .await
        .expect("policy");
    let store = Arc::clone(&inner) as Arc<dyn Store>;
    let (service, engine, _runner) = engine_service(&inner, store, ZoneConfig::default()).await;
    let person = RequestCtx::new(tenko_core::Principal::User {
        id: tenko_core::UserId::generate(),
        session: tenko_core::SessionId::generate(),
        strength: tenko_core::AuthStrength::Password,
        delegation: None,
    });

    let text = "files 1200 IN A 192.0.2.80
pc01 [AGE:3660412] 1200 A 192.0.2.21
pc02 [AGE:3660412] 1200 A 192.0.2.22
";
    let windows = |approval| ImportRequest {
        dialect: Dialect::Windows,
        claim: ClaimRequest {
            approval,
            ..ClaimRequest::default()
        },
        ..request(&zone, text.to_owned())
    };
    let preview = service.preview_import(&person, &windows(None)).await;
    let digest = preview.expect("preview").claimable_digest.expect("digest");
    let approval = Some(digest.parse().expect("the digest reads"));
    let (job, _) = service
        .start_import(&person, windows(approval))
        .await
        .expect("import");
    let report = report_of(&finished(&engine, job).await).expect("report");
    assert_eq!(report.claimable, 2, "{report:?}");

    let written_by_hand = |owner: &str, origin| Change {
        origin,
        ..set_a(owner, "192.0.2.23")
    };
    let released = "pc03.example.test";
    let others = [
        written_by_hand("flipped.example.test", Origin::Ad),
        written_by_hand(released, Origin::Dynamic),
    ];
    base.change_records(&person, zone.id, &others, false)
        .await
        .expect("the others");
    let owner = OwnerAssignment {
        scope: ScopeName::DEFAULT,
        name: name(released),
        principal: PrincipalName::parse("PC03$@EXAMPLE.TEST").expect("principal"),
        sid: None,
        expect: None,
    };
    base.assign_owner(&person, zone.id, &owner)
        .await
        .expect("owner");
    base.release_owner(&person, zone.id, &owner.scope, &owner.name, None)
        .await
        .expect("release");

    let counts = |report: &ZoneMakeStaticReport| (report.rrsets, report.imported);
    let list = ZoneMakeStatic {
        dry_run: true,
        ..ZoneMakeStatic::default()
    };
    let listed = service.make_static(&person, zone.id, &list).await;
    let listed = listed.expect("the list");
    assert_eq!(counts(&listed), (4, 2), "{listed:?}");
    let write = ZoneMakeStatic {
        approve: Some(listed.digest),
        ..ZoneMakeStatic::default()
    };
    let written = service.make_static(&person, zone.id, &write).await;
    assert_eq!(counts(&written.expect("the write")), (4, 2));
    for owner in ["pc01.example.test", "pc02.example.test", released] {
        let held = rrsets_at(&service, &zone, owner).await;
        assert_eq!(held[&Rtype::A].origin, Origin::Manual, "{owner}");
    }
}
