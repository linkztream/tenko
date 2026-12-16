//! `ipam.move.dns` when a zone batch of its own is answered with an unknown outcome (the
//! store's `Timeout` after the batch applied): the step fails with the store's code, so the
//! engine runs it again or undoes it, and its compensation puts back what landed.

mod common;

use std::sync::{Arc, Mutex};

use common::{address, fetch, person, prefix, run};
use tenko_core::{
    JobId, ObjectRef, Revision,
    codec::to_cbor,
    dns::{DnsName, RecordData, Rtype, ScopeName, SerialPolicy, SoaDefaults, ZoneKind},
    ipam::{Address, Status},
    net::Fqdn,
};
use tenko_dns::zone::{NewZone, RrSetFilter, ZoneConfig, ZoneService};
use tenko_ipam::{
    IpamCommand, IpamService,
    dns::{DnsActuator, PlanOptions},
    moves::{
        MoveStepParams,
        dns::{DnsStepPlan, MoveDnsStep},
    },
};
use tenko_jobs::{StepContext, StepError, StepHandler as _};
use tenko_store::{
    ChangeStream, Committed, DerivedIndex, MemStore, ReadConsistency, ReadView, Store, StoreError,
    StoreStatus, WatchFilter, WriteBatch,
};

/// A store that answers its `lie_at`-th batch from now with `Timeout` after applying it.
struct Lying {
    inner: MemStore,
    lie_at: Mutex<Option<u32>>,
}

#[async_trait::async_trait]
impl Store for Lying {
    async fn propose(&self, batch: WriteBatch) -> Result<Committed, StoreError> {
        let committed = self.inner.propose(batch).await?;
        let mut lie_at = self.lie_at.lock().expect("lie");
        match *lie_at {
            Some(1) => {
                *lie_at = None;
                Err(StoreError::Timeout)
            }
            Some(n) => {
                *lie_at = Some(n - 1);
                Ok(committed)
            }
            None => Ok(committed),
        }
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

    fn leadership(&self) -> tokio::sync::watch::Receiver<Option<tenko_store::Leadership>> {
        self.inner.leadership()
    }
}

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

async fn rrsets(zones: &ZoneService, apex: &str) -> Vec<(String, Rtype, Vec<RecordData>)> {
    let view = zones.view(None).await.expect("view");
    let row = ZoneService::zone_by_name(view.as_ref(), &name(apex))
        .expect("zones")
        .expect("zone");
    ZoneService::rrsets(
        view.as_ref(),
        &row.zone,
        &RrSetFilter::scope(ScopeName::DEFAULT),
        None,
        usize::MAX,
    )
    .expect("rrsets")
    .0
    .into_iter()
    .map(|(rrset, _)| rrset)
    .filter(|rrset| matches!(rrset.rtype, Rtype::A | Rtype::PTR))
    .map(|rrset| {
        let records = rrset.records().expect("records");
        (rrset.name.to_string(), rrset.rtype, records)
    })
    .collect()
}

/// The forward zone `example.test`.
async fn forward_zone(zones: &ZoneService) {
    zones
        .create(
            &person(),
            NewZone {
                name: name("example.test"),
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
            },
        )
        .await
        .expect("zone");
}

#[tokio::test]
async fn a_move_whose_second_zone_batch_landed_unanswered_fails_with_the_store_code_and_is_undone()
{
    let store = Arc::new(Lying {
        inner: MemStore::default(),
        lie_at: Mutex::new(None),
    });
    let dyn_store = Arc::clone(&store) as Arc<dyn Store>;
    let ipam = IpamService::with_direct_jobs(Arc::clone(&dyn_store)).expect("ipam");
    ipam.ensure_defaults(&person()).await.expect("defaults");
    let zones = ZoneService::with_direct_jobs(Arc::clone(&dyn_store), None, ZoneConfig::default());
    forward_zone(&zones).await;
    let network = prefix(None, "192.0.2.0/24");
    let network_id = network.id.expect("id");
    let dns_name = Fqdn::new("nas01.example.test").expect("fqdn");
    let mut old = address(None, "192.0.2.10");
    old.dns_name = Some(dns_name.clone());
    let mut new = address(None, "192.0.2.20");
    new.dns_name = Some(dns_name.clone());
    new.status = Some(Status::Planned);
    let (old_id, new_id) = (old.id.expect("id"), new.id.expect("id"));
    run(
        &ipam,
        vec![
            IpamCommand::CreatePrefix(network),
            IpamCommand::CreateAddress(old),
            IpamCommand::CreateAddress(new),
        ],
    )
    .await;
    let actuator = Arc::new(DnsActuator::new(Arc::clone(&zones)));
    let report = actuator
        .run(&person(), &PlanOptions::default(), None)
        .await
        .expect("publish the records");
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    let forward = rrsets(&zones, "example.test").await;
    let reverse = rrsets(&zones, "2.0.192.in-addr.arpa").await;
    assert_eq!(forward.len(), 1);
    assert_eq!(reverse.len(), 1);

    let moved: Address = fetch(&ipam, old_id).await;
    let params = MoveStepParams {
        group: "move".to_owned(),
        requested: ObjectRef::from(old_id),
        address: old_id,
        new_address: new_id,
        old_ip: "192.0.2.10".parse().expect("ip"),
        new_ip: "192.0.2.20".parse().expect("ip"),
        vrf: moved.vrf,
        prefix: network_id,
        cidr: "192.0.2.0/24".parse().expect("cidr"),
        vlan: None,
        vid: None,
        host: None,
        interface: None,
        dns_name: Some(dns_name),
        task: None,
        l2: None,
        dns: Some(DnsStepPlan {
            zone: "example.test".to_owned(),
        }),
        dhcp: None,
        lease: None,
        requester: None,
    };
    let params = to_cbor(&params).expect("params");
    let step = MoveDnsStep::new(actuator);
    let cx = StepContext {
        job: JobId::generate(),
        step: 2,
        attempt: 1,
        request: person(),
        store: dyn_store,
        deadline: None,
    };

    // The forward and the reverse zone each take one batch; the second lands unanswered.
    *store.lie_at.lock().expect("lie") = Some(2);
    let error = step
        .execute(&params, &cx)
        .await
        .expect_err("the second batch answered Timeout");
    let StepError::Coded(coded) = &error else {
        panic!("a coded error: {error:?}");
    };
    assert_eq!(coded.code, StoreError::TIMEOUT, "{coded:?}");
    assert!(
        store.lie_at.lock().expect("lie").is_none(),
        "the lie was told"
    );
    assert_ne!(
        (
            rrsets(&zones, "example.test").await,
            rrsets(&zones, "2.0.192.in-addr.arpa").await
        ),
        (forward.clone(), reverse.clone()),
        "both batches landed"
    );

    // Reruns used up: the engine compensates a step that kept no output.
    step.compensate(&params, None, &cx)
        .await
        .expect("compensated");
    assert_eq!(rrsets(&zones, "example.test").await, forward);
    assert_eq!(rrsets(&zones, "2.0.192.in-addr.arpa").await, reverse);
}
