//! Tests of the scope mappings ([`ZoneScope::publish`]) through the zone service over an
//! in-memory store: the one writer, the create and `PATCH` rules, the format gate, the
//! weighing rule from both sides, the zone set and the races between a view write and a
//! zone write planned on one snapshot.

use std::sync::Arc;

use tenko_core::{
    RequestCtx, SystemComponent, TenantId, VrfId,
    dns::{
        DnsName, MatchRule, Publish, ScopeName, ScopeWeight, SecondarySource, SerialPolicy,
        SoaDefaults, View, ViewId, Zone, ZoneKind, ZoneScope, codes, tables::VIEWS,
    },
};
use tenko_store::{
    MemStore, ReadConsistency, ReadViewExt as _, Store, WriteBatch,
    format::{self, StoredFormat},
};

use super::{
    NewZone, ZoneChange, ZoneConfig, ZoneError, ZoneService,
    tests::{Interloper, puts_a_zone},
    views::{NewView, ViewChange},
    zone_set,
};

fn cx() -> RequestCtx {
    RequestCtx::system(SystemComponent::Dns)
}

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

fn scope(text: &str) -> ScopeName {
    ScopeName::new(text).expect("scope")
}

fn unmapped(text: &str) -> ZoneScope {
    ZoneScope {
        name: scope(text),
        description: None,
        publish: None,
    }
}

fn new_zone(apex: &str, tenant: Option<TenantId>) -> NewZone {
    NewZone {
        name: name(apex),
        kind: ZoneKind::Primary,
        tenant,
        scopes: vec![unmapped("inside"), unmapped("outside")],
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
    }
}

/// Stores the data format record at `version`, as a migration's bump does.
async fn set_format(store: &MemStore, version: u32) {
    let view = store.read(ReadConsistency::Local).await.expect("view");
    let expected = format::read_stored(view.as_ref())
        .expect("format")
        .map(|(_, revision)| revision);
    let mut batch = WriteBatch::for_request(&cx());
    let record = StoredFormat {
        version,
        written_by: String::new(),
    };
    format::stage_stored(&mut batch, expected, &record).expect("stage");
    store.propose(batch).await.expect("the format record");
}

/// A service on a store at the format that keeps mappings, and a zone with the scopes
/// `inside` and `outside`.
async fn setup() -> (Arc<ZoneService>, Arc<MemStore>, Zone) {
    let store = Arc::new(MemStore::default());
    let service = ZoneService::with_direct_jobs(
        Arc::clone(&store) as Arc<dyn Store>,
        None,
        ZoneConfig::default(),
    );
    set_format(&store, super::PUBLISH_FORMAT).await;
    let zone = service
        .create(&cx(), new_zone("example.test", None))
        .await
        .expect("zone")
        .zone;
    (service, store, zone)
}

async fn publish(
    service: &ZoneService,
    zone: &Zone,
    on: &str,
    to: Option<Publish>,
) -> Result<Zone, ZoneError> {
    let change = ZoneChange {
        publish: Some((scope(on), to)),
        ..ZoneChange::default()
    };
    Ok(service.update(&cx(), zone.id, change, None).await?.zone)
}

async fn patch_scopes(
    service: &ZoneService,
    zone: &Zone,
    scopes: Vec<ZoneScope>,
) -> Result<Zone, ZoneError> {
    let change = ZoneChange {
        scopes: Some(scopes),
        ..ZoneChange::default()
    };
    Ok(service.update(&cx(), zone.id, change, None).await?.zone)
}

async fn stored(service: &ZoneService, zone: &Zone) -> Zone {
    let view = service.view(None).await.expect("view");
    ZoneService::zone(view.as_ref(), zone.id)
        .expect("zone")
        .zone
}

fn mapping(zone: &Zone, on: &str) -> Option<Publish> {
    zone.scopes
        .iter()
        .find(|own| own.name == scope(on))
        .and_then(|own| own.publish.clone())
}

#[track_caller]
fn refused(result: Result<Zone, ZoneError>, field: &str) {
    let error = result.expect_err("refused");
    assert!(error.is(codes::ZONE_INVALID), "{error:?}");
    assert_eq!(
        error.coded().params.get("field").map(String::as_str),
        Some(field),
        "{error:?}"
    );
}

#[tokio::test]
async fn publish_route_refused_below_format_10() {
    let store = Arc::new(MemStore::default());
    let service = ZoneService::with_direct_jobs(
        Arc::clone(&store) as Arc<dyn Store>,
        None,
        ZoneConfig::default(),
    );
    let zone = service
        .create(&cx(), new_zone("example.test", None))
        .await
        .expect("zone")
        .zone;
    // No format record, then format 9: an older member could still write the zone row.
    refused(
        publish(&service, &zone, "inside", Some(Publish::All)).await,
        "publish",
    );
    set_format(&store, super::PUBLISH_FORMAT - 1).await;
    refused(
        publish(&service, &zone, "inside", Some(Publish::All)).await,
        "publish",
    );
    assert_eq!(mapping(&stored(&service, &zone).await, "inside"), None);
    set_format(&store, super::PUBLISH_FORMAT).await;
    let written = publish(&service, &zone, "inside", Some(Publish::All))
        .await
        .expect("from format 10 on");
    assert_eq!(mapping(&written, "inside"), Some(Publish::All));
    assert_eq!(
        mapping(&stored(&service, &zone).await, "inside"),
        Some(Publish::All)
    );
    let cleared = publish(&service, &zone, "inside", None)
        .await
        .expect("cleared");
    assert_eq!(mapping(&cleared, "inside"), None);
}

#[tokio::test]
async fn create_with_publish_in_scopes_refused() {
    let (service, _, _) = setup().await;
    let mut new = new_zone("other.test", None);
    new.scopes[0].publish = Some(Publish::All);
    let error = service
        .create(&cx(), new)
        .await
        .expect_err("a mapping in a create");
    assert!(error.is(codes::ZONE_INVALID), "{error:?}");
    assert_eq!(
        error.coded().params.get("field").map(String::as_str),
        Some("scopes.publish")
    );
}

#[tokio::test]
async fn default_scope_refuses_a_mapping() {
    let (service, _, zone) = setup().await;
    refused(
        publish(&service, &zone, "default", Some(Publish::All)).await,
        "scopes.publish",
    );
    refused(
        publish(&service, &zone, "missing", Some(Publish::All)).await,
        "scope",
    );
}

#[tokio::test]
async fn mapping_on_non_primary_zone_refused() {
    let (service, _, _) = setup().await;
    let mut forward = new_zone("forward.test", None);
    forward.kind = ZoneKind::Forward;
    forward.name_servers = Vec::new();
    forward.source = Some(SecondarySource {
        primaries: vec![tenko_core::dns::PrimaryServer {
            address: "192.0.2.53".parse().expect("address"),
            port: 53,
            key: None,
            xot: false,
            tls_name: None,
        }],
    });
    let forward = service.create(&cx(), forward).await.expect("zone").zone;
    refused(
        publish(&service, &forward, "inside", Some(Publish::All)).await,
        "scopes.publish",
    );
}

#[tokio::test]
async fn empty_to_mapping_and_a_duplicate_id_refused() {
    let (service, _, zone) = setup().await;
    let empty = Publish::To {
        vrfs: Vec::new(),
        tenants: Vec::new(),
    };
    refused(
        publish(&service, &zone, "inside", Some(empty)).await,
        "scopes.publish",
    );
    let vrf = VrfId::generate();
    let twice = Publish::To {
        vrfs: vec![vrf, vrf],
        tenants: Vec::new(),
    };
    refused(
        publish(&service, &zone, "inside", Some(twice)).await,
        "scopes.publish",
    );
}

#[tokio::test]
async fn mapping_to_other_tenant_refused() {
    let (service, _, _) = setup().await;
    let own = TenantId::generate();
    let zone = service
        .create(&cx(), new_zone("tenant.test", Some(own)))
        .await
        .expect("zone")
        .zone;
    let other = Publish::To {
        vrfs: Vec::new(),
        tenants: vec![TenantId::generate()],
    };
    refused(
        publish(&service, &zone, "inside", Some(other)).await,
        "scopes.publish",
    );
    let mine = Publish::To {
        vrfs: Vec::new(),
        tenants: vec![own],
    };
    publish(&service, &zone, "inside", Some(mine))
        .await
        .expect("the zone's own tenant");
}

#[tokio::test]
async fn a_mapping_is_stored_sorted() {
    let (service, _, zone) = setup().await;
    let mut vrfs = vec![VrfId::generate(), VrfId::generate(), VrfId::generate()];
    vrfs.sort_unstable();
    let mut tenants = vec![TenantId::generate(), TenantId::generate()];
    tenants.sort_unstable();
    let backwards = Publish::To {
        vrfs: vrfs.iter().rev().copied().collect(),
        tenants: tenants.iter().rev().copied().collect(),
    };
    let written = publish(&service, &zone, "inside", Some(backwards))
        .await
        .expect("mapped");
    assert_eq!(
        mapping(&written, "inside"),
        Some(Publish::To { vrfs, tenants })
    );
    // The audit record of the change names the scope.
    let view = service.view(None).await.expect("view");
    let scopes: Vec<String> = view
        .scan_typed(
            &tenko_store::tables::AUDIT,
            tenko_store::KeyRange::all(),
            usize::MAX,
            false,
        )
        .expect("audit")
        .into_iter()
        .filter_map(|(_, record, _)| record.draft.details.context.get("scope").cloned())
        .collect();
    assert_eq!(scopes, ["inside"]);
}

#[tokio::test]
async fn scope_patch_without_publish_keeps_mapping() {
    let (service, _, zone) = setup().await;
    publish(&service, &zone, "inside", Some(Publish::All))
        .await
        .expect("mapped");
    let mut described = unmapped("inside");
    described.description = Some("lab".to_owned());
    let patched = patch_scopes(
        &service,
        &zone,
        vec![ZoneScope::default_scope(), described, unmapped("outside")],
    )
    .await
    .expect("patched");
    assert_eq!(mapping(&patched, "inside"), Some(Publish::All));
    assert_eq!(
        mapping(&stored(&service, &zone).await, "inside"),
        Some(Publish::All)
    );
    // A removed scope takes its mapping with it; added again, it has none.
    patch_scopes(&service, &zone, vec![ZoneScope::default_scope()])
        .await
        .expect("removed");
    let again = patch_scopes(
        &service,
        &zone,
        vec![ZoneScope::default_scope(), unmapped("inside")],
    )
    .await
    .expect("added again");
    assert_eq!(mapping(&again, "inside"), None);
}

#[tokio::test]
async fn scope_patch_echoing_unchanged_publish_passes() {
    let (service, _, zone) = setup().await;
    let tenant = Publish::To {
        vrfs: Vec::new(),
        tenants: vec![TenantId::generate()],
    };
    publish(&service, &zone, "inside", Some(tenant.clone()))
        .await
        .expect("mapped");
    let read = stored(&service, &zone).await;
    let patched = patch_scopes(&service, &zone, read.scopes.clone())
        .await
        .expect("the echo of a read");
    assert_eq!(patched.scopes, read.scopes);
    assert_eq!(mapping(&patched, "inside"), Some(tenant));
}

#[tokio::test]
async fn scope_patch_changing_publish_refused() {
    let (service, _, zone) = setup().await;
    publish(&service, &zone, "inside", Some(Publish::All))
        .await
        .expect("mapped");
    let mut read = stored(&service, &zone).await;
    let other = Publish::To {
        vrfs: vec![VrfId::generate()],
        tenants: Vec::new(),
    };
    read.scopes[1].publish = Some(other.clone());
    refused(
        patch_scopes(&service, &zone, read.scopes.clone()).await,
        "scopes.publish",
    );
    // Nor does a PATCH give an unmapped scope a mapping.
    read.scopes[1].publish = Some(Publish::All);
    read.scopes[2].publish = Some(other);
    refused(
        patch_scopes(&service, &zone, read.scopes).await,
        "scopes.publish",
    );
    assert_eq!(mapping(&stored(&service, &zone).await, "outside"), None);
}

/// A view `split` that weighs two scopes of the zone, 700 and 300.
fn weighing(zone: &Zone, first: &str, second: &str) -> NewView {
    NewView {
        name: "split".to_owned(),
        rules: vec![MatchRule::ClientSubnet {
            prefixes: vec!["192.0.2.0/24".parse().expect("prefix")],
        }],
        scope_map: vec![
            ScopeWeight {
                zone: zone.id,
                scope: scope(first),
                weight: 700,
            },
            ScopeWeight {
                zone: zone.id,
                scope: scope(second),
                weight: 300,
            },
        ],
        order: 1,
        recursion: None,
        resolution: None,
        description: None,
    }
}

#[tokio::test]
async fn weighted_scopes_with_different_mappings_refused() {
    let (service, _, zone) = setup().await;
    // From the view side: `default` receives all, `inside` nothing.
    let error = service
        .create_view(&cx(), weighing(&zone, "default", "inside"))
        .await
        .expect_err("default weighed with an unmapped scope");
    assert!(error.is(codes::VIEW_INVALID), "{error:?}");
    // From the publish side: the view weighs two unmapped scopes, then one gets a mapping.
    service
        .create_view(&cx(), weighing(&zone, "inside", "outside"))
        .await
        .expect("two unmapped scopes");
    let error = publish(&service, &zone, "inside", Some(Publish::All))
        .await
        .expect_err("one scope of the pair mapped");
    assert!(error.is(codes::ZONE_INVALID), "{error:?}");
    assert_eq!(
        error.coded().params.get("by").map(String::as_str),
        Some("view:split")
    );
    assert_eq!(mapping(&stored(&service, &zone).await, "inside"), None);
}

#[tokio::test]
async fn weighted_scopes_with_equal_mappings_pass() {
    let (service, _, zone) = setup().await;
    publish(&service, &zone, "inside", Some(Publish::All))
        .await
        .expect("mapped");
    service
        .create_view(&cx(), weighing(&zone, "default", "inside"))
        .await
        .expect("default and an `all` scope receive the same names");
    let vrf = Publish::To {
        vrfs: vec![VrfId::generate()],
        tenants: Vec::new(),
    };
    let (other, _, other_zone) = setup().await;
    publish(&other, &other_zone, "inside", Some(vrf.clone()))
        .await
        .expect("mapped");
    publish(&other, &other_zone, "outside", Some(vrf))
        .await
        .expect("mapped alike");
    other
        .create_view(&cx(), weighing(&other_zone, "inside", "outside"))
        .await
        .expect("equal mappings");
}

async fn zone_set_now(store: &MemStore) -> u64 {
    let view = store.read(ReadConsistency::Local).await.expect("view");
    view.counter(&zone_set()).expect("counter")
}

#[tokio::test]
async fn mapping_change_makes_a_concurrent_publishing_batch_replan() {
    let (service, store, zone) = setup().await;
    let before = zone_set_now(&store).await;
    let mut inside = weighing(&zone, "inside", "outside");
    inside.scope_map.truncate(1);
    service
        .create_view(&cx(), inside)
        .await
        .expect("a view of one scope");
    assert_eq!(
        zone_set_now(&store).await,
        before,
        "a view write bumps nothing"
    );
    // A publishing batch planned on the mappings before the change.
    let mut planned = WriteBatch::for_request(&cx());
    planned.expect_counter(zone_set(), before);
    planned.bump(tenko_core::CounterKey::new("dns.test_publisher"));
    publish(&service, &zone, "inside", Some(Publish::All))
        .await
        .expect("mapped");
    assert!(
        zone_set_now(&store).await > before,
        "the publish route bumps the zone set"
    );
    store
        .propose(planned)
        .await
        .expect_err("the batch planned before the mapping is stale");
}

/// A service whose zone writes run `other` (a view create over `store`) just before they
/// commit, so the view commits after the zone write was planned.
fn after_view_create(
    store: &Arc<MemStore>,
    service: &Arc<ZoneService>,
    new: NewView,
) -> Arc<ZoneService> {
    let creating = Arc::clone(service);
    let interloper = Interloper::once(
        store,
        puts_a_zone,
        Box::pin(async move {
            creating
                .create_view(&cx(), new)
                .await
                .expect("the view commits first");
        }),
    );
    ZoneService::with_direct_jobs(interloper as Arc<dyn Store>, None, ZoneConfig::default())
}

/// A scope removal planned before a view create that names the scope: exactly one commits
/// (the removal plans again and sees the view).
#[tokio::test]
async fn view_create_against_scope_removal_one_commits() {
    let (service, store, zone) = setup().await;
    let mut new = weighing(&zone, "outside", "inside");
    new.scope_map.truncate(1);
    let removing = after_view_create(&store, &service, new);
    let error = patch_scopes(
        &removing,
        &zone,
        vec![ZoneScope::default_scope(), unmapped("inside")],
    )
    .await
    .expect_err("the removal sees the new view");
    assert!(error.is(codes::VIEW_IN_USE), "{error:?}");
    assert!(stored(&service, &zone).await.has_scope(&scope("outside")));
}

/// A mapping cleared after a view create that weighs `default` with the mapped scope was
/// planned: exactly one commits (the clear plans again and sees the view).
#[tokio::test]
async fn view_create_against_publish_clear_one_commits() {
    let (service, store, zone) = setup().await;
    publish(&service, &zone, "inside", Some(Publish::All))
        .await
        .expect("mapped");
    let clearing = after_view_create(&store, &service, weighing(&zone, "default", "inside"));
    let error = publish(&clearing, &zone, "inside", None)
        .await
        .expect_err("the clear sees the new view");
    assert!(error.is(codes::ZONE_INVALID), "{error:?}");
    assert_eq!(
        mapping(&stored(&service, &zone).await, "inside"),
        Some(Publish::All)
    );
}

/// A view `old` that weighs `default` and the unmapped `outside` of `zone`, written as data
/// from before the weighing rule.
async fn stored_mismatch(store: &MemStore, zone: &Zone) -> ViewId {
    let new = weighing(zone, "default", "outside");
    let view = View {
        id: ViewId::generate(),
        name: "old".to_owned(),
        rules: new.rules,
        scope_map: new.scope_map,
        order: 1,
        recursion: None,
        resolution: None,
        description: None,
    };
    let mut batch = WriteBatch::for_request(&cx());
    batch.put_typed(&VIEWS, &view.id, &view).expect("stage");
    store.propose(batch).await.expect("the old view");
    view.id
}

/// Only a primary zone's scopes receive IPAM names, so no other zone is weighed.
#[tokio::test]
async fn weighing_default_and_a_scope_of_an_rpz_zone_passes() {
    let (service, _, _) = setup().await;
    let mut rpz = new_zone("rpz.test", None);
    rpz.kind = ZoneKind::Rpz;
    let rpz = service.create(&cx(), rpz).await.expect("zone").zone;
    service
        .create_view(&cx(), weighing(&rpz, "default", "inside"))
        .await
        .expect("an RPZ zone receives no IPAM names");
}

/// A stored weighing the rule would refuse is left as it is: a view write that keeps it
/// passes, one that weighs anew is checked.
#[tokio::test]
async fn description_patch_of_a_stored_mismatched_view_passes() {
    let (service, store, zone) = setup().await;
    let id = stored_mismatch(&store, &zone).await;
    let described = ViewChange {
        description: Some("lab".to_owned()),
        ..ViewChange::default()
    };
    service
        .update_view(&cx(), id, described, None)
        .await
        .expect("a description change");
    let weighed = ViewChange {
        scope_map: Some(weighing(&zone, "default", "inside").scope_map),
        ..ViewChange::default()
    };
    let error = service
        .update_view(&cx(), id, weighed, None)
        .await
        .expect_err("a new weighing apart");
    assert!(error.is(codes::VIEW_INVALID), "{error:?}");
}

/// The publish side checks only the views that weigh the scope it maps.
#[tokio::test]
async fn mapping_beside_an_unrelated_mismatched_view_passes() {
    let (service, store, zone) = setup().await;
    let zone = patch_scopes(
        &service,
        &zone,
        vec![
            ZoneScope::default_scope(),
            unmapped("inside"),
            unmapped("outside"),
            unmapped("lab"),
        ],
    )
    .await
    .expect("lab");
    stored_mismatch(&store, &zone).await;
    publish(&service, &zone, "lab", Some(Publish::All))
        .await
        .expect("no view weighs `lab`");
}
