use std::{collections::HashMap, net::IpAddr};

use tenko_core::dns::{AclId, PrimaryServer, SecondarySource, TransferPolicy};

use super::*;
use crate::xfr::access::Site;
use crate::xfr::access::tests::{list, name, zone};

fn codes(found: &[Finding]) -> Vec<(&'static str, String)> {
    found
        .iter()
        .map(|finding| {
            (
                finding.code,
                finding
                    .params
                    .get("rule")
                    .or(finding.params.get("field"))
                    .cloned()
                    .unwrap_or_default(),
            )
        })
        .collect()
}

fn assert_none(found: &[Finding]) {
    assert_eq!(codes(found), Vec::<(&'static str, String)>::new());
}

#[test]
fn a_zone_weaker_than_the_profile_is_a_finding_and_under_hardened_a_refusal() {
    let any = list(vec![AclEntry::Any { deny: false }]);
    let lists: HashMap<AclId, Acl> = HashMap::from([(any.id, any.clone())]);
    let mut zone = zone("example.test");
    zone.transfer = TransferPolicy {
        allow: vec![any.id],
        notify: Vec::new(),
        require_tsig: false,
        xot: false,
    };
    let acl = |id: AclId| lists.get(&id);
    let standard = findings(&zone, acl, UpdateProfile::Standard, &Site::default());
    assert_eq!(
        codes(&standard),
        vec![(WEAKER_THAN_PROFILE, "tsig".to_owned())]
    );
    assert!(standard[0].detail.contains("Hardened profile would refuse"));
    let hardened = findings(&zone, acl, UpdateProfile::Hardened, &Site::default());
    assert_eq!(
        codes(&hardened),
        vec![
            (PROFILE_REFUSES, "tsig".to_owned()),
            (PROFILE_REFUSES, "xot".to_owned())
        ]
    );
    // TSIG on and lists inside the site: nothing to report under Hardened.
    let inside = list(vec![AclEntry::Prefix {
        prefix: "10.0.0.0/8".parse().expect("prefix"),
        deny: false,
    }]);
    let lists: HashMap<AclId, Acl> = HashMap::from([(inside.id, inside.clone())]);
    zone.transfer.allow = vec![inside.id];
    zone.transfer.require_tsig = true;
    assert_none(&findings(
        &zone,
        |id| lists.get(&id),
        UpdateProfile::Hardened,
        &Site::default(),
    ));
    // No access list: the zone transfers to nobody, which is never a finding.
    zone.transfer.allow.clear();
    zone.transfer.require_tsig = false;
    assert_none(&findings(
        &zone,
        |id| lists.get(&id),
        UpdateProfile::Hardened,
        &Site::default(),
    ));
}

#[test]
fn a_hardened_secondary_whose_primary_has_no_key_is_a_finding() {
    let mut zone = zone("secondary.test");
    zone.kind = ZoneKind::Secondary;
    zone.source = Some(SecondarySource {
        primaries: vec![PrimaryServer {
            address: IpAddr::from([192, 0, 2, 53]),
            port: 53,
            key: None,
            xot: false,
            tls_name: None,
        }],
    });
    let none = |_: AclId| None;
    assert_eq!(
        codes(&findings(
            &zone,
            none,
            UpdateProfile::Hardened,
            &Site::default()
        )),
        vec![(PROFILE_REFUSES, "notify".to_owned())]
    );
    assert_none(&findings(
        &zone,
        none,
        UpdateProfile::Standard,
        &Site::default(),
    ));
    zone.source.as_mut().expect("source").primaries[0].key = Some(name("k.example.test"));
    assert_none(&findings(
        &zone,
        none,
        UpdateProfile::Hardened,
        &Site::default(),
    ));
}

#[test]
fn a_deny_that_overrides_another_lists_allow_is_named_with_both_entries() {
    let mut deny = list(vec![AclEntry::Prefix {
        prefix: "192.0.2.66/32".parse().expect("prefix"),
        deny: true,
    }]);
    deny.name = "blocked".to_owned();
    let mut allow = list(vec![AclEntry::Prefix {
        prefix: "192.0.2.0/24".parse().expect("prefix"),
        deny: false,
    }]);
    allow.name = "lan".to_owned();
    let mut elsewhere = list(vec![AclEntry::Prefix {
        prefix: "10.0.0.0/8".parse().expect("prefix"),
        deny: false,
    }]);
    elsewhere.name = "office".to_owned();
    let lists: HashMap<AclId, Acl> = [&deny, &allow, &elsewhere]
        .into_iter()
        .map(|acl| (acl.id, acl.clone()))
        .collect();
    let mut zone = zone("example.test");
    zone.transfer.allow = vec![deny.id, allow.id];
    zone.update.allowed = vec![allow.id, deny.id];
    let found = findings(
        &zone,
        |id| lists.get(&id),
        UpdateProfile::Standard,
        &Site::default(),
    );
    assert_eq!(
        codes(&found),
        vec![
            (DENY_WINS, "transfer".to_owned()),
            (DENY_WINS, "update".to_owned())
        ]
    );
    let params = &found[0].params;
    assert_eq!(params["deny_list"], "blocked");
    assert_eq!(params["deny_entry"], "192.0.2.66/32");
    assert_eq!(params["allow_list"], "lan");
    assert_eq!(params["allow_entry"], "192.0.2.0/24");
    assert!(
        found[0].detail.contains("stands while"),
        "{}",
        found[0].detail
    );
    // A deny that overlaps no allow of another list changes nothing.
    zone.transfer.allow = vec![deny.id, elsewhere.id];
    zone.update.allowed = vec![elsewhere.id];
    assert_none(&findings(
        &zone,
        |id| lists.get(&id),
        UpdateProfile::Standard,
        &Site::default(),
    ));
    // A deny its own list shadows never decides: an earlier entry matches all it matches.
    let mut shadowed = list(vec![
        AclEntry::Any { deny: false },
        AclEntry::Prefix {
            prefix: "192.0.2.66/32".parse().expect("prefix"),
            deny: true,
        },
    ]);
    shadowed.name = "shadowed".to_owned();
    let lists: HashMap<AclId, Acl> = [&shadowed, &allow]
        .into_iter()
        .map(|acl| (acl.id, acl.clone()))
        .collect();
    zone.transfer.allow = vec![shadowed.id, allow.id];
    zone.update.allowed.clear();
    assert_none(&findings(
        &zone,
        |id| lists.get(&id),
        UpdateProfile::Standard,
        &Site::default(),
    ));
    // Two different keys never match one request.
    let key_deny = list(vec![AclEntry::Key {
        name: name("a.example.test"),
        deny: true,
    }]);
    let key_allow = list(vec![AclEntry::Key {
        name: name("b.example.test"),
        deny: false,
    }]);
    let lists: HashMap<AclId, Acl> = [&key_deny, &key_allow]
        .into_iter()
        .map(|acl| (acl.id, acl.clone()))
        .collect();
    zone.transfer.allow = vec![key_deny.id, key_allow.id];
    assert_none(&findings(
        &zone,
        |id| lists.get(&id),
        UpdateProfile::Standard,
        &Site::default(),
    ));
}

/// Under Hardened the served zones of one run give one `profile_exception` finding with the
/// list, the run, the zones, the addresses and those outside the site, and no
/// `profile_refuses` for `tsig`, nor for `xot` while the run's list is a zone's only one; a
/// person's zone keeps its findings, an unserved run zone is not named, and under Standard
/// nothing changes.
#[tokio::test]
async fn one_profile_exception_finding_per_run() {
    use tenko_core::{DelegationId, Principal, SystemComponent, Timestamp};
    use tenko_store::{MemStore, ReadConsistency, Store, WriteBatch};

    use crate::xfr::access::tests::{run_list, run_zone};

    let run = DelegationId::generate();
    let hosts: [IpAddr; 2] = [
        "10.0.0.5".parse().expect("a"),
        "203.0.113.5".parse().expect("b"),
    ];
    let controllers = run_list(run, &hosts);
    let any = list(vec![AclEntry::Any { deny: false }]);
    let forward = run_zone("corp.example.test", run, &[&controllers]);
    let reverse = run_zone("0.0.10.in-addr.arpa", run, &[&controllers]);
    let mixed = run_zone("_msdcs.corp.example.test", run, &[&controllers, &any]);
    let mut unserved = run_zone("1.0.10.in-addr.arpa", run, &[&controllers]);
    unserved.served = false;
    let mut persons = zone("person.example.test");
    persons.transfer = run_zone("person.example.test", run, &[&any]).transfer;
    let store = MemStore::default();
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dns), Timestamp::now());
    for acl in [&controllers, &any] {
        batch.put_typed(&ACLS, &acl.id, acl).expect("encode");
    }
    for zone in [&forward, &reverse, &mixed, &unserved, &persons] {
        batch.put_typed(&ZONES, &zone.id, zone).expect("encode");
    }
    store.propose(batch).await.expect("commit");
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    let found = all(view.as_ref(), UpdateProfile::Hardened, &Site::default()).expect("findings");
    let mut found_codes = codes(&found);
    found_codes.sort();
    let refuses = |rule: &str| (PROFILE_REFUSES, rule.to_owned());
    let mut expected = vec![
        refuses("tsig"),
        refuses("xot"),
        refuses("xot"),
        (PROFILE_EXCEPTION, String::new()),
    ];
    expected.sort();
    assert_eq!(found_codes, expected);
    let exception = found
        .iter()
        .find(|f| f.code == PROFILE_EXCEPTION)
        .expect("one");
    let mut zones: Vec<&str> = exception.params["zones"].split(", ").collect();
    zones.sort_unstable();
    assert_eq!(
        zones,
        [
            "0.0.10.in-addr.arpa",
            "_msdcs.corp.example.test",
            "corp.example.test"
        ]
    );
    assert_eq!(exception.params["list"], controllers.name);
    assert_eq!(exception.params["run"], run.to_string());
    assert_eq!(exception.params["addresses"], "10.0.0.5, 203.0.113.5");
    assert_eq!(exception.params["off_site"], "203.0.113.5");
    assert_eq!(exception.params["profile"], "hardened");
    assert!(
        exception
            .detail
            .contains("Transfers to 203.0.113.5 leave the site")
    );
    // Under Standard the zones are reported as before.
    let standard = all(view.as_ref(), UpdateProfile::Standard, &Site::default()).expect("found");
    let weaker = (WEAKER_THAN_PROFILE, "tsig".to_owned());
    assert_eq!(codes(&standard), vec![weaker; 5]);
    // A list a person emptied exempts no client, so no finding names it.
    let mut emptied = controllers.clone();
    emptied.entries.clear();
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dns), Timestamp::now());
    batch
        .put_typed(&ACLS, &emptied.id, &emptied)
        .expect("encode");
    store.propose(batch).await.expect("commit");
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    let found = all(view.as_ref(), UpdateProfile::Hardened, &Site::default()).expect("findings");
    assert!(
        found
            .iter()
            .all(|finding| finding.code != PROFILE_EXCEPTION)
    );
    // The zones then show the profile's own refusal again, a person's list beside it included.
    assert!(found.iter().any(|f| f.code == PROFILE_REFUSES
        && f.params["rule"] == "tsig"
        && f.params["zone"] == mixed.name.to_string()));
}

/// Row Z1. Each primary zone with `ad` records is one finding with the number of its record
/// sets, whatever the zone's settings and the profile are: without Kerberos settings, with
/// them, and in a zone that is not served. A secondary zone and a zone whose records have
/// other origins are none.
#[tokio::test]
async fn a_primary_zone_with_records_without_an_owner_is_a_finding() {
    use tenko_core::{
        Principal, SystemComponent, Timestamp,
        dns::{KerberosUpdate, Origin, Rdata, Realm, RecordData, RrSet, Rtype, ScopeName},
    };
    use tenko_store::{MemStore, ReadConsistency, Store, WriteBatch};

    let open = zone("open.example.test");
    let mut secure = zone("secure.example.test");
    let realm = Realm::new("EXAMPLE.TEST").expect("realm");
    secure.update.kerberos = Some(KerberosUpdate::for_realm(realm));
    let mut unserved = zone("unserved.example.test");
    unserved.served = false;
    let mut copy = zone("copy.example.test");
    copy.kind = ZoneKind::Secondary;
    let closed = zone("closed.example.test");
    let mut batch = WriteBatch::new(Principal::system(SystemComponent::Dns), Timestamp::now());
    for zone in [&open, &secure, &unserved, &copy, &closed] {
        batch.put_typed(&ZONES, &zone.id, zone).expect("encode");
    }
    let rows = [
        // Two sets at one name, and one with two records: three sets.
        (&open, "a", Rtype::A, 1, Origin::Ad),
        (&open, "a", Rtype::AAAA, 1, Origin::Ad),
        (&open, "b", Rtype::A, 2, Origin::Ad),
        (&open, "c", Rtype::A, 1, Origin::Manual),
        (&secure, "a", Rtype::A, 1, Origin::Ad),
        (&secure, "b", Rtype::A, 1, Origin::Ad),
        (&unserved, "a", Rtype::A, 1, Origin::Ad),
        (&unserved, "b", Rtype::A, 1, Origin::Ad),
        (&copy, "a", Rtype::A, 1, Origin::Ad),
        (&closed, "a", Rtype::A, 1, Origin::Manual),
        (&closed, "b", Rtype::A, 1, Origin::Dynamic),
        (&closed, "c", Rtype::A, 1, Origin::Ipam),
        (&closed, "d", Rtype::A, 1, Origin::Dhcp),
        (&closed, "e", Rtype::A, 1, Origin::Transfer),
    ];
    for (zone, label, rtype, records, origin) in rows {
        let data = (1..=records).map(|last: u8| {
            Rdata::from_data(&match rtype {
                Rtype::A => RecordData::A {
                    address: [192, 0, 2, last].into(),
                },
                _ => RecordData::Aaaa {
                    address: [0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(last)].into(),
                },
            })
        });
        let rrset = RrSet {
            zone: zone.id,
            scope: ScopeName::DEFAULT,
            name: name(&format!("{label}.{}", zone.name)),
            rtype,
            ttl: 300,
            rdata: data.collect(),
            origin,
            key: None,
            principal: None,
            updated: zone.updated.clone(),
        };
        crate::zone::stage_put(&mut batch, None, &rrset).expect("stage");
    }
    let store = MemStore::default();
    store.propose(batch).await.expect("commit");
    let view = store.read(ReadConsistency::Local).await.expect("a view");
    for profile in [UpdateProfile::Standard, UpdateProfile::Hardened] {
        let mut found = all(view.as_ref(), profile, &Site::default()).expect("findings");
        found.retain(|finding| finding.code == "dns.zone.unclaimed");
        found.sort_by_key(|finding| finding.params["zone"].clone());
        let params: Vec<_> = found
            .iter()
            .map(|finding| {
                let param = |key: &str| finding.params[key].clone();
                (param("zone"), param("zone_id"), param("count"))
            })
            .collect();
        let expected = [(&open, "3"), (&secure, "2"), (&unserved, "2")]
            .map(|(zone, count)| (zone.name.to_string(), zone.id.to_string(), count.to_owned()));
        assert_eq!(params, expected, "{profile:?}");
        for finding in &found {
            let count = &finding.params["count"];
            let start = format!(
                "{count} record sets of {} came without an owner: by a flip in 0.0.12 or 0.0.13, an approved Windows import, or a released owner.",
                finding.params["zone"]
            );
            let detail = &finding.detail;
            assert!(detail.starts_with(&start), "{detail}");
            for part in [
                "A computer account called like the name may be able to take it, now or once the zone takes secure updates with name ownership",
                "are not open. After a flip, close them now (Make names static).",
                "After an import or release, let the computers register first: a static name refuses them if secure updates follow the Windows ownership rules.",
            ] {
                assert!(detail.contains(part), "{detail}");
            }
        }
    }
}
