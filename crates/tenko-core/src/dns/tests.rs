use std::net::{IpAddr, Ipv4Addr};

use super::*;
use crate::{
    Action, Coded,
    codec::{decode_key, encode_key, from_cbor, to_cbor},
    names::is_valid_name,
    principal::{Principal, SystemComponent},
    secret::SecretRef,
};

fn stamp() -> Stamp {
    Stamp::new(
        "2026-10-17T12:00:00Z".parse().expect("time"),
        Principal::system(SystemComponent::Dns),
    )
}

fn name(text: &str) -> DnsName {
    DnsName::new(text).expect("name")
}

fn zone() -> Zone {
    Zone {
        id: ZoneId::generate(),
        name: name("example.test"),
        kind: ZoneKind::Primary,
        tenant: None,
        scopes: vec![ZoneScope::default_scope()],
        serial: SerialPolicy::default(),
        soa: SoaDefaults::new(name("ns1.example.test"), name("hostmaster.example.test")),
        transfer: TransferPolicy::default(),
        update: UpdatePolicy::default(),
        dnssec: DnssecPolicy::default(),
        source: None,
        reverse_of: None,
        catalog: false,
        served: true,
        description: None,
        created: stamp(),
        updated: stamp(),
    }
}

fn rrset(zone: &Zone, owner: &str, data: &[RecordData]) -> RrSet {
    RrSet {
        zone: zone.id,
        scope: ScopeName::DEFAULT,
        name: name(owner),
        rtype: data[0].rtype(),
        ttl: 300,
        rdata: data.iter().map(Rdata::from_data).collect(),
        origin: Origin::Manual,
        key: None,
        principal: None,
        updated: stamp(),
    }
}

fn a(last: u8) -> RecordData {
    RecordData::A {
        address: Ipv4Addr::new(192, 0, 2, last),
    }
}

fn cname(target: &str) -> RecordData {
    RecordData::Cname {
        target: name(target),
    }
}

fn ns(host: &str) -> RecordData {
    RecordData::Ns { host: name(host) }
}

fn soa() -> RecordData {
    RecordData::Soa {
        mname: name("ns1.example.test"),
        rname: name("hostmaster.example.test"),
        serial: 1,
        refresh: 3600,
        retry: 900,
        expire: 1_209_600,
        minimum: 300,
    }
}

fn code(error: &DnsError) -> &'static str {
    error.code()
}

#[test]
fn a_zone_round_trips_and_defaults_its_policies() {
    let zone = zone();
    zone.validate().expect("valid");
    let json = serde_json::to_value(&zone).expect("json");
    assert_eq!(json["kind"], "primary");
    assert_eq!(json["serial"], "date_counter");
    assert_eq!(json["dnssec"]["mode"], "off");
    assert_eq!(json["dnssec"]["algorithm"], "ecdsa_p256_sha256");
    assert_eq!(json["transfer"]["require_tsig"], true);
    let back: Zone = serde_json::from_value(json.clone()).expect("json");
    assert_eq!(back, zone);
    assert_eq!(
        from_cbor::<Zone>(&to_cbor(&zone).expect("cbor")).expect("cbor"),
        zone
    );
    // Policies and scopes default when absent.
    let mut object = json;
    for field in ["scopes", "serial", "transfer", "update", "dnssec", "served"] {
        object.as_object_mut().expect("object").remove(field);
    }
    // A zone without `served`, as every row written before it, is served (data format 8).
    let back: Zone = serde_json::from_value(object).expect("json");
    assert_eq!(back.scopes, vec![ZoneScope::default_scope()]);
    assert!(back.update.require_tsig && !back.update.may_replace_ipam);
    assert!(back.served);
}

/// A zone with the scope `inside` mapped to `publish`.
fn mapped(publish: Publish) -> Zone {
    let mut zone = zone();
    zone.scopes.push(ZoneScope {
        name: ScopeName::new("inside").expect("scope"),
        description: None,
        publish: Some(publish),
    });
    zone
}

#[track_caller]
fn refused_mapping(zone: &Zone) {
    let error = zone.validate().expect_err("the mapping is refused");
    assert_eq!(code(&error), codes::ZONE_INVALID);
    assert_eq!(error.as_coded_error().params["field"], "scopes.publish");
}

#[test]
fn a_scope_mapping_round_trips_and_is_absent_by_default() {
    let vrf = VrfId::generate();
    let zone = mapped(Publish::To {
        vrfs: vec![vrf],
        tenants: Vec::new(),
    });
    zone.validate().expect("valid");
    let json = serde_json::to_value(&zone).expect("json");
    assert_eq!(json["scopes"][0].get("publish"), None);
    assert_eq!(json["scopes"][1]["publish"]["kind"], "to");
    assert_eq!(json["scopes"][1]["publish"]["vrfs"][0], vrf.to_string());
    assert_eq!(serde_json::from_value::<Zone>(json).expect("json"), zone);
    assert_eq!(
        from_cbor::<Zone>(&to_cbor(&zone).expect("cbor")).expect("cbor"),
        zone
    );
    let all: ZoneScope =
        serde_json::from_value(serde_json::json!({"name": "inside", "publish": {"kind": "all"}}))
            .expect("json");
    assert_eq!(all.publish, Some(Publish::All));
}

#[test]
fn default_scope_refuses_a_mapping() {
    let mut zone = zone();
    zone.scopes[0].publish = Some(Publish::All);
    refused_mapping(&zone);
}

#[test]
fn mapping_on_non_primary_zone_refused() {
    let mut zone = mapped(Publish::All);
    zone.kind = ZoneKind::Secondary;
    zone.source = Some(SecondarySource {
        primaries: vec![PrimaryServer {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)),
            port: 53,
            key: None,
            xot: false,
            tls_name: None,
        }],
    });
    refused_mapping(&zone);
    zone.scopes[1].publish = None;
    zone.validate().expect("the same zone without the mapping");
}

#[test]
fn empty_to_mapping_refused() {
    refused_mapping(&mapped(Publish::To {
        vrfs: Vec::new(),
        tenants: Vec::new(),
    }));
}

#[test]
fn duplicate_id_in_a_mapping_refused() {
    let vrf = VrfId::generate();
    refused_mapping(&mapped(Publish::To {
        vrfs: vec![vrf, vrf],
        tenants: Vec::new(),
    }));
    let tenant = TenantId::generate();
    refused_mapping(&mapped(Publish::To {
        vrfs: Vec::new(),
        tenants: vec![tenant, tenant],
    }));
}

#[test]
fn mapping_to_other_tenant_refused() {
    let own = TenantId::generate();
    let mut zone = mapped(Publish::To {
        vrfs: Vec::new(),
        tenants: vec![TenantId::generate()],
    });
    zone.tenant = Some(own);
    refused_mapping(&zone);
    zone.scopes[1].publish = Some(Publish::To {
        vrfs: Vec::new(),
        tenants: vec![own],
    });
    zone.validate().expect("the zone's own tenant");
}

#[test]
fn zone_without_tenant_accepts_any_mapping() {
    let mut tenants = vec![TenantId::generate(), TenantId::generate()];
    tenants.sort_unstable();
    let mut vrfs = vec![VrfId::generate(), VrfId::generate()];
    vrfs.sort_unstable();
    mapped(Publish::To { vrfs, tenants })
        .validate()
        .expect("any VRF and tenant");
    mapped(Publish::All).validate().expect("all");
}

#[test]
fn zone_rules_hold() {
    let mut wildcard = zone();
    wildcard.name = name("*.example.test");
    assert_eq!(
        code(&wildcard.validate().expect_err("wildcard")),
        codes::ZONE_INVALID
    );

    let mut no_default = zone();
    no_default.scopes = vec![ZoneScope {
        name: ScopeName::new("internal").expect("scope"),
        description: None,
        publish: None,
    }];
    assert!(no_default.validate().is_err());

    let mut twice = zone();
    twice.scopes.push(ZoneScope::default_scope());
    assert!(twice.validate().is_err());

    let mut secondary = zone();
    secondary.kind = ZoneKind::Secondary;
    assert!(secondary.validate().is_err(), "a secondary needs a primary");
    secondary.source = Some(SecondarySource {
        primaries: vec![PrimaryServer {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)),
            port: 53,
            key: Some(name("xfr-key")),
            xot: false,
            tls_name: None,
        }],
    });
    secondary.validate().expect("valid secondary");
    // An unserved zone is a secondary and no catalog zone.
    secondary.served = false;
    secondary.validate().expect("an unserved secondary");
    secondary.catalog = true;
    assert_eq!(
        secondary
            .validate()
            .expect_err("an unserved catalog")
            .as_coded_error()
            .params["field"],
        "served"
    );
    let mut unserved = zone();
    unserved.served = false;
    assert_eq!(
        unserved
            .validate()
            .expect_err("an unserved primary")
            .as_coded_error()
            .params["field"],
        "served"
    );
    secondary.catalog = false;
    secondary.served = true;
    secondary.dnssec.mode = DnssecMode::Online;
    assert!(secondary.validate().is_err(), "only primaries sign online");

    let mut reverse = zone();
    reverse.reverse_of = Some(crate::PrefixId::generate());
    assert!(
        reverse.validate().is_err(),
        "a forward zone is no reverse zone"
    );
    reverse.name = name("2.0.192.in-addr.arpa");
    reverse.validate().expect("reverse zone");
    reverse.name = name("0/26.2.0.192.in-addr.arpa");
    reverse.validate().expect("RFC 2317 zone");

    let mut soa_bounds = zone();
    soa_bounds.soa.expire = 100;
    let error = soa_bounds.validate().expect_err("expiry");
    assert_eq!(error.as_coded_error().params["field"], "soa.expire");
    assert_eq!(error.field_errors()[0].field, "soa.expire");

    let mut signing = zone();
    signing.dnssec.resign_before_days = 20;
    assert!(signing.validate().is_err());
}

#[test]
fn a_dnssec_policy_is_refused_outside_its_bounds() {
    let refused = |validity: u16, resign: u16| {
        let mut zone = zone();
        zone.dnssec.signature_validity_days = validity;
        zone.dnssec.resign_before_days = resign;
        zone.validate()
            .err()
            .map(|error| error.field_errors()[0].field.clone())
    };
    let validity = Some("dnssec.signature_validity_days".to_owned());
    let resign = Some("dnssec.resign_before_days".to_owned());
    assert_eq!(refused(SIGNATURE_VALIDITY_DAYS_MAX, 7), None);
    assert_eq!(refused(SIGNATURE_VALIDITY_DAYS_MAX + 1, 7), validity);
    assert_eq!(refused(u16::MAX, 7), validity);
    assert_eq!(refused(1, 0), None);
    assert_eq!(refused(0, 0), validity);
    assert_eq!(refused(12, 7), None);
    assert_eq!(refused(11, 7), resign);
    assert_eq!(refused(14, 8), None);
    assert_eq!(refused(14, 9), resign);
    assert_eq!(refused(14, 14), resign);
    let mut zone = zone();
    zone.dnssec.signature_validity_days = 11;
    let error = zone.validate().expect_err("refused");
    assert_eq!(
        error.as_coded_error().params["reason"],
        "at most 6 days for a signature validity of 11 days: the validity is at least one \
         and a half times the re-sign time and a day"
    );
}

#[test]
fn rrset_rules_hold() {
    let zone = zone();
    let apex = &zone.name;
    rrset(&zone, "www.example.test", &[a(1), a(2)])
        .check(apex)
        .expect("valid");
    rrset(&zone, "*.example.test", &[a(1)])
        .check(apex)
        .expect("wildcard data");

    let fails = |set: RrSet| code(&set.check(apex).expect_err("refused"));
    assert_eq!(
        fails(rrset(&zone, "www.example.net", &[a(1)])),
        codes::RECORD_INVALID
    );
    assert_eq!(
        fails(rrset(&zone, "www.example.test", &[a(1), a(1)])),
        codes::RECORD_INVALID
    );
    assert_eq!(
        fails(rrset(
            &zone,
            "www.example.test",
            &[cname("a.example.test"), cname("b.example.test")]
        )),
        codes::RECORD_INVALID
    );
    assert_eq!(
        fails(rrset(&zone, "www.example.test", &[soa()])),
        codes::RECORD_INVALID
    );
    assert_eq!(
        fails(rrset(&zone, "example.test", &[cname("a.example.net")])),
        codes::RECORD_INVALID
    );
    assert_eq!(
        fails(rrset(&zone, "*.example.test", &[ns("ns1.example.net")])),
        codes::RECORD_INVALID
    );
    let mut long = rrset(&zone, "www.example.test", &[a(1)]);
    long.ttl = MAX_TTL + 1;
    assert_eq!(fails(long), codes::RECORD_INVALID);
    let mut empty = rrset(&zone, "www.example.test", &[a(1)]);
    empty.rdata.clear();
    assert_eq!(fails(empty), codes::RECORD_INVALID);
    let mut wrong = rrset(&zone, "www.example.test", &[a(1)]);
    wrong.rtype = Rtype::AAAA;
    assert_eq!(fails(wrong), codes::RECORD_INVALID);
    let mut meta = rrset(&zone, "www.example.test", &[a(1)]);
    meta.rtype = Rtype::ANY;
    assert_eq!(fails(meta), codes::RECORD_INVALID);
    let mut ds = rrset(
        &zone,
        "example.test",
        &[RecordData::Ds {
            key_tag: 1,
            algorithm: 13,
            digest_type: 2,
            digest: HexBytes(vec![1; 32]),
        }],
    );
    assert_eq!(fails(ds.clone()), codes::RECORD_INVALID);
    ds.name = name("child.example.test");
    ds.check(apex).expect("DS at a delegation");

    let error = rrset(&zone, "www.example.test", &[soa()])
        .check(apex)
        .expect_err("SOA below the apex");
    let coded = error.to_coded_error();
    assert_eq!(coded.params["name"], "www.example.test");
    assert_eq!(coded.params["type"], "SOA");
}

#[test]
fn node_rules_hold() {
    let zone = zone();
    let apex = &zone.name;
    let www_a = rrset(&zone, "www.example.test", &[a(1)]);
    let www_cname = rrset(&zone, "www.example.test", &[cname("host.example.test")]);
    let error = check_node(apex, [&www_a, &www_cname]).expect_err("CNAME beside data");
    assert_eq!(code(&error), codes::RECORD_CONFLICT);
    let rrsig = rrset(
        &zone,
        "www.example.test",
        &[RecordData::Rrsig {
            type_covered: Rtype::CNAME,
            algorithm: 13,
            labels: 3,
            original_ttl: 300,
            expiration: 2,
            inception: 1,
            key_tag: 1,
            signer: name("example.test"),
            signature: HexBytes(vec![1; 64]),
        }],
    );
    check_node(apex, [&www_cname, &rrsig]).expect("CNAME with its signature");
    assert!(check_node(apex, [&www_a, &www_a]).is_err(), "a type twice");

    let child_ns = rrset(&zone, "child.example.test", &[ns("ns.child.example.test")]);
    let child_glue = rrset(&zone, "child.example.test", &[a(53)]);
    check_node(apex, [&child_ns, &child_glue]).expect("glue at the cut");
    let child_txt = rrset(&zone, "child.example.test", &[RecordData::txt("occluded")]);
    assert_eq!(
        code(&check_node(apex, [&child_ns, &child_txt]).expect_err("data at a cut")),
        codes::RECORD_CONFLICT
    );
    let apex_ns = rrset(&zone, "example.test", &[ns("ns1.example.test")]);
    let apex_txt = rrset(&zone, "example.test", &[RecordData::txt("v=spf1 -all")]);
    check_node(apex, [&apex_ns, &apex_txt]).expect("the apex is no delegation");
    check_node(apex, std::iter::empty()).expect("nothing to check");

    let apex_soa = rrset(&zone, "example.test", &[soa()]);
    check_apex(apex, [&apex_soa, &apex_ns, &www_a]).expect("complete apex");
    assert!(check_apex(apex, [&apex_ns]).is_err());
    assert!(check_apex(apex, [&apex_soa]).is_err());
}

#[test]
fn rrset_keys_order_by_zone_scope_name_and_type() {
    let zone = zone();
    let key = |owner: &str, rtype: Rtype| RrSetKey {
        zone: zone.id,
        scope: ScopeName::DEFAULT,
        name: name(owner),
        rtype,
    };
    let apex_ns = key("example.test", Rtype::NS);
    let apex_soa = key("example.test", Rtype::SOA);
    let www = key("www.example.test", Rtype::A);
    assert!(encode_key(&apex_ns) < encode_key(&apex_soa));
    assert!(encode_key(&apex_soa) < encode_key(&www));
    assert_eq!(decode_key::<RrSetKey>(&encode_key(&www)), Ok(www.clone()));
    let set = rrset(&zone, "www.example.test", &[a(1)]);
    assert_eq!(set.key(), www);
    assert_eq!(set.records().expect("records"), vec![a(1)]);
}

#[test]
fn origins_follow_the_ownership_rules() {
    let strict = UpdatePolicy::default();
    let lenient = UpdatePolicy {
        may_replace_ipam: true,
        ..UpdatePolicy::default()
    };
    assert!(Origin::Manual.may_replace(Origin::Ipam, &strict));
    assert!(Origin::Ipam.may_replace(Origin::Ipam, &strict));
    assert!(!Origin::Ipam.may_replace(Origin::Manual, &strict));
    assert!(!Origin::Dynamic.may_replace(Origin::Ipam, &strict));
    assert!(Origin::Dynamic.may_replace(Origin::Ipam, &lenient));
    assert!(Origin::Dynamic.may_replace(Origin::Manual, &strict));
    assert!(!Origin::Dhcp.may_replace(Origin::Ipam, &strict));
    assert!(!Origin::Manual.may_replace(Origin::Transfer, &lenient));
    assert!(!Origin::Ipam.may_replace(Origin::Transfer, &lenient));
    assert!(Origin::Transfer.may_replace(Origin::Manual, &strict));
    assert_eq!(
        serde_json::to_value(Origin::Dynamic).expect("json"),
        "dynamic"
    );
}

#[test]
fn views_validate_their_rules_and_weights() {
    let zone = zone();
    let mut view = View {
        id: ViewId::generate(),
        name: "internal".to_owned(),
        rules: vec![
            MatchRule::ClientSubnet {
                prefixes: vec!["192.0.2.0/24".parse().expect("net")],
            },
            MatchRule::Transport {
                transports: vec![QueryTransport::Udp, QueryTransport::Dot],
            },
            MatchRule::TimeOfDay {
                from_minute: 1320,
                to_minute: 360,
            },
        ],
        scope_map: vec![ScopeWeight {
            zone: zone.id,
            scope: ScopeName::DEFAULT,
            weight: 100,
        }],
        order: 10,
        recursion: None,
        resolution: None,
        description: None,
    };
    view.validate().expect("valid");
    let json = serde_json::to_value(&view).expect("json");
    assert_eq!(json["rules"][0]["test"], "client_subnet");
    assert_eq!(
        serde_json::from_value::<View>(json.clone()).expect("json"),
        view
    );
    assert!(
        json.get("recursion").is_none(),
        "no recursion list, no field"
    );
    view.recursion = Some(AclId::generate());
    let json = serde_json::to_value(&view).expect("json");
    assert_eq!(serde_json::from_value::<View>(json).expect("json"), view);
    view.recursion = None;
    assert!(MatchRule::minute_in_window(1400, 1320, 360));
    assert!(MatchRule::minute_in_window(100, 1320, 360));
    assert!(!MatchRule::minute_in_window(700, 1320, 360));
    assert!(MatchRule::minute_in_window(700, 600, 720));

    view.scope_map[0].weight = 0;
    assert_eq!(
        code(&view.validate().expect_err("weight")),
        codes::VIEW_INVALID
    );
    view.scope_map[0].weight = 1;
    view.rules.push(MatchRule::Qtype { types: Vec::new() });
    assert!(view.validate().is_err());
    view.rules.pop();
    view.name = " internal".to_owned();
    assert!(view.validate().is_err());
}

#[test]
fn forward_rules_validate_their_transport() {
    let mut rule = ForwardRule {
        id: ForwardRuleId::generate(),
        suffix: DnsName::root(),
        upstreams: vec![Upstream {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            port: None,
            path: None,
        }],
        transport: ForwardTransport::Plain,
        tls_name: None,
        view: None,
        mode: RuleMode::Forward,
        validate: true,
        description: None,
    };
    rule.validate().expect("plain");
    rule.transport = ForwardTransport::Dot;
    assert_eq!(
        code(&rule.validate().expect_err("tls name")),
        codes::FORWARDER_INVALID
    );
    rule.tls_name = Some("resolver.example.net".to_owned());
    rule.validate().expect("dot");
    rule.upstreams[0].path = Some("/dns-query".to_owned());
    assert!(rule.validate().is_err(), "a path is for DoH only");
    rule.transport = ForwardTransport::Doh;
    rule.validate().expect("doh");
    assert_eq!(ForwardTransport::Doh.default_port(), 443);
    rule.upstreams.clear();
    assert!(rule.validate().is_err());
}

#[test]
fn the_root_rule_never_switches_validation_off() {
    let mut rule = ForwardRule {
        id: ForwardRuleId::generate(),
        suffix: DnsName::root(),
        upstreams: vec![Upstream {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            port: None,
            path: None,
        }],
        transport: ForwardTransport::Plain,
        tls_name: None,
        view: None,
        mode: RuleMode::Forward,
        validate: false,
        description: None,
    };
    let error = rule.validate().expect_err("the root validates");
    assert_eq!(code(&error), codes::FORWARDER_INVALID);
    assert_eq!(
        error
            .as_coded_error()
            .params
            .get("field")
            .map(String::as_str),
        Some("validate")
    );
    rule.suffix = name("example.net");
    rule.validate()
        .expect("a suffix below the root may switch it off");
    rule.validate = true;
    rule.suffix = DnsName::root();
    rule.validate().expect("the root with validation on");
}

#[test]
fn acls_decide_by_the_first_match() {
    let key = name("update-key");
    let acl = Acl {
        id: AclId::generate(),
        name: "updaters".to_owned(),
        entries: vec![
            AclEntry::Prefix {
                prefix: "192.0.2.128/25".parse().expect("net"),
                deny: true,
            },
            AclEntry::Prefix {
                prefix: "192.0.2.0/24".parse().expect("net"),
                deny: false,
            },
            AclEntry::Key {
                name: key.clone(),
                deny: false,
            },
        ],
        description: None,
    };
    let ip = |last| IpAddr::V4(Ipv4Addr::new(192, 0, 2, last));
    assert!(acl.allows(ip(10), None));
    assert!(!acl.allows(ip(200), Some(&key)), "the deny comes first");
    assert!(acl.allows("198.51.100.1".parse().expect("ip"), Some(&key)));
    assert!(
        !acl.allows("198.51.100.1".parse().expect("ip"), None),
        "no match refuses"
    );
    let json = serde_json::to_value(&acl).expect("json");
    assert_eq!(json["entries"][2]["kind"], "key");
    assert_eq!(serde_json::from_value::<Acl>(json).expect("json"), acl);
}

#[test]
fn keys_and_lists_round_trip() {
    let key = KeyMeta {
        id: DnsKeyId::generate(),
        name: name("xfr.example.test"),
        algorithm: TsigAlgorithm::default(),
        secret: SecretRef {
            secret: crate::SecretId::generate(),
        },
        description: None,
        created: stamp(),
    };
    let json = serde_json::to_value(&key).expect("json");
    assert_eq!(json["algorithm"], "hmac-sha256");
    assert_eq!(serde_json::from_value::<KeyMeta>(json).expect("json"), key);
    assert_eq!(TsigAlgorithm::HmacSha1.wire_name(), "hmac-sha1");
    assert_eq!(DnssecAlgorithm::Ed25519.number(), 15);

    let mut list = BlockList {
        id: BlockListId::generate(),
        name: "ads".to_owned(),
        kind: ListKind::Block,
        source: ListSource::Url {
            url: "https://lists.example.net/hosts".to_owned(),
        },
        format: ListFormat::Hosts,
        interval_hours: 24,
        action: BlockAction::Redirect {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 80)),
        },
        enabled: true,
        exempt: vec!["192.0.2.10/32".parse().expect("prefix")],
        description: None,
    };
    list.validate().expect("valid");
    let json = serde_json::to_value(&list).expect("json");
    assert_eq!(json["kind"], "block");
    assert_eq!(json["exempt"][0], "192.0.2.10/32");
    let mut bare = json.clone();
    bare.as_object_mut().expect("object").remove("kind");
    bare.as_object_mut().expect("object").remove("exempt");
    let read: BlockList = serde_json::from_value(bare).expect("json");
    assert_eq!((read.kind, read.exempt.len()), (ListKind::Block, 0));
    assert_eq!(
        from_cbor::<BlockList>(&to_cbor(&list).expect("cbor")).expect("cbor"),
        list
    );
    assert_eq!(
        serde_json::to_value(&list).expect("json")["action"]["kind"],
        "redirect"
    );
    for bad in [
        "https://user:secret@lists.example.net/hosts",
        "https://user@lists.example.net/hosts",
        "https:///hosts",
        "https://",
        "lists.example.net/hosts",
    ] {
        list.source = ListSource::Url {
            url: bad.to_owned(),
        };
        let error = list.validate().expect_err(bad);
        assert_eq!(code(&error), codes::LIST_INVALID, "{bad}");
        assert_eq!(
            error
                .as_coded_error()
                .params
                .get("field")
                .map(String::as_str),
            Some("source.url"),
            "{bad}"
        );
    }
    list.source = ListSource::Url {
        url: "ftp://lists.example.net".to_owned(),
    };
    assert_eq!(
        code(&list.validate().expect_err("url")),
        codes::LIST_INVALID
    );
    list.source = ListSource::Upload;
    list.interval_hours = 0;
    assert!(list.validate().is_err());
}

#[test]
fn scopes_cover_the_dns_kinds() {
    assert_eq!(
        DnsScope::required(Action::Read, ObjectKind::Zone),
        Some(DnsScope::Read)
    );
    assert_eq!(
        DnsScope::required(Action::Update, ObjectKind::DnsView),
        Some(DnsScope::Write)
    );
    assert_eq!(
        DnsScope::required(Action::Execute, ObjectKind::Zone),
        Some(DnsScope::Write)
    );
    assert_eq!(
        DnsScope::required(Action::Read, ObjectKind::DnsKey),
        Some(DnsScope::Keys)
    );
    assert_eq!(
        DnsScope::required(Action::Create, ObjectKind::DnsKey),
        Some(DnsScope::Keys)
    );
    assert_eq!(
        DnsScope::required(Action::Administer, ObjectKind::Zone),
        None
    );
    assert_eq!(DnsScope::required(Action::Read, ObjectKind::Prefix), None);
    for kind in OBJECT_KINDS {
        assert!(DnsScope::required(Action::Read, kind).is_some(), "{kind}");
        assert_eq!(ObjectRef::from(ZoneId::generate()).kind, ObjectKind::Zone);
    }
    let names: Vec<&str> = DnsScope::ALL.iter().map(|scope| scope.as_str()).collect();
    assert_eq!(names, ["dns.read", "dns.write", "dns.keys"]);
    assert_eq!(
        serde_json::to_value(DnsScope::Keys).expect("json"),
        "dns.keys"
    );
}

#[test]
fn tables_codes_and_actions_are_in_the_namespace() {
    for table in tables::all() {
        assert_eq!(table.namespace(), "dns", "{table}");
        assert!(!table.is_secret_bearing(), "{table}");
    }
    assert_eq!(tables::RRSETS.name().as_str(), "dns.rrsets");
    assert_eq!(tables::KEYS_META.name().as_str(), "dns.keys.meta");
    let node: Vec<&str> = tables::NODE_TABLES.iter().map(TableName::as_str).collect();
    let all: Vec<&str> = tables::all().iter().map(|table| table.as_str()).collect();
    let controller_only = ["dns.sign_state", "dns.transfer_state", "dns.journal_bytes"];
    let without_controller_only: Vec<&str> = all
        .iter()
        .copied()
        .filter(|table| !controller_only.contains(table))
        .collect();
    assert_eq!(node, without_controller_only);
    // WP10.0: the trust anchors reach a Phase 5 node.
    for table in ["dns.trust_anchors", "dns.ntas", "dns.ntas.by_zone"] {
        assert!(node.contains(&table), "{table}");
    }
    for finding in findings::ALL {
        assert!(
            finding.starts_with("dns.") && is_valid_name(finding),
            "{finding}"
        );
    }
    for code in codes::ALL {
        assert!(code.starts_with("dns.") && is_valid_name(code), "{code}");
    }
    for required in [
        "dns.zone.not_found",
        "dns.zone.exists",
        "dns.record.invalid",
        "dns.record.conflict",
        "dns.key.not_found",
        "dns.update.refused",
        "dns.transfer.refused",
        "dns.module.disabled",
    ] {
        assert!(codes::ALL.contains(&required), "{required}");
    }
    for prefix in [
        "dns.zone.",
        "dns.record.",
        "dns.key.",
        "dns.update.",
        "dns.view.",
        "dns.list.",
    ] {
        assert!(
            audit::ALL
                .iter()
                .any(|action| action.as_str().starts_with(prefix)),
            "{prefix}"
        );
    }
    assert_eq!(TOPIC, "dns");
    assert_eq!([TSIG_PURPOSE, DNSSEC_PURPOSE], ["tsig", "dnssec"]);
}

use crate::names::TableName;

#[test]
fn addresses_in_tagged_enums_round_trip_in_cbor_and_json() {
    let acl = Acl {
        id: AclId::generate(),
        name: "secondaries".to_owned(),
        entries: vec![
            AclEntry::Prefix {
                prefix: "192.0.2.0/24".parse().expect("prefix"),
                deny: false,
            },
            AclEntry::Prefix {
                prefix: "2001:db8::/32".parse().expect("prefix"),
                deny: true,
            },
        ],
        description: None,
    };
    assert_eq!(
        from_cbor::<Acl>(&to_cbor(&acl).expect("cbor")).expect("cbor"),
        acl
    );
    let json = serde_json::to_value(&acl).expect("json");
    assert_eq!(json["entries"][0]["prefix"], "192.0.2.0/24");
    assert_eq!(serde_json::from_value::<Acl>(json).expect("json"), acl);

    let rules = vec![
        MatchRule::ClientSubnet {
            prefixes: vec!["198.51.100.0/24".parse().expect("prefix")],
        },
        MatchRule::Interface {
            addresses: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))],
        },
    ];
    assert_eq!(
        from_cbor::<Vec<MatchRule>>(&to_cbor(&rules).expect("cbor")).expect("cbor"),
        rules
    );
    let redirect = BlockAction::Redirect {
        address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 80)),
    };
    assert_eq!(
        from_cbor::<BlockAction>(&to_cbor(&redirect).expect("cbor")).expect("cbor"),
        redirect
    );
    assert_eq!(
        serde_json::to_value(&redirect).expect("json")["address"],
        "192.0.2.80"
    );
}

fn list(entries: Vec<AclEntry>) -> Acl {
    Acl {
        id: AclId::generate(),
        name: "list".to_owned(),
        entries,
        description: None,
    }
}

fn prefix(text: &str, deny: bool) -> AclEntry {
    AclEntry::Prefix {
        prefix: text.parse().expect("prefix"),
        deny,
    }
}

#[test]
fn a_list_decides_by_its_first_matching_entry() {
    let acl = list(vec![
        prefix("192.0.2.66/32", true),
        prefix("192.0.2.0/24", false),
    ]);
    let inside = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
    let denied = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 66));
    let outside = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    assert_eq!(acl.decide(inside, None), Some(true));
    assert_eq!(acl.decide(denied, None), Some(false));
    assert_eq!(acl.decide(outside, None), None);
    for client in [inside, denied, outside] {
        assert_eq!(
            acl.allows(client, None),
            acl.decide(client, None) == Some(true)
        );
    }
}

/// Deny wins: a list whose first matching entry is a deny refuses the request, whatever
/// another list says; a list that does not match has no say.
#[test]
fn lists_combine_with_deny_wins() {
    let deny_one = list(vec![prefix("192.0.2.66/32", true)]);
    let allow_net = list(vec![prefix("192.0.2.0/24", false)]);
    let allow_any = list(vec![AclEntry::Any { deny: false }]);
    let denied = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 66));
    let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
    let outside = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let both = [&deny_one, &allow_net];
    let decide = |client| move |acl: &Acl| acl.decide(client, None);
    assert!(
        !lists_allow(both, decide(denied)),
        "the deny in one list wins"
    );
    assert!(
        !lists_allow([&allow_net, &deny_one], decide(denied)),
        "in any order"
    );
    assert!(
        lists_allow(both, decide(other)),
        "the deny list does not match: no say"
    );
    assert!(
        !lists_allow(both, decide(outside)),
        "no match anywhere refuses"
    );
    assert!(lists_allow([&allow_any], decide(outside)));
    assert!(!lists_allow(std::iter::empty::<&Acl>(), decide(other)));
}

/// RFC 9276: the signer takes at most 150 extra NSEC3 iterations and a salt that fits the
/// record.
#[test]
fn nsec3_settings_are_bounded() {
    use crate::serde_util::HexBytes;
    let mut zone = Zone {
        dnssec: DnssecPolicy {
            denial: Denial::Nsec3 {
                iterations: NSEC3_ITERATIONS_MAX,
                salt: HexBytes(vec![0xab; 8]),
            },
            ..DnssecPolicy::default()
        },
        ..zone()
    };
    zone.validate().expect("150 iterations");
    zone.dnssec.denial = Denial::Nsec3 {
        iterations: NSEC3_ITERATIONS_MAX + 1,
        salt: HexBytes(Vec::new()),
    };
    let error = zone.validate().expect_err("151 iterations");
    assert!(
        format!("{error:?}").contains("dnssec.denial.iterations"),
        "{error:?}"
    );
    zone.dnssec.denial = Denial::Nsec3 {
        iterations: 0,
        salt: HexBytes(vec![0; 256]),
    };
    assert!(zone.validate().is_err(), "a salt of 256 octets");
}

/// The stored form of a transfer stamp is fixed: these bytes are what format 6 holds, and
/// a reader ignores a field a later version adds.
#[test]
fn a_transfer_stamp_keeps_its_stored_bytes() {
    #[derive(serde::Serialize)]
    struct Later<'a> {
        zone: ZoneId,
        serial: u32,
        refreshed: Timestamp,
        primary: &'a str,
    }
    let stamp = TransferStamp {
        zone: ZoneId::from_uuid(uuid::Uuid::from_u128(
            0x0190_0000_0000_7000_8000_0000_0000_0001,
        )),
        serial: 2_026_111_201,
        refreshed: "2026-11-12T08:00:00Z".parse().expect("time"),
    };
    let bytes = tables::TRANSFER_STATE.encode(&stamp).expect("encode");
    assert_eq!(crate::serde_util::to_hex(&bytes), GOLDEN_TRANSFER_STAMP);
    assert_eq!(
        tables::TRANSFER_STATE.decode(&bytes).expect("decode"),
        stamp
    );
    let later = to_cbor(&Later {
        zone: stamp.zone,
        serial: stamp.serial,
        refreshed: stamp.refreshed,
        primary: "192.0.2.53:53",
    })
    .expect("encode");
    assert_eq!(
        tables::TRANSFER_STATE.decode(&later).expect("decode"),
        stamp,
        "an unknown field is ignored"
    );
}

/// A map of three fields: `zone` (16 octets), `serial` (u32) and `refreshed` (RFC 3339 text).
const GOLDEN_TRANSFER_STAMP: &str = "a3647a6f6e6550019000000000700080000000000000016673657269616c1a78c400e16972656672657368656474323032362d31312d31325430383a30303a30305a";

/// The answer of `POST /dns/zones/{id}/compare` is the shared fixture that the takeover
/// script's tests read: every state, the fields of each, `null` where a value is absent.
#[test]
fn the_compare_report_is_the_takeover_scripts_fixture() {
    const FIXTURE: &str =
        include_str!("../../../../deploy/windows/takeover/tests/fixtures/zone-compare-report.json");
    let controller = |n: u8, state, serial, detail: Option<&str>| ControllerCompare {
        name: format!("dc{n}.corp.example.test"),
        address: (state != CompareState::NotTried)
            .then(|| IpAddr::V4(Ipv4Addr::new(192, 0, 2, if n == 4 { 15 } else { 10 + n }))),
        state,
        serial,
        detail: detail.map(str::to_owned),
        only_controller: 0,
        only_tenko: 0,
        differences: Vec::new(),
    };
    let difference = |side, data: &str| CompareDifference {
        name: DnsName::new("t3.corp.example.test").expect("a name"),
        rtype: "TXT".to_owned(),
        side,
        ttl: 3600,
        data: data.to_owned(),
    };
    let mut differs = controller(2, CompareState::Differs, Some(2_026_120_202), None);
    (differs.only_controller, differs.only_tenko) = (1, 1);
    differs.differences = vec![
        difference(CompareSide::Controller, r#""x" "a\226\130\172b""#),
        difference(CompareSide::Tenko, r#""x" "a\128b""#),
    ];
    let report = ZoneCompareReport {
        zone: "0190d1c2-0000-7000-8000-000000000001"
            .parse()
            .expect("an id"),
        serial: Some(2_026_120_201),
        revision: Revision(4711),
        equal: false,
        controllers: vec![
            controller(1, CompareState::Equal, Some(2_026_120_201), None),
            differs,
            controller(
                3,
                CompareState::Refused,
                None,
                Some("192.0.2.13:53 refused the transfer (RCODE 5)"),
            ),
            controller(
                4,
                CompareState::Failed,
                None,
                Some("no connection to 192.0.2.15:53 in time"),
            ),
            controller(5, CompareState::NotTried, None, None),
        ],
    };
    let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("JSON");
    assert_eq!(serde_json::to_value(&report).expect("JSON"), fixture);
    let read: ZoneCompareReport = serde_json::from_value(fixture).expect("a report");
    assert_eq!(read, report);
}
