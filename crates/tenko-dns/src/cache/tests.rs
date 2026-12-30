use std::time::{Duration, Instant};

use tenko_core::dns::{ForwardRuleId, ViewId};

use super::*;

const A: u16 = 1;
const SOA: u16 = 6;
const AAAA: u16 = 28;

fn wire_name(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in text.split('.').filter(|label| !label.is_empty()) {
        out.push(u8::try_from(label.len()).expect("label"));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// A record: its owner as a pointer to the question, type, TTL and data.
struct Rec {
    rtype: u16,
    ttl: u32,
    data: Vec<u8>,
}

fn a(last: u8, ttl: u32) -> Rec {
    Rec {
        rtype: A,
        ttl,
        data: vec![192, 0, 2, last],
    }
}

fn soa(ttl: u32, minimum: u32) -> Rec {
    let mut data = wire_name("ns1.example.test");
    data.extend_from_slice(&wire_name("hostmaster.example.test"));
    for value in [1u32, 3600, 900, 1_209_600, minimum] {
        data.extend_from_slice(&value.to_be_bytes());
    }
    Rec {
        rtype: SOA,
        ttl,
        data,
    }
}

/// An upstream answer to `qname`/`qtype` with `rcode`, the answer and authority records,
/// and an OPT record at the end when `opt`.
fn upstream(
    qname: &str,
    qtype: u16,
    rcode: u8,
    answer: &[Rec],
    authority: &[Rec],
    opt: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x4242u16.to_be_bytes());
    out.push(0x81);
    out.push(0x80 | rcode);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&u16::try_from(answer.len()).expect("count").to_be_bytes());
    out.extend_from_slice(&u16::try_from(authority.len()).expect("count").to_be_bytes());
    out.extend_from_slice(&u16::from(opt).to_be_bytes());
    out.extend_from_slice(&wire_name(qname));
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    for record in answer.iter().chain(authority) {
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&record.rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&record.ttl.to_be_bytes());
        out.extend_from_slice(&u16::try_from(record.data.len()).expect("len").to_be_bytes());
        out.extend_from_slice(&record.data);
    }
    if opt {
        out.push(0);
        out.extend_from_slice(&TYPE_OPT.to_be_bytes());
        out.extend_from_slice(&4096u16.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0x80, 0]);
        out.extend_from_slice(&[0, 0]);
    }
    out
}

/// A client's query in the case it typed.
fn query(qname: &str, qtype: u16, edns: Option<u16>) -> Vec<u8> {
    let mut out = Vec::new();
    wire::write_query(&mut out, 0x1234, qname, qtype, edns);
    out
}

fn client(message: &[u8], edns: Option<ClientEdns>, max_len: usize) -> Client<'_> {
    Client {
        message,
        question_end: wire::questions_end(message, 1).expect("question"),
        id: 0x1234,
        rd: true,
        cd: false,
        ad: false,
        edns,
        max_len,
    }
}

fn key(qname: &str, qtype: u16) -> CacheKey {
    CacheKey::new(None, &wire_name(qname), qtype, 1)
}

fn ttls(message: &[u8]) -> Vec<u32> {
    let header = wire::parse_header(message).expect("header");
    let mut pos = wire::questions_end(message, 1).expect("question");
    let mut out = Vec::new();
    let total = header.ancount + header.nscount + header.arcount;
    for _ in 0..total {
        let record = wire::read_record(message, pos).expect("record");
        if record.rtype != TYPE_OPT {
            out.push(record.ttl);
        }
        pos = record.end();
    }
    out
}

fn small(entries: usize) -> Cache {
    Cache::new(CacheSettings {
        entries,
        ..CacheSettings::default()
    })
}

#[test]
fn a_key_reads_back_its_parts() {
    let view = ViewId::generate();
    let name = wire_name("www.example.test");
    let key = CacheKey::new(Some(view), &name, AAAA, 1);
    assert_eq!(key.qname(), &name[..]);
    assert_eq!((key.qtype(), key.qclass()), (AAAA, 1));
    assert_eq!(key.view(), Some(view));
    assert_eq!(CacheKey::from_bytes(key.as_bytes()).qtype(), AAAA);
    assert_eq!(CacheKey::from_bytes(key.as_bytes()).view(), Some(view));
    let plain = CacheKey::new(None, &name, A, 1);
    assert_eq!(plain.view(), None);
    assert_eq!(CacheKey::from_bytes(plain.as_bytes()).qname(), &name[..]);
    assert_ne!(plain.as_bytes(), key.as_bytes());
}

#[test]
fn a_hit_answers_with_the_client_id_case_and_lowered_ttls() {
    let cache = small(100);
    let now = Instant::now();
    let message = upstream("www.example.test", A, 0, &[a(1, 300)], &[], false);
    assert!(cache.insert(&key("www.example.test", A), &message, now, None));
    assert_eq!(cache.len(), 1);
    let asked = query("WWW.Example.TEST", A, None);
    let mut out = Vec::with_capacity(MAX_MESSAGE);
    let hit = cache.answer(
        &key("www.example.test", A),
        now + Duration::from_secs(10),
        &client(&asked, None, 512),
        &mut out,
    );
    assert_eq!(
        hit,
        Hit::Fresh {
            rcode: 0,
            state: SecurityState::Unvalidated
        }
    );
    let header = wire::parse_header(&out).expect("header");
    assert_eq!(header.id, 0x1234);
    assert!(header.qr && header.ra && header.rd);
    assert!(!header.aa && !header.ad && !header.tc);
    assert_eq!((header.ancount, header.arcount), (1, 0));
    let end = wire::questions_end(&out, 1).expect("question");
    assert_eq!(
        &out[HEADER_LEN..end],
        &asked[HEADER_LEN..end],
        "the client's case"
    );
    assert_eq!(ttls(&out), vec![290]);
}

const MAX_MESSAGE: usize = 65_535;

#[test]
fn an_expired_entry_answers_stale_with_ttl_30_within_the_window() {
    let cache = Cache::new(CacheSettings {
        entries: 100,
        stale: Duration::from_secs(600),
        ..CacheSettings::default()
    });
    let now = Instant::now();
    let message = upstream("www.example.test", A, 0, &[a(1, 300)], &[], false);
    let key = key("www.example.test", A);
    assert!(cache.insert(&key, &message, now, None));
    let asked = query("www.example.test", A, None);
    let mut out = Vec::new();
    let later = now + Duration::from_secs(301);
    assert_eq!(
        cache.answer(&key, later, &client(&asked, None, 512), &mut out),
        Hit::Expired
    );
    assert!(cache.has_stale(&key, later));
    assert_eq!(
        cache.answer_stale(&key, later, &client(&asked, None, 512), &mut out),
        Some(0)
    );
    assert_eq!(ttls(&out), vec![STALE_TTL]);
    // A fresh entry answers through the stale path with its real TTL.
    assert_eq!(
        cache.answer_stale(
            &key,
            now + Duration::from_secs(100),
            &client(&asked, None, 512),
            &mut out
        ),
        Some(0)
    );
    assert_eq!(ttls(&out), vec![200]);
    let gone = now + Duration::from_secs(300 + 600);
    assert!(!cache.has_stale(&key, gone));
    assert_eq!(
        cache.answer_stale(&key, gone, &client(&asked, None, 512), &mut out),
        None
    );
    assert_eq!(cache.purge(gone), 1);
    assert!(cache.is_empty());
}

#[test]
fn negative_answers_live_for_the_soa_minimum() {
    let cache = small(100);
    let now = Instant::now();
    let nx = upstream("nohost.example.test", A, 3, &[], &[soa(3600, 60)], false);
    let nx_key = key("nohost.example.test", A);
    assert!(cache.insert(&nx_key, &nx, now, None));
    let asked = query("nohost.example.test", A, None);
    let mut out = Vec::new();
    assert_eq!(
        cache.answer(
            &nx_key,
            now + Duration::from_secs(59),
            &client(&asked, None, 512),
            &mut out
        ),
        Hit::Fresh {
            rcode: 3,
            state: SecurityState::Unvalidated
        }
    );
    assert_eq!(
        ttls(&out),
        vec![1],
        "the SOA's TTL is cut to the remaining lifetime"
    );
    assert_eq!(
        cache.answer(
            &nx_key,
            now + Duration::from_secs(61),
            &client(&asked, None, 512),
            &mut out
        ),
        Hit::Expired
    );
    // NODATA: NOERROR without answers, with an SOA whose TTL is the smaller.
    let nodata = upstream("www.example.test", AAAA, 0, &[], &[soa(30, 600)], false);
    let nodata_key = key("www.example.test", AAAA);
    assert!(cache.insert(&nodata_key, &nodata, now, None));
    let asked = query("www.example.test", AAAA, None);
    assert_eq!(
        cache.answer(
            &nodata_key,
            now + Duration::from_secs(29),
            &client(&asked, None, 512),
            &mut out
        ),
        Hit::Fresh {
            rcode: 0,
            state: SecurityState::Unvalidated
        }
    );
    assert_eq!(
        cache.answer(
            &nodata_key,
            now + Duration::from_secs(31),
            &client(&asked, None, 512),
            &mut out
        ),
        Hit::Expired
    );
}

const NS: u16 = 2;
const CNAME: u16 = 5;
const DNAME: u16 = 39;
const ANY: u16 = 255;

/// An alias record of `rtype` (CNAME or DNAME) to a name that does not exist.
fn alias(rtype: u16, ttl: u32) -> Rec {
    Rec {
        rtype,
        ttl,
        data: wire_name("gone.example.test"),
    }
}

/// Inserts `message`, the answer to `qname`/`qtype`, at `now`.
fn put(cache: &Cache, qname: &str, qtype: u16, message: &[u8], now: Instant) {
    assert!(cache.insert(&key(qname, qtype), message, now, None));
}

/// Whether the entry of `qname`/`qtype` still answers fresh `after` seconds past `now`.
fn fresh(cache: &Cache, qname: &str, qtype: u16, now: Instant, after: u64) -> bool {
    let asked = query(qname, qtype, None);
    let mut out = Vec::new();
    matches!(
        cache.answer(
            &key(qname, qtype),
            now + Duration::from_secs(after),
            &client(&asked, None, 512),
            &mut out
        ),
        Hit::Fresh { .. }
    )
}

#[test]
fn a_denial_behind_an_alias_lives_no_longer_than_the_alias() {
    let cache = small(100);
    let now = Instant::now();
    // NXDOMAIN behind a CNAME of TTL 30; the SOA's negative time is 600.
    let nx = upstream(
        "www.example.test",
        A,
        3,
        &[alias(CNAME, 30)],
        &[soa(3600, 600)],
        false,
    );
    put(&cache, "www.example.test", A, &nx, now);
    assert!(fresh(&cache, "www.example.test", A, now, 29));
    assert!(!fresh(&cache, "www.example.test", A, now, 31));
    // Two links: the shorter one counts.
    let chain = upstream(
        "ftp.example.test",
        A,
        3,
        &[alias(CNAME, 300), alias(CNAME, 20)],
        &[soa(3600, 600)],
        false,
    );
    put(&cache, "ftp.example.test", A, &chain, now);
    assert!(fresh(&cache, "ftp.example.test", A, now, 19));
    assert!(!fresh(&cache, "ftp.example.test", A, now, 21));
    // A DNAME and the CNAME made from it: the DNAME is the shorter.
    let dname = upstream(
        "mail.example.test",
        A,
        3,
        &[alias(DNAME, 40), alias(CNAME, 3600)],
        &[soa(3600, 600)],
        false,
    );
    put(&cache, "mail.example.test", A, &dname, now);
    assert!(fresh(&cache, "mail.example.test", A, now, 39));
    assert!(!fresh(&cache, "mail.example.test", A, now, 41));
    // NODATA behind a CNAME of TTL 30.
    let nodata = upstream(
        "www.example.test",
        AAAA,
        0,
        &[alias(CNAME, 30)],
        &[soa(3600, 600)],
        false,
    );
    put(&cache, "www.example.test", AAAA, &nodata, now);
    assert!(fresh(&cache, "www.example.test", AAAA, now, 29));
    assert!(!fresh(&cache, "www.example.test", AAAA, now, 31));
}

#[test]
fn a_denial_behind_an_alias_lives_no_longer_than_the_negative_time() {
    let defaults = small(100);
    let cache = Cache::new(CacheSettings {
        entries: 100,
        negative_ttl: 45,
        ..CacheSettings::default()
    });
    let now = Instant::now();
    for (rcode, qtype) in [(3, A), (0, AAAA)] {
        // The SOA's negative time (60) is shorter than the alias (3600).
        let short = upstream(
            "www.example.test",
            qtype,
            rcode,
            &[alias(CNAME, 3600)],
            &[soa(3600, 60)],
            false,
        );
        put(&defaults, "www.example.test", qtype, &short, now);
        assert!(fresh(&defaults, "www.example.test", qtype, now, 59));
        assert!(
            !fresh(&defaults, "www.example.test", qtype, now, 61),
            "RCODE {rcode}: the SOA's negative time caps the alias"
        );
        // `negative_ttl` (45) is shorter than both.
        let long = upstream(
            "ftp.example.test",
            qtype,
            rcode,
            &[alias(CNAME, 3600)],
            &[soa(3600, 600)],
            false,
        );
        put(&cache, "ftp.example.test", qtype, &long, now);
        assert!(fresh(&cache, "ftp.example.test", qtype, now, 44));
        assert!(
            !fresh(&cache, "ftp.example.test", qtype, now, 46),
            "RCODE {rcode}: negative_ttl caps the alias"
        );
    }
}

#[test]
fn an_answer_with_data_or_without_an_soa_and_a_plain_denial_live_as_before() {
    let cache = small(100);
    let now = Instant::now();
    // A chain that ends in data lives the smallest TTL of its records, past the SOA's
    // negative time.
    let data = upstream(
        "www.example.test",
        A,
        0,
        &[alias(CNAME, 300), a(1, 300)],
        &[soa(3600, 60)],
        false,
    );
    put(&cache, "www.example.test", A, &data, now);
    assert!(fresh(&cache, "www.example.test", A, now, 299));
    assert!(!fresh(&cache, "www.example.test", A, now, 301));
    // Any record answers ANY.
    let any = upstream(
        "www.example.test",
        ANY,
        0,
        &[a(1, 300)],
        &[soa(3600, 60)],
        false,
    );
    put(&cache, "www.example.test", ANY, &any, now);
    assert!(fresh(&cache, "www.example.test", ANY, now, 299));
    // A chain that stops without an SOA is an answer of its own, for the alias's TTL.
    let stopped = upstream("ftp.example.test", A, 0, &[alias(CNAME, 300)], &[], false);
    put(&cache, "ftp.example.test", A, &stopped, now);
    assert!(fresh(&cache, "ftp.example.test", A, now, 299));
    assert!(!fresh(&cache, "ftp.example.test", A, now, 301));
    // A denial without an alias lives the SOA's negative time, whatever else the
    // authority section holds.
    for (rcode, qtype) in [(3, A), (0, AAAA)] {
        let ns = Rec {
            rtype: NS,
            ttl: 30,
            data: wire_name("ns1.example.test"),
        };
        let plain = upstream(
            "mail.example.test",
            qtype,
            rcode,
            &[],
            &[soa(3600, 600), ns],
            false,
        );
        put(&cache, "mail.example.test", qtype, &plain, now);
        assert!(
            fresh(&cache, "mail.example.test", qtype, now, 599),
            "RCODE {rcode}"
        );
        assert!(!fresh(&cache, "mail.example.test", qtype, now, 601));
    }
}

#[test]
fn what_is_not_cached() {
    let cache = small(100);
    let now = Instant::now();
    let k = key("www.example.test", A);
    // A negative answer without an SOA (RFC 2308 section 5).
    assert!(!cache.insert(
        &k,
        &upstream("www.example.test", A, 3, &[], &[], false),
        now,
        None
    ));
    // SERVFAIL and REFUSED.
    assert!(!cache.insert(
        &k,
        &upstream("www.example.test", A, 2, &[], &[], false),
        now,
        None
    ));
    assert!(!cache.insert(
        &k,
        &upstream("www.example.test", A, 5, &[], &[], false),
        now,
        None
    ));
    // A truncated answer.
    let mut truncated = upstream("www.example.test", A, 0, &[a(1, 300)], &[], false);
    truncated[2] |= 0x02;
    assert!(!cache.insert(&k, &truncated, now, None));
    // TTL 0.
    assert!(!cache.insert(
        &k,
        &upstream("www.example.test", A, 0, &[a(1, 0)], &[], false),
        now,
        None
    ));
    // A query, not an answer.
    assert!(!cache.insert(&k, &query("www.example.test", A, None), now, None));
    assert!(cache.is_empty());
    // A zero negative TTL keeps no negative entries.
    let no_negative = Cache::new(CacheSettings {
        negative_ttl: 0,
        ..CacheSettings::default()
    });
    assert!(!no_negative.insert(
        &k,
        &upstream("www.example.test", A, 3, &[], &[soa(300, 300)], false),
        now,
        None
    ));
}

#[test]
fn lifetimes_are_capped() {
    let cache = Cache::new(CacheSettings {
        entries: 100,
        max_ttl: 600,
        negative_ttl: 20,
        ..CacheSettings::default()
    });
    let now = Instant::now();
    let long = upstream("www.example.test", A, 0, &[a(1, 100_000)], &[], false);
    let k = key("www.example.test", A);
    assert!(cache.insert(&k, &long, now, None));
    let asked = query("www.example.test", A, None);
    let mut out = Vec::new();
    cache.answer(&k, now, &client(&asked, None, 512), &mut out);
    assert_eq!(ttls(&out), vec![600]);
    assert_eq!(
        cache.answer(
            &k,
            now + Duration::from_secs(601),
            &client(&asked, None, 512),
            &mut out
        ),
        Hit::Expired
    );
    let nx = upstream("nohost.example.test", A, 3, &[], &[soa(3600, 3600)], false);
    let nx_key = key("nohost.example.test", A);
    assert!(cache.insert(&nx_key, &nx, now, None));
    let asked = query("nohost.example.test", A, None);
    assert_eq!(
        cache.answer(
            &nx_key,
            now + Duration::from_secs(21),
            &client(&asked, None, 512),
            &mut out
        ),
        Hit::Expired
    );
}

#[test]
fn the_upstream_opt_is_replaced_by_this_nodes_with_the_cookie() {
    let cache = small(100);
    let now = Instant::now();
    let message = upstream("www.example.test", A, 0, &[a(1, 300)], &[], true);
    let k = key("www.example.test", A);
    assert!(cache.insert(&k, &message, now, None));
    let asked = query("www.example.test", A, Some(1232));
    let cookie = [7u8; 24];
    let edns = ClientEdns {
        udp_size: 1232,
        dnssec_ok: true,
        cookie: Some(cookie),
    };
    let mut out = Vec::new();
    cache.answer(&k, now, &client(&asked, Some(edns), 1232), &mut out);
    let header = wire::parse_header(&out).expect("header");
    assert_eq!((header.ancount, header.arcount), (1, 1));
    let mut pos = wire::questions_end(&out, 1).expect("question");
    pos = wire::read_record(&out, pos).expect("answer").end();
    let opt = wire::read_record(&out, pos).expect("opt");
    assert_eq!((opt.rtype, opt.class), (TYPE_OPT, 1232));
    assert_eq!(opt.ttl & 0x8000, 0x8000, "DO echoed");
    let data = opt.data(&out);
    assert_eq!(&data[..4], &[0, 10, 0, 24]);
    assert_eq!(&data[4..], &cookie);
    assert_eq!(opt.end(), out.len());
    // Without EDNS from the client: no OPT record at all.
    let plain = query("www.example.test", A, None);
    cache.answer(&k, now, &client(&plain, None, 512), &mut out);
    assert_eq!(wire::parse_header(&out).expect("header").arcount, 0);
}

#[test]
fn an_answer_over_the_clients_limit_is_cut_with_tc() {
    let cache = small(100);
    let now = Instant::now();
    let records: Vec<Rec> = (1..=40).map(|last| a(last, 300)).collect();
    let message = upstream("www.example.test", A, 0, &records, &[], false);
    let k = key("www.example.test", A);
    assert!(cache.insert(&k, &message, now, None));
    let asked = query("www.example.test", A, None);
    let mut out = Vec::new();
    assert_eq!(
        cache.answer(&k, now, &client(&asked, None, 512), &mut out),
        Hit::Fresh {
            rcode: 0,
            state: SecurityState::Unvalidated
        }
    );
    let header = wire::parse_header(&out).expect("header");
    assert!(header.tc);
    assert_eq!((header.ancount, header.nscount, header.arcount), (0, 0, 0));
    assert_eq!(out.len(), wire::questions_end(&asked, 1).expect("question"));
    cache.answer(&k, now, &client(&asked, None, MAX_MESSAGE), &mut out);
    assert_eq!(wire::parse_header(&out).expect("header").ancount, 40);
}

#[test]
fn the_entry_bound_holds_and_the_least_recently_used_goes_first() {
    let cache = small(2);
    let now = Instant::now();
    let asked = query("a.example.test", A, None);
    let mut out = Vec::new();
    for name in ["a.example.test", "b.example.test"] {
        assert!(cache.insert(
            &key(name, A),
            &upstream(name, A, 0, &[a(1, 300)], &[], false),
            now,
            None
        ));
    }
    assert_eq!(
        cache.answer(
            &key("a.example.test", A),
            now,
            &client(&asked, None, 512),
            &mut out
        ),
        Hit::Fresh {
            rcode: 0,
            state: SecurityState::Unvalidated
        }
    );
    let name = "c.example.test";
    assert!(cache.insert(
        &key(name, A),
        &upstream(name, A, 0, &[a(1, 300)], &[], false),
        now,
        None
    ));
    assert_eq!(cache.len(), 2);
    assert!(cache.has_stale(&key("a.example.test", A), now));
    assert!(
        !cache.has_stale(&key("b.example.test", A), now),
        "b was least recently used"
    );

    for entries in [300, 10_000] {
        let cache = small(entries);
        for index in 0..entries * 3 {
            let name = format!("host-{index}.example.test");
            cache.insert(
                &key(&name, A),
                &upstream(&name, A, 0, &[a(1, 300)], &[], false),
                now,
                None,
            );
        }
        let stats = cache.stats();
        assert!(
            cache.len() <= entries,
            "{} entries held of {entries}",
            cache.len()
        );
        assert!(stats.max_entries <= entries);
        assert!(
            cache.len() >= entries * 9 / 10,
            "the shards are used evenly"
        );
        assert_eq!(stats.entries, cache.len());
    }
}

#[test]
fn the_byte_bound_holds() {
    let cache = Cache::new(CacheSettings {
        entries: 100_000,
        max_bytes: 64 * 1024,
        ..CacheSettings::default()
    });
    let now = Instant::now();
    for index in 0..5_000 {
        let name = format!("host-{index}.example.test");
        cache.insert(
            &key(&name, A),
            &upstream(&name, A, 0, &[a(1, 300)], &[], false),
            now,
            None,
        );
    }
    let stats = cache.stats();
    assert!(stats.bytes <= 64 * 1024, "{} octets", stats.bytes);
    assert!(stats.entries > 50);
}

#[test]
fn views_keep_entries_apart_and_do_and_cd_do_not() {
    let cache = small(100);
    let now = Instant::now();
    let name = wire_name("www.example.test");
    let view = ViewId::generate();
    let message = upstream("www.example.test", A, 0, &[a(1, 300)], &[], false);
    assert!(cache.insert(&CacheKey::new(Some(view), &name, A, 1), &message, now, None));
    let asked = query("www.example.test", A, None);
    let mut out = Vec::new();
    for other in [
        CacheKey::new(None, &name, A, 1),
        CacheKey::new(Some(ViewId::generate()), &name, A, 1),
        CacheKey::new(Some(view), &name, AAAA, 1),
    ] {
        assert_eq!(
            cache.answer(&other, now, &client(&asked, None, 512), &mut out),
            Hit::Miss
        );
    }
    // One entry for every combination of the client's DO and CD bits.
    let asked_do = query("www.example.test", A, Some(1232));
    for (dnssec_ok, cd) in [(false, true), (true, false), (true, true)] {
        let mut asking = client(&asked_do, Some(edns(dnssec_ok)), 1232);
        asking.cd = cd;
        assert_eq!(
            cache.answer(
                &CacheKey::new(Some(view), &name, A, 1),
                now,
                &asking,
                &mut out
            ),
            Hit::Fresh {
                rcode: 0,
                state: SecurityState::Unvalidated
            }
        );
        assert_eq!(out[3] & 0x10 != 0, cd, "CD echoed");
    }
    assert_eq!(
        cache.answer(
            &CacheKey::new(Some(view), &name, A, 1),
            now,
            &client(&asked, None, 512),
            &mut out
        ),
        Hit::Fresh {
            rcode: 0,
            state: SecurityState::Unvalidated
        }
    );
}

#[test]
fn a_popular_entry_near_its_end_is_queued_for_prefetch_once() {
    let cache = small(100);
    let now = Instant::now();
    let rule = ForwardRuleId::generate();
    let k = key("www.example.test", A);
    let message = upstream("www.example.test", A, 0, &[a(1, 100)], &[], false);
    assert!(cache.insert(&k, &message, now, Some(rule)));
    let asked = query("www.example.test", A, None);
    let mut out = Vec::new();
    cache.answer(
        &k,
        now + Duration::from_secs(50),
        &client(&asked, None, 512),
        &mut out,
    );
    assert!(
        cache.take_prefetch().is_empty(),
        "half its lifetime is left"
    );
    cache.answer(
        &k,
        now + Duration::from_secs(95),
        &client(&asked, None, 512),
        &mut out,
    );
    cache.answer(
        &k,
        now + Duration::from_secs(96),
        &client(&asked, None, 512),
        &mut out,
    );
    let queued = cache.take_prefetch();
    assert_eq!(queued.len(), 1, "queued once");
    assert_eq!(queued[0].0.qname(), k.qname());
    assert_eq!(queued[0].1, Some(rule));
    cache.answer(
        &k,
        now + Duration::from_secs(97),
        &client(&asked, None, 512),
        &mut out,
    );
    assert!(cache.take_prefetch().is_empty());
    cache.prefetch_failed(&k);
    cache.answer(
        &k,
        now + Duration::from_secs(98),
        &client(&asked, None, 512),
        &mut out,
    );
    assert_eq!(
        cache.take_prefetch().len(),
        1,
        "queued again after a failed prefetch"
    );
    // A short TTL is not prefetched.
    let short = key("short.example.test", A);
    let asked = query("short.example.test", A, None);
    cache.insert(
        &short,
        &upstream("short.example.test", A, 0, &[a(1, 5)], &[], false),
        now,
        None,
    );
    cache.answer(
        &short,
        now + Duration::from_secs(4),
        &client(&asked, None, 512),
        &mut out,
    );
    assert!(cache.take_prefetch().is_empty());
    // Without prefetch nothing is queued.
    let off = Cache::new(CacheSettings {
        prefetch: false,
        ..CacheSettings::default()
    });
    off.insert(&k, &message, now, None);
    let asked = query("www.example.test", A, None);
    off.answer(
        &k,
        now + Duration::from_secs(95),
        &client(&asked, None, 512),
        &mut out,
    );
    assert!(off.take_prefetch().is_empty());
}

#[test]
fn a_flush_removes_everything_or_a_suffix() {
    let cache = small(100);
    let now = Instant::now();
    for name in ["www.example.test", "api.example.test", "www.example.net"] {
        assert!(cache.insert(
            &key(name, A),
            &upstream(name, A, 0, &[a(1, 300)], &[], false),
            now,
            None
        ));
    }
    assert_eq!(cache.flush(Some(&wire_name("example.test"))).entries, 2);
    assert_eq!(cache.len(), 1);
    assert!(cache.has_stale(&key("www.example.net", A), now));
    assert_eq!(cache.flush(None).entries, 1);
    assert!(cache.is_empty());
    assert_eq!(cache.stats().bytes, 0);
}

#[test]
fn relay_gives_the_client_its_id_case_and_this_nodes_opt() {
    let message = upstream("WwW.eXample.TeSt", A, 0, &[a(1, 300)], &[], true);
    let asked = query("www.EXAMPLE.test", A, Some(1232));
    let edns = ClientEdns {
        udp_size: 1232,
        dnssec_ok: false,
        cookie: None,
    };
    let mut out = Vec::new();
    assert_eq!(
        relay(&message, &client(&asked, Some(edns), 1232), &mut out),
        Some(0)
    );
    let header = wire::parse_header(&out).expect("header");
    assert_eq!(header.id, 0x1234);
    assert!(header.ra && !header.ad && !header.aa);
    assert_eq!((header.ancount, header.arcount), (1, 1));
    let end = wire::questions_end(&out, 1).expect("question");
    assert_eq!(&out[HEADER_LEN..end], &asked[HEADER_LEN..end]);
    assert_eq!(ttls(&out), vec![300]);
    let mut pos = end;
    pos = wire::read_record(&out, pos).expect("answer").end();
    let opt = wire::read_record(&out, pos).expect("opt");
    assert_eq!((opt.rtype, opt.class, opt.rdlen), (TYPE_OPT, 1232, 0));
    // A question of another length is not this client's.
    let other = query("other.example.test", A, None);
    assert_eq!(relay(&message, &client(&other, None, 512), &mut out), None);
}

/// The EDNS of a client, with or without DO.
fn edns(dnssec_ok: bool) -> ClientEdns {
    ClientEdns {
        udp_size: 1232,
        dnssec_ok,
        cookie: None,
    }
}

#[test]
fn a_flush_takes_the_answers_whose_alias_chain_passes_under_its_suffix() {
    use crate::recurse::message::{Composed, Rr, compose};
    let record = |owner: &str, rtype: u16, data: Vec<u8>| Rr {
        owner: wire_name(owner),
        rtype,
        class: 1,
        ttl: 300,
        data,
    };
    let chained = compose(&Composed {
        qname: &wire_name("www.example.test"),
        qtype: A,
        qclass: 1,
        rcode: 0,
        answer: &[
            record("www.example.test", 5, wire_name("Host.Corp.test")),
            record("host.corp.test", A, vec![192, 0, 2, 1]),
        ],
        ..Composed::default()
    });
    let plain = upstream("other.example.test", A, 0, &[a(1, 300)], &[], false);
    let cache = small(100);
    let fill = || {
        let now = Instant::now();
        assert!(cache.insert(&key("www.example.test", A), &chained, now, None));
        assert!(cache.insert(&key("other.example.test", A), &plain, now, None));
    };
    fill();
    // The alias's target, in any case, is under the suffix: the entry goes.
    assert_eq!(cache.flush(Some(&wire_name("corp.test"))).entries, 1);
    let message = query("www.example.test", A, None);
    let mut out = Vec::new();
    let now = Instant::now();
    assert_eq!(
        cache.answer(
            &key("www.example.test", A),
            now,
            &client(&message, None, 512),
            &mut out
        ),
        Hit::Miss
    );
    let message = query("other.example.test", A, None);
    assert!(matches!(
        cache.answer(
            &key("other.example.test", A),
            now,
            &client(&message, None, 512),
            &mut out
        ),
        Hit::Fresh { .. }
    ));
    // Several suffixes in one pass.
    fill();
    let suffixes = [wire_name("corp.test"), wire_name("other.example.test")];
    let suffixes: Vec<&[u8]> = suffixes.iter().map(Vec::as_slice).collect();
    assert_eq!(cache.flush_within(&suffixes).entries, 2);
    assert!(cache.is_empty());
}

#[test]
fn an_answer_with_more_alias_names_than_kept_is_not_cached() {
    use crate::recurse::message::{Composed, Rr, compose};
    let name = |n: usize| wire_name(&format!("n{n}.example.test"));
    let chain: Vec<Rr> = (0..40)
        .map(|n| Rr {
            owner: name(n),
            rtype: 5,
            class: 1,
            ttl: 300,
            data: name(n + 1),
        })
        .collect();
    let message = compose(&Composed {
        qname: &name(0),
        qtype: A,
        qclass: 1,
        rcode: 0,
        answer: &chain,
        ..Composed::default()
    });
    // Forty links name forty-one names besides none: within the bound, cached.
    let cache = small(100);
    assert!(cache.insert(&key("n0.example.test", A), &message, Instant::now(), None));
    let long: Vec<Rr> = (0..70)
        .map(|n| Rr {
            owner: name(n),
            rtype: 5,
            class: 1,
            ttl: 300,
            data: name(n + 1),
        })
        .collect();
    let message = compose(&Composed {
        qname: &name(0),
        qtype: A,
        qclass: 1,
        rcode: 0,
        answer: &long,
        ..Composed::default()
    });
    assert!(!cache.insert(&key("n0.example.test", A), &message, Instant::now(), None));
}

// ---------------------------------------------------------------------------------------
// A bogus answer beside an entry that still stands

const BOGUS: Verdict = Verdict {
    state: SecurityState::Bogus,
    ede: Some(ExtendedError::DNSKEY_MISSING),
    signature_expiry: None,
    max_ttl: Some(5),
};

fn state(state: SecurityState) -> Verdict {
    Verdict {
        state,
        ..Verdict::UNVALIDATED
    }
}

/// What a client gets from the cache: from a hit, else from a stale entry; the RCODE and the
/// TTL of the first record.
fn served(cache: &Cache, key: &CacheKey, now: Instant) -> Option<(u8, Option<u32>)> {
    let asked = query("www.example.test", A, None);
    let mut out = Vec::new();
    let rcode = match cache.answer(key, now, &client(&asked, None, 512), &mut out) {
        Hit::Fresh { rcode, .. } => Some(rcode),
        _ => cache.answer_stale(key, now, &client(&asked, None, 512), &mut out),
    };
    rcode.map(|rcode| (rcode, ttls(&out).first().copied()))
}

fn window_of_600() -> Cache {
    Cache::new(CacheSettings {
        entries: 100,
        stale: Duration::from_secs(600),
        ..CacheSettings::default()
    })
}

#[test]
fn a_bogus_answer_never_replaces_an_entry_that_still_stands() {
    let good = upstream("www.example.test", A, 0, &[a(1, 300)], &[], false);
    let other = upstream("www.example.test", A, 0, &[a(66, 300)], &[], false);
    let missing = upstream("www.example.test", A, 3, &[], &[soa(300, 60)], false);
    let key = key("www.example.test", A);
    for kept in [
        SecurityState::Secure,
        SecurityState::Insecure,
        SecurityState::Unvalidated,
    ] {
        let cache = window_of_600();
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        assert!(cache.insert_with(&key, &good, start, None, &state(kept)));
        // Inside its TTL, as when a prefetch meets the fault.
        assert!(!cache.insert_with(&key, &other, at(100), None, &BOGUS));
        assert_eq!(
            served(&cache, &key, at(101)),
            Some((0, Some(199))),
            "{kept:?}"
        );
        // Ended, inside the stale window; and again, which does not make the window longer.
        for secs in [400, 890] {
            assert!(!cache.insert_with(&key, &other, at(secs), None, &BOGUS));
            assert_eq!(
                served(&cache, &key, at(secs + 1)),
                Some((0, Some(STALE_TTL))),
                "{kept:?} at {secs}"
            );
        }
        assert_eq!(served(&cache, &key, at(900)), None, "{kept:?}");
        // The next answer that is not bogus replaces it, a denial too.
        assert!(cache.insert_with(&key, &missing, at(895), None, &state(kept)));
        assert_eq!(
            served(&cache, &key, at(896)),
            Some((3, Some(59))),
            "{kept:?}"
        );
    }
}

#[test]
fn a_bogus_answer_replaces_an_entry_whose_window_or_signatures_have_ended() {
    let good = upstream("www.example.test", A, 0, &[a(1, 300)], &[], false);
    let key = key("www.example.test", A);
    let signed_for = |secs| Verdict {
        signature_expiry: Some(SystemTime::now() + Duration::from_secs(secs)),
        ..state(SecurityState::Secure)
    };
    for (what, verdict, secs) in [
        (
            "the stale window is over",
            state(SecurityState::Secure),
            900,
        ),
        ("the signatures have expired", signed_for(200), 250),
    ] {
        let cache = window_of_600();
        let start = Instant::now();
        assert!(cache.insert_with(&key, &good, start, None, &verdict));
        let later = start + Duration::from_secs(secs);
        assert!(
            cache.insert_with(&key, &good, later, None, &BOGUS),
            "{what}"
        );
        assert_eq!(served(&cache, &key, later), Some((2, None)), "{what}");
    }
}

#[test]
fn a_bogus_entry_past_its_hold_is_never_stale() {
    let cache = window_of_600();
    let now = Instant::now();
    let good = upstream("www.example.test", A, 0, &[a(1, 300)], &[], false);
    let key = key("www.example.test", A);
    assert!(cache.insert_with(&key, &good, now, None, &BOGUS));
    let later = now + Duration::from_secs(6);
    assert!(!cache.has_stale(&key, later));
    assert_eq!(served(&cache, &key, later), None);
    assert_eq!(cache.purge(later), 1);
}

#[test]
fn a_failed_validation_holds_the_next_prefetch_back() {
    let cache = window_of_600();
    let start = Instant::now();
    let at = |secs| start + Duration::from_secs(secs);
    let good = upstream("www.example.test", A, 0, &[a(1, 300)], &[], false);
    let key = key("www.example.test", A);
    assert!(cache.insert_with(&key, &good, start, None, &state(SecurityState::Secure)));
    served(&cache, &key, at(280));
    assert_eq!(cache.take_prefetch().len(), 1);
    // The prefetch meets the fault, held for five seconds.
    cache.insert_with(&key, &good, at(281), None, &BOGUS);
    served(&cache, &key, at(285));
    assert_eq!(cache.take_prefetch().len(), 0, "held");
    assert_eq!(served(&cache, &key, at(286)), Some((0, Some(14))));
    assert_eq!(cache.take_prefetch().len(), 1, "asked again after the hold");
}
