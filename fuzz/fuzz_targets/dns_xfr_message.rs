#![no_main]
//! The messages of zone transfers and NOTIFY (`tenko_dns::xfr::message`): a request as any
//! client sends it over TCP or UDP (AXFR, IXFR with the client's SOA, NOTIFY), and an answer
//! as a primary sends it to this node's secondary zones, with its names decompressed.
//!
//! The input is one message, read both ways. It checks that a request that reads writes back
//! (the header-only answer of the transfer path, and the request written again from what was
//! read) to messages that read to the same facts; and that the records of an answer that reads
//! are written by the transfer writer into messages of at most `MAX_TRANSFER_MESSAGE` octets
//! that read back to the same records, the SOA data with its serial. The records of an answer
//! that a copy can hold compare equal with that copy; an RRset only one side holds, or held
//! with another TTL, shows exactly its records on the side that holds them; each difference's
//! data is at most 255 characters.

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use tenko_core::{
    Principal, SystemComponent, Timestamp,
    dns::{
        CompareSide, CompareState, ControllerCompare, DnsName, DnssecPolicy, Rtype, SerialPolicy,
        SoaDefaults, TransferPolicy, UpdatePolicy, Zone, ZoneId, ZoneKind, ZoneScope,
    },
    ipam::Stamp,
};
use tenko_dns::xfr::{
    self,
    message::{
        self, MAX_TRANSFER_MESSAGE, MessageWriter, OPCODE_NOTIFY, OPCODE_QUERY, Record, TYPE_AXFR,
        TYPE_SOA, read_answer, read_request, short_answer, soa_serial, write_request,
    },
};
use tenko_dns::zone::compare::{compare_records, copy_of};

/// One message of the writer read back: the records it holds are `pending`, in order.
fn check(message: &[u8], pending: &mut Vec<&Record>) {
    assert!(message.len() <= MAX_TRANSFER_MESSAGE);
    let answer = read_answer(message).expect("a written answer reads");
    assert_eq!(answer.id, 0x5e00);
    assert!(answer.authoritative && !answer.truncated && answer.rcode == 0);
    assert_eq!(answer.answers.len(), pending.len());
    for (back, record) in answer.answers.iter().zip(pending.iter()) {
        assert_eq!(back.name, record.name);
        assert_eq!(back.rtype, record.rtype);
        assert_eq!(back.ttl, record.ttl);
        assert_eq!(back.rdata, record.rdata);
        assert_eq!(back.class, 1);
    }
    pending.clear();
}

/// The records of `records` written by the transfer writer under a question for `zone`, read
/// back message by message; each record lands in a message unless it alone is too large.
fn written_back(zone: &[u8], records: &[Record]) {
    let mut request = Vec::new();
    write_request(&mut request, 0x5e00, OPCODE_QUERY, zone, TYPE_AXFR, None);
    let read = read_request(&request).expect("a written request reads");
    let mut writer = MessageWriter::new(&request, &read, MAX_TRANSFER_MESSAGE);
    let mut pending: Vec<&Record> = Vec::new();
    for record in records {
        let owner = record.name.to_wire();
        let data = record.rdata.as_bytes();
        if writer.push(&owner, record.rtype.0, record.ttl, data) {
            pending.push(record);
            continue;
        }
        if !writer.is_empty() {
            check(&writer.take(), &mut pending);
            if writer.push(&owner, record.rtype.0, record.ttl, data) {
                pending.push(record);
            }
        }
    }
    if !writer.is_empty() {
        check(&writer.take(), &mut pending);
    }
}

/// The compare of the records of an answer with the copy a transfer of them makes.
fn compared(apex: &Record, records: &[Record]) {
    let stamp = || Stamp::new(Timestamp::now(), Principal::system(SystemComponent::Dns));
    let zone = Zone {
        id: ZoneId::generate(),
        name: apex.name.clone(),
        kind: ZoneKind::Secondary,
        tenant: None,
        scopes: vec![ZoneScope::default_scope()],
        serial: SerialPolicy::default(),
        soa: SoaDefaults::new(apex.name.clone(), apex.name.clone()),
        transfer: TransferPolicy::default(),
        update: UpdatePolicy::default(),
        dnssec: DnssecPolicy::default(),
        source: None,
        reverse_of: None,
        catalog: false,
        served: false,
        description: None,
        created: stamp(),
        updated: stamp(),
    };
    let fetched = xfr::inbound::Fetched::Full {
        records: records.to_vec(),
        bytes: 0,
    };
    let Ok(copy) = copy_of(&zone, &fetched) else {
        return;
    };
    let compare = |tenko: &BTreeMap<_, _>| {
        let mut out = ControllerCompare::default();
        compare_records(&zone, tenko, fetched.clone(), &[], &mut out).expect("a copy compares");
        assert!(
            out.differences
                .iter()
                .all(|d| d.data.chars().count() <= 255)
        );
        out
    };
    let same = compare(&copy);
    assert_eq!(
        (same.state, same.only_controller, same.only_tenko),
        (CompareState::Equal, 0, 0)
    );
    let apex_soa = (zone.name.clone(), Rtype::SOA);
    let Some((key, set)) = copy.iter().find(|(key, _)| **key != apex_soa) else {
        return;
    };
    let n = u32::try_from(set.rdata.len()).expect("an RRset");
    // The RRset only the controller holds, then only Tenko (at a new owner), then with
    // another TTL on Tenko's side: each of its records differs on its side.
    let mut changed = copy.clone();
    changed.remove(key);
    let only = compare(&changed);
    assert_eq!((only.only_controller, only.only_tenko), (n, 0));
    assert!(
        only.differences
            .iter()
            .all(|d| d.side == CompareSide::Controller)
    );
    let owner = DnsName::new(&format!("tenko-only.{}", zone.name)).ok();
    if let Some(owner) = owner.filter(|owner| !copy.contains_key(&(owner.clone(), set.rtype))) {
        let mut extra = set.clone();
        extra.name = owner.clone();
        changed = copy.clone();
        changed.insert((owner, set.rtype), extra);
        let only = compare(&changed);
        assert_eq!((only.only_controller, only.only_tenko), (0, n));
    }
    let mut ttl = set.clone();
    ttl.ttl = ttl.ttl.wrapping_add(1);
    changed = copy.clone();
    changed.insert(key.clone(), ttl);
    let moved = compare(&changed);
    assert_eq!((moved.only_controller, moved.only_tenko), (n, n));
}

fuzz_target!(|data: &[u8]| {
    let _ = xfr::classify(data);
    if let Some(request) = read_request(data) {
        assert!(request.question_end <= data.len());
        // The header-only answer: an error or the empty answer to a NOTIFY.
        for rcode in [0u8, 5, 9] {
            let short = short_answer(data, &request, rcode);
            let answer = read_answer(&short).expect("a short answer reads");
            assert_eq!(answer.id, request.id);
            assert_eq!(answer.opcode, request.opcode);
            assert_eq!(answer.rcode, rcode);
            assert!(answer.answers.is_empty());
        }
        // The request written again from what was read.
        let mut again = Vec::new();
        let opcode = if request.opcode == OPCODE_NOTIFY {
            OPCODE_NOTIFY
        } else {
            OPCODE_QUERY
        };
        let zone = request.question.name.as_wire();
        write_request(
            &mut again,
            request.id,
            opcode,
            zone,
            request.question.qtype,
            None,
        );
        let back = read_request(&again).expect("a written request reads");
        assert_eq!(back.id, request.id);
        assert_eq!(back.opcode, opcode);
        assert_eq!(back.question.name, request.question.name);
        assert_eq!(back.question.qtype, request.question.qtype);
        assert_eq!(back.question.qclass, 1);
        assert_eq!(back.serial, None);
        // A transfer writer for the request starts with its question and nothing else.
        let mut writer = MessageWriter::new(data, &request, MAX_TRANSFER_MESSAGE);
        assert!(writer.is_empty());
        let first = writer.take();
        assert_eq!(first.len(), request.question_end);
    }
    if let Ok(answer) = read_answer(data) {
        for record in &answer.answers {
            if record.rtype.0 == TYPE_SOA {
                let serial = soa_serial(record.rdata.as_bytes()).expect("SOA data has a serial");
                // An IXFR request carries the client's SOA in its authority section.
                let zone = record.name.to_wire();
                let mut ixfr = Vec::new();
                write_request(
                    &mut ixfr,
                    1,
                    OPCODE_QUERY,
                    &zone,
                    message::TYPE_IXFR,
                    Some((record.ttl, record.rdata.as_bytes())),
                );
                let read = read_request(&ixfr).expect("an IXFR request reads");
                assert_eq!(read.serial, Some(serial));
            }
        }
        if let Some(first) = answer.answers.first() {
            written_back(&first.name.to_wire(), &answer.answers);
            compared(first, &answer.answers);
        }
    }
});
