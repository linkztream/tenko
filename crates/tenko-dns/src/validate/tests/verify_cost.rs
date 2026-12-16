//! The time of one signature check through [`crypto::verify`], the function the validator
//! calls (rrset.rs), for every algorithm and key size the validator accepts: a measurement,
//! printed, not asserted. Run it in the release profile on one thread:
//! `cargo test --release -p tenko-dns --lib verify_cost -- --ignored --nocapture --test-threads 1`.

use std::{hint::black_box, time::Instant};

use aws_lc_rs::{
    rand::SystemRandom,
    rsa::KeySize,
    signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair as _, RSA_PKCS1_SHA256, RsaKeyPair,
    },
};

use crate::{
    dnssec::{chain::nsec3_hash, crypto},
    recursion::ValidationCaps,
};

const RUNS: usize = 2_000;

/// A signed-data size of a small RRset with its RRSIG head.
const MESSAGE_LEN: usize = 512;

/// One DER length at `at`: the length and the offset of the content.
fn der_len(der: &[u8], at: usize) -> (usize, usize) {
    let first = der[at];
    if first < 0x80 {
        return (usize::from(first), at + 1);
    }
    let octets = usize::from(first & 0x7f);
    let len = der[at + 1..at + 1 + octets]
        .iter()
        .fold(0, |acc, &octet| (acc << 8) | usize::from(octet));
    (len, at + 1 + octets)
}

/// The RFC 3110 DNSKEY public key of an RFC 8017 `RSAPublicKey` (SEQUENCE of n and e).
fn rsa_dnskey(der: &[u8]) -> Vec<u8> {
    let (_, body) = der_len(der, 1);
    let (n_len, n_at) = der_len(der, body + 1);
    let n = &der[n_at..n_at + n_len];
    let e_tag = n_at + n_len;
    let (e_len, e_at) = der_len(der, e_tag + 1);
    let e = &der[e_at..e_at + e_len];
    let n = n.strip_prefix(&[0]).unwrap_or(n);
    let mut key = vec![u8::try_from(e.len()).expect("a short exponent")];
    key.extend_from_slice(e);
    key.extend_from_slice(n);
    key
}

struct Case {
    label: String,
    algorithm: u8,
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

fn rsa(bits: KeySize, label: &str, message: &[u8]) -> Case {
    let pair = RsaKeyPair::generate(bits).expect("an RSA key");
    let mut signature = vec![0; pair.public_modulus_len()];
    pair.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        message,
        &mut signature,
    )
    .expect("an RSA signature");
    Case {
        label: label.to_owned(),
        algorithm: 8,
        public_key: rsa_dnskey(pair.public_key().as_ref()),
        signature,
    }
}

fn ecdsa(
    algorithm: &'static EcdsaSigningAlgorithm,
    number: u8,
    label: &str,
    message: &[u8],
) -> Case {
    let rng = SystemRandom::new();
    let der = EcdsaKeyPair::generate_pkcs8(algorithm, &rng).expect("an ECDSA key");
    let pair = EcdsaKeyPair::from_pkcs8(algorithm, der.as_ref()).expect("the ECDSA key");
    let signature = pair.sign(&rng, message).expect("an ECDSA signature");
    Case {
        label: label.to_owned(),
        algorithm: number,
        public_key: pair.public_key().as_ref()[1..].to_vec(),
        signature: signature.as_ref().to_vec(),
    }
}

fn ed25519(message: &[u8]) -> Case {
    let pair = Ed25519KeyPair::generate().expect("an Ed25519 key");
    Case {
        label: "Ed25519 (15)".to_owned(),
        algorithm: 15,
        public_key: pair.public_key().as_ref().to_vec(),
        signature: pair.sign(message).as_ref().to_vec(),
    }
}

/// Median and 99th percentile in microseconds of `RUNS` checks that must all give `expect`.
fn measure(case: &Case, message: &[u8], signature: &[u8], expect: bool) -> (f64, f64) {
    let mut times = Vec::with_capacity(RUNS);
    for _ in 0..RUNS {
        let start = Instant::now();
        let ok = crypto::verify(
            black_box(case.algorithm),
            black_box(&case.public_key),
            black_box(message),
            black_box(signature),
        );
        times.push(start.elapsed());
        assert_eq!(ok, expect, "{}: the check gave {ok}", case.label);
    }
    times.sort_unstable();
    let micros = |index: usize| times[index].as_secs_f64() * 1e6;
    (micros(RUNS / 2), micros(RUNS * 99 / 100))
}

#[test]
#[ignore = "a measurement, not a check; run by hand in the release profile; runner: bench/README.md"]
fn the_time_of_one_signature_check_by_algorithm() {
    let message: Vec<u8> = (0..MESSAGE_LEN)
        .map(|i| u8::try_from(i % 251).expect("below 251"))
        .collect();
    assert!(!crypto::supported_algorithm(16), "Ed448 is not validated");
    let cases = [
        rsa(KeySize::Rsa2048, "RSASHA256 2048 (8)", &message),
        rsa(KeySize::Rsa4096, "RSASHA256 4096 (8)", &message),
        rsa(KeySize::Rsa8192, "RSASHA256 8192 (8)", &message),
        ecdsa(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            13,
            "ECDSA P-256 (13)",
            &message,
        ),
        ecdsa(
            &ECDSA_P384_SHA384_FIXED_SIGNING,
            14,
            "ECDSA P-384 (14)",
            &message,
        ),
        ed25519(&message),
    ];
    let cap = ValidationCaps::DEFAULT.per_query;
    println!("runs {RUNS}, message {MESSAGE_LEN} octets, per_query {cap}; microseconds");
    println!(
        "| algorithm | ok median | ok p99 | fail median | fail p99 | 32 x worst p99 | 64 x | 128 x |"
    );
    for case in &cases {
        let (ok_median, ok_p99) = measure(case, &message, &case.signature, true);
        let mut bad = case.signature.clone();
        let middle = bad.len() / 2;
        bad[middle] ^= 0x01;
        let (bad_median, bad_p99) = measure(case, &message, &bad, false);
        let worst = ok_p99.max(bad_p99);
        println!(
            "| {} | {ok_median:.1} | {ok_p99:.1} | {bad_median:.1} | {bad_p99:.1} | {:.0} | {:.0} | {:.0} |",
            case.label,
            worst * 32.0,
            worst * 64.0,
            worst * 128.0,
        );
    }
}

#[test]
#[ignore = "a measurement, not a check; run by hand in the release profile; runner: bench/README.md"]
fn the_time_of_one_nsec3_hash_by_iterations() {
    // A reverse name's owner of 32 nibbles: the longest common owner.
    let owner = tenko_core::dns::DnsName::new(
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
    )
    .expect("name")
    .to_wire();
    let caps = ValidationCaps::DEFAULT;
    println!("runs {RUNS}, owner {} octets; microseconds", owner.len());
    println!("| iterations | median | p99 | hashes_per_step x p99 |");
    for iterations in [0, caps.nsec3_insecure_above] {
        let mut times = Vec::with_capacity(RUNS);
        for _ in 0..RUNS {
            let start = Instant::now();
            black_box(nsec3_hash(
                black_box(&owner),
                black_box(&[]),
                black_box(iterations),
            ));
            times.push(start.elapsed());
        }
        times.sort_unstable();
        let micros = |index: usize| times[index].as_secs_f64() * 1e6;
        let p99 = micros(RUNS * 99 / 100);
        println!(
            "| {iterations} | {:.2} | {p99:.2} | {:.1} |",
            micros(RUNS / 2),
            p99 * f64::from(caps.nsec3_hashes_per_step),
        );
    }
}
