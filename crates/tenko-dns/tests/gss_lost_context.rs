//! What a node counts and logs of the updates on a GSS-TSIG context that it does not hold
//! (`docs/dns.md` section 13.11); what it answers is in `gss_update.rs`. The counters belong
//! to the process, and so does what `tracing` remembers of who wants a log line. Plain
//! `cargo test` runs the tests of a file in one process, so this file holds one test.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use tenko_core::{
    dns::{
        EncryptionType::Aes256CtsHmacSha1,
        QueryTransport::{Tcp, Udp},
    },
    metrics::{Registry, encode},
};
use tenko_dns::{
    catalog,
    metrics::TKEY_COUNTER,
    store_feed,
    tkey::{
        GssSettings, Tkey,
        testing::{SPN, key, key_set, pair, realm},
    },
    tsig::{MacKey, Signer},
    update::{
        LOST_CONTEXT_LOG, UPDATE_COUNTER, UpdatePath, conn,
        message::{rcode, write_request},
        policy::{ProfileCell, UpdateProfile},
    },
    wire::{self, MAX_MESSAGE_LEN},
    xfr::StoreAudit,
    zone::{ZoneConfig, ZoneService},
};
use tenko_store::{MemStore, Store};
use tokio_util::sync::CancellationToken;

fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.expect("clock").as_secs()
}

/// The series of the two counters that are not 0, as a scrape shows them.
fn counted() -> Vec<String> {
    let registry = Registry::new();
    registry.register(&UPDATE_COUNTER);
    registry.register(&TKEY_COUNTER);
    let mut text = String::new();
    encode(&registry.snapshot(), &mut text);
    let rows = text.lines().filter(|row| !row.starts_with('#'));
    let rows = rows.filter(|row| !row.ends_with(" 0"));
    rows.map(str::to_owned).collect()
}

/// The lines at info and above of the thread that installs it.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<String>>>);

impl tracing::field::Visit for Lines {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let line = format!("{}={value:?}", field.name());
        self.0.lock().expect("lines").push(line);
    }
}

impl tracing::Subscriber for Lines {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::INFO
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        event.record(&mut self.clone());
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// T4 (C6): an update on a lost context counts as `notauth` and as an unknown context,
/// whichever answer it gets. C7: the new answer is logged at info at most once a minute, by a
/// text alone, which names no client; the plain refusal is not logged.
#[tokio::test]
async fn updates_on_a_lost_context_count_as_notauth_and_are_logged_once_a_minute() {
    let store: Arc<dyn Store> = Arc::new(MemStore::default());
    let mut feed = store_feed::register(Arc::clone(&store)).expect("feed");
    let tkey = Tkey::new(GssSettings::default());
    let keys = key_set(&key(Aes256CtsHmacSha1, 0x77), 5);
    let installed = tkey.handle().install(realm(), &[SPN.to_owned()], keys);
    installed.expect("install");
    let path = UpdatePath::new(
        catalog::initial(&mut feed).await.expect("catalog"),
        Arc::default(),
        ZoneService::with_direct_jobs(Arc::clone(&store), None, ZoneConfig::default()),
        Arc::new(ProfileCell::new(UpdateProfile::Standard)),
        Arc::new(StoreAudit::new(store)),
        CancellationToken::new(),
    )
    .with_gss(tkey);

    let from: SocketAddr = "192.0.2.50:40000".parse().expect("address");
    let who = "pc05$@CORP.EXAMPLE.TEST";
    let (_, client) = pair(b"\x04lost\0", who, None, vec![], from.ip(), now());
    let ask = async |opt: &[u8], transport| {
        let mut request = Vec::new();
        write_request(&mut request, 1, b"\x04test\0", (0, &[]), (0, &[]));
        request.extend_from_slice(opt);
        request[11] = u8::from(!opt.is_empty());
        let mut signer = Signer::request(MacKey::Gss(Arc::clone(&client)));
        assert!(signer.sign(&mut request, now(), 0, &[], MAX_MESSAGE_LEN));
        let answer = path.answer(&request, &conn(from, from, transport)).await;
        let header = wire::parse_header(&answer.expect("an answer")).expect("header");
        u16::from(header.rcode)
    };
    let rows = |n: usize| {
        [
            format!("tenko_dns_updates_total{{outcome=\"notauth\",auth=\"gss\"}} {n}"),
            format!("tenko_dns_tkey_total{{outcome=\"unknown_context\"}} {n}"),
        ]
    };
    let lines = Lines::default();
    let _guard = tracing::subscriber::set_default(lines.clone());
    let logged = || lines.0.lock().expect("lines").clone();

    // With an OPT record: the plain refusal.
    let opt = [0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0];
    assert_eq!(ask(&opt, Udp).await, rcode::NOTAUTH);
    assert_eq!(counted(), rows(1));
    assert_eq!(logged(), Vec::<String>::new());

    let first = now() / 60;
    for transport in [Udp, Tcp] {
        assert_eq!(ask(&[], transport).await, rcode::REFUSED);
    }
    assert_eq!(counted(), rows(3));
    for _ in 0..50 {
        ask(&[], Udp).await;
    }
    // One minute as a rule; the clock may pass into the next between two updates.
    let minutes = usize::try_from(now() / 60 - first + 1).expect("minutes");
    let logged = logged();
    assert!((1..=minutes).contains(&logged.len()), "{logged:?}");
    let text = format!("message={LOST_CONTEXT_LOG}");
    assert!(logged.iter().all(|line| *line == text), "{logged:?}");
}
