//! The DHCPv4 engine (plan sections 2.3 to 2.6, WP7.3): a pure function of the
//! configuration image, the lease table, the offers held, the request and the clock, which
//! returns what to send, where, and the lease change to commit first.
//!
//! [`handle`] reads one received datagram and decides:
//!
//! - **The client.** Its identity is option 61 when sent, else `htype` and `chaddr` (RFC
//!   4361, RFC 6842); option 61 is echoed in every reply. Its reservation is found by that
//!   identity first, then by its hardware address, so that a reservation keyed by MAC holds
//!   for a client that sends option 61 (WP8.4, [`ConfigImage::client_reservation`]).
//!   A row a takeover adopted keeps Windows' key, option 61 without its type octet, else the
//!   `chaddr`: while it is bound, a request whose key is the same is its client on every
//!   path, whatever its type octet, `htype` or `chaddr`, as on Windows; of several such rows,
//!   the one at the address asked for, else the latest. An adopted row that ended but was not
//!   yet expired gives its address back to a request of its key. The row's identity is never
//!   rewritten. A deviation from RFC 2131 section 4.2 (WP14.2, owner decision F210 and its
//!   follow-up; [`tenko_core::dhcp::lease::windows_key`]).
//! - **The relay trust** ([`crate::relay`]). A request with a `giaddr` from a sender that
//!   is not a trusted relay is dropped (`untrusted_relay`), as is one whose `giaddr` is no
//!   unicast address; option 82 and option 118 of a sender that is not trusted select no
//!   scope, class or server identifier (option 82 is still echoed, RFC 3046).
//! - **The filters.** A MAC address the deny list matches is dropped (DHCP-08); a scope
//!   marked restricted serves only clients the allow list matches and clients with a
//!   reservation (TGL-17). A hardware address of type Ethernet or IEEE 802 must be six
//!   octets long, so that the filters always see it.
//! - **Classes and policies** (WP8.4, [`crate::class`]): the policies of the scope, then the
//!   server's, decide the options, the address range, the lease times and the DDNS settings
//!   of the request; a scope or pool that names classes admits only their clients. A boot
//!   client gets its boot file in the reply ([`boot`]).
//! - **The scope** ([`select`], whose table says what selects and what is checked): the link
//!   selection sub-option of option 82 (RFC 3527), then option 118 (RFC 3011), then
//!   `giaddr`, then `ciaddr` of a client that sends from an address on that network, then
//!   the address of the listener the request arrived on. A scope of a shared network extends
//!   the choice to its siblings. The server identifier is the relay's override (RFC 5107,
//!   sub-option 11), else the scope's, else the listener's address.
//! - **The message** (RFC 2131 section 4.3): DISCOVER gets an OFFER and writes nothing (the
//!   address is held in the [`OfferBook`]); REQUEST in SELECTING, INIT-REBOOT, RENEWING and
//!   REBINDING gets an ACK after the commit or a NAK; DECLINE and RELEASE commit and get no
//!   reply; INFORM gets an ACK without lease times. The NAK rules are in [`handle`]'s
//!   request path.
//! - **The limits** ([`crate::limits`]): a client without a bound lease in the scope is a
//!   new client; a new client whose MAC address holds `leases_per_mac` active bindings
//!   there is dropped (`limited`), and a scope offers to at most `offers_per_second` new
//!   clients a second. A renewal of a bound lease within `renew_cache_percent` of its lease
//!   time, counted from its last commit, is answered with an ACK for the time it has left
//!   and nothing is written. A client that gets its reservation is never limited.
//! - **Moves** (ADR 0027, [`crate::moving`]): a client a move job moves gets at most the
//!   job's short lease for its old address (T1 and T2 derived from it as for any grant),
//!   and its messages are noted for the job.
//! - **The reply** ([`assemble`]): option 53, 54, the lease times, the subnet mask, the
//!   options the client asked for in the order of its option 55, the options the server
//!   always sends, option 61, option 81 and last option 82 unchanged (RFC 3046), within the
//!   size the client accepts; long values are split by the builder (RFC 3396).
//! - **The destination** ([`Destination`], RFC 2131 section 4.1): the relay at `giaddr`
//!   port 67 (a trusted relay); else a NAK by broadcast; else `ciaddr` port 68 when the
//!   request came from `ciaddr`, else the address it came from; else a broadcast when the
//!   client asks for one; else the client's hardware address. A reply never goes to an
//!   address the request only names.
//!
//! From the parse to the lease change in [`Scratch::change`] nothing allocates; the
//! worker hands the change to the [`LeaseStore`](crate::store::LeaseStore) and sends the
//! reply when the commit returns (`tests/alloc.rs`).

pub mod assemble;
// WP8.4: PXE, UEFI, iPXE, PXELINUX and ProxyDHCP.
pub mod boot;
mod hash;
pub mod hashed;
pub mod metrics;
pub mod offers;
pub mod select;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    time::Duration,
};

use tenko_core::{
    PrefixId, Timestamp, VrfId,
    dhcp::{
        BindingState, FilterVerdict, LeaseEventKind, LeaseTimes, lease::MAX_IDENTITY,
        write_identity,
    },
};
use tenko_ipam::net::Family;

// WP9.1: the DHCPv6 engine hashes as this one does.
pub(crate) use self::hash::{mix as hash_mix, of_bytes as hash_of_bytes};
pub use self::{
    hashed::HashedAllocator,
    metrics::{MetricsSnapshot, WorkerMetrics},
    offers::{OfferBook, OfferTable},
    select::Selector,
};
use super::{BOOTREQUEST, Message, MessageBuilder, MessageType, RelayAgentInfo};
// WP8.4: the classes and policies of the request.
use crate::class::{Decision, Facts};
use crate::{
    allocator::{Allocator, Choice, Choice::Reservation, PoolOwnership, Request, grant_time},
    image::{ConfigImage, PoolImage, ReservationImage, ScopeImage},
    lease::{InlineBytes, LeaseTable, LeaseView, PendingChange, PendingFingerprint, PendingRelay},
};

/// The largest reply the engine writes: an Ethernet MTU less the IP and UDP headers.
pub const REPLY_CAPACITY: usize = 1500 - super::IP_UDP_HEADERS_LEN;

/// The engine's settings (`[dhcp]` of `tenko.toml`, plan section 3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineSettings {
    /// How long an offer holds its address (`offer_secs`, 10).
    pub offer_secs: u32,
    /// How long a declined address stays abandoned (`[dhcp.decline] hold_secs`, 86,400).
    pub decline_hold_secs: u32,
    /// The port replies to a relay agent go to (67; tests and benches use another).
    pub relay_port: u16,
    /// The port replies to a client go to (68).
    pub client_port: u16,
}

impl Default for EngineSettings {
    fn default() -> Self {
        Self {
            offer_secs: 10,
            decline_hold_secs: 86_400,
            relay_port: 67,
            client_port: 68,
        }
    }
}

/// How a listener receives (plan section 2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ListenMode {
    /// Bound to a unicast address: only relayed and unicast traffic arrives.
    Relay,
    /// Bound to an interface: broadcasts of clients on the link arrive as well.
    Direct,
}

/// One received datagram.
#[derive(Debug, Clone, Copy)]
pub struct Received<'a> {
    /// The octets.
    pub bytes: &'a [u8],
    /// Where it came from.
    pub source: SocketAddrV4,
    /// The address of the listener it arrived on (the interface's address).
    pub local: Ipv4Addr,
    /// The listener's mode.
    pub mode: ListenMode,
}

/// What the engine reads.
pub struct Context<'a> {
    /// The configuration image.
    pub image: &'a ConfigImage,
    /// The lease table.
    pub leases: &'a dyn LeaseTable,
    /// The offers held.
    pub offers: &'a dyn OfferBook,
    /// The ownership rule (one node: [`SingleNode`](crate::allocator::SingleNode)).
    pub ownership: &'a dyn PoolOwnership,
    /// The allocator ([`HashedAllocator`]).
    pub allocator: &'a dyn Allocator,
    /// The settings.
    pub settings: &'a EngineSettings,
    /// The node's protections: the profile in force and the relay log.
    pub guard: &'a crate::guard::Guard,
    /// Whether the store takes lease writes now (P3-Q14).
    pub accepting: bool,
    /// Now.
    pub now: Timestamp,
}

/// Where a reply goes (RFC 2131 section 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    /// The relay agent at `giaddr`, on the relay port.
    Relay(SocketAddrV4),
    /// The client at `ciaddr`, on the client port.
    Client(SocketAddrV4),
    /// `255.255.255.255` on the client port, out of the listener's interface.
    Broadcast(u16),
    /// The client's hardware address with `yiaddr` as the IP destination: a link-layer
    /// reply where the listener can send one, else a broadcast.
    Link {
        /// `yiaddr`.
        addr: Ipv4Addr,
        /// `chaddr`.
        mac: [u8; 6],
        /// The client port.
        port: u16,
    },
}

/// Why a request was dropped (`tenko_dhcp_dropped_total{reason}`), in the order of
/// [`metrics::DROP_LABELS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// Not a DHCP message, or a malformed option the engine needs.
    Malformed = 0,
    /// The MAC filters or a restricted scope.
    Filtered = 1,
    /// No scope serves the request's link.
    NoScope = 2,
    /// No free address in the scope and its siblings.
    PoolFull = 3,
    /// The commit queue had no slot (decided by the server).
    Queue = 4,
    /// The store refuses lease writes (P3-Q14).
    StoreRefused = 5,
    /// Rate limited (DECLINE floods, WP8.5).
    RateLimited = 6,
    /// Relay data from a sender that is not a trusted relay (`dhcp.settings.trusted_relays`).
    UntrustedRelay = 7,
    /// A limit per client or per scope (`dhcp.settings.limits`, [`crate::limits`]).
    Limited = 8,
    /// A request that was not relayed named a client address (`ciaddr`) of another network
    /// than the one it came from ([`select`]).
    WrongNetwork = 9,
}

/// Why a request got no answer although it was well formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoreReason {
    /// A BOOTREPLY, or a BOOTP request without option 53 (BOOTP is not served).
    NotRequest,
    /// A message type a server does not answer.
    OtherType,
    /// A REQUEST, DECLINE or RELEASE for another server (option 54).
    OtherServer,
    /// An INIT-REBOOT of a client the server has no record of (RFC 2131 section 4.3.2), or
    /// a renewal routed from another network than the listener's of an address the client
    /// holds no lease on.
    NoRecord,
    /// A NAK case on a scope that is not authoritative.
    NotAuthoritative,
    /// A DECLINE or RELEASE of an address the client does not hold.
    NotHolder,
    /// A REQUEST or INFORM without the fields its state needs.
    Incomplete,
    // WP8.4: ProxyDHCP answers boot clients with a boot file only.
    /// A request on a proxy DHCP listener from a client that is not a boot client, or one
    /// its scope gives no boot file.
    NotBootClient,
    /// An INIT-REBOOT, a relayed REBINDING or a relayed INFORM for an address of a disabled
    /// scope of the selected scope's shared network: the server has no record of it, and
    /// another server may hold it (RFC 2131 section 4.3.2).
    DisabledScope,
}

/// What to do with a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Send the reply in [`Scratch::reply`] now.
    Reply {
        /// The reply's type.
        kind: MessageType,
        /// Its length.
        len: usize,
        /// Where it goes.
        dest: Destination,
    },
    /// Commit [`Scratch::change`], then send the reply.
    CommitThenReply {
        /// The reply's type.
        kind: MessageType,
        /// Its length.
        len: usize,
        /// Where it goes.
        dest: Destination,
    },
    /// Commit [`Scratch::change`]; no reply (DECLINE, RELEASE).
    Commit,
    /// Drop and count.
    Drop(DropReason),
    /// No answer (counted as ignored).
    Ignore(IgnoreReason),
}

/// The engine's answer to one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    /// The request's message type, when it had one.
    pub request: Option<MessageType>,
    /// What to do.
    pub action: Action,
    /// How the scope was selected, when one was.
    pub selector: Option<Selector>,
}

/// A worker's buffers, made once: the reply and the lease change are written here.
#[derive(Debug, Clone)]
pub struct Scratch {
    /// The reply.
    pub reply: [u8; REPLY_CAPACITY],
    /// The lease change of [`Action::CommitThenReply`] and [`Action::Commit`].
    pub change: PendingChange,
    /// Option 55 concatenated when it was split (RFC 3396).
    prl: [u8; 512],
    /// Option 43 of a vendor space; no reply holds a longer one.
    vendor: [u8; REPLY_CAPACITY],
    /// The options the reply left out.
    left_out: assemble::LeftOut4,
}

impl Scratch {
    /// The buffers of one worker, on the heap.
    pub fn new() -> Box<Self> {
        Box::new(Self {
            reply: [0; REPLY_CAPACITY],
            change: empty_change(),
            prl: [0; 512],
            vendor: [0; REPLY_CAPACITY],
            left_out: assemble::LeftOut4::new(),
        })
    }
}

/// A placeholder change.
pub fn empty_change() -> PendingChange {
    PendingChange::new(
        LeaseEventKind::Granted,
        VrfId::generate(),
        PrefixId::generate(),
        Ipv4Addr::UNSPECIFIED,
        0,
        &[],
        None,
        BindingState::Free,
        Timestamp::now(),
        Timestamp::now(),
    )
}

/// The request as the paths below read it.
struct Inbound<'m, 'i> {
    message: &'m Message<'m>,
    identity: &'i [u8],
    // WP8.4: the hardware identity (MAC-keyed reservations) and the policies.
    hardware: &'i [u8],
    decision: &'i Decision<'i>,
    chaddr: &'m [u8],
    client_id: Option<&'m [u8]>,
    /// Option 82 of a trusted relay: the lease row keeps it.
    relay: Option<RelayAgentInfo<'m>>,
    /// Option 82 as received, which every reply echoes (RFC 3046 section 2.2).
    echo: Option<RelayAgentInfo<'m>>,
    server_id: Ipv4Addr,
    /// The datagram's source address.
    source: Ipv4Addr,
    /// Whether the client has a reservation in the scope or its shared network.
    reserved: bool,
    /// That reservation when it is keyed by the client's MAC address
    /// ([`crate::image::ReservationImage::by_mac`]) or by Windows' key (WP14.2,
    /// [`crate::image::ReservationImage::windows_key`]): it holds every identity form of the
    /// client, and its offer is held under its identity.
    held: Option<&'i ReservationImage>,
    /// Whether its `ciaddr` selected a scope of another network than the listener's: a
    /// renewal routed to the server, which acts only on a lease the client holds.
    remote: bool,
}

fn answer(request: Option<MessageType>, action: Action) -> Answer {
    Answer {
        request,
        action,
        selector: None,
    }
}

/// A drop of a request whose scope `selector` had selected.
fn dropped(request: Option<MessageType>, reason: DropReason, selector: Selector) -> Answer {
    Answer {
        request,
        action: Action::Drop(reason),
        selector: Some(selector),
    }
}

/// Handles one received datagram: the reply in `scratch.reply`, the lease change in
/// `scratch.change`, and what to do with them.
#[allow(
    clippy::too_many_lines,
    reason = "the checks and the scope, in order, before the dispatch"
)]
pub fn handle(ctx: &Context<'_>, received: &Received<'_>, scratch: &mut Scratch) -> Answer {
    let mut joined = None; // RFC 3396: split options read as one value
    let Ok(message) = Message::parse(received.bytes).and_then(|m| m.join(&mut joined)) else {
        return answer(None, Action::Drop(DropReason::Malformed));
    };
    if message.op() != BOOTREQUEST {
        return answer(None, Action::Ignore(IgnoreReason::NotRequest));
    }
    let kind = match message.message_type() {
        Ok(Some(kind)) => kind,
        Ok(None) => return answer(None, Action::Ignore(IgnoreReason::NotRequest)),
        Err(_) => return answer(None, Action::Drop(DropReason::Malformed)),
    };
    let request = Some(kind);
    if !matches!(
        kind,
        MessageType::Discover
            | MessageType::Request
            | MessageType::Decline
            | MessageType::Release
            | MessageType::Inform
    ) {
        return answer(request, Action::Ignore(IgnoreReason::OtherType));
    }
    let (Ok(chaddr), Ok(client_id), Ok(relay)) = (
        message.chaddr(),
        message.client_identifier(),
        message.relay_agent_info(),
    ) else {
        return answer(request, Action::Drop(DropReason::Malformed));
    };
    let client_id = client_id.map(|id| id.as_bytes());
    let mut identity = [0u8; MAX_IDENTITY];
    let len = write_identity(message.htype(), chaddr, client_id, &mut identity);
    let identity = &identity[..len];
    // WP8.4: the hardware identity, which a reservation keyed by MAC holds whether or not
    // the client sends option 61 (RFC 4361 clients such as Windows send one).
    let mut hardware = [0u8; MAX_IDENTITY];
    let hardware_len = write_identity(message.htype(), chaddr, None, &mut hardware);
    let hardware = &hardware[..hardware_len];
    let (trusted, mac) = match admit(ctx, &message, received) {
        Ok(admitted) => admitted,
        Err(reason) => return answer(request, Action::Drop(reason)),
    };
    let echo = relay;
    let relay = relay.filter(|_| trusted);
    let (selecting, selector) = select::selector(&message, kind, relay, trusted, received);
    let scope = ctx.image.select(selecting);
    note_heard(ctx, &message, received, (selecting, selector), scope);
    let verdict = mac.map_or(FilterVerdict::Unlisted, |mac| ctx.image.verdict(&mac));
    if verdict == FilterVerdict::Denied {
        return answer(request, Action::Drop(DropReason::Filtered));
    }
    let Some(scope) = scope else {
        note_unserved_relay(ctx, &message, received, trusted);
        return answer(request, Action::Drop(DropReason::NoScope));
    };
    let (trusted, remote) = match gate(ctx, &message, received, scope, selector, trusted) {
        Ok(gated) => gated,
        Err(reason) => return dropped(request, reason, selector),
    };
    let relay = relay.filter(|_| trusted);
    // ADR 0027: the activity of a client a move job is moving (two relaxed stores).
    note_moving(ctx, &message, scope);
    // WP8.4, WP14.2: a reservation by client identity, hardware address or Windows' key.
    let reservation = ctx.image.client_reservation(scope, identity, hardware);
    // WP8.4: the policies of the scope, and its class allow list (a scope that names
    // classes serves only their clients; a sibling of its shared network may admit the
    // client instead). A reserved client is always served; a restricted scope serves only
    // the allow list besides.
    let decision = ctx
        .image
        .matcher()
        .decide(scope.prefix, facts_of(&message, trusted));
    if reservation.is_none()
        && ((scope.restricted && verdict != FilterVerdict::Allowed)
            || !ctx
                .image
                .siblings(scope)
                .any(|sibling| decision.admits_scope(sibling)))
    {
        return dropped(request, DropReason::Filtered, selector);
    }
    let server_id = relay
        .and_then(|info| info.server_id_override())
        .or(scope.server_id)
        .unwrap_or(received.local);
    let client = Inbound {
        message: &message,
        identity,
        hardware,
        decision: &decision,
        chaddr,
        client_id,
        relay,
        echo,
        server_id,
        source: *received.source.ip(),
        reserved: reservation.is_some(),
        held: reservation.filter(|own| own.by_mac(hardware) || own.windows_key().is_some()),
        remote,
    };
    let action = match kind {
        MessageType::Discover => discover(ctx, &client, scope, scratch),
        MessageType::Request => self::request(ctx, &client, scope, received, scratch),
        MessageType::Decline => decline(ctx, &client, scope, received, scratch),
        MessageType::Release => release(ctx, &client, scope, received, scratch),
        _ => inform(ctx, &client, scope, scratch),
    };
    Answer {
        request,
        action,
        selector: Some(selector),
    }
}

/// The relay trust of a request and the MAC address the filters read: whether its sender is
/// a trusted relay, and the address; a request the relay rule refuses is dropped.
fn admit(
    ctx: &Context<'_>,
    message: &Message<'_>,
    received: &Received<'_>,
) -> Result<(bool, Option<[u8; 6]>), DropReason> {
    let trusted = relay_gate(ctx, message, received)?;
    Ok((trusted, filter_mac(message)?))
}

/// Notes that a request of a scope's network reached the node ([`crate::heard`]), before the
/// MAC filter, whose refusal says nothing about the way here: of `scope`, the scope that
/// `addr` selected, else of the one disabled scope that holds `addr`. A relay counts when it
/// may name the scope, a client without one when it sends from no address or from the scope's
/// network; a `ciaddr` proves neither. A trusted relay that names a disabled scope outside its
/// links goes to the relay log, as it does for a scope that is served.
fn note_heard(
    ctx: &Context<'_>,
    message: &Message<'_>,
    received: &Received<'_>,
    (addr, selector): (Ipv4Addr, Selector),
    scope: Option<&ScopeImage>,
) {
    let source = *received.source.ip();
    let relay = match selector {
        Selector::ClientAddress => return,
        Selector::Interface => None,
        Selector::LinkSelection | Selector::SubnetSelection | Selector::Giaddr => {
            Some(IpAddr::V4(source))
        }
    };
    // Under Lab without a list the option 118 of a client selects too: no address, no relay.
    let through = relay.filter(|_| !source.is_unspecified());
    let (image, heard) = (ctx.image, ctx.image.heard());
    if let Some(scope) = scope {
        let network = ipnet::IpNet::V4(scope.network);
        heard.note(scope.prefix, through, ctx.now, || match relay {
            Some(relay) => ctx.guard.relay_may_name(image, relay, network),
            None => source.is_unspecified() || on_link(image, scope, source),
        });
        return;
    }
    let Some((prefix, disabled)) = image.disabled_at(IpAddr::V4(addr)) else {
        return;
    };
    let network = disabled.network;
    let counts = match relay {
        Some(relay) => ctx.guard.relay_may_name_disabled(image, relay, network),
        None => source.is_unspecified() || network.contains(&IpAddr::V4(source)),
    };
    if counts {
        heard.note(prefix, through, ctx.now, || true);
    } else if let Some(relay) = relay {
        let named = IpAddr::V4(message.giaddr());
        ctx.guard.refuse_relay_link(relay, named, network, ctx.now);
    }
}

/// Whether the request's sender is a trusted relay (`dhcp.settings.trusted_relays`), so
/// that its relay data counts. A request with a `giaddr` is refused when its sender is not
/// trusted (the sender goes to the relay log) or when the `giaddr` is no unicast address.
pub(super) fn relay_gate(
    ctx: &Context<'_>,
    message: &Message<'_>,
    received: &Received<'_>,
) -> Result<bool, DropReason> {
    let sender = IpAddr::V4(*received.source.ip());
    let trusted = ctx.guard.trusts_sender(ctx.image, sender);
    let giaddr = message.giaddr();
    if giaddr.is_unspecified() {
        return Ok(trusted);
    }
    if !trusted {
        ctx.guard.refuse_relay(sender, IpAddr::V4(giaddr), ctx.now);
        return Err(DropReason::UntrustedRelay);
    }
    if !is_unicast(giaddr) {
        return Err(DropReason::Malformed);
    }
    Ok(true)
}

// WP14.2: the relay counter of a takeover's check (note 2.12).
/// Counts a request of a trusted relay that no served scope took: a scope switched off
/// before a takeover is not in the image. A forged `giaddr` counts too: a usability guard.
fn note_unserved_relay(
    ctx: &Context<'_>,
    message: &Message<'_>,
    received: &Received<'_>,
    trusted: bool,
) {
    let (sender, giaddr) = (*received.source.ip(), message.giaddr());
    // Under the entry and the entry's link that holds `giaddr`; nothing without a list.
    if trusted
        && !giaddr.is_unspecified()
        && let Some((relay, link)) =
            (ctx.image.relay_trust()).link_of(IpAddr::V4(sender), IpAddr::V4(giaddr))
    {
        ctx.guard.relays().note_seen(relay, link, ctx.now);
    }
}

/// What selected the scope, checked against where the request came from (the table of
/// [`select`]): whether the sender's relay data counts ([`relay_link_gate`]), and whether the
/// client's own address selected another network than the listener's
/// ([`client_address_gate`]).
fn gate(
    ctx: &Context<'_>,
    message: &Message<'_>,
    received: &Received<'_>,
    scope: &ScopeImage,
    selector: Selector,
    trusted: bool,
) -> Result<(bool, bool), DropReason> {
    let bound = relay_link_gate(ctx, message, received, scope, selector, trusted)?;
    let remote = client_address_gate(ctx, message, received, scope, selector)?;
    Ok((bound, remote))
}

/// Whether the sender's relay data counts for `scope`: the sender is trusted and the scope's
/// network is one of the links of its entry in the trusted relays
/// ([`crate::relay::RelayTrust::may_name`]). When relay data selected the scope (the link
/// selection sub-option, option 118 or `giaddr`) and it does not count, the request is
/// refused: it goes to the relay log with the scope's network and is dropped as
/// `untrusted_relay`. Otherwise the request is served without its relay data, so that a
/// trusted sender's option 82 (classes, server identifier) counts only on its own links.
fn relay_link_gate(
    ctx: &Context<'_>,
    message: &Message<'_>,
    received: &Received<'_>,
    scope: &ScopeImage,
    selector: Selector,
    trusted: bool,
) -> Result<bool, DropReason> {
    if !trusted {
        return Ok(false);
    }
    let sender = IpAddr::V4(*received.source.ip());
    let network = ipnet::IpNet::V4(scope.network);
    if ctx.guard.relay_may_name(ctx.image, sender, network) {
        return Ok(true);
    }
    if !matches!(
        selector,
        Selector::LinkSelection | Selector::SubnetSelection | Selector::Giaddr
    ) {
        return Ok(false);
    }
    ctx.guard
        .refuse_relay_link(sender, IpAddr::V4(message.giaddr()), network, ctx.now);
    Err(DropReason::UntrustedRelay)
}

/// Whether a request that was not relayed came from the network of its scope. A client
/// sends from no address until it has one and from its address after (RFC 2131 section
/// 4.1), so a request from an address must come from the network that its `ciaddr`, or for
/// a request without one the listener's address, selected; else the sender goes to the
/// relay log with the address it named there (`ciaddr`, else option 50) and the request is
/// dropped as `wrong_network`. Whether a scope that `ciaddr` selected is on another network
/// than the listener's: a renewal routed to the server, which acts only on a lease the
/// client holds there, since its source address is all that says where it came from.
fn client_address_gate(
    ctx: &Context<'_>,
    message: &Message<'_>,
    received: &Received<'_>,
    scope: &ScopeImage,
    selector: Selector,
) -> Result<bool, DropReason> {
    let source = *received.source.ip();
    let named = match selector {
        Selector::ClientAddress => message.ciaddr(),
        Selector::Interface if !source.is_unspecified() => message
            .requested_address()
            .ok()
            .flatten()
            .unwrap_or(Ipv4Addr::UNSPECIFIED),
        _ => return Ok(false),
    };
    if !on_link(ctx.image, scope, source) {
        ctx.guard.refuse_client_address(
            IpAddr::V4(source),
            IpAddr::V4(named),
            ipnet::IpNet::V4(scope.network),
            ctx.now,
        );
        return Err(DropReason::WrongNetwork);
    }
    Ok(selector == Selector::ClientAddress && !on_link(ctx.image, scope, received.local))
}

/// Whether `addr` is on the network of `scope`: the scope it selects is `scope` or a sibling
/// of its shared network (a nested scope around or inside `scope` is another network).
fn on_link(image: &ConfigImage, scope: &ScopeImage, addr: Ipv4Addr) -> bool {
    image.select(addr).is_some_and(|found| {
        image
            .siblings(scope)
            .any(|sibling| sibling.prefix == found.prefix)
    })
}

/// Whether `addr` can be a relay's or a client's own address: not a broadcast, multicast,
/// "this network" (0/8) or reserved (240/4) address. A loopback address stays allowed: a
/// reply to it reaches only this host (a relay or a load generator on the node itself).
fn is_unicast(addr: Ipv4Addr) -> bool {
    !(addr.is_broadcast()
        || addr.is_multicast()
        || addr.octets()[0] == 0
        || addr.octets()[0] >= 240)
}

/// The MAC address the filters and the limits read: any `chaddr` of six octets, whatever
/// `htype` says, so that a client cannot hide its MAC behind another hardware type; none
/// for another length. An Ethernet (`htype` 1) or IEEE 802 (`htype` 6) `chaddr` of another
/// length is refused.
pub(super) fn filter_mac(message: &Message<'_>) -> Result<Option<[u8; 6]>, DropReason> {
    let Ok(chaddr) = message.chaddr() else {
        return Err(DropReason::Malformed);
    };
    match <[u8; 6]>::try_from(chaddr) {
        Ok(mac) => Ok(Some(mac)),
        Err(_) if matches!(message.htype(), 1 | 6) => Err(DropReason::Malformed),
        Err(_) => Ok(None),
    }
}

/// The facts of a request for the classes: circuit-id and remote-id only from a trusted
/// relay.
pub(super) fn facts_of<'a>(message: &Message<'a>, trusted: bool) -> Facts<'a> {
    let mut facts = Facts::of(message);
    if !trusted {
        facts.circuit_id = None;
        facts.remote_id = None;
    }
    facts
}

/// The scope of the shared network that holds `addr`.
fn home<'a>(
    image: &'a ConfigImage,
    scope: &'a ScopeImage,
    addr: Ipv4Addr,
) -> Option<&'a ScopeImage> {
    image
        .siblings(scope)
        .find(|sibling| sibling.network.contains(&addr))
}

/// The lease times of an address: the first matching policy's that sets them (WP8.4),
/// else its pool's, else its scope's; and its pool.
fn times_of<'a>(
    scope: &'a ScopeImage,
    addr: Ipv4Addr,
    decision: &Decision<'_>,
) -> (LeaseTimes, Option<&'a PoolImage>) {
    let (times, pool) = match scope.pool_of(addr) {
        Some(pool) => (pool.lease, Some(pool)),
        None => (scope.lease, None),
    };
    (decision.lease().copied().unwrap_or(times), pool)
}

/// Notes a message of a client a move job moves, on `scope` (ADR 0027); nothing without
/// moving clients.
fn note_moving(ctx: &Context<'_>, message: &Message<'_>, scope: &ScopeImage) {
    if !ctx.image.moving().is_empty()
        && let Ok(mac) = message.mac()
    {
        ctx.image.moving().note(&mac, scope.prefix, ctx.now);
    }
}

/// The time to grant `addr` of `vrf` to the client of `message`: `granted`, or the short
/// lease of a move job that moves the client (ADR 0027) when that is shorter.
fn shortened(
    ctx: &Context<'_>,
    vrf: VrfId,
    addr: Ipv4Addr,
    message: &Message<'_>,
    granted: u32,
) -> u32 {
    ctx.image
        .moving()
        .short_lease(vrf, addr, message.mac().ok(), ctx.now)
        .map_or(granted, |short| granted.min(short))
}

fn later(now: Timestamp, secs: u32) -> Timestamp {
    now.checked_add(Duration::from_secs(u64::from(secs)))
        .unwrap_or(now)
}

/// Whether `lease` belongs to the client of `identity`.
pub fn is_holder(lease: &LeaseView<'_>, identity: &[u8]) -> bool {
    lease.client.is(identity)
}

/// The allocator's request for the client.
fn ask<'a>(
    ctx: &'a Context<'_>,
    client: &'a Inbound<'_, '_>,
    scope: &'a ScopeImage,
    requested: Option<Ipv4Addr>,
) -> Request<'a> {
    Request {
        image: ctx.image,
        scope,
        identity: client.identity,
        // WP8.4: MAC-keyed reservations and the class and policy restrictions.
        hardware: client.hardware,
        admission: client.decision,
        requested,
        leases: ctx.leases,
        offers: ctx.offers,
        ownership: ctx.ownership,
        now: ctx.now,
    }
}

/// The identity an offer of `choice` is held under: a reservation by MAC holds its offer for
/// every identity form of the hardware address, one by Windows' key for every form of the key.
fn offer_key<'i>(client: &Inbound<'_, 'i>, choice: Choice) -> &'i [u8] {
    match (choice, client.held) {
        (Reservation(_), Some(held)) => &held.identity,
        _ => client.identity,
    }
}

/// The reservation's options when the choice is the client's reservation.
fn host_options<'a>(
    ctx: &'a Context<'_>,
    client: &Inbound<'_, '_>,
    home: &ScopeImage,
    choice: Choice,
) -> Option<&'a [tenko_core::dhcp::OptionValue]> {
    match choice {
        // WP8.4: by client identity, then by hardware address.
        Choice::Reservation(_) => ctx
            .image
            .reservation_of(home.prefix, client.identity, client.hardware)
            .map(|reservation| reservation.options.as_slice()),
        _ => None,
    }
}

fn discover(
    ctx: &Context<'_>,
    client: &Inbound<'_, '_>,
    scope: &ScopeImage,
    scratch: &mut Scratch,
) -> Action {
    // The limits on new clients: the MAC address's bindings, then the scope's offer rate. A
    // reserved client is exempt only while it gets its reservation, as in DHCPv6 (IPAM-23).
    let own = || ask(ctx, client, scope, None).free_reservation().is_some();
    if !(holds_lease(ctx, client, scope) || (client.reserved && own())) {
        let limits = ctx.guard.limits(ctx.image);
        if !new_binding_allowed(ctx, client, scope, &limits)
            || !ctx
                .guard
                .take_offer(scope.prefix, limits.offers_per_second, ctx.now)
        {
            return Action::Drop(DropReason::Limited);
        }
    }
    let requested = client.message.requested_address().ok().flatten();
    let until = later(ctx.now, ctx.settings.offer_secs);
    // A claim fails only when another worker held the address for another client after
    // the pick; the next pick skips it.
    for _ in 0..4 {
        let Some(choice) = ctx.allocator.pick(&ask(ctx, client, scope, requested)) else {
            return Action::Drop(DropReason::PoolFull);
        };
        let addr = choice.addr();
        let Some(home) = choice_home(ctx, client, scope, choice) else {
            return Action::Drop(DropReason::PoolFull);
        };
        if !ctx.accepting && !matches!(choice, Choice::Lease(_)) {
            return Action::Drop(DropReason::StoreRefused);
        }
        if !ctx
            .offers
            .hold(home.prefix, addr, offer_key(client, choice), until, ctx.now)
        {
            continue;
        }
        let (times, pool) = times_of(home, addr, client.decision);
        let granted = grant_time(&times, client.message.lease_time().ok().flatten(), None);
        // ADR 0027: the short lease of a moving client.
        let granted = shortened(ctx, home.vrf, addr, client.message, granted);
        let host = host_options(ctx, client, home, choice);
        let lease = Some(assemble::LeaseGrant {
            granted,
            times: times.renewal_times(granted),
        });
        return reply(
            ctx,
            client,
            MessageType::Offer,
            addr,
            assemble::Levels {
                scope: home,
                pool,
                host,
                decision: Some(client.decision),
            },
            lease,
            scratch,
        );
    }
    Action::Drop(DropReason::PoolFull)
}

fn choice_home<'a>(
    ctx: &'a Context<'_>,
    client: &Inbound<'_, '_>,
    scope: &'a ScopeImage,
    choice: Choice,
) -> Option<&'a ScopeImage> {
    match choice {
        // WP8.4: the scope of the client's reservation, by identity or hardware address.
        Choice::Reservation(_) => ctx
            .image
            .client_reservation(scope, client.identity, client.hardware)
            .and_then(|reservation| {
                ctx.image
                    .siblings(scope)
                    .find(|sibling| sibling.prefix == reservation.scope)
            }),
        other => home(ctx.image, scope, other.addr()),
    }
}

/// The REQUEST's state (RFC 2131 section 4.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Selecting,
    InitReboot,
    Renewing,
    Rebinding,
}

#[allow(
    clippy::too_many_lines,
    reason = "the four states of RFC 2131 section 4.3.2, read top to bottom"
)]
fn request(
    ctx: &Context<'_>,
    client: &Inbound<'_, '_>,
    scope: &ScopeImage,
    received: &Received<'_>,
    scratch: &mut Scratch,
) -> Action {
    let message = client.message;
    let (Ok(server_id), Ok(requested)) = (message.server_identifier(), message.requested_address())
    else {
        return Action::Drop(DropReason::Malformed);
    };
    let ciaddr = message.ciaddr();
    let (state, target) = match (server_id, requested) {
        (Some(id), Some(asked)) => {
            if !is_ours(id, client, scope, received) {
                return Action::Ignore(IgnoreReason::OtherServer);
            }
            (State::Selecting, asked)
        }
        (None, Some(asked)) if ciaddr.is_unspecified() => (State::InitReboot, asked),
        (None, _) if !ciaddr.is_unspecified() => {
            if message.giaddr().is_unspecified() {
                (State::Renewing, ciaddr)
            } else {
                (State::Rebinding, ciaddr)
            }
        }
        _ => return Action::Ignore(IgnoreReason::Incomplete),
    };
    let authoritative = scope.authoritative;
    let refuse = |scratch: &mut Scratch, text: &[u8]| {
        if state == State::Selecting || authoritative {
            nak(ctx, client, text, scratch)
        } else {
            Action::Ignore(IgnoreReason::NotAuthoritative)
        }
    };
    let home = home(ctx.image, scope, target);
    let row = home.and_then(|home| ctx.leases.get(home.vrf, target));
    // WP14.2: by its identity, or as the client of an adopted row by Windows' key.
    let holder = row.is_some_and(|lease| is_client(ctx, client, scope, &lease));
    let bound = row.filter(|lease| lease.is_bound(ctx.now) && holder);
    // A renewal routed from another network than the listener's renews only the client's
    // own lease: anything else waits for its rebinding through the relay of its link. A NAK
    // would be broadcast on the listener's link, which the client is not on.
    if client.remote && bound.is_none() {
        return Action::Ignore(IgnoreReason::NoRecord);
    }
    let Some(home) = home else {
        // RFC 2131 section 4.3.2: an address of a disabled scope of the shared network is on
        // this link and no record of the server's; another server may hold it. SELECTING
        // chose this server, so it keeps its NAK.
        if state != State::Selecting && ctx.image.disabled_holds(scope, target) {
            return Action::Ignore(IgnoreReason::DisabledScope);
        }
        return refuse(scratch, b"the address is not on this network");
    };
    if state == State::InitReboot {
        // WP8.4: a reservation by client identity or by hardware address.
        let known = bound.is_some()
            || ctx
                .image
                .client_reservation(scope, client.identity, client.hardware)
                .is_some()
            || ctx.image.siblings(scope).any(|sibling| {
                ctx.leases
                    .by_client(sibling.prefix, client.identity)
                    .is_some()
                    // WP14.2: every form of an adopted row's key gets the same answer.
                    || ask(ctx, client, scope, None)
                        .adopted_holding(sibling.prefix, None)
                        .is_some()
            });
        if !known {
            return Action::Ignore(IgnoreReason::NoRecord);
        }
    }
    let Some(choice) = ctx.allocator.pick(&ask(ctx, client, scope, Some(target))) else {
        return refuse(scratch, b"the address is not available");
    };
    if choice.addr() != target {
        return refuse(scratch, b"the address is not available");
    }
    let (times, pool) = times_of(home, target, client.decision);
    let host = host_options(ctx, client, home, choice);
    let levels = assemble::Levels {
        scope: home,
        pool,
        host,
        decision: Some(client.decision),
    };
    if !ctx.accepting {
        // P3-Q14: a bound lease is answered for the time it still has, and nothing is
        // written; everything else waits for the store.
        let Some(lease) = bound else {
            return Action::Drop(DropReason::StoreRefused);
        };
        let left = lease.ends.saturating_since(ctx.now).as_secs();
        let left = u32::try_from(left).unwrap_or(u32::MAX).max(1);
        let grant = assemble::LeaseGrant {
            granted: left,
            times: times.renewal_times(left),
        };
        return reply(
            ctx,
            client,
            MessageType::Ack,
            target,
            levels,
            Some(grant),
            scratch,
        );
    }
    let granted = grant_time(&times, message.lease_time().ok().flatten(), None);
    // ADR 0027: a client a move job is moving renews with the short lease, so that it
    // comes back soon after the move changes its network.
    let granted = shortened(ctx, home.vrf, target, message, granted);
    let limits = ctx.guard.limits(ctx.image);
    // A client that gets its reservation is exempt from the limits (IPAM-23), except that
    // replacing a row of another identity at it, in any state (a takeover), takes one offer
    // token, also under a held offer: a reservation by MAC admits any option 61, and this
    // keeps a loop of REQUEST and RELEASE under new identifiers within the offer rate.
    let reservation = matches!(choice, Reservation(_));
    let takeover = reservation && row.is_some() && !holder;
    match &bound {
        // The renewal cache: an early renewal of the client's lease is answered from the
        // stored row for the time it has left; nothing is written.
        Some(lease) => {
            if let Some(left) = cached(lease, limits.renew_cache_percent, granted, ctx.now) {
                crate::limits::RENEWALS_CACHED.inc();
                let grant = assemble::LeaseGrant {
                    granted: left,
                    times: times.renewal_times(left),
                };
                return reply(
                    ctx,
                    client,
                    MessageType::Ack,
                    target,
                    levels,
                    Some(grant),
                    scratch,
                );
            }
        }
        None if !reservation && !new_binding_allowed(ctx, client, scope, &limits) => {
            return Action::Drop(DropReason::Limited);
        }
        // A new binding without an offer of its own (a REQUEST that skipped the DISCOVER)
        // counts in the scope's offer rate as a DISCOVER would.
        None if (takeover
            || (!reservation
                && !ctx
                    .offers
                    .held_for(home.prefix, target, client.identity, ctx.now)))
            && !ctx
                .guard
                .take_offer(scope.prefix, limits.offers_per_second, ctx.now) =>
        {
            return Action::Drop(DropReason::Limited);
        }
        // A bound adopted row, and a new binding within the limits.
        _ => {}
    }
    let until = later(ctx.now, ctx.settings.offer_secs);
    let key = offer_key(client, choice);
    // WP14.2: the client's own bound row needs no hold; another form of an adopted row's key
    // may hold an offer of it.
    if !ctx.offers.hold(home.prefix, target, key, until, ctx.now) && bound.is_none() {
        return refuse(scratch, b"the address is not available");
    }
    let kind = match (bound.is_some(), state) {
        (true, State::Rebinding) => LeaseEventKind::Rebound,
        (true, _) => LeaseEventKind::Renewed,
        (false, _) => LeaseEventKind::Granted,
    };
    scratch.change = PendingChange::new(
        kind,
        home.vrf,
        home.prefix,
        target,
        message.htype(),
        client.chaddr,
        client.client_id,
        BindingState::Active,
        ctx.now,
        later(ctx.now, granted),
    );
    // WP14.2 T4d-a: the commit expects the scope's row this decision was made on.
    scratch.change.scope_revision = Some(home.revision);
    describe(client, &mut scratch.change);
    if let Some(held) = client.held.filter(|_| takeover) {
        scratch.change.reserved_by_mac = held.windows_key().is_none();
        scratch.change.reserved_by_key = !scratch.change.reserved_by_mac;
    }
    // Slice 8 follow-ups: the DDNS settings the reply's option 81 uses go to the row, so
    // that the DDNS worker writes the names by the same decision.
    scratch.change.ddns_policy = client.decision.ddns().cloned();
    let grant = assemble::LeaseGrant {
        granted,
        times: times.renewal_times(granted),
    };
    match reply(
        ctx,
        client,
        MessageType::Ack,
        target,
        levels,
        Some(grant),
        scratch,
    ) {
        Action::Reply { kind, len, dest } => Action::CommitThenReply { kind, len, dest },
        other => other,
    }
}

/// Whether the client holds a bound lease in the scope or its shared network, by its
/// identity or as the client of an adopted row by Windows' key.
fn holds_lease(ctx: &Context<'_>, client: &Inbound<'_, '_>, scope: &ScopeImage) -> bool {
    let bound = |lease: &LeaseView<'_>| lease.is_bound(ctx.now);
    let request = ask(ctx, client, scope, None);
    ctx.image.siblings(scope).any(|sibling| {
        (ctx.leases.by_client(sibling.prefix, client.identity))
            .filter(bound)
            .or_else(|| request.adopted_holding(sibling.prefix, None))
            .is_some()
    })
}

/// Whether the client is `lease`'s: by its identity, or as the client of an adopted row
/// ([`crate::allocator::Request::is_client`]).
fn is_client(
    ctx: &Context<'_>,
    client: &Inbound<'_, '_>,
    scope: &ScopeImage,
    lease: &LeaseView<'_>,
) -> bool {
    ask(ctx, client, scope, None).is_client(lease)
}

/// Whether a new binding of the client keeps its MAC address within `leases_per_mac` in the
/// scope and its shared network; a refusal goes to the limit log.
fn new_binding_allowed(
    ctx: &Context<'_>,
    client: &Inbound<'_, '_>,
    scope: &ScopeImage,
    limits: &crate::limits::Limits,
) -> bool {
    let cap = limits.leases_per_mac;
    if cap == 0 {
        return true;
    }
    let Ok(Some(mac)) = filter_mac(client.message) else {
        return true;
    };
    let held: usize = ctx
        .image
        .siblings(scope)
        .map(|sibling| ctx.leases.mac_bindings(sibling.prefix, mac))
        .sum();
    if held < cap as usize {
        return true;
    }
    ctx.guard.refuse_limit(
        crate::limits::Limit::LeasesPerMac,
        &mac,
        scope.prefix,
        (cap, u32::try_from(held).unwrap_or(u32::MAX)),
        None,
        ctx.now,
    );
    false
}

/// The time a bound lease has left when a renewal of it may be answered from the stored
/// row: within `percent` of its lease time counted from its last commit (`cltt`), and no
/// longer than the server would grant now. The answer never runs past the committed end. A
/// row whose client time is later than now (the clock stepped back) commits, which tells the
/// whole lease time again.
fn cached(lease: &LeaseView<'_>, percent: u8, granted: u32, now: Timestamp) -> Option<u32> {
    if percent == 0 || lease.cltt > now {
        return None;
    }
    let total = lease.ends.saturating_since(lease.cltt).as_secs();
    let age = now.saturating_since(lease.cltt).as_secs();
    let left = lease.ends.saturating_since(now).as_secs();
    if total == 0 || left == 0 || age.saturating_mul(100) >= u64::from(percent) * total {
        return None;
    }
    let left = u32::try_from(left).ok()?;
    (left <= granted).then_some(left)
}

/// Whether option 54 names this server: the effective server identifier, the scope's or
/// the listener's address.
fn is_ours(
    id: Ipv4Addr,
    client: &Inbound<'_, '_>,
    scope: &ScopeImage,
    received: &Received<'_>,
) -> bool {
    id == client.server_id || Some(id) == scope.server_id || id == received.local
}

/// The parts of the request the lease row keeps: host name, FQDN, relay, fingerprint.
fn describe(client: &Inbound<'_, '_>, change: &mut PendingChange) {
    let message = client.message;
    if let Ok(Some(name)) = message.host_name() {
        change.hostname.set(name);
    }
    if let Ok(Some(fqdn)) = message.client_fqdn() {
        let name = fqdn.name();
        let mut text = [0u8; 255];
        let mut len = 0;
        for label in name.labels() {
            let need = label.len() + usize::from(len > 0);
            if len + need > text.len() {
                break;
            }
            if len > 0 {
                text[len] = b'.';
                len += 1;
            }
            text[len..len + label.len()].copy_from_slice(label);
            len += label.len();
        }
        change.fqdn.set(&text[..len]);
        // WP8.3: the flags tell the DDNS worker who writes the A record.
        change.fqdn_flags = Some(fqdn.flags());
    }
    if let Some(info) = client.relay {
        let mut relay = PendingRelay {
            giaddr: message.giaddr(),
            raw: InlineBytes::default(),
        };
        relay.raw.set(info.as_bytes());
        change.relay = Some(relay);
    }
    let mut fingerprint = PendingFingerprint::default();
    let mut prl = [0u8; 255];
    if let Ok(Some(list)) = message.option_data(super::code::PARAMETER_REQUEST_LIST, &mut prl) {
        fingerprint.parameters.set(list);
    }
    if let Ok(Some(class)) = message.vendor_class_identifier() {
        fingerprint.vendor_class.set(class);
    }
    fingerprint.user_class = matches!(message.option(super::code::USER_CLASS), Ok(Some(_)));
    fingerprint.client_fqdn = matches!(message.option(super::code::CLIENT_FQDN), Ok(Some(_)));
    fingerprint.architecture = message
        .client_architectures()
        .ok()
        .flatten()
        .map(|list| list.first());
    change.fingerprint = Some(fingerprint);
}

fn decline(
    ctx: &Context<'_>,
    client: &Inbound<'_, '_>,
    scope: &ScopeImage,
    received: &Received<'_>,
    scratch: &mut Scratch,
) -> Action {
    let message = client.message;
    let (Ok(server_id), Ok(Some(addr))) =
        (message.server_identifier(), message.requested_address())
    else {
        return Action::Ignore(IgnoreReason::Incomplete);
    };
    if server_id.is_some_and(|id| !is_ours(id, client, scope, received)) {
        return Action::Ignore(IgnoreReason::OtherServer);
    }
    let Some(home) = home(ctx.image, scope, addr) else {
        return Action::Ignore(IgnoreReason::NotHolder);
    };
    let holds = ctx
        .leases
        .get(home.vrf, addr)
        .is_some_and(|lease| lease.state.holds_address() && is_client(ctx, client, scope, &lease));
    if !holds {
        return Action::Ignore(IgnoreReason::NotHolder);
    }
    if !ctx.accepting {
        return Action::Drop(DropReason::StoreRefused);
    }
    // The declined address is abandoned for the hold time and belongs to no client, so
    // that the allocator offers it to nobody, the decliner included (as Kea does).
    scratch.change = PendingChange::new(
        LeaseEventKind::Declined,
        home.vrf,
        home.prefix,
        addr,
        0,
        &[],
        None,
        BindingState::Abandoned,
        ctx.now,
        later(ctx.now, ctx.settings.decline_hold_secs),
    );
    Action::Commit
}

fn release(
    ctx: &Context<'_>,
    client: &Inbound<'_, '_>,
    scope: &ScopeImage,
    received: &Received<'_>,
    scratch: &mut Scratch,
) -> Action {
    let message = client.message;
    let addr = message.ciaddr();
    if let Ok(Some(id)) = message.server_identifier()
        && !is_ours(id, client, scope, received)
    {
        return Action::Ignore(IgnoreReason::OtherServer);
    }
    let Some(home) = home(ctx.image, scope, addr) else {
        return Action::Ignore(IgnoreReason::NotHolder);
    };
    let holds = ctx.leases.get(home.vrf, addr).is_some_and(|lease| {
        lease.state == BindingState::Active && is_client(ctx, client, scope, &lease)
    });
    if !holds {
        return Action::Ignore(IgnoreReason::NotHolder);
    }
    // A client releases at most a few times an hour: one RELEASE more is dropped and the
    // client keeps its lease, so that a loop of RELEASE and REQUEST writes nothing more.
    if !ctx.guard.release_allowed(client.identity) {
        return Action::Drop(DropReason::RateLimited);
    }
    if !ctx.accepting {
        return Action::Drop(DropReason::StoreRefused);
    }
    scratch.change = PendingChange::new(
        LeaseEventKind::Released,
        home.vrf,
        home.prefix,
        addr,
        message.htype(),
        client.chaddr,
        client.client_id,
        BindingState::Released,
        ctx.now,
        ctx.now,
    );
    Action::Commit
}

fn inform(
    ctx: &Context<'_>,
    client: &Inbound<'_, '_>,
    scope: &ScopeImage,
    scratch: &mut Scratch,
) -> Action {
    let ciaddr = client.message.ciaddr();
    if ciaddr.is_unspecified() {
        return Action::Ignore(IgnoreReason::Incomplete);
    }
    let home = match home(ctx.image, scope, ciaddr) {
        Some(home) => home,
        // As in `request`: no record, and the scope's options are not the client's.
        None if ctx.image.disabled_holds(scope, ciaddr) => {
            return Action::Ignore(IgnoreReason::DisabledScope);
        }
        None => scope,
    };
    let levels = assemble::Levels {
        scope: home,
        pool: home.pool_of(ciaddr),
        host: None,
        // WP8.4: the policies' options apply to INFORM too.
        decision: Some(client.decision),
    };
    reply(
        ctx,
        client,
        MessageType::Ack,
        Ipv4Addr::UNSPECIFIED,
        levels,
        None,
        scratch,
    )
}

/// Writes an OFFER or ACK (with `lease`) or an INFORM's ACK (without) and decides where it
/// goes.
fn reply(
    ctx: &Context<'_>,
    client: &Inbound<'_, '_>,
    kind: MessageType,
    yiaddr: Ipv4Addr,
    levels: assemble::Levels<'_>,
    lease: Option<assemble::LeaseGrant>,
    scratch: &mut Scratch,
) -> Action {
    let message = client.message;
    let Ok(mut builder) = MessageBuilder::reply(&mut scratch.reply, message, kind) else {
        return Action::Drop(DropReason::Malformed);
    };
    builder.yiaddr(yiaddr);
    if kind == MessageType::Ack {
        builder.ciaddr(message.ciaddr());
    }
    // WP8.4: a boot reply's next server and boot file field.
    if let Some((_, file)) = boot::boot_reply(&levels) {
        boot::header(&mut builder, &levels, file);
    }
    let written = assemble::options(
        &mut builder,
        &assemble::Reply {
            message,
            server_id: client.server_id,
            client_id: client.client_id,
            relay: client.echo,
            lease,
            levels,
        },
        &mut scratch.prl,
        &mut scratch.vendor,
        &mut scratch.left_out,
    );
    if written.is_err() {
        return Action::Drop(DropReason::Malformed);
    }
    let Ok(len) = builder.finish() else {
        return Action::Drop(DropReason::Malformed);
    };
    ctx.guard
        .left_out(Family::V4, levels.scope.prefix, &scratch.left_out, ctx.now);
    Action::Reply {
        kind,
        len,
        dest: destination(message, kind, yiaddr, client.source, ctx.settings),
    }
}

/// A NAK: option 53, 54, a message (option 56), the client identifier and option 82; the
/// broadcast bit set when it goes through a relay (RFC 2131 section 4.3.2).
fn nak(ctx: &Context<'_>, client: &Inbound<'_, '_>, text: &[u8], scratch: &mut Scratch) -> Action {
    let message = client.message;
    let Ok(mut builder) = MessageBuilder::reply(&mut scratch.reply, message, MessageType::Nak)
    else {
        return Action::Drop(DropReason::Malformed);
    };
    if !message.giaddr().is_unspecified() {
        builder.broadcast(true);
    }
    let mut written = builder
        .server_identifier(client.server_id)
        .and_then(|b| b.option(super::code::MESSAGE, text))
        .map(|_| ());
    if written.is_ok()
        && let Some(id) = client.client_id
    {
        written = builder
            .option(super::code::CLIENT_IDENTIFIER, id)
            .map(|_| ());
    }
    if written.is_ok()
        && let Some(info) = client.echo
    {
        written = builder.relay_agent_info(info.as_bytes()).map(|_| ());
    }
    let (Ok(()), Ok(len)) = (written, builder.finish()) else {
        return Action::Drop(DropReason::Malformed);
    };
    Action::Reply {
        kind: MessageType::Nak,
        len,
        dest: destination(
            message,
            MessageType::Nak,
            Ipv4Addr::UNSPECIFIED,
            client.source,
            ctx.settings,
        ),
    }
}

/// The destination of a reply (RFC 2131 section 4.1) to a request from `source`: the
/// relay at `giaddr` (the engine serves only trusted relays); a NAK by broadcast; `ciaddr`
/// when the request came from it, else the address it came from (a broadcast when that is
/// no unicast address), so that a reply never goes to a third party the request only
/// names; a broadcast or the client's hardware address for a client without an address.
pub fn destination(
    message: &Message<'_>,
    kind: MessageType,
    yiaddr: Ipv4Addr,
    source: Ipv4Addr,
    settings: &EngineSettings,
) -> Destination {
    let giaddr = message.giaddr();
    if !giaddr.is_unspecified() {
        return Destination::Relay(SocketAddrV4::new(giaddr, settings.relay_port));
    }
    if kind == MessageType::Nak {
        return Destination::Broadcast(settings.client_port);
    }
    let ciaddr = message.ciaddr();
    if !ciaddr.is_unspecified() {
        return if is_unicast(source) {
            Destination::Client(SocketAddrV4::new(source, settings.client_port))
        } else {
            Destination::Broadcast(settings.client_port)
        };
    }
    match message.mac() {
        Ok(mac) if !message.broadcast() && !yiaddr.is_unspecified() => Destination::Link {
            addr: yiaddr,
            mac,
            port: settings.client_port,
        },
        _ => Destination::Broadcast(settings.client_port),
    }
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, time::Duration};

    use tenko_core::{
        NodeId, PrefixId, VrfId,
        dhcp::{BindingState, LeaseEventKind},
    };

    use super::*;
    use crate::lease::PendingChange;

    #[test]
    fn the_renewal_cache_commits_a_row_whose_client_time_is_after_now() {
        let now = Timestamp::now();
        let at = |secs| now.checked_add(Duration::from_secs(secs)).expect("a time");
        let row = |cltt| {
            PendingChange::new(
                LeaseEventKind::Renewed,
                VrfId(uuid::Uuid::nil()),
                PrefixId::generate(),
                Ipv4Addr::new(192, 0, 2, 10),
                1,
                &[0x00, 0x00, 0x5e, 0x00, 0x53, 0x01],
                None,
                BindingState::Active,
                cltt,
                at(3_600),
            )
            .to_lease(NodeId(1), None)
        };
        let cached_at = |cltt, when| cached(&LeaseView::of(&row(cltt)), 25, 3_600, when);
        // Committed just now with its client time raised after a step back: every renewal
        // commits while the clock is behind it, so none is told less than its lease time.
        assert_eq!(cached_at(at(60), now), None);
        assert_eq!(cached_at(at(1_200), at(600)), None);
        // An early renewal is answered from the row, a late one commits.
        assert_eq!(cached_at(now, at(600)), Some(3_000));
        assert_eq!(cached_at(now, at(1_800)), None);
    }
}
