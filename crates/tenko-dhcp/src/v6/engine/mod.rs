//! The DHCPv6 engine (RFC 8415, WP9.1): a pure function of the configuration image, the
//! DHCPv6 lease table, the offers held, the request and the clock, which returns what to
//! send, where, and the lease change to commit first, as the DHCPv4 engine of
//! [`crate::v4::engine`] does.
//!
//! [`handle`] reads one received datagram:
//!
//! - **The relays** ([`RelayChain`]). A RELAY-FORW is walked to the client's message, at
//!   most eight relays deep; the reply goes back through a RELAY-REPL per relay with its
//!   Interface-Id echoed, to the address the outermost RELAY-FORW came from. The chain is
//!   served only from trusted relays ([`relays_trusted`], `dhcp.settings.trusted_relays`):
//!   the outermost by the datagram's source, each inner relay by the peer address its
//!   enclosing relay recorded; only the data of trusted relays selects a scope or feeds the
//!   MAC filters.
//! - **The client.** Its DUID (option 1); its link-layer address from the Client
//!   Link-Layer Address option the relay on its link added (RFC 6939), else from a
//!   DUID-LLT or DUID-LL, for the MAC filters (DHCP-08), the reservations by MAC and the
//!   correlation with its DHCPv4 lease (DHCP-11).
//! - **The scope** ([`select`]): the relay's Interface-Id when a scope names it, else the
//!   link address of the innermost relay that sends one (RFC 6221: a lightweight relay
//!   sends zero and the relay above names the link), else, for a client on the listener's
//!   link, the listener's address, when the message comes from a link-local address or one
//!   of the listener's network ([`from_listener_link`]). A scope of a shared network brings
//!   its siblings into the choice of address.
//! - **The message** (RFC 8415 section 18.3): SOLICIT gets an ADVERTISE and writes nothing
//!   (the address is held in [`Offers6`]), or with Rapid Commit, where the scope allows it,
//!   a REPLY after the commit; REQUEST, RENEW and REBIND get a REPLY after the commit, with
//!   lifetimes of zero for the addresses the client may no longer use; CONFIRM gets
//!   `Success` or `NotOnLink`; RELEASE and DECLINE commit and get a REPLY with `Success`;
//!   INFORMATION-REQUEST gets the options. One message is one change of up to
//!   [`MAX_BINDINGS`] bindings.
//! - **The reply** ([`assemble`]): the server's DUID, the client's, the `IA_NA`s in the
//!   client's order, the status, Rapid Commit, the client FQDN of RFC 4704 with the
//!   server's flags, and the options the client asks for (23, 24 and 56 among them) from
//!   the reservation, the pool and the scope.
//!
//! WP9.2 adds `IA_PD` (RFC 8415 sections 6.3 and 18.3): the `IA_PD`s of a message follow
//! its `IA_NA`s within [`MAX_BINDINGS`], each gets a prefix of a delegation pool of the
//! scope or a sibling of its shared network ([`alloc::pick_pd`]) or `NoPrefixAvail`, and a
//! delegated prefix is a binding of kind `pd` in the same change. RELEASE gives prefixes
//! back; DECLINE and CONFIRM concern addresses only (RFC 8415 sections 18.3.3 and 18.3.8).
//!
//! Classes and policies are DHCPv4 only. From the parse to the change in
//! [`Scratch6::change`] nothing allocates (`tests/alloc.rs`).

pub mod alloc;
pub mod assemble;
pub mod metrics;
pub mod offers;

use std::{
    net::{IpAddr, Ipv6Addr, SocketAddrV6},
    time::Duration,
};

use tenko_core::{
    PrefixId, Timestamp,
    dhcp::{BindingState, FilterVerdict, Lease6Kind, LeaseEventKind, lease::MAX_IDENTITY6},
};
use tenko_ipam::net::Family;

use self::{
    alloc::{Client, Source},
    assemble::{IaReply, Levels6, Reply6},
};
pub use self::{
    metrics::{Metrics6Snapshot, WorkerMetrics6},
    offers::Offers6,
};
use super::{
    IaNa, IaPd, Message, MessageType, RelayChain, code,
    image::Scope6Image,
    lease::{Binding6, Lease6Table, MAX_BINDINGS, PendingChange6, PendingRelay6},
    option::flags_from_v4,
    status,
};
use crate::{
    image::{ConfigImage, DisabledScope},
    lease::InlineBytes,
    v4::{
        WireName,
        engine::{DropReason, ListenMode},
    },
};

/// The largest datagram the engine writes: an Ethernet MTU less the IPv6 and UDP headers.
pub const REPLY_CAPACITY6: usize = 1500 - 40 - 8;

/// The engine's settings (`[dhcp]` and `[dhcp.v6]` of `tenko.toml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Engine6Settings {
    /// How long an ADVERTISE holds its addresses (`[dhcp] offer_secs`, 10).
    pub offer_secs: u32,
    /// How long a declined address stays abandoned (`[dhcp.decline] hold_secs`).
    pub decline_hold_secs: u32,
    /// The port replies to a relay agent go to (547).
    pub relay_port: u16,
    /// The port replies to a client go to (546).
    pub client_port: u16,
}

impl Default for Engine6Settings {
    fn default() -> Self {
        Self {
            offer_secs: 10,
            decline_hold_secs: 86_400,
            relay_port: super::SERVER_PORT,
            client_port: super::CLIENT_PORT,
        }
    }
}

/// One received datagram.
#[derive(Debug, Clone, Copy)]
pub struct Received6<'a> {
    /// The octets.
    pub bytes: &'a [u8],
    /// Where it came from.
    pub source: SocketAddrV6,
    /// The listener's address: the address that tells the link of a client on it.
    pub local: Ipv6Addr,
    /// The listener's mode.
    pub mode: ListenMode,
}

/// What the engine reads.
pub struct Context6<'a> {
    /// The configuration image.
    pub image: &'a ConfigImage,
    /// The DHCPv6 lease table.
    pub leases: &'a dyn Lease6Table,
    /// The offers held.
    pub offers: &'a Offers6,
    /// The settings.
    pub settings: &'a Engine6Settings,
    /// The node's protections: the profile in force and the relay log.
    pub guard: &'a crate::guard::Guard,
    /// The server's DUID (option 2).
    pub server_duid: &'a [u8],
    /// Whether the store takes lease writes now (P3-Q14).
    pub accepting: bool,
    /// Now.
    pub now: Timestamp,
}

/// Where a reply goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination6 {
    /// The relay that sent the RELAY-FORW, on the relay port.
    Relay(SocketAddrV6),
    /// The client, on the client port.
    Client(SocketAddrV6),
}

impl Destination6 {
    /// The socket address.
    pub fn address(self) -> SocketAddrV6 {
        match self {
            Self::Relay(address) | Self::Client(address) => address,
        }
    }
}

/// Why a well-formed request got no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ignore6 {
    /// A server's message (ADVERTISE, REPLY, RECONFIGURE, RELAY-REPL).
    NotRequest,
    /// A message type a server does not answer.
    OtherType,
    /// A message for another server (its Server Identifier).
    OtherServer,
    /// A message without the options its type needs, or with ones it must not have (RFC
    /// 8415 section 16).
    Incomplete,
}

/// What to do with a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action6 {
    /// Send the reply in [`Scratch6::reply`] now.
    Reply {
        /// The reply's type.
        kind: MessageType,
        /// Its length.
        len: usize,
        /// Where it goes.
        dest: Destination6,
    },
    /// Commit [`Scratch6::change`], then send the reply.
    CommitThenReply {
        /// The reply's type.
        kind: MessageType,
        /// Its length.
        len: usize,
        /// Where it goes.
        dest: Destination6,
    },
    /// Drop and count.
    Drop(DropReason),
    /// No answer.
    Ignore(Ignore6),
}

/// How the scope was selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selector6 {
    /// The relay's Interface-Id.
    InterfaceId,
    /// The relay's link address.
    LinkAddress,
    /// The listener's address (a client on the listener's link).
    Listener,
}

/// The engine's answer to one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer6 {
    /// The client's message type, when the message parsed.
    pub request: Option<MessageType>,
    /// What to do.
    pub action: Action6,
    /// How the scope was selected.
    pub selector: Option<Selector6>,
}

/// A worker's buffers, made once.
#[derive(Debug, Clone)]
pub struct Scratch6 {
    /// The reply.
    pub reply: [u8; REPLY_CAPACITY6],
    /// The lease change of [`Action6::CommitThenReply`].
    pub change: PendingChange6,
    /// The codes of the reply's configuration options.
    codes: assemble::Codes,
}

impl Scratch6 {
    /// The buffers of one worker, on the heap.
    pub fn new() -> Box<Self> {
        Box::new(Self {
            reply: [0; REPLY_CAPACITY6],
            change: PendingChange6::new(&[0, 0, 0], Timestamp::now()),
            codes: assemble::Codes::default(),
        })
    }
}

/// The request as the paths below read it.
struct Inbound<'m> {
    chain: &'m RelayChain<'m>,
    message: Message<'m>,
    duid: &'m [u8],
    link_layer: Option<(u16, &'m [u8])>,
    mac: Option<[u8; 6]>,
}

impl Inbound<'_> {
    fn client(&self) -> Client<'_> {
        Client {
            duid: self.duid,
            mac: self.mac,
        }
    }
}

fn answer(request: Option<MessageType>, action: Action6) -> Answer6 {
    Answer6 {
        request,
        action,
        selector: None,
    }
}

fn later(now: Timestamp, secs: u32) -> Timestamp {
    now.checked_add(Duration::from_secs(u64::from(secs)))
        .unwrap_or(now)
}

/// The scope of a request: the relay's Interface-Id, the relay's link address, else the
/// listener's address for a client on its link.
pub fn select<'a>(
    image: &'a ConfigImage,
    chain: &RelayChain<'_>,
    local: Ipv6Addr,
) -> Option<(&'a Scope6Image, Selector6)> {
    let v6 = image.v6();
    if chain.is_relayed() {
        if let Some(scope) = chain
            .trusted_relays()
            .rev()
            .filter_map(|relay| relay.interface_id().ok().flatten())
            .find_map(|id| v6.by_interface_id(id))
        {
            return Some((scope, Selector6::InterfaceId));
        }
        return chain
            .link_address()
            .and_then(|link| v6.select(link))
            .map(|scope| (scope, Selector6::LinkAddress));
    }
    v6.select(local).map(|scope| (scope, Selector6::Listener))
}

/// How many relays of `chain`, from the outermost, are trusted (RFC 8415 section 19 leaves
/// the trust of a relay to the server): the outermost by the datagram's source, each inner
/// relay by the peer address its enclosing relay recorded, which is where that relay's
/// message came from. Only the data of these relays counts. An inner relay further in that
/// names a link (a link address other than `::`) is refused; one that names none (the form
/// of a lightweight relay of RFC 6221) is passed through with its data ignored, unless its
/// peer address is trusted too: an operator whose relays have lightweight relays below them
/// lists the link-local prefix `fe80::/10`, which never makes a link-local sender an
/// outermost relay. The first relay that is not trusted goes to the relay log when the
/// message is refused: the one to list, whatever stands below it.
///
/// # Errors
///
/// [`DropReason::UntrustedRelay`].
pub fn relays_trusted(
    ctx: &Context6<'_>,
    chain: &RelayChain<'_>,
    source: Ipv6Addr,
) -> Result<usize, DropReason> {
    let Some(outermost) = chain.outermost() else {
        return Ok(0);
    };
    let trusts = |addr: Ipv6Addr| ctx.guard.trusts_relay(ctx.image, IpAddr::V6(addr));
    if !ctx.guard.trusts_sender(ctx.image, IpAddr::V6(source)) {
        ctx.guard.refuse_relay(
            IpAddr::V6(source),
            IpAddr::V6(outermost.link_address()),
            ctx.now,
        );
        return Err(DropReason::UntrustedRelay);
    }
    let mut trusted = 1;
    let mut untrusted = None;
    let mut outer = outermost;
    for inner in chain.relays().skip(1) {
        let peer = outer.peer_address();
        if untrusted.is_none() && trusts(peer) {
            trusted += 1;
        } else {
            let peer = *untrusted.get_or_insert(peer);
            if !inner.link_address().is_unspecified() {
                let named = IpAddr::V6(inner.link_address());
                ctx.guard
                    .refuse_inner_relay(IpAddr::V6(peer), named, ctx.now);
                return Err(DropReason::UntrustedRelay);
            }
        }
        outer = inner;
    }
    Ok(trusted)
}

/// Whether every relay whose data counts (the trusted relays of `chain`, from the
/// outermost) may name `scope`: each relay's address (the datagram's source for the
/// outermost, the peer address its enclosing relay recorded for an inner one) must have an
/// entry in the trusted relays whose links name the scope
/// ([`crate::relay::RelayTrust::may_name`]). A forged outermost relay can write any inner
/// chain, so its own links bound what the chain may select. A refusal goes to the relay log
/// with the scope's network and is dropped as `untrusted_relay`; a message that is not
/// relayed is not checked.
///
/// # Errors
///
/// [`DropReason::UntrustedRelay`].
pub fn relays_may_name(
    ctx: &Context6<'_>,
    chain: &RelayChain<'_>,
    source: Ipv6Addr,
    scope: &Scope6Image,
) -> Result<(), DropReason> {
    let network = ipnet::IpNet::V6(scope.network);
    let may = |relay| ctx.guard.relay_may_name(ctx.image, relay, network);
    match first_outside(chain, source, may) {
        None => Ok(()),
        Some((relay, named)) => {
            ctx.guard.refuse_relay_link(relay, named, network, ctx.now);
            Err(DropReason::UntrustedRelay)
        }
    }
}

/// The first relay of `chain` whose data counts and that `may` does not let name the scope:
/// its address, and the link address it named.
fn first_outside(
    chain: &RelayChain<'_>,
    source: Ipv6Addr,
    may: impl Fn(IpAddr) -> bool,
) -> Option<(IpAddr, IpAddr)> {
    let mut addr = source;
    for relay in chain.trusted_relays() {
        if !may(IpAddr::V6(addr)) {
            return Some((IpAddr::V6(addr), IpAddr::V6(relay.link_address())));
        }
        addr = relay.peer_address();
    }
    None
}

/// The one disabled scope a request selects, as [`select`] selects one that serves; none when
/// several do.
fn select_disabled<'a>(
    image: &'a ConfigImage,
    chain: &RelayChain<'_>,
    local: Ipv6Addr,
) -> Option<(PrefixId, &'a DisabledScope)> {
    if !chain.is_relayed() {
        return image.disabled_at(IpAddr::V6(local));
    }
    for relay in chain.trusted_relays().rev() {
        let Some(id) = relay.interface_id().ok().flatten() else {
            continue;
        };
        let mut named = image
            .disabled_scopes()
            .filter(|(_, scope)| scope.interface_id.as_deref() == Some(id));
        if let Some(found) = named.next() {
            return named.next().is_none().then_some(found);
        }
    }
    image.disabled_at(IpAddr::V6(chain.link_address()?))
}

/// Notes that a request of a scope's network reached the node ([`crate::heard`]), as the
/// DHCPv4 engine does: of `scope`, the scope the request selected, else of the one disabled
/// scope it names.
fn note_heard(
    ctx: &Context6<'_>,
    chain: &RelayChain<'_>,
    received: &Received6<'_>,
    scope: Option<&Scope6Image>,
) {
    let source = *received.source.ip();
    let relay = chain.is_relayed().then_some(IpAddr::V6(source));
    let (image, heard) = (ctx.image, ctx.image.heard());
    if let Some(scope) = scope {
        let network = ipnet::IpNet::V6(scope.network);
        let may = |relay| ctx.guard.relay_may_name(image, relay, network);
        heard.note(scope.prefix, relay, ctx.now, || {
            if chain.is_relayed() {
                first_outside(chain, source, may).is_none()
            } else {
                on_listener_link(image, scope, source)
            }
        });
        return;
    }
    let Some((prefix, disabled)) = select_disabled(image, chain, received.local) else {
        return;
    };
    let network = disabled.network;
    let may = |relay| ctx.guard.relay_may_name_disabled(image, relay, network);
    if let Some((relay, named)) = first_outside(chain, source, may) {
        ctx.guard.refuse_relay_link(relay, named, network, ctx.now);
    } else if chain.is_relayed()
        || source.is_unicast_link_local()
        || network.contains(&IpAddr::V6(source))
    {
        heard.note(prefix, relay, ctx.now, || true);
    }
}

/// Whether `source` is an address a client on the link of `scope` sends from: a link-local
/// one, or one on the scope's network or its shared network's.
fn on_listener_link(image: &ConfigImage, scope: &Scope6Image, source: Ipv6Addr) -> bool {
    let v6 = image.v6();
    source.is_unicast_link_local()
        || v6.select(source).is_some_and(|found| {
            v6.siblings(scope)
                .any(|sibling| sibling.prefix == found.prefix)
        })
}

/// Whether a message that was not relayed came from the listener's link: a client sends from
/// its link-local address (RFC 8415 section 13.1; this server sends no Server Unicast
/// option), so its source must be link-local or on the network of the listener's scope or
/// its shared network, else the sender goes to the relay log and the message is dropped as
/// `wrong_network`, as DHCPv4 does (`docs/dhcp.md` section 9.1).
fn from_listener_link(
    ctx: &Context6<'_>,
    chain: &RelayChain<'_>,
    received: &Received6<'_>,
    scope: &Scope6Image,
) -> Result<(), DropReason> {
    let source = *received.source.ip();
    if chain.is_relayed() || on_listener_link(ctx.image, scope, source) {
        return Ok(());
    }
    ctx.guard.refuse_client_address(
        IpAddr::V6(source),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ipnet::IpNet::V6(scope.network),
        ctx.now,
    );
    Err(DropReason::WrongNetwork)
}

/// The client's link-layer address: the RFC 6939 option of the relay on its link, else the
/// one of its DUID.
fn link_layer_of<'a>(
    chain: &RelayChain<'a>,
    duid: Option<super::Duid<'a>>,
) -> Option<(u16, &'a [u8])> {
    chain
        .client_link_layer()
        .map(|link| (link.kind, link.address))
        .or_else(|| duid.and_then(|duid| duid.link_layer()))
}

/// Handles one received datagram: the reply in `scratch.reply`, the lease change in
/// `scratch.change`, and what to do with them.
#[allow(
    clippy::too_many_lines,
    reason = "the checks of RFC 8415 section 16 and the scope, in order, before the dispatch"
)]
pub fn handle(ctx: &Context6<'_>, received: &Received6<'_>, scratch: &mut Scratch6) -> Answer6 {
    let Ok(message) = Message::parse(received.bytes) else {
        return answer(None, Action6::Drop(DropReason::Malformed));
    };
    let Ok(mut chain) = RelayChain::parse(message) else {
        return answer(None, Action6::Drop(DropReason::Malformed));
    };
    let client = chain.client();
    let kind = client.kind();
    let request = Some(kind);
    match kind {
        MessageType::Solicit
        | MessageType::Request
        | MessageType::Confirm
        | MessageType::Renew
        | MessageType::Rebind
        | MessageType::Release
        | MessageType::Decline
        | MessageType::InformationRequest => {}
        MessageType::Advertise
        | MessageType::Reply
        | MessageType::Reconfigure
        | MessageType::RelayForw
        | MessageType::RelayRepl => {
            return answer(request, Action6::Ignore(Ignore6::NotRequest));
        }
        MessageType::Other(_) => return answer(request, Action6::Ignore(Ignore6::OtherType)),
    }
    let (Ok(client_id), Ok(server_id)) = (client.client_id(), client.server_id()) else {
        return answer(request, Action6::Drop(DropReason::Malformed));
    };
    // RFC 8415 section 16: which messages carry a Server Identifier, and whose.
    let ours = server_id.map(|id| id.as_bytes() == ctx.server_duid);
    let server_rule = match kind {
        MessageType::Solicit | MessageType::Confirm | MessageType::Rebind => match ours {
            None => Ok(()),
            Some(_) => Err(Ignore6::Incomplete),
        },
        MessageType::Request | MessageType::Renew | MessageType::Release | MessageType::Decline => {
            match ours {
                Some(true) => Ok(()),
                Some(false) => Err(Ignore6::OtherServer),
                None => Err(Ignore6::Incomplete),
            }
        }
        _ => match ours {
            Some(false) => Err(Ignore6::OtherServer),
            _ => Ok(()),
        },
    };
    if let Err(reason) = server_rule {
        return answer(request, Action6::Ignore(reason));
    }
    if client_id.is_none() && kind != MessageType::InformationRequest {
        return answer(request, Action6::Ignore(Ignore6::Incomplete));
    }
    match relays_trusted(ctx, &chain, *received.source.ip()) {
        Ok(trusted) => chain.limit_trust(trusted),
        Err(reason) => return answer(request, Action6::Drop(reason)),
    }
    let link_layer = link_layer_of(&chain, client_id);
    let mac = link_layer
        .filter(|(kind, _)| *kind == 1)
        .and_then(|(_, address)| <[u8; 6]>::try_from(address).ok());
    let selected = select(ctx.image, &chain, received.local);
    note_heard(ctx, &chain, received, selected.map(|(scope, _)| scope));
    let verdict = mac.map_or(FilterVerdict::Unlisted, |mac| ctx.image.verdict(&mac));
    if verdict == FilterVerdict::Denied {
        return answer(request, Action6::Drop(DropReason::Filtered));
    }
    let Some((scope, selector)) = selected else {
        return answer(request, Action6::Drop(DropReason::NoScope));
    };
    // A trusted relay's word counts only for the links it is bound to, and a message that
    // was not relayed comes from the listener's link.
    if let Err(reason) = relays_may_name(ctx, &chain, *received.source.ip(), scope)
        .and_then(|()| from_listener_link(ctx, &chain, received, scope))
    {
        return Answer6 {
            request,
            action: Action6::Drop(reason),
            selector: Some(selector),
        };
    }
    let inbound = Inbound {
        chain: &chain,
        message: client,
        duid: client_id.map_or(&[][..], |id| id.as_bytes()),
        link_layer,
        mac,
    };
    let reserved = !inbound.duid.is_empty()
        && ctx
            .image
            .v6()
            .client_reservation(scope, inbound.duid, mac)
            .is_some();
    if scope.restricted && verdict != FilterVerdict::Allowed && !reserved {
        return Answer6 {
            request,
            action: Action6::Drop(DropReason::Filtered),
            selector: Some(selector),
        };
    }
    let action = match kind {
        MessageType::Solicit => solicit(ctx, &inbound, scope, received, scratch),
        MessageType::Request | MessageType::Renew | MessageType::Rebind => {
            stateful(ctx, &inbound, scope, received, scratch, kind)
        }
        MessageType::Confirm => confirm(ctx, &inbound, scope, received, scratch),
        MessageType::Release | MessageType::Decline => {
            give_back(ctx, &inbound, scope, received, scratch, kind)
        }
        _ => information(ctx, &inbound, scope, received, scratch),
    };
    Answer6 {
        request,
        action,
        selector: Some(selector),
    }
}

/// The `IA_NA`s of the message, at most [`MAX_BINDINGS`]; none when one is malformed.
fn ias<'m>(message: &Message<'m>) -> Option<([Option<IaNa<'m>>; MAX_BINDINGS], usize)> {
    let mut out = [None; MAX_BINDINGS];
    let mut count = 0;
    for ia in message.ia_nas() {
        let ia = ia.ok()?;
        if count < MAX_BINDINGS {
            out[count] = Some(ia);
            count += 1;
        }
    }
    Some((out, count))
}

/// The addresses a client put in an IA, at most four.
fn hints(ia: &IaNa<'_>) -> ([Ipv6Addr; 4], usize) {
    let mut out = [Ipv6Addr::UNSPECIFIED; 4];
    let mut count = 0;
    for addr in ia.addresses().flatten() {
        if count < out.len() {
            out[count] = addr.addr;
            count += 1;
        }
    }
    (out, count)
}

/// Whether `addr` lies on the client's link: in the network of `scope` or of a scope of
/// its shared network.
fn on_link(ctx: &Context6<'_>, scope: &Scope6Image, addr: Ipv6Addr) -> bool {
    ctx.image
        .v6()
        .siblings(scope)
        .any(|sibling| sibling.network.contains(&addr))
}

// WP9.2: the IA_PDs of a message.
/// The `IA_PD`s of the message, at most `room` (what its `IA_NA`s leave of
/// [`MAX_BINDINGS`]); none when one is malformed.
fn ia_pds<'m>(
    message: &Message<'m>,
    room: usize,
) -> Option<([Option<IaPd<'m>>; MAX_BINDINGS], usize)> {
    let mut out = [None; MAX_BINDINGS];
    let mut count = 0;
    for ia in message.ia_pds() {
        let ia = ia.ok()?;
        if count < room.min(MAX_BINDINGS) {
            out[count] = Some(ia);
            count += 1;
        }
    }
    Some((out, count))
}

/// The prefixes (and lengths) a client put in an `IA_PD`, at most four; a prefix of `::`
/// with a length is a hint of the length only.
fn prefix_hints(ia: &IaPd<'_>) -> ([(Ipv6Addr, u8); 4], usize) {
    let mut out = [(Ipv6Addr::UNSPECIFIED, 0); 4];
    let mut count = 0;
    for prefix in ia.prefixes().flatten() {
        if count < out.len() {
            out[count] = (prefix.prefix, prefix.prefix_len);
            count += 1;
        }
    }
    (out, count)
}

/// Where the reply goes.
fn destination(
    inbound: &Inbound<'_>,
    received: &Received6<'_>,
    settings: &Engine6Settings,
) -> Destination6 {
    let source = received.source;
    if inbound.chain.is_relayed() {
        Destination6::Relay(SocketAddrV6::new(
            *source.ip(),
            settings.relay_port,
            0,
            source.scope_id(),
        ))
    } else {
        Destination6::Client(SocketAddrV6::new(
            *source.ip(),
            settings.client_port,
            0,
            source.scope_id(),
        ))
    }
}

/// The client FQDN of the request (RFC 4704): the flags in the layout of option 81, the
/// name, and the flags of the reply under the scope's DDNS settings.
fn fqdn_of(inbound: &Inbound<'_>, scope: &Scope6Image) -> Option<(u8, WireName, u8)> {
    let fqdn = inbound.message.client_fqdn().ok().flatten()?;
    let client = fqdn.flags_v4();
    let reply = flags_from_v4(crate::ddns::flags::reply_flags(&scope.ddns, client));
    Some((client, fqdn.name(), reply))
}

/// Starts the change of the message: the client, its link-layer address, its name and the
/// relay closest to it.
fn begin_change(
    ctx: &Context6<'_>,
    inbound: &Inbound<'_>,
    change: &mut PendingChange6,
    fqdn: Option<&(u8, WireName, u8)>,
) {
    change.reset(inbound.duid, ctx.now);
    change.link_layer = inbound
        .link_layer
        .map(|(kind, address)| (kind, InlineBytes::new(address).0));
    if let Some((flags, name, _)) = fqdn {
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
        change.fqdn_flags = Some(*flags);
    }
    if let Some(innermost) = inbound.chain.innermost() {
        let mut relay = PendingRelay6 {
            link_address: inbound
                .chain
                .link_address()
                .unwrap_or(Ipv6Addr::UNSPECIFIED),
            peer_address: innermost.peer_address(),
            hops: u8::try_from(inbound.chain.depth()).unwrap_or(u8::MAX),
            interface_id: InlineBytes::default(),
            remote_id: InlineBytes::default(),
        };
        if let Some(id) = inbound.chain.interface_id() {
            relay.interface_id.set(id);
        }
        if let Some(id) = inbound.chain.remote_id() {
            relay.remote_id.set(id.as_bytes());
        }
        change.relay = Some(relay);
    }
}

/// The configuration levels of a reply: the scope, the pool of the first address, the
/// reservation's options.
fn levels<'a>(
    scope: &'a Scope6Image,
    first: Option<(&'a Scope6Image, Ipv6Addr)>,
    host: Option<&'a [tenko_core::dhcp::OptionValue]>,
) -> Levels6<'a> {
    let (home, pool) = match first {
        Some((home, addr)) => (home, home.pool_of(addr).map(|pool| pool.options.as_slice())),
        None => (scope, None),
    };
    Levels6 {
        scope: Some(home),
        pool,
        host,
    }
}

/// The levels of a reply whose first binding may be a delegated prefix: the home scope of
/// the first prefix and its pool's options when no address was granted.
fn levels_with_pd<'a>(
    scope: &'a Scope6Image,
    first: Option<(&'a Scope6Image, Ipv6Addr)>,
    first_pd: Option<(&'a Scope6Image, &'a [tenko_core::dhcp::OptionValue])>,
    host: Option<&'a [tenko_core::dhcp::OptionValue]>,
) -> Levels6<'a> {
    match (first, first_pd) {
        (None, Some((home, pool))) => Levels6 {
            scope: Some(home),
            pool: Some(pool),
            host,
        },
        _ => levels(scope, first, host),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "the parts of one reply, each a field of `Reply6`"
)]
fn reply(
    ctx: &Context6<'_>,
    inbound: &Inbound<'_>,
    received: &Received6<'_>,
    scratch: &mut Scratch6,
    kind: MessageType,
    ias: &[IaReply],
    status: Option<(u16, &str)>,
    rapid_commit: bool,
    fqdn: Option<&(u8, WireName, u8)>,
    levels: Levels6<'_>,
) -> Action6 {
    let written = assemble::write(
        &mut scratch.reply,
        REPLY_CAPACITY6,
        &Reply6 {
            chain: inbound.chain,
            kind,
            server_duid: ctx.server_duid,
            client_id: (!inbound.duid.is_empty()).then_some(inbound.duid),
            ias,
            status,
            rapid_commit,
            fqdn: fqdn.map(|(_, name, flags)| (*flags, name)),
            oro: inbound.message.option_request().ok().flatten(),
            levels,
        },
        &mut scratch.codes,
    );
    match written {
        Ok(len) => {
            if let Some(scope) = levels.scope {
                let left_out = &scratch.codes.left_out;
                ctx.guard
                    .left_out(Family::V6, scope.prefix, left_out, ctx.now);
            }
            Action6::Reply {
                kind,
                len,
                dest: destination(inbound, received, ctx.settings),
            }
        }
        Err(_) => Action6::Drop(DropReason::Malformed),
    }
}

fn commit_then(action: Action6) -> Action6 {
    match action {
        Action6::Reply { kind, len, dest } => Action6::CommitThenReply { kind, len, dest },
        other => other,
    }
}

/// Why an IA got nothing: no address or prefix was free, or a limit refused a new binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoPick {
    Free,
    Limited,
}

/// One IA's address for a SOLICIT, REQUEST, RENEW or REBIND, held in the offers for the
/// client (a claim fails when another worker holds it for another client; the next pick
/// skips it).
fn claim<'a>(
    ctx: &Context6<'a>,
    inbound: &Inbound<'_>,
    scope: &'a Scope6Image,
    ia: &IaNa<'_>,
    taken: &[Ipv6Addr],
    hold: bool,
) -> Result<alloc::Pick<'a>, NoPick> {
    let (hinted, count) = hints(ia);
    let mut identity = [0u8; MAX_IDENTITY6];
    let len = alloc::identity(ia.iaid, inbound.duid, &mut identity);
    let mut skip = [Ipv6Addr::UNSPECIFIED; MAX_BINDINGS + 4];
    let mut skipped = taken.len().min(MAX_BINDINGS);
    skip[..skipped].copy_from_slice(&taken[..skipped]);
    for _ in 0..4 {
        let pick = alloc::pick(
            ctx,
            inbound.client(),
            scope,
            ia.iaid,
            &hinted[..count],
            &skip[..skipped],
        )
        .ok_or(NoPick::Free)?;
        if matches!(pick.source, Source::Hint | Source::Pool)
            && !new_binding_allowed(
                ctx,
                inbound,
                scope,
                Lease6Kind::Na,
                (pick.home.prefix, pick.addr, &identity[..len]),
                taken,
            )
        {
            return Err(NoPick::Limited);
        }
        if !hold {
            return Ok(pick);
        }
        let until = later(ctx.now, ctx.settings.offer_secs);
        if ctx.offers.hold(
            pick.home.prefix,
            pick.addr,
            &identity[..len],
            until,
            ctx.now,
        ) {
            return Ok(pick);
        }
        if skipped < skip.len() {
            skip[skipped] = pick.addr;
            skipped += 1;
        }
    }
    Err(NoPick::Free)
}

/// Whether a new binding of `kind` (an address or prefix the client does not hold) may be
/// given: the client's DUID stays within its limit in the scope and its shared network
/// (`addresses_per_duid`, `prefixes_per_duid`; the bindings it holds plus the new ones of
/// this message in `taken`), and one without an offer of its own (a SOLICIT, a REQUEST
/// that skipped it, Rapid Commit) counts in the scope's offer rate. One that adds a row
/// (no row holds its address) stays within the rows of its home scope
/// (`bindings_per_scope`, with the new rows of this message in `taken`), so that a returning
/// client whose old row is still there is not refused. A refusal goes to the limit log and
/// the IA gets `NoAddrsAvail` or `NoPrefixAvail`.
fn new_binding_allowed(
    ctx: &Context6<'_>,
    inbound: &Inbound<'_>,
    scope: &Scope6Image,
    kind: Lease6Kind,
    (home, addr, identity): (tenko_core::PrefixId, Ipv6Addr, &[u8]),
    taken: &[Ipv6Addr],
) -> bool {
    let limits = ctx.guard.limits(ctx.image);
    let image = ctx.image.v6();
    let has_row = |addr: &Ipv6Addr| {
        image
            .siblings(scope)
            .any(|sibling| ctx.leases.get(sibling.vrf, *addr).is_some())
    };
    let relay = || {
        inbound
            .chain
            .link_address()
            .map(|link| crate::limits::relay_text(link, inbound.chain.interface_id()))
    };
    let ceiling = limits.bindings_per_scope;
    if ceiling > 0 && !has_row(&addr) {
        let held = ctx.leases.scope_rows(home) + taken.iter().filter(|addr| !has_row(addr)).count();
        if held >= ceiling as usize {
            ctx.guard.refuse_limit(
                crate::limits::Limit::BindingsPerScope,
                inbound.duid,
                home,
                (ceiling, u32::try_from(held).unwrap_or(u32::MAX)),
                relay(),
                ctx.now,
            );
            return false;
        }
    }
    let (cap, limit) = match kind {
        Lease6Kind::Na => (
            limits.addresses_per_duid,
            crate::limits::Limit::AddressesPerDuid,
        ),
        Lease6Kind::Pd => (
            limits.prefixes_per_duid,
            crate::limits::Limit::PrefixesPerDuid,
        ),
    };
    if cap > 0 && !inbound.duid.is_empty() {
        let bound = |taken: &Ipv6Addr| {
            image.siblings(scope).any(|sibling| {
                ctx.leases.get(sibling.vrf, *taken).is_some_and(|lease| {
                    lease.kind == kind
                        && lease.duid.as_bytes() == inbound.duid
                        && lease.is_bound(ctx.now)
                })
            })
        };
        let fresh = taken.iter().filter(|taken| !bound(taken)).count();
        let held = image
            .siblings(scope)
            .map(|sibling| ctx.leases.duid_bindings(sibling.prefix, kind, inbound.duid))
            .sum::<usize>()
            + fresh;
        if held >= cap as usize {
            ctx.guard.refuse_limit(
                limit,
                inbound.duid,
                scope.prefix,
                (cap, u32::try_from(held).unwrap_or(u32::MAX)),
                relay(),
                ctx.now,
            );
            return false;
        }
    }
    ctx.offers.held_for(home, addr, identity, ctx.now)
        || ctx
            .guard
            .take_offer(scope.prefix, limits.offers_per_second, ctx.now)
}

/// One `IA_PD`'s prefix, held in the offers as [`claim`] holds an address.
fn claim_pd<'a>(
    ctx: &Context6<'a>,
    inbound: &Inbound<'_>,
    scope: &'a Scope6Image,
    ia: &IaPd<'_>,
    taken: &[Ipv6Addr],
    hold: bool,
) -> Result<alloc::PickPd<'a>, NoPick> {
    let (hinted, count) = prefix_hints(ia);
    let mut identity = [0u8; MAX_IDENTITY6];
    let len = alloc::identity(ia.iaid, inbound.duid, &mut identity);
    let mut skip = [Ipv6Addr::UNSPECIFIED; MAX_BINDINGS + 4];
    let mut skipped = taken.len().min(MAX_BINDINGS);
    skip[..skipped].copy_from_slice(&taken[..skipped]);
    for _ in 0..4 {
        let pick = alloc::pick_pd(
            ctx,
            inbound.client(),
            scope,
            ia.iaid,
            &hinted[..count],
            &skip[..skipped],
        )
        .ok_or(NoPick::Free)?;
        if matches!(pick.source, Source::Hint | Source::Pool)
            && !new_binding_allowed(
                ctx,
                inbound,
                scope,
                Lease6Kind::Pd,
                (pick.home.prefix, pick.prefix, &identity[..len]),
                taken,
            )
        {
            return Err(NoPick::Limited);
        }
        if !hold {
            return Ok(pick);
        }
        let until = later(ctx.now, ctx.settings.offer_secs);
        if ctx.offers.hold(
            pick.home.prefix,
            pick.prefix,
            &identity[..len],
            until,
            ctx.now,
        ) {
            return Ok(pick);
        }
        if skipped < skip.len() {
            skip[skipped] = pick.prefix;
            skipped += 1;
        }
    }
    Err(NoPick::Free)
}

/// The bound prefix of an `IA_PD` while the store refuses writes (P3-Q14): answered for
/// the time it has left, nothing written.
fn bound_pd<'a>(
    ctx: &Context6<'a>,
    inbound: &Inbound<'_>,
    scope: &'a Scope6Image,
    iaid: u32,
) -> Option<alloc::PickPd<'a>> {
    let mut identity = [0u8; MAX_IDENTITY6];
    let len = alloc::identity(iaid, inbound.duid, &mut identity);
    ctx.image.v6().siblings(scope).find_map(|sibling| {
        let lease = ctx
            .leases
            .by_client(sibling.prefix, Lease6Kind::Pd, &identity[..len])
            .filter(|lease| lease.is_bound(ctx.now))?;
        let pool = sibling.pd_pool_of(lease.addr6(), lease.prefix_len)?;
        Some(alloc::PickPd {
            home: sibling,
            pool,
            prefix: lease.addr6(),
            len: lease.prefix_len,
            source: Source::Lease,
        })
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "the IA_NAs, then the IA_PDs, then the three answers of RFC 8415 section 18.3.9"
)]
fn solicit(
    ctx: &Context6<'_>,
    inbound: &Inbound<'_>,
    scope: &Scope6Image,
    received: &Received6<'_>,
    scratch: &mut Scratch6,
) -> Action6 {
    let Some((list, count)) = ias(&inbound.message) else {
        return Action6::Drop(DropReason::Malformed);
    };
    let Some((pds, pd_count)) = ia_pds(&inbound.message, MAX_BINDINGS - count) else {
        return Action6::Drop(DropReason::Malformed);
    };
    // The name of RFC 4704 goes with an address; a message for prefixes only writes none.
    let fqdn = (count > 0).then(|| fqdn_of(inbound, scope)).flatten();
    let rapid = inbound.message.rapid_commit() && scope.v6.rapid_commit() && ctx.accepting;
    let mut replies = [IaReply::new(0); MAX_BINDINGS];
    let mut taken = [Ipv6Addr::UNSPECIFIED; MAX_BINDINGS];
    let mut granted = 0;
    let mut bound = 0;
    let mut first = None;
    let mut host = None;
    begin_change(ctx, inbound, &mut scratch.change, fqdn.as_ref());
    for (index, ia) in list[..count].iter().flatten().enumerate() {
        let mut out = IaReply::new(ia.iaid);
        match claim(ctx, inbound, scope, ia, &taken[..granted], true) {
            Ok(pick) if ctx.accepting || pick.source == Source::Lease => {
                let times = alloc::lifetimes(pick.home, pick.home.pool_of(pick.addr));
                out.t1 = times.t1;
                out.t2 = times.t2;
                out.addr = Some((pick.addr, times.preferred, times.valid));
                taken[granted] = pick.addr;
                granted += 1;
                if pick.source == Source::Lease {
                    bound += 1;
                }
                first = first.or(Some((pick.home, pick.addr)));
                host = host.or(pick.host_options);
                if rapid {
                    let renewed = pick.source == Source::Lease;
                    scratch.change.push(Binding6 {
                        event: if renewed {
                            LeaseEventKind::Renewed
                        } else {
                            LeaseEventKind::Granted
                        },
                        kind: Lease6Kind::Na,
                        vrf: pick.home.vrf,
                        scope: pick.home.prefix,
                        iaid: ia.iaid,
                        addr: pick.addr,
                        prefix_len: 128,
                        state: BindingState::Active,
                        preferred_ends: later(ctx.now, times.preferred),
                        ends: later(ctx.now, times.valid),
                    });
                }
            }
            _ => out.status = Some(status::NO_ADDRS_AVAIL),
        }
        replies[index] = out;
    }
    let mut taken_pd = [Ipv6Addr::UNSPECIFIED; MAX_BINDINGS];
    let mut delegated = 0;
    let mut first_pd = None;
    for (index, ia) in pds[..pd_count].iter().flatten().enumerate() {
        let mut out = IaReply::new_pd(ia.iaid);
        match claim_pd(ctx, inbound, scope, ia, &taken_pd[..delegated], true) {
            Ok(pick) if ctx.accepting || pick.source == Source::Lease => {
                let times = alloc::pd_lifetimes(pick.home, pick.pool);
                out.t1 = times.t1;
                out.t2 = times.t2;
                out.addr = Some((pick.prefix, times.preferred, times.valid));
                out.prefix_len = pick.len;
                taken_pd[delegated] = pick.prefix;
                delegated += 1;
                if pick.source == Source::Lease {
                    bound += 1;
                }
                first_pd = first_pd.or(Some((pick.home, pick.pool.options.as_slice())));
                if rapid {
                    scratch.change.push(Binding6 {
                        event: if pick.source == Source::Lease {
                            LeaseEventKind::Renewed
                        } else {
                            LeaseEventKind::Granted
                        },
                        kind: Lease6Kind::Pd,
                        vrf: pick.home.vrf,
                        scope: pick.home.prefix,
                        iaid: ia.iaid,
                        addr: pick.prefix,
                        prefix_len: pick.len,
                        state: BindingState::Active,
                        preferred_ends: later(ctx.now, times.preferred),
                        ends: later(ctx.now, times.valid),
                    });
                }
            }
            _ => out.status = Some(status::NO_PREFIX_AVAIL),
        }
        replies[count + index] = out;
    }
    let total = count + pd_count;
    let levels = levels_with_pd(scope, first, first_pd, host);
    if !ctx.accepting && bound == 0 {
        return Action6::Drop(DropReason::StoreRefused);
    }
    if granted + delegated == 0 && pd_count > 0 {
        // RFC 8415 section 18.3.9: each IA with no address or prefix carries its status
        // (NoAddrsAvail, NoPrefixAvail) inside it.
        return reply(
            ctx,
            inbound,
            received,
            scratch,
            MessageType::Advertise,
            &replies[..total],
            None,
            false,
            None,
            levels,
        );
    }
    if granted + delegated == 0 {
        // RFC 8415 section 18.3.9: nothing to assign: an ADVERTISE with the identifiers and
        // a Status Code of NoAddrsAvail only.
        return reply(
            ctx,
            inbound,
            received,
            scratch,
            MessageType::Advertise,
            &[],
            Some((
                status::NO_ADDRS_AVAIL,
                assemble::status_text(status::NO_ADDRS_AVAIL),
            )),
            false,
            None,
            levels,
        );
    }
    if rapid {
        let action = reply(
            ctx,
            inbound,
            received,
            scratch,
            MessageType::Reply,
            &replies[..total],
            None,
            true,
            fqdn.as_ref(),
            levels,
        );
        return commit_then(action);
    }
    reply(
        ctx,
        inbound,
        received,
        scratch,
        MessageType::Advertise,
        &replies[..total],
        None,
        false,
        fqdn.as_ref(),
        levels,
    )
}

/// REQUEST, RENEW and REBIND (RFC 8415 sections 18.3.2, 18.3.4 and 18.3.5).
#[allow(
    clippy::too_many_lines,
    clippy::single_match_else,
    reason = "the three states of a binding, per IA, read top to bottom"
)]
fn stateful(
    ctx: &Context6<'_>,
    inbound: &Inbound<'_>,
    scope: &Scope6Image,
    received: &Received6<'_>,
    scratch: &mut Scratch6,
    kind: MessageType,
) -> Action6 {
    let Some((list, count)) = ias(&inbound.message) else {
        return Action6::Drop(DropReason::Malformed);
    };
    let Some((pds, pd_count)) = ia_pds(&inbound.message, MAX_BINDINGS - count) else {
        return Action6::Drop(DropReason::Malformed);
    };
    if count == 0 && pd_count == 0 {
        return Action6::Ignore(Ignore6::Incomplete);
    }
    // RFC 9915 section 16: an invalid message may be discarded. The walk over an IA's
    // addresses ends at a malformed IA Address option, so the on-link check below would
    // miss the addresses after it; the REQUEST is dropped, as CONFIRM is.
    if kind == MessageType::Request
        && inbound
            .message
            .ia_nas()
            .flatten()
            .any(|ia| ia.addresses().any(|given| given.is_err()))
    {
        return Action6::Drop(DropReason::Malformed);
    }
    let fqdn = (count > 0).then(|| fqdn_of(inbound, scope)).flatten();
    let image = ctx.image.v6();
    let mut replies = [IaReply::new(0); MAX_BINDINGS];
    let mut taken = [Ipv6Addr::UNSPECIFIED; MAX_BINDINGS];
    let mut granted = 0;
    let mut first = None;
    let mut host = None;
    begin_change(ctx, inbound, &mut scratch.change, fqdn.as_ref());
    for (index, ia) in list[..count].iter().flatten().enumerate() {
        let mut out = IaReply::new(ia.iaid);
        // RFC 9915 section 18.3.2: an IA of a REQUEST that names an address off the link
        // (a client that moved) is answered NotOnLink with no address, and binds nothing.
        // Every address of the IA counts; they are bounded by the datagram.
        if kind == MessageType::Request
            && !ia
                .addresses()
                .flatten()
                .all(|given| on_link(ctx, scope, given.addr))
        {
            out.status = Some(status::NOT_ON_LINK);
            replies[index] = out;
            continue;
        }
        let (hinted, hint_count) = hints(ia);
        let hinted = &hinted[..hint_count];
        let pick = if ctx.accepting {
            claim(ctx, inbound, scope, ia, &taken[..granted], true)
        } else {
            // P3-Q14: only a binding the client holds is answered, for the time it has
            // left, and nothing is written.
            let mut identity = [0u8; MAX_IDENTITY6];
            let len = alloc::identity(ia.iaid, inbound.duid, &mut identity);
            image
                .siblings(scope)
                .find_map(|sibling| {
                    ctx.leases
                        .by_client(sibling.prefix, Lease6Kind::Na, &identity[..len])
                        .filter(|lease| lease.is_bound(ctx.now))
                        .map(|lease| alloc::Pick {
                            home: sibling,
                            addr: lease.addr6(),
                            source: Source::Lease,
                            host_options: None,
                        })
                })
                .ok_or(NoPick::Free)
        };
        match pick {
            Ok(pick) => {
                let times = alloc::lifetimes(pick.home, pick.home.pool_of(pick.addr));
                let (preferred, valid) = if ctx.accepting {
                    (times.preferred, times.valid)
                } else {
                    let left = ctx
                        .leases
                        .get(pick.home.vrf, pick.addr)
                        .map_or(0, |lease| lease.ends.saturating_since(ctx.now).as_secs());
                    let valid = u32::try_from(left).unwrap_or(u32::MAX).max(1);
                    (times.preferred.min(valid), valid)
                };
                out.t1 = times.t1.min(preferred);
                out.t2 = times.t2.min(preferred);
                out.addr = Some((pick.addr, preferred, valid));
                taken[granted] = pick.addr;
                granted += 1;
                first = first.or(Some((pick.home, pick.addr)));
                host = host.or(pick.host_options);
                if ctx.accepting {
                    let renewed = pick.source == Source::Lease
                        || ctx
                            .leases
                            .get(pick.home.vrf, pick.addr)
                            .is_some_and(|lease| {
                                lease.is_bound(ctx.now)
                                    && lease.iaid == ia.iaid
                                    && lease.duid.as_bytes() == inbound.duid
                            });
                    let event = match (renewed, kind) {
                        (true, MessageType::Rebind) => LeaseEventKind::Rebound,
                        (true, _) => LeaseEventKind::Renewed,
                        (false, _) => LeaseEventKind::Granted,
                    };
                    scratch.change.push(Binding6 {
                        event,
                        kind: Lease6Kind::Na,
                        vrf: pick.home.vrf,
                        scope: pick.home.prefix,
                        iaid: ia.iaid,
                        addr: pick.addr,
                        prefix_len: 128,
                        state: BindingState::Active,
                        preferred_ends: later(ctx.now, times.preferred),
                        ends: later(ctx.now, times.valid),
                    });
                }
                // The addresses of the IA the client may no longer use (RFC 8415 section
                // 18.3.4: not appropriate for the link, or not its binding).
                for hint in hinted {
                    if *hint != pick.addr {
                        out.zero(*hint);
                    }
                }
            }
            // RFC 8415 sections 18.3.4 and 18.3.5: a binding a RENEW or REBIND asks for that
            // the server will not create is NoAddrsAvail, and the client keeps the addresses
            // it may still use until their own lifetimes end; the others get lifetimes of
            // zero.
            Err(NoPick::Limited) if kind != MessageType::Request => {
                let mut identity = [0u8; MAX_IDENTITY6];
                let len = alloc::identity(ia.iaid, inbound.duid, &mut identity);
                for hint in hinted {
                    let usable = image.siblings(scope).any(|sibling| {
                        let who = (ia.iaid, &identity[..len]);
                        alloc::is_free(
                            ctx,
                            sibling,
                            *hint,
                            inbound.client(),
                            who,
                            &taken[..granted],
                        )
                    });
                    if !usable {
                        out.zero(*hint);
                    }
                }
                out.status = Some(status::NO_ADDRS_AVAIL);
            }
            Err(_) => {
                // RFC 9915 section 18.3.2: the IA of a REQUEST without an address holds
                // none, only its status.
                if kind != MessageType::Request {
                    for hint in hinted {
                        out.zero(*hint);
                    }
                }
                out.status = Some(match kind {
                    MessageType::Request => status::NO_ADDRS_AVAIL,
                    _ if hinted.is_empty() => status::NO_BINDING,
                    _ => status::NO_ADDRS_AVAIL,
                });
                if kind != MessageType::Request && !hinted.is_empty() {
                    // Lifetimes of zero tell the client to stop using the addresses; the
                    // status adds why.
                    out.status = None;
                }
            }
        }
        replies[index] = out;
    }
    let (delegated, first_pd) = stateful_pd(
        ctx,
        inbound,
        scope,
        scratch,
        kind,
        &pds[..pd_count],
        &mut replies[count..],
    );
    if !ctx.accepting && granted + delegated == 0 {
        return Action6::Drop(DropReason::StoreRefused);
    }
    let levels = levels_with_pd(scope, first, first_pd, host);
    let action = reply(
        ctx,
        inbound,
        received,
        scratch,
        MessageType::Reply,
        &replies[..count + pd_count],
        None,
        false,
        fqdn.as_ref(),
        levels,
    );
    if ctx.accepting && !scratch.change.is_empty() {
        commit_then(action)
    } else {
        action
    }
}

/// The `IA_PD`s of a REQUEST, RENEW or REBIND (RFC 8415 sections 18.3.2, 18.3.4 and
/// 18.3.5), by the rules of the `IA_NA`s: the client's bound prefix, a hinted one, a new
/// one, with the prefixes it may no longer use at lifetimes of zero, else `NoPrefixAvail`
/// or `NoBinding`. Their answers go to `out`; the number of prefixes given and the first
/// one's levels.
#[allow(
    clippy::too_many_lines,
    clippy::single_match_else,
    reason = "the three states of a binding, per IA, read top to bottom"
)]
fn stateful_pd<'a>(
    ctx: &Context6<'a>,
    inbound: &Inbound<'_>,
    scope: &'a Scope6Image,
    scratch: &mut Scratch6,
    kind: MessageType,
    pds: &[Option<IaPd<'_>>],
    out: &mut [IaReply],
) -> (
    usize,
    Option<(&'a Scope6Image, &'a [tenko_core::dhcp::OptionValue])>,
) {
    let mut taken = [Ipv6Addr::UNSPECIFIED; MAX_BINDINGS];
    let mut delegated = 0;
    let mut first = None;
    for (index, ia) in pds.iter().flatten().enumerate() {
        let mut answer = IaReply::new_pd(ia.iaid);
        let (hinted, hint_count) = prefix_hints(ia);
        let hinted = &hinted[..hint_count];
        let given = || hinted.iter().filter(|(prefix, _)| !prefix.is_unspecified());
        let pick = if ctx.accepting {
            claim_pd(ctx, inbound, scope, ia, &taken[..delegated], true)
        } else {
            bound_pd(ctx, inbound, scope, ia.iaid).ok_or(NoPick::Free)
        };
        match pick {
            Ok(pick) => {
                let times = alloc::pd_lifetimes(pick.home, pick.pool);
                let held = ctx.leases.get(pick.home.vrf, pick.prefix);
                let (preferred, valid) = if ctx.accepting {
                    (times.preferred, times.valid)
                } else {
                    let left =
                        held.map_or(0, |lease| lease.ends.saturating_since(ctx.now).as_secs());
                    let valid = u32::try_from(left).unwrap_or(u32::MAX).max(1);
                    (times.preferred.min(valid), valid)
                };
                answer.t1 = times.t1.min(preferred);
                answer.t2 = times.t2.min(preferred);
                answer.addr = Some((pick.prefix, preferred, valid));
                answer.prefix_len = pick.len;
                if delegated < taken.len() {
                    taken[delegated] = pick.prefix;
                }
                delegated += 1;
                first = first.or(Some((pick.home, pick.pool.options.as_slice())));
                if ctx.accepting {
                    let renewed = pick.source == Source::Lease
                        || held.is_some_and(|lease| {
                            lease.is_bound(ctx.now)
                                && lease.kind == Lease6Kind::Pd
                                && lease.iaid == ia.iaid
                                && lease.duid.as_bytes() == inbound.duid
                        });
                    let event = match (renewed, kind) {
                        (true, MessageType::Rebind) => LeaseEventKind::Rebound,
                        (true, _) => LeaseEventKind::Renewed,
                        (false, _) => LeaseEventKind::Granted,
                    };
                    scratch.change.push(Binding6 {
                        event,
                        kind: Lease6Kind::Pd,
                        vrf: pick.home.vrf,
                        scope: pick.home.prefix,
                        iaid: ia.iaid,
                        addr: pick.prefix,
                        prefix_len: pick.len,
                        state: BindingState::Active,
                        preferred_ends: later(ctx.now, times.preferred),
                        ends: later(ctx.now, times.valid),
                    });
                }
                // The prefixes of the IA the client may no longer use (RFC 8415 section
                // 18.3.4: lifetimes of zero).
                for (prefix, len) in given() {
                    if (*prefix, *len) != (pick.prefix, pick.len) {
                        answer.zero_prefix(*prefix, *len);
                    }
                }
            }
            Err(NoPick::Limited) if kind != MessageType::Request => {
                let mut identity = [0u8; MAX_IDENTITY6];
                let len = alloc::identity(ia.iaid, inbound.duid, &mut identity);
                let taken = &taken[..delegated.min(taken.len())];
                for (prefix, prefix_len) in given() {
                    let usable = ctx.image.v6().siblings(scope).any(|sibling| {
                        let who = (ia.iaid, &identity[..len]);
                        let at = (*prefix, *prefix_len);
                        alloc::is_free_prefix(ctx, sibling, at, inbound.client(), who, taken)
                    });
                    if !usable {
                        answer.zero_prefix(*prefix, *prefix_len);
                    }
                }
                answer.status = Some(status::NO_PREFIX_AVAIL);
            }
            Err(_) => {
                let mut any = false;
                for (prefix, len) in given() {
                    any = true;
                    // RFC 9915 section 18.3.2: the IA_PD of a REQUEST without a prefix
                    // holds none, only its status.
                    if kind != MessageType::Request {
                        answer.zero_prefix(*prefix, *len);
                    }
                }
                answer.status = match kind {
                    MessageType::Request => Some(status::NO_PREFIX_AVAIL),
                    _ if !any => Some(status::NO_BINDING),
                    // Lifetimes of zero tell the client to stop using the prefixes.
                    _ => None,
                };
            }
        }
        if let Some(slot) = out.get_mut(index) {
            *slot = answer;
        }
    }
    (delegated, first)
}

/// CONFIRM (RFC 9915 section 18.3.3): whether every address of every IA is on the link.
/// Every `IA_NA` and address of the message is read, not only the [`MAX_BINDINGS`] a
/// message may bind: the work is bounded by the datagram (an IA Address option takes 28
/// octets), as for one `IA_NA` that holds them all. A malformed `IA_NA` or IA Address
/// option discards the message (RFC 9915 section 16): the addresses after it could not be
/// checked.
fn confirm(
    ctx: &Context6<'_>,
    inbound: &Inbound<'_>,
    scope: &Scope6Image,
    received: &Received6<'_>,
    scratch: &mut Scratch6,
) -> Action6 {
    let mut any = false;
    let mut all_on_link = true;
    for ia in inbound.message.ia_nas() {
        let Ok(ia) = ia else {
            return Action6::Drop(DropReason::Malformed);
        };
        for addr in ia.addresses() {
            let Ok(addr) = addr else {
                return Action6::Drop(DropReason::Malformed);
            };
            any = true;
            // Past the first address off the link the answer is known; the walk goes on
            // only to find a malformed option.
            all_on_link = all_on_link && on_link(ctx, scope, addr.addr);
        }
    }
    if !any {
        // No address to check: the server sends no reply.
        return Action6::Ignore(Ignore6::Incomplete);
    }
    let status = if all_on_link {
        status::SUCCESS
    } else {
        status::NOT_ON_LINK
    };
    reply(
        ctx,
        inbound,
        received,
        scratch,
        MessageType::Reply,
        &[],
        Some((status, assemble::status_text(status))),
        false,
        None,
        levels(scope, None, None),
    )
}

/// RELEASE and DECLINE (RFC 8415 sections 18.3.7 and 18.3.8): the client's bindings among
/// the addresses of its IAs are released, or abandoned for the hold time; the others are
/// answered `NoBinding`.
fn give_back(
    ctx: &Context6<'_>,
    inbound: &Inbound<'_>,
    scope: &Scope6Image,
    received: &Received6<'_>,
    scratch: &mut Scratch6,
    kind: MessageType,
) -> Action6 {
    let Some((list, count)) = ias(&inbound.message) else {
        return Action6::Drop(DropReason::Malformed);
    };
    // As for DHCPv4: a client releases at most a few times an hour, and keeps its bindings
    // beyond that.
    if kind == MessageType::Release && !ctx.guard.release_allowed(inbound.duid) {
        return Action6::Drop(DropReason::RateLimited);
    }
    let image = ctx.image.v6();
    let mut replies = [IaReply::new(0); MAX_BINDINGS];
    let mut shown = 0;
    let mut limited = false;
    begin_change(ctx, inbound, &mut scratch.change, None);
    for ia in list[..count].iter().flatten() {
        let mut held_any = false;
        for addr in ia.addresses().flatten() {
            let Some((home, lease)) = image.siblings(scope).find_map(|sibling| {
                ctx.leases
                    .get(sibling.vrf, addr.addr)
                    .filter(|_| sibling.network.contains(&addr.addr))
                    .map(|lease| (sibling, lease))
            }) else {
                continue;
            };
            let holds = lease.state == BindingState::Active
                && lease.iaid == ia.iaid
                && lease.duid.as_bytes() == inbound.duid;
            if !holds {
                continue;
            }
            held_any = true;
            // The DECLINE limit of DHCPv4, per client and address: a declined address
            // beyond it stays the client's.
            if kind == MessageType::Decline && !ctx.guard.decline_allowed(inbound.duid) {
                limited = true;
                continue;
            }
            let (event, state, ends) = if kind == MessageType::Decline {
                (
                    LeaseEventKind::Declined,
                    BindingState::Abandoned,
                    later(ctx.now, ctx.settings.decline_hold_secs),
                )
            } else {
                (LeaseEventKind::Released, BindingState::Released, ctx.now)
            };
            scratch.change.push(Binding6 {
                event,
                kind: Lease6Kind::Na,
                vrf: home.vrf,
                scope: home.prefix,
                iaid: ia.iaid,
                addr: addr.addr,
                prefix_len: 128,
                state,
                preferred_ends: ctx.now,
                ends,
            });
        }
        if !held_any && shown < MAX_BINDINGS {
            let mut out = IaReply::new(ia.iaid);
            out.status = Some(status::NO_BINDING);
            replies[shown] = out;
            shown += 1;
        }
    }
    // WP9.2: RELEASE gives delegated prefixes back; DECLINE concerns addresses only (RFC
    // 8415 section 18.3.8), so its IA_PDs are left alone.
    if kind == MessageType::Release {
        let Some(after) = release_pd(ctx, inbound, scope, scratch, &mut replies, shown) else {
            return Action6::Drop(DropReason::Malformed);
        };
        shown = after;
    }
    if limited && scratch.change.is_empty() {
        return Action6::Drop(DropReason::RateLimited);
    }
    if !scratch.change.is_empty() && !ctx.accepting {
        return Action6::Drop(DropReason::StoreRefused);
    }
    let action = reply(
        ctx,
        inbound,
        received,
        scratch,
        MessageType::Reply,
        &replies[..shown],
        Some((status::SUCCESS, assemble::status_text(status::SUCCESS))),
        false,
        None,
        levels(scope, None, None),
    );
    if scratch.change.is_empty() {
        action
    } else {
        commit_then(action)
    }
}

// WP9.2: the IA_PDs of a RELEASE.
/// The client's delegated prefixes among those of its `IA_PD`s are released; an `IA_PD`
/// it holds nothing of is answered `NoBinding` in `replies` after the `shown` ones. The new
/// count of answers; none for a malformed `IA_PD`.
fn release_pd(
    ctx: &Context6<'_>,
    inbound: &Inbound<'_>,
    scope: &Scope6Image,
    scratch: &mut Scratch6,
    replies: &mut [IaReply; MAX_BINDINGS],
    mut shown: usize,
) -> Option<usize> {
    let image = ctx.image.v6();
    let (pds, pd_count) = ia_pds(&inbound.message, MAX_BINDINGS)?;
    for ia in pds[..pd_count].iter().flatten() {
        let mut held_any = false;
        for given in ia.prefixes().flatten() {
            let Some((home, lease)) = image.siblings(scope).find_map(|sibling| {
                ctx.leases
                    .get(sibling.vrf, given.prefix)
                    .filter(|lease| {
                        lease.scope == sibling.prefix
                            && lease.kind == Lease6Kind::Pd
                            && lease.prefix_len == given.prefix_len
                    })
                    .map(|lease| (sibling, lease))
            }) else {
                continue;
            };
            if lease.state != BindingState::Active
                || lease.iaid != ia.iaid
                || lease.duid.as_bytes() != inbound.duid
            {
                continue;
            }
            held_any = true;
            scratch.change.push(Binding6 {
                event: LeaseEventKind::Released,
                kind: Lease6Kind::Pd,
                vrf: home.vrf,
                scope: home.prefix,
                iaid: ia.iaid,
                addr: given.prefix,
                prefix_len: given.prefix_len,
                state: BindingState::Released,
                preferred_ends: ctx.now,
                ends: ctx.now,
            });
        }
        if !held_any && shown < MAX_BINDINGS {
            let mut out = IaReply::new_pd(ia.iaid);
            out.status = Some(status::NO_BINDING);
            replies[shown] = out;
            shown += 1;
        }
    }
    Some(shown)
}

/// INFORMATION-REQUEST (RFC 8415 section 18.3.6): the options, no address.
fn information(
    ctx: &Context6<'_>,
    inbound: &Inbound<'_>,
    scope: &Scope6Image,
    received: &Received6<'_>,
    scratch: &mut Scratch6,
) -> Action6 {
    if inbound.message.has(code::IA_NA)
        || inbound.message.has(code::IA_PD)
        || inbound.message.has(code::IA_TA)
    {
        return Action6::Ignore(Ignore6::Incomplete);
    }
    let host = (!inbound.duid.is_empty())
        .then(|| {
            ctx.image
                .v6()
                .client_reservation(scope, inbound.duid, inbound.mac)
        })
        .flatten()
        .map(|reservation| reservation.options.as_slice());
    reply(
        ctx,
        inbound,
        received,
        scratch,
        MessageType::Reply,
        &[],
        None,
        false,
        None,
        levels(scope, None, host),
    )
}
