//! The diff of a mirrored scope against Tenko's scope of the same network (plan section
//! 2.5): the IPAM prefix, the pools, the exclusions, the lease time, the options at the
//! server, scope and reservation level, the reservations and the DDNS settings, each row
//! saying what the prepare would do. Only differences are rows: two scopes that agree give
//! none, and a row never promises what the prepare cannot do.
//!
//! - The network is looked up in the default VRF, where the prepare creates it.
//! - Option data is compared by the octets on the wire: the mirror's text is read by the type
//!   of its definition, else Tenko's (`octets`), and Tenko's value is its stored octets. Domain
//!   names compare without case; every other value as it is (a boot file name keeps its case).
//!   A text that cannot be read equals nothing. A code Tenko has no definition for is the
//!   operator's decision. An option the source sets for a vendor or user class is the
//!   operator's decision too: Tenko's option sets carry no class (it sets such options
//!   through a class and a policy), and it never takes part in the matching of the plain code.
//! - A reservation is found in Tenko by its address in the default VRF and by its identity
//!   (the MAC address and the client identifier, wherever IPAM holds them): see
//!   [`super::reservations`] for the cases and what the prepare writes.
//! - The lease time compares with Tenko's effective one: the scope's, else the server's.
//! - The MAC filters: the scope's restriction to the allow list and the source's entries
//!   against Tenko's server-wide filters, so that a takeover is never silently less
//!   restrictive than the source.
//! - For a paired mirror (plan section 2.15), rows of kind `partner` name every
//!   configuration difference of the scope between the two mirrors' latest snapshots; the
//!   operator decides each. Differences are normal: Windows copies a scope's settings to
//!   its partner only when its replication is run.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
};

use ipnet::IpNet;
use tenko_core::{
    MirrorId, PrefixId,
    dhcp::{
        AddressRange, DhcpSettings, Filter, FilterKind, LeaseTimes, MacPattern, OptionData,
        OptionDef, OptionKind, OptionOwner, OptionSpace, OptionValue, PolicyAction,
        SERVER_MANAGED_V4, catalog_v4, kind_of,
        lease::WINDOWS_KEY_TAG,
        tables::{FILTERS, OPTION_SETS, SCOPES},
    },
    dns::tables::ZONES,
    ipam::RangeRole,
    ir::{
        LossEntry,
        dhcp::{IrOption, IrScope},
    },
    migrate::{Snapshot, losses},
    serde_util::to_hex,
};
use tenko_dhcp::{
    adopt::holds_key,
    class::vendor::is_raw_43,
    config::{image, load, options::describe},
    ddns::domain_name,
    feed::DhcpData,
    image::{ConfigImage, PoolImage, ReservationImage, ScopeImage},
    v4::engine::assemble::Levels,
};
use tenko_ipam::tables::PREFIX_CIDRS;
use tenko_store::{KeyRange, ReadView, ReadViewExt};

use super::{
    DiffAction, DiffKind, DiffRow, MirrorError, ScopeDiff, profile,
    reservations::{RunReads, identity, key},
    service::{entry_scope, mirrored},
};

/// What a takeover refuses a scope for, beside its rows to decide. Its text is the refusal's
/// `item`. The takeover's check matches on it for what a person does about each, so a new kind
/// does not build without an act.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Unlike {
    /// An IPv6 network.
    Family,
    /// Tenko's scope refuses the addresses of other networks.
    Authoritative,
    /// A network wider than a takeover takes.
    Prefix,
    /// A range, or an exclusion, of one side alone.
    Pool(String),
    Exclusion(String),
    /// A lease time of the scope, or of a pool of its own.
    LeaseSecs,
    PoolLeaseSecs,
    /// What only a pool of Tenko's has: classes, or an option by its code.
    PoolClasses,
    PoolOption(u16),
    /// What the scope has and Windows' does not.
    Classes,
    ServerId,
    SharedNetwork,
    /// An option by the level and code of its row (`server:6`).
    Option(String),
    /// A policy of the scope, or of the server, by name.
    Policy(String),
    ServerPolicy(String),
    /// The DDNS settings.
    Ddns,
    /// The scope's restriction to the allow list, or an entry of the filters Tenko lacks.
    Restricted,
    Filter(String),
    /// Active on no server of Windows.
    Active,
    /// A reservation by its address, which Tenko does not serve to its client. `moved`: a host
    /// of the run holds the client's key, and the source gave it another address.
    Reservation {
        ip: String,
        moved: bool,
    },
}

impl std::fmt::Display for Unlike {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Family => f.write_str("family"),
            Self::Authoritative => f.write_str("authoritative"),
            Self::Prefix => f.write_str("prefix"),
            Self::Pool(range) => write!(f, "pool {range}"),
            Self::Exclusion(range) => write!(f, "exclusion {range}"),
            Self::LeaseSecs => f.write_str("lease_secs"),
            Self::PoolLeaseSecs => f.write_str("pool:lease_secs"),
            Self::PoolClasses => f.write_str("pool:classes"),
            Self::PoolOption(code) => write!(f, "pool:{code}"),
            Self::Classes => f.write_str("classes"),
            Self::ServerId => f.write_str("server_id"),
            Self::SharedNetwork => f.write_str("shared_network"),
            Self::Policy(name) => write!(f, "policy:{name}"),
            Self::ServerPolicy(name) => write!(f, "server:policy:{name}"),
            Self::Ddns => f.write_str("ddns"),
            Self::Restricted => f.write_str("restricted"),
            Self::Active => f.write_str("active"),
            Self::Option(item) | Self::Filter(item) | Self::Reservation { ip: item, .. } => {
                f.write_str(item)
            }
        }
    }
}

pub(super) fn row(kind: DiffKind, item: impl Into<String>, action: DiffAction) -> DiffRow {
    DiffRow {
        kind,
        item: item.into(),
        mirror: None,
        tenko: None,
        partner: None,
        action,
        reason: None,
    }
}

impl DiffRow {
    pub(super) fn values(mut self, mirror: Option<String>, tenko: Option<String>) -> Self {
        self.mirror = mirror;
        self.tenko = tenko;
        self
    }

    pub(super) fn because(mut self, reason: &str) -> Self {
        self.reason = Some(reason.to_owned());
        self
    }
}

/// The prefix of the network in the default VRF, and whether it has a DHCP scope.
pub(super) fn prefix_of(
    view: &dyn ReadView,
    cidr: IpNet,
) -> Result<Option<(PrefixId, bool)>, MirrorError> {
    let Some(vrf) = tenko_ipam::takeover::default_vrf(view)? else {
        return Ok(None);
    };
    let Some((prefix, _)) = view.get_typed(&PREFIX_CIDRS, &(vrf, cidr))? else {
        return Ok(None);
    };
    Ok(Some((prefix, view.get_typed(&SCOPES, &prefix)?.is_some())))
}

/// Tenko's text of an option value as the IR writes it, for the row that shows it; none when
/// Tenko has no definition to decode it with.
fn text(value: &OptionValue, defs: &[OptionDef]) -> Option<String> {
    let data = describe(value, defs).1?;
    let all = |items: &mut dyn Iterator<Item = String>| items.collect::<Vec<_>>().join(", ");
    Some(match data {
        OptionData::Ipv4 { values } => all(&mut values.iter().map(ToString::to_string)),
        OptionData::Ipv6 { values } => all(&mut values.iter().map(ToString::to_string)),
        OptionData::Ipv6Prefix { values } => all(&mut values.iter().map(ToString::to_string)),
        OptionData::Unsigned(values) => all(&mut values.iter().map(ToString::to_string)),
        OptionData::Signed(value) => value.to_string(),
        OptionData::Bool(values) => all(&mut values.iter().map(|on| u8::from(*on).to_string())),
        OptionData::Text(text) => text,
        OptionData::Names(names) => all(&mut names.iter().map(ToString::to_string)),
        OptionData::Routes(routes) => all(&mut routes
            .iter()
            .map(|route| format!("{} {}", route.destination, route.router))),
        OptionData::Binary(bytes) => to_hex(&bytes.0),
        OptionData::Empty => String::new(),
    })
}

/// How the text of a source's option compares with the octets Tenko stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Alike {
    Yes,
    No,
    /// The text cannot be read, or Tenko cannot hold it: no value a person sets there would
    /// read equal, so one that is set passes, and a person checks it by eye. One from above the
    /// scope, or above the reservation whose own value it is, was set for others and does not
    /// pass.
    Unread,
}

/// The octets Windows sends for the text it writes of an option of `kind`, a text without the
/// zero that closes it there; or why there are none. The forms are measured on Windows Server
/// (build 10.0.26100), alike at every level: numbers of two and four octets in decimal, all
/// else that is no address and no text one octet per element, `0x05`. The other form is the
/// value of another type than its definition, which Windows keeps and sends as it was.
fn octets(kind: OptionKind, source: &[String]) -> Result<Vec<u8>, Alike> {
    let number = |text: &str, width: usize, min: i64, max: i64| {
        let value: i128 = text.parse().map_err(|_| Alike::Unread)?;
        if (i128::from(min)..=i128::from(max)).contains(&value) {
            Ok(value.to_be_bytes()[16 - width..].to_vec())
        } else {
            Err(Alike::No)
        }
    };
    let octet = |text: &str| {
        (text.strip_prefix("0x"))
            .filter(|digits| digits.len() == 2 && digits.bytes().all(|d| d.is_ascii_hexdigit()))
            .and_then(|digits| u8::from_str_radix(digits, 16).ok())
            .map(|octet| vec![octet])
            .ok_or(Alike::Unread)
    };
    if kind == OptionKind::String {
        return match source {
            // Outside ASCII Windows sends one octet per letter, and one zero for no text.
            [text] if text.is_ascii() && !text.is_empty() => Ok(text.as_bytes().to_vec()),
            _ => Err(Alike::Unread),
        };
    }
    if source.is_empty() {
        return Err(Alike::Unread);
    }
    let mut out = Vec::new();
    for text in source.iter().map(|text| text.trim()) {
        out.extend(match kind {
            OptionKind::Ipv4Address => {
                let address: Ipv4Addr = text.parse().map_err(|_| Alike::Unread)?;
                address.octets().to_vec()
            }
            OptionKind::U32 => number(text, 4, 0, u32::MAX.into())?,
            // Windows writes the 32 bits without their sign: 4294963696 is -3600.
            OptionKind::I32 => number(text, 4, i32::MIN.into(), u32::MAX.into())?,
            OptionKind::U16 => number(text, 2, 0, u16::MAX.into())?,
            OptionKind::U8
            | OptionKind::Bool
            | OptionKind::Binary
            | OptionKind::ClasslessRoutes
            | OptionKind::Fqdn => octet(text)?,
            OptionKind::String
            | OptionKind::Ipv6Address
            | OptionKind::Ipv6Prefix
            | OptionKind::Empty => return Err(Alike::Unread),
        });
    }
    Ok(out)
}

/// The types a comparison reads values by: the push's definitions without a vendor class,
/// else Tenko's.
struct Kinds<'a> {
    source: BTreeMap<u16, OptionKind>,
    tenko: &'a [OptionDef],
}

impl Kinds<'_> {
    /// Whether `value` is one of a vendor space that the clients of a vendor class get, in
    /// option 43: its definition names the class.
    fn to_class(&self, value: &OptionValue) -> bool {
        value.space.is_vendor()
            && (self.tenko.iter()).any(|def| {
                (&def.space, def.code) == (&value.space, value.code) && def.vendor_class.is_some()
            })
    }

    /// The one comparison of an option: the source's text of `code` with the octets Tenko
    /// stores, names without case, a text with or without the zero Windows closes it with.
    fn compare(&self, code: u16, source: &[String], ours: &[u8]) -> Alike {
        let tenko = kind_of(&OptionSpace::dhcp4(), code, self.tenko);
        let Some(kind) = (self.source.get(&code).copied()).or(tenko.map(|(kind, _)| kind)) else {
            return Alike::Unread;
        };
        let octets = match octets(kind, source) {
            Ok(octets) => octets,
            Err(why) => return why,
        };
        if tenko.is_some_and(|(kind, array)| kind.check(array, &octets).is_err()) {
            // Nobody can redefine a code of the catalog; another definition is corrected.
            let fixed = u8::try_from(code).is_ok_and(|code| catalog_v4(code).is_some());
            return if fixed { Alike::Unread } else { Alike::No };
        }
        // A length octet is at most 63 and no letter, so the wire form folds as text does.
        let names = tenko.is_some_and(|(kind, _)| kind == OptionKind::Fqdn);
        let equal = ours == octets
            || (names && ours.eq_ignore_ascii_case(&octets))
            || (kind == OptionKind::String && ours.strip_suffix(&[0]) == Some(&octets));
        if equal { Alike::Yes } else { Alike::No }
    }
}

/// Whether the source sets `option` for every client, not for a vendor or user class.
fn plain(option: &IrOption) -> bool {
    option.vendor_class.is_none() && option.user_class.is_none()
}

/// The rows of one option level. `server` follows the rule of section 2.5: a server option
/// is created only where Tenko's server set has none of that code, a different value is
/// the operator's decision, and Tenko's own server options stay.
fn options(
    rows: &mut Vec<DiffRow>,
    level: &str,
    mirror: &[IrOption],
    tenko: &[OptionValue],
    kinds: &Kinds<'_>,
    server: bool,
) {
    let tenko: BTreeMap<u16, (&[u8], Option<String>)> = tenko
        .iter()
        .filter(|value| value.space.is_dhcp4())
        .map(|value| (value.code, (&value.data.0[..], text(value, kinds.tenko))))
        .collect();
    let mut seen = BTreeSet::new();
    for option in mirror {
        if u8::try_from(option.code).is_ok_and(|code| SERVER_MANAGED_V4.contains(&code)) {
            continue;
        }
        let values = Some(option.values.join(", "));
        if let Some(class) = option.vendor_class.as_ref().or(option.user_class.as_ref()) {
            rows.push(
                row(
                    DiffKind::Option,
                    format!("{level}:{}@{class}", option.code),
                    DiffAction::Decide,
                )
                .values(values, None)
                .because("Tenko's option sets carry no class: set it through a class and a policy"),
            );
            continue;
        }
        seen.insert(option.code);
        let item = format!("{level}:{}", option.code);
        let found = match tenko.get(&option.code) {
            None => row(DiffKind::Option, item, DiffAction::Create).values(values, None),
            Some((_, None)) => row(DiffKind::Option, item, DiffAction::Decide)
                .values(values, None)
                .because("Tenko has no definition of this code to compare its value with"),
            Some((ours, _)) if kinds.compare(option.code, &option.values, ours) == Alike::Yes => {
                continue;
            }
            Some((_, shown)) if server => row(DiffKind::Option, item, DiffAction::Decide)
                .values(values, shown.clone())
                .because("Tenko's server options already set this code"),
            Some((_, shown)) => {
                row(DiffKind::Option, item, DiffAction::Update).values(values, shown.clone())
            }
        };
        rows.push(found);
    }
    if !server {
        // The routes of the level's 121, which Windows answers 249 with ([`Answers::given`]).
        let derived = |ours: &[u8]| {
            (mirror
                .iter()
                .filter(|option| plain(option) && option.code == 121))
            .any(|routes| kinds.compare(121, &routes.values, ours) == Alike::Yes)
        };
        for (code, (ours, shown)) in tenko.iter().filter(|(code, _)| !seen.contains(*code)) {
            if *code == 249 && derived(ours) {
                continue;
            }
            rows.push(
                row(
                    DiffKind::Option,
                    format!("{level}:{code}"),
                    DiffAction::Remove,
                )
                .values(None, shown.clone()),
            );
        }
    }
}

/// The code of a value that every client of its level gets; none for one of a vendor space, or
/// of DHCPv6.
fn code_of(value: &OptionValue) -> Option<u16> {
    value.space.is_dhcp4().then_some(value.code)
}

/// Whether `set` holds a raw option 43, which wins over the vendor values of its own level and
/// of every one above it.
fn holds_raw(set: &[OptionValue]) -> bool {
    set.iter().any(|value| is_raw_43(&value.space, value.code))
}

/// The codes that change where a client's packets go. Tenko's own server options stay (plan
/// section 2.5), but one of these reaches a client that Windows gave none.
const ROUTES: [u16; 4] = [3, 108, 121, 249];

/// What a client gets of each code from the source, and the levels Tenko answers it from.
#[derive(Clone)]
struct Answers<'a> {
    kinds: &'a Kinds<'a>,
    /// The source's plain options, the most specific level's per code.
    source: BTreeMap<u16, &'a [String]>,
    /// The source's options of the reservation itself; none for the scope's answers.
    reserved: &'a [IrOption],
    /// Tenko's levels as the engine reads them; no pool or policy level (each has a rule of
    /// its own).
    levels: Levels<'a>,
    /// Tenko's option sets, the most specific first, by the name an item gives the level.
    sets: Vec<(String, &'a [OptionValue])>,
}

impl<'a> Answers<'a> {
    /// A more specific level of the source: its plain options the server does not set itself.
    fn source(&mut self, options: &'a [IrOption]) {
        let own = options.iter().filter(|option| {
            plain(option)
                && !u8::try_from(option.code).is_ok_and(|code| SERVER_MANAGED_V4.contains(&code))
        });
        (self.source).extend(own.map(|option| (option.code, &option.values[..])));
    }

    /// The option of the source that a client gets as `code`, by its own code: the one place
    /// that says it. Windows answers 249 without one of its own, at any level, with the octets
    /// of the 121 that the client gets (measured with 121 on the server).
    fn given(&self, code: u16) -> Option<(u16, &'a [String])> {
        let own = |code| self.source.get(&code).map(|values| (code, *values));
        own(code).or_else(|| own(121).filter(|_| code == 249))
    }

    /// The most specific level of Tenko's that holds one of `codes`.
    fn holder(&self, codes: &[u16]) -> Option<&str> {
        let holds = |set: &[OptionValue]| {
            (set.iter().filter_map(code_of)).any(|code| codes.contains(&code))
        };
        let level = self.sets.iter().find(|(_, set)| holds(set));
        level.map(|(level, _)| level.as_str())
    }

    /// The level of Tenko's whose value of a vendor space reaches the clients of its class, by
    /// the engine's rule (`tenko_dhcp::class::vendor`): no raw option 43 stands at that level
    /// or a more specific one.
    fn vendor(&self) -> Option<&str> {
        (self.sets.iter())
            .take_while(|(_, set)| !holds_raw(set))
            .find(|(_, set)| set.iter().any(|value| self.kinds.to_class(value)))
            .map(|(level, _)| level.as_str())
    }

    /// The level that settles `code` whatever rows it has: that of a vendor value, which some
    /// clients get as 43 and Windows gives nobody; or this client's own, for a value that
    /// cannot be read and that Tenko gives from above: from its server or shared network, or
    /// from its scope for a value of the reservation itself.
    fn settled_at(&self, code: u16) -> Option<&str> {
        if code == 43
            && let Some(level) = self.vendor()
        {
            return Some(level);
        }
        let ours = self.levels.lookup(u8::try_from(code).ok()?)?;
        let (own, source) = self.given(code)?;
        let above = match self.holder(&[code]) {
            Some("server" | "shared_network") => true,
            Some("scope") => {
                (self.reserved.iter()).any(|option| plain(option) && option.code == own)
            }
            _ => false,
        };
        let unread = above && self.kinds.compare(own, source, ours) == Alike::Unread;
        unread.then_some(&*self.sets[0].0)
    }

    /// Whether the client gets `code` from Tenko otherwise than from the source, or from one
    /// side alone. Without a value of option 1 both send the network's mask.
    fn differ(&self, code: u16) -> bool {
        if self.settled_at(code).is_some() {
            return true;
        }
        let mask = self.levels.scope.network.netmask().octets();
        let ours = u8::try_from(code)
            .ok()
            .and_then(|code| self.levels.lookup(code));
        match (self.given(code), ours) {
            (Some((own, source)), Some(ours)) => self.kinds.compare(own, source, ours) == Alike::No,
            (Some((_, source)), None) if code == 1 => {
                self.kinds.compare(1, source, &mask) == Alike::No
            }
            (None, Some(ours)) if code == 1 => ours != mask,
            (Some(_), None) => true,
            (None, ours) => ours.is_some(),
        }
    }

    /// The items of the codes among `codes` the client gets otherwise: the level that settles
    /// it ([`Self::settled_at`]), else the option rows of `rows` that are no decision (a
    /// decision is refused as one), else the level that gives it.
    fn unlike(&self, rows: &[DiffRow], codes: impl IntoIterator<Item = u16>) -> Vec<Unlike> {
        let codes = codes.into_iter().filter(|code| self.differ(*code));
        let wrong: BTreeSet<u16> = codes.collect();
        let code = |row: &DiffRow| row.item.rsplit(':').next()?.parse::<u16>().ok();
        let named: Vec<&DiffRow> = (rows.iter())
            .filter(|row| row.kind == DiffKind::Option && row.action != DiffAction::Decide)
            .filter(|row| {
                code(row)
                    .is_some_and(|code| wrong.contains(&code) && self.settled_at(code).is_none())
            })
            .collect();
        let rest = (wrong.iter())
            .filter(|wrong| !named.iter().any(|row| code(row) == Some(**wrong)))
            .map(|code| {
                // A 249 that comes from 121 is settled beside it, or at a more specific 249.
                let own = self.given(*code).map_or(*code, |(own, _)| own);
                let level = self
                    .settled_at(*code)
                    .or_else(|| self.holder(&[*code, own]));
                format!("{}:{code}", level.unwrap_or(&self.sets[0].0))
            });
        let named = named.iter().map(|row| row.item.clone());
        named.chain(rest).map(Unlike::Option).collect()
    }
}

/// What a lease time of Tenko's grants. T1 and T2 are Tenko's own.
fn grants(lease: &LeaseTimes) -> [u32; 3] {
    [lease.default_secs, lease.min_secs, lease.max_secs]
}

/// Whether a client gets another time under `lease` than from a source of the one time
/// `secs`: that is the longest one it gives, and it gives a client the shorter time that it
/// asks for (measured), so a shorter minimum is no difference.
fn other_time(lease: &LeaseTimes, secs: u32) -> bool {
    lease.default_secs != secs || lease.max_secs != secs || lease.min_secs > secs
}

/// Whether `snapshot` names one of `codes` as a loss of `scope`, or of no scope.
fn lost(snapshot: &Snapshot, scope: IpNet, codes: &[&str]) -> bool {
    let scopes = std::cell::LazyCell::new(|| mirrored(&snapshot.envelope));
    (snapshot.envelope.losses.entries.iter())
        .filter(|entry| codes.contains(&&*entry.code))
        .any(|entry| entry_scope(entry, &scopes).is_none_or(|of| of == scope))
}

/// Whether the source has a policy on `scope` itself. Only such a one can have a range there,
/// not one of its server.
fn own_policy(snapshot: &Snapshot, scope: IpNet) -> bool {
    let scopes = mirrored(&snapshot.envelope);
    (snapshot.envelope.losses.entries.iter())
        .filter(|entry| entry.code == losses::POLICY)
        .any(|entry| entry_scope(entry, &scopes) == Some(scope))
}

/// Whether Tenko can lease an address of `range`: a policy with a range of none leaves the
/// clients it matches without an address.
fn leasable(range: &AddressRange, scope: &ScopeImage) -> bool {
    let within = |at: Ipv4Addr| range.first <= at && range.last >= at;
    (scope.pools.iter())
        .flat_map(|pool| u32::from(pool.first)..=pool.last.into())
        .map(Ipv4Addr::from)
        .any(|at| within(at) && !scope.is_excluded(at))
}

/// The settings of Tenko's scope, pools and policies under which it would serve a client
/// otherwise than the source, besides options, filters and DDNS. Every field of the
/// image is judged here, beside this function, or named as one that says nothing:
/// a new field does not build until it is.
fn settings(
    snapshot: &Snapshot,
    ir: &IrScope,
    (image, data): (&ConfigImage, &DhcpData),
    answers: &Answers<'_>,
) -> Vec<Unlike> {
    let ScopeImage {
        prefix: _,
        revision: _,
        vrf: _,
        network,
        // Step 1 refuses a scope that answers as authoritative.
        authoritative: _,
        // `filters`.
        restricted: _,
        server_id,
        lease,
        shared_network,
        pools,
        // The rows of the exclusions, and the range of a policy here; IPAM's own addresses
        // and ranges are in it too.
        excluded: _,
        // `Answers`.
        options: _,
        classes,
        ddns,
    } = answers.levels.scope;
    let mut out = Vec::new();
    if let Some(secs) = ir.lease_secs {
        if other_time(lease, secs) {
            out.push(Unlike::LeaseSecs);
        }
        // A pool that follows the scope is not named beside it.
        let own = |times: &LeaseTimes| other_time(times, secs) && grants(times) != grants(lease);
        if pools.iter().any(|pool| own(&pool.lease)) {
            out.push(Unlike::PoolLeaseSecs);
        }
    }
    for PoolImage {
        range: _,
        first: _,
        last: _,
        lease: _,
        classes,
        options,
    } in pools
    {
        if !classes.is_empty() {
            out.push(Unlike::PoolClasses);
        }
        out.extend((options.iter()).filter_map(|value| {
            let vendor = value.space.is_vendor().then_some(43);
            code_of(value).or(vendor).map(Unlike::PoolOption)
        }));
    }
    if !classes.is_empty() {
        out.push(Unlike::Classes);
    }
    if server_id.is_some() {
        out.push(Unlike::ServerId);
    }
    // The source's superscope is a shared network; which of its scopes it holds is a loss.
    let superscope = |entry: &LossEntry| entry.code == losses::SUPERSCOPE;
    if shared_network.is_some() && !snapshot.envelope.losses.entries.iter().any(superscope) {
        out.push(Unlike::SharedNetwork);
    }
    let carried = lost(snapshot, ir.cidr, &[losses::POLICY, losses::OPTION_POLICY]);
    let own = std::cell::LazyCell::new(|| own_policy(snapshot, ir.cidr));
    // A range is kept from every client the policy does not match.
    let ranged = |range: &AddressRange| *own && leasable(range, answers.levels.scope);
    let mask = network.netmask().octets();
    for policy in image.policies() {
        let PolicyAction {
            range,
            lease,
            ddns: names,
        } = &policy.action;
        if policy.scope.is_some() && carried && range.as_ref().is_none_or(ranged) {
            continue;
        }
        let set = data.option_sets.get(&OptionOwner::Policy(policy.id));
        let set = set.map_or(&[][..], |set| &set.values[..]);
        let raw = holds_raw(set);
        let other = |value: &OptionValue| {
            let Some(code) = code_of(value) else {
                return !raw && answers.kinds.to_class(value);
            };
            match answers.given(code) {
                Some((own, source)) => {
                    answers.kinds.compare(own, source, &value.data.0) == Alike::No
                }
                None if code == 1 => value.data.0 != mask,
                None => ROUTES.contains(&code),
            }
        };
        if range.is_some()
            || (lease.as_ref().zip(ir.lease_secs))
                .is_some_and(|(lease, secs)| other_time(lease, secs))
            || names.as_ref().is_some_and(|names| names != ddns)
            || set.iter().any(other)
        {
            let name = policy.name.clone();
            out.push(match policy.scope {
                Some(_) => Unlike::Policy(name),
                None => Unlike::ServerPolicy(name),
            });
        }
    }
    out
}

/// The rows of the MAC filters (DHCP-08): whether the scope is restricted to the allow list,
/// and the source's entries Tenko's server-wide filters lack. Tenko's own deny entries stay,
/// as its own server options do; its own allow entries on a scope the source restricts are
/// the operator's decision, since they admit clients the source does not serve.
fn filters(
    rows: &mut Vec<DiffRow>,
    ir: &IrScope,
    snapshot: &Snapshot,
    tenko: &[Filter],
    restricted: Option<bool>,
) {
    if restricted != Some(ir.restricted) && (restricted.is_some() || ir.restricted) {
        let action = if restricted.is_some() {
            DiffAction::Update
        } else {
            DiffAction::Create
        };
        rows.push(row(DiffKind::Filter, "restricted", action).values(
            Some(ir.restricted.to_string()),
            restricted.map(|on| on.to_string()),
        ));
    }
    let mirrored: BTreeSet<String> = snapshot
        .envelope
        .dhcp
        .filters
        .iter()
        .map(|filter| filter_item(filter.kind, &filter.mac))
        .collect();
    let ours: BTreeSet<String> = tenko
        .iter()
        .map(|filter| filter_item(filter.kind, &filter.mac))
        .collect();
    rows.extend(mirrored.difference(&ours).map(|item| {
        row(DiffKind::Filter, item.clone(), DiffAction::Create).values(Some(item.clone()), None)
    }));
    if ir.restricted {
        rows.extend(
            ours.difference(&mirrored)
                .filter(|item| item.starts_with("allow "))
                .map(|item| {
                    row(DiffKind::Filter, item.clone(), DiffAction::Decide)
                        .values(None, Some(item.clone()))
                        .because("Tenko's allow entry admits a client on this scope that the source does not serve")
                }),
        );
    }
}

/// What the partner rows compare of one scope of a snapshot (plan section 2.15), by item:
/// the pools, the exclusions, the lease time, the options at every level, the reservations,
/// the DDNS settings and the MAC filters, each as text.
fn configuration(snapshot: &Snapshot, ir: &IrScope) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let range = |r: &tenko_core::ir::dhcp::IrRange| format!("{}-{}", r.first, r.last);
    for pool in &ir.ranges {
        out.insert(format!("pool {}", range(pool)), range(pool));
    }
    for exclusion in &ir.exclusions {
        out.insert(format!("exclusion {}", range(exclusion)), range(exclusion));
    }
    if let Some(secs) = ir.lease_secs {
        out.insert("lease_secs".to_owned(), secs.to_string());
    }
    let mut options = |level: &str, options: &[IrOption]| {
        for option in options {
            let class = option.vendor_class.as_ref().or(option.user_class.as_ref());
            let item = match class {
                Some(class) => format!("{level}:{}@{class}", option.code),
                None => format!("{level}:{}", option.code),
            };
            out.insert(item, option.values.join(", "));
        }
    };
    options("server", &snapshot.envelope.dhcp.server_options);
    options("scope", &ir.options);
    for reservation in &ir.reservations {
        options(&reservation.ip.to_string(), &reservation.options);
    }
    for reservation in &ir.reservations {
        let name = (reservation.name.as_ref().map(ToString::to_string))
            .or_else(|| reservation.source_name.clone())
            .map(|name| format!("name {name}"));
        let text = std::iter::once(identity(reservation))
            .chain(name)
            .chain(reservation.description.clone())
            .collect::<Vec<_>>()
            .join(", ");
        out.insert(format!("reservation {}", reservation.ip), text);
    }
    if let Some(ddns) = ir
        .ddns
        .as_ref()
        .or(snapshot.envelope.dhcp.server_ddns.as_ref())
    {
        out.insert(
            "ddns".to_owned(),
            serde_json::to_string(ddns).unwrap_or_default(),
        );
    }
    out.insert("restricted".to_owned(), ir.restricted.to_string());
    for filter in &snapshot.envelope.dhcp.filters {
        let item = filter_item(filter.kind, &filter.mac);
        out.insert(item.clone(), item);
    }
    out
}

/// A filter entry as the item of a row: `allow 00:00:5e:00:53:20`.
fn filter_item(kind: FilterKind, mac: &MacPattern) -> String {
    format!("{} {mac}", kind.as_str())
}

/// The partner rows: every configuration difference of the scope between the mirror's
/// snapshot and its partner's, which the operator decides (Windows copies a scope's
/// settings to its partner only when someone runs the replication).
fn partner_rows(
    rows: &mut Vec<DiffRow>,
    snapshot: &Snapshot,
    ir: &IrScope,
    partner: Option<&Snapshot>,
) {
    let decide = |item: &str, mine: Option<&String>, theirs: Option<&String>, reason: &str| {
        let mut row = row(DiffKind::Partner, item, DiffAction::Decide).because(reason);
        row.mirror = mine.cloned();
        row.partner = theirs.cloned();
        row
    };
    let Some(partner) = partner else {
        rows.push(decide(
            "snapshot",
            None,
            None,
            "the partner mirror holds no snapshot yet",
        ));
        return;
    };
    let Some(theirs) = partner.envelope.scope(&ir.cidr) else {
        rows.push(decide(
            "scope",
            Some(&ir.cidr.to_string()),
            None,
            "the partner's snapshot holds no such scope",
        ));
        return;
    };
    let mine = configuration(snapshot, ir);
    let theirs = configuration(partner, theirs);
    for item in mine.keys().chain(theirs.keys()).collect::<BTreeSet<_>>() {
        let (a, b) = (mine.get(item), theirs.get(item));
        if a != b {
            rows.push(decide(
                item,
                a,
                b,
                "the partners differ; Windows copies a scope's settings to the partner only when its replication is run",
            ));
        }
    }
}

/// The values of an owner's option set; none when it has none.
fn set_of(
    view: &dyn ReadView,
    owner: Option<OptionOwner>,
) -> Result<Vec<OptionValue>, MirrorError> {
    let Some(owner) = owner else {
        return Ok(Vec::new());
    };
    Ok(view
        .get_typed(&OPTION_SETS, &owner)?
        .map(|(set, _)| set.values)
        .unwrap_or_default())
}

/// The diff of `scope` of `snapshot` against Tenko's scope of the same network, and for a
/// paired mirror against the partner's latest snapshot (`partner`: its id and its snapshot,
/// none while it has none); `losses_open` comes from the caller, who holds the
/// acknowledgments.
///
/// # Errors
///
/// [`MirrorError::ScopeNotFound`], a store error.
pub fn diff(
    view: &dyn ReadView,
    snapshot: &Snapshot,
    scope: IpNet,
    losses_open: u32,
    partner: Option<(MirrorId, Option<&Snapshot>)>,
) -> Result<ScopeDiff, MirrorError> {
    let reads = RunReads::read(view, snapshot, partner.and_then(|(_, theirs)| theirs))?;
    diff_with(view, &reads, snapshot, scope, losses_open, partner)
}

/// [`diff`] with what the scopes of the mirror's run share, read in the same view.
#[allow(
    clippy::too_many_lines,
    reason = "one block per kind of row, read top to bottom"
)]
pub(super) fn diff_with(
    view: &dyn ReadView,
    reads: &RunReads,
    snapshot: &Snapshot,
    scope: IpNet,
    losses_open: u32,
    partner: Option<(MirrorId, Option<&Snapshot>)>,
) -> Result<ScopeDiff, MirrorError> {
    let ir: &IrScope = snapshot
        .envelope
        .scope(&scope)
        .ok_or(MirrorError::ScopeNotFound(snapshot.mirror, scope))?;
    let found = prefix_of(view, scope)?;
    let mut enabled = false;
    // As the engine would serve it: the takeover's scope is switched off until its commit.
    let data = match found {
        Some((prefix, true)) => {
            enabled = (view.get_typed(&SCOPES, &prefix)?).is_some_and(|(scope, _)| scope.enabled);
            load::switched_on(view, prefix)?
        }
        _ => DhcpData::at(view.revision()),
    };
    let image = image::build(&data).image;
    let prefix = found.map(|(prefix, _)| prefix);
    let tenko_scope = prefix.and_then(|prefix| data.scopes.get(&prefix));
    let defs: Vec<OptionDef> = data.option_defs.values().cloned().collect();
    let mut rows = Vec::new();
    if found.is_none() {
        rows.push(row(DiffKind::Prefix, scope.to_string(), DiffAction::Create));
    }

    let range = |first: &dyn ToString, last: &dyn ToString| {
        format!("{}-{}", first.to_string(), last.to_string())
    };
    let pools: BTreeSet<String> = data
        .ranges
        .values()
        .filter(|range| range.role == RangeRole::DhcpPool)
        .map(|pool| range(&pool.first, &pool.last))
        .collect();
    let exclusions: BTreeSet<String> = data
        .exclusions
        .values()
        .map(|exclusion| range(&exclusion.first, &exclusion.last))
        .collect();
    for (kind, mirror, tenko) in [
        (
            DiffKind::Pool,
            ir.ranges
                .iter()
                .map(|r| range(&r.first, &r.last))
                .collect::<BTreeSet<_>>(),
            pools,
        ),
        (
            DiffKind::Exclusion,
            ir.exclusions
                .iter()
                .map(|r| range(&r.first, &r.last))
                .collect(),
            exclusions,
        ),
    ] {
        rows.extend(mirror.difference(&tenko).map(|item| {
            row(kind, item.clone(), DiffAction::Create).values(Some(item.clone()), None)
        }));
        rows.extend(tenko.difference(&mirror).map(|item| {
            row(kind, item.clone(), DiffAction::Remove).values(None, Some(item.clone()))
        }));
    }

    if let Some(secs) = ir.lease_secs {
        let server = data
            .settings
            .clone()
            .unwrap_or_else(DhcpSettings::default)
            .lease;
        let effective =
            tenko_scope.map(|scope| scope.lease.as_ref().unwrap_or(&server).default_secs);
        if effective != Some(secs) {
            let action = if tenko_scope.is_some() {
                DiffAction::Update
            } else {
                DiffAction::Create
            };
            rows.push(row(DiffKind::LeaseTime, "lease_secs", action).values(
                Some(secs.to_string()),
                effective.map(|secs| secs.to_string()),
            ));
        }
    }

    let shared = tenko_scope.and_then(|scope| scope.shared_network);
    let server_set = set_of(view, Some(OptionOwner::Server))?;
    let shared_set = set_of(view, shared.map(OptionOwner::SharedNetwork))?;
    let scope_set = set_of(view, prefix.map(OptionOwner::Scope))?;
    let server_options = &snapshot.envelope.dhcp.server_options;
    let kinds = Kinds {
        source: (snapshot.envelope.dhcp.option_defs.iter())
            .filter(|def| def.vendor_class.is_none())
            .map(|def| (def.code, def.kind))
            .collect(),
        tenko: &defs,
    };
    options(
        &mut rows,
        "server",
        server_options,
        &server_set,
        &kinds,
        true,
    );
    options(&mut rows, "scope", &ir.options, &scope_set, &kinds, false);
    let mut unlike = Vec::new();
    let served = prefix.and_then(|prefix| image.scope(prefix));
    let answers = served.map(|scope| {
        let mut answers = Answers {
            kinds: &kinds,
            source: BTreeMap::new(),
            reserved: &[],
            levels: Levels {
                scope,
                pool: None,
                host: None,
                decision: None,
            },
            sets: vec![
                ("scope".to_owned(), &scope_set[..]),
                ("shared_network".to_owned(), &shared_set[..]),
                ("server".to_owned(), &server_set[..]),
            ],
        };
        answers.source(server_options);
        answers.source(&ir.options);
        // The zone of the names, where no other setting chooses it.
        let domain = (scope.ddns.enabled && scope.ddns.forward_zone.is_none()).then_some(15);
        let codes = (answers.source.keys().copied())
            .chain(scope_set.iter().filter_map(code_of))
            .chain(ROUTES)
            .chain(domain)
            .chain(answers.vendor().map(|_| 43))
            .chain([1]);
        unlike = answers.unlike(&rows, codes.collect::<BTreeSet<_>>());
        answers
    });

    // Reservations (`super::reservations`), each compared with the options of the interface
    // that holds it.
    let mut unserved = Vec::new();
    for planned in super::reservations::planned(view, reads, snapshot, ir, &data)? {
        let update = (planned.row.as_ref()).is_some_and(|row| row.action == DiffAction::Update);
        rows.extend(planned.row);
        let Some(reservation) = planned.index.map(|index| &ir.reservations[index]) else {
            continue;
        };
        let (from, item) = (rows.len(), reservation.ip.to_string());
        options(
            &mut rows,
            &item,
            &reservation.options,
            &set_of(view, planned.interface.map(OptionOwner::Host))?,
            &kinds,
            false,
        );
        let Some(answers) = &answers else {
            continue;
        };
        let held = match reservation.ip {
            IpAddr::V4(ip) => image.reserved_at(answers.levels.scope.prefix, ip),
            IpAddr::V6(_) => None,
        };
        let held = held.filter(|held| key(reservation).is_some_and(|key| holds_key(held, &key)));
        // A row the run would write again: one an earlier build keyed otherwise than by
        // Windows' key misses requests that Windows serves.
        let served =
            |held: &ReservationImage| !update || held.identity.first() == Some(&WINDOWS_KEY_TAG);
        if !held.is_some_and(served) {
            unserved.push(Unlike::Reservation {
                ip: item.clone(),
                moved: planned.moved,
            });
        }
        let host = held.map_or(&[][..], |held| {
            let ReservationImage {
                scope: _,
                addr: _,
                host: _,
                interface: _,
                // `holds_key`.
                identity: _,
                options,
            } = held;
            options
        });
        if !reservation.options.is_empty() || !host.is_empty() {
            let mut answers = answers.clone();
            answers.source(&reservation.options);
            answers.reserved = &reservation.options;
            answers.levels.host = Some(host);
            answers.sets.insert(0, (item, host));
            let mut codes: BTreeSet<u16> = (reservation.options.iter().map(|option| option.code))
                .filter(|code| answers.source.contains_key(code))
                .chain(host.iter().filter_map(code_of))
                .collect();
            if host.iter().any(|value| kinds.to_class(value)) {
                codes.insert(43);
            }
            if codes.contains(&121) {
                codes.insert(249);
            }
            unlike.extend(answers.unlike(&rows[from..], codes));
        }
    }

    if let Some(mirror) = ir
        .ddns
        .as_ref()
        .or(snapshot.envelope.dhcp.server_ddns.as_ref())
    {
        let tenko = tenko_scope.map(|scope| &scope.ddns);
        // Tenko's own settings, of which the mirror carries none; `refuse_foreign` is always
        // false there, whatever Windows does with a name of another domain. The zone is judged
        // by its name below.
        let mut compared = mirror.clone();
        if let Some(tenko) = tenko {
            compared.forward_zone = tenko.forward_zone;
            compared.ttl = tenko.ttl;
            compared.refuse_foreign = tenko.refuse_foreign;
        }
        if tenko != Some(&compared) {
            let text = |policy: &tenko_core::dhcp::DdnsPolicy| {
                serde_json::to_string(policy).unwrap_or_default()
            };
            let action = if tenko.is_some() {
                DiffAction::Update
            } else {
                DiffAction::Create
            };
            rows.push(
                row(DiffKind::Ddns, "ddns", action).values(Some(text(mirror)), tenko.map(text)),
            );
        }
        // With the source's updates off, the names Tenko alone would write are no loss.
        if let Some(tenko) = tenko.filter(|_| mirror.enabled) {
            // Hardened holds name protection, whatever the scope says.
            if profile(view)?.always_protect {
                compared.conflict = tenko.conflict;
            }
            // The source writes under a suffix the mirror does not carry, else under its option
            // 15, else in the domain the client itself sends (measured); and Tenko under the
            // scope's zone. A zone that is gone is refused as one.
            let suffix = |snapshot: &Snapshot| lost(snapshot, scope, &[losses::DDNS_SUFFIX]);
            let partner = partner.and_then(|(_, partner)| partner);
            let suffixed = suffix(snapshot) || partner.is_some_and(suffix);
            let domain = (answers.as_ref()).and_then(|answers| answers.source.get(&15));
            let elsewhere = match tenko.forward_zone {
                None => suffixed || (answers.is_some() && domain.is_none()),
                Some(_) if suffixed => false,
                Some(id) => {
                    let domain = domain
                        .and_then(|text| octets(OptionKind::String, text).ok())
                        .and_then(|data| domain_name(&data).ok());
                    let zone = view.get_typed(&ZONES, &id)?;
                    (domain.zip(zone)).is_some_and(|(domain, (zone, _))| zone.name != domain)
                }
            };
            if *tenko != compared || elsewhere {
                unlike.push(Unlike::Ddns);
            }
        }
    }

    let tenko_filters: Vec<Filter> = view
        .scan_typed(&FILTERS, KeyRange::all(), usize::MAX, false)?
        .into_iter()
        .map(|(_, filter, _)| filter)
        .collect();
    filters(
        &mut rows,
        ir,
        snapshot,
        &tenko_filters,
        tenko_scope.map(|scope| scope.restricted),
    );
    // An allow entry decides nothing for a scope that is not restricted.
    unlike.extend(
        (rows.iter())
            .filter(|row| row.kind == DiffKind::Filter && row.action != DiffAction::Decide)
            .filter(|row| ir.restricted || !row.item.starts_with("allow "))
            .map(|row| match row.item.as_str() {
                "restricted" => Unlike::Restricted,
                entry => Unlike::Filter(entry.to_owned()),
            }),
    );
    if let Some(answers) = &answers {
        unlike.extend(rows.iter().filter_map(|row| match row.kind {
            DiffKind::Pool => Some(Unlike::Pool(row.item.clone())),
            DiffKind::Exclusion => Some(Unlike::Exclusion(row.item.clone())),
            _ => None,
        }));
        unlike.extend(settings(snapshot, ir, (&image, &data), answers));
    }
    let theirs = partner.and_then(|(_, theirs)| theirs?.envelope.scope(&scope));
    if !ir.active && !theirs.is_some_and(|scope| scope.active) {
        unlike.push(Unlike::Active);
    }
    unlike.extend(unserved);
    let mut seen = BTreeSet::new();
    unlike.retain(|item| seen.insert(item.clone()));
    if let Some((_, theirs)) = partner {
        partner_rows(&mut rows, snapshot, ir, theirs);
    }

    rows.sort_by(|a, b| (a.kind, &a.item).cmp(&(b.kind, &b.item)));
    Ok(ScopeDiff {
        mirror: snapshot.mirror,
        scope,
        sequence: snapshot.sequence,
        source_active: ir.active,
        tenko_scope: tenko_scope.map(|scope| scope.prefix),
        tenko_enabled: enabled,
        partner_sequence: partner.and_then(|(_, theirs)| Some(theirs?.sequence)),
        partner: partner.map(|(id, _)| id),
        rows,
        losses_open,
        unlike,
    })
}

#[cfg(test)]
mod tests {
    use tenko_core::{
        Principal, SystemComponent,
        dhcp::{OptionDefId, OptionKind as K},
        dns::DnsName,
        ipam::Stamp,
    };

    use super::*;

    /// Tenko's own definition of `code`.
    fn tenko(code: u16, kind: K, array: bool) -> OptionDef {
        let by = Principal::system(SystemComponent::Api);
        let stamp = Stamp::new(tenko_core::Timestamp::UNIX_EPOCH, by);
        OptionDef {
            id: OptionDefId::generate(),
            space: OptionSpace::dhcp4(),
            code,
            name: "own".to_owned(),
            kind,
            array,
            vendor_class: None,
            description: None,
            created: stamp.clone(),
            updated: stamp,
        }
    }

    /// The octets of `list` as names in wire form.
    fn wire(list: &[&str]) -> Vec<u8> {
        let name = |name: &&str| DnsName::new(name).expect("a name").to_wire();
        list.iter().flat_map(name).collect()
    }

    /// `octets` as Windows writes bytes: `0x05`, one element per octet.
    fn hex(octets: &[u8]) -> Vec<String> {
        octets
            .iter()
            .map(|octet| format!("0x{octet:02X}"))
            .collect()
    }

    /// One reading per code: Windows' text by the type of its definition, else Tenko's,
    /// against the octets Tenko stores. The texts and the octets on the wire are the lab's.
    #[test]
    fn a_value_is_compared_by_its_octets() {
        use Alike::{No, Unread, Yes};
        // Code 200 as Windows defines it, its text; as Tenko does, its octets.
        type Case = (K, &'static [&'static str], (K, bool), &'static [u8], Alike);
        let (bytes, word) = ((K::Binary, false), (K::U16, true));
        let own: &[Case] = &[
            (
                K::Ipv4Address,
                &["192.0.2.1", "192.0.2.2"],
                (K::Ipv4Address, true),
                &[192, 0, 2, 1, 192, 0, 2, 2],
                Yes,
            ),
            (
                K::Ipv4Address,
                &["192.0.2.2", "192.0.2.1"],
                (K::Ipv4Address, true),
                &[192, 0, 2, 1, 192, 0, 2, 2],
                No,
            ),
            (
                K::U32,
                &["5", "4294967295"],
                (K::U32, true),
                &[0, 0, 0, 5, 255, 255, 255, 255],
                Yes,
            ),
            (K::U32, &["4294967296"], (K::U32, false), &[0; 4], No),
            (K::U16, &["1500"], (K::U16, false), &[5, 0xdc], Yes),
            (K::U16, &["5", "1500"], word, &[0, 5, 5, 0xdc], Yes),
            (K::U16, &["65536"], (K::U16, false), &[0, 0], No),
            (K::U8, &["0x05"], (K::U8, false), &[5], Yes),
            (K::U8, &["0x05"], (K::U8, false), &[4], No),
            (
                K::U8,
                &["0x01", "0xAB", "0xC0"],
                (K::U8, true),
                &[1, 0xab, 0xc0],
                Yes,
            ),
            (
                K::Binary,
                &["0x01", "0xAB", "0x00"],
                bytes,
                &[1, 0xab, 0],
                Yes,
            ),
            (K::Binary, &["0x01", "0xAB", "0x00"], bytes, &[1, 0xab], No),
            // The same text, other octets on the wire.
            (K::U16, &["5"], (K::U8, false), &[5], No),
            (K::U16, &["5"], (K::U8, true), &[5], No),
            (K::String, &["65"], (K::U8, false), b"A", No),
            // A value of another type than its definition: a Word where a Byte is defined, and
            // a number of eight octets, whose definition travels as bytes.
            (K::U8, &["5"], (K::U8, false), &[5], Unread),
            (
                K::Binary,
                &["4294967298"],
                bytes,
                &[0, 0, 0, 1, 0, 0, 0, 2],
                Unread,
            ),
            (K::U16, &["0x05"], (K::U16, false), &[0, 5], Unread),
            (K::U8, &["0x5"], (K::U8, false), &[5], Unread),
            (K::U8, &["0x+5"], (K::U8, false), &[5], Unread),
            (K::Binary, &[], bytes, &[], Unread),
            // Windows closes a text with a zero: Tenko's text without it, or its bytes with it.
            (K::String, &["a"], (K::String, false), b"a", Yes),
            (K::String, &["a"], bytes, b"a\0", Yes),
            (K::String, &["a"], bytes, b"a\0\0", No),
            (K::String, &["a", "b"], (K::String, false), b"a", Unread),
            // One octet for the letter in Windows, two in Tenko's text; one zero for nothing.
            (
                K::String,
                &["caf\u{e9}"],
                (K::String, false),
                "caf\u{e9}".as_bytes(),
                Unread,
            ),
            (K::String, &[""], bytes, &[], Unread),
            // Names are compared as names whatever Windows calls the type; a text is no name.
            (
                K::Binary,
                &["0x01", "0x41", "0x00"],
                (K::Fqdn, false),
                b"\x01a\0",
                Yes,
            ),
            (K::String, &["a"], (K::Fqdn, false), b"\x01a\0", No),
        ];
        for (source, text, (kind, array), ours, alike) in own {
            let tenko = [tenko(200, *kind, *array)];
            let kinds = Kinds {
                source: BTreeMap::from([(200, *source)]),
                tenko: &tenko,
            };
            let text: Vec<String> = text.iter().map(ToString::to_string).collect();
            assert_eq!(
                kinds.compare(200, &text, ours),
                *alike,
                "{source:?} {text:?} {ours:?}"
            );
        }
    }

    /// The same for the codes that no push defines, by the type of Tenko's catalog.
    #[test]
    fn a_catalog_value_is_compared_by_its_octets() {
        use Alike::{No, Unread, Yes};
        let kinds = Kinds {
            source: BTreeMap::from([(3, K::U8)]),
            tenko: &[],
        };
        let compare = |code, text: &[&str], ours: &[u8]| {
            let text: Vec<String> = text.iter().map(ToString::to_string).collect();
            kinds.compare(code, &text, ours)
        };
        // -3600 seconds.
        let west = [0xff, 0xff, 0xf1, 0xf0];
        assert_eq!(compare(2, &["4294963696"], &west), Yes);
        assert_eq!(compare(2, &["3600"], &west), No);
        assert_eq!(compare(2, &["4294967296"], &[0; 4]), No);
        assert_eq!(compare(19, &["0x01"], &[1]), Yes);
        assert_eq!(compare(46, &["0x08"], &[8]), Yes);
        assert_eq!(compare(46, &["8"], &[8]), Unread);
        assert_eq!(compare(26, &["70000"], &[5, 0xdc]), No);
        let routes = [0, 198, 51, 100, 1, 24, 192, 0, 2, 198, 51, 100, 1];
        assert_eq!(kinds.compare(121, &hex(&routes), &routes), Yes);
        assert_eq!(kinds.compare(121, &hex(&routes), &routes[5..]), No);
        // The search list, without case; one compressed as RFC 3397 allows, which Tenko's
        // type cannot hold, and one written as text.
        let list = wire(&["corp.example.test", "example.test"]);
        let shouted = wire(&["CORP.Example.test", "example.test"]);
        assert_eq!(kinds.compare(119, &hex(&shouted), &list), Yes);
        assert_eq!(
            kinds.compare(119, &hex(&shouted), &wire(&["example.test"])),
            No
        );
        let mut pointed = wire(&["corp.example.test"]);
        pointed.extend([0xc0, 5]);
        assert_eq!(kinds.compare(119, &hex(&pointed), &list), Unread);
        assert_eq!(compare(119, &["corp.example.test"], &list), Unread);
        // Nobody can redefine a code of the catalog: what its type cannot hold is by eye.
        assert_eq!(compare(3, &["0x01"], &[192, 0, 2, 1]), Unread);
        // A code neither side defines.
        assert_eq!(compare(201, &["1"], &[1]), Unread);
    }
}
