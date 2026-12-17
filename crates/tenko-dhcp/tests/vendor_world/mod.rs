//! The world of the vendor space tests, shared by `tests/vendor_options.rs` and the
//! allocation test: one scope with the option 43 sub-options of two vendors at three
//! levels, a raw option 43 in a policy and a PXE vendor space. Requests are the
//! `class_world` ones.
//!
//! Scope `192.0.2.0/24` (relayed through 192.0.2.1; pool .100 to .199) with option 3 and
//! these vendor spaces and values:
//!
//! | Space | Code | Vendor class | Scope value |
//! |---|---|---|---|
//! | `cisco-ap` | 241 (addresses) | `Cisco AP c3700` | 192.0.2.40 |
//! | `cisco-ap` | 242 (binary) | `Cisco AP c3700` | 300 octets, too long for a sub-option |
//! | `unifi` | 1 (address) | `ubnt` | 192.0.2.41 |
//! | `unifi` | 2 (binary) | `ubnt` | `aa` |
//! | `pxe-site` | 1 (binary) | `PXEClient:Arch:00007:UNDI:002001` | `47` |
//! | `orphan` | 1 (binary) | none | `01` |
//!
//! Policies, in order: client :71 gets `unifi` 1 = 192.0.2.42; clients :73 and :74 get a
//! raw option 43 `01 04 c0 00 02 63`; a client of vendor class prefix `PXEClient` gets the
//! boot file `undionly.kpxe`. Client :72 has a reservation of 192.0.2.20 (by MAC) whose
//! set holds `unifi` 2 = `bb`, client :74 one of 192.0.2.21 with `unifi` 2 = `cc`. Documentation addresses (RFC 5737) and MACs (RFC 7042) only.

#![allow(dead_code, reason = "each test binary uses a part of the world")]

use std::net::{Ipv4Addr, SocketAddrV4};

use tenko_core::{
    HostId, InterfaceId, PrefixId, RangeId, Revision, VrfId,
    dhcp::{
        Class, ClassId, Condition, DdnsPolicy, Join, LeaseTimes, MacPattern, Match, OptionDef,
        OptionDefId, OptionKind, OptionSpace, OptionValue, Policy, PolicyAction, PolicyId, Term,
    },
    ipam::Stamp,
    principal::{Principal, SystemComponent},
    serde_util::HexBytes,
};
use tenko_dhcp::guard::{DhcpProfile, Guard};
use tenko_dhcp::{
    allocator::SingleNode,
    image::{ConfigImage, ImageBuilder, PoolImage, ReservationImage, ScopeImage},
    lease::MemLeaseTable,
    v4::{
        code,
        engine::{
            self, Answer, Context, EngineSettings, HashedAllocator, ListenMode, OfferTable,
            Received, Scratch,
        },
    },
};

use super::class_world::{RELAY_L, SERVER, ip, mac, t0};

static LAB: std::sync::LazyLock<Guard> = std::sync::LazyLock::new(|| Guard::new(DhcpProfile::Lab));

/// The raw option 43 of client :73's policy.
pub const RAW_43: [u8; 6] = [1, 4, 192, 0, 2, 99];

fn stamp() -> Stamp {
    Stamp::new(t0(), Principal::system(SystemComponent::Dhcp))
}

fn space(name: &str) -> OptionSpace {
    OptionSpace::new(name).expect("a space")
}

fn def(space_name: &str, code: u16, kind: OptionKind, class: Option<&str>) -> OptionDef {
    OptionDef {
        id: OptionDefId::generate(),
        space: space(space_name),
        code,
        name: format!("{space_name}-{code}"),
        kind,
        array: kind == OptionKind::Ipv4Address,
        vendor_class: class.map(str::to_owned),
        description: None,
        created: stamp(),
        updated: stamp(),
    }
}

/// A value of a vendor space.
pub fn vendor(space_name: &str, code: u16, data: &[u8]) -> OptionValue {
    OptionValue {
        space: space(space_name),
        code,
        data: HexBytes(data.to_vec()),
    }
}

fn mac_class(name: &str, clients: &[u8]) -> Class {
    let pattern = |k: u8| {
        let text: Vec<String> = mac(k).iter().map(|octet| format!("{octet:02x}")).collect();
        Match::Mac {
            pattern: MacPattern::new(&text.join(":")).expect("a pattern"),
        }
    };
    Class {
        id: ClassId::generate(),
        name: name.to_owned(),
        matches: clients.iter().map(|&k| pattern(k)).collect(),
        description: None,
        created: stamp(),
        updated: stamp(),
    }
}

fn policy(scope: PrefixId, order: u32, class: ClassId) -> Policy {
    Policy {
        id: PolicyId::generate(),
        name: format!("policy-{order}"),
        scope: Some(scope),
        order,
        enabled: true,
        condition: Condition {
            join: Join::Or,
            terms: vec![Term::Class(class)],
        },
        action: PolicyAction::default(),
        description: None,
        created: stamp(),
        updated: stamp(),
    }
}

/// The world.
pub struct World {
    /// The image.
    pub image: ConfigImage,
    leases: MemLeaseTable,
    offers: OfferTable,
    settings: EngineSettings,
}

impl World {
    /// The world of the module comment.
    pub fn new() -> Self {
        let prefix = PrefixId::generate();
        let network = "192.0.2.0/24".parse().expect("a network");
        let mut builder = ImageBuilder::new(Revision(1));
        builder.scope(ScopeImage {
            prefix,
            vrf: VrfId::generate(),
            network,
            revision: Revision::ZERO,
            authoritative: true,
            restricted: false,
            server_id: None,
            lease: LeaseTimes::default(),
            shared_network: None,
            pools: vec![PoolImage {
                range: RangeId::generate(),
                first: ip("192.0.2.100"),
                last: ip("192.0.2.199"),
                lease: LeaseTimes::default(),
                classes: Vec::new(),
                options: Vec::new(),
            }],
            excluded: Vec::new(),
            options: vec![
                OptionValue::v4(code::ROUTERS, RELAY_L.octets().to_vec()),
                vendor("cisco-ap", 241, &[192, 0, 2, 40]),
                vendor("cisco-ap", 242, &[0x11; 300]),
                vendor("unifi", 2, &[0xaa]),
                vendor("unifi", 1, &[192, 0, 2, 41]),
                vendor("pxe-site", 1, &[0x47]),
                vendor("orphan", 1, &[1]),
            ],
            classes: Vec::new(),
            ddns: DdnsPolicy::default(),
        });
        let (merge, raw) = (mac_class("merge", &[0x71]), mac_class("raw", &[0x73, 0x74]));
        let pxe = Class {
            matches: vec![Match::VendorClass {
                value: "PXEClient".to_owned(),
                prefix: true,
            }],
            ..mac_class("pxe", &[0])
        };
        let policies = vec![
            policy(prefix, 1, merge.id),
            policy(prefix, 2, raw.id),
            policy(prefix, 3, pxe.id),
        ];
        builder.policy_options(policies[0].id, vec![vendor("unifi", 1, &[192, 0, 2, 42])]);
        builder.policy_options(
            policies[1].id,
            vec![OptionValue::v4(code::VENDOR_SPECIFIC, RAW_43.to_vec())],
        );
        builder.policy_options(
            policies[2].id,
            vec![OptionValue::v4(
                code::BOOTFILE_NAME,
                b"undionly.kpxe".to_vec(),
            )],
        );
        for (k, addr, sub) in [(0x72, "192.0.2.20", 0xbb), (0x74, "192.0.2.21", 0xcc)] {
            let mut hardware = vec![0, 1];
            hardware.extend(mac(k));
            assert!(
                builder
                    .reservation(ReservationImage {
                        scope: prefix,
                        addr: ip(addr),
                        host: HostId::generate(),
                        interface: InterfaceId::generate(),
                        identity: hardware,
                        options: vec![vendor("unifi", 2, &[sub])],
                    })
                    .is_none()
            );
        }
        let class = Some("Cisco AP c3700");
        builder
            .option_defs(&[
                def("cisco-ap", 241, OptionKind::Ipv4Address, class),
                def("cisco-ap", 242, OptionKind::Binary, class),
                def("unifi", 1, OptionKind::Ipv4Address, Some("ubnt")),
                def("unifi", 2, OptionKind::Binary, Some("ubnt")),
                def(
                    "pxe-site",
                    1,
                    OptionKind::Binary,
                    Some("PXEClient:Arch:00007:UNDI:002001"),
                ),
                def("orphan", 1, OptionKind::Binary, None),
            ])
            .classes(vec![merge, raw, pxe])
            .policies(policies);
        Self {
            image: builder.build(),
            leases: MemLeaseTable::default(),
            offers: OfferTable::with_capacity(1_024),
            settings: EngineSettings::default(),
        }
    }

    fn ctx(&self) -> Context<'_> {
        Context {
            image: &self.image,
            leases: &self.leases,
            offers: &self.offers,
            ownership: &SingleNode,
            allocator: &HashedAllocator,
            settings: &self.settings,
            guard: &LAB,
            accepting: true,
            now: t0(),
        }
    }

    fn received(bytes: &[u8]) -> Received<'_> {
        Received {
            bytes,
            source: SocketAddrV4::new(RELAY_L, 67),
            local: SERVER,
            mode: ListenMode::Relay,
        }
    }

    /// Runs the engine on `bytes` from the relay.
    pub fn run(&self, bytes: &[u8], scratch: &mut Scratch) -> Answer {
        engine::handle(&self.ctx(), &Self::received(bytes), scratch)
    }

    /// Runs the proxy DHCP path on `bytes` from the relay.
    pub fn proxy(&self, bytes: &[u8], scratch: &mut Scratch) -> Answer {
        engine::boot::proxy(&self.ctx(), &Self::received(bytes), scratch)
    }
}

impl Default for World {
    fn default() -> Self {
        Self::new()
    }
}

/// The server's address, for option 54 of a REQUEST.
pub fn server() -> Ipv4Addr {
    SERVER
}
