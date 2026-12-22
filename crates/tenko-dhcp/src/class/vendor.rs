//! Vendor spaces (RFC 2132 section 8.4): the sub-options of option 43 for the clients of a
//! vendor class, compiled from the custom definitions when the image is built.
//!
//! A definition of a vendor space that names a vendor class sends its code to a client
//! whose option 60 equals the class octet for octet, case included (the stored definition
//! names one vendor class, as a Windows DHCP vendor class holds one value); a definition
//! without a class sends nothing. A client gets the codes of every space of its class, by
//! space name and then code; of two spaces that send the same code (stored before the
//! write refused it), the first by name does. Each code's value is the most specific
//! level's, as for every option. A value longer than 255 octets cannot be a sub-option (one
//! length octet) and is left out.
//!
//! A raw option 43 and the vendor values meet by level ([`raw_wins`]): the more specific
//! level wins, and at the same level the raw option. The levels rank 0 server, 1 shared
//! network, 2 scope, 3 pool, 4 policy, 5 reservation; the image merges the first three per
//! scope, so it keeps their levels apart only for a scope whose merge holds both a raw
//! option 43 and a vendor value ([`stage_levels`]). A server without such definitions pays
//! one empty lookup per option 43 it writes.

use std::collections::BTreeMap;

use tenko_core::{
    PrefixId,
    dhcp::{OptionDef, OptionSpace, OptionValue},
};

/// The rank of each raw option 43 and vendor value of a scope's merged levels: space,
/// code, rank.
pub type StageLevels = Box<[(OptionSpace, u16, u8)]>;

/// The rank of the server's level; the shared network's is 1, the scope's 2.
pub const SERVER: u8 = 0;
/// The rank of the scope's level.
pub const SCOPE: u8 = 2;
/// The rank of the pool's level.
pub const POOL: u8 = 3;
/// The rank of the policies' level.
pub const POLICY: u8 = 4;
/// The rank of the reservation's level.
pub const HOST: u8 = 5;

/// Whether a raw option 43 of rank `raw` wins over vendor values whose most specific rank
/// is `vendor`: the more specific level wins, and at the same level the raw option.
pub fn raw_wins(raw: u8, vendor: u8) -> bool {
    raw >= vendor
}

/// Whether a value is a raw option 43.
pub fn is_raw_43(space: &OptionSpace, code: u16) -> bool {
    space.is_dhcp4() && code == 43
}

/// The rank of each raw option 43 and vendor value that the merge of a scope's server,
/// shared network and scope levels keeps, when it keeps both kinds; else none.
pub fn stage_levels(levels: [&[OptionValue]; 3]) -> Option<StageLevels> {
    let mut out: Vec<(OptionSpace, u16, u8)> = Vec::new();
    for (rank, values) in (SERVER..).zip(levels) {
        for value in values
            .iter()
            .filter(|value| value.space.is_vendor() || is_raw_43(&value.space, value.code))
        {
            match out
                .iter_mut()
                .find(|(space, code, _)| *space == value.space && *code == value.code)
            {
                Some(held) => held.2 = rank,
                None => out.push((value.space.clone(), value.code, rank)),
            }
        }
    }
    let raw = out.iter().any(|(space, code, _)| is_raw_43(space, *code));
    let vendor = out.iter().any(|(space, _, _)| space.is_vendor());
    (raw && vendor).then(|| out.into_boxed_slice())
}

/// One code of a vendor space that a vendor class receives.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct VendorCode {
    /// The vendor class (option 60).
    pub class: Box<[u8]>,
    /// The space.
    pub space: OptionSpace,
    /// The sub-option code.
    pub code: u8,
}

/// The vendor codes of an image, sorted by vendor class, space and code, and the levels of
/// the scopes whose merge holds a raw option 43 and vendor values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Vendors {
    codes: Box<[VendorCode]>,
    stages: BTreeMap<PrefixId, StageLevels>,
}

impl Vendors {
    /// The codes of the definitions of vendor spaces that name a vendor class.
    pub fn compile<'a>(defs: impl IntoIterator<Item = &'a OptionDef>) -> Self {
        let mut codes: Vec<VendorCode> = defs
            .into_iter()
            .filter(|def| def.space.is_vendor())
            .filter_map(|def| {
                Some(VendorCode {
                    class: def.vendor_class.as_ref()?.as_bytes().into(),
                    space: def.space.clone(),
                    code: u8::try_from(def.code).ok()?,
                })
            })
            .collect();
        codes.sort();
        codes.dedup();
        Self {
            codes: codes.into_boxed_slice(),
            stages: BTreeMap::new(),
        }
    }

    /// Sets the levels of the scopes' merges ([`stage_levels`]).
    pub(crate) fn set_stages(&mut self, stages: BTreeMap<PrefixId, StageLevels>) {
        self.stages = stages;
    }

    /// Whether no vendor class receives anything.
    pub fn is_empty(&self) -> bool {
        self.codes.is_empty()
    }

    /// The rank of a value of the merged levels of `scope` (server, shared network, scope):
    /// the level it came from when the merge holds a raw option 43 and a vendor value, else
    /// the scope's. `space` none is `dhcp4`.
    pub fn stage_rank(&self, scope: PrefixId, space: Option<&OptionSpace>, code: u16) -> u8 {
        self.stages
            .get(&scope)
            .and_then(|levels| {
                levels.iter().find(|(held, held_code, _)| {
                    *held_code == code && space.map_or(held.is_dhcp4(), |space| held == space)
                })
            })
            .map_or(SCOPE, |(_, _, rank)| *rank)
    }

    /// The codes the vendor class `class` receives, by space and code.
    pub fn of(&self, class: &[u8]) -> &[VendorCode] {
        let start = self.codes.partition_point(|entry| &*entry.class < class);
        let len = self.codes[start..].partition_point(|entry| &*entry.class == class);
        &self.codes[start..start + len]
    }

    /// Calls `f` with each code a client of `class` is sent, its value and its level's
    /// rank, in the order of the reply; `value` gives the effective value of a space's code
    /// and its rank. Stops when `f` gives `None`, and gives that.
    pub fn each<'v>(
        &self,
        class: &[u8],
        value: impl Fn(&OptionSpace, u8) -> Option<(&'v [u8], u8)>,
        mut f: impl FnMut(&VendorCode, &'v [u8], u8) -> Option<()>,
    ) -> Option<()> {
        let mut seen = [0u64; 4];
        for entry in self.of(class) {
            let Some((data, rank)) = value(&entry.space, entry.code) else {
                continue;
            };
            let (word, bit) = (usize::from(entry.code / 64), 1u64 << (entry.code % 64));
            if data.len() > usize::from(u8::MAX) || seen[word] & bit != 0 {
                continue;
            }
            seen[word] |= bit;
            f(entry, data, rank)?;
        }
        Some(())
    }

    /// Writes the sub-options of `class` (code, length, value) into `buf` and gives their
    /// length and the most specific rank among them; none when there are none. The length is
    /// none when they do not fit `buf`, which is as long as the longest reply, so that option
    /// 43 is left out whole as any option without room.
    pub fn encode<'v>(
        &self,
        class: &[u8],
        value: impl Fn(&OptionSpace, u8) -> Option<(&'v [u8], u8)>,
        buf: &mut [u8],
    ) -> Option<(Option<usize>, u8)> {
        let (mut len, mut top) = (Some(0), None);
        self.each(class, value, |entry, data, rank| {
            top = top.max(Some(rank));
            len = len.and_then(|start| {
                let end = start + 2 + data.len();
                let out = buf.get_mut(start..end)?;
                out[0] = entry.code;
                out[1] = u8::try_from(data.len()).ok()?;
                out[2..].copy_from_slice(data);
                Some(end)
            });
            Some(())
        });
        top.map(|top| (len, top))
    }
}

#[cfg(test)]
mod tests {
    use tenko_core::{
        Timestamp,
        dhcp::{OptionDefId, OptionKind},
        ipam::Stamp,
        principal::{Principal, SystemComponent},
    };

    use super::*;

    fn def(space: &str, code: u16, class: Option<&str>) -> OptionDef {
        let at: Timestamp = "2026-12-17T12:00:00Z".parse().expect("time");
        let stamp = Stamp::new(at, Principal::system(SystemComponent::Dhcp));
        OptionDef {
            id: OptionDefId::generate(),
            space: OptionSpace::new(space).expect("space"),
            code,
            name: format!("{space}-{code}"),
            kind: OptionKind::Binary,
            array: false,
            vendor_class: class.map(str::to_owned),
            description: None,
            created: stamp.clone(),
            updated: stamp,
        }
    }

    #[test]
    fn the_first_space_by_name_sends_a_code_two_spaces_of_one_class_share() {
        let vendors = Vendors::compile(&[
            def("zeta", 1, Some("ubnt")),
            def("alpha", 1, Some("ubnt")),
            def("alpha", 2, Some("ubnt")),
            def("lone", 1, None),
        ]);
        let value = |space: &OptionSpace, code: u8| match (space.as_str(), code) {
            ("alpha", 1) => Some((&[0xaa][..], SCOPE)),
            ("zeta", 1) => Some((&[0xbb][..], HOST)),
            ("alpha", 2) => Some((&[0x22; 256][..], POOL)),
            _ => None,
        };
        let mut buf = [0u8; 64];
        let len = vendors.encode(b"ubnt", value, &mut buf);
        // Code 2 is too long for a sub-option and left out.
        assert_eq!(len, Some((Some(3), SCOPE)));
        assert_eq!(&buf[..3], &[1, 1, 0xaa]);
        // Without alpha's code 1, zeta's goes out.
        let only_zeta =
            |space: &OptionSpace, code: u8| value(space, code).filter(|_| space.as_str() == "zeta");
        let len = vendors.encode(b"ubnt", only_zeta, &mut buf);
        assert_eq!(len, Some((Some(3), HOST)));
        assert_eq!(&buf[..3], &[1, 1, 0xbb]);
        assert_eq!(vendors.encode(b"ubn", value, &mut buf), None);
        assert_eq!(vendors.encode(b"ubntx", value, &mut buf), None);
    }

    #[test]
    fn sub_options_that_do_not_fit_the_buffer_give_no_length() {
        let vendors = Vendors::compile(&[def("acme", 1, Some("ACME"))]);
        let value = |_: &OptionSpace, _: u8| Some((&[0x11; 10][..], POOL));
        assert_eq!(
            vendors.encode(b"ACME", value, &mut [0u8; 11]),
            Some((None, POOL))
        );
        assert_eq!(
            vendors.encode(b"ACME", value, &mut [0u8; 12]),
            Some((Some(12), POOL))
        );
        assert_eq!(vendors.encode(b"OTHER", value, &mut [0u8; 11]), None);
        assert!(Vendors::compile(&[def("acme", 1, None)]).is_empty());
    }

    #[test]
    fn the_more_specific_level_wins_and_at_one_level_the_raw_option() {
        assert!(raw_wins(SCOPE, SCOPE));
        assert!(raw_wins(POOL, SCOPE));
        assert!(!raw_wins(SCOPE, POOL));
        let alpha = OptionSpace::new("alpha").expect("space");
        let raw = [OptionValue::v4(43, vec![1])];
        let vendor = [OptionValue {
            space: alpha.clone(),
            code: 1,
            data: tenko_core::serde_util::HexBytes(vec![2]),
        }];
        let levels = stage_levels([&raw, &vendor, &[]]).expect("both");
        assert_eq!(
            &*levels,
            &[(OptionSpace::dhcp4(), 43, SERVER), (alpha.clone(), 1, 1)]
        );
        let mut vendors = Vendors::default();
        let scope = PrefixId::generate();
        vendors.set_stages(BTreeMap::from([(scope, levels)]));
        assert_eq!(vendors.stage_rank(scope, None, 43), SERVER);
        assert_eq!(vendors.stage_rank(scope, Some(&alpha), 1), 1);
        assert_eq!(vendors.stage_rank(PrefixId::generate(), None, 43), SCOPE);
        // One kind alone needs no levels.
        assert!(stage_levels([&raw, &raw, &[]]).is_none());
        assert!(stage_levels([&[], &vendor, &vendor]).is_none());
    }
}
