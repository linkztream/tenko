//! Vendor spaces (RFC 2132 section 8.4): the sub-options of option 43 for the clients of a
//! vendor class, compiled from the custom definitions when the image is built.
//!
//! A definition of a vendor space that names a vendor class sends its code to a client
//! whose option 60 equals the class octet for octet, case included (the stored definition
//! names one vendor class, as a Windows DHCP vendor class holds one value); a definition without a class sends nothing. A client
//! gets the codes of every space of its class, by space name and then code; of two spaces
//! that send the same code, the first by name does. Each code's value is the most specific
//! level's, as for every option. A value longer than 255 octets cannot be a sub-option (one
//! length octet) and is left out. A server without such definitions pays one empty lookup
//! per option 43 it writes.

use tenko_core::dhcp::{OptionDef, OptionSpace};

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

/// The vendor codes of an image, sorted by vendor class, space and code.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Vendors(Box<[VendorCode]>);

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
        Self(codes.into_boxed_slice())
    }

    /// Whether no vendor class receives anything.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The codes the vendor class `class` receives, by space and code.
    pub fn of(&self, class: &[u8]) -> &[VendorCode] {
        let start = self.0.partition_point(|entry| &*entry.class < class);
        let len = self.0[start..].partition_point(|entry| &*entry.class == class);
        &self.0[start..start + len]
    }

    /// Calls `f` with each code a client of `class` is sent and its value, in the order of
    /// the reply; `value` gives the effective value of a space's code. Stops when `f` gives
    /// `None`, and gives that.
    pub fn each<'v>(
        &self,
        class: &[u8],
        value: impl Fn(&OptionSpace, u8) -> Option<&'v [u8]>,
        mut f: impl FnMut(&VendorCode, &'v [u8]) -> Option<()>,
    ) -> Option<()> {
        let mut seen = [0u64; 4];
        for entry in self.of(class) {
            let Some(data) = value(&entry.space, entry.code) else {
                continue;
            };
            let (word, bit) = (usize::from(entry.code / 64), 1u64 << (entry.code % 64));
            if data.len() > usize::from(u8::MAX) || seen[word] & bit != 0 {
                continue;
            }
            seen[word] |= bit;
            f(entry, data)?;
        }
        Some(())
    }

    /// Writes the sub-options of `class` (code, length, value) into `buf` and gives their
    /// length; none when there are none, or when they do not fit `buf`, which is as long as
    /// the longest reply, so that option 43 is left out whole as any option without room.
    pub fn encode<'v>(
        &self,
        class: &[u8],
        value: impl Fn(&OptionSpace, u8) -> Option<&'v [u8]>,
        buf: &mut [u8],
    ) -> Option<usize> {
        let mut len = 0;
        self.each(class, value, |entry, data| {
            let end = len + 2 + data.len();
            let out = buf.get_mut(len..end)?;
            out[0] = entry.code;
            out[1] = u8::try_from(data.len()).ok()?;
            out[2..].copy_from_slice(data);
            len = end;
            Some(())
        })?;
        (len > 0).then_some(len)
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
            ("alpha", 1) => Some(&[0xaa][..]),
            ("zeta", 1) => Some(&[0xbb][..]),
            ("alpha", 2) => Some(&[0x22; 256][..]),
            _ => None,
        };
        let mut buf = [0u8; 64];
        let len = vendors.encode(b"ubnt", value, &mut buf);
        // Code 2 is too long for a sub-option and left out.
        assert_eq!(len.map(|len| &buf[..len]), Some(&[1, 1, 0xaa][..]));
        // Without alpha's code 1, zeta's goes out.
        let only_zeta =
            |space: &OptionSpace, code: u8| value(space, code).filter(|_| space.as_str() == "zeta");
        let len = vendors.encode(b"ubnt", only_zeta, &mut buf);
        assert_eq!(len.map(|len| &buf[..len]), Some(&[1, 1, 0xbb][..]));
        assert_eq!(vendors.encode(b"ubn", value, &mut buf), None);
        assert_eq!(vendors.encode(b"ubntx", value, &mut buf), None);
    }

    #[test]
    fn sub_options_that_do_not_fit_the_buffer_give_none() {
        let vendors = Vendors::compile(&[def("acme", 1, Some("ACME"))]);
        let value = |_: &OptionSpace, _: u8| Some(&[0x11; 10][..]);
        assert_eq!(vendors.encode(b"ACME", value, &mut [0u8; 11]), None);
        assert_eq!(vendors.encode(b"ACME", value, &mut [0u8; 12]), Some(12));
        assert!(Vendors::compile(&[def("acme", 1, None)]).is_empty());
    }
}
