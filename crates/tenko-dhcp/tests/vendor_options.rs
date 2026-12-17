//! Vendor spaces through the engine, in the world of `vendor_world`: a client whose option
//! 60 is the vendor class of a space gets the space's values as the sub-options of option 43
//! (RFC 2132 section 8.4), merged over the levels per code; two vendors on one scope each
//! get their own; a client of no such class gets none; a raw option 43 wins; a sub-option
//! too long for its length octet is left out; DISCOVER, REQUEST, INFORM and the boot paths
//! go the same way.

mod class_world;
mod vendor_world;

use class_world::{Ask, ip};
use tenko_dhcp::v4::{
    Message, MessageType, code,
    engine::{Action, Scratch, boot},
};
use vendor_world::{RAW_43, World};

/// The PRL of an access point: it asks for option 43.
const ASKS_43: [u8; 4] = [code::SUBNET_MASK, code::ROUTERS, code::VENDOR_SPECIFIC, 15];

fn ask(client: u8, class: &[u8]) -> Ask {
    Ask {
        vendor_class: Some(class.to_vec()),
        prl: ASKS_43.to_vec(),
        ..Ask::discover(client)
    }
}

/// Option 43 of the reply to `ask`, and the reply's type.
fn option_43(world: &World, ask: &Ask) -> (MessageType, Option<Vec<u8>>) {
    let mut scratch = Scratch::new();
    let answer = world.run(&ask.bytes(), &mut scratch);
    read_43(&answer.action, &scratch)
}

fn read_43(action: &Action, scratch: &Scratch) -> (MessageType, Option<Vec<u8>>) {
    let (Action::Reply { len, .. } | Action::CommitThenReply { len, .. }) = *action else {
        panic!("a reply, not {action:?}");
    };
    let message = Message::parse(&scratch.reply[..len]).expect("the reply parses");
    (
        message.message_type().expect("53").expect("a type"),
        message
            .option(code::VENDOR_SPECIFIC)
            .expect("43")
            .map(<[u8]>::to_vec),
    )
}

const UNIFI_SCOPE: [u8; 9] = [1, 4, 192, 0, 2, 41, 2, 1, 0xaa];

#[test]
fn two_vendors_on_one_scope_each_get_their_own_sub_options() {
    let world = World::new();
    // Sub-option 242 holds 300 octets, more than its length octet can say: left out.
    assert_eq!(
        option_43(&world, &ask(0x60, b"Cisco AP c3700")),
        (MessageType::Offer, Some(vec![241, 4, 192, 0, 2, 40]))
    );
    // In code order, whatever the order of the set.
    assert_eq!(
        option_43(&world, &ask(0x61, b"ubnt")),
        (MessageType::Offer, Some(UNIFI_SCOPE.to_vec()))
    );
}

#[test]
fn a_client_of_no_vendor_class_gets_none_and_the_class_matches_exactly() {
    let world = World::new();
    for class in [
        &b"MSFT 5.0"[..],
        b"Cisco AP c3700X",
        b"Cisco AP c370",
        b"ubn",
        b"UBNT",
    ] {
        assert_eq!(
            option_43(&world, &ask(0x62, class)),
            (MessageType::Offer, None),
            "{}",
            String::from_utf8_lossy(class)
        );
    }
    let silent = Ask {
        prl: ASKS_43.to_vec(),
        ..Ask::discover(0x62)
    };
    assert_eq!(option_43(&world, &silent), (MessageType::Offer, None));
}

#[test]
fn option_43_goes_only_to_a_client_that_asks_for_it() {
    let world = World::new();
    let quiet = Ask {
        prl: vec![code::SUBNET_MASK, code::ROUTERS],
        ..ask(0x63, b"ubnt")
    };
    assert_eq!(option_43(&world, &quiet), (MessageType::Offer, None));
}

#[test]
fn the_levels_merge_per_sub_option_code() {
    let world = World::new();
    // The policy replaces sub-option 1 and keeps the scope's 2.
    assert_eq!(
        option_43(&world, &ask(0x71, b"ubnt")).1,
        Some(vec![1, 4, 192, 0, 2, 42, 2, 1, 0xaa])
    );
    // The reservation replaces sub-option 2 and keeps the scope's 1.
    assert_eq!(
        option_43(&world, &ask(0x72, b"ubnt")).1,
        Some(vec![1, 4, 192, 0, 2, 41, 2, 1, 0xbb])
    );
}

#[test]
fn the_more_specific_level_wins_between_a_raw_option_43_and_a_vendor_space() {
    let world = World::new();
    // The policy's raw option 43 is more specific than the scope's vendor values.
    assert_eq!(
        option_43(&world, &ask(0x73, b"ubnt")).1,
        Some(RAW_43.to_vec())
    );
    // The reservation's vendor value is more specific than the policy's raw option 43: the
    // client gets the space, merged per code with the scope's.
    assert_eq!(
        option_43(&world, &ask(0x74, b"ubnt")).1,
        Some(vec![1, 4, 192, 0, 2, 41, 2, 1, 0xcc])
    );
    // A client of another class gets the raw option.
    assert_eq!(
        option_43(&world, &ask(0x74, b"MSFT 5.0")).1,
        Some(RAW_43.to_vec())
    );
}

#[test]
fn request_and_inform_carry_the_vendor_space() {
    let world = World::new();
    let offered = {
        let mut scratch = Scratch::new();
        let answer = world.run(&ask(0x64, b"ubnt").bytes(), &mut scratch);
        let (Action::Reply { len, .. } | Action::CommitThenReply { len, .. }) = answer.action
        else {
            panic!("an offer");
        };
        Message::parse(&scratch.reply[..len])
            .expect("parses")
            .yiaddr()
    };
    let request = Ask {
        kind: MessageType::Request,
        requested: Some(offered),
        server_id: Some(vendor_world::server()),
        ..ask(0x64, b"ubnt")
    };
    assert_eq!(
        option_43(&world, &request),
        (MessageType::Ack, Some(UNIFI_SCOPE.to_vec()))
    );
    let inform = Ask {
        kind: MessageType::Inform,
        ciaddr: Some(ip("192.0.2.150")),
        ..ask(0x65, b"ubnt")
    };
    assert_eq!(
        option_43(&world, &inform),
        (MessageType::Ack, Some(UNIFI_SCOPE.to_vec()))
    );
}

#[test]
fn a_pxe_client_gets_its_vendor_space_else_the_pxe_default() {
    let world = World::new();
    assert_eq!(
        option_43(&world, &Ask::pxe(0x80, 0)).1,
        Some(boot::PXE_VENDOR_DEFAULT.to_vec())
    );
    assert_eq!(
        option_43(&world, &Ask::pxe(0x81, 7)).1,
        Some(vec![1, 1, 0x47])
    );
    // Unasked: a boot reply carries option 43 for PXE all the same.
    let unasked = Ask {
        prl: vec![code::SUBNET_MASK],
        ..Ask::pxe(0x82, 7)
    };
    assert_eq!(option_43(&world, &unasked).1, Some(vec![1, 1, 0x47]));
    // Proxy DHCP builds its boot options the same way.
    let mut scratch = Scratch::new();
    let answer = world.proxy(&Ask::pxe(0x83, 7).bytes(), &mut scratch);
    let (kind, data) = read_43(&answer.action, &scratch);
    assert_eq!(kind, MessageType::Offer);
    assert_eq!(data, Some(vec![1, 1, 0x47]));
}
