// SPDX-License-Identifier: MIT
use netlink_packet_core::{Emitable, Parseable};

use crate::{
    link::{LinkAttribute, LinkExtMask, LinkLayerType, LinkMessage},
    AddressFamily,
};

#[test]
fn test_parse_alt_ifname_request() {
    // nlmon capture of:
    //   ip link show dev codex/alt0
    //
    // iproute2 uses IFLA_ALT_IFNAME instead of IFLA_IFNAME for names that are
    // not valid primary interface names.
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x09, 0x01, 0x00, 0x00,
        0x0f, 0x00, 0x35, 0x00, 0x63, 0x6f, 0x64, 0x65, 0x78, 0x2f, 0x61, 0x6c,
        0x74, 0x30, 0x00, 0x00,
    ];

    let expected = LinkMessage {
        header: crate::link::LinkHeader {
            interface_family: AddressFamily::Unspec,
            link_layer_type: LinkLayerType::Netrom,
            ..Default::default()
        },
        attributes: vec![
            LinkAttribute::ExtMask(
                LinkExtMask::Vf
                    | LinkExtMask::SkipStats
                    | LinkExtMask::from_bits_retain(0x100),
            ),
            LinkAttribute::AltIfName("codex/alt0".to_string()),
        ],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}
