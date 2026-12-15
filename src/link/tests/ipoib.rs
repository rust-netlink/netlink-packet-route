// SPDX-License-Identifier: MIT
use netlink_packet_core::{Emitable, Nla, NlaBuffer, Parseable};

use crate::{
    link::{
        InfoData, InfoIpoib, InfoKind, IpoibMode, LinkAttribute, LinkFlags,
        LinkHeader, LinkInfo, LinkLayerType, LinkMessage,
    },
    AddressFamily,
};

// nlmon capture of commmand:
//  ip link add veth1 naem veth1.8001  type ipoib pkey 0x8001 mode connected
//
// Fixed the length of IFLA_INFO_KIND which is caused by iproute bug.
//
// This is not running against real InfiniBand NIC, so might be incorrect.
// Gris will update this once he got a server with real NIC.
#[test]
fn test_create_ipoib_with_pkey_and_mode() {
    let raw: Vec<u8> = vec![
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x03, 0x00, 0x76, 0x65, 0x74, 0x68,
        0x31, 0x2e, 0x38, 0x30, 0x30, 0x31, 0x00, 0x00, 0x24, 0x00, 0x12, 0x00,
        0x0a, 0x00, 0x01, 0x00, 0x69, 0x70, 0x6f, 0x69, 0x62, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x02, 0x00, 0x06, 0x00, 0x01, 0x00, 0x01, 0x80, 0x00, 0x00,
        0x06, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];

    let expected = LinkMessage {
        header: LinkHeader {
            interface_family: AddressFamily::Unspec,
            index: 0,
            link_layer_type: LinkLayerType::Netrom,
            flags: LinkFlags::empty(),
            change_mask: LinkFlags::empty(),
        },
        attributes: vec![
            LinkAttribute::IfName("veth1.8001".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::Ipoib),
                LinkInfo::Data(InfoData::Ipoib(vec![
                    InfoIpoib::Pkey(0x8001),
                    InfoIpoib::Mode(IpoibMode::Connected),
                ])),
            ]),
        ],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

// The test kernel has no InfiniBand/IPOIB support, so this attribute is
// tested with synthetic IFLA_INFO_DATA(ipoib) data.
#[test]
fn test_parsing_ipoib_umcast_bool() {
    let raw_true = vec![
        0x06, 0x00, // length 6
        0x03, 0x00, // type 3 = IFLA_IPOIB_UMCAST
        0x01, 0x00, 0x00, 0x00, // u16 = 1 (native endian)
    ];
    let nla = NlaBuffer::new(&raw_true).unwrap();
    let parsed = InfoIpoib::parse(&nla).unwrap();
    assert_eq!(parsed, InfoIpoib::UmCast(true));
    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw_true);

    let mut raw_false = raw_true.clone();
    raw_false[4] = 0;
    let nla = NlaBuffer::new(&raw_false).unwrap();
    let parsed = InfoIpoib::parse(&nla).unwrap();
    assert_eq!(parsed, InfoIpoib::UmCast(false));
    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw_false);

    // Any non-zero u16 behaves as true, matching the kernel bool assignment.
    let raw_nonzero = [0x06, 0x00, 0x03, 0x00, 0x34, 0x12, 0x00, 0x00];
    let nla = NlaBuffer::new(&raw_nonzero).unwrap();
    assert_eq!(InfoIpoib::parse(&nla).unwrap(), InfoIpoib::UmCast(true));

    // A short payload must error instead of panicking.
    let raw_short = [0x05, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00];
    assert!(InfoIpoib::parse(&NlaBuffer::new(&raw_short).unwrap()).is_err());
}
