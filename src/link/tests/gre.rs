// SPDX-License-Identifier: MIT
use std::net::{Ipv4Addr, Ipv6Addr};

use netlink_packet_core::{DefaultNla, Emitable, Nla, NlaBuffer, Parseable};

use crate::{
    link::{
        ErSpanDir, ErSpanVersion, GreIoFlags, InfoData, InfoGre, InfoGre6,
        InfoKind, LinkAttribute, LinkFlags, LinkHeader, LinkInfo,
        LinkLayerType, LinkMessage, TunnelEncapFlags, TunnelEncapType,
    },
    AddressFamily,
};

#[test]
fn test_create_gre6_external() {
    // This is nlmon capture for `ip link add name foo type ip6gre external`
    // on Linux kernel 6.15.9 with iproute2 version 6.16.0
    let raw: Vec<u8> = vec![
        0x00, // interface family AF_UNSPEC
        0x00, // reserved
        0x00, 0x00, // link layer type 0
        0x00, 0x00, 0x00, 0x00, // iface index 0
        0x00, 0x00, 0x00, 0x00, // device flags 0
        0x00, 0x00, 0x00, 0x00, // change flags 0
        0x08, 0x00, // length 8
        0x03, 0x00, // device name
        0x66, 0x6f, 0x6f, 0x00, // foo\0
        0x18, 0x00, // length 24
        0x12, 0x00, // IFLA_LINKINFO 18
        0x0b, 0x00, // length 12
        0x01, 0x00, // IFLA_INFO_KIND 1
        0x69, 0x70, 0x36, 0x67, 0x72, 0x65, 0x00, // ip6gre\0
        // NOTE: padding is included in the length (0x0b) by the Kernel
        //   response but iproute does not include the padding (0x0a).
        0x00, //padding
        0x08, 0x00, // length 8
        0x02, 0x00, // IFLA_INFO_DATA 2
        0x04, 0x00, // length 4
        0x12, 0x00, // IFLA_GRE_COLLECT_METADATA 18
    ];

    let expected = LinkMessage {
        attributes: vec![
            LinkAttribute::IfName("foo".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::GreTun6),
                LinkInfo::Data(InfoData::GreTun6(vec![
                    InfoGre6::CollectMetadata,
                ])),
            ]),
        ],
        ..Default::default()
    };
    assert_eq!(LinkMessage::parse(&raw).unwrap(), expected);
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_create_gre6tap_external() {
    // This is nlmon capture for `ip link add name foo type ip6gretap external`
    // on Linux kernel 6.15.9 with iproute2 version 6.16.0
    let raw: Vec<u8> = vec![
        0x00, // interface family AF_UNSPEC
        0x00, // reserved
        0x00, 0x00, // link layer type 0
        0x00, 0x00, 0x00, 0x00, // iface index 0
        0x00, 0x00, 0x00, 0x00, // device flags 0
        0x00, 0x00, 0x00, 0x00, // change flags 0
        0x08, 0x00, // length 8
        0x03, 0x00, // device name
        0x66, 0x6f, 0x6f, 0x00, // foo\0
        0x1c, 0x00, // length 28
        0x12, 0x00, // IFLA_LINKINFO 18
        0x0e, 0x00, // length 14
        0x01, 0x00, // IFLA_INFO_KIND 1
        0x69, 0x70, 0x36, // ip6
        0x67, 0x72, 0x65, 0x74, 0x61, 0x70, 0x00, // gretap\0
        0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x02, 0x00, // IFLA_INFO_DATA 2
        0x04, 0x00, // length 4
        0x12, 0x00, // IFLA_GRE_COLLECT_METADATA 18
    ];

    let expected = LinkMessage {
        attributes: vec![
            LinkAttribute::IfName("foo".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::GreTap6),
                LinkInfo::Data(InfoData::GreTap6(vec![
                    InfoGre6::CollectMetadata,
                ])),
            ]),
        ],
        ..Default::default()
    };
    assert_eq!(LinkMessage::parse(&raw).unwrap(), expected);
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// IFLA_GRE_FLOWINFO from the Linux 7.3.8 RTM_NEWLINK reply captured with
// nlmon after `ip link add gr0 type ip6gre local 2001:db8::1 remote
// 2001:db8::2 tclass 0xa5 flowlabel 0x12345`.
#[test]
fn test_gre6_flow_info() {
    let raw = [0x08, 0x00, 0x0c, 0x00, 0x0a, 0x51, 0x23, 0x45];
    let expected = InfoGre6::FlowInfo((0xa5 << 20) | 0x12345);

    assert_eq!(
        expected,
        InfoGre6::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// Adjacent attributes from an nlmon RTM_NEWLINK request for ip6gre.
// Linux 7.3.8 returned FLOWINFO (traffic class 0x5a) but not TOS.
#[test]
fn test_gre6_preserves_ignored_tos() {
    let raw = [
        0x05, 0x00, 0x09, 0x00, 0xa5, 0x00, 0x00, 0x00, // TOS
        0x08, 0x00, 0x0c, 0x00, 0x05, 0xa1, 0x23, 0x45, // FLOWINFO
    ];
    let expected = vec![
        InfoGre6::Other(DefaultNla::new(9, vec![0xa5])),
        InfoGre6::FlowInfo((0x5a << 20) | 0x12345),
    ];

    assert_eq!(expected, Vec::<InfoGre6>::parse(&raw[..]).unwrap());
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_create_gre6() {
    // This is nlmon capture was created on Linux kernel 6.15.9 with iproute
    // version 6.16.0:
    // ```sh
    // ip link add name foo type ip6gre \
    //   ikey 42 okey 42 \
    //   local fc00::1 remote fc00::2 \
    //   ttl 64 encaplimit 2 flowlabel 42 \
    //   fwmark 0x1234 \
    //   encap-sport 4242 encap-dport 4242
    // ```
    let raw: Vec<u8> = vec![
        0x00, // interface family AF_UNSPEC
        0x00, // reserved
        0x00, 0x00, // link layer type 0
        0x00, 0x00, 0x00, 0x00, // iface index 0
        0x00, 0x00, 0x00, 0x00, // device flags 0
        0x00, 0x00, 0x00, 0x00, // change flags 0
        0x08, 0x00, // length 8
        0x03, 0x00, // device name
        0x66, 0x6f, 0x6f, 0x00, // foo\0
        0xac, 0x00, // length 172
        0x12, 0x00, // IFLA_LINKINFO 18
        0x0b, 0x00, // length 12
        0x01, 0x00, // IFLA_INFO_KIND 1
        0x69, 0x70, 0x36, 0x67, 0x72, 0x65, 0x00, // ip6gre\0
        // NOTE: padding is included in the length (0x0b) by the Kernel
        // response   but iproute does not include the padding (0x0a).
        0x00, // padding
        0x9c, 0x00, // length 156
        0x02, 0x00, // IFLA_INFO_DATA 2
        0x08, 0x00, // length 8
        0x04, 0x00, // IFLA_GRE_IKEY 4
        0x00, 0x00, 0x00, 0x2a, // 42
        0x08, 0x00, // length 8
        0x05, 0x00, // IFLA_GRE_OKEY 5
        0x00, 0x00, 0x00, 0x2a, // 42
        0x06, 0x00, // length 6
        0x02, 0x00, // IFLA_GRE_IFLAGS 2
        0x20, 0x00, // GRE_KEY
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x03, 0x00, // IFLA_GRE_OFLAGS 3
        0x20, 0x00, // GRE_KEY
        0x00, 0x00, // padding
        0x14, 0x00, // length 20
        0x06, 0x00, // IFLA_LOCAL 6
        0xfc, 0x00, 0x00, 0x00, // fc00::1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x14, 0x00, // length 20
        0x07, 0x00, // IFLA_REMOTE 7
        0xfc, 0x00, 0x00, 0x00, // fc00::2
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x05, 0x00, // length 5
        0x08, 0x00, // IFLA_TTL 8
        0x40, // 64
        0x00, 0x00, 0x00, // padding
        0x05, 0x00, // length 5
        0x0b, 0x00, // IFLA_GRE_ENCAP_LIMIT 11
        0x02, // 2
        0x00, 0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x0c, 0x00, // IFLA_GRE_FLOWINFO 12
        0x00, 0x00, 0x00, 0x42, // 0x00042
        0x08, 0x00, // length 8
        0x0d, 0x00, // IFLA_GRE_FLAGS 13
        0x00, 0x00, 0x00, 0x00, // 0
        0x08, 0x00, // length 8
        0x14, 0x00, // IFLA_GRE_FWMARK 20
        0x34, 0x12, 0x00, 0x00, // 0x1234
        0x05, 0x00, // length 5
        0x16, 0x00, // IFLA_GRE_ERSPAN_VER 22
        0x01, // 1
        0x00, 0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x0e, 0x00, // IFLA_GRE_ENCAP_TYPE 14
        0x00, 0x00, // UNSPEC
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x0f, 0x00, // IFLA_GRE_ENCAP_FLAGS 15
        0x02, 0x00, //
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x10, 0x00, // IFLA_GRE_ENCAP_SPORT 16
        0x10, 0x92, // 4242
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x11, 0x00, // IFLA_GRE_ENCAP_DPORT 17
        0x10, 0x92, // 4242
        0x00, 0x00, // padding
    ];

    let expected = LinkMessage {
        attributes: vec![
            LinkAttribute::IfName("foo".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::GreTun6),
                LinkInfo::Data(InfoData::GreTun6(vec![
                    InfoGre6::IKey(42),
                    InfoGre6::OKey(42),
                    InfoGre6::IFlags(GreIoFlags::Key),
                    InfoGre6::OFlags(GreIoFlags::Key),
                    InfoGre6::Local(Ipv6Addr::new(
                        0xfc00, 0, 0, 0, 0, 0, 0, 0x01,
                    )),
                    InfoGre6::Remote(Ipv6Addr::new(
                        0xfc00, 0, 0, 0, 0, 0, 0, 0x02,
                    )),
                    InfoGre6::Ttl(64),
                    InfoGre6::EncapLimit(2),
                    InfoGre6::FlowInfo(0x42),
                    InfoGre6::Other(DefaultNla::new(13, vec![0; 4])),
                    InfoGre6::FwMark(0x1234),
                    InfoGre6::ErSpanVer(ErSpanVersion::V1),
                    InfoGre6::EncapType(TunnelEncapType::default()),
                    // enabled by default for IPv6
                    InfoGre6::EncapFlags(TunnelEncapFlags::Csum6),
                    InfoGre6::SourcePort(4242),
                    InfoGre6::DestinationPort(4242),
                ])),
            ]),
        ],
        ..Default::default()
    };
    assert_eq!(LinkMessage::parse(&raw).unwrap(), expected);
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_create_gre6_with_link() {
    // This is nlmon capture for `ip link add name foo type ip6gre \
    //   local fc00::1 remote fc00::2 dev lo` on Linux kernel 7.1.8-arch1-3
    // with iproute2 version 7.1.0.
    let raw: Vec<u8> = vec![
        0x00, // interface family AF_UNSPEC
        0x00, // reserved
        0x00, 0x00, // link layer type 0
        0x00, 0x00, 0x00, 0x00, // iface index 0
        0x00, 0x00, 0x00, 0x00, // device flags 0
        0x00, 0x00, 0x00, 0x00, // change flags 0
        0x08, 0x00, // length 8
        0x03, 0x00, // device name
        0x66, 0x6f, 0x6f, 0x00, // foo\0
        0xb4, 0x00, // length 180
        0x12, 0x00, // IFLA_LINKINFO 18
        0x0b, 0x00, // length 11
        0x01, 0x00, // IFLA_INFO_KIND 1
        0x69, 0x70, 0x36, 0x67, 0x72, 0x65, 0x00, // ip6gre\0
        0x00, // padding
        0xa4, 0x00, // length 164
        0x02, 0x00, // IFLA_INFO_DATA 2
        0x08, 0x00, // length 8
        0x04, 0x00, // IFLA_GRE_IKEY 4
        0x00, 0x00, 0x00, 0x00, // 0
        0x08, 0x00, // length 8
        0x05, 0x00, // IFLA_GRE_OKEY 5
        0x00, 0x00, 0x00, 0x00, // 0
        0x06, 0x00, // length 6
        0x02, 0x00, // IFLA_GRE_IFLAGS 2
        0x00, 0x00, // 0
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x03, 0x00, // IFLA_GRE_OFLAGS 3
        0x00, 0x00, // 0
        0x00, 0x00, // padding
        0x14, 0x00, // length 20
        0x06, 0x00, // IFLA_GRE_LOCAL 6
        0xfc, 0x00, 0x00, 0x00, // fc00::1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x14, 0x00, // length 20
        0x07, 0x00, // IFLA_GRE_REMOTE 7
        0xfc, 0x00, 0x00, 0x00, // fc00::2
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x08, 0x00, // length 8
        0x01, 0x00, // IFLA_GRE_LINK 1
        0x01, 0x00, 0x00, 0x00, // ifindex of lo
        0x05, 0x00, // length 5
        0x08, 0x00, // IFLA_GRE_TTL 8
        0x40, // 64
        0x00, 0x00, 0x00, // padding
        0x05, 0x00, // length 5
        0x0b, 0x00, // IFLA_GRE_ENCAP_LIMIT 11
        0x04, // 4
        0x00, 0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x0c, 0x00, // IFLA_GRE_FLOWINFO 12
        0x00, 0x00, 0x00, 0x00, // 0
        0x08, 0x00, // length 8
        0x0d, 0x00, // IFLA_GRE_FLAGS 13
        0x00, 0x00, 0x00, 0x00, // 0
        0x08, 0x00, // length 8
        0x14, 0x00, // IFLA_GRE_FWMARK 20
        0x00, 0x00, 0x00, 0x00, // 0
        0x05, 0x00, // length 5
        0x16, 0x00, // IFLA_GRE_ERSPAN_VER 22
        0x01, // 1
        0x00, 0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x0e, 0x00, // IFLA_GRE_ENCAP_TYPE 14
        0x00, 0x00, // UNSPEC
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x0f, 0x00, // IFLA_GRE_ENCAP_FLAGS 15
        0x02, 0x00, // Checksum6 (enabled by default for IPv6)
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x10, 0x00, // IFLA_GRE_ENCAP_SPORT 16
        0x00, 0x00, // 0
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x11, 0x00, // IFLA_GRE_ENCAP_DPORT 17
        0x00, 0x00, // 0
        0x00, 0x00, // padding
    ];

    let expected = LinkMessage {
        attributes: vec![
            LinkAttribute::IfName("foo".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::GreTun6),
                LinkInfo::Data(InfoData::GreTun6(vec![
                    InfoGre6::IKey(0),
                    InfoGre6::OKey(0),
                    InfoGre6::IFlags(GreIoFlags::empty()),
                    InfoGre6::OFlags(GreIoFlags::empty()),
                    InfoGre6::Local(Ipv6Addr::new(
                        0xfc00, 0, 0, 0, 0, 0, 0, 0x01,
                    )),
                    InfoGre6::Remote(Ipv6Addr::new(
                        0xfc00, 0, 0, 0, 0, 0, 0, 0x02,
                    )),
                    InfoGre6::Link(1),
                    InfoGre6::Ttl(64),
                    InfoGre6::EncapLimit(4),
                    InfoGre6::FlowInfo(0),
                    InfoGre6::Other(DefaultNla::new(13, vec![0; 4])),
                    InfoGre6::FwMark(0),
                    InfoGre6::ErSpanVer(ErSpanVersion::V1),
                    InfoGre6::EncapType(TunnelEncapType::default()),
                    // enabled by default for IPv6
                    InfoGre6::EncapFlags(TunnelEncapFlags::Csum6),
                    InfoGre6::SourcePort(0),
                    InfoGre6::DestinationPort(0),
                ])),
            ]),
        ],
        ..Default::default()
    };
    assert_eq!(LinkMessage::parse(&raw).unwrap(), expected);
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_create_gre6tap() {
    // This is nlmon capture was created on Linux kernel 6.15.9 with iproute
    // version 6.16.0:
    // ```sh
    // ip link add name foo type ip6gretap \
    //   ikey 42 okey 42 \
    //   local fc00::1 remote fc00::2 \
    //   ttl 64 encaplimit 2 flowlabel 42 \
    //   encap-sport 4242 encap-dport 4242
    // ```
    let raw: Vec<u8> = vec![
        0x00, // interface family AF_UNSPEC
        0x00, // reserved
        0x00, 0x00, // link layer type 0
        0x00, 0x00, 0x00, 0x00, // iface index 0
        0x00, 0x00, 0x00, 0x00, // device flags 0
        0x00, 0x00, 0x00, 0x00, // change flags 0
        0x08, 0x00, // length 8
        0x03, 0x00, // device name
        0x66, 0x6f, 0x6f, 0x00, // foo\0
        0xb0, 0x00, // length 176
        0x12, 0x00, // IFLA_LINKINFO 18
        0x0e, 0x00, // length 14
        0x01, 0x00, // IFLA_INFO_KIND 1
        0x69, 0x70, 0x36, // ip6
        0x67, 0x72, 0x65, 0x74, 0x61, 0x70, 0x00, // gretap\0
        0x00, 0x00, // padding
        0x9c, 0x00, // length 156
        0x02, 0x00, // IFLA_INFO_DATA 2
        0x08, 0x00, // length 8
        0x04, 0x00, // IFLA_GRE_IKEY 4
        0x00, 0x00, 0x00, 0x2a, // 42
        0x08, 0x00, // length 8
        0x05, 0x00, // IFLA_GRE_OKEY 5
        0x00, 0x00, 0x00, 0x2a, // 42
        0x06, 0x00, // length 6
        0x02, 0x00, // IFLA_GRE_IFLAGS 2
        0x20, 0x00, // GRE_KEY
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x03, 0x00, // IFLA_GRE_OFLAGS 3
        0x20, 0x00, // GRE_KEY
        0x00, 0x00, // padding
        0x14, 0x00, // length 20
        0x06, 0x00, // IFLA_LOCAL 6
        0xfc, 0x00, 0x00, 0x00, // fc00::1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x14, 0x00, // length 20
        0x07, 0x00, // IFLA_REMOTE 7
        0xfc, 0x00, 0x00, 0x00, // fc00::2
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x05, 0x00, // length 5
        0x08, 0x00, // IFLA_TTL 8
        0x40, // 64
        0x00, 0x00, 0x00, // padding
        0x05, 0x00, // length 5
        0x0b, 0x00, // IFLA_GRE_ENCAP_LIMIT 11
        0x02, // 2
        0x00, 0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x0c, 0x00, // IFLA_GRE_FLOWINFO 12
        0x00, 0x00, 0x00, 0x42, // 0x00042
        0x08, 0x00, // length 8
        0x0d, 0x00, // IFLA_GRE_FLAGS 13
        0x00, 0x00, 0x00, 0x00, // 0
        0x08, 0x00, // length 8
        0x14, 0x00, // IFLA_GRE_FWMARK 20
        0x00, 0x00, 0x00, 0x00, //
        0x05, 0x00, // length 5
        0x16, 0x00, // IFLA_GRE_ERSPAN_VER 22
        0x01, // 1
        0x00, 0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x0e, 0x00, // IFLA_GRE_ENCAP_TYPE 14
        0x00, 0x00, // UNSPEC
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x0f, 0x00, // IFLA_GRE_ENCAP_FLAGS 15
        0x02, 0x00, //
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x10, 0x00, // IFLA_GRE_ENCAP_SPORT 16
        0x10, 0x92, // 4242
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x11, 0x00, // IFLA_GRE_ENCAP_DPORT 17
        0x10, 0x92, // 4242
        0x00, 0x00, // padding
    ];

    let expected = LinkMessage {
        attributes: vec![
            LinkAttribute::IfName("foo".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::GreTap6),
                LinkInfo::Data(InfoData::GreTap6(vec![
                    InfoGre6::IKey(42),
                    InfoGre6::OKey(42),
                    InfoGre6::IFlags(GreIoFlags::Key),
                    InfoGre6::OFlags(GreIoFlags::Key),
                    InfoGre6::Local(Ipv6Addr::new(
                        0xfc00, 0, 0, 0, 0, 0, 0, 0x01,
                    )),
                    InfoGre6::Remote(Ipv6Addr::new(
                        0xfc00, 0, 0, 0, 0, 0, 0, 0x02,
                    )),
                    InfoGre6::Ttl(64),
                    InfoGre6::EncapLimit(2),
                    InfoGre6::FlowInfo(0x42),
                    InfoGre6::Other(DefaultNla::new(13, vec![0; 4])),
                    InfoGre6::FwMark(0),
                    InfoGre6::ErSpanVer(ErSpanVersion::V1),
                    InfoGre6::EncapType(TunnelEncapType::default()),
                    // enabled by default for IPv6
                    InfoGre6::EncapFlags(TunnelEncapFlags::Csum6),
                    InfoGre6::SourcePort(4242),
                    InfoGre6::DestinationPort(4242),
                ])),
            ]),
        ],
        ..Default::default()
    };
    assert_eq!(LinkMessage::parse(&raw).unwrap(), expected);
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_create_gre_external() {
    // This is nlmon capture for `ip link add name foo type gre external`
    // on Linux kernel 6.15.9 with iproute2 version 6.16.0
    let raw: Vec<u8> = vec![
        0x00, // interface family AF_UNSPEC
        0x00, // reserved
        0x00, 0x00, // link layer type 0
        0x00, 0x00, 0x00, 0x00, // iface index 0
        0x00, 0x00, 0x00, 0x00, // device flags 0
        0x00, 0x00, 0x00, 0x00, // change flags 0
        0x08, 0x00, // length 8
        0x03, 0x00, // device name
        0x66, 0x6f, 0x6f, 0x00, // foo\0
        0x14, 0x00, // length 20
        0x12, 0x00, // IFLA_LINKINFO 18
        0x08, 0x00, // length 8
        0x01, 0x00, // IFLA_INFO_KIND 1
        0x67, 0x72, 0x65, 0x00, // gre\0
        0x08, 0x00, // length 8
        0x02, 0x00, // IFLA_INFO_DATA 2
        0x04, 0x00, // length 4
        0x12, 0x00, // IFLA_GRE_COLLECT_METADATA 18
    ];

    let expected = LinkMessage {
        attributes: vec![
            LinkAttribute::IfName("foo".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::GreTun),
                LinkInfo::Data(InfoData::GreTun(vec![
                    InfoGre::CollectMetadata,
                ])),
            ]),
        ],
        ..Default::default()
    };
    assert_eq!(LinkMessage::parse(&raw).unwrap(), expected);
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_create_gretap_external() {
    // This is nlmon capture for `ip link add name foo type gretap external`
    // on Linux kernel 6.15.9 with iproute2 version 6.16.0
    let raw: Vec<u8> = vec![
        0x00, // interface family AF_UNSPEC
        0x00, // reserved
        0x00, 0x00, // link layer type 0
        0x00, 0x00, 0x00, 0x00, // iface index 0
        0x00, 0x00, 0x00, 0x00, // device flags 0
        0x00, 0x00, 0x00, 0x00, // change flags 0
        0x08, 0x00, // length 8
        0x03, 0x00, // device name
        0x66, 0x6f, 0x6f, 0x00, // foo\0
        0x18, 0x00, // length 24
        0x12, 0x00, // IFLA_LINKINFO 18
        0x0b, 0x00, // length 10
        0x01, 0x00, // IFLA_INFO_KIND 1
        0x67, 0x72, 0x65, 0x74, 0x61, 0x70, 0x00, // gretap\0
        0x00, // padding
        0x08, 0x00, // length 8
        0x02, 0x00, // IFLA_INFO_DATA 2
        0x04, 0x00, // length 4
        0x12, 0x00, // IFLA_GRE_COLLECT_METADATA 18
    ];

    let expected = LinkMessage {
        attributes: vec![
            LinkAttribute::IfName("foo".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::GreTap),
                LinkInfo::Data(InfoData::GreTap(vec![
                    InfoGre::CollectMetadata,
                ])),
            ]),
        ],
        ..Default::default()
    };
    assert_eq!(LinkMessage::parse(&raw).unwrap(), expected);
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_create_gre() {
    // This is nlmon capture was created on Linux kernel 6.15.9 with iproute
    // version 6.16.0: ```sh
    // ip link add name foo type gre \
    //   ikey 42 okey 42 \
    //   local 192.0.2.1 remote 192.0.2.2 \
    //   ttl 64 encap-sport 4242 encap-dport 4242
    // ```
    let raw: Vec<u8> = vec![
        0x00, // interface family AF_UNSPEC
        0x00, // reserved
        0x00, 0x00, // link layer type 0
        0x00, 0x00, 0x00, 0x00, // iface index 0
        0x00, 0x00, 0x00, 0x00, // device flags 0
        0x00, 0x00, 0x00, 0x00, // change flags 0
        0x08, 0x00, // length 8
        0x03, 0x00, // device name
        0x66, 0x6f, 0x6f, 0x00, // foo\0
        0x80, 0x00, // length 128
        0x12, 0x00, // IFLA_LINKINFO 18
        0x08, 0x00, // length 8
        0x01, 0x00, // IFLA_INFO_KIND 1
        0x67, 0x72, 0x65, 0x00, // gre\0
        0x74, 0x00, // length 116
        0x02, 0x00, // IFLA_INFO_DATA 2
        0x08, 0x00, // length 8
        0x04, 0x00, // IFLA_GRE_IKEY 4
        0x00, 0x00, 0x00, 0x2a, // 42
        0x08, 0x00, // length 8
        0x05, 0x00, // IFLA_GRE_OKEY 5
        0x00, 0x00, 0x00, 0x2a, // 42
        0x06, 0x00, // length 6
        0x02, 0x00, // IFLA_GRE_IFLAGS 2
        0x20, 0x00, // GRE_KEY
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x03, 0x00, // IFLA_GRE_OFLAGS 3
        0x20, 0x00, // GRE_KEY
        0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x06, 0x00, // IFLA_LOCAL 6
        0xc0, 0x00, 0x02, 0x01, // 192.0.2.1
        0x08, 0x00, // length 8
        0x07, 0x00, // IFLA_REMOTE 7
        0xc0, 0x00, 0x02, 0x01, // 192.0.2.2
        0x05, 0x00, // length 5
        0x0a, 0x00, // IFLA_GRE_PMTUDISC 10
        0x01, //
        0x00, 0x00, 0x00, // padding
        0x05, 0x00, // length 5
        0x09, 0x00, // IFLA_GRE_TOS 9
        0x00, // 0
        0x00, 0x00, 0x00, // padding
        0x05, 0x00, // length 5
        0x08, 0x00, // IFLA_TTL 8
        0x40, // 64
        0x00, 0x00, 0x00, // padding
        0x08, 0x00, // length 8,
        0x14, 0x00, // IFLA_GRE_FWMARK 20
        0x00, 0x00, 0x00, 0x00, //
        0x06, 0x00, // length 6
        0x0e, 0x00, // IFLA_GRE_ENCAP_TYPE 14
        0x00, 0x00, // UNSPEC
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x0f, 0x00, // IFLA_GRE_ENCAP_FLAGS 15
        0x00, 0x00, //
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x10, 0x00, // IFLA_GRE_ENCAP_SPORT 16
        0x10, 0x92, // 4242
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x11, 0x00, // IFLA_GRE_ENCAP_DPORT 17
        0x10, 0x92, // 4242
        0x00, 0x00, // padding
    ];

    let expected = LinkMessage {
        attributes: vec![
            LinkAttribute::IfName("foo".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::GreTun),
                LinkInfo::Data(InfoData::GreTun(vec![
                    InfoGre::IKey(42),
                    InfoGre::OKey(42),
                    InfoGre::IFlags(GreIoFlags::Key),
                    InfoGre::OFlags(GreIoFlags::Key),
                    InfoGre::Local(Ipv4Addr::new(192, 0, 2, 1)),
                    InfoGre::Remote(Ipv4Addr::new(192, 0, 2, 1)),
                    InfoGre::PathMtuDiscovery(true), // enabled by default
                    InfoGre::Tos(0),
                    InfoGre::Ttl(64),
                    InfoGre::FwMark(0),
                    InfoGre::EncapType(TunnelEncapType::default()),
                    InfoGre::EncapFlags(TunnelEncapFlags::default()),
                    InfoGre::SourcePort(4242),
                    InfoGre::DestinationPort(4242),
                ])),
            ]),
        ],
        ..Default::default()
    };
    assert_eq!(LinkMessage::parse(&raw).unwrap(), expected);
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_create_gre_with_link() {
    // This is nlmon capture for `ip link add name bar type gre \
    //   local 192.0.2.1 remote 192.0.2.2 dev lo` on Linux kernel
    // 7.1.8-arch1-3 with iproute2 version 7.1.0.
    let raw: Vec<u8> = vec![
        0x00, // interface family AF_UNSPEC
        0x00, // reserved
        0x00, 0x00, // link layer type 0
        0x00, 0x00, 0x00, 0x00, // iface index 0
        0x00, 0x00, 0x00, 0x00, // device flags 0
        0x00, 0x00, 0x00, 0x00, // change flags 0
        0x08, 0x00, // length 8
        0x03, 0x00, // device name
        0x62, 0x61, 0x72, 0x00, // bar\0
        0x88, 0x00, // length 136
        0x12, 0x00, // IFLA_LINKINFO 18
        0x08, 0x00, // length 8
        0x01, 0x00, // IFLA_INFO_KIND 1
        0x67, 0x72, 0x65, 0x00, // gre\0
        0x7c, 0x00, // length 124
        0x02, 0x00, // IFLA_INFO_DATA 2
        0x08, 0x00, // length 8
        0x04, 0x00, // IFLA_GRE_IKEY 4
        0x00, 0x00, 0x00, 0x00, // 0
        0x08, 0x00, // length 8
        0x05, 0x00, // IFLA_GRE_OKEY 5
        0x00, 0x00, 0x00, 0x00, // 0
        0x06, 0x00, // length 6
        0x02, 0x00, // IFLA_GRE_IFLAGS 2
        0x00, 0x00, // 0
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x03, 0x00, // IFLA_GRE_OFLAGS 3
        0x00, 0x00, // 0
        0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x06, 0x00, // IFLA_GRE_LOCAL 6
        0xc0, 0x00, 0x02, 0x01, // 192.0.2.1
        0x08, 0x00, // length 8
        0x07, 0x00, // IFLA_GRE_REMOTE 7
        0xc0, 0x00, 0x02, 0x02, // 192.0.2.2
        0x05, 0x00, // length 5
        0x0a, 0x00, // IFLA_GRE_PMTUDISC 10
        0x01, // 1
        0x00, 0x00, 0x00, // padding
        0x05, 0x00, // length 5
        0x09, 0x00, // IFLA_GRE_TOS 9
        0x00, // 0
        0x00, 0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x01, 0x00, // IFLA_GRE_LINK 1
        0x01, 0x00, 0x00, 0x00, // ifindex of lo
        0x05, 0x00, // length 5
        0x08, 0x00, // IFLA_GRE_TTL 8
        0x00, // 0
        0x00, 0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x14, 0x00, // IFLA_GRE_FWMARK 20
        0x00, 0x00, 0x00, 0x00, // 0
        0x06, 0x00, // length 6
        0x0e, 0x00, // IFLA_GRE_ENCAP_TYPE 14
        0x00, 0x00, // UNSPEC
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x0f, 0x00, // IFLA_GRE_ENCAP_FLAGS 15
        0x00, 0x00, // 0
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x10, 0x00, // IFLA_GRE_ENCAP_SPORT 16
        0x00, 0x00, // 0
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x11, 0x00, // IFLA_GRE_ENCAP_DPORT 17
        0x00, 0x00, // 0
        0x00, 0x00, // padding
    ];

    let expected = LinkMessage {
        attributes: vec![
            LinkAttribute::IfName("bar".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::GreTun),
                LinkInfo::Data(InfoData::GreTun(vec![
                    InfoGre::IKey(0),
                    InfoGre::OKey(0),
                    InfoGre::IFlags(GreIoFlags::empty()),
                    InfoGre::OFlags(GreIoFlags::empty()),
                    InfoGre::Local(Ipv4Addr::new(192, 0, 2, 1)),
                    InfoGre::Remote(Ipv4Addr::new(192, 0, 2, 2)),
                    InfoGre::PathMtuDiscovery(true),
                    InfoGre::Tos(0),
                    InfoGre::Link(1),
                    InfoGre::Ttl(0),
                    InfoGre::FwMark(0),
                    InfoGre::EncapType(TunnelEncapType::default()),
                    InfoGre::EncapFlags(TunnelEncapFlags::empty()),
                    InfoGre::SourcePort(0),
                    InfoGre::DestinationPort(0),
                ])),
            ]),
        ],
        ..Default::default()
    };
    assert_eq!(LinkMessage::parse(&raw).unwrap(), expected);
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_create_gretap() {
    // This is nlmon capture was created on Linux kernel 6.15.9 with iproute
    // version 6.16.0: ```sh
    // ip link add name foo type gretap \
    //   ikey 42 okey 42 \
    //   local 192.0.2.1 remote 192.0.2.2 \
    //   ttl 64 encap-sport 4242 encap-dport 4242
    // ```
    let raw: Vec<u8> = vec![
        0x00, // interface family AF_UNSPEC
        0x00, // reserved
        0x00, 0x00, // link layer type 0
        0x00, 0x00, 0x00, 0x00, // iface index 0
        0x00, 0x00, 0x00, 0x00, // device flags 0
        0x00, 0x00, 0x00, 0x00, // change flags 0
        0x08, 0x00, // length 8
        0x03, 0x00, // device name
        0x66, 0x6f, 0x6f, 0x00, // foo\0
        0x84, 0x00, // length 132
        0x12, 0x00, // IFLA_LINKINFO 18
        0x0b, 0x00, // length 11
        0x01, 0x00, // IFLA_INFO_KIND 1
        0x67, 0x72, 0x65, 0x74, 0x61, 0x70, 0x00, // gretap\0
        0x00, // padding
        0x74, 0x00, // length 116
        0x02, 0x00, // IFLA_INFO_DATA 2
        0x08, 0x00, // length 8
        0x04, 0x00, // IFLA_GRE_IKEY 4
        0x00, 0x00, 0x00, 0x2a, // 42
        0x08, 0x00, // length 8
        0x05, 0x00, // IFLA_GRE_OKEY 5
        0x00, 0x00, 0x00, 0x2a, // 42
        0x06, 0x00, // length 6
        0x02, 0x00, // IFLA_GRE_IFLAGS 2
        0x20, 0x00, // GRE_KEY
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x03, 0x00, // IFLA_GRE_OFLAGS 3
        0x20, 0x00, // GRE_KEY
        0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x06, 0x00, // IFLA_LOCAL 6
        0xc0, 0x00, 0x02, 0x01, // 192.0.2.1
        0x08, 0x00, // length 8
        0x07, 0x00, // IFLA_REMOTE 7
        0xc0, 0x00, 0x02, 0x01, // 192.0.2.2
        0x05, 0x00, // length 5
        0x0a, 0x00, // IFLA_GRE_PMTUDISC 10
        0x01, //
        0x00, 0x00, 0x00, // padding
        0x05, 0x00, // length 5
        0x09, 0x00, // IFLA_GRE_TOS 9
        0x00, // 0
        0x00, 0x00, 0x00, // padding
        0x05, 0x00, // length 5
        0x08, 0x00, // IFLA_TTL 8
        0x40, // 64
        0x00, 0x00, 0x00, // padding
        0x08, 0x00, // length 8,
        0x14, 0x00, // IFLA_GRE_FWMARK 20
        0x00, 0x00, 0x00, 0x00, //
        0x06, 0x00, // length 6
        0x0e, 0x00, // IFLA_GRE_ENCAP_TYPE 14
        0x00, 0x00, // UNSPEC
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x0f, 0x00, // IFLA_GRE_ENCAP_FLAGS 15
        0x00, 0x00, //
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x10, 0x00, // IFLA_GRE_ENCAP_SPORT 16
        0x10, 0x92, // 4242
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x11, 0x00, // IFLA_GRE_ENCAP_DPORT 17
        0x10, 0x92, // 4242
        0x00, 0x00, // padding
    ];

    let expected = LinkMessage {
        attributes: vec![
            LinkAttribute::IfName("foo".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::GreTap),
                LinkInfo::Data(InfoData::GreTap(vec![
                    InfoGre::IKey(42),
                    InfoGre::OKey(42),
                    InfoGre::IFlags(GreIoFlags::Key),
                    InfoGre::OFlags(GreIoFlags::Key),
                    InfoGre::Local(Ipv4Addr::new(192, 0, 2, 1)),
                    InfoGre::Remote(Ipv4Addr::new(192, 0, 2, 1)),
                    InfoGre::PathMtuDiscovery(true), // enabled by default
                    InfoGre::Tos(0),
                    InfoGre::Ttl(64),
                    InfoGre::FwMark(0),
                    InfoGre::EncapType(TunnelEncapType::default()),
                    InfoGre::EncapFlags(TunnelEncapFlags::default()),
                    InfoGre::SourcePort(4242),
                    InfoGre::DestinationPort(4242),
                ])),
            ]),
        ],
        ..Default::default()
    };
    assert_eq!(LinkMessage::parse(&raw).unwrap(), expected);
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_create_erspan_v1() {
    // This is nlmon capture for `ip link add name foo type erspan \
    //     local 192.168.1.1 remote 192.168.1.2 key 123 seq \
    //     erspan_ver 1 erspan 123`
    // on Linux kernel 7.1.6 with iproute2 version 7.1.0
    let raw: Vec<u8> = vec![
        0x00, // interface family AF_UNSPEC
        0x00, // reserved
        0x00, 0x00, // link layer type 0
        0x00, 0x00, 0x00, 0x00, // iface index 0
        0x00, 0x00, 0x00, 0x00, // device flags 0
        0x00, 0x00, 0x00, 0x00, // change flags 0
        0x08, 0x00, // length 8
        0x03, 0x00, // device name
        0x66, 0x6f, 0x6f, 0x00, // foo\0
        0x94, 0x00, // length 148
        0x12, 0x00, // IFLA_LINKINFO 18
        0x0b, 0x00, // length 12
        0x01, 0x00, // IFLA_INFO_KIND 1
        0x65, 0x72, 0x73, 0x70, 0x61, 0x6e, 0x00,
        0x00, // erspan\0 + padding
        0x84, 0x00, // length 132
        0x02, 0x00, // IFLA_INFO_DATA 2
        0x08, 0x00, // length 8
        0x04, 0x00, // IFLA_GRE_IKEY 4
        0x00, 0x00, 0x00, 0x7b, // 123
        0x08, 0x00, // length 8
        0x05, 0x00, // IFLA_GRE_OKEY 5
        0x00, 0x00, 0x00, 0x7b, // 123
        0x06, 0x00, // length 6
        0x02, 0x00, // IFLA_GRE_IFLAGS 2
        0x30, 0x00, // GRE_KEY | GRE_SEQ
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x03, 0x00, // IFLA_GRE_OFLAGS 3
        0x30, 0x00, // GRE_KEY | GRE_SEQ
        0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x06, 0x00, // IFLA_GRE_LOCAL 6
        0xc0, 0xa8, 0x01, 0x01, // 192.168.1.1
        0x08, 0x00, // length 8
        0x07, 0x00, // IFLA_GRE_REMOTE 7
        0xc0, 0xa8, 0x01, 0x02, // 192.168.1.2
        0x05, 0x00, // length 5
        0x0a, 0x00, // IFLA_GRE_PMTUDISC 10
        0x01, // 1
        0x00, 0x00, 0x00, // padding
        0x05, 0x00, // length 5
        0x09, 0x00, // IFLA_GRE_TOS 9
        0x00, // 0
        0x00, 0x00, 0x00, // padding
        0x05, 0x00, // length 5
        0x08, 0x00, // IFLA_GRE_TTL 8
        0x00, // 0
        0x00, 0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x14, 0x00, // IFLA_GRE_FWMARK 20
        0x00, 0x00, 0x00, 0x00, // 0
        0x05, 0x00, // length 5
        0x16, 0x00, // IFLA_GRE_ERSPAN_VER 22
        0x01, // 1
        0x00, 0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x15, 0x00, // IFLA_GRE_ERSPAN_INDEX 21
        0x7b, 0x00, 0x00, 0x00, // 123
        0x06, 0x00, // length 6
        0x0e, 0x00, // IFLA_GRE_ENCAP_TYPE 14
        0x00, 0x00, // UNSPEC
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x0f, 0x00, // IFLA_GRE_ENCAP_FLAGS 15
        0x00, 0x00, // 0
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x10, 0x00, // IFLA_GRE_ENCAP_SPORT 16
        0x00, 0x00, // 0
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x11, 0x00, // IFLA_GRE_ENCAP_DPORT 17
        0x00, 0x00, // 0
        0x00, 0x00, // padding
    ];

    let expected = LinkMessage {
        attributes: vec![
            LinkAttribute::IfName("foo".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::ErSpan),
                LinkInfo::Data(InfoData::ErSpan(vec![
                    InfoGre::IKey(123),
                    InfoGre::OKey(123),
                    InfoGre::IFlags(GreIoFlags::Key | GreIoFlags::Seq),
                    InfoGre::OFlags(GreIoFlags::Key | GreIoFlags::Seq),
                    InfoGre::Local(Ipv4Addr::new(192, 168, 1, 1)),
                    InfoGre::Remote(Ipv4Addr::new(192, 168, 1, 2)),
                    InfoGre::PathMtuDiscovery(true),
                    InfoGre::Tos(0),
                    InfoGre::Ttl(0),
                    InfoGre::FwMark(0),
                    InfoGre::ErSpanVer(ErSpanVersion::V1),
                    InfoGre::ErSpanIndex(123),
                    InfoGre::EncapType(TunnelEncapType::default()),
                    InfoGre::EncapFlags(TunnelEncapFlags::default()),
                    InfoGre::SourcePort(0),
                    InfoGre::DestinationPort(0),
                ])),
            ]),
        ],
        ..Default::default()
    };
    assert_eq!(LinkMessage::parse(&raw).unwrap(), expected);
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_create_erspan_v2() {
    // This is nlmon capture for `ip link add name foo type erspan \
    //     local 192.168.2.1 remote 192.168.2.2 key 456 seq \
    //     erspan_ver 2 erspan_dir egress erspan_hwid 17`
    // on Linux kernel 7.1.6 with iproute2 version 7.1.0
    let raw: Vec<u8> = vec![
        0x00, // interface family AF_UNSPEC
        0x00, // reserved
        0x00, 0x00, // link layer type 0
        0x00, 0x00, 0x00, 0x00, // iface index 0
        0x00, 0x00, 0x00, 0x00, // device flags 0
        0x00, 0x00, 0x00, 0x00, // change flags 0
        0x08, 0x00, // length 8
        0x03, 0x00, // device name
        0x66, 0x6f, 0x6f, 0x00, // foo\0
        0x9c, 0x00, // length 156
        0x12, 0x00, // IFLA_LINKINFO 18
        0x0b, 0x00, // length 12
        0x01, 0x00, // IFLA_INFO_KIND 1
        0x65, 0x72, 0x73, 0x70, 0x61, 0x6e, 0x00,
        0x00, // erspan\0 + padding
        0x8c, 0x00, // length 140
        0x02, 0x00, // IFLA_INFO_DATA 2
        0x08, 0x00, // length 8
        0x04, 0x00, // IFLA_GRE_IKEY 4
        0x00, 0x00, 0x01, 0xc8, // 456
        0x08, 0x00, // length 8
        0x05, 0x00, // IFLA_GRE_OKEY 5
        0x00, 0x00, 0x01, 0xc8, // 456
        0x06, 0x00, // length 6
        0x02, 0x00, // IFLA_GRE_IFLAGS 2
        0x30, 0x00, // GRE_KEY | GRE_SEQ
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x03, 0x00, // IFLA_GRE_OFLAGS 3
        0x30, 0x00, // GRE_KEY | GRE_SEQ
        0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x06, 0x00, // IFLA_GRE_LOCAL 6
        0xc0, 0xa8, 0x02, 0x01, // 192.168.2.1
        0x08, 0x00, // length 8
        0x07, 0x00, // IFLA_GRE_REMOTE 7
        0xc0, 0xa8, 0x02, 0x02, // 192.168.2.2
        0x05, 0x00, // length 5
        0x0a, 0x00, // IFLA_GRE_PMTUDISC 10
        0x01, // 1
        0x00, 0x00, 0x00, // padding
        0x05, 0x00, // length 5
        0x09, 0x00, // IFLA_GRE_TOS 9
        0x00, // 0
        0x00, 0x00, 0x00, // padding
        0x05, 0x00, // length 5
        0x08, 0x00, // IFLA_GRE_TTL 8
        0x00, // 0
        0x00, 0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x14, 0x00, // IFLA_GRE_FWMARK 20
        0x00, 0x00, 0x00, 0x00, // 0
        0x05, 0x00, // length 5
        0x16, 0x00, // IFLA_GRE_ERSPAN_VER 22
        0x02, // 2
        0x00, 0x00, 0x00, // padding
        0x05, 0x00, // length 5
        0x17, 0x00, // IFLA_GRE_ERSPAN_DIR 23
        0x01, // egress
        0x00, 0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x18, 0x00, // IFLA_GRE_ERSPAN_HWID 24
        0x11, 0x00, // 17
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x0e, 0x00, // IFLA_GRE_ENCAP_TYPE 14
        0x00, 0x00, // UNSPEC
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x0f, 0x00, // IFLA_GRE_ENCAP_FLAGS 15
        0x00, 0x00, // 0
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x10, 0x00, // IFLA_GRE_ENCAP_SPORT 16
        0x00, 0x00, // 0
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x11, 0x00, // IFLA_GRE_ENCAP_DPORT 17
        0x00, 0x00, // 0
        0x00, 0x00, // padding
    ];

    let expected = LinkMessage {
        attributes: vec![
            LinkAttribute::IfName("foo".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::ErSpan),
                LinkInfo::Data(InfoData::ErSpan(vec![
                    InfoGre::IKey(456),
                    InfoGre::OKey(456),
                    InfoGre::IFlags(GreIoFlags::Key | GreIoFlags::Seq),
                    InfoGre::OFlags(GreIoFlags::Key | GreIoFlags::Seq),
                    InfoGre::Local(Ipv4Addr::new(192, 168, 2, 1)),
                    InfoGre::Remote(Ipv4Addr::new(192, 168, 2, 2)),
                    InfoGre::PathMtuDiscovery(true),
                    InfoGre::Tos(0),
                    InfoGre::Ttl(0),
                    InfoGre::FwMark(0),
                    InfoGre::ErSpanVer(ErSpanVersion::V2),
                    InfoGre::ErSpanDir(ErSpanDir::Egress),
                    InfoGre::ErSpanHwId(17),
                    InfoGre::EncapType(TunnelEncapType::default()),
                    InfoGre::EncapFlags(TunnelEncapFlags::default()),
                    InfoGre::SourcePort(0),
                    InfoGre::DestinationPort(0),
                ])),
            ]),
        ],
        ..Default::default()
    };
    assert_eq!(LinkMessage::parse(&raw).unwrap(), expected);
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_create_ip6erspan_v1() {
    // This is nlmon capture for `ip link add name foo type ip6erspan \
    //     local fc00::1 remote fc00::2 key 123 seq \
    //     erspan_ver 1 erspan 123`
    // on Linux kernel 7.1.6 with iproute2 version 7.1.0
    let raw: Vec<u8> = vec![
        0x00, // interface family AF_UNSPEC
        0x00, // reserved
        0x00, 0x00, // link layer type 0
        0x00, 0x00, 0x00, 0x00, // iface index 0
        0x00, 0x00, 0x00, 0x00, // device flags 0
        0x00, 0x00, 0x00, 0x00, // change flags 0
        0x08, 0x00, // length 8
        0x03, 0x00, // device name
        0x66, 0x6f, 0x6f, 0x00, // foo\0
        0xb8, 0x00, // length 184
        0x12, 0x00, // IFLA_LINKINFO 18
        0x0e, 0x00, // length 14
        0x01, 0x00, // IFLA_INFO_KIND 1
        0x69, 0x70, 0x36, 0x65, 0x72, 0x73, 0x70, 0x61, 0x6e, 0x00, 0x00,
        0x00, // ip6erspan\0 + padding
        0xa4, 0x00, // length 164
        0x02, 0x00, // IFLA_INFO_DATA 2
        0x08, 0x00, // length 8
        0x04, 0x00, // IFLA_GRE_IKEY 4
        0x00, 0x00, 0x00, 0x7b, // 123
        0x08, 0x00, // length 8
        0x05, 0x00, // IFLA_GRE_OKEY 5
        0x00, 0x00, 0x00, 0x7b, // 123
        0x06, 0x00, // length 6
        0x02, 0x00, // IFLA_GRE_IFLAGS 2
        0x30, 0x00, // GRE_KEY | GRE_SEQ
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x03, 0x00, // IFLA_GRE_OFLAGS 3
        0x30, 0x00, // GRE_KEY | GRE_SEQ
        0x00, 0x00, // padding
        0x14, 0x00, // length 20
        0x06, 0x00, // IFLA_GRE_LOCAL 6
        0xfc, 0x00, 0x00, 0x00, // fc00::1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x14, 0x00, // length 20
        0x07, 0x00, // IFLA_GRE_REMOTE 7
        0xfc, 0x00, 0x00, 0x00, // fc00::2
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x05, 0x00, // length 5
        0x08, 0x00, // IFLA_GRE_TTL 8
        0x40, // 64
        0x00, 0x00, 0x00, // padding
        0x05, 0x00, // length 5
        0x0b, 0x00, // IFLA_GRE_ENCAP_LIMIT 11
        0x04, // 4
        0x00, 0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x0c, 0x00, // IFLA_GRE_FLOWINFO 12
        0x00, 0x00, 0x00, 0x00, // 0
        0x08, 0x00, // length 8
        0x0d, 0x00, // IFLA_GRE_FLAGS 13
        0x00, 0x00, 0x00, 0x00, // 0
        0x08, 0x00, // length 8
        0x14, 0x00, // IFLA_GRE_FWMARK 20
        0x00, 0x00, 0x00, 0x00, // 0
        0x05, 0x00, // length 5
        0x16, 0x00, // IFLA_GRE_ERSPAN_VER 22
        0x01, // 1
        0x00, 0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x15, 0x00, // IFLA_GRE_ERSPAN_INDEX 21
        0x7b, 0x00, 0x00, 0x00, // 123
        0x06, 0x00, // length 6
        0x0e, 0x00, // IFLA_GRE_ENCAP_TYPE 14
        0x00, 0x00, // UNSPEC
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x0f, 0x00, // IFLA_GRE_ENCAP_FLAGS 15
        0x02, 0x00, // GRE_CSUM6
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x10, 0x00, // IFLA_GRE_ENCAP_SPORT 16
        0x00, 0x00, // 0
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x11, 0x00, // IFLA_GRE_ENCAP_DPORT 17
        0x00, 0x00, // 0
        0x00, 0x00, // padding
    ];

    let expected = LinkMessage {
        attributes: vec![
            LinkAttribute::IfName("foo".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::Ip6ErSpan),
                LinkInfo::Data(InfoData::Ip6ErSpan(vec![
                    InfoGre6::IKey(123),
                    InfoGre6::OKey(123),
                    InfoGre6::IFlags(GreIoFlags::Key | GreIoFlags::Seq),
                    InfoGre6::OFlags(GreIoFlags::Key | GreIoFlags::Seq),
                    InfoGre6::Local(Ipv6Addr::new(
                        0xfc00, 0, 0, 0, 0, 0, 0, 0x01,
                    )),
                    InfoGre6::Remote(Ipv6Addr::new(
                        0xfc00, 0, 0, 0, 0, 0, 0, 0x02,
                    )),
                    InfoGre6::Ttl(64),
                    InfoGre6::EncapLimit(4),
                    InfoGre6::FlowInfo(0),
                    InfoGre6::Other(DefaultNla::new(13, vec![0; 4])),
                    InfoGre6::FwMark(0),
                    InfoGre6::ErSpanVer(ErSpanVersion::V1),
                    InfoGre6::ErSpanIndex(123),
                    InfoGre6::EncapType(TunnelEncapType::default()),
                    // enabled by default for IPv6
                    InfoGre6::EncapFlags(TunnelEncapFlags::Csum6),
                    InfoGre6::SourcePort(0),
                    InfoGre6::DestinationPort(0),
                ])),
            ]),
        ],
        ..Default::default()
    };
    assert_eq!(LinkMessage::parse(&raw).unwrap(), expected);
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_create_ip6erspan_v2() {
    // This is nlmon capture for `ip link add name foo type ip6erspan \
    //     local fd00::1 remote fd00::2 key 456 seq \
    //     erspan_ver 2 erspan_dir ingress erspan_hwid 17`
    // on Linux kernel 7.1.6 with iproute2 version 7.1.0
    let raw: Vec<u8> = vec![
        0x00, // interface family AF_UNSPEC
        0x00, // reserved
        0x00, 0x00, // link layer type 0
        0x00, 0x00, 0x00, 0x00, // iface index 0
        0x00, 0x00, 0x00, 0x00, // device flags 0
        0x00, 0x00, 0x00, 0x00, // change flags 0
        0x08, 0x00, // length 8
        0x03, 0x00, // device name
        0x66, 0x6f, 0x6f, 0x00, // foo\0
        0xc0, 0x00, // length 192
        0x12, 0x00, // IFLA_LINKINFO 18
        0x0e, 0x00, // length 14
        0x01, 0x00, // IFLA_INFO_KIND 1
        0x69, 0x70, 0x36, 0x65, 0x72, 0x73, 0x70, 0x61, 0x6e, 0x00, 0x00,
        0x00, // ip6erspan\0 + padding
        0xac, 0x00, // length 172
        0x02, 0x00, // IFLA_INFO_DATA 2
        0x08, 0x00, // length 8
        0x04, 0x00, // IFLA_GRE_IKEY 4
        0x00, 0x00, 0x01, 0xc8, // 456
        0x08, 0x00, // length 8
        0x05, 0x00, // IFLA_GRE_OKEY 5
        0x00, 0x00, 0x01, 0xc8, // 456
        0x06, 0x00, // length 6
        0x02, 0x00, // IFLA_GRE_IFLAGS 2
        0x30, 0x00, // GRE_KEY | GRE_SEQ
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x03, 0x00, // IFLA_GRE_OFLAGS 3
        0x30, 0x00, // GRE_KEY | GRE_SEQ
        0x00, 0x00, // padding
        0x14, 0x00, // length 20
        0x06, 0x00, // IFLA_GRE_LOCAL 6
        0xfd, 0x00, 0x00, 0x00, // fd00::1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x14, 0x00, // length 20
        0x07, 0x00, // IFLA_GRE_REMOTE 7
        0xfd, 0x00, 0x00, 0x00, // fd00::2
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x05, 0x00, // length 5
        0x08, 0x00, // IFLA_GRE_TTL 8
        0x40, // 64
        0x00, 0x00, 0x00, // padding
        0x05, 0x00, // length 5
        0x0b, 0x00, // IFLA_GRE_ENCAP_LIMIT 11
        0x04, // 4
        0x00, 0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x0c, 0x00, // IFLA_GRE_FLOWINFO 12
        0x00, 0x00, 0x00, 0x00, // 0
        0x08, 0x00, // length 8
        0x0d, 0x00, // IFLA_GRE_FLAGS 13
        0x00, 0x00, 0x00, 0x00, // 0
        0x08, 0x00, // length 8
        0x14, 0x00, // IFLA_GRE_FWMARK 20
        0x00, 0x00, 0x00, 0x00, // 0
        0x05, 0x00, // length 5
        0x16, 0x00, // IFLA_GRE_ERSPAN_VER 22
        0x02, // 2
        0x00, 0x00, 0x00, // padding
        0x05, 0x00, // length 5
        0x17, 0x00, // IFLA_GRE_ERSPAN_DIR 23
        0x00, // ingress
        0x00, 0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x18, 0x00, // IFLA_GRE_ERSPAN_HWID 24
        0x11, 0x00, // 17
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x0e, 0x00, // IFLA_GRE_ENCAP_TYPE 14
        0x00, 0x00, // UNSPEC
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x0f, 0x00, // IFLA_GRE_ENCAP_FLAGS 15
        0x02, 0x00, // GRE_CSUM6
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x10, 0x00, // IFLA_GRE_ENCAP_SPORT 16
        0x00, 0x00, // 0
        0x00, 0x00, // padding
        0x06, 0x00, // length 6
        0x11, 0x00, // IFLA_GRE_ENCAP_DPORT 17
        0x00, 0x00, // 0
        0x00, 0x00, // padding
    ];

    let expected = LinkMessage {
        attributes: vec![
            LinkAttribute::IfName("foo".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::Ip6ErSpan),
                LinkInfo::Data(InfoData::Ip6ErSpan(vec![
                    InfoGre6::IKey(456),
                    InfoGre6::OKey(456),
                    InfoGre6::IFlags(GreIoFlags::Key | GreIoFlags::Seq),
                    InfoGre6::OFlags(GreIoFlags::Key | GreIoFlags::Seq),
                    InfoGre6::Local(Ipv6Addr::new(
                        0xfd00, 0, 0, 0, 0, 0, 0, 0x01,
                    )),
                    InfoGre6::Remote(Ipv6Addr::new(
                        0xfd00, 0, 0, 0, 0, 0, 0, 0x02,
                    )),
                    InfoGre6::Ttl(64),
                    InfoGre6::EncapLimit(4),
                    InfoGre6::FlowInfo(0),
                    InfoGre6::Other(DefaultNla::new(13, vec![0; 4])),
                    InfoGre6::FwMark(0),
                    InfoGre6::ErSpanVer(ErSpanVersion::V2),
                    InfoGre6::ErSpanDir(ErSpanDir::Ingress),
                    InfoGre6::ErSpanHwId(17),
                    InfoGre6::EncapType(TunnelEncapType::default()),
                    // enabled by default for IPv6
                    InfoGre6::EncapFlags(TunnelEncapFlags::Csum6),
                    InfoGre6::SourcePort(0),
                    InfoGre6::DestinationPort(0),
                ])),
            ]),
        ],
        ..Default::default()
    };
    assert_eq!(LinkMessage::parse(&raw).unwrap(), expected);
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// nlmon capture (netlink header removed) of the kernel reply to
// `ip -d link show gre-test` on Linux 7.2.11 with iproute2 7.1.0:
//
//      ip link add gre-test type gretap local 127.0.0.1 remote 127.0.0.2 \
//          encap fou encap-sport 5555 encap-dport 5556 encap-csum
//
// Only the `IFLA_LINKINFO` attribute is kept. The kernel dumps
// `IFLA_GRE_ENCAP_TYPE` and `IFLA_GRE_ENCAP_FLAGS` with `nla_put_u16()`
// (native endian), so the FOU type is 1 and the checksum flag is bit 0.
#[test]
fn test_parsing_gretap_with_fou_encap() {
    let raw = vec![
        0x00, 0x00, 0x01, 0x00, 0xc9, 0x00, 0x00, 0x00, 0x02, 0x10, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x94, 0x00, 0x12, 0x00, 0x0b, 0x00, 0x01, 0x00,
        0x67, 0x72, 0x65, 0x74, 0x61, 0x70, 0x00, 0x00, 0x84, 0x00, 0x02, 0x00,
        0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0x7f, 0x00, 0x00, 0x01,
        0x08, 0x00, 0x07, 0x00, 0x7f, 0x00, 0x00, 0x02, 0x05, 0x00, 0x08, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x0a, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x14, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x0e, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x10, 0x00, 0x15, 0xb3, 0x00, 0x00, 0x06, 0x00, 0x11, 0x00,
        0x15, 0xb4, 0x00, 0x00, 0x06, 0x00, 0x0f, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let expected = LinkMessage {
        header: LinkHeader {
            interface_family: AddressFamily::Unspec,
            index: 201,
            link_layer_type: LinkLayerType::Ether,
            flags: LinkFlags::Broadcast | LinkFlags::Multicast,
            change_mask: LinkFlags::empty(),
        },
        attributes: vec![LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::GreTap),
            LinkInfo::Data(InfoData::GreTap(vec![
                InfoGre::Link(0),
                InfoGre::IFlags(GreIoFlags::empty()),
                InfoGre::OFlags(GreIoFlags::empty()),
                InfoGre::IKey(0),
                InfoGre::OKey(0),
                InfoGre::Local(Ipv4Addr::new(127, 0, 0, 1)),
                InfoGre::Remote(Ipv4Addr::new(127, 0, 0, 2)),
                InfoGre::Ttl(0),
                InfoGre::Tos(0),
                InfoGre::PathMtuDiscovery(true),
                InfoGre::FwMark(0),
                InfoGre::EncapType(TunnelEncapType::Fou),
                InfoGre::SourcePort(5555),
                InfoGre::DestinationPort(5556),
                InfoGre::EncapFlags(TunnelEncapFlags::Csum),
                InfoGre::Other(DefaultNla::new(19, vec![0])),
            ])),
        ])],
    };
    assert_eq!(LinkMessage::parse(&raw).unwrap(), expected);
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}
