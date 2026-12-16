// SPDX-License-Identifier: MIT
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use netlink_packet_core::{
    EmitWriter, Emitable, Nla, NlaBuffer, Parseable, ParseableParametrized,
};

use crate::{
    link::{
        InfoData, InfoIpTunnel, InfoKind, Ip6TunnelFlags, IpTunnelFlags,
        LinkAttribute, LinkFlags, LinkHeader, LinkInfo, LinkLayerType,
        LinkMessage, SitFlags, TunnelEncapFlags, TunnelEncapType,
    },
    AddressFamily, IpProtocol,
};

// The kernel stores SIT_ISATAP as the host order VTI_ISVTI bit of a __be16, so
// IFLA_IPTUN_FLAGS of ISATAP is 0x01 0x00 on little endian.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parsing_iptunnel_sit_isatap_flags() {
    // Kernel RTM_NEWLINK reply (Linux 7.3) captured via nlmon, other link
    // attributes are removed:
    //  ip link add sitcap0 type sit local 192.0.2.1 remote 192.0.2.2 isatap
    //  ip -d link show sitcap0
    let raw: Vec<u8> = vec![
        0x00, 0x00, // AF_UNSPEC and reserved
        0x08, 0x03, // Link Layer Type SIT (776)
        0x11, 0x00, 0x00, 0x00, // iface ifindex 17
        0x90, 0x00, 0x00, 0x00, // flags NOARP | POINTOPOINT
        0x00, 0x00, 0x00, 0x00, // changed flags
        0xa4, 0x00, 0x12, 0x00, // IFLA_LINKINFO (18), length 164
        0x08, 0x00, 0x01, 0x00, // IFLA_INFO_KIND (1), length 8
        0x73, 0x69, 0x74, 0x00, // "sit\0"
        0x98, 0x00, 0x02, 0x00, // IFLA_INFO_DATA (2), length 152
        0x08, 0x00, 0x01, 0x00, // IFLA_IPTUN_LINK (1)
        0x00, 0x00, 0x00, 0x00, // 0
        0x08, 0x00, 0x02, 0x00, // IFLA_IPTUN_LOCAL (2)
        0xc0, 0x00, 0x02, 0x01, // 192.0.2.1
        0x08, 0x00, 0x03, 0x00, // IFLA_IPTUN_REMOTE (3)
        0xc0, 0x00, 0x02, 0x02, // 192.0.2.2
        0x05, 0x00, 0x04, 0x00, // IFLA_IPTUN_TTL (4)
        0x00, 0x00, 0x00, 0x00, // 0 and padding
        0x05, 0x00, 0x05, 0x00, // IFLA_IPTUN_TOS (5)
        0x00, 0x00, 0x00, 0x00, // 0 and padding
        0x05, 0x00, 0x0a, 0x00, // IFLA_IPTUN_PMTUDISC (10)
        0x01, 0x00, 0x00, 0x00, // 1 and padding
        0x05, 0x00, 0x09, 0x00, // IFLA_IPTUN_PROTO (9)
        0x00, 0x00, 0x00, 0x00, // 0 and padding
        0x06, 0x00, 0x08, 0x00, // IFLA_IPTUN_FLAGS (8)
        0x01, 0x00, 0x00, 0x00, // SIT_ISATAP and padding
        0x08, 0x00, 0x14, 0x00, // IFLA_IPTUN_FWMARK (20)
        0x00, 0x00, 0x00, 0x00, // 0
        0x14, 0x00, 0x0b, 0x00, // IFLA_IPTUN_6RD_PREFIX (11)
        0x20, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, // 2002::
        0x08, 0x00, 0x0c, 0x00, // IFLA_IPTUN_6RD_RELAY_PREFIX (12)
        0x00, 0x00, 0x00, 0x00, // 0.0.0.0
        0x06, 0x00, 0x0d, 0x00, // IFLA_IPTUN_6RD_PREFIXLEN (13)
        0x10, 0x00, 0x00, 0x00, // 16 and padding
        0x06, 0x00, 0x0e, 0x00, // IFLA_IPTUN_6RD_RELAY_PREFIXLEN (14)
        0x00, 0x00, 0x00, 0x00, // 0 and padding
        0x06, 0x00, 0x0f, 0x00, // IFLA_IPTUN_ENCAP_TYPE (15)
        0x00, 0x00, 0x00, 0x00, // TUNNEL_ENCAP_NONE and padding
        0x06, 0x00, 0x11, 0x00, // IFLA_IPTUN_ENCAP_SPORT (17)
        0x00, 0x00, 0x00, 0x00, // 0 and padding
        0x06, 0x00, 0x12, 0x00, // IFLA_IPTUN_ENCAP_DPORT (18)
        0x00, 0x00, 0x00, 0x00, // 0 and padding
        0x06, 0x00, 0x10, 0x00, // IFLA_IPTUN_ENCAP_FLAGS (16)
        0x00, 0x00, 0x00, 0x00, // 0 and padding
    ];

    let expected = LinkMessage {
        header: LinkHeader {
            interface_family: AddressFamily::Unspec,
            index: 17,
            link_layer_type: LinkLayerType::Sit,
            flags: LinkFlags::NoArp | LinkFlags::PointToPoint,
            change_mask: LinkFlags::empty(),
        },
        attributes: vec![LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::SitTun),
            LinkInfo::Data(InfoData::IpTunnel(vec![
                InfoIpTunnel::Link(0),
                InfoIpTunnel::Local(Ipv4Addr::new(192, 0, 2, 1)),
                InfoIpTunnel::Remote(Ipv4Addr::new(192, 0, 2, 2)),
                InfoIpTunnel::Ttl(0),
                InfoIpTunnel::Tos(0),
                InfoIpTunnel::PmtuDisc(true),
                InfoIpTunnel::Protocol(IpProtocol::Hopopts),
                InfoIpTunnel::Ipv6SitFlags(SitFlags::Isatap),
                InfoIpTunnel::FwMark(0),
                InfoIpTunnel::Ipv6RdPrefix(Ipv6Addr::new(
                    0x2002, 0, 0, 0, 0, 0, 0, 0,
                )),
                InfoIpTunnel::Ipv6RdRelayPrefix(Ipv4Addr::UNSPECIFIED),
                InfoIpTunnel::Ipv6RdPrefixLen(16),
                InfoIpTunnel::Ipv6RdRelayPrefixLen(0),
                InfoIpTunnel::EncapType(TunnelEncapType::None),
                InfoIpTunnel::EncapSrcPort(0),
                InfoIpTunnel::EncapDstPort(0),
                InfoIpTunnel::EncapFlags(TunnelEncapFlags::empty()),
            ])),
        ])],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

#[test]
fn test_parsing_iptunnel_ipv4_flags_preserves_unknown_bits() {
    let raw = [0x06, 0x00, 0x08, 0x00, 0x80, 0x04, 0x00, 0x00];
    let expected = InfoIpTunnel::Ipv4Flags(
        IpTunnelFlags::Key | IpTunnelFlags::from_bits_retain(0x8000),
    );

    let buffer = NlaBuffer::new(&raw).unwrap();
    let parsed =
        InfoIpTunnel::parse_with_param(&buffer, InfoKind::IpIp).unwrap();
    assert_eq!(parsed, expected);

    let mut emitted = Vec::new();
    let mut writer = EmitWriter::new(&mut emitted);
    parsed.emit_value(&mut writer).unwrap();
    assert_eq!(emitted, raw[4..6]);
}

#[test]
fn test_iptunnel_address_family_must_match_kind() {
    let raw_v4 = [0x08, 0x00, 0x02, 0x00, 192, 168, 1, 1];
    let nla = NlaBuffer::new(&raw_v4).unwrap();
    assert!(InfoIpTunnel::parse_with_param(&nla, InfoKind::Ip6Tnl).is_err());
    assert_eq!(
        InfoIpTunnel::parse_with_param(&nla, InfoKind::IpIp).unwrap(),
        InfoIpTunnel::Local(Ipv4Addr::new(192, 168, 1, 1))
    );

    let mut raw_v6 = vec![0x14, 0x00, 0x02, 0x00];
    raw_v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
    let nla = NlaBuffer::new(&raw_v6).unwrap();
    assert!(InfoIpTunnel::parse_with_param(&nla, InfoKind::IpIp).is_err());
    assert_eq!(
        InfoIpTunnel::parse_with_param(&nla, InfoKind::Ip6Tnl).unwrap(),
        InfoIpTunnel::Local6(Ipv6Addr::LOCALHOST)
    );
}

#[test]
fn test_iptunnel_ipip_link_info() {
    let raw: Vec<u8> = vec![
        0x00, 0x00, // AF_UNSPEC and reserved
        0x00, 0x03, // Link Layer Type IPTUNNEL (768)
        0x06, 0x00, 0x00, 0x00, // iface ifindex 6
        0x90, 0x00, 0x00, 0x00, // flags
        0x00, 0x00, 0x00, 0x00, // changed flags
        0x74, 0x00, // length 74
        0x12, 0x00, // IFLA_LINK_INFO (18)
        0x09, 0x00, 0x01, 0x00, 0x69, 0x70, 0x69, 0x70, 0x00, 0x00, 0x00, 0x00,
        0x64, 0x00, 0x02, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x02, 0x00, 0xc0, 0xa8, 0x7a, 0xb7, 0x08, 0x00, 0x03, 0x00,
        0x0a, 0xff, 0xfe, 0x02, 0x05, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x09, 0x00,
        0x04, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0a, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x0f, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x11, 0x00, 0x00, 0x0a, 0x00, 0x00,
        0x06, 0x00, 0x12, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x06, 0x00, 0x10, 0x00,
        0x00, 0x00, 0x00, 0x00, // data
    ];

    let expected = LinkMessage {
        header: LinkHeader {
            interface_family: AddressFamily::Unspec,
            index: 6,
            link_layer_type: LinkLayerType::Tunnel,
            flags: LinkFlags::NoArp | LinkFlags::PointToPoint,
            change_mask: LinkFlags::empty(),
        },
        attributes: vec![LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::IpIp),
            LinkInfo::Data(InfoData::IpTunnel(vec![
                InfoIpTunnel::Link(0),
                InfoIpTunnel::Local(
                    Ipv4Addr::from_str("192.168.122.183").unwrap(),
                ),
                InfoIpTunnel::Remote(
                    Ipv4Addr::from_str("10.255.254.2").unwrap(),
                ),
                InfoIpTunnel::Ttl(0),
                InfoIpTunnel::Tos(0),
                InfoIpTunnel::Protocol(IpProtocol::Ipip),
                InfoIpTunnel::PmtuDisc(true),
                InfoIpTunnel::FwMark(0),
                InfoIpTunnel::EncapType(TunnelEncapType::None),
                InfoIpTunnel::EncapSrcPort(10),
                InfoIpTunnel::EncapDstPort(12),
                InfoIpTunnel::EncapFlags(TunnelEncapFlags::from_bits_retain(0)),
            ])),
        ])],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

#[test]
fn test_iptunnel_ipip6_link_info() {
    let raw: Vec<u8> = vec![
        0x00, 0x00, // AF_UNSPEC and reserved
        0x01, 0x03, // Link Layer Type IP6TUNNEL (769)
        0x06, 0x00, 0x00, 0x00, // iface ifindex 6
        0x90, 0x00, 0x00, 0x00, // flags
        0x00, 0x00, 0x00, 0x00, // changed flags
        0x94, 0x00, // length 148
        0x12, 0x00, // IFLA_LINK_INFO (18)
        0x0b, 0x00, 0x01, 0x00, 0x69, 0x70, 0x36, 0x74, 0x6e, 0x6c, 0x00, 0x00,
        0x84, 0x00, 0x02, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x02, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x14, 0x00, 0x03, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x02, 0x05, 0x00, 0x04, 0x00, 0x40, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x06, 0x00, 0x04, 0x00, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x03, 0x00,
        0x05, 0x00, 0x09, 0x00, 0x04, 0x00, 0x00, 0x00, 0x08, 0x00, 0x14, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x11, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x06, 0x00, 0x12, 0x00,
        0x00, 0x0c, 0x00, 0x00, 0x06, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,
        0x00, //data
    ];

    let expected = LinkMessage {
        header: LinkHeader {
            interface_family: AddressFamily::Unspec,
            index: 6,
            link_layer_type: LinkLayerType::Tunnel6,
            flags: LinkFlags::NoArp | LinkFlags::PointToPoint,
            change_mask: LinkFlags::empty(),
        },
        attributes: vec![LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Ip6Tnl),
            LinkInfo::Data(InfoData::IpTunnel(vec![
                InfoIpTunnel::Link(0),
                InfoIpTunnel::Local6(
                    Ipv6Addr::from_str("2001:db8:1::1").unwrap(),
                ),
                InfoIpTunnel::Remote6(
                    Ipv6Addr::from_str("2001:db8:1::2").unwrap(),
                ),
                InfoIpTunnel::Ttl(64),
                InfoIpTunnel::EncapLimit(4),
                InfoIpTunnel::FlowInfo(0),
                InfoIpTunnel::Ipv6Flags(
                    Ip6TunnelFlags::CapXmit | Ip6TunnelFlags::CapRcv,
                ),
                InfoIpTunnel::Protocol(IpProtocol::Ipip),
                InfoIpTunnel::FwMark(0),
                InfoIpTunnel::EncapType(TunnelEncapType::None),
                InfoIpTunnel::EncapSrcPort(10),
                InfoIpTunnel::EncapDstPort(12),
                InfoIpTunnel::EncapFlags(TunnelEncapFlags::from_bits_retain(0)),
            ])),
        ])],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

#[test]
fn test_iptunnel_ip6ip6_link_info() {
    let raw: Vec<u8> = vec![
        0x00, 0x00, // AF_UNSPEC and reserved
        0x01, 0x03, // Link Layer Type IP6TUNNEL (769)
        0x06, 0x00, 0x00, 0x00, // iface ifindex 6
        0x90, 0x00, 0x00, 0x00, // flags
        0x00, 0x00, 0x00, 0x00, // changed flags
        0x94, 0x00, // length 148
        0x12, 0x00, // IFLA_LINK_INFO (18)
        0x0b, 0x00, 0x01, 0x00, 0x69, 0x70, 0x36, 0x74, 0x6e, 0x6c, 0x00, 0x00,
        0x84, 0x00, 0x02, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x02, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x14, 0x00, 0x03, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x02, 0x05, 0x00, 0x04, 0x00, 0x40, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x06, 0x00, 0x04, 0x00, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x03, 0x00,
        0x05, 0x00, 0x09, 0x00, 0x29, 0x00, 0x00, 0x00, 0x08, 0x00, 0x14, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x11, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x06, 0x00, 0x12, 0x00,
        0x00, 0x0c, 0x00, 0x00, 0x06, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,
        0x00, // data
    ];

    let expected = LinkMessage {
        header: LinkHeader {
            interface_family: AddressFamily::Unspec,
            index: 6,
            link_layer_type: LinkLayerType::Tunnel6,
            flags: LinkFlags::NoArp | LinkFlags::PointToPoint,
            change_mask: LinkFlags::empty(),
        },
        attributes: vec![LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Ip6Tnl),
            LinkInfo::Data(InfoData::IpTunnel(vec![
                InfoIpTunnel::Link(0),
                InfoIpTunnel::Local6(
                    Ipv6Addr::from_str("2001:db8:1::1").unwrap(),
                ),
                InfoIpTunnel::Remote6(
                    Ipv6Addr::from_str("2001:db8:1::2").unwrap(),
                ),
                InfoIpTunnel::Ttl(64),
                InfoIpTunnel::EncapLimit(4),
                InfoIpTunnel::FlowInfo(0),
                InfoIpTunnel::Ipv6Flags(
                    Ip6TunnelFlags::CapXmit | Ip6TunnelFlags::CapRcv,
                ),
                InfoIpTunnel::Protocol(IpProtocol::Ipv6),
                InfoIpTunnel::FwMark(0),
                InfoIpTunnel::EncapType(TunnelEncapType::None),
                InfoIpTunnel::EncapSrcPort(10),
                InfoIpTunnel::EncapDstPort(12),
                InfoIpTunnel::EncapFlags(TunnelEncapFlags::from_bits_retain(0)),
            ])),
        ])],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

#[test]
fn test_iptunnel_sit_link_info() {
    let raw: Vec<u8> = vec![
        0x00, 0x00, // AF_UNSPEC, reserved
        0x00, 0x03, // LL type = IPTUNNEL (768)
        0x07, 0x00, 0x00, 0x00, // ifindex = 7
        0x90, 0x00, 0x00, 0x00, // flags = NoARP|POINTOPOINT
        0x00, 0x00, 0x00, 0x00, // change_mask = 0
        // --- IFLA_LINK_INFO NLA (len=0x78, type=18) ---
        0x78, 0x00, 0x12, 0x00,
        // IFLA_INFO_KIND = "sit\0" (len=8, type=1)
        0x08, 0x00, 0x01, 0x00, b's', b'i', b't', 0x00, 0x6c, 0x00, 0x02, 0x00,
        0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00,
        0xc0, 0xa8, 0x7a, 0xb7, 0x08, 0x00, 0x03, 0x00, 0x0a, 0xff, 0xfe, 0x02,
        0x05, 0x00, 0x04, 0x00, 0x40, 0x00, 0x00, 0x00, 0x05, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0a, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x09, 0x00, 0x29, 0x00, 0x00, 0x00, 0x06, 0x00, 0x08, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x11, 0x00,
        0x00, 0x0a, 0x00, 0x00, 0x06, 0x00, 0x12, 0x00, 0x00, 0x0c, 0x00, 0x00,
        0x06, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let expected = LinkMessage {
        header: LinkHeader {
            interface_family: AddressFamily::Unspec,
            index: 7,
            link_layer_type: LinkLayerType::Tunnel,
            flags: LinkFlags::NoArp | LinkFlags::PointToPoint,
            change_mask: LinkFlags::empty(),
        },
        attributes: vec![LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::SitTun),
            LinkInfo::Data(InfoData::IpTunnel(vec![
                InfoIpTunnel::Link(0),
                InfoIpTunnel::Local(
                    Ipv4Addr::from_str("192.168.122.183").unwrap(),
                ),
                InfoIpTunnel::Remote(
                    Ipv4Addr::from_str("10.255.254.2").unwrap(),
                ),
                InfoIpTunnel::Ttl(64),
                InfoIpTunnel::Tos(0),
                InfoIpTunnel::PmtuDisc(true),
                InfoIpTunnel::Protocol(IpProtocol::Ipv6),
                InfoIpTunnel::Ipv6SitFlags(SitFlags::empty()),
                InfoIpTunnel::FwMark(0),
                InfoIpTunnel::EncapType(TunnelEncapType::None),
                InfoIpTunnel::EncapSrcPort(10),
                InfoIpTunnel::EncapDstPort(12),
                InfoIpTunnel::EncapFlags(TunnelEncapFlags::empty()),
            ])),
        ])],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}
