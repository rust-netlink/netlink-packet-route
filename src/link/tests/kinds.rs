// SPDX-License-Identifier: MIT
#![cfg(not(target_endian = "big"))]
use netlink_packet_core::{DefaultNla, Emitable, Nla, NlaBuffer, Parseable};

use crate::{
    link::{
        InfoData, InfoDsa, InfoKind, InfoOvpn, InfoPpp, InfoTun, InfoVeth,
        InfoVxcan, LinkAttribute, LinkFlags, LinkHeader, LinkInfo,
        LinkLayerType, LinkMessage, OvpnMode, TunType,
    },
    AddressFamily,
};

// IFLA_INFO_DATA from nlmon captures of raw RTM_NEWLINK requests accepted by
// Linux 7.3.8. Attribute 42 was sent after the veth peer and before the
// vxcan peer. Both kinds also accepted an empty list.
#[test]
fn test_veth_and_vxcan_info_data() {
    let veth = [
        0x20, 0x00, 0x02, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x2a, 0x00, 0xab, 0xcd, 0x00, 0x00,
    ];
    let vxcan = [
        0x20, 0x00, 0x02, 0x00, 0x06, 0x00, 0x2a, 0x00, 0xab, 0xcd, 0x00, 0x00,
        0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let empty = [0x04, 0x00, 0x02, 0x00];
    let other = DefaultNla::new(42, vec![0xab, 0xcd]);

    for (raw, kind, expected) in [
        (
            veth.as_slice(),
            InfoKind::Veth,
            InfoData::Veth(vec![
                InfoVeth::Peer(LinkMessage::default()),
                InfoVeth::Other(other.clone()),
            ]),
        ),
        (
            vxcan.as_slice(),
            InfoKind::Vxcan,
            InfoData::Vxcan(vec![
                InfoVxcan::Other(other),
                InfoVxcan::Peer(LinkMessage::default()),
            ]),
        ),
        (&empty, InfoKind::Veth, InfoData::Veth(vec![])),
        (&empty, InfoKind::Vxcan, InfoData::Vxcan(vec![])),
    ] {
        let nla = NlaBuffer::new(raw).unwrap();
        assert_eq!(expected, InfoData::parse_with_param(&nla, &kind).unwrap());

        let mut buf = Vec::new();
        expected.emit(&mut buf).unwrap();
        assert_eq!(buf, raw);
    }
}

// nlmon capture of the kernel `RTM_NEWLINK` notification (netlink header
// removed) on Linux 7.2.14 after:
//
//      ip link add ifbtest0 type ifb
#[test]
fn test_parsing_link_ifb() {
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x03, 0x00, 0x69, 0x66, 0x62, 0x74,
        0x65, 0x73, 0x74, 0x30, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x12, 0x00,
        0x08, 0x00, 0x01, 0x00, 0x69, 0x66, 0x62, 0x00,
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
            LinkAttribute::IfName("ifbtest0".to_string()),
            LinkAttribute::LinkInfo(vec![LinkInfo::Kind(InfoKind::Ifb)]),
        ],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// nlmon capture of the kernel `RTM_NEWLINK` notification (netlink header
// removed) on Linux 7.2.14 after:
//
//      ip link add nlmontest0 type nlmon
#[test]
fn test_parsing_link_nlmon() {
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x03, 0x00, 0x6e, 0x6c, 0x6d, 0x6f,
        0x6e, 0x74, 0x65, 0x73, 0x74, 0x30, 0x00, 0x00, 0x10, 0x00, 0x12, 0x00,
        0x0a, 0x00, 0x01, 0x00, 0x6e, 0x6c, 0x6d, 0x6f, 0x6e, 0x00, 0x00, 0x00,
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
            LinkAttribute::IfName("nlmontest0".to_string()),
            LinkAttribute::LinkInfo(vec![LinkInfo::Kind(InfoKind::Nlmon)]),
        ],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// nlmon capture of the kernel `RTM_NEWLINK` notification (netlink header
// removed) on Linux 7.2.14 after:
//
//      ip link add teamtest0 type team
#[test]
fn test_parsing_link_team() {
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x03, 0x00, 0x74, 0x65, 0x61, 0x6d,
        0x74, 0x65, 0x73, 0x74, 0x30, 0x00, 0x00, 0x00, 0x10, 0x00, 0x12, 0x00,
        0x09, 0x00, 0x01, 0x00, 0x74, 0x65, 0x61, 0x6d, 0x00, 0x00, 0x00, 0x00,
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
            LinkAttribute::IfName("teamtest0".to_string()),
            LinkAttribute::LinkInfo(vec![LinkInfo::Kind(InfoKind::Team)]),
        ],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// nlmon capture of the kernel `RTM_NEWLINK` notification (netlink header
// removed) on Linux 7.2.14 after:
//
//      ip link add vwtest0 link eth0 type virt_wifi
#[test]
fn test_parsing_link_virt_wifi() {
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00, 0x69, 0x05, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x76, 0x77, 0x74, 0x65, 0x73, 0x74, 0x30, 0x00,
        0x14, 0x00, 0x12, 0x00, 0x0e, 0x00, 0x01, 0x00, 0x76, 0x69, 0x72, 0x74,
        0x5f, 0x77, 0x69, 0x66, 0x69, 0x00, 0x00, 0x00,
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
            LinkAttribute::Link(1385),
            LinkAttribute::IfName("vwtest0".to_string()),
            LinkAttribute::LinkInfo(vec![LinkInfo::Kind(InfoKind::VirtWifi)]),
        ],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// nlmon capture of the kernel reply to `ip -d link show lan1` (netlink
// header removed) on Linux 7.2.14, trimmed to `IFLA_LINKINFO`. The `lan1`
// port was created by the `dsa_loop` driver:
//
//      ip link add eth0 type dummy
//      ip link set eth0 up
//      modprobe dsa_loop
#[test]
fn test_parsing_link_dsa() {
    let raw = vec![
        0x00, 0x00, 0x01, 0x00, 0x73, 0x05, 0x00, 0x00, 0x02, 0x10, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x12, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x64, 0x73, 0x61, 0x00, 0x0c, 0x00, 0x02, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x69, 0x05, 0x00, 0x00,
    ];

    let expected = LinkMessage {
        header: LinkHeader {
            interface_family: AddressFamily::Unspec,
            index: 1395,
            link_layer_type: LinkLayerType::Ether,
            flags: LinkFlags::Broadcast | LinkFlags::Multicast,
            change_mask: LinkFlags::empty(),
        },
        attributes: vec![LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Dsa),
            LinkInfo::Data(InfoData::Dsa(vec![InfoDsa::Conduit(1385)])),
        ])],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// nlmon capture of the kernel reply to `ip -d link show tuntest0` (netlink
// header removed) on Linux 7.2.14, trimmed to `IFLA_LINKINFO`. The device
// was created by:
//
//      ip tuntap add dev tuntest0 mode tun
#[test]
fn test_parsing_link_tun() {
    let raw = vec![
        0x00, 0x00, 0xfe, 0xff, 0x72, 0x05, 0x00, 0x00, 0x90, 0x10, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x38, 0x00, 0x12, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x74, 0x75, 0x6e, 0x00, 0x2c, 0x00, 0x02, 0x00, 0x05, 0x00, 0x03, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let expected = LinkMessage {
        header: LinkHeader {
            interface_family: AddressFamily::Unspec,
            index: 1394,
            link_layer_type: LinkLayerType::None,
            flags: LinkFlags::PointToPoint
                | LinkFlags::NoArp
                | LinkFlags::Multicast,
            change_mask: LinkFlags::empty(),
        },
        attributes: vec![LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Tun),
            LinkInfo::Data(InfoData::Tun(vec![
                InfoTun::Type(TunType::Tun),
                InfoTun::Pi(false),
                InfoTun::VnetHdr(false),
                InfoTun::Persist(true),
                InfoTun::MultiQueue(false),
            ])),
        ])],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// IFLA_INFO_DATA attribute extracted from an nlmon capture of the kernel
// reply to `ip -d link show dev nptun0` on Linux 7.3.10.
// The device was created by:
//
//      ip tuntap add dev nptun0 mode tun user 1000 group 1000 multi_queue
#[test]
fn test_parsing_tun_all_attributes() {
    let raw = vec![
        0x4c, 0x00, 0x02, 0x00, 0x05, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x01, 0x00, 0xe8, 0x03, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00,
        0xe8, 0x03, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x07, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    let expected = InfoData::Tun(vec![
        InfoTun::Type(TunType::Tun),
        InfoTun::Owner(1000),
        InfoTun::Group(1000),
        InfoTun::Pi(false),
        InfoTun::VnetHdr(false),
        InfoTun::Persist(true),
        InfoTun::MultiQueue(true),
        InfoTun::NumQueues(0),
        InfoTun::NumDisabledQueues(0),
    ]);

    let nla = NlaBuffer::new(&raw).unwrap();
    assert_eq!(
        expected,
        InfoData::parse_with_param(&nla, &InfoKind::Tun).unwrap()
    );

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_parsing_tun_unknown_type_and_attribute() {
    let raw = vec![
        0x14, 0x00, 0x02, 0x00, 0x05, 0x00, 0x03, 0x00, 0x09, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x2a, 0x00, 0xab, 0xcd, 0x00, 0x00,
    ];

    let expected = InfoData::Tun(vec![
        InfoTun::Type(TunType::Other(9)),
        InfoTun::Other(DefaultNla::new(42, vec![0xab, 0xcd])),
    ]);

    let nla = NlaBuffer::new(&raw).unwrap();
    assert_eq!(
        expected,
        InfoData::parse_with_param(&nla, &InfoKind::Tun).unwrap()
    );

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_tun_type_conversions() {
    use std::str::FromStr;

    assert_eq!(TunType::from(1), TunType::Tun);
    assert_eq!(TunType::from(2), TunType::Tap);
    assert_eq!(TunType::from(9), TunType::Other(9));
    assert_eq!(u8::from(TunType::Tun), 1);
    assert_eq!(u8::from(TunType::Tap), 2);
    assert_eq!(u8::from(TunType::Other(9)), 9);
    assert_eq!(TunType::Tun.to_string(), "tun");
    assert_eq!(TunType::Tap.to_string(), "tap");
    assert_eq!(TunType::Other(9).to_string(), "9");
    assert_eq!(TunType::from_str("tun").unwrap(), TunType::Tun);
    assert_eq!(TunType::from_str("tap").unwrap(), TunType::Tap);
    assert!(TunType::from_str("9").is_err());
}

// nlmon capture of the kernel `RTM_NEWLINK` request (netlink header removed)
// generated after loading the `ovpn` module:
//
//      ip link add ovpntest0 type ovpn mode mp
//
// This specific `ip` build rejected the mode option, so the request was
// sent through rtnetlink directly.
#[test]
fn test_parsing_link_ovpn() {
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x03, 0x00, 0x6f, 0x76, 0x70, 0x6e,
        0x74, 0x65, 0x73, 0x74, 0x30, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x12, 0x00,
        0x09, 0x00, 0x01, 0x00, 0x6f, 0x76, 0x70, 0x6e, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x05, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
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
            LinkAttribute::IfName("ovpntest0".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::Ovpn),
                LinkInfo::Data(InfoData::Ovpn(vec![InfoOvpn::Mode(
                    OvpnMode::Mp,
                )])),
            ]),
        ],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// nlmon capture of the kernel `RTM_NEWLINK` request (netlink header removed)
// generated by:
//
//      ip link add ppptest0 type ppp fd 3
//
// The `ip` build does not support the ppp link kind, so the request was
// sent through rtnetlink directly with an open `/dev/ppp` file descriptor.
#[test]
fn test_parsing_link_ppp() {
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x03, 0x00, 0x70, 0x70, 0x70, 0x74,
        0x65, 0x73, 0x74, 0x30, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x12, 0x00,
        0x08, 0x00, 0x01, 0x00, 0x70, 0x70, 0x70, 0x00, 0x0c, 0x00, 0x02, 0x00,
        0x08, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00,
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
            LinkAttribute::IfName("ppptest0".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::Ppp),
                LinkInfo::Data(InfoData::Ppp(vec![InfoPpp::DevFd(3)])),
            ]),
        ],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}
