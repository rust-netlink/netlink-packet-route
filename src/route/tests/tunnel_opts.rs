// SPDX-License-Identifier: MIT
use std::{net::Ipv4Addr, str::FromStr};

use netlink_packet_core::{Emitable, Nla, NlaBuffer, Parseable};

use crate::{
    route::{
        flags::RouteFlags, RouteAttribute, RouteErSpanOpt, RouteGeneveOpt,
        RouteHeader, RouteIp6Tunnel, RouteIpTunnel, RouteIpTunnelFlags,
        RouteLwEncapType, RouteLwTunnelEncap, RouteLwTunnelOpt, RouteMessage,
        RouteProtocol, RouteScope, RouteType, RouteVxlanOpt,
    },
    AddressFamily, ErSpanDir, ErSpanVersion,
};

// strace capture(netlink message header removed) against command:
//   ip route add 10.32.0.0/16 encap ip id 300 vxlan_opts 100 dev d0
#[test]
fn test_ip_tunnel_vxlan_opts_request() {
    let raw = vec![
        0x02, 0x10, 0x00, 0x00, 0xfe, 0x03, 0xfd, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x01, 0x00, 0x0a, 0x20, 0x00, 0x00, 0x20, 0x00, 0x16, 0x80,
        0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x2c,
        0x10, 0x00, 0x08, 0x80, 0x0c, 0x00, 0x02, 0x80, 0x08, 0x00, 0x01, 0x00,
        0x64, 0x00, 0x00, 0x00, 0x06, 0x00, 0x15, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
    ];

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Inet,
            destination_prefix_length: 16,
            source_prefix_length: 0,
            tos: 0,
            table: 254,
            protocol: RouteProtocol::Boot,
            scope: RouteScope::Link,
            kind: RouteType::Unicast,
            flags: RouteFlags::empty(),
        },
        attributes: vec![
            RouteAttribute::Destination(Ipv4Addr::new(10, 32, 0, 0).into()),
            RouteAttribute::Encap(vec![
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Id(300)),
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Opts(vec![
                    RouteLwTunnelOpt::Vxlan(vec![RouteVxlanOpt::Gbp(100)]),
                ])),
            ]),
            RouteAttribute::EncapType(RouteLwEncapType::Ip),
            RouteAttribute::Oif(2),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

// strace capture(netlink message header removed) against command:
//   ip route add 10.33.0.0/16 encap ip id 300 erspan_opts 1:2:3:4 dev d0
#[test]
fn test_ip_tunnel_erspan_opts_request() {
    let raw = vec![
        0x02, 0x10, 0x00, 0x00, 0xfe, 0x03, 0xfd, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x01, 0x00, 0x0a, 0x21, 0x00, 0x00, 0x38, 0x00, 0x16, 0x80,
        0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x2c,
        0x28, 0x00, 0x08, 0x80, 0x24, 0x00, 0x03, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x05, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00,
        0x04, 0x00, 0x00, 0x00, 0x06, 0x00, 0x15, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
    ];

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Inet,
            destination_prefix_length: 16,
            source_prefix_length: 0,
            tos: 0,
            table: 254,
            protocol: RouteProtocol::Boot,
            scope: RouteScope::Link,
            kind: RouteType::Unicast,
            flags: RouteFlags::empty(),
        },
        attributes: vec![
            RouteAttribute::Destination(Ipv4Addr::new(10, 33, 0, 0).into()),
            RouteAttribute::Encap(vec![
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Id(300)),
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Opts(vec![erspan_opt()])),
            ]),
            RouteAttribute::EncapType(RouteLwEncapType::Ip),
            RouteAttribute::Oif(2),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

fn erspan_opt() -> RouteLwTunnelOpt {
    RouteLwTunnelOpt::ErSpan(vec![
        RouteErSpanOpt::Ver(ErSpanVersion::V1),
        RouteErSpanOpt::Index(2),
        RouteErSpanOpt::Dir(ErSpanDir::Other(3)),
        RouteErSpanOpt::HwId(4),
    ])
}

// strace capture(netlink message header removed) against command:
//   ip route add 10.40.0.0/16 encap ip id 300 \
//       geneve_opts 0x1234:0x42:11223344 dev d0
// The kernel oopses in `ip_tun_parse_opts_geneve()` on the tested kernel, so
// the request is captured with `strace` instead of `nlmon` and no route is
// created.
#[test]
fn test_ip_tunnel_geneve_opts_request() {
    let raw = vec![
        0x02, 0x10, 0x00, 0x00, 0xfe, 0x03, 0xfd, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x01, 0x00, 0x0a, 0x28, 0x00, 0x00, 0x30, 0x00, 0x16, 0x80,
        0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x2c,
        0x20, 0x00, 0x08, 0x80, 0x1c, 0x00, 0x01, 0x80, 0x06, 0x00, 0x01, 0x00,
        0x12, 0x34, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00, 0x42, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x11, 0x22, 0x33, 0x44, 0x06, 0x00, 0x15, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
    ];

    let geneve = RouteGeneveOpt {
        class: 0x1234,
        typ: 0x42,
        data: vec![0x11, 0x22, 0x33, 0x44],
    };

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Inet,
            destination_prefix_length: 16,
            source_prefix_length: 0,
            tos: 0,
            table: 254,
            protocol: RouteProtocol::Boot,
            scope: RouteScope::Link,
            kind: RouteType::Unicast,
            flags: RouteFlags::empty(),
        },
        attributes: vec![
            RouteAttribute::Destination(Ipv4Addr::new(10, 40, 0, 0).into()),
            RouteAttribute::Encap(vec![
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Id(300)),
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Opts(vec![
                    RouteLwTunnelOpt::Geneve(vec![geneve]),
                ])),
            ]),
            RouteAttribute::EncapType(RouteLwEncapType::Ip),
            RouteAttribute::Oif(2),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

// nlmon capture(netlink message header removed) against command:
//   ip route show 10.32.0.0/16
// The kernel does not set `NLA_F_NESTED` on `RTA_ENCAP` and its options in
// dumps while the emitted message carries the flags the kernel requires.
#[test]
fn test_ip_tunnel_vxlan_opts_dump() {
    let raw = vec![
        0x02, 0x10, 0x00, 0x00, 0xfe, 0x03, 0xfd, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x0f, 0x00, 0xfe, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x0a, 0x20, 0x00, 0x00, 0x08, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x48, 0x00, 0x16, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x2c, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x06, 0x00, 0x10, 0x00, 0x00, 0x00, 0x10, 0x00, 0x08, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x08, 0x00, 0x01, 0x00, 0x64, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x15, 0x00, 0x02, 0x00, 0x00, 0x00,
    ];

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Inet,
            destination_prefix_length: 16,
            source_prefix_length: 0,
            tos: 0,
            table: 254,
            protocol: RouteProtocol::Boot,
            scope: RouteScope::Link,
            kind: RouteType::Unicast,
            flags: RouteFlags::empty(),
        },
        attributes: vec![
            RouteAttribute::Table(254),
            RouteAttribute::Destination(Ipv4Addr::new(10, 32, 0, 0).into()),
            RouteAttribute::Oif(2),
            RouteAttribute::Encap(vec![
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Id(300)),
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Destination(
                    Ipv4Addr::from_str("0.0.0.0").unwrap(),
                )),
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Source(
                    Ipv4Addr::from_str("0.0.0.0").unwrap(),
                )),
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Tos(0)),
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Ttl(0)),
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Flags(
                    // `IP_TUNNEL_VXLAN_OPT_BIT` of the flags.
                    RouteIpTunnelFlags::from_bits_retain(0x1000),
                )),
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Opts(vec![
                    RouteLwTunnelOpt::Vxlan(vec![RouteVxlanOpt::Gbp(100)]),
                ])),
            ]),
            RouteAttribute::EncapType(RouteLwEncapType::Ip),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(expected, RouteMessage::parse(&buf).unwrap());
}

// nlmon capture(netlink message header removed) against command:
//   ip route show 10.33.0.0/16
#[test]
fn test_ip_tunnel_erspan_opts_dump() {
    let raw = vec![
        0x02, 0x10, 0x00, 0x00, 0xfe, 0x03, 0xfd, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x0f, 0x00, 0xfe, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x0a, 0x21, 0x00, 0x00, 0x08, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x50, 0x00, 0x16, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x2c, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x06, 0x00, 0x40, 0x00, 0x00, 0x00, 0x18, 0x00, 0x08, 0x00,
        0x14, 0x00, 0x03, 0x00, 0x05, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x06, 0x00, 0x15, 0x00,
        0x02, 0x00, 0x00, 0x00,
    ];

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Inet,
            destination_prefix_length: 16,
            source_prefix_length: 0,
            tos: 0,
            table: 254,
            protocol: RouteProtocol::Boot,
            scope: RouteScope::Link,
            kind: RouteType::Unicast,
            flags: RouteFlags::empty(),
        },
        attributes: vec![
            RouteAttribute::Table(254),
            RouteAttribute::Destination(Ipv4Addr::new(10, 33, 0, 0).into()),
            RouteAttribute::Oif(2),
            RouteAttribute::Encap(vec![
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Id(300)),
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Destination(
                    Ipv4Addr::from_str("0.0.0.0").unwrap(),
                )),
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Source(
                    Ipv4Addr::from_str("0.0.0.0").unwrap(),
                )),
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Tos(0)),
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Ttl(0)),
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Flags(
                    // `IP_TUNNEL_ERSPAN_OPT_BIT` of the flags.
                    RouteIpTunnelFlags::from_bits_retain(0x4000),
                )),
                RouteLwTunnelEncap::Ip(RouteIpTunnel::Opts(vec![
                    erspan_dump_opt(),
                ])),
            ]),
            RouteAttribute::EncapType(RouteLwEncapType::Ip),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(expected, RouteMessage::parse(&buf).unwrap());
}

fn erspan_dump_opt() -> RouteLwTunnelOpt {
    RouteLwTunnelOpt::ErSpan(vec![
        RouteErSpanOpt::Ver(ErSpanVersion::V1),
        RouteErSpanOpt::Index(2),
    ])
}

#[test]
fn test_erspan_version() {
    assert_eq!(ErSpanVersion::V1.to_string(), "1");
    assert_eq!(ErSpanVersion::V2.to_string(), "2");
    assert_eq!(ErSpanVersion::Other(3).to_string(), "3");
    assert_eq!(u8::from(ErSpanVersion::V1), 1);
    assert_eq!(u8::from(ErSpanVersion::V2), 2);
    assert_eq!(u8::from(ErSpanVersion::Other(3)), 3);
    assert_eq!(ErSpanVersion::from(1), ErSpanVersion::V1);
    assert_eq!(ErSpanVersion::from(2), ErSpanVersion::V2);
    assert_eq!(ErSpanVersion::from(3), ErSpanVersion::Other(3));

    let opt = RouteErSpanOpt::Ver(ErSpanVersion::Other(3));
    let mut raw = Vec::new();
    opt.emit(&mut raw).unwrap();
    assert_eq!(raw, [0x05, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00]);
    let parsed = RouteErSpanOpt::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
    assert_eq!(parsed, opt);
}

#[test]
fn test_tunnel_flags_display() {
    // Values from the nlmon captures above: Key and Checksum are set in
    // the IP tunnel dump, while VXLAN options set the unknown 0x1000 bit.
    let known = RouteIpTunnelFlags::Key | RouteIpTunnelFlags::Checksum;
    let unknown = RouteIpTunnelFlags::from_bits_retain(0x1000);
    assert_eq!(RouteIpTunnel::Flags(known).to_string(), "key csum");
    assert_eq!(RouteIpTunnel::Flags(unknown).to_string(), "other(0x1000)");

    let all = known | RouteIpTunnelFlags::Sequence | unknown;
    assert_eq!(
        RouteIp6Tunnel::Flags(all).to_string(),
        "key csum seq other(0x1000)"
    );
    assert_eq!(
        RouteIpTunnel::Flags(RouteIpTunnelFlags::empty()).to_string(),
        ""
    );
}
