// SPDX-License-Identifier: MIT
use std::{net::Ipv6Addr, str::FromStr};

use netlink_packet_core::{
    Emitable, EncodeErrorKind, Nla, NlaBuffer, Parseable,
};

use crate::{
    route::{
        seg6::{RouteSeg6IpTunnel, Seg6Mode},
        RouteAttribute, RouteCacheInfo, RouteFlags, RouteHeader,
        RouteLwEncapType, RouteLwTunnelEncap, RouteMessage, RoutePreference,
        RouteProtocol, RouteScope, RouteType, Seg6Header,
    },
    AddressFamily,
};

// Setup:
//      ip link add dummy1 type dummy
//      ip link set dummy1 up
//      ip route add fe80::/32 encap seg6 mode encap \
//          segs fe80::1,fe80::2 dev dummy1
// wireshark capture(netlink message header removed) of nlmon against command:
//      ip -6 route show dev dummy1
#[test]
fn test_encap() {
    let raw = vec![
        0x0a, 0x20, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x01, 0x00, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x34, 0x00, 0x16, 0x80,
        0x30, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x01,
        0x01, 0x00, 0x00, 0x00, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xfe, 0x80, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x06, 0x00, 0x15, 0x00, 0x05, 0x00, 0x00, 0x00, 0x08, 0x00, 0x04, 0x00,
        0x02, 0x00, 0x00, 0x00,
    ];

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Inet6,
            destination_prefix_length: 32,
            source_prefix_length: 0,
            tos: 0,
            table: 254,
            protocol: RouteProtocol::Boot,
            scope: RouteScope::Universe,
            kind: RouteType::Unicast,
            flags: RouteFlags::empty(),
        },
        attributes: vec![
            RouteAttribute::Destination(
                Ipv6Addr::from_str("fe80::").unwrap().into(),
            ),
            RouteAttribute::Encap(vec![RouteLwTunnelEncap::Seg6(
                RouteSeg6IpTunnel::Seg6(Seg6Header {
                    mode: Seg6Mode::Encap,
                    segments: vec![
                        Ipv6Addr::from_str("fe80::1").unwrap(),
                        Ipv6Addr::from_str("fe80::2").unwrap(),
                    ],
                    hmac: None,
                }),
            )]),
            RouteAttribute::EncapType(RouteLwEncapType::Seg6),
            RouteAttribute::Oif(2),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

// Setup:
//      ip link add nprc0 type dummy
//      ip link set nprc0 up
//      ip -6 route add 2001:db8:92::/64 encap seg6 mode encap \
//          tunsrc 2001:db8::8 segs 2001:db8::2,2001:db8::3 lookup 100 \
//          dev nprc0
// nlmon capture(netlink message header removed) against command:
//      ip -6 route show 2001:db8:92::/64
// Kernels before Linux 7.3 drop `SEG6_IPTUNNEL_TABLE` of the `lookup`
// argument, see `test_encap_tunsrc_lookup()` for the dump of Linux 7.3.
#[test]
fn test_encap_tunsrc() {
    let raw = vec![
        0x0a, 0x40, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x0f, 0x00, 0xfe, 0x00, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x92, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00,
        0x08, 0x00, 0x04, 0x00, 0x76, 0x01, 0x00, 0x00, 0x48, 0x00, 0x16, 0x00,
        0x30, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x01,
        0x01, 0x00, 0x00, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x20, 0x01, 0x0d, 0xb8,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x14, 0x00, 0x02, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x06, 0x00, 0x15, 0x00,
        0x05, 0x00, 0x00, 0x00, 0x24, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Inet6,
            destination_prefix_length: 64,
            source_prefix_length: 0,
            tos: 0,
            table: 254,
            protocol: RouteProtocol::Boot,
            scope: RouteScope::Universe,
            kind: RouteType::Unicast,
            flags: RouteFlags::empty(),
        },
        attributes: vec![
            RouteAttribute::Table(254),
            RouteAttribute::Destination(
                Ipv6Addr::from_str("2001:db8:92::").unwrap().into(),
            ),
            RouteAttribute::Priority(1024),
            RouteAttribute::Oif(374),
            RouteAttribute::Encap(vec![
                RouteLwTunnelEncap::Seg6(RouteSeg6IpTunnel::Seg6(Seg6Header {
                    mode: Seg6Mode::Encap,
                    segments: vec![
                        Ipv6Addr::from_str("2001:db8::2").unwrap(),
                        Ipv6Addr::from_str("2001:db8::3").unwrap(),
                    ],
                    hmac: None,
                })),
                RouteLwTunnelEncap::Seg6(RouteSeg6IpTunnel::Src(
                    Ipv6Addr::from_str("2001:db8::8").unwrap(),
                )),
            ]),
            RouteAttribute::EncapType(RouteLwEncapType::Seg6),
            RouteAttribute::CacheInfo(RouteCacheInfo {
                clntref: 0,
                last_use: 0,
                expires: 0,
                error: 0,
                used: 0,
                id: 0,
                ts: 0,
                ts_age: 0,
            }),
            RouteAttribute::Preference(RoutePreference::Medium),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    // The kernel emits `RTA_ENCAP` without `NLA_F_NESTED` while the emitted
    // message carries the flag required by the kernel.
    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(expected, RouteMessage::parse(&buf).unwrap());
}

// nlmon capture of the kernel `RTM_NEWROUTE` reply (netlink header removed)
// on Linux 7.3.8 for `ip -6 route show 2001:db8:92::/64` in a new network
// namespace after:
//      ip link add nprc0 type dummy
//      ip link set nprc0 up
//      ip -6 route add 2001:db8:92::/64 encap seg6 mode encap \
//          tunsrc 2001:db8::8 segs 2001:db8::2,2001:db8::3 lookup 100 \
//          dev nprc0
#[test]
#[cfg(not(target_endian = "big"))]
fn test_encap_tunsrc_lookup() {
    let raw = vec![
        0x0a, 0x40, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x0f, 0x00, 0xfe, 0x00, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x92, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00,
        0x08, 0x00, 0x04, 0x00, 0x04, 0x00, 0x00, 0x00, 0x50, 0x00, 0x16, 0x00,
        0x30, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x01,
        0x01, 0x00, 0x00, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x20, 0x01, 0x0d, 0xb8,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x14, 0x00, 0x02, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x08, 0x00, 0x03, 0x00,
        0x64, 0x00, 0x00, 0x00, 0x06, 0x00, 0x15, 0x00, 0x05, 0x00, 0x00, 0x00,
        0x24, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Inet6,
            destination_prefix_length: 64,
            source_prefix_length: 0,
            tos: 0,
            table: 254,
            protocol: RouteProtocol::Boot,
            scope: RouteScope::Universe,
            kind: RouteType::Unicast,
            flags: RouteFlags::empty(),
        },
        attributes: vec![
            RouteAttribute::Table(254),
            RouteAttribute::Destination(
                Ipv6Addr::from_str("2001:db8:92::").unwrap().into(),
            ),
            RouteAttribute::Priority(1024),
            RouteAttribute::Oif(4),
            RouteAttribute::Encap(vec![
                RouteLwTunnelEncap::Seg6(RouteSeg6IpTunnel::Seg6(Seg6Header {
                    mode: Seg6Mode::Encap,
                    segments: vec![
                        Ipv6Addr::from_str("2001:db8::2").unwrap(),
                        Ipv6Addr::from_str("2001:db8::3").unwrap(),
                    ],
                    hmac: None,
                })),
                RouteLwTunnelEncap::Seg6(RouteSeg6IpTunnel::Src(
                    Ipv6Addr::from_str("2001:db8::8").unwrap(),
                )),
                RouteLwTunnelEncap::Seg6(RouteSeg6IpTunnel::Table(100)),
            ]),
            RouteAttribute::EncapType(RouteLwEncapType::Seg6),
            RouteAttribute::CacheInfo(RouteCacheInfo {
                clntref: 0,
                last_use: 0,
                expires: 0,
                error: 0,
                used: 0,
                id: 0,
                ts: 0,
                ts_age: 0,
            }),
            RouteAttribute::Preference(RoutePreference::Medium),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    // The kernel emits `RTA_ENCAP` without `NLA_F_NESTED` while the emitted
    // message carries the flag required by the kernel.
    let mut nested_raw = raw.clone();
    nested_raw[59] |= 0x80;
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, nested_raw);
}

// Setup:
//      ip link add nprc0 type dummy
//      ip link set nprc0 up
//      ip -6 route add 2001:db8:93::/64 encap seg6 mode encap hmac 1234 \
//          segs 2001:db8::2,2001:db8::3 dev nprc0
// nlmon capture(netlink message header removed) against command:
//      ip -6 route show 2001:db8:93::/64
#[test]
fn test_encap_hmac() {
    let raw = vec![
        0x0a, 0x40, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x0f, 0x00, 0xfe, 0x00, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x93, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00,
        0x08, 0x00, 0x04, 0x00, 0x76, 0x01, 0x00, 0x00, 0x5c, 0x00, 0x16, 0x00,
        0x58, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x09, 0x04, 0x01,
        0x01, 0x08, 0x00, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x20, 0x01, 0x0d, 0xb8,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x05, 0x26, 0x00, 0x00, 0x00, 0x00, 0x04, 0xd2, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x15, 0x00, 0x05, 0x00, 0x00, 0x00,
        0x24, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Inet6,
            destination_prefix_length: 64,
            source_prefix_length: 0,
            tos: 0,
            table: 254,
            protocol: RouteProtocol::Boot,
            scope: RouteScope::Universe,
            kind: RouteType::Unicast,
            flags: RouteFlags::empty(),
        },
        attributes: vec![
            RouteAttribute::Table(254),
            RouteAttribute::Destination(
                Ipv6Addr::from_str("2001:db8:93::").unwrap().into(),
            ),
            RouteAttribute::Priority(1024),
            RouteAttribute::Oif(374),
            RouteAttribute::Encap(vec![RouteLwTunnelEncap::Seg6(
                RouteSeg6IpTunnel::Seg6(Seg6Header {
                    mode: Seg6Mode::Encap,
                    segments: vec![
                        Ipv6Addr::from_str("2001:db8::2").unwrap(),
                        Ipv6Addr::from_str("2001:db8::3").unwrap(),
                    ],
                    hmac: Some(1234),
                }),
            )]),
            RouteAttribute::EncapType(RouteLwEncapType::Seg6),
            RouteAttribute::CacheInfo(RouteCacheInfo {
                clntref: 0,
                last_use: 0,
                expires: 0,
                error: 0,
                used: 0,
                id: 0,
                ts: 0,
                ts_age: 0,
            }),
            RouteAttribute::Preference(RoutePreference::Medium),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    // The kernel emits `RTA_ENCAP` without `NLA_F_NESTED` while the emitted
    // message carries the flag required by the kernel.
    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(expected, RouteMessage::parse(&buf).unwrap());
}

// Setup:
//      ip link add nprc0 type dummy
//      ip link set nprc0 up
// nlmon capture(netlink message header removed) of the request sent by:
//      ip -6 route add 2001:db8:94::/64 encap seg6 mode encap \
//          tunsrc 2001:db8::8 segs 2001:db8::2,2001:db8::3 lookup 100 \
//          dev nprc0
#[test]
fn test_encap_tunsrc_lookup_request() {
    let raw = vec![
        0x0a, 0x40, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x01, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x94, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0x00, 0x16, 0x80,
        0x30, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x01,
        0x01, 0x00, 0x00, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x20, 0x01, 0x0d, 0xb8,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x14, 0x00, 0x02, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x08, 0x00, 0x03, 0x00,
        0x64, 0x00, 0x00, 0x00, 0x06, 0x00, 0x15, 0x00, 0x05, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x04, 0x00, 0x76, 0x01, 0x00, 0x00,
    ];

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Inet6,
            destination_prefix_length: 64,
            source_prefix_length: 0,
            tos: 0,
            table: 254,
            protocol: RouteProtocol::Boot,
            scope: RouteScope::Universe,
            kind: RouteType::Unicast,
            flags: RouteFlags::empty(),
        },
        attributes: vec![
            RouteAttribute::Destination(
                Ipv6Addr::from_str("2001:db8:94::").unwrap().into(),
            ),
            RouteAttribute::Encap(vec![
                RouteLwTunnelEncap::Seg6(RouteSeg6IpTunnel::Seg6(Seg6Header {
                    mode: Seg6Mode::Encap,
                    segments: vec![
                        Ipv6Addr::from_str("2001:db8::2").unwrap(),
                        Ipv6Addr::from_str("2001:db8::3").unwrap(),
                    ],
                    hmac: None,
                })),
                RouteLwTunnelEncap::Seg6(RouteSeg6IpTunnel::Src(
                    Ipv6Addr::from_str("2001:db8::8").unwrap(),
                )),
                RouteLwTunnelEncap::Seg6(RouteSeg6IpTunnel::Table(100)),
            ]),
            RouteAttribute::EncapType(RouteLwEncapType::Seg6),
            RouteAttribute::Oif(374),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

// Setup:
//      ip link add dummy1 type dummy
//      ip link set dummy1 up
//      ip route add fe80::/32 encap seg6 mode inline \
//          segs fe80::1,fe80::2 dev dummy1
// wireshark capture(netlink message header removed) of nlmon against command:
//      ip -6 route show dev dummy1
#[test]
fn test_inline() {
    let raw = vec![
        0x0a, 0x20, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x01, 0x00, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x44, 0x00, 0x16, 0x80,
        0x40, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x04, 0x02,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfe, 0x80, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x06, 0x00, 0x15, 0x00, 0x05, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
    ];

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Inet6,
            destination_prefix_length: 32,
            source_prefix_length: 0,
            tos: 0,
            table: 254,
            protocol: RouteProtocol::Boot,
            scope: RouteScope::Universe,
            kind: RouteType::Unicast,
            flags: RouteFlags::empty(),
        },
        attributes: vec![
            RouteAttribute::Destination(
                Ipv6Addr::from_str("fe80::").unwrap().into(),
            ),
            RouteAttribute::Encap(vec![RouteLwTunnelEncap::Seg6(
                RouteSeg6IpTunnel::Seg6(Seg6Header {
                    mode: Seg6Mode::Inline,
                    segments: vec![
                        Ipv6Addr::from_str("fe80::1").unwrap(),
                        Ipv6Addr::from_str("fe80::2").unwrap(),
                        Ipv6Addr::UNSPECIFIED,
                    ],
                    hmac: None,
                }),
            )]),
            RouteAttribute::EncapType(RouteLwEncapType::Seg6),
            RouteAttribute::Oif(2),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

fn seg6_test_segments(count: u16) -> Vec<Ipv6Addr> {
    (1..=count)
        .map(|i| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i))
        .collect()
}

// Setup:
//      ip link add nprc0 type dummy
//      ip link set nprc0 up
// Raw RTM_NEWROUTE requests (iproute2 limits the encap attribute to 1024
// bytes) adding 2001:db8:a1::/64 with `encap seg6 mode encap` and segments
// 2001:db8::1 to 2001:db8::7f, and 2001:db8:a3::/64 with segments 2001:db8::1
// to 2001:db8::7d and HMAC key ID 1234. Linux 7.3 rejects 128 segments, or 126
// segments with HMAC, with EINVAL.
// The SEG6_IPTUNNEL_SRH of the nlmon capture of the kernel reply to:
//      ip -6 route show dev nprc0
#[test]
fn test_seg6_segment_count() {
    let mut raw_127 = vec![
        0x00, 0x08, 0x01, 0x00, // SEG6_IPTUNNEL_SRH, length 2048
        0x01, 0x00, 0x00, 0x00, // SEG6_IPTUN_MODE_ENCAP
        0x00, 0xfe, 0x04, 0x7e, // hdrlen 254, type 4, segments_left 126
        0x7e, 0x00, 0x00, 0x00, // first_segment 126, flags, tag
    ];
    for segment in seg6_test_segments(127).iter().rev() {
        raw_127.extend_from_slice(&segment.octets());
    }

    let mut raw_125_hmac = vec![
        0x08, 0x08, 0x01, 0x00, // SEG6_IPTUNNEL_SRH, length 2056
        0x01, 0x00, 0x00, 0x00, // SEG6_IPTUN_MODE_ENCAP
        0x00, 0xff, 0x04, 0x7c, // hdrlen 255, type 4, segments_left 124
        0x7c, 0x08, 0x00, 0x00, // first_segment 124, SR6_FLAG1_HMAC, tag
    ];
    for segment in seg6_test_segments(125).iter().rev() {
        raw_125_hmac.extend_from_slice(&segment.octets());
    }
    raw_125_hmac.extend_from_slice(&[
        0x05, 0x26, 0x00, 0x00, // SR6_TLV_HMAC, length 38, reserved
        0x00, 0x00, 0x04, 0xd2, // HMAC key ID 1234
    ]);
    raw_125_hmac.extend_from_slice(&[0u8; 32]);

    for (raw, count, hmac) in
        [(raw_127, 127, None), (raw_125_hmac, 125, Some(1234))]
    {
        let expected = RouteSeg6IpTunnel::Seg6(Seg6Header {
            mode: Seg6Mode::Encap,
            segments: seg6_test_segments(count),
            hmac,
        });

        assert_eq!(
            expected,
            RouteSeg6IpTunnel::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
        );

        let mut buf = Vec::new();
        expected.emit(&mut buf).unwrap();
        assert_eq!(buf, raw);
    }

    for (count, hmac) in [
        (0, None),
        (128, None),
        (0, Some(1234)),
        (126, Some(1234)),
        (127, Some(1234)),
        (128, Some(1234)),
    ] {
        let header = Seg6Header {
            mode: Seg6Mode::Encap,
            segments: seg6_test_segments(count),
            hmac,
        };

        let mut buf = vec![0xaa];
        let error = header.emit(&mut buf).unwrap_err();
        assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
        // Failed emission must roll back the buffer.
        assert_eq!(buf, vec![0xaa]);
    }
}
