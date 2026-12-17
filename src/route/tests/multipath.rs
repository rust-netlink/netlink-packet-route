// SPDX-License-Identifier: MIT
use std::net::{Ipv4Addr, Ipv6Addr};

use netlink_packet_core::{DefaultNla, Emitable, Parseable};

use crate::{
    route::{
        flags::RouteFlags, RouteAttribute, RouteHeader, RouteIpTunnel,
        RouteIpTunnelFlags, RouteLwEncapType, RouteLwTunnelEncap, RouteMessage,
        RouteMfcStats, RouteNextHop, RouteNextHopAttribute, RouteNextHopFlags,
        RouteProtocol, RouteRealm, RouteScope, RouteType, RouteVia,
    },
    AddressFamily,
};

// wireshark capture(netlink message header removed) of nlmon against command:
//   ip route add 10.109.0.0/16 nexthop via 10.0.0.254 dev test-dummy weight 1
//       nexthop via 10.0.0.253 dev test-dummy weight 2
#[test]
fn test_route_multipath_two_nexthops() {
    let raw = vec![
        // rtmsg: family=AF_INET(2), dst_len=16, src_len=0, tos=0,
        //        table=main(254), proto=boot(3), scope=global(0),
        //        type=unicast(1), flags=0
        0x02, 0x10, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        // RTA_TABLE(0x0f)=254
        0x08, 0x00, 0x0f, 0x00, 0xfe, 0x00, 0x00, 0x00,
        // RTA_DST(0x01)=10.109.0.0
        0x08, 0x00, 0x01, 0x00, 0x0a, 0x6d, 0x00, 0x00,
        // RTA_MULTIPATH(0x09) with 2 nexthops:
        //   nexthop 0: len=16, flags=0, hops=0(weight=1), ifindex=17
        //              RTA_GATEWAY=10.0.0.254
        //   nexthop 1: len=16, flags=0, hops=1(weight=2), ifindex=17
        //              RTA_GATEWAY=10.0.0.253
        0x24, 0x00, 0x09, 0x00, 0x10, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x05, 0x00, 0x0a, 0x00, 0x00, 0xfe, 0x10, 0x00, 0x00, 0x01,
        0x11, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00, 0x0a, 0x00, 0x00, 0xfd,
    ];

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Inet,
            destination_prefix_length: 16,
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
            RouteAttribute::Destination(Ipv4Addr::new(10, 109, 0, 0).into()),
            RouteAttribute::MultiPath(vec![
                RouteNextHop {
                    flags: RouteNextHopFlags::empty(),
                    hops: 0,
                    interface_index: 17,
                    attributes: vec![RouteNextHopAttribute::Gateway(
                        Ipv4Addr::new(10, 0, 0, 254).into(),
                    )],
                },
                RouteNextHop {
                    flags: RouteNextHopFlags::empty(),
                    hops: 1,
                    interface_index: 17,
                    attributes: vec![RouteNextHopAttribute::Gateway(
                        Ipv4Addr::new(10, 0, 0, 253).into(),
                    )],
                },
            ]),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// wireshark capture(netlink message header removed) of nlmon against command:
/* python3 -c 'import socket, struct, signal
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.setsockopt(socket.IPPROTO_IPV6, 200, 1)  # MRT6_INIT
s.setsockopt(socket.IPPROTO_IPV6, 202, struct.pack("=HBBHxxI", 0, 0, 1, 1, 0))  # MRT6_ADD_MIF: mif 0 = lo
sin6 = lambda a: struct.pack("=HHI16sI", socket.AF_INET6, 0, 0, socket.inet_pton(socket.AF_INET6, a), 0)
s.setsockopt(socket.IPPROTO_IPV6, 204, sin6("2001:db8::1") + sin6("ff0e::1") + bytes(36))  # MRT6_ADD_MFC, empty oif set
signal.pause()'
*/
#[test]
fn test_route_multipath_zero_nexthops() {
    let raw = vec![
        // rtmsg: family=RTNL_FAMILY_IP6MR(0x81), dst_len=128, src_len=128,
        //        tos=0, table=main(254), proto=mrouted(17), scope=global(0),
        //        type=multicast(5), flags=0
        0x81, 0x80, 0x80, 0x00, 0xfe, 0x11, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00,
        // RTA_TABLE(0x0f)=254
        0x08, 0x00, 0x0f, 0x00, 0xfe, 0x00, 0x00, 0x00,
        // RTA_SRC(0x02)=2001:db8::1
        0x14, 0x00, 0x02, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        // RTA_DST(0x01)=ff0e::1
        0x14, 0x00, 0x01, 0x00, 0xff, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        // RTA_IIF(0x03)=1
        0x08, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00,
        // RTA_MULTIPATH(0x09), empty
        0x04, 0x00, 0x09, 0x00,
        // RTA_MFC_STATS(0x11): packets=0, bytes=0, wrong_if=0
        0x1c, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, // RTA_EXPIRES(0x17)=100
        0x0c, 0x00, 0x17, 0x00, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Other(0x81),
            destination_prefix_length: 128,
            source_prefix_length: 128,
            tos: 0,
            table: 254,
            protocol: RouteProtocol::Mrouted,
            scope: RouteScope::Universe,
            kind: RouteType::Multicast,
            flags: RouteFlags::empty(),
        },
        attributes: vec![
            RouteAttribute::Table(254),
            RouteAttribute::Source(
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(),
            ),
            RouteAttribute::Destination(
                Ipv6Addr::new(0xff0e, 0, 0, 0, 0, 0, 0, 1).into(),
            ),
            RouteAttribute::Iif(1),
            RouteAttribute::MultiPath(vec![]),
            RouteAttribute::MfcStats(RouteMfcStats {
                bytes: 0,
                packets: 0,
                wrong_if: 0,
            }),
            RouteAttribute::MulticastExpires(100),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_next_hop_length_over_u16_is_rejected() {
    let nh = RouteNextHop {
        flags: RouteNextHopFlags::empty(),
        hops: 0,
        interface_index: 1,
        attributes: vec![
            RouteNextHopAttribute::Other(DefaultNla::new(
                0x1234,
                vec![0; 40000],
            )),
            RouteNextHopAttribute::Other(DefaultNla::new(
                0x1234,
                vec![0; 40000],
            )),
        ],
    };

    let mut out = vec![0xaa];
    let error = nh.emit(&mut out).unwrap_err();
    assert!(error.is_too_large());
    assert_eq!(out, vec![0xaa]);
}

fn push_nla(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let length = u16::try_from(value.len() + 4).unwrap();
    out.extend_from_slice(&length.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

// The nested `RTA_VIA` and `RTA_FLOW` payloads reuse the shapes emitted by
// the kernel for the real captures in `tests/via.rs` and `tests/realm.rs`.
// `RTA_OIF` is route-level only, and the unknown attribute checks that a
// future kernel addition round-trips without being rejected.
#[test]
fn test_route_multipath_preserves_other_attributes() {
    let mut next_hop = Vec::new();
    next_hop.extend_from_slice(&0u16.to_ne_bytes()); // rtnh_len, patched below
    next_hop.push(0); // rtnh_flags
    next_hop.push(0); // rtnh_hops
    next_hop.extend_from_slice(&17u32.to_ne_bytes()); // rtnh_ifindex

    let via = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0);
    let mut via_value = u16::from(u8::from(AddressFamily::Inet6))
        .to_ne_bytes()
        .to_vec();
    via_value.extend_from_slice(&via.octets());
    push_nla(&mut next_hop, 18, &via_value); // RTA_VIA
    push_nla(&mut next_hop, 11, &((250u32 << 16) | 254).to_ne_bytes()); // RTA_FLOW
    push_nla(&mut next_hop, 4, &1u32.to_ne_bytes()); // RTA_OIF
    push_nla(&mut next_hop, 0x1234, &[0xaa, 0xbb, 0xcc, 0xdd]);

    let next_hop_len = u16::try_from(next_hop.len()).unwrap();
    next_hop[0..2].copy_from_slice(&next_hop_len.to_ne_bytes());

    let mut raw = vec![
        // rtmsg: AF_INET(2), dst_len=24, table=main(254),
        //        proto=boot(3), scope=global(0), type=unicast(1)
        0x02, 0x18, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ];
    push_nla(&mut raw, 15, &254u32.to_ne_bytes()); // RTA_TABLE
    push_nla(&mut raw, 1, &[10, 109, 0, 0]); // RTA_DST
    push_nla(&mut raw, 9, &next_hop); // RTA_MULTIPATH

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Inet,
            destination_prefix_length: 24,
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
            RouteAttribute::Destination(Ipv4Addr::new(10, 109, 0, 0).into()),
            RouteAttribute::MultiPath(vec![RouteNextHop {
                flags: RouteNextHopFlags::empty(),
                hops: 0,
                interface_index: 17,
                attributes: vec![
                    RouteNextHopAttribute::Via(RouteVia::Inet6(via)),
                    RouteNextHopAttribute::Realm(RouteRealm::new(250, 254)),
                    RouteNextHopAttribute::Other(DefaultNla::new(
                        4,
                        1u32.to_ne_bytes().to_vec(),
                    )),
                    RouteNextHopAttribute::Other(DefaultNla::new(
                        0x1234,
                        vec![0xaa, 0xbb, 0xcc, 0xdd],
                    )),
                ],
            }]),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut emitted = Vec::new();
    expected.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

// The encapsulation attributes below reuse the per-next-hop attribute shapes
// from the real `tests/ip_tunnel.rs` capture. `RTA_ENCAP_TYPE` is deliberately
// placed after `RTA_ENCAP`, matching kernel emission order.
#[test]
fn test_route_multipath_encap_type_after_encap() {
    let mut encap = Vec::new();
    push_nla(&mut encap, 1, &200u64.to_be_bytes()); // LWTUNNEL_IP_ID
    push_nla(&mut encap, 2, &[10, 0, 0, 3]); // LWTUNNEL_IP_DST
    push_nla(&mut encap, 3, &[10, 0, 0, 1]); // LWTUNNEL_IP_SRC
    push_nla(&mut encap, 5, &[8]); // LWTUNNEL_IP_TOS
    push_nla(&mut encap, 4, &[64]); // LWTUNNEL_IP_TTL
    push_nla(&mut encap, 6, &5u16.to_be_bytes()); // LWTUNNEL_IP_FLAGS

    let mut next_hop = Vec::new();
    next_hop.extend_from_slice(&0u16.to_ne_bytes()); // rtnh_len, patched below
    next_hop.push(0); // rtnh_flags
    next_hop.push(0); // rtnh_hops
    next_hop.extend_from_slice(&17u32.to_ne_bytes()); // rtnh_ifindex
    push_nla(&mut next_hop, 22, &encap); // RTA_ENCAP
    push_nla(&mut next_hop, 21, &2u16.to_ne_bytes()); // RTA_ENCAP_TYPE=IP

    let next_hop_len = u16::try_from(next_hop.len()).unwrap();
    next_hop[0..2].copy_from_slice(&next_hop_len.to_ne_bytes());

    let mut raw = vec![
        // rtmsg: AF_INET(2), dst_len=24, table=main(254),
        //        protocol=boot(3), scope=global(0), type=unicast(1)
        0x02, 0x18, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ];
    push_nla(&mut raw, 15, &254u32.to_ne_bytes()); // RTA_TABLE
    push_nla(&mut raw, 1, &[10, 109, 0, 0]); // RTA_DST
    push_nla(&mut raw, 9, &next_hop); // RTA_MULTIPATH

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Inet,
            destination_prefix_length: 24,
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
            RouteAttribute::Destination(Ipv4Addr::new(10, 109, 0, 0).into()),
            RouteAttribute::MultiPath(vec![RouteNextHop {
                flags: RouteNextHopFlags::empty(),
                hops: 0,
                interface_index: 17,
                attributes: vec![
                    RouteNextHopAttribute::Encap(vec![
                        RouteLwTunnelEncap::Ip(RouteIpTunnel::Id(200)),
                        RouteLwTunnelEncap::Ip(RouteIpTunnel::Destination(
                            Ipv4Addr::new(10, 0, 0, 3),
                        )),
                        RouteLwTunnelEncap::Ip(RouteIpTunnel::Source(
                            Ipv4Addr::new(10, 0, 0, 1),
                        )),
                        RouteLwTunnelEncap::Ip(RouteIpTunnel::Tos(8)),
                        RouteLwTunnelEncap::Ip(RouteIpTunnel::Ttl(64)),
                        RouteLwTunnelEncap::Ip(RouteIpTunnel::Flags(
                            RouteIpTunnelFlags::Key
                                | RouteIpTunnelFlags::Checksum,
                        )),
                    ]),
                    RouteNextHopAttribute::EncapType(RouteLwEncapType::Ip),
                ],
            }]),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut emitted = Vec::new();
    expected.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

// nlmon capture of the kernel RTM_NEWROUTE reply to `ip -f mpls route show`
// on Linux 7.3.8, after:
//   ip -f mpls route add 100 nexthop as 200 via inet6 2001:db8:1::2 dev mp0 \
//       nexthop as 201/202 via inet 192.0.2.1 dev mp1
#[cfg(any(target_os = "linux", target_os = "fuchsia"))]
#[cfg(target_endian = "little")]
#[test]
fn test_route_multipath_mpls_next_hops() {
    use crate::route::{MplsLabel, RouteAddress};

    #[rustfmt::skip]
    let raw = vec![
        0x1c, 0x14, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x01, 0x00, 0x00, 0x06, 0x41, 0x00, // RTA_DST 100
        0x4c, 0x00, 0x09, 0x00, // RTA_MULTIPATH
        0x28, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, // mp0
        0x08, 0x00, 0x13, 0x00, 0x00, 0x0c, 0x81, 0x00, // RTA_NEWDST 200
        0x16, 0x00, 0x12, 0x00, 0x0a, 0x00, // RTA_VIA AF_INET6
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
        0x20, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, // mp1
        0x0c, 0x00, 0x13, 0x00, // RTA_NEWDST 201/202
        0x00, 0x0c, 0x90, 0x00, 0x00, 0x0c, 0xa1, 0x00,
        0x0a, 0x00, 0x12, 0x00, 0x02, 0x00, // RTA_VIA AF_INET
        0xc0, 0x00, 0x02, 0x01, 0x00, 0x00,
    ];

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Mpls,
            destination_prefix_length: 20,
            source_prefix_length: 0,
            tos: 0,
            table: 254,
            protocol: RouteProtocol::Boot,
            scope: RouteScope::Universe,
            kind: RouteType::Unicast,
            flags: RouteFlags::empty(),
        },
        attributes: vec![
            RouteAttribute::Destination(RouteAddress::Mpls(MplsLabel::new(
                100, 0, true, 0,
            ))),
            RouteAttribute::MultiPath(vec![
                RouteNextHop {
                    flags: RouteNextHopFlags::empty(),
                    hops: 0,
                    interface_index: 7,
                    attributes: vec![
                        RouteNextHopAttribute::NewDestinationLabels(vec![
                            MplsLabel::new(200, 0, true, 0),
                        ]),
                        RouteNextHopAttribute::Via(RouteVia::Inet6(
                            Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 2),
                        )),
                    ],
                },
                RouteNextHop {
                    flags: RouteNextHopFlags::empty(),
                    hops: 0,
                    interface_index: 8,
                    attributes: vec![
                        RouteNextHopAttribute::NewDestinationLabels(vec![
                            MplsLabel::new(201, 0, false, 0),
                            MplsLabel::new(202, 0, true, 0),
                        ]),
                        RouteNextHopAttribute::Via(RouteVia::Inet(
                            Ipv4Addr::new(192, 0, 2, 1),
                        )),
                    ],
                },
            ]),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut emitted = Vec::new();
    expected.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}
