// SPDX-License-Identifier: MIT
use std::net::{Ipv4Addr, Ipv6Addr};

use netlink_packet_core::{Emitable, Parseable};

use crate::{
    neighbour::{
        flags::NeighbourFlags, NeighbourAddress, NeighbourAttribute,
        NeighbourCacheInfo, NeighbourHeader, NeighbourMessage, NeighbourState,
    },
    route::RouteType,
    AddressFamily,
};

// wireshark capture(netlink message header removed) of nlmon against command:
//   ip -f bridge neighbour show
#[test]
fn test_bridge_neighbour_show() {
    let raw = vec![
        0x07, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x80, 0x00, 0x02, 0x00,
        0x0a, 0x00, 0x02, 0x00, 0x01, 0x00, 0x5e, 0x00, 0x00, 0x01, 0x00, 0x00,
    ];

    let expected = NeighbourMessage {
        header: NeighbourHeader {
            family: AddressFamily::Bridge,
            ifindex: 3,
            state: NeighbourState::Permanent,
            flags: NeighbourFlags::Own,
            kind: RouteType::Unspec,
        },
        attributes: vec![NeighbourAttribute::LinkLayerAddress(vec![
            1, 0, 94, 0, 0, 1,
        ])],
    };

    assert_eq!(expected, NeighbourMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

// nlmon capture of the kernel `RTM_NEWNEIGH` replies (netlink header removed)
// on Linux 7.3.8. The captures were triggered by:
//
//      ip link add vxfdb4 type vxlan id 42 dstport 4789 local 192.0.2.1
//      ip link add vxfdb6 type vxlan id 43 dstport 4789 local 2001:db8::1
//      bridge fdb add 02:00:00:00:00:01 dev vxfdb4 dst 198.51.100.1
//      bridge fdb add 02:00:00:00:00:02 dev vxfdb6 dst 2001:db8::2
//      bridge fdb show dev vxfdb4
//      bridge fdb show dev vxfdb6
#[cfg(not(target_endian = "big"))]
#[test]
fn test_bridge_neighbour_vxlan_fdb_ipv4_dst() {
    let raw: Vec<u8> = vec![
        0x07, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x02, 0x01,
        0x0a, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x08, 0x00, 0x01, 0x00, 0xc6, 0x33, 0x64, 0x01, 0x14, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x66, 0x00, 0x00, 0x00, 0x66, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    let expected = NeighbourMessage {
        header: NeighbourHeader {
            family: AddressFamily::Bridge,
            ifindex: 33,
            state: NeighbourState::Permanent | NeighbourState::NoArp,
            flags: NeighbourFlags::Own,
            kind: RouteType::Unicast,
        },
        attributes: vec![
            NeighbourAttribute::LinkLayerAddress(vec![2, 0, 0, 0, 0, 1]),
            NeighbourAttribute::Destination(NeighbourAddress::Inet(
                Ipv4Addr::new(198, 51, 100, 1),
            )),
            NeighbourAttribute::CacheInfo(NeighbourCacheInfo {
                confirmed: 0,
                used: 102,
                updated: 102,
                refcnt: 0,
            }),
        ],
    };

    assert_eq!(expected, NeighbourMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// See `test_bridge_neighbour_vxlan_fdb_ipv4_dst` for how it was captured.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_bridge_neighbour_vxlan_fdb_ipv6_dst() {
    let raw: Vec<u8> = vec![
        0x07, 0x00, 0x00, 0x00, 0x22, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x02, 0x01,
        0x0a, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
        0x14, 0x00, 0x01, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x14, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x65, 0x00, 0x00, 0x00, 0x65, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    let expected = NeighbourMessage {
        header: NeighbourHeader {
            family: AddressFamily::Bridge,
            ifindex: 34,
            state: NeighbourState::Permanent | NeighbourState::NoArp,
            flags: NeighbourFlags::Own,
            kind: RouteType::Unicast,
        },
        attributes: vec![
            NeighbourAttribute::LinkLayerAddress(vec![2, 0, 0, 0, 0, 2]),
            NeighbourAttribute::Destination(NeighbourAddress::Inet6(
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
            )),
            NeighbourAttribute::CacheInfo(NeighbourCacheInfo {
                confirmed: 0,
                used: 101,
                updated: 101,
                refcnt: 0,
            }),
        ],
    };

    assert_eq!(expected, NeighbourMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}
