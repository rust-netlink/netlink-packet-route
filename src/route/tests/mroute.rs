// SPDX-License-Identifier: MIT
use std::net::Ipv4Addr;

use netlink_packet_core::{Emitable, Parseable};

use crate::{
    route::{
        flags::RouteFlags, RouteAttribute, RouteHeader, RouteMessage,
        RouteMfcStats, RouteNextHop, RouteNextHopFlags, RouteProtocol,
        RouteScope, RouteType,
    },
    AddressFamily,
};

// nlmon capture of the kernel `RTM_NEWROUTE` reply (netlink header removed)
// on Linux 7.3.8 for `ip mroute show`, with a multicast forwarding cache
// entry added through the mroute socket of an `IPPROTO_IGMP` raw socket:
//   ip link add mrin0 type dummy; ip link add mrout0 type dummy
//   MRT_INIT
//   MRT_ADD_VIF vif 0 = mrin0 (ifindex 35), vif 1 = mrout0 (ifindex 36)
//   MRT_ADD_MFC origin 198.51.100.1, group 232.1.1.1, parent vif 0,
//               ttl 1 on vif 1
#[test]
#[cfg(not(target_endian = "big"))]
fn test_ipmr_route() {
    let raw = vec![
        // rtmsg: family=RTNL_FAMILY_IPMR(0x80), dst_len=32, src_len=32,
        //        tos=0, table=default(253), proto=mrouted(17),
        //        scope=global(0), type=multicast(5), flags=0
        0x80, 0x20, 0x20, 0x00, 0xfd, 0x11, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00,
        // RTA_TABLE(0x0f)=253
        0x08, 0x00, 0x0f, 0x00, 0xfd, 0x00, 0x00, 0x00,
        // RTA_SRC(0x02)=198.51.100.1
        0x08, 0x00, 0x02, 0x00, 0xc6, 0x33, 0x64, 0x01,
        // RTA_DST(0x01)=232.1.1.1
        0x08, 0x00, 0x01, 0x00, 0xe8, 0x01, 0x01, 0x01,
        // RTA_IIF(0x03)=35
        0x08, 0x00, 0x03, 0x00, 0x23, 0x00, 0x00, 0x00,
        // RTA_MULTIPATH(0x09): len=8, flags=0, hops=1, ifindex=36
        0x0c, 0x00, 0x09, 0x00, 0x08, 0x00, 0x00, 0x01, 0x24, 0x00, 0x00, 0x00,
        // RTA_MFC_STATS(0x11): packets=0, bytes=0, wrong_if=0
        0x1c, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, // RTA_EXPIRES(0x17)=110
        0x0c, 0x00, 0x17, 0x00, 0x6e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Other(0x80),
            destination_prefix_length: 32,
            source_prefix_length: 32,
            tos: 0,
            table: 253,
            protocol: RouteProtocol::Mrouted,
            scope: RouteScope::Universe,
            kind: RouteType::Multicast,
            flags: RouteFlags::empty(),
        },
        attributes: vec![
            RouteAttribute::Table(253),
            RouteAttribute::Source(Ipv4Addr::new(198, 51, 100, 1).into()),
            RouteAttribute::Destination(Ipv4Addr::new(232, 1, 1, 1).into()),
            RouteAttribute::Iif(35),
            RouteAttribute::MultiPath(vec![RouteNextHop {
                flags: RouteNextHopFlags::empty(),
                hops: 1,
                interface_index: 36,
                attributes: vec![],
            }]),
            RouteAttribute::MfcStats(RouteMfcStats {
                packets: 0,
                bytes: 0,
                wrong_if: 0,
            }),
            RouteAttribute::MulticastExpires(110),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}
