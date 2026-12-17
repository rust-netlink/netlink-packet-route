// SPDX-License-Identifier: MIT
use netlink_packet_core::{Emitable, ParseableParametrized};

use crate::{
    stats::{
        Bond3AdStats, BondXstat, LinkXstatGroup, StatsAttribute,
        StatsFilterMask, StatsHeader, StatsMessage, StatsMessageType,
    },
    AddressFamily,
};

// nlmon capture of the kernel `RTM_NEWSTATS` reply (netlink header removed)
// on Linux 7.2.14, trimmed to `IFLA_STATS_LINK_XSTATS`. The capture was
// triggered by:
//
//      ip link add bondstat0 type bond mode 802.3ad
//      ip link set bondstat0 up
//      ip stats show dev bondstat0
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parsing_bond_xstats() {
    let raw: Vec<u8> = vec![
        0x00, 0x00, 0x00, 0x00, 0x79, 0x05, 0x00, 0x00, 0x1f, 0x00, 0x00, 0x00,
        0x78, 0x00, 0x02, 0x00, 0x74, 0x00, 0x02, 0x00, 0x70, 0x00, 0x01, 0x00,
        0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 1401,
            filter_mask: StatsFilterMask::Link64
                | StatsFilterMask::LinkXstats
                | StatsFilterMask::LinkXstatsPort
                | StatsFilterMask::LinkOffloadXstats
                | StatsFilterMask::AfSpec,
        },
        attributes: vec![StatsAttribute::LinkXstats(vec![
            LinkXstatGroup::Bond(vec![BondXstat::ThreeAd(vec![
                Bond3AdStats::LacpduRx(0),
                Bond3AdStats::LacpduTx(0),
                Bond3AdStats::LacpduUnknownRx(0),
                Bond3AdStats::LacpduIllegalRx(0),
                Bond3AdStats::MarkerRx(0),
                Bond3AdStats::MarkerTx(0),
                Bond3AdStats::MarkerRespRx(0),
                Bond3AdStats::MarkerRespTx(0),
                Bond3AdStats::MarkerUnknownRx(0),
            ])]),
        ])],
    };

    assert_eq!(
        expected,
        StatsMessage::parse_with_param(&raw, StatsMessageType::NewStats)
            .unwrap()
    );

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// nlmon capture of the kernel `RTM_NEWSTATS` reply (netlink header removed)
// on Linux 7.3.8 for a port of an 802.3ad bond, triggered by:
//
//      ip link add bond0 type bond mode 802.3ad lacp_rate fast
//      ip link add bond1 type bond mode 802.3ad lacp_rate fast
//      ip link add veth0 type veth peer name veth1
//      ip link set veth0 master bond0
//      ip link set veth1 master bond1
//      ip link set bond0 up
//      ip link set bond1 up
//      sleep 5
//      ip stats show dev veth0 group xstats_slave subgroup bond
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parsing_bond_port_xstats() {
    let raw: Vec<u8> = vec![
        0x00, 0x00, 0x00, 0x00, // family AF_UNSPEC, padding
        0x09, 0x00, 0x00, 0x00, // ifindex 9
        0x04, 0x00, 0x00, 0x00, // filter_mask = LinkXstatsPort
        0x78, 0x00, 0x03, 0x00, // IFLA_STATS_LINK_XSTATS_SLAVE
        0x74, 0x00, 0x02, 0x00, // LINK_XSTATS_TYPE_BOND
        0x70, 0x00, 0x01, 0x00, // BOND_XSTATS_3AD
        0x0c, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 9,
            filter_mask: StatsFilterMask::LinkXstatsPort,
        },
        attributes: vec![StatsAttribute::LinkXstatsPort(vec![
            LinkXstatGroup::Bond(vec![BondXstat::ThreeAd(vec![
                Bond3AdStats::LacpduRx(7),
                Bond3AdStats::LacpduTx(6),
                Bond3AdStats::LacpduUnknownRx(0),
                Bond3AdStats::LacpduIllegalRx(0),
                Bond3AdStats::MarkerRx(0),
                Bond3AdStats::MarkerTx(0),
                Bond3AdStats::MarkerRespRx(0),
                Bond3AdStats::MarkerRespTx(0),
                Bond3AdStats::MarkerUnknownRx(0),
            ])]),
        ])],
    };

    assert_eq!(
        expected,
        StatsMessage::parse_with_param(&raw, StatsMessageType::NewStats)
            .unwrap()
    );

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}
