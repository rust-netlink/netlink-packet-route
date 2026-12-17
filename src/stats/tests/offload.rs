// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    DefaultNla, Emitable, Nla, NlaBuffer, Parseable, ParseableParametrized,
    NLA_F_NESTED,
};

use crate::{
    link::Stats64,
    stats::{
        HwStats64, HwStatsInfo, HwStatsInfoEntry, OffloadXstat, StatsAttribute,
        StatsFilterMask, StatsHeader, StatsMessage, StatsMessageType,
    },
    AddressFamily,
};

// nlmon capture of the kernel reply of `ip stats show dev brcap0`, trimmed
// to `IFLA_STATS_LINK_OFFLOAD_XSTATS`.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parsing_offload_xstats() {
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, 0x6a, 0x04, 0x00, 0x00, 0x1f, 0x00, 0x00, 0x00,
        0x1c, 0x00, 0x04, 0x00, 0x18, 0x00, 0x02, 0x80, 0x14, 0x00, 0x03, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 0x046a,
            filter_mask: StatsFilterMask::Link64
                | StatsFilterMask::LinkXstats
                | StatsFilterMask::LinkXstatsPort
                | StatsFilterMask::LinkOffloadXstats
                | StatsFilterMask::AfSpec,
        },
        attributes: vec![StatsAttribute::LinkOffloadXstats(vec![
            OffloadXstat::HwStatsInfo(vec![HwStatsInfoEntry::L3Stats(
                HwStatsInfo {
                    request: Some(false),
                    used: Some(false),
                },
            )]),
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

// Linux 7.3.8 nlmon reply to `ip stats show dev dummy0 group offload
// subgroup hw_stats_info` with l3_stats on. Add a second, unknown index
// and adjust the two enclosing lengths.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parsing_hw_stats_info_with_unknown_entry() {
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
        0x28, 0x00, 0x04, 0x00, // IFLA_STATS_LINK_OFFLOAD_XSTATS
        0x24, 0x00, 0x02, 0x80, // IFLA_OFFLOAD_XSTATS_HW_S_INFO
        0x14, 0x00, 0x03, 0x80, // IFLA_OFFLOAD_XSTATS_L3_STATS
        0x05, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, // request
        0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, // used
        0x0c, 0x00, 0x04, 0x80, // unknown offload type
        0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 6,
            filter_mask: StatsFilterMask::LinkOffloadXstats,
        },
        attributes: vec![StatsAttribute::LinkOffloadXstats(vec![
            OffloadXstat::HwStatsInfo(vec![
                HwStatsInfoEntry::L3Stats(HwStatsInfo {
                    request: Some(true),
                    used: Some(false),
                }),
                HwStatsInfoEntry::Other(DefaultNla::new(
                    4 | NLA_F_NESTED,
                    raw[44..].to_vec(),
                )),
            ]),
        ])],
    };

    let parsed =
        StatsMessage::parse_with_param(&raw, StatsMessageType::NewStats)
            .unwrap();
    assert_eq!(parsed, expected);
    let mut buf = Vec::new();
    parsed.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[cfg(not(target_endian = "big"))]
#[test]
fn test_hw_stats_info_preserves_unsupported_l3_fields() {
    // Replace USED in the captured L3 entry with a duplicate or unknown field.
    let mut raw = [
        0x14, 0x00, 0x03, 0x80, 0x05, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for kind in [1, 4] {
        raw[14] = kind;
        let parsed =
            HwStatsInfoEntry::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
        assert_eq!(
            parsed,
            HwStatsInfoEntry::Other(DefaultNla::new(
                3 | NLA_F_NESTED,
                raw[4..].to_vec(),
            ))
        );
        let mut buf = Vec::new();
        parsed.emit(&mut buf).unwrap();
        assert_eq!(buf, raw);
    }
}

// nlmon capture of the kernel `RTM_NEWSTATS` reply (netlink header removed)
// on Linux 7.3.8, with netdevsim reporting L3 HW stats for dummy1:
//
//      modprobe netdevsim
//      echo "4711 1" > /sys/bus/netdevsim/new_device
//      ip link add dummy1 type dummy
//      ip link set dummy1 up
//      cat /sys/class/net/dummy1/ifindex > \
//          /sys/kernel/debug/netdevsim/netdevsim4711/hwstats/l3/enable_ifindex
//      ip stats set dev dummy1 l3_stats on
//      sleep 1
//      ip stats show dev dummy1 group offload subgroup l3_stats
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parsing_offload_l3_stats() {
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, // family AF_UNSPEC, padding
        0x05, 0x00, 0x00, 0x00, // ifindex 5
        0x08, 0x00, 0x00, 0x00, // filter_mask = LinkOffloadXstats
        0x68, 0x00, 0x04, 0x00, // IFLA_STATS_LINK_OFFLOAD_XSTATS
        0x18, 0x00, 0x02, 0x80, // IFLA_OFFLOAD_XSTATS_HW_S_INFO
        0x14, 0x00, 0x03, 0x80, // IFLA_OFFLOAD_XSTATS_L3_STATS
        0x05, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, // request = true
        0x05, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, // used = true
        0x4c, 0x00, 0x03, 0x00, // IFLA_OFFLOAD_XSTATS_L3_STATS
        0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_packets
        0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_packets
        0x84, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_bytes
        0x8c, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_bytes
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_errors
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_errors
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_dropped
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_dropped
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // multicast
    ];

    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 5,
            filter_mask: StatsFilterMask::LinkOffloadXstats,
        },
        attributes: vec![StatsAttribute::LinkOffloadXstats(vec![
            OffloadXstat::HwStatsInfo(vec![HwStatsInfoEntry::L3Stats(
                HwStatsInfo {
                    request: Some(true),
                    used: Some(true),
                },
            )]),
            OffloadXstat::L3Stats(HwStats64 {
                rx_packets: 9,
                tx_packets: 18,
                rx_bytes: 900,
                tx_bytes: 2700,
                ..Default::default()
            }),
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

// Linux 7.3.8 nlmon reply to `ip stats show dev veth0 group offload`, with
// `IFLA_OFFLOAD_XSTATS_CPU_HIT` inserted before
// `IFLA_OFFLOAD_XSTATS_HW_S_INFO` (the kernel emits CPU_HIT first) and the
// enclosing length adjusted. CPU_HIT is only reported by drivers
// implementing `ndo_has_offload_stats` (mlxsw, mlx5, nfp, ice, octeontx2,
// dpaa2), so its `struct rtnl_link_stats64` payload is the
// `IFLA_STATS_LINK_64` value captured by `ip stats show dev veth0 group link`.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parsing_offload_cpu_hit_stats() {
    let mut raw = vec![
        0x00, 0x00, 0x00, 0x00, // family AF_UNSPEC, padding
        0x09, 0x00, 0x00, 0x00, // ifindex 9
        0x08, 0x00, 0x00, 0x00, // filter_mask = LinkOffloadXstats
        0xe8, 0x00, 0x04, 0x00, // IFLA_STATS_LINK_OFFLOAD_XSTATS
        0xcc, 0x00, 0x01, 0x00, // IFLA_OFFLOAD_XSTATS_CPU_HIT
        0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_packets
        0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_packets
        0x68, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_bytes
        0xec, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_bytes
    ];
    // The other 21 counters of `struct rtnl_link_stats64` are zero.
    raw.extend_from_slice(&[0u8; 168]);
    raw.extend_from_slice(&[
        0x18, 0x00, 0x02, 0x80, // IFLA_OFFLOAD_XSTATS_HW_S_INFO
        0x14, 0x00, 0x03, 0x80, // IFLA_OFFLOAD_XSTATS_L3_STATS
        0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, // request = false
        0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, // used = false
    ]);

    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 9,
            filter_mask: StatsFilterMask::LinkOffloadXstats,
        },
        attributes: vec![StatsAttribute::LinkOffloadXstats(vec![
            OffloadXstat::CpuHit(Stats64 {
                rx_packets: 13,
                tx_packets: 12,
                rx_bytes: 1384,
                tx_bytes: 1260,
                ..Default::default()
            }),
            OffloadXstat::HwStatsInfo(vec![HwStatsInfoEntry::L3Stats(
                HwStatsInfo {
                    request: Some(false),
                    used: Some(false),
                },
            )]),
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

// The capture of `test_parsing_offload_l3_stats` with 8 bytes appended to
// `IFLA_OFFLOAD_XSTATS_L3_STATS` and the enclosing length adjusted, as if
// a newer kernel had extended `struct rtnl_hw_stats64`. The extra bytes are
// kept in `remains` and emitted back unchanged.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parsing_offload_l3_stats_with_trailing_bytes() {
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, // family AF_UNSPEC, padding
        0x05, 0x00, 0x00, 0x00, // ifindex 5
        0x08, 0x00, 0x00, 0x00, // filter_mask = LinkOffloadXstats
        0x70, 0x00, 0x04, 0x00, // IFLA_STATS_LINK_OFFLOAD_XSTATS
        0x18, 0x00, 0x02, 0x80, // IFLA_OFFLOAD_XSTATS_HW_S_INFO
        0x14, 0x00, 0x03, 0x80, // IFLA_OFFLOAD_XSTATS_L3_STATS
        0x05, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, // request = true
        0x05, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, // used = true
        0x54, 0x00, 0x03, 0x00, // IFLA_OFFLOAD_XSTATS_L3_STATS
        0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_packets
        0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_packets
        0x84, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_bytes
        0x8c, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_bytes
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_errors
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_errors
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_dropped
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_dropped
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // multicast
        0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, // trailing bytes
    ];

    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 5,
            filter_mask: StatsFilterMask::LinkOffloadXstats,
        },
        attributes: vec![StatsAttribute::LinkOffloadXstats(vec![
            OffloadXstat::HwStatsInfo(vec![HwStatsInfoEntry::L3Stats(
                HwStatsInfo {
                    request: Some(true),
                    used: Some(true),
                },
            )]),
            OffloadXstat::L3Stats(HwStats64 {
                rx_packets: 9,
                tx_packets: 18,
                rx_bytes: 900,
                tx_bytes: 2700,
                remains: vec![0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8],
                ..Default::default()
            }),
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

// The capture of `test_parsing_offload_l3_stats` with
// `IFLA_OFFLOAD_XSTATS_L3_STATS` truncated before `tx_bytes` and the
// enclosing length adjusted, as if sent by a kernel with a shorter
// `struct rtnl_hw_stats64`. The missing fields are zero filled.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parsing_short_offload_l3_stats() {
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, // family AF_UNSPEC, padding
        0x05, 0x00, 0x00, 0x00, // ifindex 5
        0x08, 0x00, 0x00, 0x00, // filter_mask = LinkOffloadXstats
        0x38, 0x00, 0x04, 0x00, // IFLA_STATS_LINK_OFFLOAD_XSTATS
        0x18, 0x00, 0x02, 0x80, // IFLA_OFFLOAD_XSTATS_HW_S_INFO
        0x14, 0x00, 0x03, 0x80, // IFLA_OFFLOAD_XSTATS_L3_STATS
        0x05, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, // request = true
        0x05, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, // used = true
        0x1c, 0x00, 0x03, 0x00, // IFLA_OFFLOAD_XSTATS_L3_STATS
        0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_packets
        0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_packets
        0x84, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_bytes
    ];

    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 5,
            filter_mask: StatsFilterMask::LinkOffloadXstats,
        },
        attributes: vec![StatsAttribute::LinkOffloadXstats(vec![
            OffloadXstat::HwStatsInfo(vec![HwStatsInfoEntry::L3Stats(
                HwStatsInfo {
                    request: Some(true),
                    used: Some(true),
                },
            )]),
            OffloadXstat::L3Stats(HwStats64 {
                rx_packets: 9,
                tx_packets: 18,
                rx_bytes: 900,
                ..Default::default()
            }),
        ])],
    };

    assert_eq!(
        expected,
        StatsMessage::parse_with_param(&raw, StatsMessageType::NewStats)
            .unwrap()
    );
}
