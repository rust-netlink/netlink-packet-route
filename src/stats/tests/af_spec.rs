// SPDX-License-Identifier: MIT
use netlink_packet_core::{Emitable, ParseableParametrized};

use crate::{
    stats::{
        AfSpecStat, AfSpecStats, MplsLinkStats, StatsAttribute,
        StatsFilterMask, StatsHeader, StatsMessage, StatsMessageType,
    },
    AddressFamily,
};

// nlmon capture of the kernel `RTM_NEWSTATS` reply (netlink header removed)
// on Linux 7.2.14, trimmed to `IFLA_STATS_AF_SPEC`. The capture was
// triggered by:
//
//      modprobe mpls_router
//      ip stats show dev lo
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parsing_af_spec_mpls() {
    let raw: Vec<u8> = vec![
        0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1f, 0x00, 0x00, 0x00,
        0x54, 0x00, 0x05, 0x00, 0x50, 0x00, 0x1c, 0x00, 0x4c, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 1,
            filter_mask: StatsFilterMask::Link64
                | StatsFilterMask::LinkXstats
                | StatsFilterMask::LinkXstatsPort
                | StatsFilterMask::LinkOffloadXstats
                | StatsFilterMask::AfSpec,
        },
        attributes: vec![StatsAttribute::AfSpec(AfSpecStats(vec![
            AfSpecStat::Mpls(MplsLinkStats::default()),
        ]))],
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
// on Linux 7.3.8. The capture was triggered by:
//
//      modprobe mpls_router
//      modprobe mpls_iptunnel
//      sysctl -w net.mpls.platform_labels=1000
//      ip link add vmpls0 type veth peer name vmpls1
//      sysctl -w net.mpls.conf.vmpls1.input=1
//      ip addr add 192.0.2.1/24 dev vmpls0
//      ip link set vmpls0 up
//      ip link set vmpls1 up
//      ip neigh add 192.0.2.2 lladdr <MAC of vmpls1> dev vmpls0
//      ip route add 198.51.100.0/24 encap mpls 100 via 192.0.2.2 dev vmpls0
//      ping -c 3 198.51.100.1
//      ip stats show dev vmpls1 group afstats
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parsing_af_spec_mpls_with_64bit_pad() {
    let raw: Vec<u8> = vec![
        0x00, 0x00, 0x00, 0x00, 0x1d, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00,
        0x54, 0x00, 0x05, 0x00, 0x50, 0x00, 0x1c, 0x00, 0x4c, 0x00, 0x01, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 29,
            filter_mask: StatsFilterMask::AfSpec,
        },
        attributes: vec![StatsAttribute::AfSpec(AfSpecStats(vec![
            AfSpecStat::Mpls(MplsLinkStats {
                rx_packets: 3,
                rx_bytes: 264,
                rx_noroute: 3,
                ..Default::default()
            }),
        ]))],
    };

    assert_eq!(
        expected,
        StatsMessage::parse_with_param(&raw, StatsMessageType::NewStats)
            .unwrap()
    );

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);

    // Without CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS, the kernel inserts an
    // empty MPLS_STATS_UNSPEC attribute before MPLS_STATS_LINK whenever
    // that 8-byte aligns the counters. x86_64 never does, so craft it.
    let mut padded = raw[..20].to_vec();
    padded.extend_from_slice(&[0x04, 0x00, 0x00, 0x00]);
    padded.extend_from_slice(&raw[20..]);
    padded[12..14].copy_from_slice(&0x58u16.to_ne_bytes());
    padded[16..18].copy_from_slice(&0x54u16.to_ne_bytes());

    assert_eq!(
        expected,
        StatsMessage::parse_with_param(&padded, StatsMessageType::NewStats)
            .unwrap()
    );
}

#[test]
fn test_parsing_af_spec_mpls_with_extra_child_round_trips_opaquely() {
    let valid = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 1,
            filter_mask: StatsFilterMask::AfSpec,
        },
        attributes: vec![StatsAttribute::AfSpec(AfSpecStats(vec![
            AfSpecStat::Mpls(MplsLinkStats::default()),
        ]))],
    };
    let mut raw = Vec::new();
    valid.emit(&mut raw).unwrap();
    assert_eq!(raw.len(), 96);

    let mut extra = Vec::new();
    extra.extend_from_slice(&8u16.to_ne_bytes());
    extra.extend_from_slice(&2u16.to_ne_bytes());
    extra.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
    raw.extend_from_slice(&extra);
    raw[12..14].copy_from_slice(&92u16.to_ne_bytes());
    raw[16..18].copy_from_slice(&88u16.to_ne_bytes());

    let parsed =
        StatsMessage::parse_with_param(&raw, StatsMessageType::NewStats)
            .unwrap();
    match &parsed.attributes[0] {
        StatsAttribute::AfSpec(stats) => {
            assert_eq!(stats.0.len(), 1);
            assert!(matches!(stats.0[0], AfSpecStat::Other(_)));
        }
        other => panic!("expected AF_SPEC stats, got {other:?}"),
    }

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

// The capture of `test_parsing_af_spec_mpls_with_64bit_pad` with 8 bytes
// appended to `MPLS_STATS_LINK` and the enclosing lengths adjusted, as if
// a newer kernel had extended `struct mpls_link_stats`. The extra bytes are
// kept in `remains` and emitted back unchanged.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parsing_af_spec_mpls_with_trailing_bytes() {
    let raw: Vec<u8> = vec![
        0x00, 0x00, 0x00, 0x00, // family AF_UNSPEC, padding
        0x1d, 0x00, 0x00, 0x00, // ifindex 29
        0x10, 0x00, 0x00, 0x00, // filter_mask = AfSpec
        0x5c, 0x00, 0x05, 0x00, // IFLA_STATS_AF_SPEC
        0x58, 0x00, 0x1c, 0x00, // AF_MPLS
        0x54, 0x00, 0x01, 0x00, // MPLS_STATS_LINK
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_packets
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_packets
        0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_bytes
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_bytes
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_errors
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_errors
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_dropped
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_dropped
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_noroute
        0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, // trailing bytes
    ];

    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 29,
            filter_mask: StatsFilterMask::AfSpec,
        },
        attributes: vec![StatsAttribute::AfSpec(AfSpecStats(vec![
            AfSpecStat::Mpls(MplsLinkStats {
                rx_packets: 3,
                rx_bytes: 264,
                rx_noroute: 3,
                remains: vec![0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8],
                ..Default::default()
            }),
        ]))],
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

// The capture of `test_parsing_af_spec_mpls_with_64bit_pad` with
// `MPLS_STATS_LINK` truncated before `rx_noroute` and the enclosing lengths
// adjusted, as if sent by a kernel with a shorter `struct mpls_link_stats`.
// The missing field is zero filled.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parsing_short_af_spec_mpls() {
    let raw: Vec<u8> = vec![
        0x00, 0x00, 0x00, 0x00, // family AF_UNSPEC, padding
        0x1d, 0x00, 0x00, 0x00, // ifindex 29
        0x10, 0x00, 0x00, 0x00, // filter_mask = AfSpec
        0x4c, 0x00, 0x05, 0x00, // IFLA_STATS_AF_SPEC
        0x48, 0x00, 0x1c, 0x00, // AF_MPLS
        0x44, 0x00, 0x01, 0x00, // MPLS_STATS_LINK
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_packets
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_packets
        0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_bytes
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_bytes
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_errors
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_errors
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // rx_dropped
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tx_dropped
    ];

    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 29,
            filter_mask: StatsFilterMask::AfSpec,
        },
        attributes: vec![StatsAttribute::AfSpec(AfSpecStats(vec![
            AfSpecStat::Mpls(MplsLinkStats {
                rx_packets: 3,
                rx_bytes: 264,
                ..Default::default()
            }),
        ]))],
    };

    assert_eq!(
        expected,
        StatsMessage::parse_with_param(&raw, StatsMessageType::NewStats)
            .unwrap()
    );
}
