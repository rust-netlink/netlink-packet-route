// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    DefaultNla, Emitable, Nla, NlaBuffer, Parseable, ParseableParametrized,
    NLA_F_NESTED,
};

use crate::{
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
        message_type: StatsMessageType::NewStats,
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
        message_type: StatsMessageType::NewStats,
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

// Synthetic data matching kernel layout: RTM_NEWSTATS
// (ifindex=1, filter_mask=0x08) with IFLA_STATS_LINK_OFFLOAD_XSTATS
// containing L3_STATS (struct rtnl_hw_stats64, 72 bytes).
// TODO: replace with real nlmon capture.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parsing_offload_l3_stats() {
    let raw: Vec<u8> = {
        let mut v = vec![
            0x00, 0x00, 0x00, 0x00, // family=0, pad=0
            0x01, 0x00, 0x00, 0x00, // ifindex=1
            0x08, 0x00, 0x00, 0x00, // filter_mask=0x08
        ];
        // NLA: IFLA_STATS_LINK_OFFLOAD_XSTATS(type=4), len=80
        // Inner: L3_STATS(type=3), len=76 (hdr=4 + 72 payload)
        let l3_nla_len: u16 = 76;
        let outer_nla_len: u16 = 80;
        v.extend_from_slice(&outer_nla_len.to_ne_bytes());
        v.extend_from_slice(&4u16.to_ne_bytes()); // type=4
        v.extend_from_slice(&l3_nla_len.to_ne_bytes());
        v.extend_from_slice(&3u16.to_ne_bytes()); // type=3
                                                  // struct rtnl_hw_stats64 (72
                                                  // bytes)
                                                  // rx_packets=100,
                                                  // tx_packets=200, rest zero
        v.extend_from_slice(&100u64.to_ne_bytes());
        v.extend_from_slice(&200u64.to_ne_bytes());
        v.extend_from_slice(&[0u8; 56]); // remaining 7 fields
        v
    };

    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 1,
            filter_mask: StatsFilterMask::LinkOffloadXstats,
        },
        attributes: vec![StatsAttribute::LinkOffloadXstats(vec![
            OffloadXstat::L3Stats(HwStats64 {
                rx_packets: 100,
                tx_packets: 200,
                ..Default::default()
            }),
        ])],
        message_type: StatsMessageType::NewStats,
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
