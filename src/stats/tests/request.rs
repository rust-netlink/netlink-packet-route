// SPDX-License-Identifier: MIT
#![cfg(not(target_endian = "big"))]
use netlink_packet_core::{
    DefaultNla, Emitable, NetlinkHeader, NetlinkMessage, NetlinkPayload, Nla,
    NlaBuffer, Parseable, ParseableParametrized,
};

use crate::{
    stats::{
        AfSpecStats, HwStatsInfo, HwStatsInfoEntry, OffloadXstat,
        OffloadXstatsFilterMask, StatsAttribute, StatsFilterMask,
        StatsGetFilter, StatsHeader, StatsMessage, StatsMessageType,
    },
    AddressFamily, RouteNetlinkMessage,
};

// nlmon capture of the `RTM_GETSTATS` request (netlink header removed) on
// Linux 7.2.14 triggered by:
//
//      ip stats show dev dummy0 group offload subgroup hw_stats_info
#[test]
fn test_parsing_filtered_getstats_request() {
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, // family AF_UNSPEC, padding
        0x03, 0x00, 0x00, 0x00, // ifindex 3
        0x08, 0x00, 0x00, 0x00, // filter_mask = LinkOffloadXstats
        0x0c, 0x00, 0x01, 0x80, // IFLA_STATS_GET_FILTERS | NLA_F_NESTED
        0x08, 0x00, 0x04, 0x00, // IFLA_STATS_LINK_OFFLOAD_XSTATS
        0x02, 0x00, 0x00, 0x00, // offload subgroup mask
    ];
    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 3,
            filter_mask: StatsFilterMask::LinkOffloadXstats,
        },
        attributes: vec![StatsAttribute::GetFilters(vec![
            StatsGetFilter::LinkOffloadXstats(
                OffloadXstatsFilterMask::HwStatsInfo,
            ),
        ])],
    };

    let parsed =
        StatsMessage::parse_with_param(&raw, StatsMessageType::GetStats)
            .unwrap();
    assert_eq!(parsed, expected);

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);

    let mut header = NetlinkHeader::default();
    header.length = (16 + raw.len()) as u32;
    header.message_type = 94; // RTM_GETSTATS
    let mut wire = Vec::new();
    header.emit(&mut wire).unwrap();
    wire.extend_from_slice(&raw);

    let parsed = NetlinkMessage::deserialize(&wire).unwrap();
    match parsed.payload {
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetStats(stats)) => {
            assert_eq!(stats, expected)
        }
        payload => panic!("unexpected payload: {payload:?}"),
    }
}

// IFLA_STATS_LINK_OFFLOAD_XSTATS from nlmon captures of RTM_GETSTATS
// requests accepted by Linux 7.3.8, including the unnamed bit 0x08.
#[test]
fn test_getstats_offload_filter_masks() {
    use OffloadXstatsFilterMask as Mask;

    for (bits, mask) in [
        (0x05, Mask::CpuHit | Mask::L3Stats),
        (0x06, Mask::HwStatsInfo | Mask::L3Stats),
        (0x07, Mask::all()),
        (0x0f, Mask::all() | Mask::from_bits_retain(0x08)),
    ] {
        let raw = [0x08, 0x00, 0x04, 0x00, bits, 0x00, 0x00, 0x00];
        let expected = StatsGetFilter::LinkOffloadXstats(mask);
        let parsed =
            StatsGetFilter::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
        assert_eq!(parsed, expected);

        let mut emitted = Vec::new();
        parsed.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw);
    }
}

// nlmon captures of four RTM_GETSTATS requests on Linux 7.3.8. All five
// groups were enabled in the header, but the kernel rejected each of these
// nested filter kinds with EINVAL ("Unsupported attribute").
#[test]
fn test_parsing_unsupported_getstats_filters() {
    for kind in [1, 2, 3, 5] {
        let raw = [
            0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, // ifindex 6
            0x1f, 0x00, 0x00, 0x00, // filter_mask
            0x0c, 0x00, 0x01, 0x80, // IFLA_STATS_GET_FILTERS
            0x08, 0x00, kind, 0x00, 0x01, 0x00, 0x00, 0x00,
        ];
        let expected = StatsMessage {
            header: StatsHeader {
                family: AddressFamily::Unspec,
                ifindex: 6,
                filter_mask: StatsFilterMask::Link64
                    | StatsFilterMask::LinkXstats
                    | StatsFilterMask::LinkXstatsPort
                    | StatsFilterMask::LinkOffloadXstats
                    | StatsFilterMask::AfSpec,
            },
            attributes: vec![StatsAttribute::GetFilters(vec![
                StatsGetFilter::Other(DefaultNla::new(
                    u16::from(kind),
                    vec![1, 0, 0, 0],
                )),
            ])],
        };

        let parsed =
            StatsMessage::parse_with_param(&raw, StatsMessageType::GetStats)
                .unwrap();
        assert_eq!(parsed, expected);

        let mut emitted = Vec::new();
        parsed.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw);
    }
}

// nlmon capture of the `RTM_NEWSTATS` reply (netlink header removed) to the
// filtered offload request above.
#[test]
fn test_parsing_filtered_getstats_reply() {
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, // family AF_UNSPEC, padding
        0x03, 0x00, 0x00, 0x00, // ifindex 3
        0x08, 0x00, 0x00, 0x00, // filter_mask = LinkOffloadXstats
        0x1c, 0x00, 0x04, 0x00, // IFLA_STATS_LINK_OFFLOAD_XSTATS
        0x18, 0x00, 0x02, 0x80, // IFLA_OFFLOAD_XSTATS_HW_S_INFO
        0x14, 0x00, 0x03, 0x80, // IFLA_OFFLOAD_XSTATS_L3_STATS
        0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, // request = false
        0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, // used = false
    ];
    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 3,
            filter_mask: StatsFilterMask::LinkOffloadXstats,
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

    let parsed =
        StatsMessage::parse_with_param(&raw, StatsMessageType::NewStats)
            .unwrap();
    assert_eq!(parsed, expected);

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

// nlmon capture of the `RTM_SETSTATS` request (netlink header removed) on
// Linux 7.2.14 triggered by:
//
//      ip stats set dev dummy0 l3_stats on
#[test]
fn test_parsing_setstats_l3_offload_request() {
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, // family AF_UNSPEC, padding
        0x03, 0x00, 0x00, 0x00, // ifindex 3
        0x00, 0x00, 0x00, 0x00, // filter_mask must be 0 for set
        0x05, 0x00, 0x02, 0x00, // IFLA_STATS_SET_OFFLOAD_XSTATS_L3_STATS
        0x01, 0x00, 0x00, 0x00, // enable
    ];
    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 3,
            filter_mask: StatsFilterMask::empty(),
        },
        attributes: vec![StatsAttribute::SetOffloadXstatsL3Stats(true)],
    };

    let parsed =
        StatsMessage::parse_with_param(&raw, StatsMessageType::SetStats)
            .unwrap();
    assert_eq!(parsed, expected);

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);

    let mut header = NetlinkHeader::default();
    header.length = (16 + raw.len()) as u32;
    header.message_type = 95; // RTM_SETSTATS
    let mut wire = Vec::new();
    header.emit(&mut wire).unwrap();
    wire.extend_from_slice(&raw);

    let parsed = NetlinkMessage::deserialize(&wire).unwrap();
    match parsed.payload {
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::SetStats(stats)) => {
            assert_eq!(stats, expected);
            assert!(RouteNetlinkMessage::SetStats(stats).is_set_stats());
        }
        payload => panic!("unexpected payload: {payload:?}"),
    }
}

// nlmon capture of the `RTM_GETSTATS` request (netlink header removed) on
// Linux 7.3.8 triggered by:
//
//      ip stats show dev dummy0
//
// Without `group`, iproute2 requests every group, which matches
// `StatsFilterMask::all()`.
#[test]
fn test_parsing_getstats_request_all_groups() {
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, // family AF_UNSPEC, padding
        0x03, 0x00, 0x00, 0x00, // ifindex 3
        0x1f, 0x00, 0x00, 0x00, // filter_mask
    ];
    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 3,
            filter_mask: StatsFilterMask::all(),
        },
        attributes: vec![],
    };

    let parsed =
        StatsMessage::parse_with_param(&raw, StatsMessageType::GetStats)
            .unwrap();
    assert_eq!(parsed, expected);

    let mut emitted = Vec::new();
    expected.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

// nlmon capture of the kernel `RTM_NEWSTATS` reply (netlink header removed)
// on Linux 7.3.8 to an `RTM_GETSTATS` request for dummy0 sent without
// NETLINK_GET_STRICT_CHK and with filter_mask 0x30. The kernel ignores the
// unnamed bit 0x20 but echoes it in the reply header.
#[test]
fn test_parsing_stats_reply_with_unknown_filter_bit() {
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, // family AF_UNSPEC, padding
        0x03, 0x00, 0x00, 0x00, // ifindex 3
        0x30, 0x00, 0x00, 0x00, // filter_mask = AfSpec | 0x20
        0x04, 0x00, 0x05, 0x00, // IFLA_STATS_AF_SPEC, empty
    ];
    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 3,
            filter_mask: StatsFilterMask::AfSpec
                | StatsFilterMask::from_bits_retain(0x20),
        },
        attributes: vec![StatsAttribute::AfSpec(AfSpecStats(vec![]))],
    };

    let parsed =
        StatsMessage::parse_with_param(&raw, StatsMessageType::NewStats)
            .unwrap();
    assert_eq!(parsed, expected);
    assert!(!StatsFilterMask::all().contains(parsed.header.filter_mask));

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}
