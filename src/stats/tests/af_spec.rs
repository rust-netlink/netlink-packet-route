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
        message_type: StatsMessageType::NewStats,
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
