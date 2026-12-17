// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    DefaultNla, EmitWriter, Emitable, EncodeErrorKind, NetlinkHeader,
    NetlinkMessage, NetlinkPayload, Nla, ParseableParametrized, NLM_F_REQUEST,
};

use crate::{
    stats::{
        AfSpecStats, HwStatsInfo, HwStatsInfoEntry, OffloadXstat,
        StatsAttribute, StatsFilterMask, StatsHeader, StatsMessage,
        StatsMessageType,
    },
    AddressFamily, RouteNetlinkMessage,
};

// nlmon of kernel reply on command `ip stat show dev enp3s0u2u1u4`
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parsing_combined_stats() {
    let raw: Vec<u8> = vec![
        0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x1f, 0x00, 0x00, 0x00,
        0xcc, 0x00, 0x01, 0x00, 0x87, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xf3, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaf, 0x6c, 0x42, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0d, 0x68, 0x22, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x1c, 0x00, 0x04, 0x00, 0x18, 0x00, 0x02, 0x80, 0x14, 0x00, 0x03, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x05, 0x00,
    ];
    let expected = StatsMessage {
        header: StatsHeader {
            family: AddressFamily::Unspec,
            ifindex: 16,
            filter_mask: StatsFilterMask::Link64
                | StatsFilterMask::LinkXstats
                | StatsFilterMask::LinkXstatsPort
                | StatsFilterMask::LinkOffloadXstats
                | StatsFilterMask::AfSpec,
        },
        attributes: vec![
            StatsAttribute::Link64(crate::link::Stats64 {
                rx_packets: 5255,
                tx_packets: 4339,
                rx_bytes: 4353199,
                tx_bytes: 2254861,
                ..Default::default()
            }),
            StatsAttribute::LinkOffloadXstats(vec![OffloadXstat::HwStatsInfo(
                vec![HwStatsInfoEntry::L3Stats(HwStatsInfo {
                    request: Some(false),
                    used: Some(false),
                })],
            )]),
            StatsAttribute::AfSpec(AfSpecStats(vec![])),
        ],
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

// nlmon capture of the `RTM_GETSTATS` request on Linux 7.3.8 triggered by:
//
//      ip link add dummy0 type dummy
//      ip link set dummy0 up
//      ip stats show dev dummy0 group afstats
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parsing_rtm_getstats_message() {
    let raw: Vec<u8> = vec![
        0x1c, 0x00, 0x00, 0x00, // length 28
        0x5e, 0x00, // RTM_GETSTATS 94
        0x01, 0x00, // NLM_F_REQUEST
        0xf0, 0xa4, 0x23, 0x6b, // sequence number
        0x00, 0x00, 0x00, 0x00, // port number
        0x00, 0x00, 0x00, 0x00, // family AF_UNSPEC, padding
        0x03, 0x00, 0x00, 0x00, // ifindex 3
        0x10, 0x00, 0x00, 0x00, // filter_mask = AfSpec
    ];

    let mut header = NetlinkHeader::default();
    header.length = 28;
    header.message_type = 94;
    header.flags = NLM_F_REQUEST;
    header.sequence_number = 0x6b23_a4f0;

    let expected = NetlinkMessage::new(
        header,
        NetlinkPayload::from(RouteNetlinkMessage::GetStats(StatsMessage {
            header: StatsHeader {
                family: AddressFamily::Unspec,
                ifindex: 3,
                filter_mask: StatsFilterMask::AfSpec,
            },
            attributes: vec![],
        })),
    );

    assert_eq!(NetlinkMessage::deserialize(&raw).unwrap(), expected);

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// nlmon capture of the kernel `RTM_NEWSTATS` reply to the request above. No
// address family has statistics for dummy0, so `IFLA_STATS_AF_SPEC` is empty.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_parsing_rtm_newstats_message() {
    let raw: Vec<u8> = vec![
        0x20, 0x00, 0x00, 0x00, // length 32
        0x5c, 0x00, // RTM_NEWSTATS 92
        0x00, 0x00, // flags
        0xf0, 0xa4, 0x23, 0x6b, // sequence number
        0x9f, 0x5d, 0x1f, 0x00, // port number
        0x00, 0x00, 0x00, 0x00, // family AF_UNSPEC, padding
        0x03, 0x00, 0x00, 0x00, // ifindex 3
        0x10, 0x00, 0x00, 0x00, // filter_mask = AfSpec
        0x04, 0x00, 0x05, 0x00, // IFLA_STATS_AF_SPEC, empty
    ];

    let mut header = NetlinkHeader::default();
    header.length = 32;
    header.message_type = 92;
    header.sequence_number = 0x6b23_a4f0;
    header.port_number = 0x001f_5d9f;

    let expected = NetlinkMessage::new(
        header,
        NetlinkPayload::from(RouteNetlinkMessage::NewStats(StatsMessage {
            header: StatsHeader {
                family: AddressFamily::Unspec,
                ifindex: 3,
                filter_mask: StatsFilterMask::AfSpec,
            },
            attributes: vec![StatsAttribute::AfSpec(AfSpecStats(vec![]))],
        })),
    );

    assert_eq!(NetlinkMessage::deserialize(&raw).unwrap(), expected);

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// Test that unknown NLA types are preserved as Other(DefaultNla)
#[test]
fn test_parsing_unknown_stats_attribute() {
    let raw: Vec<u8> = {
        let mut v = vec![
            0x00, 0x00, 0x00, 0x00, // family=0, pad=0
            0x01, 0x00, 0x00, 0x00, // ifindex=1
            0x00, 0x00, 0x00, 0x00, // filter_mask=0
        ];
        // Unknown NLA type=99, len=8 (hdr=4 + 4 bytes payload)
        v.extend_from_slice(&8u16.to_ne_bytes());
        v.extend_from_slice(&99u16.to_ne_bytes());
        v.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        v
    };

    let parsed =
        StatsMessage::parse_with_param(&raw, StatsMessageType::NewStats)
            .unwrap();
    assert_eq!(parsed.attributes.len(), 1);
    match &parsed.attributes[0] {
        StatsAttribute::Other(nla) => {
            assert_eq!(nla.kind(), 99);
            let mut val = Vec::new();
            let mut writer = EmitWriter::new(&mut val);
            nla.emit_value(&mut writer).unwrap();
            assert_eq!(val, &[0xde, 0xad, 0xbe, 0xef]);
        }
        other => panic!("expected Other, got {other:?}"),
    }

    // Roundtrip
    let mut buf = Vec::new();
    parsed.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_wrapped_stats_message_uses_enclosing_namespace() {
    let message = RouteNetlinkMessage::GetStats(StatsMessage::default());
    let mut buffer = Vec::new();
    message.emit(&mut buffer).unwrap();

    let mut stats = StatsMessage::default();
    stats.attributes.push(StatsAttribute::GetFilters(vec![]));
    let message = RouteNetlinkMessage::GetStats(stats);
    let mut buffer = Vec::new();
    message.emit(&mut buffer).unwrap();

    let mut stats = StatsMessage::default();
    stats
        .attributes
        .push(StatsAttribute::Link64(Default::default()));
    let message = RouteNetlinkMessage::GetStats(stats);
    let mut buffer = Vec::new();
    let error = message.emit(&mut buffer).unwrap_err();
    assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
    assert!(buffer.is_empty());

    let cases = [
        RouteNetlinkMessage::NewStats(StatsMessage {
            attributes: vec![StatsAttribute::GetFilters(vec![])],
            ..Default::default()
        }),
        RouteNetlinkMessage::NewStats(StatsMessage {
            attributes: vec![StatsAttribute::SetOffloadXstatsL3Stats(true)],
            ..Default::default()
        }),
        RouteNetlinkMessage::SetStats(StatsMessage {
            attributes: vec![StatsAttribute::Link64(Default::default())],
            ..Default::default()
        }),
    ];
    for message in cases {
        let mut buffer = Vec::new();
        let error = message.emit(&mut buffer).unwrap_err();
        assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
        assert!(buffer.is_empty());
    }
}

#[test]
fn test_standalone_emission_rejects_mixed_namespaces() {
    let message = StatsMessage {
        attributes: vec![
            StatsAttribute::Link64(Default::default()),
            StatsAttribute::GetFilters(vec![]),
        ],
        ..Default::default()
    };
    let mut buffer = Vec::new();
    let error = message.emit(&mut buffer).unwrap_err();
    assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
    assert!(buffer.is_empty());
}

#[test]
fn test_other_attribute_is_allowed_in_any_namespace() {
    let other = || StatsAttribute::Other(DefaultNla::new(99, vec![1, 2, 3, 4]));
    for message in [
        RouteNetlinkMessage::NewStats(StatsMessage {
            attributes: vec![other()],
            ..Default::default()
        }),
        RouteNetlinkMessage::GetStats(StatsMessage {
            attributes: vec![other()],
            ..Default::default()
        }),
        RouteNetlinkMessage::SetStats(StatsMessage {
            attributes: vec![other()],
            ..Default::default()
        }),
    ] {
        let mut buffer = Vec::new();
        message.emit(&mut buffer).unwrap();
    }
}
