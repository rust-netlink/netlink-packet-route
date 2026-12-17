// SPDX-License-Identifier: MIT
use std::{net::Ipv6Addr, str::FromStr};

use netlink_packet_core::{
    Emitable, EncodeErrorKind, Nla, NlaBuffer, Parseable,
};

use crate::{
    route::{
        Ipv6RoutingType, RouteAttribute, RouteCacheInfo, RouteFlags,
        RouteHeader, RouteLwEncapType, RouteLwTunnelEncap, RouteMessage,
        RoutePreference, RouteProtocol, RouteRplIpTunnel, RouteScope,
        RouteType, RplSrh,
    },
    AddressFamily, IpProtocol,
};

// Setup:
//      ip link add d0 type dummy
//      ip link set d0 up
//      ip -6 route add 2001:db8:6::/64 \
//          encap rpl segs 2001:db8::2,2001:db8::3 dev d0
// nlmon capture(netlink message header removed) against command:
//      ip -6 route show 2001:db8:6::/64
#[test]
fn test_rpl_tunnel() {
    let raw = vec![
        0x0a, 0x40, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x0f, 0x00, 0xfe, 0x00, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00,
        0x08, 0x00, 0x04, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x30, 0x00, 0x16, 0x00,
        0x2c, 0x00, 0x01, 0x00, 0x00, 0x04, 0x03, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x03, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x06, 0x00, 0x15, 0x00,
        0x08, 0x00, 0x00, 0x00, 0x24, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Inet6,
            destination_prefix_length: 64,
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
            RouteAttribute::Destination(
                Ipv6Addr::from_str("2001:db8:6::").unwrap().into(),
            ),
            RouteAttribute::Priority(1024),
            RouteAttribute::Oif(11),
            RouteAttribute::Encap(vec![RouteLwTunnelEncap::Rpl(
                RouteRplIpTunnel::Srh(RplSrh {
                    next_header: IpProtocol::Hopopts,
                    routing_type: Ipv6RoutingType::Rpl,
                    pad: 0,
                    segments: vec![
                        Ipv6Addr::from_str("2001:db8::2").unwrap(),
                        Ipv6Addr::from_str("2001:db8::3").unwrap(),
                    ],
                }),
            )]),
            RouteAttribute::EncapType(RouteLwEncapType::Rpl),
            RouteAttribute::CacheInfo(RouteCacheInfo {
                clntref: 0,
                last_use: 0,
                expires: 0,
                error: 0,
                used: 0,
                id: 0,
                ts: 0,
                ts_age: 0,
            }),
            RouteAttribute::Preference(RoutePreference::Medium),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    // The kernel does not set `NLA_F_NESTED` on `RTA_ENCAP` in dumps while
    // the emitted message carries the flag required by the kernel.
    assert_eq!(expected, RouteMessage::parse(&buf).unwrap());
}

// nlmon capture(netlink message header removed) against command:
//   ip -6 route add 2001:db8:90::/64 \
//       encap rpl segs 2001:db8::2,2001:db8::3 dev d0
// The `NLA_F_NESTED` flag of `RTA_ENCAP` is only present in the request.
#[test]
fn test_rpl_tunnel_request() {
    let raw = vec![
        0x0a, 0x40, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x01, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x90, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x00, 0x16, 0x80,
        0x2c, 0x00, 0x01, 0x00, 0x00, 0x04, 0x03, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x03, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x06, 0x00, 0x15, 0x00,
        0x08, 0x00, 0x00, 0x00, 0x08, 0x00, 0x04, 0x00, 0x0b, 0x00, 0x00, 0x00,
    ];

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Inet6,
            destination_prefix_length: 64,
            source_prefix_length: 0,
            tos: 0,
            table: 254,
            protocol: RouteProtocol::Boot,
            scope: RouteScope::Universe,
            kind: RouteType::Unicast,
            flags: RouteFlags::empty(),
        },
        attributes: vec![
            RouteAttribute::Destination(
                Ipv6Addr::from_str("2001:db8:90::").unwrap().into(),
            ),
            RouteAttribute::Encap(vec![RouteLwTunnelEncap::Rpl(
                RouteRplIpTunnel::Srh(RplSrh {
                    next_header: IpProtocol::Hopopts,
                    routing_type: Ipv6RoutingType::Rpl,
                    pad: 0,
                    segments: vec![
                        Ipv6Addr::from_str("2001:db8::2").unwrap(),
                        Ipv6Addr::from_str("2001:db8::3").unwrap(),
                    ],
                }),
            )]),
            RouteAttribute::EncapType(RouteLwEncapType::Rpl),
            RouteAttribute::Oif(11),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

// nlmon capture (netlink header removed) of the kernel route dump for a
// route created with a crafted `RPL_IPTUNNEL_SRH` whose `pad` field is 5:
//
//      ip -6 route add 2001:db8:90::/64 dev d0 \
//          encap rpl segs 2001:db8::2,2001:db8::3
//
// The kernel does not validate `pad` and dumps the stored SRH verbatim:
// the little endian bitfield word is `0x00005000`, i.e. `pad = 5`.
#[test]
fn test_rpl_tunnel_pad() {
    let raw = vec![
        0x0a, 0x40, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x0f, 0x00, 0xfe, 0x00, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00,
        0x08, 0x00, 0x04, 0x00, 0x3d, 0x01, 0x00, 0x00, 0x30, 0x00, 0x16, 0x00,
        0x2c, 0x00, 0x01, 0x00, 0x00, 0x04, 0x03, 0x02, 0x00, 0x50, 0x00, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x03, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x06, 0x00, 0x15, 0x00,
        0x08, 0x00, 0x00, 0x00, 0x24, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let expected = RouteMessage {
        header: RouteHeader {
            address_family: AddressFamily::Inet6,
            destination_prefix_length: 64,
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
            RouteAttribute::Destination(
                Ipv6Addr::from_str("2001:db8:90::").unwrap().into(),
            ),
            RouteAttribute::Priority(1024),
            RouteAttribute::Oif(317),
            RouteAttribute::Encap(vec![RouteLwTunnelEncap::Rpl(
                RouteRplIpTunnel::Srh(RplSrh {
                    next_header: IpProtocol::Hopopts,
                    routing_type: Ipv6RoutingType::Rpl,
                    pad: 5,
                    segments: vec![
                        Ipv6Addr::from_str("2001:db8::2").unwrap(),
                        Ipv6Addr::from_str("2001:db8::3").unwrap(),
                    ],
                }),
            )]),
            RouteAttribute::EncapType(RouteLwEncapType::Rpl),
            RouteAttribute::CacheInfo(RouteCacheInfo {
                clntref: 0,
                last_use: 0,
                expires: 0,
                error: 0,
                used: 0,
                id: 0,
                ts: 0,
                ts_age: 0,
            }),
            RouteAttribute::Preference(RoutePreference::Medium),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    // The kernel does not set NLA_F_NESTED on RTA_ENCAP in dumps while an
    // emitted message carries the flag required by the kernel.
    assert_eq!(expected, RouteMessage::parse(&buf).unwrap());
}

#[test]
fn test_rpl_srh_default_display_and_invalid_pad() {
    let mut srh = RplSrh::default();
    assert_eq!(srh.next_header, IpProtocol::Hopopts);
    assert_eq!(srh.routing_type, Ipv6RoutingType::Rpl);

    srh.segments = vec![
        Ipv6Addr::from_str("2001:db8::2").unwrap(),
        Ipv6Addr::from_str("2001:db8::3").unwrap(),
    ];
    assert_eq!(
        RouteRplIpTunnel::Srh(srh.clone()).to_string(),
        "srh segs 2 [ 2001:db8::2 2001:db8::3 ]"
    );

    srh.next_header = IpProtocol::Mptcp;
    let mut buf = Vec::new();
    let error = srh.emit(&mut buf).unwrap_err();
    assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
    assert!(buf.is_empty());

    srh.next_header = IpProtocol::Hopopts;
    srh.pad = 16;
    let error = srh.emit(&mut buf).unwrap_err();
    assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
    assert!(buf.is_empty());
}

#[test]
fn test_rpl_srh_segment_count() {
    let mut srh = RplSrh::default();
    let mut raw = Vec::new();
    for count in [0, 128] {
        srh.segments.resize(count, Ipv6Addr::LOCALHOST);
        let error = srh.emit(&mut raw).unwrap_err();
        assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
        assert!(raw.is_empty());
    }

    srh.segments.truncate(127);
    srh.emit(&mut raw).unwrap();
    assert_eq!(raw[5], 254); // Hdr Ext Len
    assert_eq!(raw[7], 127); // segments_left

    raw[7] = 126;
    let nla = NlaBuffer::new(&raw).unwrap();
    assert!(RplSrh::parse(&nla).is_err());
    let parsed = RouteRplIpTunnel::parse(&nla).unwrap();
    assert!(matches!(parsed, RouteRplIpTunnel::Other(_)));
    let mut buf = Vec::new();
    parsed.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_rpl_srh_rejects_compressed_segments() {
    let mut raw = vec![0u8; 28];
    raw[..2].copy_from_slice(&28u16.to_ne_bytes());
    raw[2..4].copy_from_slice(&1u16.to_ne_bytes());
    raw[5] = 2;
    raw[6] = 3;
    raw[7] = 1;
    let cmpri = if cfg!(target_endian = "little") {
        1u32 << 4
    } else {
        1u32 << 28
    };
    raw[8..12].copy_from_slice(&cmpri.to_ne_bytes());

    let error = RplSrh::parse(&NlaBuffer::new(&raw).unwrap()).unwrap_err();
    assert!(error.to_string().contains("Compressed RPL segment"));
}
