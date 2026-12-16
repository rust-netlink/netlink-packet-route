// SPDX-License-Identifier: MIT
use std::{net::Ipv6Addr, str::FromStr};

use netlink_packet_core::{
    Emitable, EncodeErrorKind, Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

use crate::{
    route::{
        ioam6::{Ioam6Mode, Ioam6TraceHdr, RouteIoam6Tunnel},
        RouteAttribute, RouteCacheInfo, RouteFlags, RouteHeader,
        RouteLwEncapType, RouteLwTunnelEncap, RouteMessage, RoutePreference,
        RouteProtocol, RouteScope, RouteType,
    },
    AddressFamily,
};

// nlmon capture of the Linux 7.3.8 RTM_NEWROUTE reply (netlink header
// removed) with the maximum trace data size supported by the kernel:
//      ip link add name mp0 index 7 type dummy
//      ip link set mp0 up
//      ip -6 route add 2001:db8:7::/64 encap ioam6 mode inline \
//          trace prealloc type 0x800000 ns 1 size 244 dev mp0
//      ip -6 route show 2001:db8:7::/64
#[test]
fn test_ioam6_tunnel() {
    let mut raw = vec![
        0x0a, 0x40, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x0f, 0x00, 0xfe, 0x00, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00,
        0x08, 0x00, 0x04, 0x00, 0x07, 0x00, 0x00, 0x00, 0x28, 0x00, 0x16, 0x00,
        0x08, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x00, 0x01, 0x08, 0x3d, 0x80, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x15, 0x00, 0x09, 0x00, 0x00, 0x00, 0x24, 0x00, 0x0c, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x14, 0x00,
        0x00, 0x00, 0x00, 0x00,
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
                Ipv6Addr::from_str("2001:db8:7::").unwrap().into(),
            ),
            RouteAttribute::Priority(1024),
            RouteAttribute::Oif(7),
            RouteAttribute::Encap(vec![
                RouteLwTunnelEncap::Ioam6(RouteIoam6Tunnel::FreqK(1)),
                RouteLwTunnelEncap::Ioam6(RouteIoam6Tunnel::FreqN(1)),
                RouteLwTunnelEncap::Ioam6(RouteIoam6Tunnel::Mode(
                    Ioam6Mode::Inline,
                )),
                RouteLwTunnelEncap::Ioam6(RouteIoam6Tunnel::Trace(
                    Ioam6TraceHdr {
                        namespace_id: 1,
                        nodelen: 1,
                        overflow: false,
                        remlen: 61,
                        trace_type: 0x800000,
                    },
                )),
            ]),
            RouteAttribute::EncapType(RouteLwEncapType::Ioam6),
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
    raw[58..60].copy_from_slice(&(22 | NLA_F_NESTED).to_ne_bytes());
    assert_eq!(buf, raw);
}

#[test]
fn test_ioam6_trace_field_limits() {
    let max = Ioam6TraceHdr {
        namespace_id: 1,
        nodelen: 31,
        overflow: true,
        remlen: 127,
        trace_type: 0x00ff_ffff,
    };
    for invalid in [
        Ioam6TraceHdr { nodelen: 32, ..max },
        Ioam6TraceHdr { remlen: 128, ..max },
        Ioam6TraceHdr {
            trace_type: 0x0100_0000,
            ..max
        },
    ] {
        let mut buf = Vec::new();
        let error = invalid.emit(&mut buf).unwrap_err();
        assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
        assert!(buf.is_empty());
    }

    let mut buf = Vec::new();
    max.emit(&mut buf).unwrap();
    assert_eq!(
        max,
        Ioam6TraceHdr::parse(&NlaBuffer::new(&buf).unwrap()).unwrap()
    );
    assert_eq!(
        RouteIoam6Tunnel::Trace(max).to_string(),
        "trace prealloc type 0xffffff ns 1 size 508"
    );
}

// nlmon capture(netlink message header removed) against command:
//   ip -6 route add 2001:db8:91::/64 \
//       encap ioam6 freq 2/3 mode encap tunsrc 2001:db8::8 \
//       tundst 2001:db8::9 trace prealloc type 0x800000 ns 7 size 8 dev d0
// The `NLA_F_NESTED` flag of `RTA_ENCAP` is only present in the request.
#[test]
fn test_ioam6_tunnel_request() {
    let raw = vec![
        0x0a, 0x40, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x01, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x91, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0x00, 0x16, 0x80,
        0x08, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x06, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x14, 0x00, 0x02, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x09, 0x0c, 0x00, 0x03, 0x00, 0x00, 0x07, 0x00, 0x02,
        0x80, 0x00, 0x00, 0x00, 0x06, 0x00, 0x15, 0x00, 0x09, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x04, 0x00, 0x0b, 0x00, 0x00, 0x00,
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
                Ipv6Addr::from_str("2001:db8:91::").unwrap().into(),
            ),
            RouteAttribute::Encap(vec![
                RouteLwTunnelEncap::Ioam6(RouteIoam6Tunnel::FreqK(2)),
                RouteLwTunnelEncap::Ioam6(RouteIoam6Tunnel::FreqN(3)),
                RouteLwTunnelEncap::Ioam6(RouteIoam6Tunnel::Mode(
                    Ioam6Mode::Encap,
                )),
                RouteLwTunnelEncap::Ioam6(RouteIoam6Tunnel::Src(
                    Ipv6Addr::from_str("2001:db8::8").unwrap(),
                )),
                RouteLwTunnelEncap::Ioam6(RouteIoam6Tunnel::Dst(
                    Ipv6Addr::from_str("2001:db8::9").unwrap(),
                )),
                RouteLwTunnelEncap::Ioam6(RouteIoam6Tunnel::Trace(
                    Ioam6TraceHdr {
                        namespace_id: 7,
                        nodelen: 0,
                        overflow: false,
                        remlen: 2,
                        trace_type: 0x800000,
                    },
                )),
            ]),
            RouteAttribute::EncapType(RouteLwEncapType::Ioam6),
            RouteAttribute::Oif(11),
        ],
    };

    assert_eq!(expected, RouteMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}
