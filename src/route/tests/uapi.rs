// SPDX-License-Identifier: MIT
use netlink_packet_core::{Nla, NlaBuffer, ParseableParametrized};

use crate::{
    route::{RouteAttribute, RouteDelReason, RouteLwEncapType, RouteType},
    AddressFamily,
};

#[test]
fn test_route_del_reason() {
    for (value, expected) in [
        (0u32, RouteDelReason::Unspec),
        (1, RouteDelReason::Expired),
        (2, RouteDelReason::RaWithdrawn),
        (99, RouteDelReason::Other(99)),
    ] {
        let raw = [
            0x08,
            0x00, // length 8
            0x20,
            0x00, // type 32 = RTA_DEL_REASON
            value as u8,
            (value >> 8) as u8,
            (value >> 16) as u8,
            (value >> 24) as u8,
        ];
        let parsed = RouteAttribute::parse_with_param(
            &NlaBuffer::new(&raw).unwrap(),
            (
                AddressFamily::Inet6,
                RouteType::Unicast,
                RouteLwEncapType::None,
            ),
        )
        .unwrap();
        assert_eq!(parsed, RouteAttribute::DelReason(expected));

        let mut emitted = Vec::new();
        parsed.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw);
    }
}
