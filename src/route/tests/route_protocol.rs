// SPDX-License-Identifier: MIT

use crate::route::RouteProtocol;

#[test]
fn test_current_kernel_protocol_values() {
    assert_eq!(RouteProtocol::from(84), RouteProtocol::Ovn);
    assert_eq!(RouteProtocol::from(99), RouteProtocol::OpenR);
    assert_eq!(u8::from(RouteProtocol::Ovn), 84);
    assert_eq!(u8::from(RouteProtocol::OpenR), 99);
}

#[test]
fn test_route_protocol_display() {
    assert_eq!(RouteProtocol::Dhcp.to_string(), "dhcp");
}
