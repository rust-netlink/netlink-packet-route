// SPDX-License-Identifier: MIT

#[cfg(any(feature = "rule", feature = "link-info"))]
use std::net::IpAddr;
#[cfg(has_ipv4_parser)]
use std::net::Ipv4Addr;
#[cfg(has_ipv6_parser)]
use std::net::Ipv6Addr;

#[cfg(has_ipv6_parser)]
use netlink_packet_core::DecodeError;

#[cfg(has_ipv4_parser)]
pub(crate) const IPV4_ADDR_LEN: usize = 4;
#[cfg(has_ipv6_parser)]
pub(crate) const IPV6_ADDR_LEN: usize = 16;

#[cfg(has_ipv4_parser)]
pub(crate) fn parse_ipv4_addr(raw: &[u8]) -> Result<Ipv4Addr, DecodeError> {
    if raw.len() == IPV4_ADDR_LEN {
        Ok(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]))
    } else {
        Err(DecodeError::from(format!(
            "Invalid u8 array length {}, expecting {IPV4_ADDR_LEN} for IPv4 \
             address, got {:?}",
            raw.len(),
            raw,
        )))
    }
}

#[cfg(has_ipv6_parser)]
pub(crate) fn parse_ipv6_addr(raw: &[u8]) -> Result<Ipv6Addr, DecodeError> {
    if raw.len() == IPV6_ADDR_LEN {
        let mut data = [0u8; IPV6_ADDR_LEN];
        data.copy_from_slice(raw);
        Ok(Ipv6Addr::from(data))
    } else {
        Err(DecodeError::from(format!(
            "Invalid u8 array length {}, expecting {IPV6_ADDR_LEN} for IPv6 \
             address, got {:?}",
            raw.len(),
            raw,
        )))
    }
}

#[cfg(any(feature = "rule", feature = "link-info"))]
pub(crate) fn parse_ip_addr(raw: &[u8]) -> Result<IpAddr, DecodeError> {
    if raw.len() == IPV6_ADDR_LEN {
        parse_ipv6_addr(raw).map(IpAddr::from)
    } else if raw.len() == IPV4_ADDR_LEN {
        parse_ipv4_addr(raw).map(IpAddr::from)
    } else {
        Err(DecodeError::from(format!(
            "Invalid u8 array length {}, expecting {IPV6_ADDR_LEN} for IPv6 \
             address or {IPV4_ADDR_LEN} for IPv4 address, got {:?}",
            raw.len(),
            raw,
        )))
    }
}

// Re-export `IpProtocol` from `netlink-packet-core` so that
// `netlink_packet_route::IpProtocol` stays available.
pub use netlink_packet_core::IpProtocol;
