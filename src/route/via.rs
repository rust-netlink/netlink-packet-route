// SPDX-License-Identifier: MIT
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    ip::{parse_ipv4_addr, parse_ipv6_addr},
    AddressFamily,
};

/// Unknown address family and raw address bytes from `struct rtvia`.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct RouteViaOther {
    /// Address family value from `struct rtvia`.
    pub family: u16,
    /// Raw address bytes following the address family field.
    pub address: Vec<u8>,
}

impl RouteViaOther {
    pub fn new(family: u16, address: Vec<u8>) -> Self {
        Self { family, address }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
// Kernel representative is `struct rtvia`
// In Linux kernel 6.18, MPLS route also use `AF_PACKET`
// and MPLS route. Even the MPLS is using AF_PACKET, so we cannot simply
// treat `RouteVia` as `IpAddr`.
pub enum RouteVia {
    Inet(Ipv4Addr),
    Inet6(Ipv6Addr),
    #[cfg(any(
        target_os = "linux",
        target_os = "fuchsia",
        target_os = "android"
    ))]
    Packet(Vec<u8>),
    Other(RouteViaOther),
}

const RTVIA_LEN: usize = 2;

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct RouteViaBuffer {
    address_family: u16,
}

impl RouteVia {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, address) =
            RouteViaBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(payload.len(), RTVIA_LEN)
            })?;
        let address_family = raw.address_family;
        Ok(match address_family {
            family if family == u16::from(u8::from(AddressFamily::Inet)) => {
                Self::Inet(parse_ipv4_addr(address)?)
            }
            family if family == u16::from(u8::from(AddressFamily::Inet6)) => {
                Self::Inet6(parse_ipv6_addr(address)?)
            }
            #[cfg(any(
                target_os = "linux",
                target_os = "fuchsia",
                target_os = "android"
            ))]
            family if family == u16::from(u8::from(AddressFamily::Packet)) => {
                Self::Packet(address.to_vec())
            }
            family => Self::Other(RouteViaOther::new(family, address.to_vec())),
        })
    }
}

impl Emitable for RouteVia {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let address_family = match self {
            Self::Inet(_) => u16::from(u8::from(AddressFamily::Inet)),
            Self::Inet6(_) => u16::from(u8::from(AddressFamily::Inet6)),
            #[cfg(any(
                target_os = "linux",
                target_os = "fuchsia",
                target_os = "android"
            ))]
            Self::Packet(_) => u16::from(u8::from(AddressFamily::Packet)),
            Self::Other(value) => value.family,
        };
        let raw = RouteViaBuffer { address_family };
        append_bytes(out, raw.as_bytes());
        match self {
            Self::Inet(ip) => append_bytes(out, &ip.octets()),
            Self::Inet6(ip) => append_bytes(out, &ip.octets()),
            #[cfg(any(
                target_os = "linux",
                target_os = "fuchsia",
                target_os = "android"
            ))]
            Self::Packet(a) => append_bytes(out, a),
            Self::Other(value) => append_bytes(out, &value.address),
        }
        Ok(())
    }
}

impl From<Ipv4Addr> for RouteVia {
    fn from(v: Ipv4Addr) -> Self {
        Self::Inet(v)
    }
}

impl From<Ipv6Addr> for RouteVia {
    fn from(v: Ipv6Addr) -> Self {
        Self::Inet6(v)
    }
}

impl From<IpAddr> for RouteVia {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ipv4) => Self::Inet(ipv4),
            IpAddr::V6(ipv6) => Self::Inet6(ipv6),
        }
    }
}
