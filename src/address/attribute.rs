// SPDX-License-Identifier: MIT
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netlink_packet_core::{
    append_bytes, append_i32, append_u32, parse_i32, parse_string, parse_u32,
    parse_u8, DecodeError, DefaultNla, EmitWriter, Emitable, EncodeError,
    ErrorContext, Nla, NlaBuffer, Parseable,
};

use crate::address::{AddressCacheInfo, AddressFlags};

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_LABEL: u16 = 3;
const IFA_BROADCAST: u16 = 4;
const IFA_ANYCAST: u16 = 5;
const IFA_CACHEINFO: u16 = 6;
const IFA_MULTICAST: u16 = 7;
const IFA_FLAGS: u16 = 8;
const IFA_RT_PRIORITY: u16 = 9;
const IFA_TARGET_NETNSID: u16 = 10;
const IFA_PROTO: u16 = 11;
const IFA_MC_USERS: u16 = 12;

// 32 bites
const IPV4_ADDR_LEN: usize = 4;
// 128 bites
const IPV6_ADDR_LEN: usize = 16;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum AddressAttribute {
    Address(IpAddr),
    Local(IpAddr),
    Label(String),
    /// IPv4 only
    Broadcast(Ipv4Addr),
    /// IPv6 only
    Anycast(Ipv6Addr),
    CacheInfo(AddressCacheInfo),
    /// IPv6 only
    Multicast(Ipv6Addr),
    Flags(AddressFlags),
    /// priority/metric for prefix route
    RoutePriority(u32),
    TargetNetNsId(i32),
    Protocol(AddressProtocol),
    /// Multicast group users.
    McUsers(u32),
    Other(DefaultNla),
}

impl Nla for AddressAttribute {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Broadcast(ref addr) => append_bytes(out, &addr.octets()),
            Self::Anycast(ref addr) | Self::Multicast(ref addr) => {
                append_bytes(out, &addr.octets())
            }
            Self::Address(ref addr) | Self::Local(ref addr) => match addr {
                IpAddr::V4(addr4) => append_bytes(out, &addr4.octets()),
                IpAddr::V6(addr6) => append_bytes(out, &addr6.octets()),
            },
            Self::Label(ref string) => {
                append_bytes(out, string.as_bytes());
                out.push(0);
            }
            Self::Flags(ref value) => append_u32(out, value.bits()),
            Self::CacheInfo(ref attr) => attr.emit_nested(out)?,
            Self::RoutePriority(v) => append_u32(out, *v),
            Self::TargetNetNsId(v) => append_i32(out, *v),
            Self::Protocol(v) => out.push(u8::from(*v)),
            Self::McUsers(v) => append_u32(out, *v),
            Self::Other(ref attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match *self {
            Self::Address(_) => IFA_ADDRESS,
            Self::Local(_) => IFA_LOCAL,
            Self::Label(_) => IFA_LABEL,
            Self::Broadcast(_) => IFA_BROADCAST,
            Self::Anycast(_) => IFA_ANYCAST,
            Self::CacheInfo(_) => IFA_CACHEINFO,
            Self::Multicast(_) => IFA_MULTICAST,
            Self::Flags(_) => IFA_FLAGS,
            Self::RoutePriority(_) => IFA_RT_PRIORITY,
            Self::TargetNetNsId(_) => IFA_TARGET_NETNSID,
            Self::Protocol(_) => IFA_PROTO,
            Self::McUsers(_) => IFA_MC_USERS,
            Self::Other(ref nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for AddressAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IFA_ADDRESS => {
                if payload.len() == IPV4_ADDR_LEN {
                    let mut data = [0u8; IPV4_ADDR_LEN];
                    data.copy_from_slice(&payload[0..IPV4_ADDR_LEN]);
                    Self::Address(IpAddr::from(data))
                } else if payload.len() == IPV6_ADDR_LEN {
                    let mut data = [0u8; IPV6_ADDR_LEN];
                    data.copy_from_slice(&payload[0..IPV6_ADDR_LEN]);
                    Self::Address(IpAddr::from(data))
                } else {
                    return Err(DecodeError::from(format!(
                        "Invalid IFA_LOCAL, got unexpected length of payload \
                         {payload:?}"
                    )));
                }
            }
            IFA_LOCAL => {
                if payload.len() == IPV4_ADDR_LEN {
                    let mut data = [0u8; IPV4_ADDR_LEN];
                    data.copy_from_slice(&payload[0..IPV4_ADDR_LEN]);
                    Self::Local(IpAddr::from(data))
                } else if payload.len() == IPV6_ADDR_LEN {
                    let mut data = [0u8; IPV6_ADDR_LEN];
                    data.copy_from_slice(&payload[0..IPV6_ADDR_LEN]);
                    Self::Local(IpAddr::from(data))
                } else {
                    return Err(DecodeError::from(format!(
                        "Invalid IFA_LOCAL, got unexpected length of payload \
                         {payload:?}"
                    )));
                }
            }
            IFA_LABEL => Self::Label(
                parse_string(payload).context("invalid IFA_LABEL value")?,
            ),
            IFA_BROADCAST => {
                if payload.len() == IPV4_ADDR_LEN {
                    let mut data = [0u8; IPV4_ADDR_LEN];
                    data.copy_from_slice(&payload[0..IPV4_ADDR_LEN]);
                    Self::Broadcast(Ipv4Addr::from(data))
                } else {
                    return Err(DecodeError::from(format!(
                        "Invalid IFA_BROADCAST, got unexpected length of IPv4 \
                         address payload {payload:?}"
                    )));
                }
            }
            IFA_ANYCAST => {
                if payload.len() == IPV6_ADDR_LEN {
                    let mut data = [0u8; IPV6_ADDR_LEN];
                    data.copy_from_slice(&payload[0..IPV6_ADDR_LEN]);
                    Self::Anycast(Ipv6Addr::from(data))
                } else {
                    return Err(DecodeError::from(format!(
                        "Invalid IFA_ANYCAST, got unexpected length of IPv6 \
                         address payload {payload:?}"
                    )));
                }
            }
            IFA_CACHEINFO => {
                Self::CacheInfo(AddressCacheInfo::parse(payload).with_context(
                    || format!("Invalid IFA_CACHEINFO {payload:?}"),
                )?)
            }
            IFA_MULTICAST => {
                if payload.len() == IPV6_ADDR_LEN {
                    let mut data = [0u8; IPV6_ADDR_LEN];
                    data.copy_from_slice(&payload[0..IPV6_ADDR_LEN]);
                    Self::Multicast(Ipv6Addr::from(data))
                } else {
                    return Err(DecodeError::from(format!(
                        "Invalid IFA_MULTICAST, got unexpected length of IPv6 \
                         address payload {payload:?}"
                    )));
                }
            }
            IFA_FLAGS => Self::Flags(AddressFlags::from_bits_retain(
                parse_u32(payload).context("invalid IFA_FLAGS value")?,
            )),
            IFA_RT_PRIORITY => Self::RoutePriority(
                parse_u32(payload).context("invalid IFA_RT_PRIORITY value")?,
            ),
            IFA_TARGET_NETNSID => Self::TargetNetNsId(
                parse_i32(payload)
                    .context("invalid IFA_TARGET_NETNSID value")?,
            ),
            IFA_PROTO => Self::Protocol(
                parse_u8(payload).context("invalid IFA_PROTO value")?.into(),
            ),
            IFA_MC_USERS => Self::McUsers(
                parse_u32(payload).context("invalid IFA_MC_USERS value")?,
            ),
            kind => Self::Other(
                DefaultNla::parse(buf)
                    .with_context(|| format!("unknown NLA type {kind}"))?,
            ),
        })
    }
}

const IFAPROT_UNSPEC: u8 = 0;
const IFAPROT_KERNEL_LO: u8 = 1;
const IFAPROT_KERNEL_RA: u8 = 2;
const IFAPROT_KERNEL_LL: u8 = 3;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum AddressProtocol {
    Unspec,
    Loopback,
    RouterAnnouncement,
    LinkLocal,
    Other(u8),
}

impl From<u8> for AddressProtocol {
    fn from(d: u8) -> Self {
        match d {
            IFAPROT_UNSPEC => Self::Unspec,
            IFAPROT_KERNEL_LO => Self::Loopback,
            IFAPROT_KERNEL_RA => Self::RouterAnnouncement,
            IFAPROT_KERNEL_LL => Self::LinkLocal,
            _ => Self::Other(d),
        }
    }
}

impl From<AddressProtocol> for u8 {
    fn from(d: AddressProtocol) -> Self {
        match d {
            AddressProtocol::Unspec => IFAPROT_UNSPEC,
            AddressProtocol::Loopback => IFAPROT_KERNEL_LO,
            AddressProtocol::RouterAnnouncement => IFAPROT_KERNEL_RA,
            AddressProtocol::LinkLocal => IFAPROT_KERNEL_LL,
            AddressProtocol::Other(d) => d,
        }
    }
}

impl std::fmt::Display for AddressProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unspec => f.write_str("unspec"),
            Self::Loopback => f.write_str("kernel_lo"),
            Self::RouterAnnouncement => f.write_str("kernel_ra"),
            Self::LinkLocal => f.write_str("kernel_ll"),
            Self::Other(d) => write!(f, "{d}"),
        }
    }
}
