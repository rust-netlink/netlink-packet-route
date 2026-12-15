// SPDX-License-Identifier: MIT
use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};

use netlink_packet_core::{
    append_bytes, append_u16_be, append_u32, append_u32_be, append_u64_be,
    parse_u16_be, parse_u32, parse_u32_be, parse_u64_be, parse_u8, DecodeError,
    DefaultNla, EmitWriter, EncodeError, ErrorContext, Nla, NlaBuffer,
    Parseable,
};

const IFLA_VXLAN_ID: u16 = 1;
const IFLA_VXLAN_GROUP: u16 = 2;
const IFLA_VXLAN_LINK: u16 = 3;
const IFLA_VXLAN_LOCAL: u16 = 4;
const IFLA_VXLAN_TTL: u16 = 5;
const IFLA_VXLAN_TOS: u16 = 6;
const IFLA_VXLAN_LEARNING: u16 = 7;
const IFLA_VXLAN_AGEING: u16 = 8;
const IFLA_VXLAN_LIMIT: u16 = 9;
const IFLA_VXLAN_PORT_RANGE: u16 = 10;
const IFLA_VXLAN_PROXY: u16 = 11;
const IFLA_VXLAN_RSC: u16 = 12;
const IFLA_VXLAN_L2MISS: u16 = 13;
const IFLA_VXLAN_L3MISS: u16 = 14;
const IFLA_VXLAN_PORT: u16 = 15;
const IFLA_VXLAN_GROUP6: u16 = 16;
const IFLA_VXLAN_LOCAL6: u16 = 17;
const IFLA_VXLAN_UDP_CSUM: u16 = 18;
const IFLA_VXLAN_UDP_ZERO_CSUM6_TX: u16 = 19;
const IFLA_VXLAN_UDP_ZERO_CSUM6_RX: u16 = 20;
const IFLA_VXLAN_REMCSUM_TX: u16 = 21;
const IFLA_VXLAN_REMCSUM_RX: u16 = 22;
const IFLA_VXLAN_GBP: u16 = 23;
const IFLA_VXLAN_REMCSUM_NOPARTIAL: u16 = 24;
const IFLA_VXLAN_COLLECT_METADATA: u16 = 25;
const IFLA_VXLAN_LABEL: u16 = 26;
const IFLA_VXLAN_GPE: u16 = 27;
const IFLA_VXLAN_TTL_INHERIT: u16 = 28;
const IFLA_VXLAN_DF: u16 = 29;

const VXLAN_DF_UNSET: u8 = 0;
const VXLAN_DF_SET: u8 = 1;
const VXLAN_DF_INHERIT: u8 = 2;

/// VxLAN Don't Fragment flag
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum VxlanDf {
    /// Set to 0
    Unset,
    /// Set to 1
    Set,
    /// Copy from original IP header
    Inherit,
    Other(u8),
}

impl From<u8> for VxlanDf {
    fn from(d: u8) -> Self {
        match d {
            VXLAN_DF_UNSET => Self::Unset,
            VXLAN_DF_SET => Self::Set,
            VXLAN_DF_INHERIT => Self::Inherit,
            _ => Self::Other(d),
        }
    }
}

impl fmt::Display for VxlanDf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VxlanDf::Unset => write!(f, "unset"),
            VxlanDf::Set => write!(f, "set"),
            VxlanDf::Inherit => write!(f, "inherit"),
            VxlanDf::Other(v) => write!(f, "{v}"),
        }
    }
}

impl From<VxlanDf> for u8 {
    fn from(d: VxlanDf) -> Self {
        match d {
            VxlanDf::Unset => VXLAN_DF_UNSET,
            VxlanDf::Set => VXLAN_DF_SET,
            VxlanDf::Inherit => VXLAN_DF_INHERIT,
            VxlanDf::Other(value) => value,
        }
    }
}
const IFLA_VXLAN_VNIFILTER: u16 = 30;
const IFLA_VXLAN_LOCALBYPASS: u16 = 31;
const IFLA_VXLAN_LABEL_POLICY: u16 = 32;
const IFLA_VXLAN_RESERVED_BITS: u16 = 33;
const IFLA_VXLAN_MC_ROUTE: u16 = 34;

const VXLAN_LABEL_FIXED: u32 = 0;
const VXLAN_LABEL_INHERIT: u32 = 1;

/// IPv6 flow label policy carried by `IFLA_VXLAN_LABEL_POLICY`.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum VxlanLabelPolicy {
    Fixed,
    Inherit,
    Other(u32),
}

impl From<u32> for VxlanLabelPolicy {
    fn from(d: u32) -> Self {
        match d {
            VXLAN_LABEL_FIXED => Self::Fixed,
            VXLAN_LABEL_INHERIT => Self::Inherit,
            _ => Self::Other(d),
        }
    }
}

impl From<VxlanLabelPolicy> for u32 {
    fn from(v: VxlanLabelPolicy) -> u32 {
        match v {
            VxlanLabelPolicy::Fixed => VXLAN_LABEL_FIXED,
            VxlanLabelPolicy::Inherit => VXLAN_LABEL_INHERIT,
            VxlanLabelPolicy::Other(d) => d,
        }
    }
}

impl std::fmt::Display for VxlanLabelPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fixed => f.write_str("fixed"),
            Self::Inherit => f.write_str("inherit"),
            Self::Other(d) => write!(f, "{d}"),
        }
    }
}

/// VXLAN source port range carried by `IFLA_VXLAN_PORT_RANGE`.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub struct VxlanPortRange {
    /// Lowest source port.
    pub low: u16,
    /// Highest source port.
    pub high: u16,
}

impl VxlanPortRange {
    pub fn new(low: u16, high: u16) -> Self {
        Self { low, high }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum InfoVxlan {
    Id(u32),
    Group(Ipv4Addr),
    Group6(Ipv6Addr),
    Link(u32),
    Local(Ipv4Addr),
    Local6(Ipv6Addr),
    Tos(u8),
    Ttl(u8),
    Label(u32),
    Learning(bool),
    Ageing(u32),
    Limit(u32),
    PortRange(VxlanPortRange),
    Proxy(bool),
    Rsc(bool),
    L2Miss(bool),
    L3Miss(bool),
    CollectMetadata(bool),
    Port(u16),
    UdpCsum(bool),
    UdpZeroCsumTx(bool),
    UdpZeroCsumRx(bool),
    RemCsumTx(bool),
    RemCsumRx(bool),
    Gbp,
    Gpe,
    RemCsumNoPartial,
    /// Use this variant when creating a **set/new** request.
    ///
    /// The kernel nla_policy defines this as `NLA_FLAG`, so the attribute
    /// must have an empty payload.
    TtlInheritRequest,
    /// Kernel dumps this attribute as a `u8` (even when disabled, value 0).
    ///
    /// Use this variant when **parsing dump/get** messages.
    TtlInheritInfo(bool),
    Df(VxlanDf),
    VniFilter(bool),
    LocalBypass(bool),
    LabelPolicy(VxlanLabelPolicy),
    /// Tolerated reserved bits in VxLAN header
    ///
    /// When set to 1 on certain reserved bit, linux kernel will not
    /// reject(drop and count as error) the VxLAN packet with that reserved
    /// bits set to 1.
    ReservedBits(u64),
    McRoute(bool),
    Other(DefaultNla),
}

impl Nla for InfoVxlan {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Id(value)
            | Self::Link(value)
            | Self::Ageing(value)
            | Self::Limit(value) => append_u32(out, *value),
            Self::LabelPolicy(value) => append_u32(out, (*value).into()),
            Self::Label(value) => append_u32_be(out, *value),
            Self::Gbp
            | Self::Gpe
            | Self::RemCsumNoPartial
            | Self::TtlInheritRequest => (),
            Self::TtlInheritInfo(value) => out.push(u8::from(*value)),
            Self::Tos(value) | Self::Ttl(value) => out.push(*value),
            Self::Df(value) => out.push(u8::from(*value)),
            Self::VniFilter(value)
            | Self::LocalBypass(value)
            | Self::Learning(value)
            | Self::Proxy(value)
            | Self::Rsc(value)
            | Self::L2Miss(value)
            | Self::L3Miss(value)
            | Self::CollectMetadata(value)
            | Self::UdpCsum(value)
            | Self::UdpZeroCsumTx(value)
            | Self::UdpZeroCsumRx(value)
            | Self::RemCsumTx(value)
            | Self::RemCsumRx(value)
            | Self::McRoute(value) => out.push(*value as u8),
            Self::Group(value) | Self::Local(value) => {
                append_bytes(out, &value.octets())
            }
            Self::Group6(value) | Self::Local6(value) => {
                append_bytes(out, &value.octets())
            }
            Self::Port(value) => append_u16_be(out, *value),
            Self::PortRange(range) => {
                append_u16_be(out, range.low);
                append_u16_be(out, range.high);
            }
            Self::ReservedBits(value) => append_u64_be(out, *value),
            Self::Other(nla) => append_bytes(out, nla.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Id(_) => IFLA_VXLAN_ID,
            Self::Group(_) => IFLA_VXLAN_GROUP,
            Self::Group6(_) => IFLA_VXLAN_GROUP6,
            Self::Link(_) => IFLA_VXLAN_LINK,
            Self::Local(_) => IFLA_VXLAN_LOCAL,
            Self::Local6(_) => IFLA_VXLAN_LOCAL6,
            Self::Tos(_) => IFLA_VXLAN_TOS,
            Self::Ttl(_) => IFLA_VXLAN_TTL,
            Self::Label(_) => IFLA_VXLAN_LABEL,
            Self::Learning(_) => IFLA_VXLAN_LEARNING,
            Self::Ageing(_) => IFLA_VXLAN_AGEING,
            Self::Limit(_) => IFLA_VXLAN_LIMIT,
            Self::PortRange(_) => IFLA_VXLAN_PORT_RANGE,
            Self::Proxy(_) => IFLA_VXLAN_PROXY,
            Self::Rsc(_) => IFLA_VXLAN_RSC,
            Self::L2Miss(_) => IFLA_VXLAN_L2MISS,
            Self::L3Miss(_) => IFLA_VXLAN_L3MISS,
            Self::CollectMetadata(_) => IFLA_VXLAN_COLLECT_METADATA,
            Self::Port(_) => IFLA_VXLAN_PORT,
            Self::UdpCsum(_) => IFLA_VXLAN_UDP_CSUM,
            Self::UdpZeroCsumTx(_) => IFLA_VXLAN_UDP_ZERO_CSUM6_TX,
            Self::UdpZeroCsumRx(_) => IFLA_VXLAN_UDP_ZERO_CSUM6_RX,
            Self::RemCsumTx(_) => IFLA_VXLAN_REMCSUM_TX,
            Self::RemCsumRx(_) => IFLA_VXLAN_REMCSUM_RX,
            Self::Gbp => IFLA_VXLAN_GBP,
            Self::Gpe => IFLA_VXLAN_GPE,
            Self::RemCsumNoPartial => IFLA_VXLAN_REMCSUM_NOPARTIAL,
            Self::TtlInheritRequest | Self::TtlInheritInfo(_) => {
                IFLA_VXLAN_TTL_INHERIT
            }
            Self::Df(_) => IFLA_VXLAN_DF,
            Self::VniFilter(_) => IFLA_VXLAN_VNIFILTER,
            Self::LocalBypass(_) => IFLA_VXLAN_LOCALBYPASS,
            Self::LabelPolicy(_) => IFLA_VXLAN_LABEL_POLICY,
            Self::ReservedBits(_) => IFLA_VXLAN_RESERVED_BITS,
            Self::McRoute(_) => IFLA_VXLAN_MC_ROUTE,
            Self::Other(nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InfoVxlan {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IFLA_VXLAN_ID => Self::Id(
                parse_u32(payload).context("invalid IFLA_VXLAN_ID value")?,
            ),
            IFLA_VXLAN_GROUP => {
                if payload.len() == 4 {
                    let mut data = [0u8; 4];
                    data.copy_from_slice(&payload[0..4]);
                    Self::Group(Ipv4Addr::from(data))
                } else {
                    return Err(DecodeError::from(format!(
                        "Invalid IFLA_VXLAN_GROUP, got unexpected length of \
                         IPv4 address payload {payload:?}"
                    )));
                }
            }
            IFLA_VXLAN_LOCAL => {
                if payload.len() == 4 {
                    let mut data = [0u8; 4];
                    data.copy_from_slice(&payload[0..4]);
                    Self::Local(Ipv4Addr::from(data))
                } else {
                    return Err(DecodeError::from(format!(
                        "Invalid IFLA_VXLAN_LOCAL, got unexpected length of \
                         IPv4 address payload {payload:?}"
                    )));
                }
            }
            IFLA_VXLAN_GROUP6 => {
                if payload.len() == 16 {
                    let mut data = [0u8; 16];
                    data.copy_from_slice(&payload[0..16]);
                    Self::Group6(Ipv6Addr::from(data))
                } else {
                    return Err(DecodeError::from(format!(
                        "Invalid IFLA_VXLAN_GROUP6, got unexpected length of \
                         IPv6 address payload {payload:?}"
                    )));
                }
            }
            IFLA_VXLAN_LOCAL6 => {
                if payload.len() == 16 {
                    let mut data = [0u8; 16];
                    data.copy_from_slice(&payload[0..16]);
                    Self::Local6(Ipv6Addr::from(data))
                } else {
                    return Err(DecodeError::from(format!(
                        "Invalid IFLA_VXLAN_LOCAL6, got unexpected length of \
                         IPv6 address payload {payload:?}"
                    )));
                }
            }
            IFLA_VXLAN_LINK => Self::Link(
                parse_u32(payload).context("invalid IFLA_VXLAN_LINK value")?,
            ),
            IFLA_VXLAN_TOS => Self::Tos(
                parse_u8(payload).context("invalid IFLA_VXLAN_TOS value")?,
            ),
            IFLA_VXLAN_TTL => Self::Ttl(
                parse_u8(payload).context("invalid IFLA_VXLAN_TTL value")?,
            ),
            IFLA_VXLAN_LABEL => Self::Label(
                parse_u32_be(payload)
                    .context("invalid IFLA_VXLAN_LABEL value")?,
            ),
            IFLA_VXLAN_LEARNING => Self::Learning(
                parse_u8(payload)
                    .context("invalid IFLA_VXLAN_LEARNING value")?
                    > 0,
            ),
            IFLA_VXLAN_AGEING => Self::Ageing(
                parse_u32(payload)
                    .context("invalid IFLA_VXLAN_AGEING value")?,
            ),
            IFLA_VXLAN_LIMIT => Self::Limit(
                parse_u32(payload).context("invalid IFLA_VXLAN_LIMIT value")?,
            ),
            IFLA_VXLAN_PROXY => Self::Proxy(
                parse_u8(payload).context("invalid IFLA_VXLAN_PROXY value")?
                    > 0,
            ),
            IFLA_VXLAN_RSC => Self::Rsc(
                parse_u8(payload).context("invalid IFLA_VXLAN_RSC value")? > 0,
            ),
            IFLA_VXLAN_L2MISS => Self::L2Miss(
                parse_u8(payload).context("invalid IFLA_VXLAN_L2MISS value")?
                    > 0,
            ),
            IFLA_VXLAN_L3MISS => Self::L3Miss(
                parse_u8(payload).context("invalid IFLA_VXLAN_L3MISS value")?
                    > 0,
            ),
            IFLA_VXLAN_COLLECT_METADATA => Self::CollectMetadata(
                parse_u8(payload)
                    .context("invalid IFLA_VXLAN_COLLECT_METADATA value")?
                    > 0,
            ),
            IFLA_VXLAN_PORT_RANGE => {
                let err = "invalid IFLA_VXLAN_PORT_RANGE value";
                if payload.len() != 4 {
                    return Err(err.into());
                }
                let low = parse_u16_be(&payload[0..2]).context(err)?;
                let high = parse_u16_be(&payload[2..]).context(err)?;
                Self::PortRange(VxlanPortRange::new(low, high))
            }
            IFLA_VXLAN_PORT => Self::Port(
                parse_u16_be(payload)
                    .context("invalid IFLA_VXLAN_PORT value")?,
            ),
            IFLA_VXLAN_UDP_CSUM => Self::UdpCsum(
                parse_u8(payload)
                    .context("invalid IFLA_VXLAN_UDP_CSUM value")?
                    > 0,
            ),
            IFLA_VXLAN_UDP_ZERO_CSUM6_TX => Self::UdpZeroCsumTx(
                parse_u8(payload)
                    .context("invalid IFLA_VXLAN_UDP_ZERO_CSUM6_TX value")?
                    > 0,
            ),
            IFLA_VXLAN_UDP_ZERO_CSUM6_RX => Self::UdpZeroCsumRx(
                parse_u8(payload)
                    .context("invalid IFLA_VXLAN_UDP_ZERO_CSUM6_RX value")?
                    > 0,
            ),
            IFLA_VXLAN_REMCSUM_TX => Self::RemCsumTx(
                parse_u8(payload)
                    .context("invalid IFLA_VXLAN_REMCSUM_TX value")?
                    > 0,
            ),
            IFLA_VXLAN_REMCSUM_RX => Self::RemCsumRx(
                parse_u8(payload)
                    .context("invalid IFLA_VXLAN_REMCSUM_RX value")?
                    > 0,
            ),
            IFLA_VXLAN_DF => Self::Df(VxlanDf::from(
                parse_u8(payload).context("invalid IFLA_VXLAN_DF value")?,
            )),
            IFLA_VXLAN_GBP => Self::Gbp,
            IFLA_VXLAN_GPE => Self::Gpe,
            IFLA_VXLAN_REMCSUM_NOPARTIAL => Self::RemCsumNoPartial,
            IFLA_VXLAN_TTL_INHERIT => {
                if payload.is_empty() {
                    Self::TtlInheritRequest
                } else {
                    Self::TtlInheritInfo(
                        parse_u8(payload)
                            .context("invalid IFLA_VXLAN_TTL_INHERIT value")?
                            > 0,
                    )
                }
            }
            IFLA_VXLAN_VNIFILTER => Self::VniFilter(
                parse_u8(payload)
                    .context("invalid IFLA_VXLAN_VNIFILTER value")?
                    > 0,
            ),
            IFLA_VXLAN_LOCALBYPASS => Self::LocalBypass(
                parse_u8(payload)
                    .context("invalid IFLA_VXLAN_LOCALBYPASS value")?
                    > 0,
            ),
            IFLA_VXLAN_LABEL_POLICY => Self::LabelPolicy(
                parse_u32(payload)
                    .context("invalid IFLA_VXLAN_LABEL_POLICY value")?
                    .into(),
            ),
            IFLA_VXLAN_RESERVED_BITS => Self::ReservedBits(
                parse_u64_be(payload)
                    .context("invalid IFLA_VXLAN_RESERVED_BITS value")?,
            ),
            IFLA_VXLAN_MC_ROUTE => Self::McRoute(
                parse_u8(payload)
                    .context("invalid IFLA_VXLAN_MC_ROUTE value")?
                    > 0,
            ),
            unknown_kind => {
                Self::Other(DefaultNla::parse(buf).with_context(|| {
                    format!(
                        "Failed to parse IFLA_INFO_DATA(vxlan) NLA type: \
                         {unknown_kind} as DefaultNla"
                    )
                })?)
            }
        })
    }
}
