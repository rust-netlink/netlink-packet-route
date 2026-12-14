// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, append_i32, append_u16, append_u16_be, append_u32, parse_i32,
    parse_u16, parse_u16_be, parse_u32, parse_u8, DecodeError, DefaultNla,
    EmitWriter, Emitable, EncodeError, ErrorContext, Nla, NlaBuffer, Parseable,
    ParseableParametrized, NLA_F_NESTED,
};

use super::{
    NeighbourAddress, NeighbourCacheInfo, NeighbourExtFlags, NeighbourFlags,
    NeighbourState,
};
use crate::{route::RouteProtocol, AddressFamily};

const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NDA_CACHEINFO: u16 = 3;
const NDA_PROBES: u16 = 4;
const NDA_VLAN: u16 = 5;
const NDA_PORT: u16 = 6;
const NDA_VNI: u16 = 7;
const NDA_IFINDEX: u16 = 8;
// Kernel constant name is NDA_MASTER
const NDA_CONTROLLER: u16 = 9;
const NDA_LINK_NETNSID: u16 = 10;
const NDA_SRC_VNI: u16 = 11;
const NDA_PROTOCOL: u16 = 12;
const NDA_NH_ID: u16 = 13;
const NDA_FDB_EXT_ATTRS: u16 = 14;
const NDA_FLAGS_EXT: u16 = 15;
const NDA_NDM_STATE_MASK: u16 = 16;
const NDA_NDM_FLAGS_MASK: u16 = 17;

const NFEA_ACTIVITY_NOTIFY: u16 = 1;
const NFEA_DONT_REFRESH: u16 = 2;

const FDB_NOTIFY_BIT: u8 = 1 << 0;
const FDB_NOTIFY_INACTIVE_BIT: u8 = 1 << 1;

bitflags! {
    /// Activity notification bits carried by `NFEA_ACTIVITY_NOTIFY`.
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    #[non_exhaustive]
    pub struct NeighbourFdbActivityNotifyFlags: u8 {
        /// Notify on activity or expiry for any entry.
        const Notify = FDB_NOTIFY_BIT;
        /// Mark the entry as inactive to avoid duplicate notifications.
        const Inactive = FDB_NOTIFY_INACTIVE_BIT;
        const _ = !0;
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NeighbourAttribute {
    Destination(NeighbourAddress),
    LinkLayerAddress(Vec<u8>),
    CacheInfo(NeighbourCacheInfo),
    Probes(u32),
    Vlan(u16),
    Port(u16),
    Vni(u32),
    IfIndex(u32),
    Controller(u32),
    LinkNetNsId(i32),
    SourceVni(u32),
    Protocol(RouteProtocol),
    NhId(u32),
    FdbExtAttrs(Vec<NeighbourFdbExtAttribute>),
    ExtFlags(NeighbourExtFlags),
    NdmStateMask(NeighbourState),
    NdmFlagsMask(NeighbourFlags),
    Other(DefaultNla),
}

impl Nla for NeighbourAttribute {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Destination(v) => v.emit_nested(out),
            Self::LinkLayerAddress(bytes) => {
                append_bytes(out, bytes.as_slice());
                Ok(())
            }
            Self::CacheInfo(v) => v.emit_nested(out),
            Self::Vlan(value) => {
                append_u16(out, *value);
                Ok(())
            }
            Self::Port(value) => {
                append_u16_be(out, *value);
                Ok(())
            }
            Self::Probes(value)
            | Self::Controller(value)
            | Self::Vni(value)
            | Self::IfIndex(value)
            | Self::SourceVni(value) => {
                append_u32(out, *value);
                Ok(())
            }
            Self::LinkNetNsId(value) => {
                append_i32(out, *value);
                Ok(())
            }
            Self::ExtFlags(v) => {
                append_u32(out, v.bits());
                Ok(())
            }
            Self::NhId(v) => {
                append_u32(out, *v);
                Ok(())
            }
            Self::FdbExtAttrs(v) => v.emit_nested(out),
            Self::NdmStateMask(v) => {
                append_u16(out, v.bits());
                Ok(())
            }
            Self::NdmFlagsMask(v) => {
                out.push(v.bits());
                Ok(())
            }
            Self::Protocol(v) => v.emit_nested(out),
            Self::Other(attr) => {
                append_bytes(out, attr.value());
                Ok(())
            }
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Destination(_) => NDA_DST,
            Self::LinkLayerAddress(_) => NDA_LLADDR,
            Self::CacheInfo(_) => NDA_CACHEINFO,
            Self::Probes(_) => NDA_PROBES,
            Self::Vlan(_) => NDA_VLAN,
            Self::Port(_) => NDA_PORT,
            Self::Vni(_) => NDA_VNI,
            Self::IfIndex(_) => NDA_IFINDEX,
            Self::Controller(_) => NDA_CONTROLLER,
            Self::LinkNetNsId(_) => NDA_LINK_NETNSID,
            Self::SourceVni(_) => NDA_SRC_VNI,
            Self::Protocol(_) => NDA_PROTOCOL,
            Self::NhId(_) => NDA_NH_ID,
            Self::FdbExtAttrs(_) => NDA_FDB_EXT_ATTRS | NLA_F_NESTED,
            Self::ExtFlags(_) => NDA_FLAGS_EXT,
            Self::NdmStateMask(_) => NDA_NDM_STATE_MASK,
            Self::NdmFlagsMask(_) => NDA_NDM_FLAGS_MASK,
            Self::Other(nla) => nla.kind(),
        }
    }
}

impl<'a> ParseableParametrized<NlaBuffer<'a>, AddressFamily>
    for NeighbourAttribute
{
    fn parse_with_param(
        buf: &NlaBuffer<'a>,
        address_family: AddressFamily,
    ) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NDA_DST => Self::Destination(
                NeighbourAddress::parse_with_param(address_family, payload)
                    .with_context(|| {
                        format!("invalid NDA_DST value {payload:?}")
                    })?,
            ),
            NDA_LLADDR => Self::LinkLayerAddress(payload.to_vec()),
            NDA_CACHEINFO => Self::CacheInfo(
                NeighbourCacheInfo::parse(payload).with_context(|| {
                    format!("invalid NDA_CACHEINFO value {payload:?}")
                })?,
            ),
            NDA_PROBES => {
                Self::Probes(parse_u32(payload).with_context(|| {
                    format!("invalid NDA_PROBES value {payload:?}")
                })?)
            }
            NDA_VLAN => Self::Vlan(parse_u16(payload)?),
            NDA_PORT => {
                Self::Port(parse_u16_be(payload).with_context(|| {
                    format!("invalid NDA_PORT value {payload:?}")
                })?)
            }
            NDA_VNI => Self::Vni(parse_u32(payload)?),
            NDA_IFINDEX => Self::IfIndex(parse_u32(payload)?),
            NDA_CONTROLLER => {
                Self::Controller(parse_u32(payload).with_context(|| {
                    format!("invalid NDA_CONTROLLER value {payload:?}")
                })?)
            }
            NDA_LINK_NETNSID => {
                Self::LinkNetNsId(parse_i32(payload).with_context(|| {
                    format!("invalid NDA_LINK_NETNSID value {payload:?}")
                })?)
            }
            NDA_SRC_VNI => Self::SourceVni(parse_u32(payload)?),
            NDA_PROTOCOL => {
                Self::Protocol(RouteProtocol::parse(payload).with_context(
                    || format!("invalid NDA_PROTOCOL value {payload:?}"),
                )?)
            }
            NDA_NH_ID => Self::NhId(parse_u32(payload).with_context(|| {
                format!("invalid NDA_NH_ID value {payload:?}")
            })?),
            NDA_FDB_EXT_ATTRS => {
                let mut attrs = vec![];
                for nla in buf.nlas().with_context(|| {
                    format!("invalid NDA_FDB_EXT_ATTRS value {payload:?}")
                })? {
                    attrs.push(NeighbourFdbExtAttribute::parse(&nla)?);
                }
                Self::FdbExtAttrs(attrs)
            }
            NDA_FLAGS_EXT => {
                Self::ExtFlags(NeighbourExtFlags::from_bits_retain(
                    parse_u32(payload).with_context(|| {
                        format!("invalid NDA_FLAGS_EXT value {payload:?}")
                    })?,
                ))
            }
            NDA_NDM_STATE_MASK => Self::NdmStateMask(NeighbourState::from(
                parse_u16(payload).with_context(|| {
                    format!("invalid NDA_NDM_STATE_MASK value {payload:?}")
                })?,
            )),
            NDA_NDM_FLAGS_MASK => {
                Self::NdmFlagsMask(NeighbourFlags::from_bits_retain(
                    parse_u8(payload).with_context(|| {
                        format!("invalid NDA_NDM_FLAGS_MASK value {payload:?}")
                    })?,
                ))
            }
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid link NLA value (unknown type)")?,
            ),
        })
    }
}

/// Attribute nested inside `NDA_FDB_EXT_ATTRS`.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NeighbourFdbExtAttribute {
    /// `NFEA_ACTIVITY_NOTIFY`: activity notification bits.
    ActivityNotify(NeighbourFdbActivityNotifyFlags),
    /// `NFEA_DONT_REFRESH`: do not refresh the entry.
    DontRefresh,
    /// Other attributes unknown at the time of writing.
    Other(DefaultNla),
}

impl Nla for NeighbourFdbExtAttribute {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::ActivityNotify(v) => out.push(v.bits()),
            Self::DontRefresh => (),
            Self::Other(v) => append_bytes(out, v.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::ActivityNotify(_) => NFEA_ACTIVITY_NOTIFY,
            Self::DontRefresh => NFEA_DONT_REFRESH,
            Self::Other(v) => v.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NeighbourFdbExtAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFEA_ACTIVITY_NOTIFY => Self::ActivityNotify(
                NeighbourFdbActivityNotifyFlags::from_bits_retain(
                    parse_u8(payload).with_context(|| {
                        format!(
                            "invalid NFEA_ACTIVITY_NOTIFY value {payload:?}"
                        )
                    })?,
                ),
            ),
            NFEA_DONT_REFRESH => Self::DontRefresh,
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
