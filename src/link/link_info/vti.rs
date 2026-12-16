// SPDX-License-Identifier: MIT
use std::net::{Ipv4Addr, Ipv6Addr};

use netlink_packet_core::{
    append_bytes, append_u32, append_u32_be, parse_u32, parse_u32_be,
    DecodeError, DefaultNla, EmitWriter, EncodeError, ErrorContext, Nla,
    NlaBuffer, Parseable, ParseableParametrized,
};

use super::InfoKind;
use crate::ip::{parse_ipv4_addr, parse_ipv6_addr};

const IFLA_VTI_LINK: u16 = 1;
const IFLA_VTI_IKEY: u16 = 2;
const IFLA_VTI_OKEY: u16 = 3;
const IFLA_VTI_LOCAL: u16 = 4;
const IFLA_VTI_REMOTE: u16 = 5;
const IFLA_VTI_FWMARK: u16 = 6;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum InfoVti {
    Link(u32),
    IKey(u32),
    OKey(u32),
    Local(Ipv4Addr),
    Local6(Ipv6Addr),
    Remote(Ipv4Addr),
    Remote6(Ipv6Addr),
    FwMark(u32),
    Other(DefaultNla),
}

impl Nla for InfoVti {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Local(value) | Self::Remote(value) => {
                append_bytes(out, &value.octets())
            }
            Self::Local6(value) | Self::Remote6(value) => {
                append_bytes(out, &value.octets())
            }
            Self::Link(value) | Self::FwMark(value) => append_u32(out, *value),
            Self::IKey(value) | Self::OKey(value) => append_u32_be(out, *value),
            Self::Other(nla) => append_bytes(out, nla.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Link(_) => IFLA_VTI_LINK,
            Self::IKey(_) => IFLA_VTI_IKEY,
            Self::OKey(_) => IFLA_VTI_OKEY,
            Self::Local(_) | Self::Local6(_) => IFLA_VTI_LOCAL,
            Self::Remote(_) | Self::Remote6(_) => IFLA_VTI_REMOTE,
            Self::FwMark(_) => IFLA_VTI_FWMARK,
            Self::Other(nla) => nla.kind(),
        }
    }
}

impl InfoVti {
    pub(crate) fn parse_with_kind(
        buf: &NlaBuffer<'_>,
        kind: &InfoKind,
    ) -> Result<Self, DecodeError> {
        let parsed = Self::parse(buf)?;
        match (&parsed, kind) {
            (Self::Local(_) | Self::Remote(_), InfoKind::Vti) => Ok(parsed),
            (Self::Local6(_) | Self::Remote6(_), InfoKind::Vti6) => Ok(parsed),
            (Self::Local(_) | Self::Remote(_), kind) => Err(DecodeError::from(
                format!("IPv4 IFLA_VTI_LOCAL/REMOTE is invalid for {kind:?}"),
            )),
            (Self::Local6(_) | Self::Remote6(_), kind) => {
                Err(DecodeError::from(format!(
                    "IPv6 IFLA_VTI_LOCAL/REMOTE is invalid for {kind:?}"
                )))
            }
            _ => Ok(parsed),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InfoVti {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IFLA_VTI_LINK => Self::Link(
                parse_u32(payload).context("invalid IFLA_VTI_LINK value")?,
            ),
            IFLA_VTI_IKEY => Self::IKey(
                parse_u32_be(payload).context("invalid IFLA_VTI_IKEY value")?,
            ),
            IFLA_VTI_OKEY => Self::OKey(
                parse_u32_be(payload).context("invalid IFLA_VTI_OKEY value")?,
            ),
            IFLA_VTI_LOCAL => {
                if payload.len() == 4 {
                    Self::Local(
                        parse_ipv4_addr(payload)
                            .context("invalid IFLA_VTI_LOCAL")?,
                    )
                } else {
                    Self::Local6(
                        parse_ipv6_addr(payload)
                            .context("invalid IFLA_VTI_LOCAL")?,
                    )
                }
            }
            IFLA_VTI_REMOTE => {
                if payload.len() == 4 {
                    Self::Remote(
                        parse_ipv4_addr(payload)
                            .context("invalid IFLA_VTI_REMOTE")?,
                    )
                } else {
                    Self::Remote6(
                        parse_ipv6_addr(payload)
                            .context("invalid IFLA_VTI_REMOTE")?,
                    )
                }
            }
            IFLA_VTI_FWMARK => Self::FwMark(
                parse_u32(payload).context("invalid IFLA_VTI_FWMARK value")?,
            ),
            kind => {
                Self::Other(DefaultNla::parse(buf).with_context(|| {
                    format!("unknown NLA type {kind} for vti")
                })?)
            }
        })
    }
}

impl<'a> ParseableParametrized<NlaBuffer<'a>, InfoKind> for InfoVti {
    fn parse_with_param(
        buf: &NlaBuffer<'a>,
        kind: InfoKind,
    ) -> Result<Self, DecodeError> {
        Self::parse_with_kind(buf, &kind)
    }
}
