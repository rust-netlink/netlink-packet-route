// SPDX-License-Identifier: MIT
use std::net::Ipv6Addr;

use netlink_packet_core::{
    append_bytes, append_u32, parse_u32, DecodeError, DefaultNla, EmitWriter,
    EncodeError, ErrorContext, Nla, NlaBuffer, Parseable,
};

const IFAL_ADDRESS: u16 = 1;
const IFAL_LABEL: u16 = 2;

const IPV6_ADDR_LEN: usize = 16;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum AddrLabelAttribute {
    /// `IFAL_ADDRESS`
    Address(Ipv6Addr),
    /// `IFAL_LABEL`
    Label(u32),
    Other(DefaultNla),
}

impl Nla for AddrLabelAttribute {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Address(addr) => append_bytes(out, &addr.octets()),
            Self::Label(label) => append_u32(out, *label),
            Self::Other(attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Address(_) => IFAL_ADDRESS,
            Self::Label(_) => IFAL_LABEL,
            Self::Other(attr) => attr.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for AddrLabelAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IFAL_ADDRESS => {
                if payload.len() == IPV6_ADDR_LEN {
                    let mut data = [0u8; IPV6_ADDR_LEN];
                    data.copy_from_slice(payload);
                    Self::Address(Ipv6Addr::from(data))
                } else {
                    return Err(DecodeError::from(format!(
                        "Invalid IFAL_ADDRESS, expecting {IPV6_ADDR_LEN} \
                         bytes for an IPv6 address, got {payload:?}"
                    )));
                }
            }
            IFAL_LABEL => Self::Label(
                parse_u32(payload).context("invalid IFAL_LABEL value")?,
            ),
            kind => Self::Other(
                DefaultNla::parse(buf)
                    .with_context(|| format!("unknown NLA type {kind}"))?,
            ),
        })
    }
}
