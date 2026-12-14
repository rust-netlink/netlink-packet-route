// SPDX-License-Identifier: MIT
use std::net::Ipv6Addr;

use netlink_packet_core::{
    append_bytes, DecodeError, DefaultNla, EmitWriter, Emitable, EncodeError,
    ErrorContext, Nla, NlaBuffer, Parseable,
};

use super::cache_info::PrefixCacheInfo;

const PREFIX_ADDRESS: u16 = 1;
const PREFIX_CACHEINFO: u16 = 2;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum PrefixAttribute {
    Address(Ipv6Addr),
    CacheInfo(PrefixCacheInfo),
    Other(DefaultNla),
}

impl Nla for PrefixAttribute {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match *self {
            Self::Address(ref addr) => append_bytes(out, &addr.octets()),
            Self::CacheInfo(ref cache_info) => cache_info.emit_nested(out)?,
            Self::Other(ref attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match *self {
            Self::Address(_) => PREFIX_ADDRESS,
            Self::CacheInfo(_) => PREFIX_CACHEINFO,
            Self::Other(ref nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for PrefixAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        match buf.kind_bare() {
            PREFIX_ADDRESS => {
                if let Ok(payload) = TryInto::<[u8; 16]>::try_into(payload) {
                    Ok(Self::Address(Ipv6Addr::from(payload)))
                } else {
                    Err(DecodeError::from(format!(
                        "Invalid PREFIX_ADDRESS, unexpected payload length: \
                         {payload:?}"
                    )))
                }
            }
            PREFIX_CACHEINFO => Ok(Self::CacheInfo(
                PrefixCacheInfo::parse(payload).with_context(|| {
                    format!("Invalid PREFIX_CACHEINFO: {payload:?}")
                })?,
            )),
            _ => Ok(Self::Other(DefaultNla::parse(buf)?)),
        }
    }
}
