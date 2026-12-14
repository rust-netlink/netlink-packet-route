// SPDX-License-Identifier: MIT
use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct PrefixCacheInfo {
    pub preferred_time: u32,
    pub valid_time: u32,
}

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
pub(crate) struct PrefixCacheInfoBuffer {
    preferred_time: u32,
    valid_time: u32,
}

impl PrefixCacheInfo {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) = PrefixCacheInfoBuffer::ref_from_prefix(payload)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<PrefixCacheInfoBuffer>(),
                )
            })?;
        Ok(PrefixCacheInfo {
            preferred_time: raw.preferred_time,
            valid_time: raw.valid_time,
        })
    }
}

impl From<&PrefixCacheInfo> for PrefixCacheInfoBuffer {
    fn from(value: &PrefixCacheInfo) -> Self {
        Self {
            preferred_time: value.preferred_time,
            valid_time: value.valid_time,
        }
    }
}

impl Emitable for PrefixCacheInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = PrefixCacheInfoBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
