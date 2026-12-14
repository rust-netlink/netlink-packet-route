// SPDX-License-Identifier: MIT
use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct AddressCacheInfo {
    pub ifa_preferred: u32,
    pub ifa_valid: u32,
    pub cstamp: u32,
    pub tstamp: u32,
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
pub(crate) struct AddressCacheInfoBuffer {
    ifa_preferred: u32,
    ifa_valid: u32,
    cstamp: u32,
    tstamp: u32,
}

impl AddressCacheInfo {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) = AddressCacheInfoBuffer::ref_from_prefix(payload)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<AddressCacheInfoBuffer>(),
                )
            })?;
        Ok(Self {
            ifa_preferred: raw.ifa_preferred,
            ifa_valid: raw.ifa_valid,
            cstamp: raw.cstamp,
            tstamp: raw.tstamp,
        })
    }
}

impl From<&AddressCacheInfo> for AddressCacheInfoBuffer {
    fn from(value: &AddressCacheInfo) -> Self {
        Self {
            ifa_preferred: value.ifa_preferred,
            ifa_valid: value.ifa_valid,
            cstamp: value.cstamp,
            tstamp: value.tstamp,
        }
    }
}

impl Emitable for AddressCacheInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = AddressCacheInfoBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
