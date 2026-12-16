// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, DecodeError, DecodeErrorKind, EmitWriter, Emitable,
    EncodeError,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

const VF_INFO_BROADCAST_LEN: usize = 32;

#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct VfInfoBroadcast {
    pub addr: [u8; VF_INFO_BROADCAST_LEN],
}

impl VfInfoBroadcast {
    pub fn new(addr: &[u8]) -> Result<Self, EncodeError> {
        if addr.len() > VF_INFO_BROADCAST_LEN {
            return Err(EncodeError::too_large(format!(
                "VF broadcast address length {} exceeds the maximum of {} \
                 bytes",
                addr.len(),
                VF_INFO_BROADCAST_LEN
            )));
        }
        let mut ret = Self::default();
        ret.addr[..addr.len()].copy_from_slice(addr);
        Ok(ret)
    }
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
pub(crate) struct VfInfoBroadcastBuffer {
    addr: [u8; VF_INFO_BROADCAST_LEN],
}

impl VfInfoBroadcast {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) = VfInfoBroadcastBuffer::ref_from_prefix(payload)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    VF_INFO_BROADCAST_LEN,
                )
            })?;
        Self::new(&raw.addr).map_err(|err| {
            DecodeError::new(DecodeErrorKind::InvalidValue, err.to_string())
        })
    }
}

impl From<&VfInfoBroadcast> for VfInfoBroadcastBuffer {
    fn from(broadcast: &VfInfoBroadcast) -> Self {
        Self {
            addr: broadcast.addr,
        }
    }
}

impl Emitable for VfInfoBroadcast {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_bytes(out, VfInfoBroadcastBuffer::from(self).as_bytes());
        Ok(())
    }
}
