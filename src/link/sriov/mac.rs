// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, DecodeError, DecodeErrorKind, EmitWriter, Emitable,
    EncodeError,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

const MAX_ADDR_LEN: usize = 32;

const VF_INFO_MAC_LEN: usize = MAX_ADDR_LEN + 4;

#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct VfInfoMac {
    pub vf_id: u32,
    pub mac: [u8; MAX_ADDR_LEN],
}

impl VfInfoMac {
    pub fn new(vf_id: u32, mac: &[u8]) -> Result<Self, EncodeError> {
        if mac.len() > MAX_ADDR_LEN {
            return Err(EncodeError::too_large(format!(
                "VF MAC address length {} exceeds the maximum of {} bytes",
                mac.len(),
                MAX_ADDR_LEN
            )));
        }
        let mut ret = Self {
            vf_id,
            ..Default::default()
        };
        ret.mac[..mac.len()].copy_from_slice(mac);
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
pub(crate) struct VfInfoMacBuffer {
    vf_id: u32,
    mac: [u8; MAX_ADDR_LEN],
}

impl VfInfoMac {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            VfInfoMacBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(payload.len(), VF_INFO_MAC_LEN)
            })?;
        Self::new(raw.vf_id, &raw.mac).map_err(|err| {
            DecodeError::new(DecodeErrorKind::InvalidValue, err.to_string())
        })
    }
}

impl From<&VfInfoMac> for VfInfoMacBuffer {
    fn from(mac: &VfInfoMac) -> Self {
        Self {
            vf_id: mac.vf_id,
            mac: mac.mac,
        }
    }
}

impl Emitable for VfInfoMac {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_bytes(out, VfInfoMacBuffer::from(self).as_bytes());
        Ok(())
    }
}
