// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, parse_u32, parse_u64, DecodeError, EmitWriter, Emitable,
    EncodeError,
};

// `struct ifla_vf_guid` is `{ __u32 vf; __u64 guid; }`, so the padding after
// `vf` follows the C ABI alignment of `__u64`: `guid` is at offset 8 on most
// ABIs but at offset 4 on i386. rtnetlink has no compat translation, hence
// emit the native layout and pick the layout by payload length when parsing.
#[repr(C)]
struct IflaVfGuid {
    _vf: u32,
    _guid: u64,
}

const VF_INFO_GUID_LEN: usize = std::mem::size_of::<IflaVfGuid>();
const VF_INFO_GUID_OFFSET: usize = std::mem::offset_of!(IflaVfGuid, _guid);

const VF_INFO_GUID_UNPADDED_LEN: usize = 12;
const VF_INFO_GUID_PADDED_LEN: usize = 16;

#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct VfInfoGuid {
    pub vf_id: u32,
    pub guid: u64,
}

impl VfInfoGuid {
    pub fn new(vf_id: u32, guid: u64) -> Self {
        Self { vf_id, guid }
    }
}

impl VfInfoGuid {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let guid_offset = if payload.len() >= VF_INFO_GUID_PADDED_LEN {
            8
        } else if payload.len() >= VF_INFO_GUID_UNPADDED_LEN {
            4
        } else {
            return Err(DecodeError::buffer_too_small(
                payload.len(),
                VF_INFO_GUID_LEN,
            ));
        };
        Ok(Self::new(
            parse_u32(&payload[..4])?,
            parse_u64(&payload[guid_offset..guid_offset + 8])?,
        ))
    }
}

impl Emitable for VfInfoGuid {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let mut buf = [0u8; VF_INFO_GUID_LEN];
        buf[..4].copy_from_slice(&self.vf_id.to_ne_bytes());
        buf[VF_INFO_GUID_OFFSET..VF_INFO_GUID_OFFSET + 8]
            .copy_from_slice(&self.guid.to_ne_bytes());
        append_bytes(out, &buf);
        Ok(())
    }
}
