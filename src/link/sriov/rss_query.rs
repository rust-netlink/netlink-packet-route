// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::VfSetting;

const VF_INFO_RSS_QUERY_EN_LEN: usize = 8;

#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct VfInfoRssQueryEn {
    pub vf_id: u32,
    pub setting: VfSetting,
}

impl VfInfoRssQueryEn {
    pub fn new(vf_id: u32, setting: VfSetting) -> Self {
        Self { vf_id, setting }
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
pub(crate) struct VfInfoRssQueryEnBuffer {
    vf_id: u32,
    setting: u32,
}

impl VfInfoRssQueryEn {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) = VfInfoRssQueryEnBuffer::ref_from_prefix(payload)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    VF_INFO_RSS_QUERY_EN_LEN,
                )
            })?;
        Ok(Self::new(raw.vf_id, raw.setting.into()))
    }
}

impl From<&VfInfoRssQueryEn> for VfInfoRssQueryEnBuffer {
    fn from(rss_query: &VfInfoRssQueryEn) -> Self {
        Self {
            vf_id: rss_query.vf_id,
            setting: rss_query.setting.into(),
        }
    }
}

impl Emitable for VfInfoRssQueryEn {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_bytes(out, VfInfoRssQueryEnBuffer::from(self).as_bytes());
        Ok(())
    }
}
