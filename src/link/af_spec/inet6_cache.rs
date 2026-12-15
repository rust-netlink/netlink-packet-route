// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

#[derive(Clone, Copy, Eq, PartialEq, Debug, Default)]
#[non_exhaustive]
pub struct Inet6CacheInfo {
    pub max_reasm_len: u32,
    pub tstamp: u32,
    pub reachable_time: u32,
    pub retrans_time: u32,
}

const LINK_INET6_CACHE_INFO_LEN: usize = 16;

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
pub(crate) struct Inet6CacheInfoBuffer {
    max_reasm_len: u32,
    tstamp: u32,
    reachable_time: u32,
    retrans_time: u32,
}

impl Inet6CacheInfo {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            Inet6CacheInfoBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    LINK_INET6_CACHE_INFO_LEN,
                )
            })?;
        Ok(Self {
            max_reasm_len: raw.max_reasm_len,
            tstamp: raw.tstamp,
            reachable_time: raw.reachable_time,
            retrans_time: raw.retrans_time,
        })
    }
}

impl From<&Inet6CacheInfo> for Inet6CacheInfoBuffer {
    fn from(cache_info: &Inet6CacheInfo) -> Self {
        Self {
            max_reasm_len: cache_info.max_reasm_len,
            tstamp: cache_info.tstamp,
            reachable_time: cache_info.reachable_time,
            retrans_time: cache_info.retrans_time,
        }
    }
}

impl Emitable for Inet6CacheInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = Inet6CacheInfoBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::Emitable;

    use super::Inet6CacheInfo;

    #[test]
    fn unsigned_fields_round_trip() {
        let cache_info = Inet6CacheInfo {
            max_reasm_len: u32::MAX,
            tstamp: u32::MAX - 1,
            reachable_time: 0x8000_0000,
            retrans_time: 0x8000_0001,
        };
        let mut payload = Vec::new();
        cache_info.emit(&mut payload).unwrap();

        assert_eq!(Inet6CacheInfo::parse(&payload).unwrap(), cache_info);
    }
}
