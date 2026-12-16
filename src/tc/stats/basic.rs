// SPDX-License-Identifier: MIT
use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

/// Byte/Packet throughput statistics
#[derive(Default, Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub struct TcStatsBasic {
    /// number of seen bytes
    pub bytes: u64,
    /// number of seen packets
    pub packets: u32,
}

// `struct gnet_stats_basic` without the 4 bytes tail padding, which is absent
// on i386 as `__u64` is only 4-byte aligned there.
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
pub(crate) struct TcStatsBasicBuffer {
    bytes: u64,
    packets: u32,
}

// The tail padding of 64-bit ABIs, always emitted.
const TC_STATS_BASIC_PADDING_LEN: usize = 4;

impl TcStatsBasic {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            TcStatsBasicBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<TcStatsBasicBuffer>(),
                )
            })?;
        Ok(Self {
            bytes: raw.bytes,
            packets: raw.packets,
        })
    }
}

impl From<&TcStatsBasic> for TcStatsBasicBuffer {
    fn from(value: &TcStatsBasic) -> Self {
        Self {
            bytes: value.bytes,
            packets: value.packets,
        }
    }
}

impl Emitable for TcStatsBasic {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = TcStatsBasicBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        out.append_zeroed(TC_STATS_BASIC_PADDING_LEN)
    }
}
