// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::{flags::NeighbourFlags, NeighbourState};
use crate::{route::RouteType, AddressFamily};

pub(crate) const NEIGHBOUR_HEADER_LEN: usize = 12;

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
pub(crate) struct NeighbourMessageBuffer {
    family: u8,
    _pad: [u8; 3],
    ifindex: u32,
    state: u16,
    flags: u8,
    kind: u8,
}

/// Neighbour headers have the following structure:
///
/// ```no_rust
/// 0                8                16              24               32
/// +----------------+----------------+----------------+----------------+
/// |     family     |                     padding                      |
/// +----------------+----------------+----------------+----------------+
/// |                             link index                            |
/// +----------------+----------------+----------------+----------------+
/// |              state              |     flags      |     ntype      |
/// +----------------+----------------+----------------+----------------+
/// ```
///
/// `NeighbourHeader` exposes all these fields.
// Linux kernel struct `struct ndmsg`
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NeighbourHeader {
    pub family: AddressFamily,
    /// Interface index.
    ///
    /// The Linux kernel declares `ndm_ifindex` as `__s32`, but it never emits
    /// a negative value and a negative value never matches an interface, hence
    /// `u32` is used. When sending to the kernel, make sure the value does not
    /// exceed [`i32::MAX`].
    pub ifindex: u32,
    /// Neighbour cache entry state.
    pub state: NeighbourState,
    /// Neighbour cache entry flags.
    pub flags: NeighbourFlags,
    /// Neighbour cache entry type.
    pub kind: RouteType,
}

impl NeighbourHeader {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) = NeighbourMessageBuffer::ref_from_prefix(payload)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    NEIGHBOUR_HEADER_LEN,
                )
            })?;
        Ok(Self {
            family: raw.family.into(),
            ifindex: raw.ifindex,
            state: raw.state.into(),
            flags: NeighbourFlags::from_bits_retain(raw.flags),
            kind: raw.kind.into(),
        })
    }
}

impl From<&NeighbourHeader> for NeighbourMessageBuffer {
    fn from(header: &NeighbourHeader) -> Self {
        Self {
            family: header.family.into(),
            _pad: [0; 3],
            ifindex: header.ifindex,
            state: header.state.into(),
            flags: header.flags.bits(),
            kind: header.kind.into(),
        }
    }
}

impl Emitable for NeighbourHeader {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = NeighbourMessageBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
