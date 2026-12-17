// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, append_u32, parse_u32, DecodeError, DefaultNla, EmitWriter,
    EncodeError, ErrorContext, Nla, NlaBuffer, Parseable,
};

use super::{
    attribute::IFLA_STATS_LINK_OFFLOAD_XSTATS, offload::OffloadXstatsFilterMask,
};

/// A subgroup filter inside `IFLA_STATS_GET_FILTERS` in an `RTM_GETSTATS`
/// request.
///
/// Linux supports subgroup filtering only for offload statistics. Select
/// top-level groups with [`StatsFilterMask`](super::StatsFilterMask).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum StatsGetFilter {
    /// The header must also select `StatsFilterMask::LinkOffloadXstats`.
    LinkOffloadXstats(OffloadXstatsFilterMask),
    Other(DefaultNla),
}

impl Nla for StatsGetFilter {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::LinkOffloadXstats(mask) => append_u32(out, mask.bits()),
            Self::Other(v) => append_bytes(out, v.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::LinkOffloadXstats(_) => IFLA_STATS_LINK_OFFLOAD_XSTATS,
            Self::Other(v) => v.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for StatsGetFilter {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Ok(match buf.kind_bare() {
            IFLA_STATS_LINK_OFFLOAD_XSTATS => Self::LinkOffloadXstats(
                OffloadXstatsFilterMask::from_bits_retain(
                    parse_u32(buf.value())
                        .context("invalid stats offload xstats filter")?,
                ),
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
