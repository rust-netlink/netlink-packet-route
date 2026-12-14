// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, append_u32, parse_u32, DecodeError, DefaultNla, EmitWriter,
    EncodeError, ErrorContext, Nla, NlaBuffer, Parseable,
};

use super::attribute::{
    IFLA_STATS_AF_SPEC, IFLA_STATS_LINK_64, IFLA_STATS_LINK_OFFLOAD_XSTATS,
    IFLA_STATS_LINK_XSTATS, IFLA_STATS_LINK_XSTATS_SLAVE,
};

/// A per-group mask inside the `IFLA_STATS_GET_FILTERS` request nest.
///
/// The value is the mask for the subgroup attributes of the corresponding
/// stats group, not the top-level [`StatsFilterMask`](super::StatsFilterMask).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum StatsGetFilter {
    Link64(u32),
    LinkXstats(u32),
    LinkXstatsSlave(u32),
    LinkOffloadXstats(u32),
    AfSpec(u32),
    Other(DefaultNla),
}

impl Nla for StatsGetFilter {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Link64(v)
            | Self::LinkXstats(v)
            | Self::LinkXstatsSlave(v)
            | Self::LinkOffloadXstats(v)
            | Self::AfSpec(v) => append_u32(out, *v),
            Self::Other(v) => append_bytes(out, v.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Link64(_) => IFLA_STATS_LINK_64,
            Self::LinkXstats(_) => IFLA_STATS_LINK_XSTATS,
            Self::LinkXstatsSlave(_) => IFLA_STATS_LINK_XSTATS_SLAVE,
            Self::LinkOffloadXstats(_) => IFLA_STATS_LINK_OFFLOAD_XSTATS,
            Self::AfSpec(_) => IFLA_STATS_AF_SPEC,
            Self::Other(v) => v.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for StatsGetFilter {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IFLA_STATS_LINK_64 => Self::Link64(
                parse_u32(payload).context("invalid stats link filter")?,
            ),
            IFLA_STATS_LINK_XSTATS => Self::LinkXstats(
                parse_u32(payload).context("invalid stats xstats filter")?,
            ),
            IFLA_STATS_LINK_XSTATS_SLAVE => Self::LinkXstatsSlave(
                parse_u32(payload)
                    .context("invalid stats xstats slave filter")?,
            ),
            IFLA_STATS_LINK_OFFLOAD_XSTATS => Self::LinkOffloadXstats(
                parse_u32(payload)
                    .context("invalid stats offload xstats filter")?,
            ),
            IFLA_STATS_AF_SPEC => Self::AfSpec(
                parse_u32(payload).context("invalid stats af_spec filter")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
