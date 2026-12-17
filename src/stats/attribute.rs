// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, parse_u8, DecodeError, DefaultNla, EmitWriter, Emitable,
    EncodeError, ErrorContext, Nla, NlaBuffer, Parseable,
    ParseableParametrized, NLA_F_NESTED,
};

use super::{
    af_spec::AfSpecStat,
    get_filters::StatsGetFilter,
    message::StatsMessageType,
    offload::{parse_offload_xstats_inner, OffloadXstat},
    xstats::LinkXstatGroup,
};
use crate::link::Stats64;

pub(crate) const IFLA_STATS_LINK_64: u16 = 1;
pub(crate) const IFLA_STATS_LINK_XSTATS: u16 = 2;
pub(crate) const IFLA_STATS_LINK_XSTATS_SLAVE: u16 = 3;
pub(crate) const IFLA_STATS_LINK_OFFLOAD_XSTATS: u16 = 4;
pub(crate) const IFLA_STATS_AF_SPEC: u16 = 5;
pub(crate) const IFLA_STATS_GET_FILTERS: u16 = 1;
pub(crate) const IFLA_STATS_SET_OFFLOAD_XSTATS_L3_STATS: u16 = 2;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum StatsAttribute {
    Link64(Stats64),
    LinkXstats(Vec<LinkXstatGroup>),
    LinkXstatsPort(Vec<LinkXstatGroup>),
    LinkOffloadXstats(Vec<OffloadXstat>),
    AfSpec(Vec<AfSpecStat>),
    /// `IFLA_STATS_GET_FILTERS` in an `RTM_GETSTATS` request.
    GetFilters(Vec<StatsGetFilter>),
    /// `IFLA_STATS_SET_OFFLOAD_XSTATS_L3_STATS` in an `RTM_SETSTATS` request.
    SetOffloadXstatsL3Stats(bool),
    Other(DefaultNla),
}

impl StatsAttribute {
    pub(crate) fn required_message_type(&self) -> Option<StatsMessageType> {
        match self {
            Self::Link64(_)
            | Self::LinkXstats(_)
            | Self::LinkXstatsPort(_)
            | Self::LinkOffloadXstats(_)
            | Self::AfSpec(_) => Some(StatsMessageType::NewStats),
            Self::GetFilters(_) => Some(StatsMessageType::GetStats),
            Self::SetOffloadXstatsL3Stats(_) => {
                Some(StatsMessageType::SetStats)
            }
            Self::Other(_) => None,
        }
    }
}

impl Nla for StatsAttribute {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Link64(v) => v.emit_nested(out),
            Self::LinkXstats(v) | Self::LinkXstatsPort(v) => {
                (v).emit_nested(out)
            }
            Self::LinkOffloadXstats(v) => (v).emit_nested(out),
            Self::AfSpec(v) => v.emit_nested(out),
            Self::GetFilters(v) => (v).emit_nested(out),
            Self::SetOffloadXstatsL3Stats(v) => {
                out.push(u8::from(*v));
                Ok(())
            }
            Self::Other(attr) => {
                append_bytes(out, attr.value());
                Ok(())
            }
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Link64(_) => IFLA_STATS_LINK_64,
            Self::LinkXstats(_) => IFLA_STATS_LINK_XSTATS,
            Self::LinkXstatsPort(_) => IFLA_STATS_LINK_XSTATS_SLAVE,
            Self::LinkOffloadXstats(_) => IFLA_STATS_LINK_OFFLOAD_XSTATS,
            Self::AfSpec(_) => IFLA_STATS_AF_SPEC,
            Self::GetFilters(_) => IFLA_STATS_GET_FILTERS | NLA_F_NESTED,
            Self::SetOffloadXstatsL3Stats(_) => {
                IFLA_STATS_SET_OFFLOAD_XSTATS_L3_STATS
            }
            Self::Other(attr) => attr.kind(),
        }
    }
}

impl<'a> ParseableParametrized<NlaBuffer<'a>, StatsMessageType>
    for StatsAttribute
{
    fn parse_with_param(
        buf: &NlaBuffer<'a>,
        message_type: StatsMessageType,
    ) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match message_type {
            StatsMessageType::NewStats => match buf.kind_bare() {
                IFLA_STATS_LINK_64 => Self::Link64(
                    Stats64::parse(payload)
                        .context("invalid IFLA_STATS_LINK_64 value")?,
                ),
                IFLA_STATS_LINK_XSTATS => {
                    let err = "invalid IFLA_STATS_LINK_XSTATS value";
                    Self::LinkXstats(
                        Vec::<LinkXstatGroup>::parse(buf).context(err)?,
                    )
                }
                IFLA_STATS_LINK_XSTATS_SLAVE => {
                    let err = "invalid IFLA_STATS_LINK_XSTATS_SLAVE value";
                    Self::LinkXstatsPort(
                        Vec::<LinkXstatGroup>::parse(buf).context(err)?,
                    )
                }
                IFLA_STATS_LINK_OFFLOAD_XSTATS => {
                    let err = "invalid IFLA_STATS_LINK_OFFLOAD_XSTATS value";
                    Self::LinkOffloadXstats(
                        parse_offload_xstats_inner(buf).context(err)?,
                    )
                }
                IFLA_STATS_AF_SPEC => {
                    let err = "invalid IFLA_STATS_AF_SPEC value";
                    Self::AfSpec(Vec::<AfSpecStat>::parse(buf).context(err)?)
                }
                kind => {
                    Self::Other(DefaultNla::parse(buf).with_context(|| {
                        format!("unknown IFLA_STATS type {kind}")
                    })?)
                }
            },
            StatsMessageType::GetStats => {
                match buf.kind_bare() {
                    IFLA_STATS_GET_FILTERS => {
                        let err = "invalid IFLA_STATS_GET_FILTERS value";
                        Self::GetFilters(
                            Vec::<StatsGetFilter>::parse(buf).context(err)?,
                        )
                    }
                    kind => Self::Other(DefaultNla::parse(buf).with_context(
                        || format!("unknown IFLA_STATS_GETSET type {kind}"),
                    )?),
                }
            }
            StatsMessageType::SetStats => match buf.kind_bare() {
                IFLA_STATS_SET_OFFLOAD_XSTATS_L3_STATS => {
                    Self::SetOffloadXstatsL3Stats(
                        parse_u8(payload).context(
                            "invalid IFLA_STATS_SET_OFFLOAD_XSTATS_L3_STATS \
                             value",
                        )? > 0,
                    )
                }
                kind => {
                    Self::Other(DefaultNla::parse(buf).with_context(|| {
                        format!("unknown IFLA_STATS_GETSET type {kind}")
                    })?)
                }
            },
        })
    }
}
