// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, DecodeError, DefaultNla, EmitWriter, Emitable, EncodeError,
    Nla, NlaBuffer, Parseable, ParseableParametrized,
};

use super::{
    TcStatsBasic, TcStatsQueue, TcStatsRateEst, TcStatsRateEst64, TcXstats,
};

const TCA_STATS_BASIC: u16 = 1;
const TCA_STATS_RATE_EST: u16 = 2;
const TCA_STATS_QUEUE: u16 = 3;
const TCA_STATS_APP: u16 = 4;
const TCA_STATS_RATE_EST64: u16 = 5;
// const TCA_STATS_PAD: u16 = 6;
const TCA_STATS_BASIC_HW: u16 = 7;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum TcStats2 {
    App(TcXstats),
    Basic(TcStatsBasic),
    RateEst(TcStatsRateEst),
    Queue(TcStatsQueue),
    RateEst64(TcStatsRateEst64),
    BasicHw(TcStatsBasic),
    Other(DefaultNla),
}

impl Nla for TcStats2 {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::App(v) => v.emit_nested(out)?,
            Self::Basic(v) => v.emit_nested(out)?,
            Self::RateEst(v) => v.emit_nested(out)?,
            Self::Queue(v) => v.emit_nested(out)?,
            Self::RateEst64(v) => v.emit_nested(out)?,
            Self::BasicHw(v) => v.emit_nested(out)?,
            Self::Other(ref nla) => append_bytes(out, nla.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::App(_) => TCA_STATS_APP,
            Self::Basic(_) => TCA_STATS_BASIC,
            Self::RateEst(_) => TCA_STATS_RATE_EST,
            Self::Queue(_) => TCA_STATS_QUEUE,
            Self::RateEst64(_) => TCA_STATS_RATE_EST64,
            Self::BasicHw(_) => TCA_STATS_BASIC_HW,
            Self::Other(ref nla) => nla.kind(),
        }
    }
}

impl<'a> ParseableParametrized<NlaBuffer<'a>, &str> for TcStats2 {
    fn parse_with_param(
        buf: &NlaBuffer<'a>,
        kind: &str,
    ) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            TCA_STATS_APP => Self::App(TcXstats::parse_with_param(buf, kind)?),
            TCA_STATS_BASIC => Self::Basic(TcStatsBasic::parse(payload)?),
            TCA_STATS_RATE_EST => {
                Self::RateEst(TcStatsRateEst::parse(payload)?)
            }
            TCA_STATS_QUEUE => Self::Queue(TcStatsQueue::parse(payload)?),
            TCA_STATS_RATE_EST64 => {
                Self::RateEst64(TcStatsRateEst64::parse(payload)?)
            }
            TCA_STATS_BASIC_HW => Self::BasicHw(TcStatsBasic::parse(payload)?),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
