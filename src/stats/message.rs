// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, NlasIterator,
    Parseable, ParseableParametrized,
};

use crate::stats::{header::STATS_HEADER_LEN, StatsAttribute, StatsHeader};

/// The rtnetlink message type whose attribute namespace applies to a
/// [`StatsMessage`].
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum StatsMessageType {
    /// `RTM_NEWSTATS` notification/reply attribute namespace.
    NewStats,
    /// `RTM_GETSTATS` request attribute namespace.
    GetStats,
    /// `RTM_SETSTATS` request attribute namespace.
    SetStats,
}

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct StatsMessage {
    pub header: StatsHeader,
    pub attributes: Vec<StatsAttribute>,
}

impl ParseableParametrized<[u8], StatsMessageType> for StatsMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: StatsMessageType,
    ) -> Result<Self, DecodeError> {
        let header = StatsHeader::parse(buf)
            .context("failed to parse stats message header")?;
        let mut attributes = vec![];
        for nla in NlasIterator::new(&buf[STATS_HEADER_LEN..])
            .context("failed to parse stats message NLAs")?
        {
            attributes.push(
                StatsAttribute::parse_with_param(&nla, message_type)
                    .context("failed to parse stats attribute")?,
            );
        }
        Ok(Self { header, attributes })
    }
}

impl Parseable<[u8]> for StatsMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        Self::parse_with_param(buf, StatsMessageType::NewStats)
    }
}

impl Emitable for StatsMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.header.emit_nested(out)?;
        self.attributes.emit_nested(out)
    }
}
