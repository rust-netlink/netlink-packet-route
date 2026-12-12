// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::stats::{header::STATS_HEADER_LEN, StatsAttribute, StatsHeader};

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct StatsMessage {
    pub header: StatsHeader,
    pub attributes: Vec<StatsAttribute>,
}

impl Parseable<[u8]> for StatsMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        Ok(Self {
            header: StatsHeader::parse(buf)
                .context("failed to parse stats message header")?,
            attributes: Vec::<StatsAttribute>::parse(&buf[STATS_HEADER_LEN..])
                .context("failed to parse stats message NLAs")?,
        })
    }
}

impl Emitable for StatsMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.header.emit_nested(out)?;
        self.attributes.emit_nested(out)
    }
}
