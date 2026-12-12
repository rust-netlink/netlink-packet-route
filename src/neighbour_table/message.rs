// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use super::{
    header::NEIGHBOUR_TABLE_HEADER_LEN, NeighbourTableAttribute,
    NeighbourTableHeader,
};

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NeighbourTableMessage {
    pub header: NeighbourTableHeader,
    pub attributes: Vec<NeighbourTableAttribute>,
}

impl Emitable for NeighbourTableMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.header.emit_nested(out)?;
        self.attributes.emit_nested(out)
    }
}

impl Parseable<[u8]> for NeighbourTableMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        Ok(NeighbourTableMessage {
            header: NeighbourTableHeader::parse(buf)
                .context("failed to parse neighbour table message header")?,
            attributes: Vec::<NeighbourTableAttribute>::parse(
                &buf[NEIGHBOUR_TABLE_HEADER_LEN..],
            )
            .context("failed to parse neighbour table message NLAs")?,
        })
    }
}
