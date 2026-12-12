// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use super::{
    attribute::PrefixAttribute,
    header::{PrefixHeader, PREFIX_HEADER_LEN},
};

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct PrefixMessage {
    pub header: PrefixHeader,
    pub attributes: Vec<PrefixAttribute>,
}

impl Emitable for PrefixMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.header.emit_nested(out)?;
        self.attributes.emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for PrefixMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        Ok(Self {
            header: PrefixHeader::parse(buf)
                .context("failed to parse prefix message header")?,
            attributes: Vec::<PrefixAttribute>::parse(
                &buf[PREFIX_HEADER_LEN..],
            )
            .context("failed to parse prefix message attributes")?,
        })
    }
}
