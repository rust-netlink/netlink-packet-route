// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use super::{header::NSID_HEADER_LEN, NsIdAttribute, NsIdHeader};

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NsIdMessage {
    pub header: NsIdHeader,
    pub attributes: Vec<NsIdAttribute>,
}

impl Parseable<[u8]> for NsIdMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        Ok(Self {
            header: NsIdHeader::parse(buf)
                .context("failed to parse nsid message header")?,
            attributes: Vec::<NsIdAttribute>::parse(&buf[NSID_HEADER_LEN..])
                .context("failed to parse nsid message NLAs")?,
        })
    }
}

impl Emitable for NsIdMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.header.emit_nested(out)?;
        self.attributes.emit_nested(out)?;
        Ok(())
    }
}
