// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
    ParseableParametrized,
};

use super::{
    attribute::VecRouteAttribute, header::ROUTE_HEADER_LEN, RouteAttribute,
    RouteHeader,
};

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct RouteMessage {
    pub header: RouteHeader,
    pub attributes: Vec<RouteAttribute>,
}

impl Emitable for RouteMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.header.emit_nested(out)?;
        self.attributes.emit_nested(out)
    }
}

impl Parseable<[u8]> for RouteMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header = RouteHeader::parse(buf)
            .context("failed to parse route message header")?;
        let address_family = header.address_family;
        let route_type = header.kind;
        Ok(RouteMessage {
            header,
            attributes: VecRouteAttribute::parse_with_param(
                &buf[ROUTE_HEADER_LEN..],
                (address_family, route_type),
            )
            .context("failed to parse route message NLAs")?
            .0,
        })
    }
}
