// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Parseable, ParseableParametrized,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    address::{AddressAttribute, AddressHeaderFlags, AddressScope},
    AddressFamily,
};

const ADDRESS_HEADER_LEN: usize = 8;

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct AddressMessageBuffer {
    family: u8,
    prefix_len: u8,
    flags: u8,
    scope: u8,
    index: u32,
}

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct AddressMessage {
    pub header: AddressHeader,
    pub attributes: Vec<AddressAttribute>,
}

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct AddressHeader {
    pub family: AddressFamily,
    pub prefix_len: u8,
    pub flags: AddressHeaderFlags,
    pub scope: AddressScope,
    pub index: u32,
}

impl AddressHeader {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            AddressMessageBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(payload.len(), ADDRESS_HEADER_LEN)
            })?;
        Ok(Self {
            family: raw.family.into(),
            prefix_len: raw.prefix_len,
            flags: AddressHeaderFlags::from_bits_retain(raw.flags),
            scope: raw.scope.into(),
            index: raw.index,
        })
    }
}

impl From<&AddressHeader> for AddressMessageBuffer {
    fn from(header: &AddressHeader) -> Self {
        Self {
            family: header.family.into(),
            prefix_len: header.prefix_len,
            flags: header.flags.bits(),
            scope: header.scope.into(),
            index: header.index,
        }
    }
}

impl Emitable for AddressHeader {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = AddressMessageBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

impl Emitable for AddressMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.header.emit_nested(out)?;
        self.attributes.emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for AddressMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header = AddressHeader::parse(buf)
            .context("failed to parse address message header")?;
        let attributes = Vec::<AddressAttribute>::parse_with_param(
            &buf[ADDRESS_HEADER_LEN..],
            header.family,
        )
        .context("failed to parse address message NLAs")?;
        Ok(AddressMessage { header, attributes })
    }
}
