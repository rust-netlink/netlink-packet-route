// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, DecodeError, DecodeErrorKind, EmitWriter, Emitable,
    EncodeError, Parseable,
};

const MAX_PHYS_ITEM_ID_LEN: usize = 32;

#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct LinkPhysId {
    id: [u8; MAX_PHYS_ITEM_ID_LEN],
    len: u8,
}

impl LinkPhysId {
    /// Create a physical ID from its raw bytes.
    pub fn new(id: impl AsRef<[u8]>) -> Result<Self, EncodeError> {
        let id = id.as_ref();
        if id.len() > MAX_PHYS_ITEM_ID_LEN {
            return Err(EncodeError::too_large(format!(
                "physical id length {} exceeds the maximum of {} bytes",
                id.len(),
                MAX_PHYS_ITEM_ID_LEN
            )));
        }
        let mut stored = [0; MAX_PHYS_ITEM_ID_LEN];
        stored[..id.len()].copy_from_slice(id);
        Ok(Self {
            id: stored,
            len: id.len() as u8,
        })
    }

    /// Return the physical ID bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.id[..usize::from(self.len)]
    }

    /// Return the physical ID length in bytes.
    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    /// Return whether the physical ID is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Parseable<[u8]> for LinkPhysId {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        Self::new(buf).map_err(|err| {
            DecodeError::new(DecodeErrorKind::InvalidLength, err.to_string())
        })
    }
}

impl Emitable for LinkPhysId {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_bytes(out, self.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{Emitable, EncodeErrorKind, Parseable};

    use super::*;

    #[test]
    fn rejects_length_beyond_storage() {
        let error = LinkPhysId::new([0; MAX_PHYS_ITEM_ID_LEN + 1]).unwrap_err();
        assert_eq!(error.kind(), EncodeErrorKind::TooLarge);
        assert!(LinkPhysId::parse(&[0; MAX_PHYS_ITEM_ID_LEN + 1]).is_err());
    }

    #[test]
    fn new_preserves_bytes() {
        let phys_id = LinkPhysId::new([1, 2, 3]).unwrap();
        assert_eq!(phys_id.as_bytes(), [1, 2, 3]);
        assert_eq!(phys_id.len(), 3);
        assert!(!phys_id.is_empty());
    }

    #[test]
    fn emit_accepts_maximum_length() {
        let phys_id = LinkPhysId::new([0xaa; MAX_PHYS_ITEM_ID_LEN]).unwrap();
        let mut out = Vec::new();
        phys_id.emit(&mut out).unwrap();
        assert_eq!(out, [0xaa; MAX_PHYS_ITEM_ID_LEN]);
    }

    #[test]
    fn default_is_empty() {
        let phys_id = LinkPhysId::default();
        assert_eq!(phys_id.len(), 0);
        assert!(phys_id.is_empty());
        assert!(phys_id.as_bytes().is_empty());

        let mut out = Vec::new();
        phys_id.emit(&mut out).unwrap();
        assert!(out.is_empty());
    }
}
