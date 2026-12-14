// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, append_u16, parse_u16, DecodeError, EmitWriter, Emitable,
    EncodeError, ErrorContext, Parseable,
};

const IWEVASSOCREQIE: u16 = 0x8C07;
const IWEVASSOCRESPIE: u16 = 0x8C08;

#[cfg(target_pointer_width = "32")]
const IW_HEADER_LEN: usize = 4;
#[cfg(not(target_pointer_width = "32"))]
const IW_HEADER_LEN: usize = 8;

// `IWEVASSOCREQIE` and `IWEVASSOCRESPIE` are `iw_point` events. The event
// prefix is followed by the length and flags fields of `struct iw_point`,
// with native ABI padding on 64-bit targets, before the IE stream starts.
#[cfg(target_pointer_width = "32")]
const IW_POINT_HEADER_LEN: usize = 8;
#[cfg(not(target_pointer_width = "32"))]
const IW_POINT_HEADER_LEN: usize = 16;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum WirelessEvent {
    /// IEs used for association request. Please use wl_nl80211 crate to parse.
    AssociateRequest(Vec<u8>),
    /// IEs used for association response. Please use wl_nl80211 crate to
    /// parse.
    AssociateResponse(Vec<u8>),
    /// Unknown variant, holds raw payload including length and command
    Other(Vec<u8>),
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for WirelessEvent {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let payload = buf.as_ref();
        if payload.len() < IW_HEADER_LEN {
            return Err(DecodeError::buffer_too_small(
                payload.len(),
                IW_HEADER_LEN,
            )
            .context("invalid WirelessEvent"));
        }
        let cmd = parse_u16(&payload[2..4])?;
        Ok(match cmd {
            IWEVASSOCREQIE | IWEVASSOCRESPIE => {
                if payload.len() < IW_POINT_HEADER_LEN {
                    return Err(DecodeError::buffer_too_small(
                        payload.len(),
                        IW_POINT_HEADER_LEN,
                    )
                    .context("invalid iw_point WirelessEvent"));
                }
                let data = &payload[IW_POINT_HEADER_LEN..];
                if cmd == IWEVASSOCREQIE {
                    Self::AssociateRequest(data.to_vec())
                } else {
                    Self::AssociateResponse(data.to_vec())
                }
            }
            _ => Self::Other(payload.to_vec()),
        })
    }
}

impl Emitable for WirelessEvent {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Other(v) => append_bytes(out, v),
            Self::AssociateRequest(v) => {
                emit_associate_event(out, IWEVASSOCREQIE, v)?
            }
            Self::AssociateResponse(v) => {
                emit_associate_event(out, IWEVASSOCRESPIE, v)?
            }
        }
        Ok(())
    }
}

fn emit_associate_event(
    out: &mut EmitWriter<'_>,
    cmd: u16,
    value: &[u8],
) -> Result<(), EncodeError> {
    let data_len = u16::try_from(value.len()).map_err(|_| {
        EncodeError::too_large(format!(
            "wireless event payload is too long: {} > {} bytes",
            value.len(),
            u16::MAX
        ))
    })?;
    let len = IW_POINT_HEADER_LEN
        .checked_add(value.len())
        .ok_or_else(|| EncodeError::length_overflow("wireless event"))?;
    let len = u16::try_from(len).map_err(|_| {
        EncodeError::too_large(format!(
            "wireless event is too long: {len} > {} bytes",
            u16::MAX
        ))
    })?;
    append_u16(out, len);
    append_u16(out, cmd);
    // Padding before struct iw_point.length on 64-bit targets.
    append_bytes(out, &[0u8; IW_HEADER_LEN - 4]);
    append_u16(out, data_len);
    append_u16(out, 0); // iw_point.flags
                        // Padding before the IE stream on 64-bit targets.
    append_bytes(out, &[0u8; IW_POINT_HEADER_LEN - IW_HEADER_LEN - 4]);
    append_bytes(out, value);
    Ok(())
}
