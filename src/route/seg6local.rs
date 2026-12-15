// SPDX-License-Identifier: MIT
use std::{
    fmt::Debug,
    net::{Ipv4Addr, Ipv6Addr},
};

use netlink_packet_core::{
    append_bytes, append_u16_be, append_u32, parse_u16_be, parse_u32,
    DecodeError, DefaultNla, EmitWriter, EncodeError, EncodeErrorKind,
    ErrorContext, Nla, NlaBuffer, Parseable,
};

use super::{ipv6_routing::srh_segment_count, Ipv6RoutingType};
use crate::ip::{parse_ipv4_addr, parse_ipv6_addr};

const SEG6_LOCAL_UNSPEC: u16 = 0;
const SEG6_LOCAL_ACTION: u16 = 1;
const SEG6_LOCAL_SRH: u16 = 2;
const SEG6_LOCAL_TABLE: u16 = 3;
const SEG6_LOCAL_NH4: u16 = 4;
const SEG6_LOCAL_NH6: u16 = 5;
const SEG6_LOCAL_IIF: u16 = 6;
const SEG6_LOCAL_OIF: u16 = 7;
const SEG6_LOCAL_VRFTABLE: u16 = 9;

const SEG6_LOCAL_SRH_FIXED_LEN: usize = 8;
const SEG6_LOCAL_SEGMENT_LEN: usize = 16;

const SR6_FLAG1_PROTECTED: u8 = 1 << 6;
const SR6_FLAG1_OAM: u8 = 1 << 5;
const SR6_FLAG1_ALERT: u8 = 1 << 4;
const SR6_FLAG1_HMAC: u8 = 1 << 3;

bitflags! {
    /// `SR6_FLAG1_*` flags of the segment routing header carried by
    /// `SEG6_LOCAL_SRH`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub struct Seg6LocalSrhFlags: u8 {
        const Protected = SR6_FLAG1_PROTECTED;
        const Oam = SR6_FLAG1_OAM;
        const Alert = SR6_FLAG1_ALERT;
        const Hmac = SR6_FLAG1_HMAC;
        const _ = !0;
    }
}

const SEG6_LOCAL_ACTION_END: u32 = 1;
const SEG6_LOCAL_ACTION_END_X: u32 = 2;
const SEG6_LOCAL_ACTION_END_T: u32 = 3;
const SEG6_LOCAL_ACTION_END_DX2: u32 = 4;
const SEG6_LOCAL_ACTION_END_DX6: u32 = 5;
const SEG6_LOCAL_ACTION_END_DX4: u32 = 6;
const SEG6_LOCAL_ACTION_END_DT6: u32 = 7;
const SEG6_LOCAL_ACTION_END_DT4: u32 = 8;
const SEG6_LOCAL_ACTION_END_B6: u32 = 9;
const SEG6_LOCAL_ACTION_END_B6_ENCAP: u32 = 10;
const SEG6_LOCAL_ACTION_END_BM: u32 = 11;
const SEG6_LOCAL_ACTION_END_S: u32 = 12;
const SEG6_LOCAL_ACTION_END_AS: u32 = 13;
const SEG6_LOCAL_ACTION_END_AM: u32 = 14;
const SEG6_LOCAL_ACTION_END_BPF: u32 = 15;
const SEG6_LOCAL_ACTION_END_DT46: u32 = 16;

/// Actions of `SEG6_LOCAL_ACTION` attribute, the string representation
/// follows `iproute2`.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum Seg6LocalAction {
    #[default]
    Unspec,
    End,
    EndX,
    EndT,
    EndDx2,
    EndDx6,
    EndDx4,
    EndDt6,
    EndDt4,
    EndB6,
    EndB6Encap,
    EndBm,
    EndS,
    EndAs,
    EndAm,
    EndBpf,
    EndDt46,
    Other(u32),
}

impl From<u32> for Seg6LocalAction {
    fn from(d: u32) -> Self {
        match d {
            SEG6_LOCAL_ACTION_END => Self::End,
            SEG6_LOCAL_ACTION_END_X => Self::EndX,
            SEG6_LOCAL_ACTION_END_T => Self::EndT,
            SEG6_LOCAL_ACTION_END_DX2 => Self::EndDx2,
            SEG6_LOCAL_ACTION_END_DX6 => Self::EndDx6,
            SEG6_LOCAL_ACTION_END_DX4 => Self::EndDx4,
            SEG6_LOCAL_ACTION_END_DT6 => Self::EndDt6,
            SEG6_LOCAL_ACTION_END_DT4 => Self::EndDt4,
            SEG6_LOCAL_ACTION_END_B6 => Self::EndB6,
            SEG6_LOCAL_ACTION_END_B6_ENCAP => Self::EndB6Encap,
            SEG6_LOCAL_ACTION_END_BM => Self::EndBm,
            SEG6_LOCAL_ACTION_END_S => Self::EndS,
            SEG6_LOCAL_ACTION_END_AS => Self::EndAs,
            SEG6_LOCAL_ACTION_END_AM => Self::EndAm,
            SEG6_LOCAL_ACTION_END_BPF => Self::EndBpf,
            SEG6_LOCAL_ACTION_END_DT46 => Self::EndDt46,
            d => Self::Other(d),
        }
    }
}

impl From<Seg6LocalAction> for u32 {
    fn from(v: Seg6LocalAction) -> Self {
        match v {
            Seg6LocalAction::Unspec => 0,
            Seg6LocalAction::End => SEG6_LOCAL_ACTION_END,
            Seg6LocalAction::EndX => SEG6_LOCAL_ACTION_END_X,
            Seg6LocalAction::EndT => SEG6_LOCAL_ACTION_END_T,
            Seg6LocalAction::EndDx2 => SEG6_LOCAL_ACTION_END_DX2,
            Seg6LocalAction::EndDx6 => SEG6_LOCAL_ACTION_END_DX6,
            Seg6LocalAction::EndDx4 => SEG6_LOCAL_ACTION_END_DX4,
            Seg6LocalAction::EndDt6 => SEG6_LOCAL_ACTION_END_DT6,
            Seg6LocalAction::EndDt4 => SEG6_LOCAL_ACTION_END_DT4,
            Seg6LocalAction::EndB6 => SEG6_LOCAL_ACTION_END_B6,
            Seg6LocalAction::EndB6Encap => SEG6_LOCAL_ACTION_END_B6_ENCAP,
            Seg6LocalAction::EndBm => SEG6_LOCAL_ACTION_END_BM,
            Seg6LocalAction::EndS => SEG6_LOCAL_ACTION_END_S,
            Seg6LocalAction::EndAs => SEG6_LOCAL_ACTION_END_AS,
            Seg6LocalAction::EndAm => SEG6_LOCAL_ACTION_END_AM,
            Seg6LocalAction::EndBpf => SEG6_LOCAL_ACTION_END_BPF,
            Seg6LocalAction::EndDt46 => SEG6_LOCAL_ACTION_END_DT46,
            Seg6LocalAction::Other(d) => d,
        }
    }
}

impl std::fmt::Display for Seg6LocalAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unspec => write!(f, "unspec"),
            Self::End => write!(f, "End"),
            Self::EndX => write!(f, "End.X"),
            Self::EndT => write!(f, "End.T"),
            Self::EndDx2 => write!(f, "End.DX2"),
            Self::EndDx6 => write!(f, "End.DX6"),
            Self::EndDx4 => write!(f, "End.DX4"),
            Self::EndDt6 => write!(f, "End.DT6"),
            Self::EndDt4 => write!(f, "End.DT4"),
            Self::EndB6 => write!(f, "End.B6"),
            Self::EndB6Encap => write!(f, "End.B6.Encaps"),
            Self::EndBm => write!(f, "End.BM"),
            Self::EndS => write!(f, "End.S"),
            Self::EndAs => write!(f, "End.AS"),
            Self::EndAm => write!(f, "End.AM"),
            Self::EndBpf => write!(f, "End.BPF"),
            Self::EndDt46 => write!(f, "End.DT46"),
            Self::Other(d) => write!(f, "other({d})"),
        }
    }
}

/// The segment routing header of `SEG6_LOCAL_SRH` attribute.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Seg6LocalSrh {
    pub next_header: u8,
    pub routing_type: Ipv6RoutingType,
    /// Must not exceed the last index in the segment list.
    pub segments_left: u8,
    pub flags: Seg6LocalSrhFlags,
    pub tag: u16,
    /// Segment addresses in traversal order, matching `iproute2`.
    /// The wire `first_segment` is the number of addresses minus one.
    pub segments: Vec<Ipv6Addr>,
}

impl Default for Seg6LocalSrh {
    fn default() -> Self {
        Self {
            next_header: 0,
            routing_type: Ipv6RoutingType::SegmentRouting,
            segments_left: 0,
            flags: Seg6LocalSrhFlags::empty(),
            tag: 0,
            segments: Vec::new(),
        }
    }
}

impl Nla for Seg6LocalSrh {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let count = srh_segment_count(&self.segments)?;
        let first_segment = count - 1;
        if self.segments_left > first_segment {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "SEG6_LOCAL_SRH segments_left {} exceeds first_segment \
                     {first_segment}",
                    self.segments_left
                ),
            ));
        }
        out.push(self.next_header);
        out.push(count * 2);
        out.push(self.routing_type.into());
        out.push(self.segments_left);
        out.push(first_segment);
        out.push(self.flags.bits());
        append_u16_be(out, self.tag);
        for segment in self.segments.iter().rev() {
            append_bytes(out, &segment.octets());
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        SEG6_LOCAL_SRH
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Seg6LocalSrh {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        if payload.len() < SEG6_LOCAL_SRH_FIXED_LEN {
            return Err(DecodeError::from(format!(
                "Invalid SEG6_LOCAL_SRH value {payload:?}"
            )));
        }
        let hdr_len = payload[1] as usize;
        let srh_len = (hdr_len + 1) * 8;
        let segments_left = payload[3];
        let first_segment = payload[4];
        let count = usize::from(first_segment) + 1;
        // Only uncompressed SRH without extension TLV is supported, other
        // cases are handled by `RouteSeg6LocalTunnel::Other`.
        if srh_len != payload.len()
            || segments_left > first_segment
            || srh_len
                != SEG6_LOCAL_SRH_FIXED_LEN + count * SEG6_LOCAL_SEGMENT_LEN
        {
            return Err(DecodeError::from(format!(
                "Unsupported SEG6_LOCAL_SRH value {payload:?}"
            )));
        }
        let mut segments = Vec::new();
        let mut offset = SEG6_LOCAL_SRH_FIXED_LEN;
        while offset + SEG6_LOCAL_SEGMENT_LEN <= payload.len() {
            segments.push(parse_ipv6_addr(
                &payload[offset..offset + SEG6_LOCAL_SEGMENT_LEN],
            )?);
            offset += SEG6_LOCAL_SEGMENT_LEN;
        }
        segments.reverse();
        Ok(Self {
            next_header: payload[0],
            routing_type: payload[2].into(),
            segments_left,
            flags: Seg6LocalSrhFlags::from_bits_retain(payload[5]),
            tag: parse_u16_be(&payload[6..8])
                .context("Invalid SEG6_LOCAL_SRH tag")?,
            segments,
        })
    }
}

/// Netlink attributes for `RTA_ENCAP` with `RTA_ENCAP_TYPE` set to
/// `LWTUNNEL_ENCAP_SEG6_LOCAL`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub enum RouteSeg6LocalTunnel {
    #[default]
    Unspecified,
    Action(Seg6LocalAction),
    Srh(Seg6LocalSrh),
    Table(u32),
    Nh4(Ipv4Addr),
    Nh6(Ipv6Addr),
    Iif(u32),
    Oif(u32),
    VrfTable(u32),
    Other(DefaultNla),
}

impl std::fmt::Display for RouteSeg6LocalTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unspecified => write!(f, "unspecified"),
            Self::Action(action) => write!(f, "action {action}"),
            Self::Srh(srh) => write!(
                f,
                "srh segs {} [ {} ]",
                srh.segments.len(),
                srh.segments
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<String>>()
                    .join(" ")
            ),
            Self::Table(table) => write!(f, "table {table}"),
            Self::Nh4(addr) => write!(f, "nh4 {addr}"),
            Self::Nh6(addr) => write!(f, "nh6 {addr}"),
            Self::Iif(iif) => write!(f, "iif {iif}"),
            Self::Oif(oif) => write!(f, "oif {oif}"),
            Self::VrfTable(table) => write!(f, "vrftable {table}"),
            Self::Other(other) => other.fmt(f),
        }
    }
}

impl Nla for RouteSeg6LocalTunnel {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Action(action) => append_u32(out, u32::from(*action)),
            Self::Srh(srh) => srh.emit_value(out)?,
            Self::Table(value)
            | Self::Iif(value)
            | Self::Oif(value)
            | Self::VrfTable(value) => append_u32(out, *value),
            Self::Nh4(addr) => append_bytes(out, &addr.octets()),
            Self::Nh6(addr) => append_bytes(out, &addr.octets()),
            Self::Other(other) => append_bytes(out, other.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => SEG6_LOCAL_UNSPEC,
            Self::Action(_) => SEG6_LOCAL_ACTION,
            Self::Srh(_) => SEG6_LOCAL_SRH,
            Self::Table(_) => SEG6_LOCAL_TABLE,
            Self::Nh4(_) => SEG6_LOCAL_NH4,
            Self::Nh6(_) => SEG6_LOCAL_NH6,
            Self::Iif(_) => SEG6_LOCAL_IIF,
            Self::Oif(_) => SEG6_LOCAL_OIF,
            Self::VrfTable(_) => SEG6_LOCAL_VRFTABLE,
            Self::Other(other) => other.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for RouteSeg6LocalTunnel {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            SEG6_LOCAL_UNSPEC => Self::Unspecified,
            SEG6_LOCAL_ACTION => Self::Action(Seg6LocalAction::from(
                parse_u32(payload).context("invalid SEG6_LOCAL_ACTION")?,
            )),
            SEG6_LOCAL_SRH => match Seg6LocalSrh::parse(buf) {
                Ok(srh) => Self::Srh(srh),
                Err(_) => Self::Other(DefaultNla::parse(buf)?),
            },
            SEG6_LOCAL_TABLE => Self::Table(
                parse_u32(payload).context("invalid SEG6_LOCAL_TABLE")?,
            ),
            SEG6_LOCAL_NH4 => Self::Nh4(
                parse_ipv4_addr(payload).context("invalid SEG6_LOCAL_NH4")?,
            ),
            SEG6_LOCAL_NH6 => Self::Nh6(
                parse_ipv6_addr(payload).context("invalid SEG6_LOCAL_NH6")?,
            ),
            SEG6_LOCAL_IIF => {
                Self::Iif(parse_u32(payload).context("invalid SEG6_LOCAL_IIF")?)
            }
            SEG6_LOCAL_OIF => {
                Self::Oif(parse_u32(payload).context("invalid SEG6_LOCAL_OIF")?)
            }
            SEG6_LOCAL_VRFTABLE => Self::VrfTable(
                parse_u32(payload).context("invalid SEG6_LOCAL_VRFTABLE")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
