// SPDX-License-Identifier: MIT
use std::net::Ipv6Addr;

use netlink_packet_core::{
    append_bytes, append_u32, append_u32_be, parse_u32, DecodeError,
    DefaultNla, EmitWriter, EncodeError, EncodeErrorKind, ErrorContext, Nla,
    NlaBuffer, Parseable,
};
use zerocopy::{
    byteorder::big_endian::U16, FromBytes, Immutable, IntoBytes, KnownLayout,
    Unaligned,
};

use super::{ipv6_routing::srh_next_header, Ipv6RoutingType};
use crate::{ip::parse_ipv6_addr, IpProtocol};

const SEG6_IPTUN_MODE_INLINE: i32 = 0;
const SEG6_IPTUN_MODE_ENCAP: i32 = 1;
const SEG6_IPTUN_MODE_L2ENCAP: i32 = 2;
const SEG6_IPTUN_MODE_ENCAP_RED: i32 = 3;
const SEG6_IPTUN_MODE_L2ENCAP_RED: i32 = 4;

#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum Seg6Mode {
    /// Insert the SRH into an existing IPv6 packet.
    #[default]
    Inline,
    /// Encapsulate packets in an outer IPv6 header carrying the SRH.
    Encap,
    /// Encapsulate L2 frames in an outer IPv6 header carrying the SRH.
    L2Encap,
    /// Reduced encapsulation mode (`H.Encaps.Red`).
    EncapRed,
    /// Reduced L2 encapsulation mode (`H.L2Encaps.Red`).
    L2EncapRed,
    /// An SRv6 mode unknown to this crate.
    Other(i32),
}

impl From<Seg6Mode> for i32 {
    fn from(value: Seg6Mode) -> Self {
        match value {
            Seg6Mode::Inline => SEG6_IPTUN_MODE_INLINE,
            Seg6Mode::Encap => SEG6_IPTUN_MODE_ENCAP,
            Seg6Mode::L2Encap => SEG6_IPTUN_MODE_L2ENCAP,
            Seg6Mode::EncapRed => SEG6_IPTUN_MODE_ENCAP_RED,
            Seg6Mode::L2EncapRed => SEG6_IPTUN_MODE_L2ENCAP_RED,
            Seg6Mode::Other(value) => value,
        }
    }
}

impl From<i32> for Seg6Mode {
    fn from(value: i32) -> Self {
        match value {
            SEG6_IPTUN_MODE_INLINE => Seg6Mode::Inline,
            SEG6_IPTUN_MODE_ENCAP => Seg6Mode::Encap,
            SEG6_IPTUN_MODE_L2ENCAP => Seg6Mode::L2Encap,
            SEG6_IPTUN_MODE_ENCAP_RED => Seg6Mode::EncapRed,
            SEG6_IPTUN_MODE_L2ENCAP_RED => Seg6Mode::L2EncapRed,
            value => Seg6Mode::Other(value),
        }
    }
}

const SEG6_IPTUNNEL_SRH: u16 = 1;
// `tunsrc` of the `encap seg6` command.
const SEG6_IPTUNNEL_SRC: u16 = 2;
// `lookup` of the `encap seg6` command. The kernel parses and dumps it since
// Linux 7.3, older kernels drop it.
const SEG6_IPTUNNEL_TABLE: u16 = 3;

const SR6_FLAG1_PROTECTED: u8 = 1 << 6;
const SR6_FLAG1_OAM: u8 = 1 << 5;
const SR6_FLAG1_ALERT: u8 = 1 << 4;
const SR6_FLAG1_HMAC: u8 = 1 << 3;

bitflags! {
    /// `SR6_FLAG1_*` flags in an IPv6 segment routing header.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub struct Seg6SrhFlags: u8 {
        const Protected = SR6_FLAG1_PROTECTED;
        const Oam = SR6_FLAG1_OAM;
        const Alert = SR6_FLAG1_ALERT;
        const Hmac = SR6_FLAG1_HMAC;
        const _ = !0;
    }
}

const SR6_TLV_INGRESS: u8 = 1;
const SR6_TLV_EGRESS: u8 = 2;
const SR6_TLV_OPAQUE: u8 = 3;
const SR6_TLV_PADDING: u8 = 4;
const SR6_TLV_HMAC: u8 = 5;
const SR6_HMAC_TLV_DATA_LEN: usize = 38;

/// One type-length-value entry in an IPv6 segment routing header.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Seg6SrhTlv {
    Ingress(Vec<u8>),
    Egress(Vec<u8>),
    Opaque(Vec<u8>),
    Padding(Vec<u8>),
    /// A canonical 40-byte `SR6_TLV_HMAC` entry.
    Hmac {
        /// The two reserved octets, preserved verbatim.
        reserved: [u8; 2],
        /// The HMAC key ID in host byte order.
        key_id: u32,
        /// The 32-octet HMAC field, preserved verbatim.
        mac: [u8; 32],
    },
    /// An unknown TLV type, or a type-5 TLV without the canonical layout.
    Other {
        typ: u8,
        data: Vec<u8>,
    },
}

impl Seg6SrhTlv {
    fn typ(&self) -> u8 {
        match self {
            Self::Ingress(_) => SR6_TLV_INGRESS,
            Self::Egress(_) => SR6_TLV_EGRESS,
            Self::Opaque(_) => SR6_TLV_OPAQUE,
            Self::Padding(_) => SR6_TLV_PADDING,
            Self::Hmac { .. } => SR6_TLV_HMAC,
            Self::Other { typ, .. } => *typ,
        }
    }

    fn data_len(&self) -> usize {
        match self {
            Self::Ingress(data)
            | Self::Egress(data)
            | Self::Opaque(data)
            | Self::Padding(data)
            | Self::Other { data, .. } => data.len(),
            Self::Hmac { .. } => SR6_HMAC_TLV_DATA_LEN,
        }
    }

    fn wire_len(&self) -> Result<usize, EncodeError> {
        let data_len = self.data_len();
        if data_len > usize::from(u8::MAX) {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "SRH TLV data is {data_len} bytes, maximum is {}",
                    u8::MAX
                ),
            ));
        }
        Ok(2 + data_len)
    }

    fn emit(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.wire_len()?;
        out.push(self.typ());
        out.push(self.data_len() as u8);
        match self {
            Self::Ingress(data)
            | Self::Egress(data)
            | Self::Opaque(data)
            | Self::Padding(data)
            | Self::Other { data, .. } => append_bytes(out, data),
            Self::Hmac {
                reserved,
                key_id,
                mac,
            } => {
                append_bytes(out, reserved);
                append_u32_be(out, *key_id);
                append_bytes(out, mac);
            }
        }
        Ok(())
    }

    fn parse(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        if buf.len() < 2 {
            return Err(DecodeError::from(
                "truncated SRH TLV header: fewer than 2 bytes",
            ));
        }
        let typ = buf[0];
        let data_len = usize::from(buf[1]);
        let wire_len = 2 + data_len;
        if wire_len > buf.len() {
            return Err(DecodeError::from(format!(
                "truncated SRH TLV type {typ}: needs {wire_len} bytes, got {}",
                buf.len()
            )));
        }
        let data = &buf[2..wire_len];
        let tlv = match typ {
            SR6_TLV_INGRESS => Self::Ingress(data.to_vec()),
            SR6_TLV_EGRESS => Self::Egress(data.to_vec()),
            SR6_TLV_OPAQUE => Self::Opaque(data.to_vec()),
            SR6_TLV_PADDING => Self::Padding(data.to_vec()),
            SR6_TLV_HMAC if data_len == SR6_HMAC_TLV_DATA_LEN => {
                let reserved = [data[0], data[1]];
                let key_id =
                    u32::from_be_bytes([data[2], data[3], data[4], data[5]]);
                let mut mac = [0u8; 32];
                mac.copy_from_slice(&data[6..]);
                Self::Hmac {
                    reserved,
                    key_id,
                    mac,
                }
            }
            _ => Self::Other {
                typ,
                data: data.to_vec(),
            },
        };
        Ok((tlv, wire_len))
    }
}

/// The `SEG6_IPTUNNEL_SRH` attribute payload.
///
/// This models `struct seg6_iptunnel_encap` followed by
/// `struct ipv6_sr_hdr`. The wire `hdrlen` and `first_segment` fields are
/// derived from `segments` and `tlvs`, while all fields that can vary
/// independently are exposed.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Seg6Header {
    // Operation mode
    pub mode: Seg6Mode,
    /// Next-header value stored in the SRH.
    ///
    /// The kernel replaces this when constructing the packet. It is retained
    /// here because netlink configuration and dumps preserve the stored byte.
    pub next_header: IpProtocol,
    /// Routing header type. The kernel requires `SegmentRouting` (`4`).
    pub routing_type: Ipv6RoutingType,
    /// Current segment index. Must not exceed the last segment index.
    pub segments_left: u8,
    /// SRH flags; unknown bits are retained.
    pub flags: Seg6SrhFlags,
    /// The SRH tag in host byte order; encoded big-endian on the wire.
    pub tag: u16,
    /// Segment addresses in traversal order, matching `iproute2`.
    pub segments: Vec<Ipv6Addr>,
    /// Type-length-value entries in wire order.
    pub tlvs: Vec<Seg6SrhTlv>,
}

impl Default for Seg6Header {
    fn default() -> Self {
        Self {
            mode: Seg6Mode::default(),
            next_header: IpProtocol::Hopopts,
            routing_type: Ipv6RoutingType::SegmentRouting,
            segments_left: 0,
            flags: Seg6SrhFlags::empty(),
            tag: 0,
            segments: Vec::new(),
            tlvs: Vec::new(),
        }
    }
}

impl Seg6Header {
    /// Return the HMAC key ID when the HMAC flag and final HMAC TLV agree.
    #[must_use]
    pub fn hmac_key_id(&self) -> Option<u32> {
        if !self.flags.contains(Seg6SrhFlags::Hmac) {
            return None;
        }
        match self.tlvs.last()? {
            Seg6SrhTlv::Hmac { key_id, .. } => Some(*key_id),
            _ => None,
        }
    }

    /// Enable the HMAC flag and install a canonical trailing HMAC TLV.
    pub fn set_hmac(&mut self, key_id: u32) {
        self.flags.insert(Seg6SrhFlags::Hmac);
        if let Some(Seg6SrhTlv::Hmac {
            reserved,
            key_id: existing_key_id,
            mac,
        }) = self.tlvs.last_mut()
        {
            *reserved = [0; 2];
            *existing_key_id = key_id;
            *mac = [0; 32];
        } else {
            self.tlvs.push(Seg6SrhTlv::Hmac {
                reserved: [0; 2],
                key_id,
                mac: [0; 32],
            });
        }
    }

    fn layout(&self) -> Result<(u8, u8, usize), EncodeError> {
        let first_segment =
            self.segments.len().checked_sub(1).ok_or_else(|| {
                EncodeError::new(
                    EncodeErrorKind::InvalidValue,
                    "an SRv6 header requires at least one segment",
                )
            })?;
        let first_segment = u8::try_from(first_segment).map_err(|_| {
            EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "SRv6 header has {} segments, maximum is 127 or fewer \
                     when TLVs are present",
                    self.segments.len()
                ),
            )
        })?;
        if self.segments_left > first_segment {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "SRH segments_left {} exceeds last segment {first_segment}",
                    self.segments_left
                ),
            ));
        }
        if self.routing_type != Ipv6RoutingType::SegmentRouting {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "SRv6 requires routing type SegmentRouting (4), got {:?}",
                    self.routing_type
                ),
            ));
        }

        let mut tlv_bytes = 0usize;
        for tlv in &self.tlvs {
            tlv_bytes =
                tlv_bytes.checked_add(tlv.wire_len()?).ok_or_else(|| {
                    EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        "SRH TLV length overflow",
                    )
                })?;
        }
        let segments_bytes = self
            .segments
            .len()
            .checked_mul(SEG6_SEGMENT_LEN)
            .ok_or_else(|| {
                EncodeError::new(
                    EncodeErrorKind::InvalidValue,
                    "SRH segment length overflow",
                )
            })?;
        let total = SEG6_SRH_FIXED_LEN
            .checked_add(segments_bytes)
            .and_then(|value| value.checked_add(tlv_bytes))
            .ok_or_else(|| {
                EncodeError::new(
                    EncodeErrorKind::InvalidValue,
                    "SRH length overflow",
                )
            })?;
        if total > SEG6_SRH_MAX_LEN {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!("SRH is {total} bytes, maximum is {SEG6_SRH_MAX_LEN}"),
            ));
        }
        if total % 8 != 0 {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!("SRH length {total} is not a multiple of 8 bytes"),
            ));
        }
        let hdrlen = u8::try_from(total / 8 - 1).map_err(|_| {
            EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!("SRH length {total} exceeds the hdrlen limit"),
            )
        })?;
        Ok((hdrlen, first_segment, total))
    }
}

const SEG6_IPTUN_MODE_LEN: usize = 4;
const SEG6_SRH_FIXED_LEN: usize = 8;
const SEG6_SRH_MAX_LEN: usize = 2048;
const SEG6_HEADER_LEN: usize = SEG6_IPTUN_MODE_LEN + SEG6_SRH_FIXED_LEN;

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
pub(crate) struct Seg6MessageBuffer {
    mode: i32,
    nexthdr: u8,
    hdrlen: u8,
    seg_type: u8,
    segments_left: u8,
    first_segment: u8,
    flags: u8,
    tag: U16,
}

const SEG6_SEGMENT_LEN: usize = 16;

impl Nla for Seg6Header {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let (hdrlen, first_segment, _) = self.layout()?;
        let raw = Seg6MessageBuffer {
            mode: self.mode.into(),
            nexthdr: srh_next_header(self.next_header)?,
            hdrlen,
            seg_type: self.routing_type.into(),
            segments_left: self.segments_left,
            first_segment,
            flags: self.flags.bits(),
            tag: U16::new(self.tag),
        };
        append_bytes(out, raw.as_bytes());

        for segment in self.segments.iter().rev() {
            append_bytes(out, &segment.octets());
        }
        for tlv in &self.tlvs {
            tlv.emit(out)?;
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        SEG6_IPTUNNEL_SRH
    }
}

/// Netlink attributes for `RTA_ENCAP` with `RTA_ENCAP_TYPE` set to
/// `LWTUNNEL_ENCAP_SEG6`.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum RouteSeg6IpTunnel {
    /// Use an IPv6 segment routing header.
    Seg6(Seg6Header),
    /// The `tunsrc` of an encapsulation mode tunnel: the source address of the
    /// outer IPv6 header.
    Src(Ipv6Addr),
    /// The `lookup` of an encapsulation mode tunnel: the routing table used
    /// for the lookup of the destination address of the outer IPv6 header.
    Table(u32),
    Other(DefaultNla),
}

impl Nla for RouteSeg6IpTunnel {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            RouteSeg6IpTunnel::Seg6(v) => v.emit_value(out)?,
            RouteSeg6IpTunnel::Src(addr) => append_bytes(out, &addr.octets()),
            RouteSeg6IpTunnel::Table(table) => append_u32(out, *table),
            RouteSeg6IpTunnel::Other(v) => append_bytes(out, v.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            RouteSeg6IpTunnel::Seg6(v) => v.kind(),
            RouteSeg6IpTunnel::Src(_) => SEG6_IPTUNNEL_SRC,
            RouteSeg6IpTunnel::Table(_) => SEG6_IPTUNNEL_TABLE,
            RouteSeg6IpTunnel::Other(v) => v.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Seg6Header {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        if buf.kind_bare() != SEG6_IPTUNNEL_SRH {
            return Err(DecodeError::from(format!(
                "invalid SEG6_IPTUNNEL_SRH NLA type {}",
                buf.kind_bare()
            )));
        }
        let payload = buf.value();
        let (raw, _) =
            Seg6MessageBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(payload.len(), SEG6_HEADER_LEN)
            })?;

        let srh_len = (usize::from(raw.hdrlen) + 1) << 3;
        if payload.len() != SEG6_IPTUN_MODE_LEN + srh_len {
            return Err(DecodeError::from(format!(
                "Invalid SEG6_IPTUNNEL_SRH length {}: hdrlen {} requires {}",
                payload.len(),
                raw.hdrlen,
                SEG6_IPTUN_MODE_LEN + srh_len
            )));
        }
        if raw.seg_type != u8::from(Ipv6RoutingType::SegmentRouting) {
            return Err(DecodeError::from(format!(
                "Invalid SEG6_IPTUNNEL_SRH routing type {}",
                raw.seg_type
            )));
        }
        if raw.segments_left > raw.first_segment {
            return Err(DecodeError::from(format!(
                "Invalid SEG6_IPTUNNEL_SRH segments_left {} exceeds {}",
                raw.segments_left, raw.first_segment
            )));
        }

        let segment_count = usize::from(raw.first_segment) + 1;
        let segments_start = SEG6_IPTUN_MODE_LEN + SEG6_SRH_FIXED_LEN;
        let segments_len = segment_count * SEG6_SEGMENT_LEN;
        let segments_end = segments_start + segments_len;
        if segments_end > payload.len() {
            return Err(DecodeError::from(format!(
                "SEG6_IPTUNNEL_SRH needs {} bytes for {} segments, got {}",
                segments_end,
                segment_count,
                payload.len()
            )));
        }

        let mut segments = Vec::with_capacity(segment_count);
        for chunk in
            payload[segments_start..segments_end].chunks_exact(SEG6_SEGMENT_LEN)
        {
            segments.push(parse_ipv6_addr(chunk)?);
        }
        segments.reverse();

        let mut tlvs = Vec::new();
        let mut offset = segments_end;
        while offset < payload.len() {
            let (tlv, consumed) = Seg6SrhTlv::parse(&payload[offset..])
                .context("invalid SEG6_IPTUNNEL_SRH TLV")?;
            tlvs.push(tlv);
            offset += consumed;
        }

        Ok(Self {
            mode: Seg6Mode::from(raw.mode),
            next_header: IpProtocol::from(raw.nexthdr),
            routing_type: raw.seg_type.into(),
            segments_left: raw.segments_left,
            flags: Seg6SrhFlags::from_bits_retain(raw.flags),
            tag: raw.tag.get(),
            segments,
            tlvs,
        })
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for RouteSeg6IpTunnel {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Ok(match buf.kind_bare() {
            SEG6_IPTUNNEL_SRH => match Seg6Header::parse(buf) {
                Ok(header) => Self::Seg6(header),
                Err(_) => Self::Other(DefaultNla::parse(buf)?),
            },
            SEG6_IPTUNNEL_SRC => Self::Src(
                parse_ipv6_addr(buf.value())
                    .context("invalid SEG6_IPTUNNEL_SRC value")?,
            ),
            SEG6_IPTUNNEL_TABLE => Self::Table(
                parse_u32(buf.value())
                    .context("invalid SEG6_IPTUNNEL_TABLE value")?,
            ),
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid SEG6_IPTUNNEL NLA value")?,
            ),
        })
    }
}
