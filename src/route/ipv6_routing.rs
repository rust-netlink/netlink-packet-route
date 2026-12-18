// SPDX-License-Identifier: MIT
use std::net::Ipv6Addr;

use netlink_packet_core::{EncodeError, EncodeErrorKind};

use crate::IpProtocol;

const SRH_SEGMENT_LEN: usize = 16;

/// Encode an IPv6 Next Header value for an SRH header.
pub(super) fn srh_next_header(protocol: IpProtocol) -> Result<u8, EncodeError> {
    u8::try_from(protocol).map_err(|_| {
        EncodeError::new(
            EncodeErrorKind::InvalidValue,
            format!(
                "IPv6 next header {protocol:?} cannot be encoded in one byte"
            ),
        )
    })
}

/// Number of addresses of an uncompressed segment list which is followed by
/// `tlv_len` octets of TLVs.
pub(super) fn srh_segment_count(
    segments: &[Ipv6Addr],
    tlv_len: usize,
) -> Result<u8, EncodeError> {
    // Without compression, each address takes two 8-byte units in the 8-bit
    // Hdr Ext Len field, which excludes the fixed header but includes TLVs.
    let Some(remaining) = (usize::from(u8::MAX) * 8).checked_sub(tlv_len)
    else {
        return Err(EncodeError::new(
            EncodeErrorKind::InvalidValue,
            format!(
                "SRH TLVs need {tlv_len} bytes, maximum is {}",
                usize::from(u8::MAX) * 8
            ),
        ));
    };
    let max = remaining / SRH_SEGMENT_LEN;
    let count = segments.len();
    match u8::try_from(count) {
        Ok(n) if n > 0 && count <= max => Ok(n),
        _ => Err(EncodeError::new(
            EncodeErrorKind::InvalidValue,
            format!("Expected 1 to {max} SRH segments, got {count}"),
        )),
    }
}

const IPV6_SRCRT_TYPE_0: u8 = 0;
const IPV6_SRCRT_TYPE_2: u8 = 2;
const IPV6_SRCRT_TYPE_3: u8 = 3;
const IPV6_SRCRT_TYPE_4: u8 = 4;

/// IPv6 routing header type, the `routing_type` field of the Segment Routing
/// and RPL headers.
#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ipv6RoutingType {
    /// Deprecated type 0 routing header.
    #[default]
    Type0,
    /// Type 2 routing header.
    Type2,
    /// RPL source routing header, `IPV6_SRCRT_TYPE_3`.
    Rpl,
    /// Segment Routing header, `IPV6_SRCRT_TYPE_4`.
    SegmentRouting,
    Other(u8),
}

impl From<u8> for Ipv6RoutingType {
    fn from(d: u8) -> Self {
        match d {
            IPV6_SRCRT_TYPE_0 => Self::Type0,
            IPV6_SRCRT_TYPE_2 => Self::Type2,
            IPV6_SRCRT_TYPE_3 => Self::Rpl,
            IPV6_SRCRT_TYPE_4 => Self::SegmentRouting,
            _ => Self::Other(d),
        }
    }
}

impl From<Ipv6RoutingType> for u8 {
    fn from(v: Ipv6RoutingType) -> u8 {
        match v {
            Ipv6RoutingType::Type0 => IPV6_SRCRT_TYPE_0,
            Ipv6RoutingType::Type2 => IPV6_SRCRT_TYPE_2,
            Ipv6RoutingType::Rpl => IPV6_SRCRT_TYPE_3,
            Ipv6RoutingType::SegmentRouting => IPV6_SRCRT_TYPE_4,
            Ipv6RoutingType::Other(d) => d,
        }
    }
}

impl std::fmt::Display for Ipv6RoutingType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Type0 => f.write_str("0"),
            Self::Type2 => f.write_str("2"),
            Self::Rpl => f.write_str("3"),
            Self::SegmentRouting => f.write_str("4"),
            Self::Other(d) => write!(f, "{d}"),
        }
    }
}
