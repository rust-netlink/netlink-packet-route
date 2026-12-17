// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, DecodeError, DefaultNla, EmitWriter, EncodeError,
    ErrorContext, Nla, NlaBuffer, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::buffer_tool::parse_stats_struct;

const AF_MPLS: u16 = 28;
const MPLS_STATS_UNSPEC: u16 = 0;
const MPLS_STATS_LINK: u16 = 1;

/// Parsed `struct mpls_link_stats` (72 bytes).
///
/// Fields missing from a shorter payload (e.g. sent by an older kernel)
/// are zero filled.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct MplsLinkStats {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub rx_noroute: u64,
    /// Bytes beyond the known fields, sent by a newer kernel with a larger
    /// struct. They are emitted back unchanged.
    pub remains: Vec<u8>,
}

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
pub(crate) struct MplsLinkStatsBuffer {
    rx_packets: u64,
    tx_packets: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_errors: u64,
    tx_errors: u64,
    rx_dropped: u64,
    tx_dropped: u64,
    rx_noroute: u64,
}

impl MplsLinkStats {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, remains) = parse_stats_struct::<MplsLinkStatsBuffer>(payload);
        Ok(Self {
            rx_packets: raw.rx_packets,
            tx_packets: raw.tx_packets,
            rx_bytes: raw.rx_bytes,
            tx_bytes: raw.tx_bytes,
            rx_errors: raw.rx_errors,
            tx_errors: raw.tx_errors,
            rx_dropped: raw.rx_dropped,
            tx_dropped: raw.tx_dropped,
            rx_noroute: raw.rx_noroute,
            remains,
        })
    }
}

impl From<&MplsLinkStats> for MplsLinkStatsBuffer {
    fn from(value: &MplsLinkStats) -> Self {
        Self {
            rx_packets: value.rx_packets,
            tx_packets: value.tx_packets,
            rx_bytes: value.rx_bytes,
            tx_bytes: value.tx_bytes,
            rx_errors: value.rx_errors,
            tx_errors: value.tx_errors,
            rx_dropped: value.rx_dropped,
            tx_dropped: value.tx_dropped,
            rx_noroute: value.rx_noroute,
        }
    }
}

impl Nla for MplsLinkStats {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = MplsLinkStatsBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        append_bytes(out, &self.remains);
        Ok(())
    }

    fn kind(&self) -> u16 {
        MPLS_STATS_LINK
    }
}

/// Statistics of one address family inside `IFLA_STATS_AF_SPEC`. The kernel
/// nests one attribute per address family, using `AF_*` as the type.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum AfSpecStat {
    Mpls(MplsLinkStats),
    Other(DefaultNla),
}

impl Nla for AfSpecStat {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Mpls(v) => v.emit_nested(out)?,
            Self::Other(v) => append_bytes(out, v.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Mpls(_) => AF_MPLS,
            Self::Other(v) => v.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for AfSpecStat {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Ok(if buf.kind_bare() == AF_MPLS {
            match parse_mpls_stats(buf)? {
                Some(stats) => Self::Mpls(stats),
                None => Self::Other(DefaultNla::parse(buf)?),
            }
        } else {
            Self::Other(DefaultNla::parse(buf)?)
        })
    }
}

fn parse_mpls_stats(
    buf: &NlaBuffer<'_>,
) -> Result<Option<MplsLinkStats>, DecodeError> {
    let mut stats = None;
    for nla in buf.nlas().context("invalid NLA in MPLS stats")? {
        match nla.kind_bare() {
            // Skip the 64-bit pad the kernel may insert before
            // `MPLS_STATS_LINK`; it is not emitted back.
            MPLS_STATS_UNSPEC if nla.value().is_empty() => (),
            MPLS_STATS_LINK if stats.is_none() => {
                stats = Some(
                    MplsLinkStats::parse(nla.value())
                        .context("invalid MPLS link stats")?,
                );
            }
            _ => return Ok(None),
        }
    }
    Ok(stats)
}
