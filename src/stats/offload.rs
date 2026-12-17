// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, parse_u8, DecodeError, DefaultNla, EmitWriter, Emitable,
    EncodeError, ErrorContext, Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::buffer_tool::parse_stats_struct;
use crate::link::Stats64;

const IFLA_OFFLOAD_XSTATS_CPU_HIT: u16 = 1;
const IFLA_OFFLOAD_XSTATS_HW_S_INFO: u16 = 2;
const IFLA_OFFLOAD_XSTATS_L3_STATS: u16 = 3;

const IFLA_OFFLOAD_XSTATS_HW_S_INFO_REQUEST: u16 = 1;
const IFLA_OFFLOAD_XSTATS_HW_S_INFO_USED: u16 = 2;

bitflags! {
    /// Offload subgroups selected in an `RTM_GETSTATS` request.
    ///
    /// `all()` selects only the subgroups defined here. Omit the subgroup
    /// filter to request all subgroups supported by the kernel.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub struct OffloadXstatsFilterMask: u32 {
        const CpuHit = 1 << (IFLA_OFFLOAD_XSTATS_CPU_HIT - 1);
        const HwStatsInfo = 1 << (IFLA_OFFLOAD_XSTATS_HW_S_INFO - 1);
        const L3Stats = 1 << (IFLA_OFFLOAD_XSTATS_L3_STATS - 1);
    }
}

/// A fully parsed entry inside `IFLA_STATS_LINK_OFFLOAD_XSTATS`.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum OffloadXstat {
    CpuHit(Stats64),
    HwStatsInfo(Vec<HwStatsInfoEntry>),
    L3Stats(HwStats64),
    Other(DefaultNla),
}

impl Nla for OffloadXstat {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::CpuHit(v) => v.emit_nested(out),
            Self::HwStatsInfo(v) => v.emit_nested(out),
            Self::L3Stats(v) => v.emit_nested(out),
            Self::Other(v) => {
                append_bytes(out, v.value());
                Ok(())
            }
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::CpuHit(_) => IFLA_OFFLOAD_XSTATS_CPU_HIT,
            Self::HwStatsInfo(_) => {
                IFLA_OFFLOAD_XSTATS_HW_S_INFO | NLA_F_NESTED
            }
            Self::L3Stats(_) => IFLA_OFFLOAD_XSTATS_L3_STATS,
            Self::Other(v) => v.kind(),
        }
    }
}

pub(crate) fn parse_offload_xstats_inner(
    buf: &NlaBuffer<'_>,
) -> Result<Vec<OffloadXstat>, DecodeError> {
    let mut result = Vec::new();
    for nla in buf.nlas().context("invalid NLA in offload xstats")? {
        let kind = nla.kind_bare();
        let val = nla.value();
        result.push(match kind {
            IFLA_OFFLOAD_XSTATS_CPU_HIT => OffloadXstat::CpuHit(
                Stats64::parse(val).context("invalid cpu hit stats")?,
            ),
            IFLA_OFFLOAD_XSTATS_HW_S_INFO => OffloadXstat::HwStatsInfo(
                Vec::<HwStatsInfoEntry>::parse(&nla)
                    .context("invalid hw stats info")?,
            ),
            IFLA_OFFLOAD_XSTATS_L3_STATS => OffloadXstat::L3Stats(
                HwStats64::parse(val).context("invalid l3 stats")?,
            ),
            _ => OffloadXstat::Other(DefaultNla::parse(&nla)?),
        });
    }
    Ok(result)
}

/// Parsed `struct rtnl_hw_stats64` (72 bytes).
///
/// Fields missing from a shorter payload (e.g. sent by an older kernel)
/// are zero filled.
///
/// Layout-similar to [`MplsLinkStats`](super::MplsLinkStats) (both are
/// 72 bytes with 9 × u64), but they map to distinct kernel structs with
/// different semantics: the 9th field is `multicast` here vs `rx_noroute`
/// in `struct mpls_link_stats`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct HwStats64 {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub multicast: u64,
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
pub(crate) struct HwStats64Buffer {
    rx_packets: u64,
    tx_packets: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_errors: u64,
    tx_errors: u64,
    rx_dropped: u64,
    tx_dropped: u64,
    multicast: u64,
}

impl HwStats64 {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, remains) = parse_stats_struct::<HwStats64Buffer>(payload);
        Ok(Self {
            rx_packets: raw.rx_packets,
            tx_packets: raw.tx_packets,
            rx_bytes: raw.rx_bytes,
            tx_bytes: raw.tx_bytes,
            rx_errors: raw.rx_errors,
            tx_errors: raw.tx_errors,
            rx_dropped: raw.rx_dropped,
            tx_dropped: raw.tx_dropped,
            multicast: raw.multicast,
            remains,
        })
    }
}

impl From<&HwStats64> for HwStats64Buffer {
    fn from(value: &HwStats64) -> Self {
        Self {
            rx_packets: value.rx_packets,
            tx_packets: value.tx_packets,
            rx_bytes: value.rx_bytes,
            tx_bytes: value.tx_bytes,
            rx_errors: value.rx_errors,
            tx_errors: value.tx_errors,
            rx_dropped: value.rx_dropped,
            tx_dropped: value.tx_dropped,
            multicast: value.multicast,
        }
    }
}

impl Emitable for HwStats64 {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = HwStats64Buffer::from(self);
        append_bytes(out, raw.as_bytes());
        append_bytes(out, &self.remains);
        Ok(())
    }
}

/// One entry in `IFLA_OFFLOAD_XSTATS_HW_S_INFO`, indexed by offload type.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum HwStatsInfoEntry {
    L3Stats(HwStatsInfo),
    Other(DefaultNla),
}

impl Nla for HwStatsInfoEntry {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::L3Stats(info) => info.emit_nested(out)?,
            Self::Other(nla) => append_bytes(out, nla.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::L3Stats(_) => IFLA_OFFLOAD_XSTATS_L3_STATS | NLA_F_NESTED,
            Self::Other(nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for HwStatsInfoEntry {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        if buf.kind_bare() == IFLA_OFFLOAD_XSTATS_L3_STATS {
            if let Some(info) = HwStatsInfo::parse_supported(buf)? {
                return Ok(Self::L3Stats(info));
            }
        }
        Ok(Self::Other(DefaultNla::parse(buf)?))
    }
}

/// Hardware stats request and usage for a single offload type.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct HwStatsInfo {
    pub request: Option<bool>,
    pub used: Option<bool>,
}

impl HwStatsInfo {
    pub fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        Self::parse_supported(buf)?
            .ok_or_else(|| DecodeError::from("unsupported hw stats info"))
    }

    // Keep the entry raw if its fields cannot be represented without loss.
    fn parse_supported(
        buf: &NlaBuffer<'_>,
    ) -> Result<Option<Self>, DecodeError> {
        let mut info = Self::default();
        for nla in buf.nlas().context("invalid NLA in hw stats info")? {
            let field = match nla.kind_bare() {
                IFLA_OFFLOAD_XSTATS_HW_S_INFO_REQUEST => &mut info.request,
                IFLA_OFFLOAD_XSTATS_HW_S_INFO_USED => &mut info.used,
                _ => return Ok(None),
            };
            if field.is_some() {
                return Ok(None);
            }
            *field = Some(
                parse_u8(nla.value()).context("invalid hw stats info flag")?
                    > 0,
            );
        }
        Ok(Some(info))
    }
}

impl Emitable for HwStatsInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        if let Some(v) = self.request {
            DefaultNla::new(
                IFLA_OFFLOAD_XSTATS_HW_S_INFO_REQUEST,
                vec![u8::from(v)],
            )
            .emit_nested(out)?;
        }
        if let Some(v) = self.used {
            DefaultNla::new(
                IFLA_OFFLOAD_XSTATS_HW_S_INFO_USED,
                vec![u8::from(v)],
            )
            .emit_nested(out)?;
        }
        Ok(())
    }
}
