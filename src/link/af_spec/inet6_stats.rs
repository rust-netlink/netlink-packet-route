// SPDX-License-Identifier: MIT
use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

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
pub(crate) struct Inet6StatsBuffer {
    num: u64,
    in_pkts: u64,
    in_octets: u64,
    in_delivers: u64,
    out_forw_datagrams: u64,
    out_requests: u64,
    out_octets: u64,
    in_hdr_errors: u64,
    in_too_big_errors: u64,
    in_no_routes: u64,
    in_addr_errors: u64,
    in_unknown_protos: u64,
    in_truncated_pkts: u64,
    in_discards: u64,
    out_discards: u64,
    out_no_routes: u64,
    reasm_timeout: u64,
    reasm_reqds: u64,
    reasm_oks: u64,
    reasm_fails: u64,
    frag_oks: u64,
    frag_fails: u64,
    frag_creates: u64,
    in_mcast_pkts: u64,
    out_mcast_pkts: u64,
    in_bcast_pkts: u64,
    out_bcast_pkts: u64,
    in_mcast_octets: u64,
    out_mcast_octets: u64,
    in_bcast_octets: u64,
    out_bcast_octets: u64,
    in_csum_errors: u64,
    in_no_ect_pkts: u64,
    in_ect1_pkts: u64,
    in_ect0_pkts: u64,
    in_ce_pkts: u64,
    reasm_overlaps: u64,
    out_pkts: u64,
}

#[derive(Clone, Copy, Eq, PartialEq, Debug, Default)]
#[non_exhaustive]
pub struct Inet6Stats {
    pub num: u64,
    pub in_pkts: u64,
    pub in_octets: u64,
    pub in_delivers: u64,
    pub out_forw_datagrams: u64,
    pub out_requests: u64,
    pub out_octets: u64,
    pub in_hdr_errors: u64,
    pub in_too_big_errors: u64,
    pub in_no_routes: u64,
    pub in_addr_errors: u64,
    pub in_unknown_protos: u64,
    pub in_truncated_pkts: u64,
    pub in_discards: u64,
    pub out_discards: u64,
    pub out_no_routes: u64,
    pub reasm_timeout: u64,
    pub reasm_reqds: u64,
    pub reasm_oks: u64,
    pub reasm_fails: u64,
    pub frag_oks: u64,
    pub frag_fails: u64,
    pub frag_creates: u64,
    pub in_mcast_pkts: u64,
    pub out_mcast_pkts: u64,
    pub in_bcast_pkts: u64,
    pub out_bcast_pkts: u64,
    pub in_mcast_octets: u64,
    pub out_mcast_octets: u64,
    pub in_bcast_octets: u64,
    pub out_bcast_octets: u64,
    pub in_csum_errors: u64,
    pub in_no_ect_pkts: u64,
    pub in_ect1_pkts: u64,
    pub in_ect0_pkts: u64,
    pub in_ce_pkts: u64,
    pub reasm_overlaps: u64,
    pub out_pkts: u64,
}

impl Inet6Stats {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            Inet6StatsBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<Inet6StatsBuffer>(),
                )
            })?;
        Ok(Self {
            num: raw.num,
            in_pkts: raw.in_pkts,
            in_octets: raw.in_octets,
            in_delivers: raw.in_delivers,
            out_forw_datagrams: raw.out_forw_datagrams,
            out_requests: raw.out_requests,
            out_octets: raw.out_octets,
            in_hdr_errors: raw.in_hdr_errors,
            in_too_big_errors: raw.in_too_big_errors,
            in_no_routes: raw.in_no_routes,
            in_addr_errors: raw.in_addr_errors,
            in_unknown_protos: raw.in_unknown_protos,
            in_truncated_pkts: raw.in_truncated_pkts,
            in_discards: raw.in_discards,
            out_discards: raw.out_discards,
            out_no_routes: raw.out_no_routes,
            reasm_timeout: raw.reasm_timeout,
            reasm_reqds: raw.reasm_reqds,
            reasm_oks: raw.reasm_oks,
            reasm_fails: raw.reasm_fails,
            frag_oks: raw.frag_oks,
            frag_fails: raw.frag_fails,
            frag_creates: raw.frag_creates,
            in_mcast_pkts: raw.in_mcast_pkts,
            out_mcast_pkts: raw.out_mcast_pkts,
            in_bcast_pkts: raw.in_bcast_pkts,
            out_bcast_pkts: raw.out_bcast_pkts,
            in_mcast_octets: raw.in_mcast_octets,
            out_mcast_octets: raw.out_mcast_octets,
            in_bcast_octets: raw.in_bcast_octets,
            out_bcast_octets: raw.out_bcast_octets,
            in_csum_errors: raw.in_csum_errors,
            in_no_ect_pkts: raw.in_no_ect_pkts,
            in_ect1_pkts: raw.in_ect1_pkts,
            in_ect0_pkts: raw.in_ect0_pkts,
            in_ce_pkts: raw.in_ce_pkts,
            reasm_overlaps: raw.reasm_overlaps,
            out_pkts: raw.out_pkts,
        })
    }
}

impl From<&Inet6Stats> for Inet6StatsBuffer {
    fn from(stats: &Inet6Stats) -> Self {
        Self {
            num: stats.num,
            in_pkts: stats.in_pkts,
            in_octets: stats.in_octets,
            in_delivers: stats.in_delivers,
            out_forw_datagrams: stats.out_forw_datagrams,
            out_requests: stats.out_requests,
            out_octets: stats.out_octets,
            in_hdr_errors: stats.in_hdr_errors,
            in_too_big_errors: stats.in_too_big_errors,
            in_no_routes: stats.in_no_routes,
            in_addr_errors: stats.in_addr_errors,
            in_unknown_protos: stats.in_unknown_protos,
            in_truncated_pkts: stats.in_truncated_pkts,
            in_discards: stats.in_discards,
            out_discards: stats.out_discards,
            out_no_routes: stats.out_no_routes,
            reasm_timeout: stats.reasm_timeout,
            reasm_reqds: stats.reasm_reqds,
            reasm_oks: stats.reasm_oks,
            reasm_fails: stats.reasm_fails,
            frag_oks: stats.frag_oks,
            frag_fails: stats.frag_fails,
            frag_creates: stats.frag_creates,
            in_mcast_pkts: stats.in_mcast_pkts,
            out_mcast_pkts: stats.out_mcast_pkts,
            in_bcast_pkts: stats.in_bcast_pkts,
            out_bcast_pkts: stats.out_bcast_pkts,
            in_mcast_octets: stats.in_mcast_octets,
            out_mcast_octets: stats.out_mcast_octets,
            in_bcast_octets: stats.in_bcast_octets,
            out_bcast_octets: stats.out_bcast_octets,
            in_csum_errors: stats.in_csum_errors,
            in_no_ect_pkts: stats.in_no_ect_pkts,
            in_ect1_pkts: stats.in_ect1_pkts,
            in_ect0_pkts: stats.in_ect0_pkts,
            in_ce_pkts: stats.in_ce_pkts,
            reasm_overlaps: stats.reasm_overlaps,
            out_pkts: stats.out_pkts,
        }
    }
}

impl Emitable for Inet6Stats {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = Inet6StatsBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::Emitable;

    use super::Inet6Stats;

    #[test]
    fn unsigned_counters_round_trip() {
        let stats = Inet6Stats {
            num: u64::MAX,
            in_pkts: u64::MAX - 1,
            in_octets: 0x8000_0000_0000_0000,
            in_delivers: 0x8000_0000_0000_0001,
            out_pkts: u64::MAX,
            ..Default::default()
        };
        let mut payload = Vec::new();
        stats.emit(&mut payload).unwrap();

        assert_eq!(Inet6Stats::parse(&payload).unwrap(), stats);
    }
}
