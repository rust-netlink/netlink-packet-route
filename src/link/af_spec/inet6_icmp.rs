// SPDX-License-Identifier: MIT
use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

#[derive(Clone, Copy, Eq, PartialEq, Debug, Default)]
#[non_exhaustive]
pub struct Icmp6Stats {
    pub num: u64,
    pub in_msgs: u64,
    pub in_errors: u64,
    pub out_msgs: u64,
    pub out_errors: u64,
    pub csum_errors: u64,
    pub rate_limit_host: u64,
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
pub(crate) struct Icmp6StatsBuffer {
    num: u64,
    in_msgs: u64,
    in_errors: u64,
    out_msgs: u64,
    out_errors: u64,
    csum_errors: u64,
    rate_limit_host: u64,
}

impl Icmp6Stats {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            Icmp6StatsBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<Icmp6StatsBuffer>(),
                )
            })?;
        Ok(Self {
            num: raw.num,
            in_msgs: raw.in_msgs,
            in_errors: raw.in_errors,
            out_msgs: raw.out_msgs,
            out_errors: raw.out_errors,
            csum_errors: raw.csum_errors,
            rate_limit_host: raw.rate_limit_host,
        })
    }
}

impl From<&Icmp6Stats> for Icmp6StatsBuffer {
    fn from(stats: &Icmp6Stats) -> Self {
        Self {
            num: stats.num,
            in_msgs: stats.in_msgs,
            in_errors: stats.in_errors,
            out_msgs: stats.out_msgs,
            out_errors: stats.out_errors,
            csum_errors: stats.csum_errors,
            rate_limit_host: stats.rate_limit_host,
        }
    }
}

impl Emitable for Icmp6Stats {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = Icmp6StatsBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::Emitable;

    use super::Icmp6Stats;

    #[test]
    fn unsigned_counters_round_trip() {
        let stats = Icmp6Stats {
            num: u64::MAX,
            in_msgs: u64::MAX - 1,
            in_errors: 0x8000_0000_0000_0000,
            out_msgs: 0x8000_0000_0000_0001,
            out_errors: u64::MAX,
            csum_errors: u64::MAX - 2,
            rate_limit_host: u64::MAX - 3,
        };
        let mut payload = Vec::new();
        stats.emit(&mut payload).unwrap();

        assert_eq!(Icmp6Stats::parse(&payload).unwrap(), stats);
    }
}
