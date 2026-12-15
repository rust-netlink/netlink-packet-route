// SPDX-License-Identifier: MIT

const TCA_NAT_FLAG_EGRESS: u32 = 1;

bitflags! {
    /// Network Address Translation flags.
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    #[non_exhaustive]
    pub struct TcNatFlags: u32 {
        const Egress = TCA_NAT_FLAG_EGRESS;
        const _ = !0;
    }
}

#[cfg(test)]
mod tests {
    use super::TcNatFlags;

    #[test]
    fn only_nat_flag_is_named_and_unknown_bits_survive() {
        assert_eq!(TcNatFlags::Egress.bits(), 1);

        let unknown = TcNatFlags::from_bits_retain(1 << 16);
        assert_eq!(unknown.bits(), 1 << 16);
        assert!(!unknown.contains(TcNatFlags::Egress));
    }
}
