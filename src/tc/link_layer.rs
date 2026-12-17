// SPDX-License-Identifier: MIT

const TC_LINKLAYER_UNAWARE: u32 = 0;
const TC_LINKLAYER_ETHERNET: u32 = 1;
const TC_LINKLAYER_ATM: u32 = 2;

/// Link-layer overhead model used by TC rate and size tables.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum TcLinkLayer {
    #[default]
    Unaware,
    Ethernet,
    Atm,
    Other(u32),
}

impl From<u32> for TcLinkLayer {
    fn from(value: u32) -> Self {
        match value {
            TC_LINKLAYER_UNAWARE => Self::Unaware,
            TC_LINKLAYER_ETHERNET => Self::Ethernet,
            TC_LINKLAYER_ATM => Self::Atm,
            value => Self::Other(value),
        }
    }
}

impl From<TcLinkLayer> for u32 {
    fn from(value: TcLinkLayer) -> Self {
        match value {
            TcLinkLayer::Unaware => TC_LINKLAYER_UNAWARE,
            TcLinkLayer::Ethernet => TC_LINKLAYER_ETHERNET,
            TcLinkLayer::Atm => TC_LINKLAYER_ATM,
            TcLinkLayer::Other(value) => value,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::TcLinkLayer;

    #[test]
    fn wire_values_and_unknowns_round_trip() {
        for value in [0, 1, 2, 3, 0x100] {
            assert_eq!(u32::from(TcLinkLayer::from(value)), value);
        }
        assert_eq!(TcLinkLayer::default(), TcLinkLayer::Unaware);
        assert_eq!(TcLinkLayer::from(1), TcLinkLayer::Ethernet);
        assert_eq!(TcLinkLayer::from(2), TcLinkLayer::Atm);
        assert_eq!(TcLinkLayer::from(3), TcLinkLayer::Other(3));
    }
}
