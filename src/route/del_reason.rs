// SPDX-License-Identifier: MIT

const RT_DEL_REASON_UNSPEC: u32 = 0;
const RT_DEL_REASON_EXPIRED: u32 = 1;
const RT_DEL_REASON_RA_WITHDRAWN: u32 = 2;

/// Cause recorded in `RTA_DEL_REASON` when the kernel deletes a route.
///
/// This attribute is notification-only: the kernel rejects it in requests.
/// Callers are responsible for not including it in route requests.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum RouteDelReason {
    /// Cause not recorded.
    #[default]
    Unspec,
    /// The route lifetime expired.
    Expired,
    /// A zero-lifetime router advertisement, PIO, or RIO withdrew the route.
    RaWithdrawn,
    /// A reason unknown to this crate.
    Other(u32),
}

impl From<u32> for RouteDelReason {
    fn from(value: u32) -> Self {
        match value {
            RT_DEL_REASON_UNSPEC => Self::Unspec,
            RT_DEL_REASON_EXPIRED => Self::Expired,
            RT_DEL_REASON_RA_WITHDRAWN => Self::RaWithdrawn,
            _ => Self::Other(value),
        }
    }
}

impl From<RouteDelReason> for u32 {
    fn from(value: RouteDelReason) -> Self {
        match value {
            RouteDelReason::Unspec => RT_DEL_REASON_UNSPEC,
            RouteDelReason::Expired => RT_DEL_REASON_EXPIRED,
            RouteDelReason::RaWithdrawn => RT_DEL_REASON_RA_WITHDRAWN,
            RouteDelReason::Other(value) => value,
        }
    }
}

impl std::fmt::Display for RouteDelReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unspec => f.write_str("unspec"),
            Self::Expired => f.write_str("expired"),
            Self::RaWithdrawn => f.write_str("ra-withdrawn"),
            Self::Other(value) => write!(f, "{value}"),
        }
    }
}
