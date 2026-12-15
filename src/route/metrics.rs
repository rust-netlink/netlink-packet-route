// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, append_u32, parse_string, parse_u32, DecodeError, DefaultNla,
    EmitWriter, EncodeError, ErrorContext, Nla, NlaBuffer, Parseable,
};

const RTAX_LOCK: u16 = 1;
const RTAX_MTU: u16 = 2;
const RTAX_WINDOW: u16 = 3;
const RTAX_RTT: u16 = 4;
const RTAX_RTTVAR: u16 = 5;
const RTAX_SSTHRESH: u16 = 6;
const RTAX_CWND: u16 = 7;
const RTAX_ADVMSS: u16 = 8;
const RTAX_REORDERING: u16 = 9;
const RTAX_HOPLIMIT: u16 = 10;
const RTAX_INITCWND: u16 = 11;
const RTAX_FEATURES: u16 = 12;
const RTAX_RTO_MIN: u16 = 13;
const RTAX_INITRWND: u16 = 14;
const RTAX_QUICKACK: u16 = 15;
const RTAX_CC_ALGO: u16 = 16;
const RTAX_FASTOPEN_NO_COOKIE: u16 = 17;

const RTAX_FEATURE_ECN: u32 = 1 << 0;
const RTAX_FEATURE_SACK: u32 = 1 << 1;
const RTAX_FEATURE_TIMESTAMP: u32 = 1 << 2;
const RTAX_FEATURE_ALLFRAG: u32 = 1 << 3;
const RTAX_FEATURE_TCP_USEC_TS: u32 = 1 << 4;

bitflags! {
    /// Bitmask carried by `RTAX_LOCK` indicating which metrics are locked.
    ///
    /// Bit `1 << RTAX_<metric>` locks the corresponding metric.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub struct RouteMetricLock: u32 {
        const Mtu = 1 << RTAX_MTU;
        const Window = 1 << RTAX_WINDOW;
        const Rtt = 1 << RTAX_RTT;
        const RttVar = 1 << RTAX_RTTVAR;
        const SsThresh = 1 << RTAX_SSTHRESH;
        const Cwnd = 1 << RTAX_CWND;
        const AdvMss = 1 << RTAX_ADVMSS;
        const Reordering = 1 << RTAX_REORDERING;
        const HopLimit = 1 << RTAX_HOPLIMIT;
        const InitCwnd = 1 << RTAX_INITCWND;
        const Features = 1 << RTAX_FEATURES;
        const RtoMin = 1 << RTAX_RTO_MIN;
        const InitRwnd = 1 << RTAX_INITRWND;
        const QuickAck = 1 << RTAX_QUICKACK;
        const CcAlgo = 1 << RTAX_CC_ALGO;
        const FastOpenNoCookie = 1 << RTAX_FASTOPEN_NO_COOKIE;
        const _ = !0;
    }
}

bitflags! {
    /// `RTAX_FEATURE_*` flags carried by `RTAX_FEATURES`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    #[non_exhaustive]
    pub struct RouteMetricFeatures: u32 {
        const Ecn = RTAX_FEATURE_ECN;
        const Sack = RTAX_FEATURE_SACK;
        const Timestamp = RTAX_FEATURE_TIMESTAMP;
        const AllFrag = RTAX_FEATURE_ALLFRAG;
        const TcpUsecTs = RTAX_FEATURE_TCP_USEC_TS;
        const _ = !0;
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum RouteMetric {
    Lock(RouteMetricLock),
    Mtu(u32),
    Window(u32),
    Rtt(u32),
    RttVar(u32),
    SsThresh(u32),
    Cwnd(u32),
    AdvMss(u32),
    Reordering(u32),
    HopLimit(u32),
    InitCwnd(u32),
    Features(RouteMetricFeatures),
    RtoMin(u32),
    InitRwnd(u32),
    QuickAck(u32),
    /// TCP congestion control algorithm name, e.g. `cubic`
    CcAlgo(String),
    FastOpenNoCookie(u32),
    Other(DefaultNla),
}

impl Nla for RouteMetric {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Mtu(value)
            | Self::Window(value)
            | Self::Rtt(value)
            | Self::RttVar(value)
            | Self::SsThresh(value)
            | Self::Cwnd(value)
            | Self::AdvMss(value)
            | Self::Reordering(value)
            | Self::HopLimit(value)
            | Self::InitCwnd(value)
            | Self::RtoMin(value)
            | Self::InitRwnd(value)
            | Self::QuickAck(value)
            | Self::FastOpenNoCookie(value) => append_u32(out, *value),

            Self::Lock(flags) => append_u32(out, flags.bits()),
            Self::Features(flags) => append_u32(out, flags.bits()),
            Self::CcAlgo(value) => {
                append_bytes(out, value.as_bytes());
                out.push(0);
            }

            Self::Other(attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Lock(_) => RTAX_LOCK,
            Self::Mtu(_) => RTAX_MTU,
            Self::Window(_) => RTAX_WINDOW,
            Self::Rtt(_) => RTAX_RTT,
            Self::RttVar(_) => RTAX_RTTVAR,
            Self::SsThresh(_) => RTAX_SSTHRESH,
            Self::Cwnd(_) => RTAX_CWND,
            Self::AdvMss(_) => RTAX_ADVMSS,
            Self::Reordering(_) => RTAX_REORDERING,
            Self::HopLimit(_) => RTAX_HOPLIMIT,
            Self::InitCwnd(_) => RTAX_INITCWND,
            Self::Features(_) => RTAX_FEATURES,
            Self::RtoMin(_) => RTAX_RTO_MIN,
            Self::InitRwnd(_) => RTAX_INITRWND,
            Self::QuickAck(_) => RTAX_QUICKACK,
            Self::CcAlgo(_) => RTAX_CC_ALGO,
            Self::FastOpenNoCookie(_) => RTAX_FASTOPEN_NO_COOKIE,
            Self::Other(attr) => attr.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for RouteMetric {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            RTAX_LOCK => Self::Lock(RouteMetricLock::from_bits_retain(
                parse_u32(payload).context("invalid RTAX_LOCK value")?,
            )),
            RTAX_MTU => {
                Self::Mtu(parse_u32(payload).context("invalid RTAX_MTU value")?)
            }
            RTAX_WINDOW => Self::Window(
                parse_u32(payload).context("invalid RTAX_WINDOW value")?,
            ),
            RTAX_RTT => {
                Self::Rtt(parse_u32(payload).context("invalid RTAX_RTT value")?)
            }
            RTAX_RTTVAR => Self::RttVar(
                parse_u32(payload).context("invalid RTAX_RTTVAR value")?,
            ),
            RTAX_SSTHRESH => Self::SsThresh(
                parse_u32(payload).context("invalid RTAX_SSTHRESH value")?,
            ),
            RTAX_CWND => Self::Cwnd(
                parse_u32(payload).context("invalid RTAX_CWND value")?,
            ),
            RTAX_ADVMSS => Self::AdvMss(
                parse_u32(payload).context("invalid RTAX_ADVMSS value")?,
            ),
            RTAX_REORDERING => Self::Reordering(
                parse_u32(payload).context("invalid RTAX_REORDERING value")?,
            ),
            RTAX_HOPLIMIT => Self::HopLimit(
                parse_u32(payload).context("invalid RTAX_HOPLIMIT value")?,
            ),
            RTAX_INITCWND => Self::InitCwnd(
                parse_u32(payload).context("invalid RTAX_INITCWND value")?,
            ),
            RTAX_FEATURES => {
                Self::Features(RouteMetricFeatures::from_bits_retain(
                    parse_u32(payload)
                        .context("invalid RTAX_FEATURES value")?,
                ))
            }
            RTAX_RTO_MIN => Self::RtoMin(
                parse_u32(payload).context("invalid RTAX_RTO_MIN value")?,
            ),
            RTAX_INITRWND => Self::InitRwnd(
                parse_u32(payload).context("invalid RTAX_INITRWND value")?,
            ),
            RTAX_QUICKACK => Self::QuickAck(
                parse_u32(payload).context("invalid RTAX_QUICKACK value")?,
            ),
            RTAX_CC_ALGO => Self::CcAlgo(
                parse_string(payload).context("invalid RTAX_CC_ALGO value")?,
            ),
            RTAX_FASTOPEN_NO_COOKIE => Self::FastOpenNoCookie(
                parse_u32(payload)
                    .context("invalid RTAX_FASTOPEN_NO_COOKIE value")?,
            ),
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid NLA value (unknown type) value")?,
            ),
        })
    }
}
