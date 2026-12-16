// SPDX-License-Identifier: MIT
use std::net::{Ipv4Addr, Ipv6Addr};

use netlink_packet_core::{
    append_bytes, append_u16, append_u16_be, append_u32, append_u32_be,
    parse_u16, parse_u16_be, parse_u32, parse_u32_be, parse_u8, DecodeError,
    DefaultNla, EmitWriter, EncodeError, EncodeErrorKind, ErrorContext, Nla,
    NlaBuffer, Parseable, ParseableParametrized,
};

use super::InfoKind;
use crate::ip::{parse_ipv4_addr, parse_ipv6_addr, IpProtocol};

const IFLA_IPTUN_LINK: u16 = 1;
const IFLA_IPTUN_LOCAL: u16 = 2;
const IFLA_IPTUN_REMOTE: u16 = 3;
const IFLA_IPTUN_TTL: u16 = 4;
const IFLA_IPTUN_TOS: u16 = 5;
const IFLA_IPTUN_ENCAP_LIMIT: u16 = 6;
const IFLA_IPTUN_FLOWINFO: u16 = 7;
const IFLA_IPTUN_FLAGS: u16 = 8;
const IFLA_IPTUN_PROTO: u16 = 9;
const IFLA_IPTUN_PMTUDISC: u16 = 10;
const IFLA_IPTUN_6RD_PREFIX: u16 = 11;
const IFLA_IPTUN_6RD_RELAY_PREFIX: u16 = 12;
const IFLA_IPTUN_6RD_PREFIXLEN: u16 = 13;
const IFLA_IPTUN_6RD_RELAY_PREFIXLEN: u16 = 14;
const IFLA_IPTUN_ENCAP_TYPE: u16 = 15;
const IFLA_IPTUN_ENCAP_FLAGS: u16 = 16;
const IFLA_IPTUN_ENCAP_SPORT: u16 = 17;
const IFLA_IPTUN_ENCAP_DPORT: u16 = 18;
const IFLA_IPTUN_COLLECT_METADATA: u16 = 19;
const IFLA_IPTUN_FWMARK: u16 = 20;

const TUNNEL_CSUM: u16 = 0x0001;
const TUNNEL_ROUTING: u16 = 0x0002;
const TUNNEL_KEY: u16 = 0x0004;
const TUNNEL_SEQ: u16 = 0x0008;
const TUNNEL_STRICT: u16 = 0x0010;
const TUNNEL_REC: u16 = 0x0020;
const TUNNEL_VERSION: u16 = 0x0040;
const TUNNEL_NO_KEY: u16 = 0x0080;
const TUNNEL_DONT_FRAGMENT: u16 = 0x0100;
const TUNNEL_OAM: u16 = 0x0200;
const TUNNEL_CRIT_OPT: u16 = 0x0400;
const TUNNEL_GENEVE_OPT: u16 = 0x0800;
const TUNNEL_VXLAN_OPT: u16 = 0x1000;
const TUNNEL_NOCACHE: u16 = 0x2000;
const TUNNEL_ERSPAN_OPT: u16 = 0x4000;
const TUNNEL_GTP_OPT: u16 = 0x8000;

bitflags! {
    /// IPv4 tunnel flags carried by `IFLA_IPTUN_FLAGS`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    #[non_exhaustive]
    pub struct IpTunnelFlags: u16 {
        const Csum = TUNNEL_CSUM;
        const Routing = TUNNEL_ROUTING;
        const Key = TUNNEL_KEY;
        const Seq = TUNNEL_SEQ;
        const Strict = TUNNEL_STRICT;
        const Rec = TUNNEL_REC;
        const Version = TUNNEL_VERSION;
        const NoKey = TUNNEL_NO_KEY;
        const DontFragment = TUNNEL_DONT_FRAGMENT;
        const Oam = TUNNEL_OAM;
        const CritOpt = TUNNEL_CRIT_OPT;
        const GeneveOpt = TUNNEL_GENEVE_OPT;
        const VxlanOpt = TUNNEL_VXLAN_OPT;
        const NoCache = TUNNEL_NOCACHE;
        const ErSpanOpt = TUNNEL_ERSPAN_OPT;
        const GtpOpt = TUNNEL_GTP_OPT;
        const OptionsPresent = TUNNEL_GENEVE_OPT
            | TUNNEL_VXLAN_OPT
            | TUNNEL_ERSPAN_OPT
            | TUNNEL_GTP_OPT;
        const _ = !0;
    }
}

const SIT_ISATAP: u16 = 0x0001;

bitflags! {
    /// SIT tunnel flags carried by `IFLA_IPTUN_FLAGS` in host byte order.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    #[non_exhaustive]
    pub struct SitFlags: u16 {
        /// The SIT tunnel is an ISATAP tunnel, see `SIT_ISATAP`.
        const Isatap = SIT_ISATAP;
        const _ = !0;
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum InfoIpTunnel {
    Link(u32),
    Local(Ipv4Addr),
    Local6(Ipv6Addr),
    Remote(Ipv4Addr),
    Remote6(Ipv6Addr),
    Ttl(u8),
    Tos(u8),
    EncapLimit(u8),
    FlowInfo(u32),
    Ipv6SitFlags(SitFlags),
    Ipv4Flags(IpTunnelFlags),
    Ipv6Flags(Ip6TunnelFlags),
    Protocol(IpProtocol),
    PmtuDisc(bool),
    Ipv6RdPrefix(Ipv6Addr),
    Ipv6RdRelayPrefix(Ipv4Addr),
    Ipv6RdPrefixLen(u16),
    Ipv6RdRelayPrefixLen(u16),
    EncapType(TunnelEncapType),
    EncapFlags(TunnelEncapFlags),
    EncapSrcPort(u16),
    EncapDstPort(u16),
    CollectMetadata,
    FwMark(u32),
    Other(DefaultNla),
}

impl Nla for InfoIpTunnel {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Ipv6RdPrefix(value) => append_bytes(out, &value.octets()),
            Self::Ipv6RdRelayPrefix(value) => {
                append_bytes(out, &value.octets())
            }
            Self::Link(value) | Self::FwMark(value) => append_u32(out, *value),
            Self::FlowInfo(value) => append_u32_be(out, *value),
            Self::Ipv6Flags(f) => append_u32(out, f.bits()),
            Self::Ipv6SitFlags(val) => append_u16(out, val.bits()),
            Self::Ipv4Flags(flags) => append_u16_be(out, flags.bits()),
            Self::Local(value) | Self::Remote(value) => {
                append_bytes(out, &value.octets())
            }
            Self::Local6(value) | Self::Remote6(value) => {
                append_bytes(out, &value.octets())
            }
            Self::EncapType(value) => append_u16(out, (*value).into()),
            Self::EncapFlags(f) => append_u16(out, f.bits()),
            Self::EncapSrcPort(value) | Self::EncapDstPort(value) => {
                append_u16_be(out, *value)
            }
            Self::Ipv6RdPrefixLen(value)
            | Self::Ipv6RdRelayPrefixLen(value) => append_u16(out, *value),
            Self::Protocol(value) => {
                let value = u8::try_from(*value).map_err(|_| {
                    EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        format!(
                            "IP protocol {value:?} cannot be encoded in one \
                             byte"
                        ),
                    )
                })?;
                out.push(value)
            }
            Self::Ttl(value) | Self::Tos(value) | Self::EncapLimit(value) => {
                out.push(*value)
            }
            Self::PmtuDisc(value) => out.push(if *value { 1 } else { 0 }),
            Self::CollectMetadata => { /* zero-length flag attribute */ }
            Self::Other(nla) => append_bytes(out, nla.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Link(_) => IFLA_IPTUN_LINK,
            Self::Local(_) | Self::Local6(_) => IFLA_IPTUN_LOCAL,
            Self::Remote(_) | Self::Remote6(_) => IFLA_IPTUN_REMOTE,
            Self::Ttl(_) => IFLA_IPTUN_TTL,
            Self::Tos(_) => IFLA_IPTUN_TOS,
            Self::EncapLimit(_) => IFLA_IPTUN_ENCAP_LIMIT,
            Self::FlowInfo(_) => IFLA_IPTUN_FLOWINFO,
            Self::Ipv6SitFlags(_) | Self::Ipv4Flags(_) | Self::Ipv6Flags(_) => {
                IFLA_IPTUN_FLAGS
            }
            Self::Protocol(_) => IFLA_IPTUN_PROTO,
            Self::PmtuDisc(_) => IFLA_IPTUN_PMTUDISC,
            Self::Ipv6RdPrefix(_) => IFLA_IPTUN_6RD_PREFIX,
            Self::Ipv6RdRelayPrefix(_) => IFLA_IPTUN_6RD_RELAY_PREFIX,
            Self::Ipv6RdPrefixLen(_) => IFLA_IPTUN_6RD_PREFIXLEN,
            Self::Ipv6RdRelayPrefixLen(_) => IFLA_IPTUN_6RD_RELAY_PREFIXLEN,
            Self::EncapType(_) => IFLA_IPTUN_ENCAP_TYPE,
            Self::EncapFlags(_) => IFLA_IPTUN_ENCAP_FLAGS,
            Self::EncapSrcPort(_) => IFLA_IPTUN_ENCAP_SPORT,
            Self::EncapDstPort(_) => IFLA_IPTUN_ENCAP_DPORT,
            Self::CollectMetadata => IFLA_IPTUN_COLLECT_METADATA,
            Self::FwMark(_) => IFLA_IPTUN_FWMARK,
            Self::Other(nla) => nla.kind(),
        }
    }
}

impl<'a> ParseableParametrized<NlaBuffer<'a>, InfoKind> for InfoIpTunnel {
    fn parse_with_param(
        buf: &NlaBuffer<'a>,
        kind: InfoKind,
    ) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IFLA_IPTUN_LINK => Self::Link(
                parse_u32(payload).context("invalid IFLA_IPTUN_LINK value")?,
            ),
            IFLA_IPTUN_LOCAL => match &kind {
                InfoKind::IpIp | InfoKind::SitTun => Self::Local(
                    parse_ipv4_addr(payload)
                        .context("invalid IFLA_IPTUN_LOCAL")?,
                ),
                InfoKind::Ip6Tnl => Self::Local6(
                    parse_ipv6_addr(payload)
                        .context("invalid IFLA_IPTUN_LOCAL")?,
                ),
                kind => {
                    return Err(DecodeError::from(format!(
                        "unsupported InfoKind for IFLA_IPTUN_LOCAL: {kind:?}"
                    )));
                }
            },
            IFLA_IPTUN_REMOTE => match &kind {
                InfoKind::IpIp | InfoKind::SitTun => Self::Remote(
                    parse_ipv4_addr(payload)
                        .context("invalid IFLA_IPTUN_REMOTE")?,
                ),
                InfoKind::Ip6Tnl => Self::Remote6(
                    parse_ipv6_addr(payload)
                        .context("invalid IFLA_IPTUN_REMOTE")?,
                ),
                kind => {
                    return Err(DecodeError::from(format!(
                        "unsupported InfoKind for IFLA_IPTUN_REMOTE: {kind:?}"
                    )));
                }
            },
            IFLA_IPTUN_TTL => Self::Ttl(
                parse_u8(payload).context("invalid IFLA_IPTUN_TTL value")?,
            ),
            IFLA_IPTUN_TOS => Self::Tos(
                parse_u8(payload).context("invalid IFLA_IPTUN_TOS value")?,
            ),
            IFLA_IPTUN_ENCAP_LIMIT => Self::EncapLimit(
                parse_u8(payload)
                    .context("invalid IFLA_IPTUN_ENCAP_LIMIT value")?,
            ),
            IFLA_IPTUN_FLOWINFO => Self::FlowInfo(
                parse_u32_be(payload)
                    .context("invalid IFLA_IPTUN_FLOWINFO value")?,
            ),
            IFLA_IPTUN_FLAGS => match kind {
                InfoKind::IpIp => {
                    InfoIpTunnel::Ipv4Flags(IpTunnelFlags::from_bits_retain(
                        parse_u16_be(payload)
                            .context("invalid IFLA_IPTUN_FLAGS for IPIP")?,
                    ))
                }
                InfoKind::SitTun => {
                    // SIT_ISATAP is the host order VTI_ISVTI bit OR'ed into
                    // a __be16 by ip_tunnel_flags_to_be16(), so it is not big
                    // endian on the wire.
                    InfoIpTunnel::Ipv6SitFlags(SitFlags::from_bits_retain(
                        parse_u16(payload)
                            .context("invalid IFLA_IPTUN_FLAGS for SIT")?,
                    ))
                }
                InfoKind::Ip6Tnl => {
                    InfoIpTunnel::Ipv6Flags(Ip6TunnelFlags::from_bits_retain(
                        parse_u32(payload)
                            .context("invalid IFLA_IPTUN_FLAGS for IP6")?,
                    ))
                }
                _ => {
                    return Err(DecodeError::from(format!(
                        "unsupported InfoKind for IFLA_IPTUN_FLAGS: {kind:?}"
                    )));
                }
            },
            IFLA_IPTUN_PROTO => Self::Protocol(IpProtocol::from(
                parse_u8(payload).context("invalid IFLA_IPTUN_PROTO value")?,
            )),
            IFLA_IPTUN_PMTUDISC => Self::PmtuDisc(
                parse_u8(payload)
                    .context("invalid IFLA_IPTUN_PMTUDISC value")?
                    > 0,
            ),
            IFLA_IPTUN_6RD_PREFIX => {
                if payload.len() == 16 {
                    let mut data = [0u8; 16];
                    data.copy_from_slice(&payload[0..16]);
                    Self::Ipv6RdPrefix(Ipv6Addr::from(data))
                } else {
                    return Err(DecodeError::from(format!(
                        "Invalid IFLA_IPTUN_6RD_PREFIX, got unexpected length \
                         of IPv6 address payload {payload:?}"
                    )));
                }
            }
            IFLA_IPTUN_6RD_RELAY_PREFIX => {
                if payload.len() == 4 {
                    let mut data = [0u8; 4];
                    data.copy_from_slice(&payload[0..4]);
                    Self::Ipv6RdRelayPrefix(Ipv4Addr::from(data))
                } else {
                    return Err(DecodeError::from(format!(
                        "Invalid IFLA_IPTUN_6RD_RELAY_PREFIX, got unexpected \
                         length of IPv4 address payload {payload:?}"
                    )));
                }
            }
            IFLA_IPTUN_6RD_PREFIXLEN => Self::Ipv6RdPrefixLen(
                parse_u16(payload)
                    .context("invalid IFLA_IPTUN_6RD_PREFIXLEN value")?,
            ),
            IFLA_IPTUN_6RD_RELAY_PREFIXLEN => Self::Ipv6RdRelayPrefixLen(
                parse_u16(payload)
                    .context("invalid IFLA_IPTUN_6RD_RELAY_PREFIXLEN value")?,
            ),
            IFLA_IPTUN_ENCAP_TYPE => Self::EncapType(
                parse_u16(payload)
                    .context("invalid IFLA_IPTUN_ENCAP_TYPE value")?
                    .into(),
            ),
            IFLA_IPTUN_ENCAP_FLAGS => {
                Self::EncapFlags(TunnelEncapFlags::from_bits_retain(
                    parse_u16(payload)
                        .context("failed to parse IFLA_IPTUN_ENCAP_FLAGS")?,
                ))
            }
            IFLA_IPTUN_ENCAP_SPORT => Self::EncapSrcPort(
                parse_u16_be(payload)
                    .context("invalid IFLA_IPTUN_ENCAP_SPORT value")?,
            ),
            IFLA_IPTUN_ENCAP_DPORT => Self::EncapDstPort(
                parse_u16_be(payload)
                    .context("invalid IFLA_IPTUN_ENCAP_DPORT value")?,
            ),
            IFLA_IPTUN_COLLECT_METADATA => Self::CollectMetadata,
            IFLA_IPTUN_FWMARK => Self::FwMark(
                parse_u32(payload)
                    .context("invalid IFLA_IPTUN_FWMARK value")?,
            ),
            kind => Self::Other(
                DefaultNla::parse(buf)
                    .with_context(|| format!("unknown NLA type {kind}"))?,
            ),
        })
    }
}

const TUNNEL_ENCAP_NONE: u16 = 0;
const TUNNEL_ENCAP_FOU: u16 = 1;
const TUNNEL_ENCAP_GUE: u16 = 2;
const TUNNEL_ENCAP_MPLS: u16 = 3;

#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
#[repr(u16)]
pub enum TunnelEncapType {
    #[default]
    None,
    Fou,
    Gue,
    Mpls,
    Other(u16),
}

impl From<u16> for TunnelEncapType {
    fn from(d: u16) -> Self {
        match d {
            TUNNEL_ENCAP_NONE => Self::None,
            TUNNEL_ENCAP_FOU => Self::Fou,
            TUNNEL_ENCAP_GUE => Self::Gue,
            TUNNEL_ENCAP_MPLS => Self::Mpls,
            _ => Self::Other(d),
        }
    }
}

impl From<&TunnelEncapType> for u16 {
    fn from(d: &TunnelEncapType) -> Self {
        (*d).into()
    }
}

impl From<TunnelEncapType> for u16 {
    fn from(d: TunnelEncapType) -> Self {
        match d {
            TunnelEncapType::None => TUNNEL_ENCAP_NONE,
            TunnelEncapType::Fou => TUNNEL_ENCAP_FOU,
            TunnelEncapType::Gue => TUNNEL_ENCAP_GUE,
            TunnelEncapType::Mpls => TUNNEL_ENCAP_MPLS,
            TunnelEncapType::Other(value) => value,
        }
    }
}

impl std::fmt::Display for TunnelEncapType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => write!(f, "none"),
            Self::Fou => write!(f, "fou"),
            Self::Gue => write!(f, "gue"),
            Self::Mpls => write!(f, "mpls"),
            Self::Other(d) => write!(f, "{d}"),
        }
    }
}

const TUNNEL_ENCAP_FLAG_CSUM: u16 = 1 << 0;
const TUNNEL_ENCAP_FLAG_CSUM6: u16 = 1 << 1;
const TUNNEL_ENCAP_FLAG_REMCSUM: u16 = 1 << 2;

bitflags! {
    #[non_exhaustive]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct TunnelEncapFlags: u16 {
        const Csum = TUNNEL_ENCAP_FLAG_CSUM;
        const Csum6 = TUNNEL_ENCAP_FLAG_CSUM6;
        const RemCsum = TUNNEL_ENCAP_FLAG_REMCSUM;
        const _ = !0;
    }
}

const IP6_TNL_F_IGN_ENCAP_LIMIT: u32 = 0x1;
const IP6_TNL_F_USE_ORIG_TCLASS: u32 = 0x2;
const IP6_TNL_F_USE_ORIG_FLOWLABEL: u32 = 0x4;
const IP6_TNL_F_MIP6_DEV: u32 = 0x8;
const IP6_TNL_F_RCV_DSCP_COPY: u32 = 0x10;
const IP6_TNL_F_USE_ORIG_FWMARK: u32 = 0x20;
const IP6_TNL_F_ALLOW_LOCAL_REMOTE: u32 = 0x40;

const IP6_TNL_F_CAP_XMIT: u32 = 0x10000;
const IP6_TNL_F_CAP_RCV: u32 = 0x20000;
const IP6_TNL_F_CAP_PER_PACKET: u32 = 0x40000;

bitflags! {
    #[non_exhaustive]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Ip6TunnelFlags: u32 {
        const IgnEncapLimit = IP6_TNL_F_IGN_ENCAP_LIMIT;
        const UseOrigTclass = IP6_TNL_F_USE_ORIG_TCLASS;
        const UseOrigFlowLabel = IP6_TNL_F_USE_ORIG_FLOWLABEL;
        const Mip6Dev = IP6_TNL_F_MIP6_DEV;
        const RcvDscpCopy = IP6_TNL_F_RCV_DSCP_COPY;
        const UseOrigFwMark = IP6_TNL_F_USE_ORIG_FWMARK;
        const AllowLocalRemote = IP6_TNL_F_ALLOW_LOCAL_REMOTE;
        const CapXmit = IP6_TNL_F_CAP_XMIT;
        const CapRcv = IP6_TNL_F_CAP_RCV;
        const CapPerPacket = IP6_TNL_F_CAP_PER_PACKET;
        const _ = !0;
    }
}
