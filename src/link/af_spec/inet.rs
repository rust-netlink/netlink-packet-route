// SPDX-License-Identifier: MIT
use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, append_i32, parse_i32, DecodeError, DefaultNla, EmitWriter,
    Emitable, EncodeError, ErrorContext, Nla, NlaBuffer, Parseable,
    NLA_F_NESTED,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::super::buffer_tool::expand_buffer_if_small;

pub(crate) const IFLA_INET_CONF: u16 = 1;

// IPV4_DEVCONF_* enum values from linux/ip.h (1-based)
const IPV4_DEVCONF_FORWARDING: u16 = 1;
const IPV4_DEVCONF_PROXY_ARP: u16 = 3;
const IPV4_DEVCONF_ACCEPT_REDIRECTS: u16 = 4;
const IPV4_DEVCONF_SECURE_REDIRECTS: u16 = 5;
const IPV4_DEVCONF_SEND_REDIRECTS: u16 = 6;
const IPV4_DEVCONF_SHARED_MEDIA: u16 = 7;
const IPV4_DEVCONF_RP_FILTER: u16 = 8;
const IPV4_DEVCONF_ACCEPT_SOURCE_ROUTE: u16 = 9;
const IPV4_DEVCONF_BOOTP_RELAY: u16 = 10;
const IPV4_DEVCONF_LOG_MARTIANS: u16 = 11;
const IPV4_DEVCONF_TAG: u16 = 12;
const IPV4_DEVCONF_ARPFILTER: u16 = 13;
const IPV4_DEVCONF_MEDIUM_ID: u16 = 14;
const IPV4_DEVCONF_NOXFRM: u16 = 15;
const IPV4_DEVCONF_NOPOLICY: u16 = 16;
const IPV4_DEVCONF_FORCE_IGMP_VERSION: u16 = 17;
const IPV4_DEVCONF_ARP_ANNOUNCE: u16 = 18;
const IPV4_DEVCONF_ARP_IGNORE: u16 = 19;
const IPV4_DEVCONF_PROMOTE_SECONDARIES: u16 = 20;
const IPV4_DEVCONF_ARP_ACCEPT: u16 = 21;
const IPV4_DEVCONF_ARP_NOTIFY: u16 = 22;
const IPV4_DEVCONF_ACCEPT_LOCAL: u16 = 23;
const IPV4_DEVCONF_SRC_VMARK: u16 = 24;
const IPV4_DEVCONF_PROXY_ARP_PVLAN: u16 = 25;
const IPV4_DEVCONF_ROUTE_LOCALNET: u16 = 26;
const IPV4_DEVCONF_IGMPV2_UNSOLICITED_REPORT_INTERVAL: u16 = 27;
const IPV4_DEVCONF_IGMPV3_UNSOLICITED_REPORT_INTERVAL: u16 = 28;
const IPV4_DEVCONF_IGNORE_ROUTES_WITH_LINKDOWN: u16 = 29;
const IPV4_DEVCONF_DROP_UNICAST_IN_L2_MULTICAST: u16 = 30;
const IPV4_DEVCONF_DROP_GRATUITOUS_ARP: u16 = 31;
const IPV4_DEVCONF_BC_FORWARDING: u16 = 32;
const IPV4_DEVCONF_ARP_EVICT_NOCARRIER: u16 = 33;

// ---- AfSpecInet (parse + flat-buffer emit, matches kernel dump format) ----

#[derive(Clone, Eq, PartialEq, Debug)]
#[non_exhaustive]
pub enum AfSpecInet {
    /// This is used for parsing kernel dump
    DevConf(InetDevConf),
    /// This is used for sending request to kernel for making changes.
    DevConfRequest(Vec<InetDevConfRequest>),
    Other(DefaultNla),
}

impl Nla for AfSpecInet {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match *self {
            Self::DevConf(ref c) => c.emit_nested(out),
            Self::DevConfRequest(ref requests) => (requests).emit_nested(out),
            Self::Other(ref nla) => {
                append_bytes(out, nla.value());
                Ok(())
            }
        }
    }

    fn kind(&self) -> u16 {
        match *self {
            Self::DevConf(_) => IFLA_INET_CONF,
            Self::DevConfRequest(_) => IFLA_INET_CONF | NLA_F_NESTED,
            Self::Other(ref nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for AfSpecInet {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IFLA_INET_CONF if buf.is_nested() => Self::DevConfRequest(
                Vec::<InetDevConfRequest>::parse(buf)
                    .context("invalid IFLA_INET_CONF request")?,
            ),
            IFLA_INET_CONF => Self::DevConf(InetDevConf::parse(
                expand_buffer_if_small(
                    payload,
                    size_of::<InetDevConfBuffer>(),
                    "IFLA_INET_CONF",
                )
                .as_slice(),
            )?),
            kind => Self::Other(DefaultNla::parse(buf).with_context(|| {
                format!("Unknown NLA type {kind} for IFLA_AF_SPEC(inet)")
            })?),
        })
    }
}

/// One sparse setting in an `IFLA_INET_CONF` request.
///
/// Kernel requests contain only the settings being changed. `mc_forwarding`
/// is intentionally absent because request policy rejects that read-only
/// dump field.
#[derive(Clone, Eq, PartialEq, Debug)]
#[non_exhaustive]
pub enum InetDevConfRequest {
    Forwarding(i32),
    ProxyArp(i32),
    AcceptRedirects(i32),
    SecureRedirects(i32),
    SendRedirects(i32),
    SharedMedia(i32),
    RpFilter(i32),
    AcceptSourceRoute(i32),
    BootpRelay(i32),
    LogMartians(i32),
    Tag(i32),
    Arpfilter(i32),
    MediumId(i32),
    Noxfrm(i32),
    Nopolicy(i32),
    ForceIgmpVersion(i32),
    ArpAnnounce(i32),
    ArpIgnore(i32),
    PromoteSecondaries(i32),
    ArpAccept(i32),
    ArpNotify(i32),
    AcceptLocal(i32),
    SrcVmark(i32),
    ProxyArpPvlan(i32),
    RouteLocalnet(i32),
    Igmpv2UnsolicitedReportInterval(i32),
    Igmpv3UnsolicitedReportInterval(i32),
    IgnoreRoutesWithLinkdown(i32),
    DropUnicastInL2Multicast(i32),
    DropGratuitousArp(i32),
    BcForwarding(i32),
    ArpEvictNocarrier(i32),
    Other(DefaultNla),
}

impl Nla for InetDevConfRequest {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match *self {
            Self::Other(ref nla) => append_bytes(out, nla.value()),
            Self::Forwarding(v)
            | Self::ProxyArp(v)
            | Self::AcceptRedirects(v)
            | Self::SecureRedirects(v)
            | Self::SendRedirects(v)
            | Self::SharedMedia(v)
            | Self::RpFilter(v)
            | Self::AcceptSourceRoute(v)
            | Self::BootpRelay(v)
            | Self::LogMartians(v)
            | Self::Tag(v)
            | Self::Arpfilter(v)
            | Self::MediumId(v)
            | Self::Noxfrm(v)
            | Self::Nopolicy(v)
            | Self::ForceIgmpVersion(v)
            | Self::ArpAnnounce(v)
            | Self::ArpIgnore(v)
            | Self::PromoteSecondaries(v)
            | Self::ArpAccept(v)
            | Self::ArpNotify(v)
            | Self::AcceptLocal(v)
            | Self::SrcVmark(v)
            | Self::ProxyArpPvlan(v)
            | Self::RouteLocalnet(v)
            | Self::Igmpv2UnsolicitedReportInterval(v)
            | Self::Igmpv3UnsolicitedReportInterval(v)
            | Self::IgnoreRoutesWithLinkdown(v)
            | Self::DropUnicastInL2Multicast(v)
            | Self::DropGratuitousArp(v)
            | Self::BcForwarding(v)
            | Self::ArpEvictNocarrier(v) => append_i32(out, v),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match *self {
            Self::Forwarding(_) => IPV4_DEVCONF_FORWARDING,
            Self::ProxyArp(_) => IPV4_DEVCONF_PROXY_ARP,
            Self::AcceptRedirects(_) => IPV4_DEVCONF_ACCEPT_REDIRECTS,
            Self::SecureRedirects(_) => IPV4_DEVCONF_SECURE_REDIRECTS,
            Self::SendRedirects(_) => IPV4_DEVCONF_SEND_REDIRECTS,
            Self::SharedMedia(_) => IPV4_DEVCONF_SHARED_MEDIA,
            Self::RpFilter(_) => IPV4_DEVCONF_RP_FILTER,
            Self::AcceptSourceRoute(_) => IPV4_DEVCONF_ACCEPT_SOURCE_ROUTE,
            Self::BootpRelay(_) => IPV4_DEVCONF_BOOTP_RELAY,
            Self::LogMartians(_) => IPV4_DEVCONF_LOG_MARTIANS,
            Self::Tag(_) => IPV4_DEVCONF_TAG,
            Self::Arpfilter(_) => IPV4_DEVCONF_ARPFILTER,
            Self::MediumId(_) => IPV4_DEVCONF_MEDIUM_ID,
            Self::Noxfrm(_) => IPV4_DEVCONF_NOXFRM,
            Self::Nopolicy(_) => IPV4_DEVCONF_NOPOLICY,
            Self::ForceIgmpVersion(_) => IPV4_DEVCONF_FORCE_IGMP_VERSION,
            Self::ArpAnnounce(_) => IPV4_DEVCONF_ARP_ANNOUNCE,
            Self::ArpIgnore(_) => IPV4_DEVCONF_ARP_IGNORE,
            Self::PromoteSecondaries(_) => IPV4_DEVCONF_PROMOTE_SECONDARIES,
            Self::ArpAccept(_) => IPV4_DEVCONF_ARP_ACCEPT,
            Self::ArpNotify(_) => IPV4_DEVCONF_ARP_NOTIFY,
            Self::AcceptLocal(_) => IPV4_DEVCONF_ACCEPT_LOCAL,
            Self::SrcVmark(_) => IPV4_DEVCONF_SRC_VMARK,
            Self::ProxyArpPvlan(_) => IPV4_DEVCONF_PROXY_ARP_PVLAN,
            Self::RouteLocalnet(_) => IPV4_DEVCONF_ROUTE_LOCALNET,
            Self::Igmpv2UnsolicitedReportInterval(_) => {
                IPV4_DEVCONF_IGMPV2_UNSOLICITED_REPORT_INTERVAL
            }
            Self::Igmpv3UnsolicitedReportInterval(_) => {
                IPV4_DEVCONF_IGMPV3_UNSOLICITED_REPORT_INTERVAL
            }
            Self::IgnoreRoutesWithLinkdown(_) => {
                IPV4_DEVCONF_IGNORE_ROUTES_WITH_LINKDOWN
            }
            Self::DropUnicastInL2Multicast(_) => {
                IPV4_DEVCONF_DROP_UNICAST_IN_L2_MULTICAST
            }
            Self::DropGratuitousArp(_) => IPV4_DEVCONF_DROP_GRATUITOUS_ARP,
            Self::BcForwarding(_) => IPV4_DEVCONF_BC_FORWARDING,
            Self::ArpEvictNocarrier(_) => IPV4_DEVCONF_ARP_EVICT_NOCARRIER,
            Self::Other(ref nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InetDevConfRequest {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let value = |payload| {
            parse_i32(payload).with_context(|| {
                format!("invalid IFLA_INET_CONF setting {}", buf.kind_bare())
            })
        };
        Ok(match buf.kind_bare() {
            IPV4_DEVCONF_FORWARDING => Self::Forwarding(value(buf.value())?),
            IPV4_DEVCONF_PROXY_ARP => Self::ProxyArp(value(buf.value())?),
            IPV4_DEVCONF_ACCEPT_REDIRECTS => {
                Self::AcceptRedirects(value(buf.value())?)
            }
            IPV4_DEVCONF_SECURE_REDIRECTS => {
                Self::SecureRedirects(value(buf.value())?)
            }
            IPV4_DEVCONF_SEND_REDIRECTS => {
                Self::SendRedirects(value(buf.value())?)
            }
            IPV4_DEVCONF_SHARED_MEDIA => Self::SharedMedia(value(buf.value())?),
            IPV4_DEVCONF_RP_FILTER => Self::RpFilter(value(buf.value())?),
            IPV4_DEVCONF_ACCEPT_SOURCE_ROUTE => {
                Self::AcceptSourceRoute(value(buf.value())?)
            }
            IPV4_DEVCONF_BOOTP_RELAY => Self::BootpRelay(value(buf.value())?),
            IPV4_DEVCONF_LOG_MARTIANS => Self::LogMartians(value(buf.value())?),
            IPV4_DEVCONF_TAG => Self::Tag(value(buf.value())?),
            IPV4_DEVCONF_ARPFILTER => Self::Arpfilter(value(buf.value())?),
            IPV4_DEVCONF_MEDIUM_ID => Self::MediumId(value(buf.value())?),
            IPV4_DEVCONF_NOXFRM => Self::Noxfrm(value(buf.value())?),
            IPV4_DEVCONF_NOPOLICY => Self::Nopolicy(value(buf.value())?),
            IPV4_DEVCONF_FORCE_IGMP_VERSION => {
                Self::ForceIgmpVersion(value(buf.value())?)
            }
            IPV4_DEVCONF_ARP_ANNOUNCE => Self::ArpAnnounce(value(buf.value())?),
            IPV4_DEVCONF_ARP_IGNORE => Self::ArpIgnore(value(buf.value())?),
            IPV4_DEVCONF_PROMOTE_SECONDARIES => {
                Self::PromoteSecondaries(value(buf.value())?)
            }
            IPV4_DEVCONF_ARP_ACCEPT => Self::ArpAccept(value(buf.value())?),
            IPV4_DEVCONF_ARP_NOTIFY => Self::ArpNotify(value(buf.value())?),
            IPV4_DEVCONF_ACCEPT_LOCAL => Self::AcceptLocal(value(buf.value())?),
            IPV4_DEVCONF_SRC_VMARK => Self::SrcVmark(value(buf.value())?),
            IPV4_DEVCONF_PROXY_ARP_PVLAN => {
                Self::ProxyArpPvlan(value(buf.value())?)
            }
            IPV4_DEVCONF_ROUTE_LOCALNET => {
                Self::RouteLocalnet(value(buf.value())?)
            }
            IPV4_DEVCONF_IGMPV2_UNSOLICITED_REPORT_INTERVAL => {
                Self::Igmpv2UnsolicitedReportInterval(value(buf.value())?)
            }
            IPV4_DEVCONF_IGMPV3_UNSOLICITED_REPORT_INTERVAL => {
                Self::Igmpv3UnsolicitedReportInterval(value(buf.value())?)
            }
            IPV4_DEVCONF_IGNORE_ROUTES_WITH_LINKDOWN => {
                Self::IgnoreRoutesWithLinkdown(value(buf.value())?)
            }
            IPV4_DEVCONF_DROP_UNICAST_IN_L2_MULTICAST => {
                Self::DropUnicastInL2Multicast(value(buf.value())?)
            }
            IPV4_DEVCONF_DROP_GRATUITOUS_ARP => {
                Self::DropGratuitousArp(value(buf.value())?)
            }
            IPV4_DEVCONF_BC_FORWARDING => {
                Self::BcForwarding(value(buf.value())?)
            }
            IPV4_DEVCONF_ARP_EVICT_NOCARRIER => {
                Self::ArpEvictNocarrier(value(buf.value())?)
            }
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid unknown IFLA_INET_CONF setting")?,
            ),
        })
    }
}

// ---- InetDevConf (flat buffer, matches kernel dump format) ----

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
pub(crate) struct InetDevConfBuffer {
    forwarding: i32,
    mc_forwarding: i32,
    proxy_arp: i32,
    accept_redirects: i32,
    secure_redirects: i32,
    send_redirects: i32,
    shared_media: i32,
    rp_filter: i32,
    accept_source_route: i32,
    bootp_relay: i32,
    log_martians: i32,
    tag: i32,
    arpfilter: i32,
    medium_id: i32,
    noxfrm: i32,
    nopolicy: i32,
    force_igmp_version: i32,
    arp_announce: i32,
    arp_ignore: i32,
    promote_secondaries: i32,
    arp_accept: i32,
    arp_notify: i32,
    accept_local: i32,
    src_vmark: i32,
    proxy_arp_pvlan: i32,
    route_localnet: i32,
    igmpv2_unsolicited_report_interval: i32,
    igmpv3_unsolicited_report_interval: i32,
    ignore_routes_with_linkdown: i32,
    drop_unicast_in_l2_multicast: i32,
    drop_gratuitous_arp: i32,
    bc_forwarding: i32,
    arp_evict_nocarrier: i32,
}

#[derive(Clone, Copy, Eq, PartialEq, Debug, Default)]
#[non_exhaustive]
pub struct InetDevConf {
    pub forwarding: i32,
    pub mc_forwarding: i32,
    pub proxy_arp: i32,
    pub accept_redirects: i32,
    pub secure_redirects: i32,
    pub send_redirects: i32,
    pub shared_media: i32,
    pub rp_filter: i32,
    pub accept_source_route: i32,
    pub bootp_relay: i32,
    pub log_martians: i32,
    pub tag: i32,
    pub arpfilter: i32,
    pub medium_id: i32,
    pub noxfrm: i32,
    pub nopolicy: i32,
    pub force_igmp_version: i32,
    pub arp_announce: i32,
    pub arp_ignore: i32,
    pub promote_secondaries: i32,
    pub arp_accept: i32,
    pub arp_notify: i32,
    pub accept_local: i32,
    pub src_vmark: i32,
    pub proxy_arp_pvlan: i32,
    pub route_localnet: i32,
    pub igmpv2_unsolicited_report_interval: i32,
    pub igmpv3_unsolicited_report_interval: i32,
    pub ignore_routes_with_linkdown: i32,
    pub drop_unicast_in_l2_multicast: i32,
    pub drop_gratuitous_arp: i32,
    pub bc_forwarding: i32,
    pub arp_evict_nocarrier: i32,
}

impl InetDevConf {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            InetDevConfBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<InetDevConfBuffer>(),
                )
            })?;
        Ok(Self {
            forwarding: raw.forwarding,
            mc_forwarding: raw.mc_forwarding,
            proxy_arp: raw.proxy_arp,
            accept_redirects: raw.accept_redirects,
            secure_redirects: raw.secure_redirects,
            send_redirects: raw.send_redirects,
            shared_media: raw.shared_media,
            rp_filter: raw.rp_filter,
            accept_source_route: raw.accept_source_route,
            bootp_relay: raw.bootp_relay,
            log_martians: raw.log_martians,
            tag: raw.tag,
            arpfilter: raw.arpfilter,
            medium_id: raw.medium_id,
            noxfrm: raw.noxfrm,
            nopolicy: raw.nopolicy,
            force_igmp_version: raw.force_igmp_version,
            arp_announce: raw.arp_announce,
            arp_ignore: raw.arp_ignore,
            promote_secondaries: raw.promote_secondaries,
            arp_accept: raw.arp_accept,
            arp_notify: raw.arp_notify,
            accept_local: raw.accept_local,
            src_vmark: raw.src_vmark,
            proxy_arp_pvlan: raw.proxy_arp_pvlan,
            route_localnet: raw.route_localnet,
            igmpv2_unsolicited_report_interval: raw
                .igmpv2_unsolicited_report_interval,
            igmpv3_unsolicited_report_interval: raw
                .igmpv3_unsolicited_report_interval,
            ignore_routes_with_linkdown: raw.ignore_routes_with_linkdown,
            drop_unicast_in_l2_multicast: raw.drop_unicast_in_l2_multicast,
            drop_gratuitous_arp: raw.drop_gratuitous_arp,
            bc_forwarding: raw.bc_forwarding,
            arp_evict_nocarrier: raw.arp_evict_nocarrier,
        })
    }
}

impl From<&InetDevConf> for InetDevConfBuffer {
    fn from(value: &InetDevConf) -> Self {
        Self {
            forwarding: value.forwarding,
            mc_forwarding: value.mc_forwarding,
            proxy_arp: value.proxy_arp,
            accept_redirects: value.accept_redirects,
            secure_redirects: value.secure_redirects,
            send_redirects: value.send_redirects,
            shared_media: value.shared_media,
            rp_filter: value.rp_filter,
            accept_source_route: value.accept_source_route,
            bootp_relay: value.bootp_relay,
            log_martians: value.log_martians,
            tag: value.tag,
            arpfilter: value.arpfilter,
            medium_id: value.medium_id,
            noxfrm: value.noxfrm,
            nopolicy: value.nopolicy,
            force_igmp_version: value.force_igmp_version,
            arp_announce: value.arp_announce,
            arp_ignore: value.arp_ignore,
            promote_secondaries: value.promote_secondaries,
            arp_accept: value.arp_accept,
            arp_notify: value.arp_notify,
            accept_local: value.accept_local,
            src_vmark: value.src_vmark,
            proxy_arp_pvlan: value.proxy_arp_pvlan,
            route_localnet: value.route_localnet,
            igmpv2_unsolicited_report_interval: value
                .igmpv2_unsolicited_report_interval,
            igmpv3_unsolicited_report_interval: value
                .igmpv3_unsolicited_report_interval,
            ignore_routes_with_linkdown: value.ignore_routes_with_linkdown,
            drop_unicast_in_l2_multicast: value.drop_unicast_in_l2_multicast,
            drop_gratuitous_arp: value.drop_gratuitous_arp,
            bc_forwarding: value.bc_forwarding,
            arp_evict_nocarrier: value.arp_evict_nocarrier,
        }
    }
}

impl Emitable for InetDevConf {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = InetDevConfBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
