// SPDX-License-Identifier: MIT

#![cfg(feature = "all")]

use netlink_packet_route::{
    address::{
        AddressAttribute, AddressCacheInfo, AddressFlags, AddressHeaderFlags,
        AddressProtocol,
    },
    link::{
        AfSpecInet6, BridgeCfmCcCcmTx, BridgeCfmCcConfig, BridgeCfmCcPeerMep,
        BridgeCfmCcPeerStatus, BridgeCfmCcRdi, BridgeCfmCcmInterval,
        BridgeCfmDomain, BridgeCfmInfo, BridgeCfmMepConfig, BridgeCfmMepCreate,
        BridgeCfmMepDelete, BridgeCfmMepDirection, BridgeCfmMepStatus,
        BridgeCfmRequest, BridgeFlags, BridgeMrpInRoleType,
        BridgeMrpInStateType, BridgeMrpInstance, BridgeMrpPortRoleType,
        BridgeMrpPortStateType, BridgeMrpRingRoleType, BridgeMrpRingStateType,
        BridgeMstEntry, BridgePortState, BridgeVlanInfoFlags, ErSpanDir,
        ErSpanVersion, GreIoFlags, Icmp6Stats, In6AddrGenMode, Inet6CacheInfo,
        Inet6IfaceFlags, Inet6Stats, InetDevConfRequest, InfoBareUdp,
        InfoBridge, InfoBridgePort, InfoCan, InfoData, InfoGre, InfoGre6,
        InfoGtp, InfoIpTunnel, InfoIpoib, InfoKind, InfoMacVlan, InfoMacsec,
        InfoNetkit, InfoVlanFlags, InfoVxlan, Ip6TunnelFlags, IpTunnelFlags,
        LacpState, LinkAttribute, LinkExtMask, LinkFlags, LinkPhysId, LinkXdp,
        MacVlanMacAddr, MacsecCipherId, MacsecOffload, MacsecSci,
        MacsecValidate, MctpPhysBinding, NetkitPairing, TunnelEncapFlags,
        VfInfoBroadcast, VfInfoMac, VlanFlags, VlanQosMappingEntry,
        VxlanPortRange, XdpAttached, XdpFlags,
    },
    neighbour::{
        NeighbourCacheInfo, NeighbourFdbActivityNotifyFlags, NeighbourState,
    },
    neighbour_table::{
        NeighbourTableAttribute, NeighbourTableConfig, NeighbourTableParameter,
        NeighbourTableStats,
    },
    nsid::NsIdMessage,
    prefix::{PrefixAttribute, PrefixCacheInfo},
    route::{
        RouteAddress, RouteAttribute, RouteCacheInfo, RouteErSpanOpt,
        RouteFlags, RouteIp6Tunnel, RouteLwEncapType, RouteLwTunnelOpt,
        RouteMetric, RouteMetricFeatures, RouteMetricLock, RouteMfcStats,
        RouteNextHopAttribute, RouteNextHopFlags, RoutePreference,
        RouteProtocol, RouteVia, RouteViaOther, RplSrh, Seg6Header,
        Seg6LocalSrh, Seg6LocalSrhFlags, Seg6Mode, Seg6SrhFlags, Seg6SrhTlv,
    },
    rule::{RuleAction, RuleAttribute},
    stats::{
        Bond3AdStats, HwStatsInfo, HwStatsInfoEntry, OffloadXstat,
        OffloadXstatsFilterMask, StatsGetFilter,
    },
    tc::{
        TcAction, TcActionGeneric, TcActionMirror, TcActionMirrorOption,
        TcActionNat, TcActionNatOption, TcActionTunnelKey,
        TcActionTunnelKeyOption, TcActionType, TcFilterBpf, TcFilterFlags,
        TcFilterFlower, TcFilterFlowerCtState, TcFilterFlowerKeyFlags,
        TcFilterFlowerMplsLseOption, TcFilterFlowerOption,
        TcFilterFlowerTcpFlags, TcFilterMatchAll, TcFilterMatchAllOption,
        TcFilterU32, TcFilterU32Option, TcHandle, TcHeader, TcLinkLayer,
        TcMirror, TcMirrorActionType, TcNatFlags, TcPoliceOption,
        TcQdiscFqCodel, TcQdiscFqCodelOption, TcQdiscIngress, TcRateSpec,
        TcSizeSpec, TcTunnelKey, TcTunnelKeyAction,
    },
    ErSpanDir as RootErSpanDir, EthernetProtocol, IpProtocol,
    RouteNetlinkMessage,
};

#[test]
fn public_values_are_constructible() {
    let _: AddressCacheInfo = Default::default();
    let _: PrefixCacheInfo = Default::default();
    let _: RouteCacheInfo = Default::default();
    let _: RouteMfcStats = Default::default();
    let _: NeighbourCacheInfo = Default::default();
    let _: NeighbourTableConfig = Default::default();
    let _: NeighbourTableStats = Default::default();
    let cache_info: Inet6CacheInfo = Default::default();
    let _: u32 = cache_info.max_reasm_len;
    let ipv6_stats: Inet6Stats = Default::default();
    let _: u64 = ipv6_stats.num;
    let icmp6_stats: Icmp6Stats = Default::default();
    let _: u64 = icmp6_stats.in_msgs;
    let phys_id: LinkPhysId = Default::default();
    assert_eq!(phys_id.len(), 0);
    assert!(phys_id.is_empty());
    let _ = LinkPhysId::new([0xaa; 32]).unwrap();
    let _: NsIdMessage = Default::default();
    let _ = StatsGetFilter::LinkOffloadXstats(
        OffloadXstatsFilterMask::CpuHit | OffloadXstatsFilterMask::L3Stats,
    );
    let _ = OffloadXstat::HwStatsInfo(vec![HwStatsInfoEntry::L3Stats(
        HwStatsInfo::default(),
    )]);
    let _ = AddressAttribute::CacheInfo(Default::default());
    let _ = AddressAttribute::Protocol(AddressProtocol::Unspec);
    let _: u8 = AddressProtocol::Unspec.into();
    let _ = PrefixAttribute::CacheInfo(Default::default());

    let _: BridgeCfmMepCreate = Default::default();
    let _: BridgeCfmMepConfig = Default::default();
    let _: BridgeCfmCcConfig = Default::default();
    let _: BridgeCfmCcRdi = Default::default();
    let _: BridgeCfmCcCcmTx = Default::default();
    let _: BridgeCfmCcPeerMep = Default::default();
    let _: BridgeCfmMepStatus = Default::default();
    let _: BridgeCfmCcPeerStatus = Default::default();
    let _: BridgeCfmMepDelete = Default::default();
    let _ = BridgeCfmRequest::MepDelete(BridgeCfmMepDelete::default());
    let _ = BridgeCfmRequest::CcPeerMepRemove(BridgeCfmCcPeerMep::default());
    let _ = BridgeCfmInfo::MepCreate(BridgeCfmMepCreate::default());
    let _ = BridgeCfmInfo::MepStatus(BridgeCfmMepStatus::default());
    let _ = BridgeMstEntry::new(0, BridgePortState::Disabled);
    let mut mep = BridgeCfmMepCreate::default();
    mep.domain = BridgeCfmDomain::Port;
    mep.direction = BridgeCfmMepDirection::Down;
    let mut cc = BridgeCfmCcConfig::default();
    cc.enable = true;
    cc.exp_interval = BridgeCfmCcmInterval::Sec1;
    assert!(mep.domain == BridgeCfmDomain::Port);
    assert!(cc.enable);
    let _ = BridgeMrpPortStateType::NotConnected;
    let _ = BridgeMrpPortRoleType::Inter;
    let _ = BridgeMrpRingStateType::Closed;
    let _ = BridgeMrpRingRoleType::Mra;
    let _ = BridgeMrpInStateType::Closed;
    let _ = BridgeMrpInRoleType::Mim;
    let mrp: BridgeMrpInstance = Default::default();
    assert_eq!(mrp.prio, 0x8000);

    let _: TcActionMirror = Default::default();
    let _: TcAction = Default::default();
    let _: TcActionNat = Default::default();
    let _: TcActionTunnelKey = Default::default();
    let _: TcFilterBpf = Default::default();
    let _: TcFilterU32 = Default::default();
    let _: TcFilterFlower = Default::default();
    let _: TcFilterMatchAll = Default::default();
    let _: TcQdiscFqCodel = Default::default();
    let _: TcQdiscIngress = Default::default();
}

#[test]
fn corrected_api_names_and_types_are_public() {
    let _ = InfoBareUdp::EtherType(EthernetProtocol::Ip);
    let _ = InfoBareUdp::SrcPortMin(0);
    let _ = InfoVxlan::LocalBypass(false);
    let _ = InfoVxlan::UdpCsum(true);
    let _ = InfoVxlan::UdpZeroCsumTx(false);
    let _ = InfoVxlan::UdpZeroCsumRx(false);
    let _ = InfoVxlan::RemCsumTx(false);
    let _ = InfoVxlan::RemCsumRx(false);
    let _ = InfoVxlan::VniFilter(false);
    let _: InfoCan = InfoCan::Restart;
    let _ = InfoGtp::PdpHashSize(1024);
    let _: InfoGtp = InfoGtp::CreateSockets;
    let _ = InfoBridgePort::NeighSuppress(false);
    let _ =
        LinkAttribute::ProtoInfoBridge(vec![InfoBridgePort::Learning(true)]);
    let _ = LinkAttribute::ProtoInfoInet6(vec![AfSpecInet6::RaMtu(1500)]);
    let _ = LinkAttribute::NewNetNsId(0);
    let _ = LinkAttribute::IfNetNsId(0);
    let _ = LinkAttribute::NetNsImmutable(false);
    let _ = LinkAttribute::AltIfName("alt0".to_string());
    let _ = InfoNetkit::Pairing(NetkitPairing::Single);
    let _ = NeighbourTableParameter::IfIndex(0);
    let _ = NeighbourTableParameter::GcStaleTime(0);
    let _ = NeighbourTableParameter::LockTime(0);
    let _ = NeighbourTableParameter::QueueLenBytes(0);
    let _ = NeighbourTableAttribute::Params(Vec::new());
    let _ = NeighbourFdbActivityNotifyFlags::Notify
        | NeighbourFdbActivityNotifyFlags::Inactive;
    let _ = TcActionMirrorOption::Params(TcMirror::new(
        Default::default(),
        TcMirrorActionType::EgressRedir,
        1,
    ));
    let _ = TcActionNatOption::Params(Default::default());
    let tunnel_key =
        TcTunnelKey::new(TcActionGeneric::default(), TcTunnelKeyAction::Set);
    let _ = TcActionTunnelKeyOption::Params(tunnel_key);
    let _ = LinkExtMask::Vf;
    let _: RouteLwEncapType = RouteLwEncapType::Ip;
    let _ = RouteErSpanOpt::Ver(ErSpanVersion::V1);
    let _ = RouteErSpanOpt::Dir(ErSpanDir::Other(3));
    let _ = RouteErSpanOpt::HwId(4);
    let _ = RouteLwTunnelOpt::ErSpan(vec![]);
    let _ = Bond3AdStats::LacpduRx(0);
    let _ = RouteAttribute::IpProtocol(IpProtocol::Tcp);
    let _ = RouteAttribute::FlowLabel(0);
    let _ = RouteAttribute::NewDestinationLabels(vec![]);
    let _ = RouteAttribute::NewDestinationAddress(RouteAddress::Other(vec![]));
    let _ = RouteNextHopAttribute::NewDestinationLabels(vec![]);
    let _ = LinkXdp::Flags(XdpFlags::SkbMode);
    let _ = RouteMetric::Features(RouteMetricFeatures::Ecn);
    let _ = RouteMetric::Lock(RouteMetricLock::RtoMin);
    let _ = RouteMetricLock::Mtu | RouteMetricLock::Cwnd;
    let _ = Seg6LocalSrhFlags::Hmac | Seg6LocalSrhFlags::Protected;
    let _ = InfoIpTunnel::Ipv4Flags(IpTunnelFlags::Key);
    let _ = InfoIpTunnel::PmtuDisc(true);
    let _ = InfoBridge::TopologyChange(true);
    let _ = InfoIpoib::UmCast(true);
    let sci = MacsecSci::new([0x0e, 0xd1, 0x49, 0x08, 0x27, 0x84], 1);
    let _ = InfoMacsec::Sci(sci);
    let _ = InfoMacsec::CipherSuite(MacsecCipherId::GcmAes256);
    let _ = InfoMacsec::Offload(MacsecOffload::Mac);
    let _ = InfoMacsec::Validation(MacsecValidate::Strict);
    let _ = InfoKind::Macsec;
    let _ = InfoData::Macsec(vec![InfoMacsec::IcvLen(16)]);
    assert_eq!(u64::from(sci), 0x0ed1_4908_2784_0001);

    let _ = GreIoFlags::Strict;
    let _ = TunnelEncapFlags::Csum
        | TunnelEncapFlags::Csum6
        | TunnelEncapFlags::RemCsum;
    let _ = IpTunnelFlags::Csum | IpTunnelFlags::ErSpanOpt;
    let _ = Ip6TunnelFlags::UseOrigFlowLabel;
    let _ = LacpState::Activity
        | LacpState::Timeout
        | LacpState::Aggregation
        | LacpState::Synchronization
        | LacpState::Collecting
        | LacpState::Distributing
        | LacpState::Defaulted
        | LacpState::Expired;

    let _ = InfoGre::PathMtuDiscovery(true);
    let _ = InfoGre6::FlowInfo(0);
    let _ = InfoBridgePort::ProxyArp(false);
    let _ = InfoBridgePort::ProxyArpWifi(false);
    let _ = InfoBridgePort::MulticastEhtHostsCount(0);
    let _ = InfoIpTunnel::EncapSrcPort(1);
    let _ = InfoIpTunnel::EncapDstPort(2);

    let _: RuleAttribute = RuleAttribute::L3MDev;
    let _ = RuleAttribute::FlowLabel(0);
    let _ = RuleAttribute::FlowLabelMask(0);
    let _ = RuleAttribute::IpProtocol(IpProtocol::Tcp);
    let _ = RuleAction::BlackHole;
    let _ = RouteProtocol::Ovn;
    let _ = RouteProtocol::OpenR;

    let _ = TcFilterU32Option::InDev("eth0".to_string());
    let _ = TcFilterU32Option::Pcnt(Default::default());
    let _ = TcFilterU32Option::Link(TcHandle::new(0x9000, 0));
    let _ = TcFilterMatchAllOption::Pcnt(Default::default());
    let _ = TcFilterFlowerOption::ClassId(TcHandle::new(1, 2));
    let _ = TcFilterFlowerOption::IpProtocol(IpProtocol::Tcp);
    let _ = TcFilterFlowerOption::KeyFlags(TcFilterFlowerKeyFlags::IsFragment);
    let _ = TcFilterFlowerOption::TcpFlags(TcFilterFlowerTcpFlags::Syn);
    let _ = TcFilterFlowerOption::CtState(TcFilterFlowerCtState::Tracked);
    let _ =
        TcFilterFlowerKeyFlags::TunnelOam | TcFilterFlowerKeyFlags::TunnelCsum;
    let _ = TcFilterFlowerTcpFlags::Fin | TcFilterFlowerTcpFlags::Ack;
    let _ = TcFilterFlowerCtState::New | TcFilterFlowerCtState::Established;
    let _ = TcFilterFlags::NotInHw;
    let _ = TcNatFlags::Egress;
    let _ = TcQdiscFqCodelOption::Ecn(true);
    let mut rate = TcRateSpec::default();
    rate.linklayer = TcLinkLayer::Ethernet;
    assert_eq!(u32::from(rate.linklayer), 1);
    let mut size = TcSizeSpec::default();
    size.linklayer = TcLinkLayer::Atm;
    assert_eq!(u32::from(size.linklayer), 2);
    let _ = TcFilterFlowerOption::MplsBos(true);
    let _ = TcFilterFlowerMplsLseOption::LseBos(false);
    let _ = TcPoliceOption::Result(TcActionType::Ok);
    let _ = VfInfoMac::new(0, &[]).unwrap();
    let _ = VfInfoBroadcast::new(&[]).unwrap();

    let _ = InetDevConfRequest::Forwarding(0);
    let _ = InetDevConfRequest::Tag(u32::MAX);
    let _ = InetDevConfRequest::MediumId(-1);
    let _ = InfoMacVlan::MacAddrData(vec![MacVlanMacAddr::MacAddr([0; 6])]);
    let _ = InfoVxlan::TtlInheritRequest;
    let _ = InfoVxlan::TtlInheritInfo(false);
    let _ = XdpAttached::from(1u8);
    let _: u8 = XdpAttached::Driver.into();
    let _ = RouteVia::Other(RouteViaOther::new(0x0102, Vec::new()));
    let _ = InfoVlanFlags::new(VlanFlags::empty(), VlanFlags::empty());
    let _ = VlanQosMappingEntry::new(0, 0);
    let _ = VxlanPortRange::new(0, 0);
    let rpl: RplSrh = Default::default();
    assert_eq!(rpl.next_header, IpProtocol::Hopopts);
    let seg6: Seg6LocalSrh = Default::default();
    assert_eq!(seg6.next_header, IpProtocol::Hopopts);
    let _ = RoutePreference::default();
    let mut seg6_iptunnel = Seg6Header::default();
    seg6_iptunnel.mode = Seg6Mode::L2EncapRed;
    seg6_iptunnel.segments.push(std::net::Ipv6Addr::LOCALHOST);
    seg6_iptunnel.tlvs.push(Seg6SrhTlv::Padding(vec![0; 6]));
    seg6_iptunnel.set_hmac(42);
    assert_eq!(seg6_iptunnel.hmac_key_id(), Some(42));
    let _ = Seg6Mode::L2Encap;
    let _ = Seg6Mode::EncapRed;
    let _ = Seg6SrhFlags::Protected | Seg6SrhFlags::Hmac;
}

#[test]
fn normalized_flag_and_variant_names_are_public() {
    let _ = AddressFlags::NoDad
        | AddressFlags::DadFailed
        | AddressFlags::HomeAddress
        | AddressFlags::ManageTempAddr
        | AddressFlags::NoPrefixRoute
        | AddressFlags::McAutoJoin;
    let _ = AddressHeaderFlags::NoDad
        | AddressHeaderFlags::DadFailed
        | AddressHeaderFlags::HomeAddress;
    let _ = LinkFlags::PointToPoint
        | LinkFlags::NoTrailers
        | LinkFlags::NoArp
        | LinkFlags::AllMulti
        | LinkFlags::PortSel
        | LinkFlags::AutoMedia;
    let _ = LinkExtMask::BrVlan | LinkExtMask::BrVlanCompressed;
    let _ = BridgeVlanInfoFlags::BrEntry;
    let _ = BridgeFlags::Controller | BridgeFlags::LowerDev;
    let _ = Inet6IfaceFlags::OtherConf;
    let _ = NeighbourState::NoArp;
    let _ = RouteFlags::OnLink
        | RouteFlags::LinkDown
        | RouteFlags::RouteOffload
        | RouteFlags::RouteTrap;
    let _ = RouteNextHopFlags::OnLink | RouteNextHopFlags::LinkDown;
    let _ = RouteMetric::AdvMss(0);
    let _ = RouteMetric::HopLimit(0);
    let _ = RouteMetric::FastOpenNoCookie(0);
    let _ = RouteIp6Tunnel::HopLimit(0);
    let _ = RuleAttribute::IifName("lo".to_string());
    let _ = RuleAttribute::OifName("lo".to_string());
}

#[test]
fn wire_value_conversions_are_available() {
    let _: RootErSpanDir = ErSpanDir::Ingress;
    let _: u8 = ErSpanDir::Ingress.into();
    let _: u8 = (&ErSpanDir::Egress).into();
    let _: u8 = MctpPhysBinding::Smbus.into();
    let _: u8 = (&MctpPhysBinding::PcieVdm).into();
    let _: u8 = In6AddrGenMode::Eui64.into();
    let _: u8 = (&In6AddrGenMode::Random).into();
}

#[test]
fn tc_message_variants_are_public() {
    let cases = [
        (RouteNetlinkMessage::NewQdisc(Default::default()), 36u16),
        (RouteNetlinkMessage::DelQdisc(Default::default()), 37u16),
        (RouteNetlinkMessage::GetQdisc(Default::default()), 38u16),
        (RouteNetlinkMessage::NewClass(Default::default()), 40u16),
        (RouteNetlinkMessage::DelClass(Default::default()), 41u16),
        (RouteNetlinkMessage::GetClass(Default::default()), 42u16),
        (RouteNetlinkMessage::NewFilter(Default::default()), 44u16),
        (RouteNetlinkMessage::DelFilter(Default::default()), 45u16),
        (RouteNetlinkMessage::GetFilter(Default::default()), 46u16),
        (RouteNetlinkMessage::NewAction(Default::default()), 48u16),
        (RouteNetlinkMessage::DelAction(Default::default()), 49u16),
        (RouteNetlinkMessage::GetAction(Default::default()), 50u16),
        (RouteNetlinkMessage::NewChain(Default::default()), 100u16),
        (RouteNetlinkMessage::DelChain(Default::default()), 101u16),
        (RouteNetlinkMessage::GetChain(Default::default()), 102u16),
    ];

    for (message, expected) in cases {
        assert_eq!(message.message_type(), expected);
    }
}

#[test]
fn tc_header_magic_block_helper_is_public() {
    let mut header = TcHeader::default();
    header.index = -1;
    assert!(header.is_magic_block());

    header.index = 0;
    assert!(!header.is_magic_block());
}

#[test]
fn tc_marker_kinds_are_public() {
    assert_eq!(TcActionMirror::KIND, "mirred");
    assert_eq!(TcActionNat::KIND, "nat");
    assert_eq!(TcActionTunnelKey::KIND, "tunnel_key");
    assert_eq!(TcFilterBpf::KIND, "bpf");
    assert_eq!(TcFilterU32::KIND, "u32");
    assert_eq!(TcFilterFlower::KIND, "flower");
    assert_eq!(TcFilterMatchAll::KIND, "matchall");
    assert_eq!(TcQdiscFqCodel::KIND, "fq_codel");
    assert_eq!(TcQdiscIngress::KIND, "ingress");
}

#[test]
fn link_property_helpers_are_public() {
    let message = RouteNetlinkMessage::NewLinkProp(Default::default());
    assert!(message.is_new_link_prop());

    let message = RouteNetlinkMessage::DelLinkProp(Default::default());
    assert!(message.is_del_link_prop());

    let message = RouteNetlinkMessage::NewPrefix(Default::default());
    assert!(message.is_new_prefix());
}
