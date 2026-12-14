// SPDX-License-Identifier: MIT

#![cfg(feature = "all")]

use netlink_packet_route::{
    link::{
        BridgeCfmCcCcmTx, BridgeCfmCcConfig, BridgeCfmCcPeerMep,
        BridgeCfmCcPeerStatus, BridgeCfmCcRdi, BridgeCfmMepConfig,
        BridgeCfmMepCreate, BridgeCfmMepStatus, BridgeMstEntry,
        BridgePortState, Inet6CacheInfo, InfoBareUdp, InfoBridge,
        InfoBridgePort, InfoGtp, InfoIpTunnel, InfoVxlan, IpTunnelFlags,
        LinkAttribute, LinkExtMask, LinkPhysId, LinkXdp, XdpFlags,
    },
    neighbour::NeighbourCacheInfo,
    neighbour_table::{
        NeighbourTableConfig, NeighbourTableParameter, NeighbourTableStats,
    },
    nsid::NsIdMessage,
    route::{
        RouteAttribute, RouteCacheInfo, RouteErSpanOpt, RouteLwEncapType,
        RouteMetric, RouteMetricFeatures, RouteMfcStats,
    },
    stats::Bond3AdStats,
    tc::{
        TcActionMirror, TcActionNat, TcActionTunnelKey, TcFilterBpf,
        TcFilterFlags, TcFilterFlower, TcFilterFlowerOption, TcFilterMatchAll,
        TcFilterMatchAllOption, TcFilterU32, TcFilterU32Option, TcHandle,
        TcQdiscFqCodel, TcQdiscIngress,
    },
    EthernetProtocol, IpProtocol, RouteNetlinkMessage,
};

#[test]
fn public_values_are_constructible() {
    let _: RouteCacheInfo = Default::default();
    let _: RouteMfcStats = Default::default();
    let _: NeighbourCacheInfo = Default::default();
    let _: NeighbourTableConfig = Default::default();
    let _: NeighbourTableStats = Default::default();
    let _: Inet6CacheInfo = Default::default();
    let _: LinkPhysId = Default::default();
    let _: NsIdMessage = Default::default();

    let _: BridgeCfmMepCreate = Default::default();
    let _: BridgeCfmMepConfig = Default::default();
    let _: BridgeCfmCcConfig = Default::default();
    let _: BridgeCfmCcRdi = Default::default();
    let _: BridgeCfmCcCcmTx = Default::default();
    let _: BridgeCfmCcPeerMep = Default::default();
    let _: BridgeCfmMepStatus = Default::default();
    let _: BridgeCfmCcPeerStatus = Default::default();
    let _ = BridgeMstEntry::new(0, BridgePortState::Disabled);

    let _: TcActionMirror = Default::default();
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
    let _ = InfoVxlan::LocalBypass(false);
    let _ = InfoVxlan::UdpCsum(true);
    let _ = InfoVxlan::UdpZeroCsumTx(false);
    let _ = InfoVxlan::UdpZeroCsumRx(false);
    let _ = InfoVxlan::RemCsumTx(false);
    let _ = InfoVxlan::RemCsumRx(false);
    let _ = InfoVxlan::VniFilter(false);
    let _ = InfoGtp::PdpHashSize(1024);
    let _ = InfoBridgePort::NeighSuppress(false);
    let _ = LinkAttribute::NewNetNsId(0);
    let _ = LinkAttribute::IfNetNsId(0);
    let _ = LinkAttribute::NetNsImmutable(false);
    let _ = NeighbourTableParameter::IfIndex(0);
    let _ = NeighbourTableParameter::GcStaleTime(0);
    let _ = NeighbourTableParameter::LockTime(0);
    let _ = NeighbourTableParameter::QueueLenBytes(0);
    let _ = LinkExtMask::Vf;
    let _: RouteLwEncapType = RouteLwEncapType::Ip;
    let _ = RouteErSpanOpt::Ver(1);
    let _ = Bond3AdStats::LacpduRx(0);
    let _ = RouteAttribute::IpProtocol(IpProtocol::Tcp);
    let _ = LinkXdp::Flags(XdpFlags::SkbMode);
    let _ = RouteMetric::Features(RouteMetricFeatures::Ecn);
    let _ = InfoIpTunnel::Ipv4Flags(IpTunnelFlags::Key);
    let _ = InfoIpTunnel::PmtuDisc(true);
    let _ = InfoBridge::TopologyChange(true);

    let _ = TcFilterU32Option::InDev("eth0".to_string());
    let _ = TcFilterU32Option::Pcnt(Default::default());
    let _ = TcFilterMatchAllOption::Pcnt(Default::default());
    let _ = TcFilterFlowerOption::ClassId(TcHandle::new(1, 2));
    let _ = TcFilterFlags::NotInHw;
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
