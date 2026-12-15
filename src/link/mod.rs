// SPDX-License-Identifier: MIT

#[cfg(feature = "link-af-spec")]
mod af_spec;
mod attribute;
mod bridge_port_state;
mod bridge_vlan;
mod buffer_tool;
mod devlink_port;
mod down_reason;
mod dpll_pin;
mod event;
pub(crate) mod ext_mask;
mod header;
mod link_flag;
#[cfg(feature = "link-info")]
mod link_info;
mod link_layer_type;
mod link_mode;
mod link_state;
mod map;
mod message;
mod phys_id;
mod prop_list;
mod proto_info;
#[cfg(feature = "link-sriov")]
pub(crate) mod sriov;
mod stats;
mod stats64;
mod vlan_protocol;
mod wireless;
mod xdp;

#[cfg(test)]
mod tests;

#[cfg(feature = "link-af-spec")]
pub use self::af_spec::{
    AfSpecBridge, AfSpecInet, AfSpecInet6, AfSpecMctp, AfSpecUnspec,
    BridgeCfmCcCcmTx, BridgeCfmCcConfig, BridgeCfmCcPeerMep,
    BridgeCfmCcPeerStatus, BridgeCfmCcRdi, BridgeCfmCcmInterval,
    BridgeCfmDomain, BridgeCfmInfo, BridgeCfmMepConfig, BridgeCfmMepCreate,
    BridgeCfmMepDelete, BridgeCfmMepDirection, BridgeCfmMepStatus,
    BridgeCfmRequest, BridgeFlags, BridgeMode, BridgeMrp, BridgeMrpInRole,
    BridgeMrpInRoleType, BridgeMrpInState, BridgeMrpInStateType, BridgeMrpInfo,
    BridgeMrpInstance, BridgeMrpPortRole, BridgeMrpPortRoleType,
    BridgeMrpPortState, BridgeMrpPortStateType, BridgeMrpRingRole,
    BridgeMrpRingRoleType, BridgeMrpRingState, BridgeMrpRingStateType,
    BridgeMrpStartInTest, BridgeMrpStartTest, BridgeMstEntry, BridgeVlanInfo,
    BridgeVlanTunnelInfo, Icmp6Stats, In6AddrGenMode, Inet6CacheInfo,
    Inet6DevConf, Inet6IfaceFlags, Inet6Stats, InetDevConf, InetDevConfRequest,
    MctpPhysBinding,
};
#[cfg(feature = "link-af-spec")]
pub(crate) use self::af_spec::{
    Icmp6StatsBuffer, Inet6DevConfBuffer, Inet6StatsBuffer,
};
#[cfg(feature = "link-info")]
pub use self::link_info::{
    AmtMode, BondAdInfo, BondAdSelect, BondAllPortActive, BondArpAllTargets,
    BondArpValidate, BondFailOverMac, BondLacpRate, BondMode, BondPortState,
    BondPrimaryReselect, BondXmitHashPolicy, BridgeBooleanOptionFlags,
    BridgeBooleanOptions, BridgeGroupFwdMask, BridgeId,
    BridgeMulticastIgmpVersion, BridgeMulticastMldVersion,
    BridgeMulticastRouterType, BridgeQuerierState, BridgeStpMode,
    BridgeStpState, CanBerrCounter, CanBitTiming, CanBitTimingConst, CanClock,
    CanCtrlMode, CanCtrlModeExt, CanCtrlModeFlags, CanState, CanTdc,
    ChurnState, ErSpanDir, ErSpanVersion, GeneveDf, GreIoFlags, GtpRole,
    HsrProtocol, HsrVersion, InfoAmt, InfoBareUdp, InfoBatAdv, InfoBond,
    InfoBondPort, InfoBridge, InfoBridgePort, InfoCan, InfoData, InfoDsa,
    InfoGeneve, InfoGre, InfoGre6, InfoGtp, InfoHsr, InfoIpTunnel, InfoIpVlan,
    InfoIpVtap, InfoIpoib, InfoKind, InfoMacSec, InfoMacVlan, InfoMacVtap,
    InfoNetkit, InfoOvpn, InfoPortData, InfoPortKind, InfoPpp, InfoRmNet,
    InfoRmNetFlags, InfoTeamPort, InfoTun, InfoVeth, InfoVlan, InfoVlanFlags,
    InfoVrf, InfoVrfPort, InfoVti, InfoVxcan, InfoVxlan, InfoWireguard,
    InfoWwan, InfoXfrm, Ip6TunnelFlags, IpTunnelFlags, IpVlanFlags, IpVlanMode,
    IpVtapFlags, IpVtapMode, IpoibMode, LacpState, LinkInfo, LinkXstats,
    MacSecCipherId, MacSecOffload, MacSecValidate, MacVlanBcCutoff,
    MacVlanFlags, MacVlanMacAddr, MacVlanMacAddressMode, MacVlanMode,
    MacVtapFlags, MacVtapMacAddressMode, MacVtapMode, MiiStatus, NetkitMode,
    NetkitPairing, NetkitPolicy, NetkitScrub, OvpnMode, RmNetFlags, SitFlags,
    TunnelEncapFlags, TunnelEncapType, VlanFlags, VlanQosMapping,
    VlanQosMappingEntry, VxlanDf, VxlanLabelPolicy, VxlanPortRange,
};
#[cfg(feature = "link-sriov")]
pub use self::sriov::{
    LinkVfInfo, LinkVfPort, VfInfo, VfInfoBroadcast, VfInfoGuid,
    VfInfoLinkState, VfInfoMac, VfInfoRate, VfInfoRssQueryEn, VfInfoSpoofCheck,
    VfInfoTrust, VfInfoTxRate, VfInfoVlan, VfLinkState, VfPort, VfSetting,
    VfStats, VfVlan, VfVlanInfo,
};
pub use self::{
    attribute::LinkAttribute,
    bridge_port_state::BridgePortState,
    bridge_vlan::BridgeVlanInfoFlags,
    devlink_port::DevlinkPort,
    down_reason::LinkProtocolDownReason,
    dpll_pin::DpllPin,
    event::LinkEvent,
    ext_mask::LinkExtMask,
    header::LinkHeader,
    link_flag::LinkFlags,
    link_layer_type::LinkLayerType,
    link_mode::LinkMode,
    link_state::State,
    map::Map,
    message::LinkMessage,
    phys_id::LinkPhysId,
    prop_list::Prop,
    proto_info::{LinkProtoInfoBridge, LinkProtoInfoInet6},
    stats::Stats,
    stats64::Stats64,
    vlan_protocol::VlanProtocol,
    wireless::WirelessEvent,
    xdp::{LinkXdp, XdpAttached, XdpFlags},
};
pub(crate) use self::{stats::StatsBuffer, stats64::Stats64Buffer};
