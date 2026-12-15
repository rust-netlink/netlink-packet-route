// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, parse_u32, parse_u8, DecodeError, DefaultNla, EmitWriter,
    Emitable, EncodeError, Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

const IFLA_BRIDGE_CFM_MEP_CREATE: u16 = 1;
const IFLA_BRIDGE_CFM_MEP_DELETE: u16 = 2;
const IFLA_BRIDGE_CFM_MEP_CONFIG: u16 = 3;
const IFLA_BRIDGE_CFM_CC_CONFIG: u16 = 4;
const IFLA_BRIDGE_CFM_CC_PEER_MEP_ADD: u16 = 5;
const IFLA_BRIDGE_CFM_CC_PEER_MEP_REMOVE: u16 = 6;
const IFLA_BRIDGE_CFM_CC_RDI: u16 = 7;
const IFLA_BRIDGE_CFM_CC_CCM_TX: u16 = 8;

const IFLA_BRIDGE_CFM_MEP_CREATE_INFO: u16 = 9;
const IFLA_BRIDGE_CFM_MEP_CONFIG_INFO: u16 = 10;
const IFLA_BRIDGE_CFM_CC_CONFIG_INFO: u16 = 11;
const IFLA_BRIDGE_CFM_CC_RDI_INFO: u16 = 12;
const IFLA_BRIDGE_CFM_CC_CCM_TX_INFO: u16 = 13;
const IFLA_BRIDGE_CFM_CC_PEER_MEP_INFO: u16 = 14;
const IFLA_BRIDGE_CFM_MEP_STATUS_INFO: u16 = 15;
const IFLA_BRIDGE_CFM_CC_PEER_STATUS_INFO: u16 = 16;

const BR_CFM_PORT: u32 = 0;
const BR_CFM_VLAN: u32 = 1;

/// `IFLA_BRIDGE_CFM_MEP_CREATE_DOMAIN` (`enum br_cfm_domain`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum BridgeCfmDomain {
    #[default]
    Port,
    Vlan,
    Other(u32),
}

impl From<u32> for BridgeCfmDomain {
    fn from(d: u32) -> Self {
        match d {
            BR_CFM_PORT => Self::Port,
            BR_CFM_VLAN => Self::Vlan,
            _ => Self::Other(d),
        }
    }
}

impl From<BridgeCfmDomain> for u32 {
    fn from(d: BridgeCfmDomain) -> Self {
        match d {
            BridgeCfmDomain::Port => BR_CFM_PORT,
            BridgeCfmDomain::Vlan => BR_CFM_VLAN,
            BridgeCfmDomain::Other(v) => v,
        }
    }
}

impl From<&BridgeCfmDomain> for u32 {
    fn from(d: &BridgeCfmDomain) -> Self {
        (*d).into()
    }
}

impl std::fmt::Display for BridgeCfmDomain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Port => f.write_str("port"),
            Self::Vlan => f.write_str("vlan"),
            Self::Other(d) => write!(f, "{d}"),
        }
    }
}

const BR_CFM_MEP_DIRECTION_DOWN: u32 = 0;
const BR_CFM_MEP_DIRECTION_UP: u32 = 1;

/// `IFLA_BRIDGE_CFM_MEP_CREATE_DIRECTION`
/// (`enum br_cfm_mep_direction`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum BridgeCfmMepDirection {
    #[default]
    Down,
    Up,
    Other(u32),
}

impl From<u32> for BridgeCfmMepDirection {
    fn from(d: u32) -> Self {
        match d {
            BR_CFM_MEP_DIRECTION_DOWN => Self::Down,
            BR_CFM_MEP_DIRECTION_UP => Self::Up,
            _ => Self::Other(d),
        }
    }
}

impl From<BridgeCfmMepDirection> for u32 {
    fn from(d: BridgeCfmMepDirection) -> Self {
        match d {
            BridgeCfmMepDirection::Down => BR_CFM_MEP_DIRECTION_DOWN,
            BridgeCfmMepDirection::Up => BR_CFM_MEP_DIRECTION_UP,
            BridgeCfmMepDirection::Other(v) => v,
        }
    }
}

impl From<&BridgeCfmMepDirection> for u32 {
    fn from(d: &BridgeCfmMepDirection) -> Self {
        (*d).into()
    }
}

impl std::fmt::Display for BridgeCfmMepDirection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Down => f.write_str("down"),
            Self::Up => f.write_str("up"),
            Self::Other(d) => write!(f, "{d}"),
        }
    }
}

const BR_CFM_CCM_INTERVAL_NONE: u32 = 0;
const BR_CFM_CCM_INTERVAL_3_3_MS: u32 = 1;
const BR_CFM_CCM_INTERVAL_10_MS: u32 = 2;
const BR_CFM_CCM_INTERVAL_100_MS: u32 = 3;
const BR_CFM_CCM_INTERVAL_1_SEC: u32 = 4;
const BR_CFM_CCM_INTERVAL_10_SEC: u32 = 5;
const BR_CFM_CCM_INTERVAL_1_MIN: u32 = 6;
const BR_CFM_CCM_INTERVAL_10_MIN: u32 = 7;

/// `IFLA_BRIDGE_CFM_CC_CONFIG_EXP_INTERVAL`
/// (`enum br_cfm_ccm_interval`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum BridgeCfmCcmInterval {
    #[default]
    None,
    Ms3_3,
    Ms10,
    Ms100,
    Sec1,
    Sec10,
    Min1,
    Min10,
    Other(u32),
}

impl From<u32> for BridgeCfmCcmInterval {
    fn from(d: u32) -> Self {
        match d {
            BR_CFM_CCM_INTERVAL_NONE => Self::None,
            BR_CFM_CCM_INTERVAL_3_3_MS => Self::Ms3_3,
            BR_CFM_CCM_INTERVAL_10_MS => Self::Ms10,
            BR_CFM_CCM_INTERVAL_100_MS => Self::Ms100,
            BR_CFM_CCM_INTERVAL_1_SEC => Self::Sec1,
            BR_CFM_CCM_INTERVAL_10_SEC => Self::Sec10,
            BR_CFM_CCM_INTERVAL_1_MIN => Self::Min1,
            BR_CFM_CCM_INTERVAL_10_MIN => Self::Min10,
            _ => Self::Other(d),
        }
    }
}

impl From<BridgeCfmCcmInterval> for u32 {
    fn from(d: BridgeCfmCcmInterval) -> Self {
        match d {
            BridgeCfmCcmInterval::None => BR_CFM_CCM_INTERVAL_NONE,
            BridgeCfmCcmInterval::Ms3_3 => BR_CFM_CCM_INTERVAL_3_3_MS,
            BridgeCfmCcmInterval::Ms10 => BR_CFM_CCM_INTERVAL_10_MS,
            BridgeCfmCcmInterval::Ms100 => BR_CFM_CCM_INTERVAL_100_MS,
            BridgeCfmCcmInterval::Sec1 => BR_CFM_CCM_INTERVAL_1_SEC,
            BridgeCfmCcmInterval::Sec10 => BR_CFM_CCM_INTERVAL_10_SEC,
            BridgeCfmCcmInterval::Min1 => BR_CFM_CCM_INTERVAL_1_MIN,
            BridgeCfmCcmInterval::Min10 => BR_CFM_CCM_INTERVAL_10_MIN,
            BridgeCfmCcmInterval::Other(v) => v,
        }
    }
}

impl From<&BridgeCfmCcmInterval> for u32 {
    fn from(d: &BridgeCfmCcmInterval) -> Self {
        (*d).into()
    }
}

impl std::fmt::Display for BridgeCfmCcmInterval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Ms3_3 => f.write_str("3.3ms"),
            Self::Ms10 => f.write_str("10ms"),
            Self::Ms100 => f.write_str("100ms"),
            Self::Sec1 => f.write_str("1s"),
            Self::Sec10 => f.write_str("10s"),
            Self::Min1 => f.write_str("1min"),
            Self::Min10 => f.write_str("10min"),
            Self::Other(d) => write!(f, "{d}"),
        }
    }
}

use super::bridge::{append_nla_bytes, append_nla_u32, append_nla_u8};

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct BridgeCfmMepCreate {
    pub instance: u32,
    pub domain: BridgeCfmDomain,
    pub direction: BridgeCfmMepDirection,
    pub ifindex: u32,
}

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct BridgeCfmMepDelete {
    pub instance: u32,
}

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct BridgeCfmMepConfig {
    pub instance: u32,
    pub unicast_mac: [u8; 6],
    pub mdlevel: u32,
    pub mepid: u32,
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct BridgeCfmCcConfig {
    pub instance: u32,
    pub enable: bool,
    pub exp_interval: BridgeCfmCcmInterval,
    pub exp_maid: [u8; 48],
}

impl Default for BridgeCfmCcConfig {
    fn default() -> Self {
        Self {
            instance: 0,
            enable: false,
            exp_interval: BridgeCfmCcmInterval::None,
            exp_maid: [0; 48],
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct BridgeCfmCcRdi {
    pub instance: u32,
    pub rdi: bool,
}

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct BridgeCfmCcCcmTx {
    pub instance: u32,
    pub dmac: [u8; 6],
    pub seq_no_update: bool,
    pub period: u32,
    pub if_tlv: bool,
    pub if_tlv_value: u8,
    pub port_tlv: bool,
    pub port_tlv_value: u8,
}

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct BridgeCfmCcPeerMep {
    pub instance: u32,
    pub mepid: u32,
}

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct BridgeCfmMepStatus {
    pub instance: u32,
    pub opcode_unexp_seen: bool,
    pub version_unexp_seen: bool,
    pub rx_level_low_seen: bool,
}

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct BridgeCfmCcPeerStatus {
    pub instance: u32,
    pub peer_mepid: u32,
    pub ccm_defect: bool,
    pub rdi: bool,
    pub port_tlv_value: u8,
    pub if_tlv_value: u8,
    pub seen: bool,
    pub tlv_seen: bool,
    pub seq_unexp_seen: bool,
}

/// Attributes of an `IFLA_BRIDGE_CFM` request (`RTM_SETLINK`/`RTM_DELLINK`).
///
/// When sending an `RTM_SETLINK` request to the bridge master itself, the
/// enclosing `IFLA_AF_SPEC` must also contain `IFLA_BRIDGE_FLAGS` with
/// `BridgeFlags::LowerDev` (`BRIDGE_FLAGS_SELF`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum BridgeCfmRequest {
    MepCreate(BridgeCfmMepCreate),
    MepDelete(BridgeCfmMepDelete),
    MepConfig(BridgeCfmMepConfig),
    CcConfig(BridgeCfmCcConfig),
    CcPeerMepAdd(BridgeCfmCcPeerMep),
    CcPeerMepRemove(BridgeCfmCcPeerMep),
    CcRdi(BridgeCfmCcRdi),
    CcCcmTx(BridgeCfmCcCcmTx),
    Other(DefaultNla),
}

impl Nla for BridgeCfmRequest {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::MepCreate(v) => v.emit_nested(out),
            Self::MepDelete(v) => v.emit_nested(out),
            Self::MepConfig(v) => v.emit_nested(out),
            Self::CcConfig(v) => v.emit_nested(out),
            Self::CcPeerMepAdd(v) | Self::CcPeerMepRemove(v) => {
                v.emit_nested(out)
            }
            Self::CcRdi(v) => v.emit_nested(out),
            Self::CcCcmTx(v) => v.emit_nested(out),
            Self::Other(nla) => {
                append_bytes(out, nla.value());
                Ok(())
            }
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::MepCreate(_) => IFLA_BRIDGE_CFM_MEP_CREATE | NLA_F_NESTED,
            Self::MepDelete(_) => IFLA_BRIDGE_CFM_MEP_DELETE | NLA_F_NESTED,
            Self::MepConfig(_) => IFLA_BRIDGE_CFM_MEP_CONFIG | NLA_F_NESTED,
            Self::CcConfig(_) => IFLA_BRIDGE_CFM_CC_CONFIG | NLA_F_NESTED,
            Self::CcPeerMepAdd(_) => {
                IFLA_BRIDGE_CFM_CC_PEER_MEP_ADD | NLA_F_NESTED
            }
            Self::CcPeerMepRemove(_) => {
                IFLA_BRIDGE_CFM_CC_PEER_MEP_REMOVE | NLA_F_NESTED
            }
            Self::CcRdi(_) => IFLA_BRIDGE_CFM_CC_RDI | NLA_F_NESTED,
            Self::CcCcmTx(_) => IFLA_BRIDGE_CFM_CC_CCM_TX | NLA_F_NESTED,
            Self::Other(nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for BridgeCfmRequest {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Ok(match buf.kind_bare() {
            IFLA_BRIDGE_CFM_MEP_CREATE => {
                Self::MepCreate(BridgeCfmMepCreate::parse(buf)?)
            }
            IFLA_BRIDGE_CFM_MEP_DELETE => {
                Self::MepDelete(BridgeCfmMepDelete::parse(buf)?)
            }
            IFLA_BRIDGE_CFM_MEP_CONFIG => {
                Self::MepConfig(BridgeCfmMepConfig::parse(buf)?)
            }
            IFLA_BRIDGE_CFM_CC_CONFIG => {
                Self::CcConfig(BridgeCfmCcConfig::parse(buf)?)
            }
            IFLA_BRIDGE_CFM_CC_PEER_MEP_ADD => {
                Self::CcPeerMepAdd(BridgeCfmCcPeerMep::parse(buf)?)
            }
            IFLA_BRIDGE_CFM_CC_PEER_MEP_REMOVE => {
                Self::CcPeerMepRemove(BridgeCfmCcPeerMep::parse(buf)?)
            }
            IFLA_BRIDGE_CFM_CC_RDI => Self::CcRdi(BridgeCfmCcRdi::parse(buf)?),
            IFLA_BRIDGE_CFM_CC_CCM_TX => {
                Self::CcCcmTx(BridgeCfmCcCcmTx::parse(buf)?)
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Attributes of an `IFLA_BRIDGE_CFM` info reply (`RTM_NEWLINK` dump).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum BridgeCfmInfo {
    MepCreate(BridgeCfmMepCreate),
    MepConfig(BridgeCfmMepConfig),
    CcConfig(BridgeCfmCcConfig),
    CcRdi(BridgeCfmCcRdi),
    CcCcmTx(BridgeCfmCcCcmTx),
    CcPeerMep(BridgeCfmCcPeerMep),
    MepStatus(BridgeCfmMepStatus),
    CcPeerStatus(BridgeCfmCcPeerStatus),
    Other(DefaultNla),
}

impl Nla for BridgeCfmInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::MepCreate(v) => v.emit_nested(out),
            Self::MepConfig(v) => v.emit_nested(out),
            Self::CcConfig(v) => v.emit_nested(out),
            Self::CcRdi(v) => v.emit_nested(out),
            Self::CcCcmTx(v) => v.emit_nested(out),
            Self::CcPeerMep(v) => v.emit_nested(out),
            Self::MepStatus(v) => v.emit_nested(out),
            Self::CcPeerStatus(v) => v.emit_nested(out),
            Self::Other(nla) => {
                append_bytes(out, nla.value());
                Ok(())
            }
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::MepCreate(_) => {
                IFLA_BRIDGE_CFM_MEP_CREATE_INFO | NLA_F_NESTED
            }
            Self::MepConfig(_) => {
                IFLA_BRIDGE_CFM_MEP_CONFIG_INFO | NLA_F_NESTED
            }
            Self::CcConfig(_) => IFLA_BRIDGE_CFM_CC_CONFIG_INFO | NLA_F_NESTED,
            Self::CcRdi(_) => IFLA_BRIDGE_CFM_CC_RDI_INFO | NLA_F_NESTED,
            Self::CcCcmTx(_) => IFLA_BRIDGE_CFM_CC_CCM_TX_INFO | NLA_F_NESTED,
            Self::CcPeerMep(_) => {
                IFLA_BRIDGE_CFM_CC_PEER_MEP_INFO | NLA_F_NESTED
            }
            Self::MepStatus(_) => {
                IFLA_BRIDGE_CFM_MEP_STATUS_INFO | NLA_F_NESTED
            }
            Self::CcPeerStatus(_) => {
                IFLA_BRIDGE_CFM_CC_PEER_STATUS_INFO | NLA_F_NESTED
            }
            Self::Other(nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for BridgeCfmInfo {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Ok(match buf.kind_bare() {
            IFLA_BRIDGE_CFM_MEP_CREATE_INFO => {
                Self::MepCreate(BridgeCfmMepCreate::parse(buf)?)
            }
            IFLA_BRIDGE_CFM_MEP_CONFIG_INFO => {
                Self::MepConfig(BridgeCfmMepConfig::parse(buf)?)
            }
            IFLA_BRIDGE_CFM_CC_CONFIG_INFO => {
                Self::CcConfig(BridgeCfmCcConfig::parse(buf)?)
            }
            IFLA_BRIDGE_CFM_CC_RDI_INFO => {
                Self::CcRdi(BridgeCfmCcRdi::parse(buf)?)
            }
            IFLA_BRIDGE_CFM_CC_CCM_TX_INFO => {
                Self::CcCcmTx(BridgeCfmCcCcmTx::parse(buf)?)
            }
            IFLA_BRIDGE_CFM_CC_PEER_MEP_INFO => {
                Self::CcPeerMep(BridgeCfmCcPeerMep::parse(buf)?)
            }
            IFLA_BRIDGE_CFM_MEP_STATUS_INFO => {
                Self::MepStatus(BridgeCfmMepStatus::parse(buf)?)
            }
            IFLA_BRIDGE_CFM_CC_PEER_STATUS_INFO => {
                Self::CcPeerStatus(BridgeCfmCcPeerStatus::parse(buf)?)
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

impl BridgeCfmMepCreate {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let (mut instance, mut domain, mut direction, mut ifindex) =
            (None, None, None, None);
        for nla in buf.nlas()? {
            match nla.kind_bare() {
                1 => instance = Some(parse_u32(nla.value())?),
                2 => domain = Some(parse_u32(nla.value())?.into()),
                3 => direction = Some(parse_u32(nla.value())?.into()),
                4 => ifindex = Some(parse_u32(nla.value())?),
                _ => {}
            }
        }
        Ok(Self {
            instance: instance
                .ok_or_else(|| DecodeError::from("missing instance"))?,
            domain: domain
                .ok_or_else(|| DecodeError::from("missing domain"))?,
            direction: direction
                .ok_or_else(|| DecodeError::from("missing direction"))?,
            ifindex: ifindex
                .ok_or_else(|| DecodeError::from("missing ifindex"))?,
        })
    }
}

impl Emitable for BridgeCfmMepCreate {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.instance);
        append_nla_u32(out, 2, self.domain.into());
        append_nla_u32(out, 3, self.direction.into());
        append_nla_u32(out, 4, self.ifindex);
        Ok(())
    }
}

impl BridgeCfmMepDelete {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let mut instance = None;
        for nla in buf.nlas()? {
            if nla.kind_bare() == 1 {
                instance = Some(parse_u32(nla.value())?);
            }
        }
        Ok(Self {
            instance: instance
                .ok_or_else(|| DecodeError::from("missing instance"))?,
        })
    }
}

impl Emitable for BridgeCfmMepDelete {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.instance);
        Ok(())
    }
}

impl BridgeCfmMepConfig {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let mut instance = None;
        let mut unicast_mac = None;
        let mut mdlevel = None;
        let mut mepid = None;
        for nla in buf.nlas()? {
            match nla.kind_bare() {
                1 => instance = Some(parse_u32(nla.value())?),
                2 => {
                    let value = nla.value();
                    if value.len() < 6 {
                        return Err(DecodeError::from("short unicast mac"));
                    }
                    let mut mac = [0u8; 6];
                    mac.copy_from_slice(&value[..6]);
                    unicast_mac = Some(mac);
                }
                3 => mdlevel = Some(parse_u32(nla.value())?),
                4 => mepid = Some(parse_u32(nla.value())?),
                _ => {}
            }
        }
        Ok(Self {
            instance: instance
                .ok_or_else(|| DecodeError::from("missing instance"))?,
            unicast_mac: unicast_mac
                .ok_or_else(|| DecodeError::from("missing unicast mac"))?,
            mdlevel: mdlevel
                .ok_or_else(|| DecodeError::from("missing mdlevel"))?,
            mepid: mepid.ok_or_else(|| DecodeError::from("missing mepid"))?,
        })
    }
}

impl Emitable for BridgeCfmMepConfig {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.instance);
        append_nla_bytes(out, 2, &self.unicast_mac);
        append_nla_u32(out, 3, self.mdlevel);
        append_nla_u32(out, 4, self.mepid);
        Ok(())
    }
}

impl BridgeCfmCcConfig {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let mut instance = None;
        let mut enable = None;
        let mut exp_interval = None;
        let mut exp_maid = None;
        for nla in buf.nlas()? {
            match nla.kind_bare() {
                1 => instance = Some(parse_u32(nla.value())?),
                2 => enable = Some(parse_u32(nla.value())? != 0),
                3 => exp_interval = Some(parse_u32(nla.value())?.into()),
                4 => {
                    let value = nla.value();
                    if value.len() < 48 {
                        return Err(DecodeError::from("short exp maid"));
                    }
                    let mut maid = [0u8; 48];
                    maid.copy_from_slice(&value[..48]);
                    exp_maid = Some(maid);
                }
                _ => {}
            }
        }
        Ok(Self {
            instance: instance
                .ok_or_else(|| DecodeError::from("missing instance"))?,
            enable: enable
                .ok_or_else(|| DecodeError::from("missing enable"))?,
            exp_interval: exp_interval
                .ok_or_else(|| DecodeError::from("missing exp interval"))?,
            exp_maid: exp_maid
                .ok_or_else(|| DecodeError::from("missing exp maid"))?,
        })
    }
}

impl Emitable for BridgeCfmCcConfig {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.instance);
        append_nla_u32(out, 2, u32::from(self.enable));
        append_nla_u32(out, 3, self.exp_interval.into());
        append_nla_bytes(out, 4, &self.exp_maid);
        Ok(())
    }
}

impl BridgeCfmCcRdi {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let mut instance = None;
        let mut rdi = None;
        for nla in buf.nlas()? {
            match nla.kind_bare() {
                1 => instance = Some(parse_u32(nla.value())?),
                2 => rdi = Some(parse_u32(nla.value())? != 0),
                _ => {}
            }
        }
        Ok(Self {
            instance: instance
                .ok_or_else(|| DecodeError::from("missing instance"))?,
            rdi: rdi.ok_or_else(|| DecodeError::from("missing rdi"))?,
        })
    }
}

impl Emitable for BridgeCfmCcRdi {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.instance);
        append_nla_u32(out, 2, u32::from(self.rdi));
        Ok(())
    }
}

impl BridgeCfmCcCcmTx {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let mut instance = None;
        let mut dmac = None;
        let mut seq_no_update = None;
        let mut period = None;
        let mut if_tlv = None;
        let mut if_tlv_value = None;
        let mut port_tlv = None;
        let mut port_tlv_value = None;
        for nla in buf.nlas()? {
            match nla.kind_bare() {
                1 => instance = Some(parse_u32(nla.value())?),
                2 => {
                    let value = nla.value();
                    if value.len() < 6 {
                        return Err(DecodeError::from("short dmac"));
                    }
                    let mut mac = [0u8; 6];
                    mac.copy_from_slice(&value[..6]);
                    dmac = Some(mac);
                }
                3 => seq_no_update = Some(parse_u32(nla.value())? != 0),
                4 => period = Some(parse_u32(nla.value())?),
                5 => if_tlv = Some(parse_u32(nla.value())? != 0),
                6 => if_tlv_value = Some(parse_u8(nla.value())?),
                7 => port_tlv = Some(parse_u32(nla.value())? != 0),
                8 => port_tlv_value = Some(parse_u8(nla.value())?),
                _ => {}
            }
        }
        Ok(Self {
            instance: instance
                .ok_or_else(|| DecodeError::from("missing instance"))?,
            dmac: dmac.ok_or_else(|| DecodeError::from("missing dmac"))?,
            seq_no_update: seq_no_update
                .ok_or_else(|| DecodeError::from("missing seq no update"))?,
            period: period
                .ok_or_else(|| DecodeError::from("missing period"))?,
            if_tlv: if_tlv
                .ok_or_else(|| DecodeError::from("missing if tlv"))?,
            if_tlv_value: if_tlv_value
                .ok_or_else(|| DecodeError::from("missing if tlv value"))?,
            port_tlv: port_tlv
                .ok_or_else(|| DecodeError::from("missing port tlv"))?,
            port_tlv_value: port_tlv_value
                .ok_or_else(|| DecodeError::from("missing port tlv value"))?,
        })
    }
}

impl Emitable for BridgeCfmCcCcmTx {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.instance);
        append_nla_bytes(out, 2, &self.dmac);
        append_nla_u32(out, 3, u32::from(self.seq_no_update));
        append_nla_u32(out, 4, self.period);
        append_nla_u32(out, 5, u32::from(self.if_tlv));
        append_nla_u8(out, 6, self.if_tlv_value);
        append_nla_u32(out, 7, u32::from(self.port_tlv));
        append_nla_u8(out, 8, self.port_tlv_value);
        Ok(())
    }
}

impl BridgeCfmCcPeerMep {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let mut instance = None;
        let mut mepid = None;
        for nla in buf.nlas()? {
            match nla.kind_bare() {
                1 => instance = Some(parse_u32(nla.value())?),
                2 => mepid = Some(parse_u32(nla.value())?),
                _ => {}
            }
        }
        Ok(Self {
            instance: instance
                .ok_or_else(|| DecodeError::from("missing instance"))?,
            mepid: mepid.ok_or_else(|| DecodeError::from("missing mepid"))?,
        })
    }
}

impl Emitable for BridgeCfmCcPeerMep {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.instance);
        append_nla_u32(out, 2, self.mepid);
        Ok(())
    }
}

impl BridgeCfmMepStatus {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let (mut instance, mut opcode, mut version, mut rx_level) =
            (None, None, None, None);
        for nla in buf.nlas()? {
            match nla.kind_bare() {
                1 => instance = Some(parse_u32(nla.value())?),
                2 => opcode = Some(parse_u32(nla.value())? != 0),
                3 => version = Some(parse_u32(nla.value())? != 0),
                4 => rx_level = Some(parse_u32(nla.value())? != 0),
                _ => {}
            }
        }
        Ok(Self {
            instance: instance
                .ok_or_else(|| DecodeError::from("missing instance"))?,
            opcode_unexp_seen: opcode
                .ok_or_else(|| DecodeError::from("missing opcode"))?,
            version_unexp_seen: version
                .ok_or_else(|| DecodeError::from("missing version"))?,
            rx_level_low_seen: rx_level
                .ok_or_else(|| DecodeError::from("missing rx level"))?,
        })
    }
}

impl Emitable for BridgeCfmMepStatus {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.instance);
        append_nla_u32(out, 2, u32::from(self.opcode_unexp_seen));
        append_nla_u32(out, 3, u32::from(self.version_unexp_seen));
        append_nla_u32(out, 4, u32::from(self.rx_level_low_seen));
        Ok(())
    }
}

impl BridgeCfmCcPeerStatus {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let mut instance = None;
        let mut peer_mepid = None;
        let mut ccm_defect = None;
        let mut rdi = None;
        let mut port_tlv_value = None;
        let mut if_tlv_value = None;
        let mut seen = None;
        let mut tlv_seen = None;
        let mut seq_unexp_seen = None;
        for nla in buf.nlas()? {
            match nla.kind_bare() {
                1 => instance = Some(parse_u32(nla.value())?),
                2 => peer_mepid = Some(parse_u32(nla.value())?),
                3 => ccm_defect = Some(parse_u32(nla.value())? != 0),
                4 => rdi = Some(parse_u32(nla.value())? != 0),
                5 => port_tlv_value = Some(parse_u8(nla.value())?),
                6 => if_tlv_value = Some(parse_u8(nla.value())?),
                7 => seen = Some(parse_u32(nla.value())? != 0),
                8 => tlv_seen = Some(parse_u32(nla.value())? != 0),
                9 => seq_unexp_seen = Some(parse_u32(nla.value())? != 0),
                _ => {}
            }
        }
        Ok(Self {
            instance: instance
                .ok_or_else(|| DecodeError::from("missing instance"))?,
            peer_mepid: peer_mepid
                .ok_or_else(|| DecodeError::from("missing peer mepid"))?,
            ccm_defect: ccm_defect
                .ok_or_else(|| DecodeError::from("missing ccm defect"))?,
            rdi: rdi.ok_or_else(|| DecodeError::from("missing rdi"))?,
            port_tlv_value: port_tlv_value
                .ok_or_else(|| DecodeError::from("missing port tlv value"))?,
            if_tlv_value: if_tlv_value
                .ok_or_else(|| DecodeError::from("missing if tlv value"))?,
            seen: seen.ok_or_else(|| DecodeError::from("missing seen"))?,
            tlv_seen: tlv_seen
                .ok_or_else(|| DecodeError::from("missing tlv seen"))?,
            seq_unexp_seen: seq_unexp_seen
                .ok_or_else(|| DecodeError::from("missing seq unexp seen"))?,
        })
    }
}

impl Emitable for BridgeCfmCcPeerStatus {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.instance);
        append_nla_u32(out, 2, self.peer_mepid);
        append_nla_u32(out, 3, u32::from(self.ccm_defect));
        append_nla_u32(out, 4, u32::from(self.rdi));
        append_nla_u8(out, 5, self.port_tlv_value);
        append_nla_u8(out, 6, self.if_tlv_value);
        append_nla_u32(out, 7, u32::from(self.seen));
        append_nla_u32(out, 8, u32::from(self.tlv_seen));
        append_nla_u32(out, 9, u32::from(self.seq_unexp_seen));
        Ok(())
    }
}
