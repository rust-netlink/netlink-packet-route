// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, parse_u16, parse_u32, DecodeError, DefaultNla, EmitWriter,
    Emitable, EncodeError, Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

use super::bridge::{append_nla_u16, append_nla_u32};

const IFLA_BRIDGE_MRP_INSTANCE: u16 = 1;
const IFLA_BRIDGE_MRP_PORT_STATE: u16 = 2;
const IFLA_BRIDGE_MRP_PORT_ROLE: u16 = 3;
const IFLA_BRIDGE_MRP_RING_STATE: u16 = 4;
const IFLA_BRIDGE_MRP_RING_ROLE: u16 = 5;
const IFLA_BRIDGE_MRP_START_TEST: u16 = 6;
const IFLA_BRIDGE_MRP_INFO: u16 = 7;
const IFLA_BRIDGE_MRP_IN_ROLE: u16 = 8;
const IFLA_BRIDGE_MRP_IN_STATE: u16 = 9;
const IFLA_BRIDGE_MRP_START_IN_TEST: u16 = 10;

const MRP_DEFAULT_PRIO: u16 = 0x8000;

const BR_MRP_RING_ROLE_DISABLED: u32 = 0;
const BR_MRP_RING_ROLE_MRC: u32 = 1;
const BR_MRP_RING_ROLE_MRM: u32 = 2;
const BR_MRP_RING_ROLE_MRA: u32 = 3;

/// `enum br_mrp_ring_role_type`.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum BridgeMrpRingRoleType {
    #[default]
    Disabled,
    Mrc,
    Mrm,
    Mra,
    Other(u32),
}

impl From<u32> for BridgeMrpRingRoleType {
    fn from(d: u32) -> Self {
        match d {
            BR_MRP_RING_ROLE_DISABLED => Self::Disabled,
            BR_MRP_RING_ROLE_MRC => Self::Mrc,
            BR_MRP_RING_ROLE_MRM => Self::Mrm,
            BR_MRP_RING_ROLE_MRA => Self::Mra,
            _ => Self::Other(d),
        }
    }
}

impl From<BridgeMrpRingRoleType> for u32 {
    fn from(d: BridgeMrpRingRoleType) -> Self {
        match d {
            BridgeMrpRingRoleType::Disabled => BR_MRP_RING_ROLE_DISABLED,
            BridgeMrpRingRoleType::Mrc => BR_MRP_RING_ROLE_MRC,
            BridgeMrpRingRoleType::Mrm => BR_MRP_RING_ROLE_MRM,
            BridgeMrpRingRoleType::Mra => BR_MRP_RING_ROLE_MRA,
            BridgeMrpRingRoleType::Other(v) => v,
        }
    }
}

impl From<&BridgeMrpRingRoleType> for u32 {
    fn from(d: &BridgeMrpRingRoleType) -> Self {
        (*d).into()
    }
}

impl std::fmt::Display for BridgeMrpRingRoleType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => f.write_str("disabled"),
            Self::Mrc => f.write_str("mrc"),
            Self::Mrm => f.write_str("mrm"),
            Self::Mra => f.write_str("mra"),
            Self::Other(d) => write!(f, "{d}"),
        }
    }
}

const BR_MRP_IN_ROLE_DISABLED: u32 = 0;
const BR_MRP_IN_ROLE_MIC: u32 = 1;
const BR_MRP_IN_ROLE_MIM: u32 = 2;

/// `enum br_mrp_in_role_type`.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum BridgeMrpInRoleType {
    #[default]
    Disabled,
    Mic,
    Mim,
    Other(u32),
}

impl From<u32> for BridgeMrpInRoleType {
    fn from(d: u32) -> Self {
        match d {
            BR_MRP_IN_ROLE_DISABLED => Self::Disabled,
            BR_MRP_IN_ROLE_MIC => Self::Mic,
            BR_MRP_IN_ROLE_MIM => Self::Mim,
            _ => Self::Other(d),
        }
    }
}

impl From<BridgeMrpInRoleType> for u32 {
    fn from(d: BridgeMrpInRoleType) -> Self {
        match d {
            BridgeMrpInRoleType::Disabled => BR_MRP_IN_ROLE_DISABLED,
            BridgeMrpInRoleType::Mic => BR_MRP_IN_ROLE_MIC,
            BridgeMrpInRoleType::Mim => BR_MRP_IN_ROLE_MIM,
            BridgeMrpInRoleType::Other(v) => v,
        }
    }
}

impl From<&BridgeMrpInRoleType> for u32 {
    fn from(d: &BridgeMrpInRoleType) -> Self {
        (*d).into()
    }
}

impl std::fmt::Display for BridgeMrpInRoleType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => f.write_str("disabled"),
            Self::Mic => f.write_str("mic"),
            Self::Mim => f.write_str("mim"),
            Self::Other(d) => write!(f, "{d}"),
        }
    }
}

const BR_MRP_RING_STATE_OPEN: u32 = 0;
const BR_MRP_RING_STATE_CLOSED: u32 = 1;

/// `enum br_mrp_ring_state_type`.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum BridgeMrpRingStateType {
    #[default]
    Open,
    Closed,
    Other(u32),
}

impl From<u32> for BridgeMrpRingStateType {
    fn from(d: u32) -> Self {
        match d {
            BR_MRP_RING_STATE_OPEN => Self::Open,
            BR_MRP_RING_STATE_CLOSED => Self::Closed,
            _ => Self::Other(d),
        }
    }
}

impl From<BridgeMrpRingStateType> for u32 {
    fn from(d: BridgeMrpRingStateType) -> Self {
        match d {
            BridgeMrpRingStateType::Open => BR_MRP_RING_STATE_OPEN,
            BridgeMrpRingStateType::Closed => BR_MRP_RING_STATE_CLOSED,
            BridgeMrpRingStateType::Other(v) => v,
        }
    }
}

impl From<&BridgeMrpRingStateType> for u32 {
    fn from(d: &BridgeMrpRingStateType) -> Self {
        (*d).into()
    }
}

impl std::fmt::Display for BridgeMrpRingStateType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Open => f.write_str("open"),
            Self::Closed => f.write_str("closed"),
            Self::Other(d) => write!(f, "{d}"),
        }
    }
}

const BR_MRP_IN_STATE_OPEN: u32 = 0;
const BR_MRP_IN_STATE_CLOSED: u32 = 1;

/// `enum br_mrp_in_state_type`.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum BridgeMrpInStateType {
    #[default]
    Open,
    Closed,
    Other(u32),
}

impl From<u32> for BridgeMrpInStateType {
    fn from(d: u32) -> Self {
        match d {
            BR_MRP_IN_STATE_OPEN => Self::Open,
            BR_MRP_IN_STATE_CLOSED => Self::Closed,
            _ => Self::Other(d),
        }
    }
}

impl From<BridgeMrpInStateType> for u32 {
    fn from(d: BridgeMrpInStateType) -> Self {
        match d {
            BridgeMrpInStateType::Open => BR_MRP_IN_STATE_OPEN,
            BridgeMrpInStateType::Closed => BR_MRP_IN_STATE_CLOSED,
            BridgeMrpInStateType::Other(v) => v,
        }
    }
}

impl From<&BridgeMrpInStateType> for u32 {
    fn from(d: &BridgeMrpInStateType) -> Self {
        (*d).into()
    }
}

impl std::fmt::Display for BridgeMrpInStateType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Open => f.write_str("open"),
            Self::Closed => f.write_str("closed"),
            Self::Other(d) => write!(f, "{d}"),
        }
    }
}

const BR_MRP_PORT_STATE_DISABLED: u32 = 0;
const BR_MRP_PORT_STATE_BLOCKED: u32 = 1;
const BR_MRP_PORT_STATE_FORWARDING: u32 = 2;
const BR_MRP_PORT_STATE_NOT_CONNECTED: u32 = 3;

/// `enum br_mrp_port_state_type`.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum BridgeMrpPortStateType {
    #[default]
    Disabled,
    Blocked,
    Forwarding,
    NotConnected,
    Other(u32),
}

impl From<u32> for BridgeMrpPortStateType {
    fn from(d: u32) -> Self {
        match d {
            BR_MRP_PORT_STATE_DISABLED => Self::Disabled,
            BR_MRP_PORT_STATE_BLOCKED => Self::Blocked,
            BR_MRP_PORT_STATE_FORWARDING => Self::Forwarding,
            BR_MRP_PORT_STATE_NOT_CONNECTED => Self::NotConnected,
            _ => Self::Other(d),
        }
    }
}

impl From<BridgeMrpPortStateType> for u32 {
    fn from(d: BridgeMrpPortStateType) -> Self {
        match d {
            BridgeMrpPortStateType::Disabled => BR_MRP_PORT_STATE_DISABLED,
            BridgeMrpPortStateType::Blocked => BR_MRP_PORT_STATE_BLOCKED,
            BridgeMrpPortStateType::Forwarding => BR_MRP_PORT_STATE_FORWARDING,
            BridgeMrpPortStateType::NotConnected => {
                BR_MRP_PORT_STATE_NOT_CONNECTED
            }
            BridgeMrpPortStateType::Other(v) => v,
        }
    }
}

impl From<&BridgeMrpPortStateType> for u32 {
    fn from(d: &BridgeMrpPortStateType) -> Self {
        (*d).into()
    }
}

impl std::fmt::Display for BridgeMrpPortStateType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => f.write_str("disabled"),
            Self::Blocked => f.write_str("blocked"),
            Self::Forwarding => f.write_str("forwarding"),
            Self::NotConnected => f.write_str("not_connected"),
            Self::Other(d) => write!(f, "{d}"),
        }
    }
}

const BR_MRP_PORT_ROLE_PRIMARY: u32 = 0;
const BR_MRP_PORT_ROLE_SECONDARY: u32 = 1;
const BR_MRP_PORT_ROLE_INTER: u32 = 2;

/// `enum br_mrp_port_role_type`.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum BridgeMrpPortRoleType {
    #[default]
    Primary,
    Secondary,
    Inter,
    Other(u32),
}

impl From<u32> for BridgeMrpPortRoleType {
    fn from(d: u32) -> Self {
        match d {
            BR_MRP_PORT_ROLE_PRIMARY => Self::Primary,
            BR_MRP_PORT_ROLE_SECONDARY => Self::Secondary,
            BR_MRP_PORT_ROLE_INTER => Self::Inter,
            _ => Self::Other(d),
        }
    }
}

impl From<BridgeMrpPortRoleType> for u32 {
    fn from(d: BridgeMrpPortRoleType) -> Self {
        match d {
            BridgeMrpPortRoleType::Primary => BR_MRP_PORT_ROLE_PRIMARY,
            BridgeMrpPortRoleType::Secondary => BR_MRP_PORT_ROLE_SECONDARY,
            BridgeMrpPortRoleType::Inter => BR_MRP_PORT_ROLE_INTER,
            BridgeMrpPortRoleType::Other(v) => v,
        }
    }
}

impl From<&BridgeMrpPortRoleType> for u32 {
    fn from(d: &BridgeMrpPortRoleType) -> Self {
        (*d).into()
    }
}

impl std::fmt::Display for BridgeMrpPortRoleType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Primary => f.write_str("primary"),
            Self::Secondary => f.write_str("secondary"),
            Self::Inter => f.write_str("inter"),
            Self::Other(d) => write!(f, "{d}"),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct BridgeMrpInstance {
    pub ring_id: u32,
    pub p_ifindex: u32,
    pub s_ifindex: u32,
    /// Decoded as `0x8000` when omitted and always emitted.
    pub prio: u16,
}

impl Default for BridgeMrpInstance {
    fn default() -> Self {
        Self {
            ring_id: 0,
            p_ifindex: 0,
            s_ifindex: 0,
            prio: MRP_DEFAULT_PRIO,
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct BridgeMrpPortState {
    pub state: BridgeMrpPortStateType,
}

#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct BridgeMrpPortRole {
    pub role: BridgeMrpPortRoleType,
}

#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct BridgeMrpRingState {
    pub ring_id: u32,
    pub ring_state: BridgeMrpRingStateType,
}

#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct BridgeMrpRingRole {
    pub ring_id: u32,
    pub ring_role: BridgeMrpRingRoleType,
}

#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct BridgeMrpStartTest {
    pub ring_id: u32,
    pub interval: u32,
    pub max_miss: u32,
    pub period: u32,
    /// Decoded as `false` when omitted and always emitted.
    pub monitor: bool,
}

#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct BridgeMrpInfo {
    pub ring_id: u32,
    pub p_ifindex: Option<u32>,
    pub s_ifindex: Option<u32>,
    pub i_ifindex: Option<u32>,
    pub prio: u16,
    pub ring_state: BridgeMrpRingStateType,
    pub ring_role: BridgeMrpRingRoleType,
    pub test_interval: u32,
    pub test_max_miss: u32,
    pub test_monitor: bool,
    pub in_state: BridgeMrpInStateType,
    pub in_role: BridgeMrpInRoleType,
    pub in_test_interval: u32,
    pub in_test_max_miss: u32,
}

#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct BridgeMrpInRole {
    pub ring_id: u32,
    pub in_role: BridgeMrpInRoleType,
    pub i_ifindex: u32,
    pub in_id: u16,
}

#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct BridgeMrpInState {
    pub in_state: BridgeMrpInStateType,
    pub in_id: u32,
}

#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct BridgeMrpStartInTest {
    pub interval: u32,
    pub max_miss: u32,
    pub period: u32,
    pub in_id: u32,
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum BridgeMrp {
    Instance(BridgeMrpInstance),
    PortState(BridgeMrpPortState),
    PortRole(BridgeMrpPortRole),
    RingState(BridgeMrpRingState),
    RingRole(BridgeMrpRingRole),
    StartTest(BridgeMrpStartTest),
    Info(BridgeMrpInfo),
    InRole(BridgeMrpInRole),
    InState(BridgeMrpInState),
    StartInTest(BridgeMrpStartInTest),
    Other(DefaultNla),
}

impl Nla for BridgeMrp {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Instance(v) => v.emit_nested(out),
            Self::PortState(v) => v.emit_nested(out),
            Self::PortRole(v) => v.emit_nested(out),
            Self::RingState(v) => v.emit_nested(out),
            Self::RingRole(v) => v.emit_nested(out),
            Self::StartTest(v) => v.emit_nested(out),
            Self::Info(v) => v.emit_nested(out),
            Self::InRole(v) => v.emit_nested(out),
            Self::InState(v) => v.emit_nested(out),
            Self::StartInTest(v) => v.emit_nested(out),
            Self::Other(nla) => {
                append_bytes(out, nla.value());
                Ok(())
            }
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Instance(_) => IFLA_BRIDGE_MRP_INSTANCE | NLA_F_NESTED,
            Self::PortState(_) => IFLA_BRIDGE_MRP_PORT_STATE | NLA_F_NESTED,
            Self::PortRole(_) => IFLA_BRIDGE_MRP_PORT_ROLE | NLA_F_NESTED,
            Self::RingState(_) => IFLA_BRIDGE_MRP_RING_STATE | NLA_F_NESTED,
            Self::RingRole(_) => IFLA_BRIDGE_MRP_RING_ROLE | NLA_F_NESTED,
            Self::StartTest(_) => IFLA_BRIDGE_MRP_START_TEST | NLA_F_NESTED,
            // Only dumped by the kernel, which does not flag it as nested.
            Self::Info(_) => IFLA_BRIDGE_MRP_INFO,
            Self::InRole(_) => IFLA_BRIDGE_MRP_IN_ROLE | NLA_F_NESTED,
            Self::InState(_) => IFLA_BRIDGE_MRP_IN_STATE | NLA_F_NESTED,
            Self::StartInTest(_) => {
                IFLA_BRIDGE_MRP_START_IN_TEST | NLA_F_NESTED
            }
            Self::Other(nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for BridgeMrp {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Ok(match buf.kind_bare() {
            IFLA_BRIDGE_MRP_INSTANCE => {
                Self::Instance(BridgeMrpInstance::parse(buf)?)
            }
            IFLA_BRIDGE_MRP_PORT_STATE => {
                Self::PortState(BridgeMrpPortState::parse(buf)?)
            }
            IFLA_BRIDGE_MRP_PORT_ROLE => {
                Self::PortRole(BridgeMrpPortRole::parse(buf)?)
            }
            IFLA_BRIDGE_MRP_RING_STATE => {
                Self::RingState(BridgeMrpRingState::parse(buf)?)
            }
            IFLA_BRIDGE_MRP_RING_ROLE => {
                Self::RingRole(BridgeMrpRingRole::parse(buf)?)
            }
            IFLA_BRIDGE_MRP_START_TEST => {
                Self::StartTest(BridgeMrpStartTest::parse(buf)?)
            }
            IFLA_BRIDGE_MRP_INFO => Self::Info(BridgeMrpInfo::parse(buf)?),
            IFLA_BRIDGE_MRP_IN_ROLE => {
                Self::InRole(BridgeMrpInRole::parse(buf)?)
            }
            IFLA_BRIDGE_MRP_IN_STATE => {
                Self::InState(BridgeMrpInState::parse(buf)?)
            }
            IFLA_BRIDGE_MRP_START_IN_TEST => {
                Self::StartInTest(BridgeMrpStartInTest::parse(buf)?)
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

macro_rules! get_u32 {
    ($nla:expr, $kind:expr) => {
        if $nla.kind_bare() == $kind {
            Some(parse_u32($nla.value())?)
        } else {
            None
        }
    };
}

impl BridgeMrpInstance {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let (mut ring_id, mut p, mut s, mut prio) = (None, None, None, None);
        for nla in buf.nlas()? {
            if let Some(v) = get_u32!(nla, 1) {
                ring_id = Some(v);
            } else if let Some(v) = get_u32!(nla, 2) {
                p = Some(v);
            } else if let Some(v) = get_u32!(nla, 3) {
                s = Some(v);
            } else if nla.kind_bare() == 4 {
                prio = Some(parse_u16(nla.value())?);
            }
        }
        Ok(Self {
            ring_id: ring_id
                .ok_or_else(|| DecodeError::from("missing ring id"))?,
            p_ifindex: p
                .ok_or_else(|| DecodeError::from("missing p ifindex"))?,
            s_ifindex: s
                .ok_or_else(|| DecodeError::from("missing s ifindex"))?,
            prio: prio.unwrap_or(MRP_DEFAULT_PRIO),
        })
    }
}

impl Emitable for BridgeMrpInstance {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.ring_id);
        append_nla_u32(out, 2, self.p_ifindex);
        append_nla_u32(out, 3, self.s_ifindex);
        append_nla_u16(out, 4, self.prio);
        Ok(())
    }
}

impl BridgeMrpPortState {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let mut state = None;
        for nla in buf.nlas()? {
            if let Some(v) = get_u32!(nla, 1) {
                state = Some(v.into());
            }
        }
        Ok(Self {
            state: state.ok_or_else(|| DecodeError::from("missing state"))?,
        })
    }
}

impl Emitable for BridgeMrpPortState {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.state.into());
        Ok(())
    }
}

impl BridgeMrpPortRole {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let mut role = None;
        for nla in buf.nlas()? {
            if let Some(v) = get_u32!(nla, 1) {
                role = Some(v.into());
            }
        }
        Ok(Self {
            role: role.ok_or_else(|| DecodeError::from("missing role"))?,
        })
    }
}

impl Emitable for BridgeMrpPortRole {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.role.into());
        Ok(())
    }
}

impl BridgeMrpRingState {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let (mut ring_id, mut state) = (None, None);
        for nla in buf.nlas()? {
            if let Some(v) = get_u32!(nla, 1) {
                ring_id = Some(v);
            } else if let Some(v) = get_u32!(nla, 2) {
                state = Some(v.into());
            }
        }
        Ok(Self {
            ring_id: ring_id
                .ok_or_else(|| DecodeError::from("missing ring id"))?,
            ring_state: state
                .ok_or_else(|| DecodeError::from("missing ring state"))?,
        })
    }
}

impl Emitable for BridgeMrpRingState {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.ring_id);
        append_nla_u32(out, 2, self.ring_state.into());
        Ok(())
    }
}

impl BridgeMrpRingRole {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let (mut ring_id, mut role) = (None, None);
        for nla in buf.nlas()? {
            if let Some(v) = get_u32!(nla, 1) {
                ring_id = Some(v);
            } else if let Some(v) = get_u32!(nla, 2) {
                role = Some(v.into());
            }
        }
        Ok(Self {
            ring_id: ring_id
                .ok_or_else(|| DecodeError::from("missing ring id"))?,
            ring_role: role
                .ok_or_else(|| DecodeError::from("missing ring role"))?,
        })
    }
}

impl Emitable for BridgeMrpRingRole {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.ring_id);
        append_nla_u32(out, 2, self.ring_role.into());
        Ok(())
    }
}

impl BridgeMrpStartTest {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let mut v = [None; 5];
        for nla in buf.nlas()? {
            for (i, slot) in v.iter_mut().enumerate() {
                let kind = i as u16 + 1;
                if let Some(value) = get_u32!(nla, kind) {
                    *slot = Some(value);
                }
            }
        }
        Ok(Self {
            ring_id: v[0]
                .ok_or_else(|| DecodeError::from("missing ring id"))?,
            interval: v[1]
                .ok_or_else(|| DecodeError::from("missing interval"))?,
            max_miss: v[2]
                .ok_or_else(|| DecodeError::from("missing max miss"))?,
            period: v[3].ok_or_else(|| DecodeError::from("missing period"))?,
            monitor: v[4].unwrap_or(0) != 0,
        })
    }
}

impl Emitable for BridgeMrpStartTest {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.ring_id);
        append_nla_u32(out, 2, self.interval);
        append_nla_u32(out, 3, self.max_miss);
        append_nla_u32(out, 4, self.period);
        append_nla_u32(out, 5, u32::from(self.monitor));
        Ok(())
    }
}

impl BridgeMrpInfo {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let mut info = Self::default();
        for nla in buf.nlas()? {
            match nla.kind_bare() {
                1 => info.ring_id = parse_u32(nla.value())?,
                2 => info.p_ifindex = Some(parse_u32(nla.value())?),
                3 => info.s_ifindex = Some(parse_u32(nla.value())?),
                4 => info.prio = parse_u16(nla.value())?,
                5 => info.ring_state = parse_u32(nla.value())?.into(),
                6 => info.ring_role = parse_u32(nla.value())?.into(),
                7 => info.test_interval = parse_u32(nla.value())?,
                8 => info.test_max_miss = parse_u32(nla.value())?,
                9 => info.test_monitor = parse_u32(nla.value())? != 0,
                10 => info.i_ifindex = Some(parse_u32(nla.value())?),
                11 => info.in_state = parse_u32(nla.value())?.into(),
                12 => info.in_role = parse_u32(nla.value())?.into(),
                13 => info.in_test_interval = parse_u32(nla.value())?,
                14 => info.in_test_max_miss = parse_u32(nla.value())?,
                _ => {}
            }
        }
        Ok(info)
    }
}

impl Emitable for BridgeMrpInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.ring_id);
        if let Some(v) = self.p_ifindex {
            append_nla_u32(out, 2, v);
        }
        if let Some(v) = self.s_ifindex {
            append_nla_u32(out, 3, v);
        }
        if let Some(v) = self.i_ifindex {
            append_nla_u32(out, 10, v);
        }
        append_nla_u16(out, 4, self.prio);
        append_nla_u32(out, 5, self.ring_state.into());
        append_nla_u32(out, 6, self.ring_role.into());
        append_nla_u32(out, 7, self.test_interval);
        append_nla_u32(out, 8, self.test_max_miss);
        append_nla_u32(out, 9, u32::from(self.test_monitor));
        append_nla_u32(out, 11, self.in_state.into());
        append_nla_u32(out, 12, self.in_role.into());
        append_nla_u32(out, 13, self.in_test_interval);
        append_nla_u32(out, 14, self.in_test_max_miss);
        Ok(())
    }
}

impl BridgeMrpInRole {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let mut ring_id = None;
        let mut in_id = None;
        let mut in_role = None;
        let mut i_ifindex = None;
        for nla in buf.nlas()? {
            match nla.kind_bare() {
                1 => ring_id = Some(parse_u32(nla.value())?),
                2 => in_id = Some(parse_u16(nla.value())?),
                3 => in_role = Some(parse_u32(nla.value())?.into()),
                4 => i_ifindex = Some(parse_u32(nla.value())?),
                _ => {}
            }
        }
        Ok(Self {
            ring_id: ring_id
                .ok_or_else(|| DecodeError::from("missing ring id"))?,
            in_role: in_role
                .ok_or_else(|| DecodeError::from("missing in role"))?,
            i_ifindex: i_ifindex
                .ok_or_else(|| DecodeError::from("missing i ifindex"))?,
            in_id: in_id.ok_or_else(|| DecodeError::from("missing in id"))?,
        })
    }
}

impl Emitable for BridgeMrpInRole {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.ring_id);
        append_nla_u16(out, 2, self.in_id);
        append_nla_u32(out, 3, self.in_role.into());
        append_nla_u32(out, 4, self.i_ifindex);
        Ok(())
    }
}

impl BridgeMrpInState {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let mut in_state = None;
        let mut in_id = None;
        for nla in buf.nlas()? {
            match nla.kind_bare() {
                1 => in_id = Some(parse_u32(nla.value())?),
                2 => in_state = Some(parse_u32(nla.value())?.into()),
                _ => {}
            }
        }
        Ok(Self {
            in_state: in_state
                .ok_or_else(|| DecodeError::from("missing in state"))?,
            in_id: in_id.ok_or_else(|| DecodeError::from("missing in id"))?,
        })
    }
}

impl Emitable for BridgeMrpInState {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.in_id);
        append_nla_u32(out, 2, self.in_state.into());
        Ok(())
    }
}

impl BridgeMrpStartInTest {
    fn parse(buf: &NlaBuffer<'_>) -> Result<Self, DecodeError> {
        let mut interval = None;
        let mut max_miss = None;
        let mut period = None;
        let mut in_id = None;
        for nla in buf.nlas()? {
            match nla.kind_bare() {
                1 => in_id = Some(parse_u32(nla.value())?),
                2 => interval = Some(parse_u32(nla.value())?),
                3 => max_miss = Some(parse_u32(nla.value())?),
                4 => period = Some(parse_u32(nla.value())?),
                _ => {}
            }
        }
        Ok(Self {
            interval: interval
                .ok_or_else(|| DecodeError::from("missing interval"))?,
            max_miss: max_miss
                .ok_or_else(|| DecodeError::from("missing max miss"))?,
            period: period
                .ok_or_else(|| DecodeError::from("missing period"))?,
            in_id: in_id.ok_or_else(|| DecodeError::from("missing in id"))?,
        })
    }
}

impl Emitable for BridgeMrpStartInTest {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_nla_u32(out, 1, self.in_id);
        append_nla_u32(out, 2, self.interval);
        append_nla_u32(out, 3, self.max_miss);
        append_nla_u32(out, 4, self.period);
        Ok(())
    }
}
