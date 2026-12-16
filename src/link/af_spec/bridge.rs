// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, append_u16, append_u32, append_u8, parse_u16, parse_u32,
    parse_u8, DecodeError, DefaultNla, EmitWriter, Emitable, EncodeError,
    ErrorContext, Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::{
    bridge_cfm::{BridgeCfmInfo, BridgeCfmRequest},
    bridge_mrp::BridgeMrp,
};
use crate::link::{bridge_vlan::BridgeVlanInfoFlags, BridgePortState};

const IFLA_BRIDGE_FLAGS: u16 = 0;
const IFLA_BRIDGE_MODE: u16 = 1;
const IFLA_BRIDGE_VLAN_INFO: u16 = 2;
const IFLA_BRIDGE_VLAN_TUNNEL_INFO: u16 = 3;
const IFLA_BRIDGE_MRP: u16 = 4;
const IFLA_BRIDGE_CFM: u16 = 5;
const IFLA_BRIDGE_MST: u16 = 6;
const IFLA_BRIDGE_MST_ENTRY: u16 = 1;
const IFLA_BRIDGE_MST_ENTRY_MSTI: u16 = 1;
const IFLA_BRIDGE_MST_ENTRY_STATE: u16 = 2;

#[derive(Clone, Eq, PartialEq, Debug)]
#[non_exhaustive]
pub enum AfSpecBridge {
    Flags(BridgeFlags),
    Mode(BridgeMode),
    VlanInfo(BridgeVlanInfo),
    VlanTunnelInfo(Vec<BridgeVlanTunnelInfo>),
    Mrp(Vec<BridgeMrp>),
    /// CFM request attributes (`IFLA_BRIDGE_CFM`, attrs 1..=8).
    CfmRequest(Vec<BridgeCfmRequest>),
    /// CFM info attributes (`IFLA_BRIDGE_CFM`, attrs 9..=16).
    CfmInfo(Vec<BridgeCfmInfo>),
    /// Lists with unsupported entries or fields are kept in [`Self::Other`].
    Mst(Vec<BridgeMstEntry>),
    Other(DefaultNla),
}

impl Nla for AfSpecBridge {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Flags(value) => append_u16(out, value.bits()),
            Self::Mode(value) => append_u16(out, u16::from(*value)),
            Self::VlanInfo(info) => info.emit_value(out)?,
            Self::VlanTunnelInfo(s) => (s).emit_nested(out)?,
            Self::Mrp(nlas) => (nlas).emit_nested(out)?,
            Self::CfmRequest(nlas) => (nlas).emit_nested(out)?,
            Self::CfmInfo(nlas) => (nlas).emit_nested(out)?,
            Self::Mst(entries) => (entries).emit_nested(out)?,
            Self::Other(nla) => append_bytes(out, nla.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Flags(_) => IFLA_BRIDGE_FLAGS,
            Self::Mode(_) => IFLA_BRIDGE_MODE,
            Self::VlanInfo(_) => IFLA_BRIDGE_VLAN_INFO,
            Self::VlanTunnelInfo(_) => IFLA_BRIDGE_VLAN_TUNNEL_INFO,
            Self::Mrp(_) => IFLA_BRIDGE_MRP | NLA_F_NESTED,
            Self::CfmRequest(_) | Self::CfmInfo(_) => {
                IFLA_BRIDGE_CFM | NLA_F_NESTED
            }
            Self::Mst(_) => IFLA_BRIDGE_MST | NLA_F_NESTED,
            Self::Other(nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for AfSpecBridge {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IFLA_BRIDGE_FLAGS => Self::Flags(BridgeFlags::from_bits_retain(
                parse_u16(payload)
                    .context("Invalid IFLA_BRIDGE_FLAGS value")?,
            )),
            IFLA_BRIDGE_MODE => Self::Mode(
                parse_u16(payload)
                    .context("Invalid IFLA_BRIDGE_MODE value")?
                    .into(),
            ),
            IFLA_BRIDGE_VLAN_INFO => Self::VlanInfo(
                BridgeVlanInfo::parse(payload)
                    .context("Invalid IFLA_BRIDGE_VLAN_INFO value")?,
            ),
            IFLA_BRIDGE_VLAN_TUNNEL_INFO => {
                let mut nlas = Vec::new();
                for nla in buf.nlas().with_context(|| {
                    format!(
                        "Invalid IFLA_BRIDGE_VLAN_TUNNEL_INFO for {payload:?}"
                    )
                })? {
                    let parsed = BridgeVlanTunnelInfo::parse(&nla)?;
                    nlas.push(parsed);
                }
                Self::VlanTunnelInfo(nlas)
            }
            IFLA_BRIDGE_MRP => {
                let mut nlas = Vec::new();
                for nla in buf.nlas().with_context(|| {
                    format!("invalid IFLA_BRIDGE_MRP {payload:?}")
                })? {
                    nlas.push(BridgeMrp::parse(&nla)?);
                }
                Self::Mrp(nlas)
            }
            IFLA_BRIDGE_CFM => {
                let children = buf
                    .nlas()
                    .with_context(|| {
                        format!("invalid IFLA_BRIDGE_CFM {payload:?}")
                    })?
                    .collect::<Vec<_>>();
                let has_request = children
                    .iter()
                    .any(|nla| (1..=8).contains(&nla.kind_bare()));
                let has_info = children
                    .iter()
                    .any(|nla| (9..=16).contains(&nla.kind_bare()));
                if has_request && has_info {
                    // Request and info attributes have separate outer kinds
                    // and cannot be represented by either direction type.
                    Self::Other(DefaultNla::parse(buf)?)
                } else if has_request {
                    let mut nlas = Vec::new();
                    for nla in children {
                        nlas.push(BridgeCfmRequest::parse(&nla)?);
                    }
                    Self::CfmRequest(nlas)
                } else {
                    let mut nlas = Vec::new();
                    for nla in children {
                        nlas.push(BridgeCfmInfo::parse(&nla)?);
                    }
                    Self::CfmInfo(nlas)
                }
            }
            IFLA_BRIDGE_MST => {
                let mut entries = Vec::new();
                for nla in buf.nlas().with_context(|| {
                    format!("invalid IFLA_BRIDGE_MST {payload:?}")
                })? {
                    let Some(entry) = BridgeMstEntry::parse_supported(&nla)?
                    else {
                        return Ok(Self::Other(DefaultNla::parse(buf)?));
                    };
                    entries.push(entry);
                }
                Self::Mst(entries)
            }
            kind => Self::Other(
                DefaultNla::parse(buf)
                    .with_context(|| format!("Unknown NLA type {kind}"))?,
            ),
        })
    }
}

/// A single MSTI entry (`IFLA_BRIDGE_MST_ENTRY`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub struct BridgeMstEntry {
    pub msti: u16,
    pub state: BridgePortState,
}

impl BridgeMstEntry {
    pub const fn new(msti: u16, state: BridgePortState) -> Self {
        Self { msti, state }
    }

    // Return None when the enclosing list must be kept raw to avoid
    // discarding an unknown child or a repeated field.
    fn parse_supported(
        buf: &NlaBuffer<'_>,
    ) -> Result<Option<Self>, DecodeError> {
        if buf.kind_bare() != IFLA_BRIDGE_MST_ENTRY {
            return Ok(None);
        }
        let mut msti = None;
        let mut state = None;
        for nla in buf.nlas().context("invalid IFLA_BRIDGE_MST_ENTRY")? {
            match nla.kind_bare() {
                IFLA_BRIDGE_MST_ENTRY_MSTI if msti.is_none() => {
                    let value = parse_u16(nla.value())
                        .context("invalid IFLA_BRIDGE_MST_ENTRY_MSTI")?;
                    msti = Some(value);
                }
                IFLA_BRIDGE_MST_ENTRY_STATE if state.is_none() => {
                    let value = parse_u8(nla.value())
                        .context("invalid IFLA_BRIDGE_MST_ENTRY_STATE")?;
                    state = Some(value.into());
                }
                _ => return Ok(None),
            }
        }
        Ok(Some(Self {
            msti: msti.ok_or_else(|| {
                DecodeError::from("missing IFLA_BRIDGE_MST_ENTRY_MSTI")
            })?,
            state: state.ok_or_else(|| {
                DecodeError::from("missing IFLA_BRIDGE_MST_ENTRY_STATE")
            })?,
        }))
    }
}

impl Nla for BridgeMstEntry {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u16(out, 6);
        append_u16(out, IFLA_BRIDGE_MST_ENTRY_MSTI);
        append_u16(out, self.msti);
        append_u16(out, 0);
        append_u16(out, 5);
        append_u16(out, IFLA_BRIDGE_MST_ENTRY_STATE);
        append_u8(out, self.state.into());
        out.extend_from_slice(&[0, 0, 0]);
        Ok(())
    }

    fn kind(&self) -> u16 {
        IFLA_BRIDGE_MST_ENTRY | NLA_F_NESTED
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for BridgeMstEntry {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Self::parse_supported(buf)?.ok_or_else(|| {
            DecodeError::from("unsupported IFLA_BRIDGE_MST_ENTRY")
        })
    }
}

pub(super) fn append_nla_u16(out: &mut EmitWriter<'_>, kind: u16, value: u16) {
    append_u16(out, 6);
    append_u16(out, kind);
    append_u16(out, value);
    out.extend_from_slice(&[0, 0]);
}

pub(super) fn append_nla_u32(out: &mut EmitWriter<'_>, kind: u16, value: u32) {
    append_u16(out, 8);
    append_u16(out, kind);
    append_u32(out, value);
}

pub(super) fn append_nla_u8(out: &mut EmitWriter<'_>, kind: u16, value: u8) {
    append_u16(out, 5);
    append_u16(out, kind);
    append_u8(out, value);
    out.extend_from_slice(&[0, 0, 0]);
}

pub(super) fn append_nla_bytes(
    out: &mut EmitWriter<'_>,
    kind: u16,
    value: &[u8],
) {
    let len = 4 + value.len();
    append_u16(out, len as u16);
    append_u16(out, kind);
    out.extend_from_slice(value);
    out.extend_from_slice(&vec![0; (4 - len % 4) % 4]);
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub struct BridgeVlanInfo {
    pub flags: BridgeVlanInfoFlags,
    pub vid: u16,
}

impl BridgeVlanInfo {
    pub const fn new(flags: BridgeVlanInfoFlags, vid: u16) -> Self {
        Self { flags, vid }
    }
}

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
pub(crate) struct BridgeVlanInfoBuffer {
    flags: u16,
    vid: u16,
}

impl BridgeVlanInfo {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let buf =
            BridgeVlanInfoBuffer::ref_from_bytes(payload).map_err(|_| {
                DecodeError::from(format!(
                    "Invalid IFLA_BRIDGE_VLAN_INFO value, expecting [u8;4], \
                     but got {payload:?}"
                ))
            })?;
        Ok(Self {
            flags: BridgeVlanInfoFlags::from_bits_retain(buf.flags),
            vid: buf.vid,
        })
    }
}

impl From<&BridgeVlanInfo> for BridgeVlanInfoBuffer {
    fn from(info: &BridgeVlanInfo) -> Self {
        Self {
            flags: info.flags.bits(),
            vid: info.vid,
        }
    }
}

impl Emitable for BridgeVlanInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_bytes(out, BridgeVlanInfoBuffer::from(self).as_bytes());
        Ok(())
    }
}

const BRIDGE_FLAGS_MASTER: u16 = 1;
const BRIDGE_FLAGS_SELF: u16 = 2;

bitflags! {
    /// `IFLA_BRIDGE_FLAGS` flags.
    #[derive(Clone, Copy, Eq, PartialEq, Debug, Hash)]
    #[non_exhaustive]
    pub struct BridgeFlags: u16 {
        /// Bridge command to/from controller (`BRIDGE_FLAGS_MASTER`)
        const Controller = BRIDGE_FLAGS_MASTER;
        /// Bridge command to/from lowerdev (`BRIDGE_FLAGS_SELF`)
        const LowerDev = BRIDGE_FLAGS_SELF;
        const _ = !0;
    }
}

const BRIDGE_MODE_VEB: u16 = 0;
const BRIDGE_MODE_VEPA: u16 = 1;

#[derive(Clone, Copy, Eq, PartialEq, Debug)]
#[non_exhaustive]
pub enum BridgeMode {
    /// Default loopback mode
    Veb,
    /// 802.1Qbg defined VEPA mode
    Vepa,
    Other(u16),
}

impl From<u16> for BridgeMode {
    fn from(d: u16) -> Self {
        match d {
            BRIDGE_MODE_VEB => Self::Veb,
            BRIDGE_MODE_VEPA => Self::Vepa,
            _ => Self::Other(d),
        }
    }
}

impl From<BridgeMode> for u16 {
    fn from(v: BridgeMode) -> u16 {
        match v {
            BridgeMode::Veb => BRIDGE_MODE_VEB,
            BridgeMode::Vepa => BRIDGE_MODE_VEPA,
            BridgeMode::Other(d) => d,
        }
    }
}

impl std::fmt::Display for BridgeMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Veb => f.write_str("veb"),
            Self::Vepa => f.write_str("vepa"),
            Self::Other(d) => write!(f, "{d}"),
        }
    }
}

impl std::str::FromStr for BridgeMode {
    type Err = DecodeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "veb" => Ok(Self::Veb),
            "vepa" => Ok(Self::Vepa),
            _ => s.parse::<u16>().map(Self::from).map_err(|_| {
                DecodeError::from(format!("unknown bridge mode: {s}"))
            }),
        }
    }
}

const IFLA_BRIDGE_VLAN_TUNNEL_ID: u16 = 1;
const IFLA_BRIDGE_VLAN_TUNNEL_VID: u16 = 2;
const IFLA_BRIDGE_VLAN_TUNNEL_FLAGS: u16 = 3;

#[derive(Clone, Eq, PartialEq, Debug)]
#[non_exhaustive]
pub enum BridgeVlanTunnelInfo {
    Id(u32),
    Vid(u16),
    Flags(BridgeVlanInfoFlags),
    Other(DefaultNla),
}

impl Nla for BridgeVlanTunnelInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Id(v) => append_u32(out, *v),
            Self::Vid(v) => append_u16(out, *v),
            Self::Flags(value) => append_u16(out, value.bits()),
            Self::Other(nla) => append_bytes(out, nla.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Id(_) => IFLA_BRIDGE_VLAN_TUNNEL_ID,
            Self::Vid(_) => IFLA_BRIDGE_VLAN_TUNNEL_VID,
            Self::Flags(_) => IFLA_BRIDGE_VLAN_TUNNEL_FLAGS,
            Self::Other(nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for BridgeVlanTunnelInfo {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IFLA_BRIDGE_VLAN_TUNNEL_ID => {
                Self::Id(parse_u32(payload).with_context(|| {
                    format!("Invalid IFLA_BRIDGE_VLAN_TUNNEL_ID {payload:?}")
                })?)
            }
            IFLA_BRIDGE_VLAN_TUNNEL_VID => {
                Self::Vid(parse_u16(payload).with_context(|| {
                    format!("Invalid IFLA_BRIDGE_VLAN_TUNNEL_VID {payload:?}")
                })?)
            }
            IFLA_BRIDGE_VLAN_TUNNEL_FLAGS => {
                Self::Flags(BridgeVlanInfoFlags::from_bits_retain(
                    parse_u16(payload).with_context(|| {
                        format!(
                            "Invalid IFLA_BRIDGE_VLAN_TUNNEL_FLAGS {payload:?}"
                        )
                    })?,
                ))
            }
            _ => {
                Self::Other(DefaultNla::parse(buf).context("Unknown NLA type")?)
            }
        })
    }
}
