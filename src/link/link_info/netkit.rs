// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, append_u16, append_u32, parse_u16, parse_u32, parse_u8,
    DecodeError, DefaultNla, EmitWriter, Emitable, EncodeError, ErrorContext,
    Nla, NlaBuffer, Parseable,
};

use super::super::LinkMessage;

const NETKIT_L2: u32 = 0;
const NETKIT_L3: u32 = 1;

const NETKIT_DEVICE_PAIR: u32 = 0;
const NETKIT_DEVICE_SINGLE: u32 = 1;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum NetkitMode {
    L2,
    L3,
    Other(u32),
}

impl From<NetkitMode> for u32 {
    fn from(mode: NetkitMode) -> Self {
        match mode {
            NetkitMode::L2 => NETKIT_L2,
            NetkitMode::L3 => NETKIT_L3,
            NetkitMode::Other(value) => value,
        }
    }
}

impl From<u32> for NetkitMode {
    fn from(value: u32) -> Self {
        match value {
            NETKIT_L2 => NetkitMode::L2,
            NETKIT_L3 => NetkitMode::L3,
            _ => NetkitMode::Other(value),
        }
    }
}

impl std::fmt::Display for NetkitMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::L2 => f.write_str("l2"),
            Self::L3 => f.write_str("l3"),
            Self::Other(v) => write!(f, "{v}"),
        }
    }
}

impl std::str::FromStr for NetkitMode {
    type Err = DecodeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "l2" => Ok(Self::L2),
            "l3" => Ok(Self::L3),
            _ => Err(DecodeError::from(format!("unknown netkit mode: {s}"))),
        }
    }
}

/// Whether a netkit device is paired with a peer or exists by itself.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum NetkitPairing {
    Pair,
    Single,
    Other(u32),
}

impl From<u32> for NetkitPairing {
    fn from(value: u32) -> Self {
        match value {
            NETKIT_DEVICE_PAIR => Self::Pair,
            NETKIT_DEVICE_SINGLE => Self::Single,
            _ => Self::Other(value),
        }
    }
}

impl From<NetkitPairing> for u32 {
    fn from(value: NetkitPairing) -> Self {
        match value {
            NetkitPairing::Pair => NETKIT_DEVICE_PAIR,
            NetkitPairing::Single => NETKIT_DEVICE_SINGLE,
            NetkitPairing::Other(value) => value,
        }
    }
}

impl std::fmt::Display for NetkitPairing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pair => f.write_str("pair"),
            Self::Single => f.write_str("single"),
            Self::Other(value) => write!(f, "{value}"),
        }
    }
}

impl std::str::FromStr for NetkitPairing {
    type Err = DecodeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pair" => Ok(Self::Pair),
            "single" => Ok(Self::Single),
            _ => Err(DecodeError::from(format!("unknown netkit pairing: {s}"))),
        }
    }
}

const NETKIT_PASS: u32 = 0;
const NETKIT_DROP: u32 = 2;
const NETKIT_REDIRECT: u32 = 7;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum NetkitPolicy {
    Pass,
    Drop,
    Redirect,
    Other(u32),
}

impl NetkitPolicy {
    /// Alias for the `Pass` policy
    #[allow(non_upper_case_globals)]
    pub const Forward: NetkitPolicy = Self::Pass;
}

impl From<NetkitPolicy> for u32 {
    fn from(policy: NetkitPolicy) -> Self {
        match policy {
            NetkitPolicy::Pass => NETKIT_PASS,
            NetkitPolicy::Drop => NETKIT_DROP,
            NetkitPolicy::Redirect => NETKIT_REDIRECT,
            NetkitPolicy::Other(value) => value,
        }
    }
}

impl From<u32> for NetkitPolicy {
    fn from(value: u32) -> Self {
        match value {
            NETKIT_PASS => NetkitPolicy::Pass,
            NETKIT_DROP => NetkitPolicy::Drop,
            NETKIT_REDIRECT => NetkitPolicy::Redirect,
            _ => NetkitPolicy::Other(value),
        }
    }
}

impl std::fmt::Display for NetkitPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pass => f.write_str("forward"),
            Self::Drop => f.write_str("blackhole"),
            Self::Redirect => f.write_str("redirect"),
            Self::Other(v) => write!(f, "{v}"),
        }
    }
}

impl std::str::FromStr for NetkitPolicy {
    type Err = DecodeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "forward" => Ok(Self::Pass),
            "blackhole" => Ok(Self::Drop),
            "redirect" => Ok(Self::Redirect),
            _ => Err(DecodeError::from(format!("unknown netkit policy: {s}"))),
        }
    }
}

const NETKIT_SCRUB_NONE: u32 = 0;
const NETKIT_SCRUB_DEFAULT: u32 = 1;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum NetkitScrub {
    None,
    Default,
    Other(u32),
}

impl From<NetkitScrub> for u32 {
    fn from(scrub: NetkitScrub) -> Self {
        match scrub {
            NetkitScrub::None => NETKIT_SCRUB_NONE,
            NetkitScrub::Default => NETKIT_SCRUB_DEFAULT,
            NetkitScrub::Other(value) => value,
        }
    }
}

impl From<u32> for NetkitScrub {
    fn from(value: u32) -> Self {
        match value {
            NETKIT_SCRUB_NONE => NetkitScrub::None,
            NETKIT_SCRUB_DEFAULT => NetkitScrub::Default,
            _ => NetkitScrub::Other(value),
        }
    }
}

impl std::fmt::Display for NetkitScrub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Default => f.write_str("default"),
            Self::Other(value) => write!(f, "{value}"),
        }
    }
}

impl std::str::FromStr for NetkitScrub {
    type Err = DecodeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "none" => Ok(Self::None),
            "default" => Ok(Self::Default),
            _ => Err(DecodeError::from(format!("unknown netkit scrub: {s}"))),
        }
    }
}

const IFLA_NETKIT_PEER_INFO: u16 = 1;
const IFLA_NETKIT_PRIMARY: u16 = 2;
const IFLA_NETKIT_POLICY: u16 = 3;
const IFLA_NETKIT_PEER_POLICY: u16 = 4;
const IFLA_NETKIT_MODE: u16 = 5;
const IFLA_NETKIT_SCRUB: u16 = 6;
const IFLA_NETKIT_PEER_SCRUB: u16 = 7;
const IFLA_NETKIT_HEADROOM: u16 = 8;
const IFLA_NETKIT_TAILROOM: u16 = 9;
const IFLA_NETKIT_PAIRING: u16 = 10;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum InfoNetkit {
    Peer(LinkMessage),
    Primary(bool),
    Policy(NetkitPolicy),
    PeerPolicy(NetkitPolicy),
    Mode(NetkitMode),
    Pairing(NetkitPairing),
    Scrub(NetkitScrub),
    PeerScrub(NetkitScrub),
    Headroom(u16),
    Tailroom(u16),
    Other(DefaultNla),
}

impl Nla for InfoNetkit {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match *self {
            Self::Peer(ref message) => message.emit_nested(out)?,
            Self::Primary(value) => {
                out.push(value as u8);
            }
            Self::Policy(value) | Self::PeerPolicy(value) => {
                append_u32(out, value.into());
            }
            Self::Mode(value) => {
                append_u32(out, value.into());
            }
            Self::Pairing(value) => {
                append_u32(out, value.into());
            }
            Self::Scrub(value) | Self::PeerScrub(value) => {
                append_u32(out, value.into());
            }
            Self::Headroom(value) | Self::Tailroom(value) => {
                append_u16(out, value);
            }
            Self::Other(ref attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match *self {
            Self::Peer(_) => IFLA_NETKIT_PEER_INFO,
            Self::Primary(_) => IFLA_NETKIT_PRIMARY,
            Self::Policy(_) => IFLA_NETKIT_POLICY,
            Self::PeerPolicy(_) => IFLA_NETKIT_PEER_POLICY,
            Self::Mode(_) => IFLA_NETKIT_MODE,
            Self::Pairing(_) => IFLA_NETKIT_PAIRING,
            Self::Scrub(_) => IFLA_NETKIT_SCRUB,
            Self::PeerScrub(_) => IFLA_NETKIT_PEER_SCRUB,
            Self::Headroom(_) => IFLA_NETKIT_HEADROOM,
            Self::Tailroom(_) => IFLA_NETKIT_TAILROOM,
            Self::Other(ref attr) => attr.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InfoNetkit {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IFLA_NETKIT_PEER_INFO => {
                let err = "failed to parse netkit peer info";
                Self::Peer(LinkMessage::parse(payload).context(err)?)
            }
            IFLA_NETKIT_PRIMARY => {
                let value = parse_u8(payload)? != 0;
                Self::Primary(value)
            }
            IFLA_NETKIT_POLICY => Self::Policy(parse_u32(payload)?.into()),
            IFLA_NETKIT_PEER_POLICY => {
                Self::PeerPolicy(parse_u32(payload)?.into())
            }
            IFLA_NETKIT_MODE => Self::Mode(parse_u32(payload)?.into()),
            IFLA_NETKIT_PAIRING => Self::Pairing(parse_u32(payload)?.into()),
            IFLA_NETKIT_SCRUB => Self::Scrub(parse_u32(payload)?.into()),
            IFLA_NETKIT_PEER_SCRUB => {
                Self::PeerScrub(parse_u32(payload)?.into())
            }
            IFLA_NETKIT_HEADROOM => Self::Headroom(parse_u16(payload)?),
            IFLA_NETKIT_TAILROOM => Self::Tailroom(parse_u16(payload)?),
            kind => Self::Other(DefaultNla::parse(buf).with_context(|| {
                format!("unknown NLA type {kind} for netkit")
            })?),
        })
    }
}
