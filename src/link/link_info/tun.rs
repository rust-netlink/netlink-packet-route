// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, append_u32, append_u8, parse_u32, parse_u8, DecodeError,
    DefaultNla, EmitWriter, EncodeError, ErrorContext, Nla, NlaBuffer,
    Parseable,
};

const IFLA_TUN_OWNER: u16 = 1;
const IFLA_TUN_GROUP: u16 = 2;
const IFLA_TUN_TYPE: u16 = 3;
const IFLA_TUN_PI: u16 = 4;
const IFLA_TUN_VNET_HDR: u16 = 5;
const IFLA_TUN_PERSIST: u16 = 6;
const IFLA_TUN_MULTI_QUEUE: u16 = 7;
const IFLA_TUN_NUM_QUEUES: u16 = 8;
const IFLA_TUN_NUM_DISABLED_QUEUES: u16 = 9;

const TUN_TUN_DEV: u8 = 1;
const TUN_TAP_DEV: u8 = 2;

/// TUN/TAP device type carried by `IFLA_TUN_TYPE`.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum TunType {
    Tun,
    Tap,
    Other(u8),
}

impl From<u8> for TunType {
    fn from(value: u8) -> Self {
        match value {
            TUN_TUN_DEV => Self::Tun,
            TUN_TAP_DEV => Self::Tap,
            _ => Self::Other(value),
        }
    }
}

impl From<TunType> for u8 {
    fn from(value: TunType) -> Self {
        match value {
            TunType::Tun => TUN_TUN_DEV,
            TunType::Tap => TUN_TAP_DEV,
            TunType::Other(value) => value,
        }
    }
}

impl std::fmt::Display for TunType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tun => f.write_str("tun"),
            Self::Tap => f.write_str("tap"),
            Self::Other(value) => write!(f, "{value}"),
        }
    }
}

impl std::str::FromStr for TunType {
    type Err = DecodeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "tun" => Ok(Self::Tun),
            "tap" => Ok(Self::Tap),
            _ => Err(DecodeError::from(format!("unknown TUN type: {s}"))),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum InfoTun {
    Owner(u32),
    Group(u32),
    Type(TunType),
    Pi(bool),
    VnetHdr(bool),
    Persist(bool),
    MultiQueue(bool),
    NumQueues(u32),
    NumDisabledQueues(u32),
    Other(DefaultNla),
}

impl Nla for InfoTun {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Owner(value)
            | Self::Group(value)
            | Self::NumQueues(value)
            | Self::NumDisabledQueues(value) => append_u32(out, *value),
            Self::Type(value) => append_u8(out, (*value).into()),
            Self::Pi(value)
            | Self::VnetHdr(value)
            | Self::Persist(value)
            | Self::MultiQueue(value) => append_u8(out, u8::from(*value)),
            Self::Other(nla) => append_bytes(out, nla.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Owner(_) => IFLA_TUN_OWNER,
            Self::Group(_) => IFLA_TUN_GROUP,
            Self::Type(_) => IFLA_TUN_TYPE,
            Self::Pi(_) => IFLA_TUN_PI,
            Self::VnetHdr(_) => IFLA_TUN_VNET_HDR,
            Self::Persist(_) => IFLA_TUN_PERSIST,
            Self::MultiQueue(_) => IFLA_TUN_MULTI_QUEUE,
            Self::NumQueues(_) => IFLA_TUN_NUM_QUEUES,
            Self::NumDisabledQueues(_) => IFLA_TUN_NUM_DISABLED_QUEUES,
            Self::Other(nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InfoTun {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IFLA_TUN_OWNER => Self::Owner(
                parse_u32(payload).context("invalid IFLA_TUN_OWNER value")?,
            ),
            IFLA_TUN_GROUP => Self::Group(
                parse_u32(payload).context("invalid IFLA_TUN_GROUP value")?,
            ),
            IFLA_TUN_TYPE => Self::Type(
                parse_u8(payload)
                    .context("invalid IFLA_TUN_TYPE value")?
                    .into(),
            ),
            IFLA_TUN_PI => Self::Pi(
                parse_u8(payload).context("invalid IFLA_TUN_PI value")? != 0,
            ),
            IFLA_TUN_VNET_HDR => Self::VnetHdr(
                parse_u8(payload).context("invalid IFLA_TUN_VNET_HDR value")?
                    != 0,
            ),
            IFLA_TUN_PERSIST => Self::Persist(
                parse_u8(payload).context("invalid IFLA_TUN_PERSIST value")?
                    != 0,
            ),
            IFLA_TUN_MULTI_QUEUE => Self::MultiQueue(
                parse_u8(payload)
                    .context("invalid IFLA_TUN_MULTI_QUEUE value")?
                    != 0,
            ),
            IFLA_TUN_NUM_QUEUES => Self::NumQueues(
                parse_u32(payload)
                    .context("invalid IFLA_TUN_NUM_QUEUES value")?,
            ),
            IFLA_TUN_NUM_DISABLED_QUEUES => Self::NumDisabledQueues(
                parse_u32(payload)
                    .context("invalid IFLA_TUN_NUM_DISABLED_QUEUES value")?,
            ),
            kind => Self::Other(DefaultNla::parse(buf).with_context(|| {
                format!("unknown NLA type {kind} for IFLA_INFO_DATA(tun)")
            })?),
        })
    }
}
