// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, append_u16, append_u32, parse_mac, parse_u16, parse_u32,
    parse_u8, DecodeError, DefaultNla, EmitWriter, EncodeError, ErrorContext,
    Nla, NlaBuffer, Parseable,
};

// Kernel constant name is IFLA_HSR_SLAVE1
const IFLA_HSR_PORT1: u16 = 1;
// Kernel constant name is IFLA_HSR_SLAVE2
const IFLA_HSR_PORT2: u16 = 2;
const IFLA_HSR_MULTICAST_SPEC: u16 = 3;
const IFLA_HSR_SUPERVISION_ADDR: u16 = 4;
const IFLA_HSR_SEQ_NR: u16 = 5;
const IFLA_HSR_VERSION: u16 = 6;
const IFLA_HSR_PROTOCOL: u16 = 7;
const IFLA_HSR_INTERLINK: u16 = 8;

const HSR_V0: u8 = 0;
const HSR_V1: u8 = 1;

/// HSR protocol version carried by `IFLA_HSR_VERSION`.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum HsrVersion {
    V0,
    V1,
    Other(u8),
}

impl From<u8> for HsrVersion {
    fn from(d: u8) -> Self {
        match d {
            HSR_V0 => Self::V0,
            HSR_V1 => Self::V1,
            _ => Self::Other(d),
        }
    }
}

impl From<HsrVersion> for u8 {
    fn from(v: HsrVersion) -> u8 {
        match v {
            HsrVersion::V0 => HSR_V0,
            HsrVersion::V1 => HSR_V1,
            HsrVersion::Other(d) => d,
        }
    }
}

impl std::fmt::Display for HsrVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::V0 => f.write_str("0"),
            Self::V1 => f.write_str("1"),
            Self::Other(d) => write!(f, "{d}"),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum InfoHsr {
    Port1(u32),
    Port2(u32),
    Interlink(u32),
    MulticastSpec(u8),
    SupervisionAddr([u8; 6]),
    Version(HsrVersion),
    SeqNr(u16),
    Protocol(HsrProtocol),
    Other(DefaultNla),
}

impl Nla for InfoHsr {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Port1(value)
            | Self::Port2(value)
            | Self::Interlink(value) => {
                append_u32(out, *value);
                Ok(())
            }
            Self::MulticastSpec(value) => {
                out.push(*value);
                Ok(())
            }
            Self::Version(value) => {
                out.push((*value).into());
                Ok(())
            }
            Self::SeqNr(value) => {
                append_u16(out, *value);
                Ok(())
            }
            Self::Protocol(value) => {
                out.push((*value).into());
                Ok(())
            }
            Self::SupervisionAddr(ref value) => {
                append_bytes(out, &value[..]);
                Ok(())
            }
            Self::Other(nla) => {
                append_bytes(out, nla.value());
                Ok(())
            }
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Port1(_) => IFLA_HSR_PORT1,
            Self::Port2(_) => IFLA_HSR_PORT2,
            Self::Interlink(_) => IFLA_HSR_INTERLINK,
            Self::MulticastSpec(_) => IFLA_HSR_MULTICAST_SPEC,
            Self::SupervisionAddr(_) => IFLA_HSR_SUPERVISION_ADDR,
            Self::SeqNr(_) => IFLA_HSR_SEQ_NR,
            Self::Version(_) => IFLA_HSR_VERSION,
            Self::Protocol(_) => IFLA_HSR_PROTOCOL,
            Self::Other(nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InfoHsr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IFLA_HSR_PORT1 => Self::Port1(
                parse_u32(payload).context("invalid IFLA_HSR_PORT1 value")?,
            ),
            IFLA_HSR_PORT2 => Self::Port2(
                parse_u32(payload).context("invalid IFLA_HSR_PORT2 value")?,
            ),
            IFLA_HSR_INTERLINK => Self::Interlink(
                parse_u32(payload)
                    .context("invalid IFLA_HSR_INTERLINK value")?,
            ),
            IFLA_HSR_MULTICAST_SPEC => Self::MulticastSpec(
                parse_u8(payload)
                    .context("invalid IFLA_HSR_MULTICAST_SPEC value")?,
            ),
            IFLA_HSR_SUPERVISION_ADDR => Self::SupervisionAddr(
                parse_mac(payload)
                    .context("invalid IFLA_HSR_SUPERVISION_ADDR value")?,
            ),
            IFLA_HSR_SEQ_NR => Self::SeqNr(
                parse_u16(payload).context("invalid IFLA_HSR_SEQ_NR value")?,
            ),
            IFLA_HSR_VERSION => Self::Version(
                parse_u8(payload)
                    .context("invalid IFLA_HSR_VERSION value")?
                    .into(),
            ),
            IFLA_HSR_PROTOCOL => Self::Protocol(
                parse_u8(payload)
                    .context("invalid IFLA_HSR_PROTOCOL value")?
                    .into(),
            ),
            kind => Self::Other(
                DefaultNla::parse(buf)
                    .with_context(|| format!("unknown NLA type {kind}"))?,
            ),
        })
    }
}

const HSR_PROTOCOL_HSR: u8 = 0;
const HSR_PROTOCOL_PRP: u8 = 1;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
#[repr(u8)]
pub enum HsrProtocol {
    Hsr = HSR_PROTOCOL_HSR,
    Prp = HSR_PROTOCOL_PRP,
    Other(u8),
}

impl From<u8> for HsrProtocol {
    fn from(d: u8) -> Self {
        match d {
            HSR_PROTOCOL_HSR => Self::Hsr,
            HSR_PROTOCOL_PRP => Self::Prp,
            _ => Self::Other(d),
        }
    }
}

impl From<HsrProtocol> for u8 {
    fn from(d: HsrProtocol) -> Self {
        match d {
            HsrProtocol::Hsr => HSR_PROTOCOL_HSR,
            HsrProtocol::Prp => HSR_PROTOCOL_PRP,
            HsrProtocol::Other(value) => value,
        }
    }
}

impl std::fmt::Display for HsrProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Hsr => write!(f, "hsr"),
            Self::Prp => write!(f, "prp"),
            Self::Other(d) => write!(f, "{d}"),
        }
    }
}
