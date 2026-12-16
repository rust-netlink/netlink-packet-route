// SPDX-License-Identifier: MIT
use std::{fmt::Debug, net::Ipv6Addr};

use netlink_packet_core::{
    append_bytes, append_u16_be, append_u32, append_u32_be, parse_u16_be,
    parse_u32, parse_u32_be, parse_u8, DecodeError, DefaultNla, EmitWriter,
    EncodeError, EncodeErrorKind, ErrorContext, Nla, NlaBuffer, Parseable,
};

use crate::ip::parse_ipv6_addr;

const IOAM6_IPTUNNEL_MODE: u16 = 1;
const IOAM6_IPTUNNEL_DST: u16 = 2;
const IOAM6_IPTUNNEL_TRACE: u16 = 3;
const IOAM6_IPTUNNEL_FREQ_K: u16 = 4;
const IOAM6_IPTUNNEL_FREQ_N: u16 = 5;
const IOAM6_IPTUNNEL_SRC: u16 = 6;

const IOAM6_IPTUNNEL_MODE_INLINE: u8 = 1;
const IOAM6_IPTUNNEL_MODE_ENCAP: u8 = 2;
const IOAM6_IPTUNNEL_MODE_AUTO: u8 = 3;

/// Encapsulation mode of `IOAM6_IPTUNNEL_MODE` attribute, the string
/// representation follows `iproute2`.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum Ioam6Mode {
    #[default]
    Inline,
    Encap,
    Auto,
    Other(u8),
}

impl From<u8> for Ioam6Mode {
    fn from(d: u8) -> Self {
        match d {
            IOAM6_IPTUNNEL_MODE_INLINE => Self::Inline,
            IOAM6_IPTUNNEL_MODE_ENCAP => Self::Encap,
            IOAM6_IPTUNNEL_MODE_AUTO => Self::Auto,
            d => Self::Other(d),
        }
    }
}

impl From<Ioam6Mode> for u8 {
    fn from(v: Ioam6Mode) -> Self {
        match v {
            Ioam6Mode::Inline => IOAM6_IPTUNNEL_MODE_INLINE,
            Ioam6Mode::Encap => IOAM6_IPTUNNEL_MODE_ENCAP,
            Ioam6Mode::Auto => IOAM6_IPTUNNEL_MODE_AUTO,
            Ioam6Mode::Other(d) => d,
        }
    }
}

impl std::fmt::Display for Ioam6Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inline => write!(f, "inline"),
            Self::Encap => write!(f, "encap"),
            Self::Auto => write!(f, "auto"),
            Self::Other(d) => write!(f, "other({d})"),
        }
    }
}

/// The IOAM trace header of `IOAM6_IPTUNNEL_TRACE` attribute.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct Ioam6TraceHdr {
    pub namespace_id: u16,
    /// Per-node data length in four-octet words (5 bits).
    pub nodelen: u8,
    pub overflow: bool,
    /// Remaining trace data space in four-octet words (7 bits).
    pub remlen: u8,
    /// The 24-bit trace type as shown by `iproute2`, excluding the low
    /// 8 bits of the on-wire `type_be32`.
    pub trace_type: u32,
}

impl Nla for Ioam6TraceHdr {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        for (field, value, bits) in [
            ("nodelen", u32::from(self.nodelen), 5),
            ("remlen", u32::from(self.remlen), 7),
            ("trace_type", self.trace_type, 24),
        ] {
            if value >= 1 << bits {
                return Err(EncodeError::new(
                    EncodeErrorKind::InvalidValue,
                    format!(
                        "IOAM6 {field} {value} does not fit in {bits} bits"
                    ),
                ));
            }
        }
        append_u16_be(out, self.namespace_id);
        out.push((self.nodelen << 3) | (u8::from(self.overflow) << 2));
        out.push(self.remlen);
        append_u32_be(out, self.trace_type << 8);
        Ok(())
    }

    fn kind(&self) -> u16 {
        IOAM6_IPTUNNEL_TRACE
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Ioam6TraceHdr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        if payload.len() != 8 {
            return Err(DecodeError::from(format!(
                "Invalid IOAM6_IPTUNNEL_TRACE value {payload:?}"
            )));
        }
        Ok(Self {
            namespace_id: parse_u16_be(&payload[0..2])
                .context("Invalid IOAM6_IPTUNNEL_TRACE namespace_id")?,
            nodelen: (payload[2] >> 3) & 0x1f,
            overflow: payload[2] & 0x04 != 0,
            remlen: payload[3] & 0x7f,
            trace_type: parse_u32_be(&payload[4..8])
                .context("Invalid IOAM6_IPTUNNEL_TRACE type")?
                >> 8,
        })
    }
}

/// Netlink attributes for `RTA_ENCAP` with `RTA_ENCAP_TYPE` set to
/// `LWTUNNEL_ENCAP_IOAM6`.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum RouteIoam6Tunnel {
    Mode(Ioam6Mode),
    Dst(Ipv6Addr),
    Trace(Ioam6TraceHdr),
    FreqK(u32),
    FreqN(u32),
    Src(Ipv6Addr),
    Other(DefaultNla),
}

impl std::fmt::Display for RouteIoam6Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mode(mode) => write!(f, "mode {mode}"),
            Self::Dst(addr) => write!(f, "tundst {addr}"),
            Self::Trace(trace) => write!(
                f,
                "trace prealloc type {:#08x} ns {} size {}",
                trace.trace_type,
                trace.namespace_id,
                u16::from(trace.remlen) * 4
            ),
            Self::FreqK(freq) => write!(f, "freq {freq}"),
            Self::FreqN(freq) => write!(f, "/{freq}"),
            Self::Src(addr) => write!(f, "tunsrc {addr}"),
            Self::Other(other) => other.fmt(f),
        }
    }
}

impl Nla for RouteIoam6Tunnel {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Mode(mode) => out.push(u8::from(*mode)),
            Self::Dst(addr) | Self::Src(addr) => {
                append_bytes(out, &addr.octets())
            }
            Self::Trace(trace) => trace.emit_value(out)?,
            Self::FreqK(freq) | Self::FreqN(freq) => append_u32(out, *freq),
            Self::Other(other) => append_bytes(out, other.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Mode(_) => IOAM6_IPTUNNEL_MODE,
            Self::Dst(_) => IOAM6_IPTUNNEL_DST,
            Self::Trace(_) => IOAM6_IPTUNNEL_TRACE,
            Self::FreqK(_) => IOAM6_IPTUNNEL_FREQ_K,
            Self::FreqN(_) => IOAM6_IPTUNNEL_FREQ_N,
            Self::Src(_) => IOAM6_IPTUNNEL_SRC,
            Self::Other(other) => other.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for RouteIoam6Tunnel {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IOAM6_IPTUNNEL_MODE => Self::Mode(Ioam6Mode::from(
                parse_u8(payload).context("invalid IOAM6_IPTUNNEL_MODE")?,
            )),
            IOAM6_IPTUNNEL_DST => Self::Dst(
                parse_ipv6_addr(payload)
                    .context("invalid IOAM6_IPTUNNEL_DST")?,
            ),
            IOAM6_IPTUNNEL_TRACE => match Ioam6TraceHdr::parse(buf) {
                Ok(trace) => Self::Trace(trace),
                Err(_) => Self::Other(DefaultNla::parse(buf)?),
            },
            IOAM6_IPTUNNEL_FREQ_K => Self::FreqK(
                parse_u32(payload).context("invalid IOAM6_IPTUNNEL_FREQ_K")?,
            ),
            IOAM6_IPTUNNEL_FREQ_N => Self::FreqN(
                parse_u32(payload).context("invalid IOAM6_IPTUNNEL_FREQ_N")?,
            ),
            IOAM6_IPTUNNEL_SRC => Self::Src(
                parse_ipv6_addr(payload)
                    .context("invalid IOAM6_IPTUNNEL_SRC")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
