// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, append_u16_be, append_u32, append_u64, append_u64_be,
    parse_u16_be, parse_u32, parse_u64, parse_u64_be, parse_u8, DecodeError,
    DefaultNla, EmitWriter, EncodeError, ErrorContext, Nla, NlaBuffer,
    Parseable,
};

const IFLA_MACSEC_SCI: u16 = 1;
const IFLA_MACSEC_PORT: u16 = 2;
const IFLA_MACSEC_ICV_LEN: u16 = 3;
const IFLA_MACSEC_CIPHER_SUITE: u16 = 4;
const IFLA_MACSEC_WINDOW: u16 = 5;
const IFLA_MACSEC_ENCODING_SA: u16 = 6;
const IFLA_MACSEC_ENCRYPT: u16 = 7;
const IFLA_MACSEC_PROTECT: u16 = 8;
const IFLA_MACSEC_INC_SCI: u16 = 9;
const IFLA_MACSEC_ES: u16 = 10;
const IFLA_MACSEC_SCB: u16 = 11;
const IFLA_MACSEC_REPLAY_PROTECT: u16 = 12;
const IFLA_MACSEC_VALIDATION: u16 = 13;
// const IFLA_MACSEC_PAD: u16 = 14;
const IFLA_MACSEC_OFFLOAD: u16 = 15;
const MACSEC_VALIDATE_DISABLED: u8 = 0;
const MACSEC_VALIDATE_CHECK: u8 = 1;
const MACSEC_VALIDATE_STRICT: u8 = 2;
const MACSEC_OFFLOAD_OFF: u8 = 0;
const MACSEC_OFFLOAD_PHY: u8 = 1;
const MACSEC_OFFLOAD_MAC: u8 = 2;
const MACSEC_CIPHER_ID_GCM_AES_128: u64 = 0x0080C20001000001;
const MACSEC_CIPHER_ID_GCM_AES_256: u64 = 0x0080C20001000002;
const MACSEC_CIPHER_ID_GCM_AES_XPN_128: u64 = 0x0080C20001000003;
const MACSEC_CIPHER_ID_GCM_AES_XPN_256: u64 = 0x0080C20001000004;

/// A MACsec secure channel identifier (SCI).
///
/// An SCI is made of the MAC address of the system transmitting on the
/// secure channel and of a port number. On the wire, it is the MAC address
/// followed by the port number in network byte order, on every host.
///
/// It converts from and to `u64` in network byte order, the form printed by
/// `ip macsec show`:
///
/// ```
/// use netlink_packet_route::link::MacsecSci;
///
/// let sci = MacsecSci::new([0x0e, 0xd1, 0x49, 0x08, 0x27, 0x84], 1);
/// assert_eq!(u64::from(sci), 0x0ed1490827840001);
/// assert_eq!(MacsecSci::from(0x0ed1490827840001), sci);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub struct MacsecSci {
    /// The MAC address of the system transmitting on the secure channel.
    pub address: [u8; 6],
    /// The port number of the secure channel.
    pub port: u16,
}

impl MacsecSci {
    /// Create an SCI from a MAC address and a port number.
    pub const fn new(address: [u8; 6], port: u16) -> Self {
        Self { address, port }
    }
}

impl From<u64> for MacsecSci {
    fn from(sci: u64) -> Self {
        let [a0, a1, a2, a3, a4, a5, p0, p1] = sci.to_be_bytes();
        Self::new([a0, a1, a2, a3, a4, a5], u16::from_be_bytes([p0, p1]))
    }
}

impl From<MacsecSci> for u64 {
    fn from(sci: MacsecSci) -> Self {
        let [a0, a1, a2, a3, a4, a5] = sci.address;
        let [p0, p1] = sci.port.to_be_bytes();
        u64::from_be_bytes([a0, a1, a2, a3, a4, a5, p0, p1])
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum MacsecCipherId {
    GcmAes128,
    GcmAes256,
    GcmAesXpn128,
    GcmAesXpn256,
    Other(u64),
}

impl From<u64> for MacsecCipherId {
    fn from(d: u64) -> Self {
        match d {
            MACSEC_CIPHER_ID_GCM_AES_128 => Self::GcmAes128,
            MACSEC_CIPHER_ID_GCM_AES_256 => Self::GcmAes256,
            MACSEC_CIPHER_ID_GCM_AES_XPN_128 => Self::GcmAesXpn128,
            MACSEC_CIPHER_ID_GCM_AES_XPN_256 => Self::GcmAesXpn256,
            _ => Self::Other(d),
        }
    }
}

impl From<MacsecCipherId> for u64 {
    fn from(d: MacsecCipherId) -> Self {
        match d {
            MacsecCipherId::GcmAes128 => MACSEC_CIPHER_ID_GCM_AES_128,
            MacsecCipherId::GcmAes256 => MACSEC_CIPHER_ID_GCM_AES_256,
            MacsecCipherId::GcmAesXpn128 => MACSEC_CIPHER_ID_GCM_AES_XPN_128,
            MacsecCipherId::GcmAesXpn256 => MACSEC_CIPHER_ID_GCM_AES_XPN_256,
            MacsecCipherId::Other(value) => value,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum MacsecValidate {
    Disabled,
    Check,
    Strict,
    Other(u8),
}

impl From<u8> for MacsecValidate {
    fn from(d: u8) -> Self {
        match d {
            MACSEC_VALIDATE_DISABLED => Self::Disabled,
            MACSEC_VALIDATE_CHECK => Self::Check,
            MACSEC_VALIDATE_STRICT => Self::Strict,
            _ => Self::Other(d),
        }
    }
}

impl From<MacsecValidate> for u8 {
    fn from(d: MacsecValidate) -> Self {
        match d {
            MacsecValidate::Disabled => MACSEC_VALIDATE_DISABLED,
            MacsecValidate::Check => MACSEC_VALIDATE_CHECK,
            MacsecValidate::Strict => MACSEC_VALIDATE_STRICT,
            MacsecValidate::Other(value) => value,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum MacsecOffload {
    Off,
    Phy,
    Mac,
    Other(u8),
}

impl From<u8> for MacsecOffload {
    fn from(d: u8) -> Self {
        match d {
            MACSEC_OFFLOAD_OFF => Self::Off,
            MACSEC_OFFLOAD_PHY => Self::Phy,
            MACSEC_OFFLOAD_MAC => Self::Mac,
            _ => Self::Other(d),
        }
    }
}

impl From<MacsecOffload> for u8 {
    fn from(d: MacsecOffload) -> Self {
        match d {
            MacsecOffload::Off => MACSEC_OFFLOAD_OFF,
            MacsecOffload::Phy => MACSEC_OFFLOAD_PHY,
            MacsecOffload::Mac => MACSEC_OFFLOAD_MAC,
            MacsecOffload::Other(value) => value,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum InfoMacsec {
    Sci(MacsecSci),
    Port(u16),
    IcvLen(u8),
    CipherSuite(MacsecCipherId),
    Window(u32),
    EncodingSa(u8),
    Encrypt(bool),
    Protect(bool),
    IncSci(bool),
    Es(bool),
    Scb(bool),
    ReplayProtect(bool),
    Validation(MacsecValidate),
    Offload(MacsecOffload),
    Other(DefaultNla),
}

impl Nla for InfoMacsec {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Sci(value) => append_u64_be(out, (*value).into()),
            Self::CipherSuite(value) => append_u64(out, (*value).into()),
            Self::Window(value) => append_u32(out, *value),
            Self::Port(value) => append_u16_be(out, *value),
            Self::IcvLen(value) | Self::EncodingSa(value) => out.push(*value),
            Self::Encrypt(value)
            | Self::Protect(value)
            | Self::IncSci(value)
            | Self::Es(value)
            | Self::Scb(value)
            | Self::ReplayProtect(value) => out.push(u8::from(*value)),
            Self::Offload(value) => out.push((*value).into()),
            Self::Validation(value) => out.push((*value).into()),
            Self::Other(nla) => append_bytes(out, nla.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Sci(_) => IFLA_MACSEC_SCI,
            Self::Port(_) => IFLA_MACSEC_PORT,
            Self::IcvLen(_) => IFLA_MACSEC_ICV_LEN,
            Self::CipherSuite(_) => IFLA_MACSEC_CIPHER_SUITE,
            Self::Window(_) => IFLA_MACSEC_WINDOW,
            Self::EncodingSa(_) => IFLA_MACSEC_ENCODING_SA,
            Self::Encrypt(_) => IFLA_MACSEC_ENCRYPT,
            Self::Protect(_) => IFLA_MACSEC_PROTECT,
            Self::IncSci(_) => IFLA_MACSEC_INC_SCI,
            Self::Es(_) => IFLA_MACSEC_ES,
            Self::Scb(_) => IFLA_MACSEC_SCB,
            Self::ReplayProtect(_) => IFLA_MACSEC_REPLAY_PROTECT,
            Self::Validation(_) => IFLA_MACSEC_VALIDATION,
            Self::Offload(_) => IFLA_MACSEC_OFFLOAD,
            Self::Other(nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for InfoMacsec {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IFLA_MACSEC_SCI => Self::Sci(
                parse_u64_be(payload)
                    .context("invalid IFLA_MACSEC_SCI value")?
                    .into(),
            ),
            IFLA_MACSEC_PORT => Self::Port(
                parse_u16_be(payload)
                    .context("invalid IFLA_MACSEC_PORT value")?,
            ),
            IFLA_MACSEC_ICV_LEN => Self::IcvLen(
                parse_u8(payload)
                    .context("invalid IFLA_MACSEC_ICV_LEN value")?,
            ),
            IFLA_MACSEC_CIPHER_SUITE => Self::CipherSuite(
                parse_u64(payload)
                    .context("invalid IFLA_MACSEC_CIPHER_SUITE value")?
                    .into(),
            ),
            IFLA_MACSEC_WINDOW => Self::Window(
                parse_u32(payload)
                    .context("invalid IFLA_MACSEC_WINDOW value")?,
            ),
            IFLA_MACSEC_ENCODING_SA => Self::EncodingSa(
                parse_u8(payload)
                    .context("invalid IFLA_MACSEC_ENCODING_SA value")?,
            ),
            IFLA_MACSEC_ENCRYPT => Self::Encrypt(
                parse_u8(payload)
                    .context("invalid IFLA_MACSEC_ENCRYPT value")?
                    > 0,
            ),
            IFLA_MACSEC_PROTECT => Self::Protect(
                parse_u8(payload)
                    .context("invalid IFLA_MACSEC_PROTECT value")?
                    > 0,
            ),
            IFLA_MACSEC_INC_SCI => Self::IncSci(
                parse_u8(payload)
                    .context("invalid IFLA_MACSEC_INC_SCI value")?
                    > 0,
            ),
            IFLA_MACSEC_ES => Self::Es(
                parse_u8(payload).context("invalid IFLA_MACSEC_ES value")? > 0,
            ),
            IFLA_MACSEC_SCB => Self::Scb(
                parse_u8(payload).context("invalid IFLA_MACSEC_SCB value")? > 0,
            ),
            IFLA_MACSEC_REPLAY_PROTECT => Self::ReplayProtect(
                parse_u8(payload)
                    .context("invalid IFLA_MACSEC_REPLAY_PROTECT value")?
                    > 0,
            ),
            IFLA_MACSEC_VALIDATION => Self::Validation(
                parse_u8(payload)
                    .context("invalid IFLA_MACSEC_VALIDATION value")?
                    .into(),
            ),
            IFLA_MACSEC_OFFLOAD => Self::Offload(
                parse_u8(payload)
                    .context("invalid IFLA_MACSEC_OFFLOAD value")?
                    .into(),
            ),
            kind => Self::Other(
                DefaultNla::parse(buf)
                    .with_context(|| format!("unknown NLA type {kind}"))?,
            ),
        })
    }
}
