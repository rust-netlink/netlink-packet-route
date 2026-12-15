// SPDX-License-Identifier: MIT
use std::os::fd::RawFd;

use netlink_packet_core::{
    append_bytes, append_i32, append_u32, parse_i32, parse_u32, parse_u8,
    DecodeError, DefaultNla, EmitWriter, EncodeError, ErrorContext, Nla,
    NlaBuffer, Parseable,
};

const IFLA_XDP_FD: u32 = 1;
const IFLA_XDP_ATTACHED: u32 = 2;
const IFLA_XDP_FLAGS: u32 = 3;
const IFLA_XDP_PROG_ID: u32 = 4;
const IFLA_XDP_DRV_PROG_ID: u32 = 5;
const IFLA_XDP_SKB_PROG_ID: u32 = 6;
const IFLA_XDP_HW_PROG_ID: u32 = 7;
const IFLA_XDP_EXPECTED_FD: u32 = 8;

const XDP_ATTACHED_NONE: u8 = 0;
const XDP_ATTACHED_DRV: u8 = 1;
const XDP_ATTACHED_SKB: u8 = 2;
const XDP_ATTACHED_HW: u8 = 3;
const XDP_ATTACHED_MULTI: u8 = 4;

const XDP_FLAGS_UPDATE_IF_NOEXIST: u32 = 1 << 0;
const XDP_FLAGS_SKB_MODE: u32 = 1 << 1;
const XDP_FLAGS_DRV_MODE: u32 = 1 << 2;
const XDP_FLAGS_HW_MODE: u32 = 1 << 3;
const XDP_FLAGS_REPLACE: u32 = 1 << 4;

bitflags! {
    /// Flags of the `IFLA_XDP_FLAGS` attribute.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    #[non_exhaustive]
    pub struct XdpFlags: u32 {
        const UpdateIfNoExist = XDP_FLAGS_UPDATE_IF_NOEXIST;
        const SkbMode = XDP_FLAGS_SKB_MODE;
        const DrvMode = XDP_FLAGS_DRV_MODE;
        const HwMode = XDP_FLAGS_HW_MODE;
        const Replace = XDP_FLAGS_REPLACE;
        const Modes = Self::SkbMode.bits()
            | Self::DrvMode.bits()
            | Self::HwMode.bits();
        const _ = !0;
    }
}

#[non_exhaustive]
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum LinkXdp {
    Fd(RawFd),
    Attached(XdpAttached),
    Flags(XdpFlags),
    ProgId(u32),
    DrvProgId(u32),
    SkbProgId(u32),
    HwProgId(u32),
    ExpectedFd(RawFd),
    Other(DefaultNla),
}

impl Nla for LinkXdp {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Fd(ref value) => append_i32(out, *value),
            Self::Attached(ref value) => out.push(value.into()),
            Self::Flags(flags) => append_u32(out, flags.bits()),
            Self::ProgId(ref value) => append_u32(out, *value),
            Self::DrvProgId(ref value) => append_u32(out, *value),
            Self::SkbProgId(ref value) => append_u32(out, *value),
            Self::HwProgId(ref value) => append_u32(out, *value),
            Self::ExpectedFd(ref value) => append_i32(out, *value),
            Self::Other(ref nla) => append_bytes(out, nla.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Fd(_) => IFLA_XDP_FD as u16,
            Self::Attached(_) => IFLA_XDP_ATTACHED as u16,
            Self::Flags(_) => IFLA_XDP_FLAGS as u16,
            Self::ProgId(_) => IFLA_XDP_PROG_ID as u16,
            Self::DrvProgId(_) => IFLA_XDP_DRV_PROG_ID as u16,
            Self::SkbProgId(_) => IFLA_XDP_SKB_PROG_ID as u16,
            Self::HwProgId(_) => IFLA_XDP_HW_PROG_ID as u16,
            Self::ExpectedFd(_) => IFLA_XDP_EXPECTED_FD as u16,
            Self::Other(nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for LinkXdp {
    fn parse(nla: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = nla.value();
        Ok(match nla.kind_bare() as u32 {
            IFLA_XDP_FD => Self::Fd(
                parse_i32(payload).context("invalid IFLA_XDP_FD value")?,
            ),
            IFLA_XDP_ATTACHED => {
                let err = "invalid IFLA_XDP_ATTACHED value";
                let value = parse_u8(payload).context(err)?;
                Self::Attached(XdpAttached::from(value))
            }
            IFLA_XDP_FLAGS => Self::Flags(XdpFlags::from_bits_retain(
                parse_u32(payload).context("invalid IFLA_XDP_FLAGS value")?,
            )),
            IFLA_XDP_PROG_ID => Self::ProgId(
                parse_u32(payload).context("invalid IFLA_XDP_PROG_ID value")?,
            ),
            IFLA_XDP_DRV_PROG_ID => Self::DrvProgId(
                parse_u32(payload).context("invalid IFLA_XDP_PROG_ID value")?,
            ),
            IFLA_XDP_SKB_PROG_ID => Self::SkbProgId(
                parse_u32(payload).context("invalid IFLA_XDP_PROG_ID value")?,
            ),
            IFLA_XDP_HW_PROG_ID => Self::HwProgId(
                parse_u32(payload).context("invalid IFLA_XDP_PROG_ID value")?,
            ),
            IFLA_XDP_EXPECTED_FD => Self::ExpectedFd(
                parse_i32(payload)
                    .context("invalid IFLA_XDP_EXPECTED_FD value")?,
            ),
            _ => Self::Other(DefaultNla::parse(nla).with_context(|| {
                format!("unknown NLA type {}", nla.kind_bare())
            })?),
        })
    }
}

// These NLAs are nested, meaning they are NLAs that contain NLAs. These NLAs
// can contain more nested NLAs nla->type     // IFLA_XDP
// nla->len
// nla->data[]   // <- You are here == Vec<Xdp>
//  nla->data[0].type   <- nla.kind()
//  nla->data[0].len
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum XdpAttached {
    /// XDP_ATTACHED_NONE
    None,
    /// XDP_ATTACHED_DRV
    Driver,
    /// XDP_ATTACHED_SKB
    SocketBuffer,
    /// XDP_ATTACHED_HW
    Hardware,
    /// XDP_ATTACHED_MULTI
    Multiple,
    /// This crate is unaware of the attachment type the kernel is reporting
    Other(u8),
}

impl From<u8> for XdpAttached {
    fn from(value: u8) -> Self {
        match value {
            XDP_ATTACHED_NONE => XdpAttached::None,
            XDP_ATTACHED_DRV => XdpAttached::Driver,
            XDP_ATTACHED_SKB => XdpAttached::SocketBuffer,
            XDP_ATTACHED_HW => XdpAttached::Hardware,
            XDP_ATTACHED_MULTI => XdpAttached::Multiple,
            _ => XdpAttached::Other(value),
        }
    }
}

impl From<XdpAttached> for u8 {
    fn from(value: XdpAttached) -> Self {
        match value {
            XdpAttached::None => XDP_ATTACHED_NONE,
            XdpAttached::Driver => XDP_ATTACHED_DRV,
            XdpAttached::SocketBuffer => XDP_ATTACHED_SKB,
            XdpAttached::Hardware => XDP_ATTACHED_HW,
            XdpAttached::Multiple => XDP_ATTACHED_MULTI,
            XdpAttached::Other(other) => other,
        }
    }
}

impl From<&XdpAttached> for u8 {
    fn from(value: &XdpAttached) -> Self {
        (*value).into()
    }
}
