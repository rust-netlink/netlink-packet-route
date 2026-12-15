// SPDX-License-Identifier: MIT
/// Matchall filter
///
/// Matches all packets and performs an action on them.
use netlink_packet_core::{
    append_bytes, append_u32, append_u64, parse_u32, parse_u64, DecodeError,
    DefaultNla, EncodeError, Nla, NlaBuffer, Parseable,
};
use netlink_packet_core::{EmitWriter, Emitable, ErrorContext};

use crate::tc::{TcAction, TcActionList, TcFilterFlags, TcHandle};

const TCA_MATCHALL_CLASSID: u16 = 1;
const TCA_MATCHALL_ACT: u16 = 2;
const TCA_MATCHALL_FLAGS: u16 = 3;
const TCA_MATCHALL_PCNT: u16 = 4;

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct TcFilterMatchAll {}
impl TcFilterMatchAll {
    pub const KIND: &'static str = "matchall";
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum TcFilterMatchAllOption {
    ClassId(TcHandle),
    Action(Vec<TcAction>),
    Pcnt(TcMatchAllPcnt),
    Flags(TcFilterFlags),
    Other(DefaultNla),
}

impl Nla for TcFilterMatchAllOption {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Pcnt(v) => v.emit_nested(out)?,
            Self::ClassId(i) => append_u32(out, (*i).into()),
            Self::Flags(flags) => append_u32(out, flags.bits()),
            Self::Action(acts) => {
                TcActionList::from(acts.as_slice()).emit_nested(out)?
            }
            Self::Other(attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::ClassId(_) => TCA_MATCHALL_CLASSID,
            Self::Action(_) => TCA_MATCHALL_ACT,
            Self::Pcnt(_) => TCA_MATCHALL_PCNT,
            Self::Flags(_) => TCA_MATCHALL_FLAGS,
            Self::Other(attr) => attr.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for TcFilterMatchAllOption {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            TCA_MATCHALL_CLASSID => Self::ClassId(
                parse_u32(payload)
                    .context("failed to parse TCA_MATCHALL_CLASSID")?
                    .into(),
            ),
            TCA_MATCHALL_ACT => {
                let mut acts = vec![];
                for act in buf.nlas().context("invalid TCA_MATCHALL_ACT")? {
                    acts.push(
                        TcAction::parse(&act)
                            .context("failed to parse TCA_MATCHALL_ACT")?,
                    );
                }
                Self::Action(acts)
            }
            TCA_MATCHALL_PCNT => Self::Pcnt(
                TcMatchAllPcnt::parse(payload)
                    .context("failed to parse TCA_MATCHALL_PCNT")?,
            ),
            TCA_MATCHALL_FLAGS => Self::Flags(TcFilterFlags::from_bits_retain(
                parse_u32(payload)
                    .context("failed to parse TCA_MATCHALL_FLAGS")?,
            )),
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("failed to parse matchall nla")?,
            ),
        })
    }
}

/// Matchall per-filter counters (`struct tc_matchall_pcnt`).
#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub struct TcMatchAllPcnt {
    pub rhit: u64,
}

impl TcMatchAllPcnt {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        if payload.len() < 8 {
            return Err(DecodeError::buffer_too_small(payload.len(), 8));
        }
        Ok(Self {
            rhit: parse_u64(&payload[0..8])
                .context("invalid TCA_MATCHALL_PCNT rhit")?,
        })
    }
}

impl Emitable for TcMatchAllPcnt {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u64(out, self.rhit);
        Ok(())
    }
}
