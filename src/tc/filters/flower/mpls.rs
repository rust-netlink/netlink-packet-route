// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    append_bytes, append_u32, parse_u32, parse_u8, DecodeError, DefaultNla,
    EmitWriter, Emitable, EncodeError, EncodeErrorKind, ErrorContext, Nla,
    NlaBuffer, Parseable, NLA_F_NESTED,
};

macro_rules! nla_err {
    // Shorthand for an NLA parse error message; expands to a &'static str
    ($message:ident) => {
        concat!("failed to parse ", stringify!($message), " value")
    };
}

/*
 * NLA layout:
 * TCA_FLOWER_KEY_MPLS_OPTS
 *   TCA_FLOWER_KEY_MPLS_OPT_LSE
 *     TCA_FLOWER_KEY_MPLS_OPT_LSE_*
 *     ..
 *     TCA_FLOWER_KEY_MPLS_OPT_LSE_*
 *   ..
 *   TCA_FLOWER_KEY_MPLS_OPT_LSE
 *     TCA_FLOWER_KEY_MPLS_OPT_LSE_*
 */

const TCA_FLOWER_KEY_MPLS_OPT_LSE: u16 = 1;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum TcFilterFlowerMplsOption {
    Lse(Vec<TcFilterFlowerMplsLseOption>),
    Other(DefaultNla),
}

impl Nla for TcFilterFlowerMplsOption {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Lse(attr) => (attr).emit_nested(out)?,
            Self::Other(attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Lse(_) => TCA_FLOWER_KEY_MPLS_OPT_LSE | NLA_F_NESTED,
            Self::Other(attr) => attr.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for TcFilterFlowerMplsOption {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Ok(match buf.kind_bare() {
            TCA_FLOWER_KEY_MPLS_OPT_LSE => {
                let mut nlas = vec![];
                for nla in
                    buf.nlas().context(nla_err!(TCA_FLOWER_KEY_MPLS_OPT_LSE))?
                {
                    nlas.push(
                        TcFilterFlowerMplsLseOption::parse(&nla)
                            .context(nla_err!(TCA_FLOWER_KEY_MPLS_OPT_LSE))?,
                    )
                }
                Self::Lse(nlas)
            }
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("failed to parse mpls option nla")?,
            ),
        })
    }
}

const TCA_FLOWER_KEY_MPLS_OPT_LSE_DEPTH: u16 = 1;
const TCA_FLOWER_KEY_MPLS_OPT_LSE_TTL: u16 = 2;
const TCA_FLOWER_KEY_MPLS_OPT_LSE_BOS: u16 = 3;
const TCA_FLOWER_KEY_MPLS_OPT_LSE_TC: u16 = 4;
const TCA_FLOWER_KEY_MPLS_OPT_LSE_LABEL: u16 = 5;

const MPLS_DEPTH_MIN: u8 = 1;
const MPLS_DEPTH_MAX: u8 = 7;
const MPLS_TC_MAX: u8 = 0x07;
const MPLS_LABEL_MAX: u32 = 0x000f_ffff;

fn invalid_u8_value(field: &str, value: u8, max: u8) -> EncodeError {
    EncodeError::new(
        EncodeErrorKind::InvalidValue,
        format!("{field} {value} exceeds maximum {max}"),
    )
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum TcFilterFlowerMplsLseOption {
    LseDepth(u8),
    LseTtl(u8),
    LseBos(bool),
    LseTc(u8),
    LseLabel(u32),

    Other(DefaultNla),
}

impl Nla for TcFilterFlowerMplsLseOption {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::LseDepth(i) => {
                if !(MPLS_DEPTH_MIN..=MPLS_DEPTH_MAX).contains(i) {
                    return Err(EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        format!(
                            "MPLS LSE depth {i} is outside \
                             {MPLS_DEPTH_MIN}..={MPLS_DEPTH_MAX}"
                        ),
                    ));
                }
                out.push(*i);
            }
            Self::LseTtl(i) => out.push(*i),
            Self::LseBos(i) => out.push(u8::from(*i)),
            Self::LseTc(i) => {
                if *i > MPLS_TC_MAX {
                    return Err(invalid_u8_value(
                        "MPLS LSE traffic class",
                        *i,
                        MPLS_TC_MAX,
                    ));
                }
                out.push(*i);
            }
            Self::LseLabel(i) => {
                if *i > MPLS_LABEL_MAX {
                    return Err(EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        format!(
                            "MPLS LSE label {i} exceeds maximum \
                             {MPLS_LABEL_MAX}"
                        ),
                    ));
                }
                append_u32(out, *i);
            }

            Self::Other(attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::LseDepth(_) => TCA_FLOWER_KEY_MPLS_OPT_LSE_DEPTH,
            Self::LseTtl(_) => TCA_FLOWER_KEY_MPLS_OPT_LSE_TTL,
            Self::LseBos(_) => TCA_FLOWER_KEY_MPLS_OPT_LSE_BOS,
            Self::LseTc(_) => TCA_FLOWER_KEY_MPLS_OPT_LSE_TC,
            Self::LseLabel(_) => TCA_FLOWER_KEY_MPLS_OPT_LSE_LABEL,

            Self::Other(attr) => attr.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for TcFilterFlowerMplsLseOption {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            TCA_FLOWER_KEY_MPLS_OPT_LSE_DEPTH => {
                let value = parse_u8(payload)
                    .context(nla_err!(TCA_FLOWER_KEY_MPLS_OPT_LSE_DEPTH))?;
                if !(MPLS_DEPTH_MIN..=MPLS_DEPTH_MAX).contains(&value) {
                    return Err(DecodeError::from(format!(
                        "invalid TCA_FLOWER_KEY_MPLS_OPT_LSE_DEPTH value \
                         {value}"
                    )));
                }
                Self::LseDepth(value)
            }
            TCA_FLOWER_KEY_MPLS_OPT_LSE_TTL => Self::LseTtl(
                parse_u8(payload)
                    .context(nla_err!(TCA_FLOWER_KEY_MPLS_OPT_LSE_TTL))?,
            ),
            TCA_FLOWER_KEY_MPLS_OPT_LSE_BOS => {
                let value = parse_u8(payload)
                    .context(nla_err!(TCA_FLOWER_KEY_MPLS_OPT_LSE_BOS))?;
                if value > 1 {
                    return Err(DecodeError::from(format!(
                        "invalid TCA_FLOWER_KEY_MPLS_OPT_LSE_BOS value {value}"
                    )));
                }
                Self::LseBos(value != 0)
            }

            TCA_FLOWER_KEY_MPLS_OPT_LSE_TC => {
                let value = parse_u8(payload)
                    .context(nla_err!(TCA_FLOWER_KEY_MPLS_OPT_LSE_TC))?;
                if value > MPLS_TC_MAX {
                    return Err(DecodeError::from(format!(
                        "invalid TCA_FLOWER_KEY_MPLS_OPT_LSE_TC value {value}"
                    )));
                }
                Self::LseTc(value)
            }

            TCA_FLOWER_KEY_MPLS_OPT_LSE_LABEL => {
                let value = parse_u32(payload)
                    .context(nla_err!(TCA_FLOWER_KEY_MPLS_OPT_LSE_LABEL))?;
                if value > MPLS_LABEL_MAX {
                    return Err(DecodeError::from(format!(
                        "invalid TCA_FLOWER_KEY_MPLS_OPT_LSE_LABEL value \
                         {value}"
                    )));
                }
                Self::LseLabel(value)
            }

            _ => Self::Other(
                DefaultNla::parse(buf).context("failed to parse mpls nla")?,
            ),
        })
    }
}
