// SPDX-License-Identifier: MIT

use std::fmt;

const ERSPAN_DIR_INGRESS: u8 = 0;
const ERSPAN_DIR_EGRESS: u8 = 1;

/// Direction of an ERSPAN v2 tunnel.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum ErSpanDir {
    #[default]
    Ingress,
    Egress,
    Other(u8),
}

impl From<u8> for ErSpanDir {
    fn from(d: u8) -> Self {
        match d {
            ERSPAN_DIR_INGRESS => Self::Ingress,
            ERSPAN_DIR_EGRESS => Self::Egress,
            _ => Self::Other(d),
        }
    }
}

impl From<ErSpanDir> for u8 {
    fn from(d: ErSpanDir) -> Self {
        match d {
            ErSpanDir::Ingress => ERSPAN_DIR_INGRESS,
            ErSpanDir::Egress => ERSPAN_DIR_EGRESS,
            ErSpanDir::Other(v) => v,
        }
    }
}

impl From<&ErSpanDir> for u8 {
    fn from(d: &ErSpanDir) -> Self {
        (*d).into()
    }
}

impl fmt::Display for ErSpanDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ingress => write!(f, "ingress"),
            Self::Egress => write!(f, "egress"),
            Self::Other(d) => write!(f, "other({d})"),
        }
    }
}
