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

const ERSPAN_VER_1: u8 = 1;
const ERSPAN_VER_2: u8 = 2;

/// ERSPAN version of an ERSPAN tunnel.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum ErSpanVersion {
    V1,
    V2,
    Other(u8),
}

impl From<u8> for ErSpanVersion {
    fn from(d: u8) -> Self {
        match d {
            ERSPAN_VER_1 => Self::V1,
            ERSPAN_VER_2 => Self::V2,
            _ => Self::Other(d),
        }
    }
}

impl From<ErSpanVersion> for u8 {
    fn from(v: ErSpanVersion) -> Self {
        match v {
            ErSpanVersion::V1 => ERSPAN_VER_1,
            ErSpanVersion::V2 => ERSPAN_VER_2,
            ErSpanVersion::Other(d) => d,
        }
    }
}

impl From<&ErSpanVersion> for u8 {
    fn from(v: &ErSpanVersion) -> Self {
        (*v).into()
    }
}

impl fmt::Display for ErSpanVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V1 => write!(f, "1"),
            Self::V2 => write!(f, "2"),
            Self::Other(d) => write!(f, "{d}"),
        }
    }
}
