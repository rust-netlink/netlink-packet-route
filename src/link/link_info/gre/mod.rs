// SPDX-License-Identifier: MIT

mod gre_common;
pub mod info_gre;
pub mod info_gre6;

pub use self::{
    gre_common::GreIoFlags, info_gre::InfoGre, info_gre6::InfoGre6,
};
pub use crate::{ErSpanDir, ErSpanVersion};
