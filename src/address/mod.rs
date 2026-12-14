// SPDX-License-Identifier: MIT

mod addr_flags;
mod attribute;
mod cache_info;
mod message;

#[cfg(test)]
mod tests;

pub use self::{
    addr_flags::{AddressFlags, AddressHeaderFlags},
    attribute::{AddressAttribute, AddressProtocol},
    cache_info::AddressCacheInfo,
    message::{AddressHeader, AddressMessage},
};
pub use crate::AddressScope;
