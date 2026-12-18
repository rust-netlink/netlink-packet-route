// SPDX-License-Identifier: MIT

//! The `netlink-packet-route` crate is designed to abstract Netlink route
//! protocol(`rtnetlink`) packet into Rust data types. The goal of this crate is
//! saving netlink user from reading Kernel Netlink codes.
//!
//! This crate grouped Netlink route protocol into these modules:
//!  * `link`: NIC interface, similar to `ip link` command.
//!  * `address`: IP address, similar to `ip address` command.
//!  * `addrlabel`: Address label, similar to `ip addrlabel` command.
//!  * `route`: Route, similar to `ip route` command.
//!  * `rule`: Route rule, similar to `ip rule` command.
//!  * `tc`: Traffic control, similar to `tc` command.
//!  * `neighbour`: Neighbour, similar to `ip neighbour` command.
//!  * `neighbour_table`: Neighbour table, similar to `ip ntable` command.
//!  * `nsid`: Namespace, similar to `ip netns` command.
//!  * `prefix`: Prefix, similar to `ip prefix` command.
//!  * `stats`: Interface statistics.
//!
//! At the top level of this crate, we also provide:
//!  * [AddressFamily]
//!
//! # Feature flags
//!
//! Every message family above has a cargo feature of the same name, and all of
//! them are enabled by default through the `all` feature.
//!
//! Some features also enable a message family whose shared types they use in
//! their public APIs:
//!
//! - `neighbour` and `rule` enable `route` because their public APIs use
//!   `RouteType`, `RouteProtocol`, and `RouteRealm`.
//! - `stats` enables `link` because its public API uses `Stats64` and
//!   `BridgeVlanInfoFlags`.
//!
//! These transitive dependencies are part of the 1.0 feature contract. They
//! allow the shared types to keep their existing `route` and `link` paths.
//! Disabling a family removes its module, its [`RouteNetlinkMessage`]
//! variants and its parsing code, unless another enabled feature transitively
//! enables it. Messages of that family, and any other `RTM_*` type this crate
//! does not know, are preserved as [`RouteNetlinkMessage::Other`] with the
//! raw payload in a [`DefaultMessage`].
//!
//! The `link` module additionally splits its largest attributes into
//! `link-af-spec`, `link-info` and `link-sriov`. With one of those disabled the
//! corresponding attribute is parsed into `LinkAttribute::Other` instead of
//! being decoded.
//! For `IFLA_PROTINFO`, `link-info` enables bridge port decoding and
//! `link-af-spec` enables IPv6 decoding. Without the corresponding feature,
//! the attribute is preserved as `LinkAttribute::ProtoInfoUnknown`.
//!
//! # IPv6 statistics wire layout
//!
//! Linux 6.15 reordered the `IPSTATS_MIB_*` entries used by
//! `IFLA_INET6_STATS`. The payload size and leading `IPSTATS_MIB_MAX` count
//! did not change, so received netlink packets cannot identify the layout.
//!
//! Enable the opt-in `pre-6.15` feature when parsing or emitting IPv6
//! interface statistics for a kernel older than Linux 6.15. Leave it
//! disabled for Linux 6.15 and newer kernels. Vendor kernels that backport
//! or revert the UAPI change must follow the kernel's actual wire layout.
//! The feature is not part of `default` or `all`.
//!
//! Cargo unifies features across a dependency graph, while this feature
//! changes wire semantics. Enable it in the final application, not in a
//! library that must support both layouts. For mixed-version or
//! captured-packet processing, use separate builds with the appropriate
//! feature setting.
//!
//! Apart from `pre-6.15`, the feature split only affects compiled code size;
//! the default feature set enables every message family.
//!
//! Normally, you should use [`rtnetlink`][rtnetlink_url] instead of using this
//! crate directly.
//!
//! [rtnetlink_url]: https://docs.rs/rtnetlink

#[cfg(feature = "address")]
pub mod address;
mod address_family;
#[cfg(feature = "addrlabel")]
pub mod addrlabel;
#[cfg(feature = "link")]
pub mod link;
#[cfg(feature = "neighbour")]
pub mod neighbour;
#[cfg(feature = "neighbour-table")]
pub mod neighbour_table;
#[cfg(feature = "nsid")]
pub mod nsid;
#[cfg(feature = "prefix")]
pub mod prefix;
#[cfg(feature = "route")]
pub mod route;
#[cfg(feature = "rule")]
pub mod rule;
#[cfg(feature = "stats")]
pub mod stats;
#[cfg(feature = "tc")]
pub mod tc;

mod er_span;
mod message;
mod scope;
#[cfg(all(test, feature = "link"))]
mod tests;

pub(crate) mod ip;

#[cfg(any(target_os = "linux", target_os = "fuchsia", target_os = "android"))]
mod address_family_linux;
#[cfg(any(
    target_os = "linux",
    target_os = "fuchsia",
    target_os = "android"
))]
pub use self::address_family_linux::AddressFamily;

#[cfg(target_os = "freebsd")]
mod address_family_freebsd;
#[cfg(target_os = "freebsd")]
pub use self::address_family_freebsd::AddressFamily;

#[cfg(not(any(
    target_os = "linux",
    target_os = "fuchsia",
    target_os = "freebsd",
    target_os = "android",
)))]
mod address_family_fallback;
// Re-export protocol-independent types from `netlink-packet-core` so that
// `netlink_packet_route::{DefaultMessage, EthernetProtocol}` stay available.
pub use netlink_packet_core::{DefaultMessage, EthernetProtocol};

#[cfg(not(any(
    target_os = "linux",
    target_os = "fuchsia",
    target_os = "freebsd",
    target_os = "android",
)))]
pub use self::address_family_fallback::AddressFamily;
pub use self::{
    er_span::{ErSpanDir, ErSpanVersion},
    ip::IpProtocol,
    message::RouteNetlinkMessage,
    scope::AddressScope,
};

#[cfg(all(test, has_message_family))]
#[macro_use]
extern crate pretty_assertions;

#[cfg(has_bitflags)]
#[macro_use]
extern crate bitflags;
