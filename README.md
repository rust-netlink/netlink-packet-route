# Rust crate for Netlink Route Protocol

The `netlink-packet-route` crate is designed to abstract Netlink route
protocol([`rtnetlink`][rtnetlink_man]) packet into Rust data types. The goal of
this crate is saving netlink user from reading Kernel Netlink codes.

This crate grouped Netlink route protocol into these modules:
 * `link`: NIC interface, similar to `ip link` command.
 * `address`: IP address, similar to `ip address` command.
 * `addrlabel`: Address label, similar to `ip addrlabel` command.
 * `route`: Route, similar to `ip route` command.
 * `rule`: Route rule, similar to `ip rule` command.
 * `tc`: Traffic control, similar to `tc` command.
 * `neighbour`: Neighbour, similar to `ip neighbour` command.
 * `neighbour_table`: Neighbour table, similar to `ip ntable` command.
 * `nsid`: Namespace, similar to `ip netns` command.
 * `prefix`: Prefix, similar to `ip prefix` command.
 * `stats`: Interface statistics.

Normally, you should use [`rtnetlink`][rtnetlink_url] instead of using this
crate directly.

## Feature flags

Every message family has a cargo feature of the same name: `address`,
`addrlabel`, `link`, `neighbour`, `neighbour-table`, `nsid`, `prefix`,
`route`, `rule`, `stats` and `tc`. All of them are enabled by default through
the `all` feature.

The `link` module additionally splits its largest attributes into
`link-af-spec`, `link-info` and `link-sriov`.

Some features also enable a message family whose shared types they use in
their public APIs:

- `neighbour` and `rule` enable `route` because their public APIs use
  `RouteType`, `RouteProtocol`, and `RouteRealm`.
- `stats` enables `link` because its public API uses `Stats64` and
  `BridgeVlanInfoFlags`.

These transitive dependencies are part of the 1.0 feature contract. They
allow the shared types to keep their existing `route` and `link` paths.

Disabling a family removes its module, its `RouteNetlinkMessage` variants and
its parsing code, unless another enabled feature transitively enables it.
Messages of that family, and any other `RTM_*` type this crate does not know,
are preserved as `RouteNetlinkMessage::Other` with their raw payload in a
`DefaultMessage`. Disabling `link-af-spec`, `link-info` or `link-sriov` makes
the corresponding link attribute parse into `LinkAttribute::Other` instead.
For `IFLA_PROTINFO`, `link-info` enables bridge port decoding and
`link-af-spec` enables IPv6 decoding. Without the corresponding feature,
the attribute is preserved as `LinkAttribute::ProtoInfoUnknown`.

### IPv6 statistics wire layout

Linux 6.15 reordered the `IPSTATS_MIB_*` entries used by
`IFLA_INET6_STATS`. The payload size and leading `IPSTATS_MIB_MAX` count did
not change, so a received netlink packet cannot reveal which layout the
kernel used.

Enable the opt-in `pre-6.15` feature when parsing or emitting IPv6 interface
statistics for a kernel older than Linux 6.15. Leave it disabled for Linux
6.15 and newer kernels. Vendor kernels that backport or revert the UAPI
change must follow the kernel's actual wire layout. The feature is not part
of `default` or `all`.

Cargo features are unified across a dependency graph, while this feature
changes wire semantics. Enable it in the final application, not in a library
that must support both layouts. For mixed-version or captured-packet
processing, use separate builds with the appropriate feature setting.

Apart from `pre-6.15`, the feature split only affects compiled code size;
the default feature set enables every message family. Adding a message
family in a future release is non-breaking because the message enum is
`#[non_exhaustive]`.

## Development
 * Please use `git commit --signoff` to append Signed-off-by trailer to commit
   message.

 * For new source file, please append `// SPDX-License-Identifier: MIT` at
   the beginning with content of license new code to MIT license.

 * No panic is allowed, please use `Result<>` instead of `unwrap()` or
   `expect()`.

 * Please run `cargo fmt` and `cargo clippy` before creating pull request.

 * All struct/enum should be decorated by
   [`#[non_exhaustive]`][non_exhaustive_doc] to preserve
   API backwards compatibility unless explicit approval from maintainer.

 * Unknown netlink attribute should be stored into `Other(DefaultNla)` instead
   of breaking decoding.

 * Please use unit test case to cover the serialize and deserialize of the
   changed netlink attribute. To capture the netlink raw bytes, you may use
   tcpdump/wireshark again the `nlmon` interface. For example:

```bash
modprobe nlmon
ip link add nl0 type nlmon
ip link set nl0 up
tcpdump -i nl0 -w netlink_capture_file.cap
# Then use wireshark to open this `netlink_capture_file.cap`
# Find out the packet you are interested,
# right click -> "Copy" -> "...as Hex Dump".
# You may use https://github.com/cathay4t/hex_to_rust to convert this
# hexdump to rust u8 array
```
 * The integration test(play with linux kernel netlink interface) should be
   placed into `rtnetlink` crate. Current(netlink-packet-route) crate should
   only unit test case only.


 * For certain netlink message which cannot captured by nlmon, please use
   Rust Debug and explain every bits in comment.

 * Optionally, please run `tools/test_cross_build.sh` to make sure your
   code is compilable on other platforms.

[rtnetlink_man]: https://www.man7.org/linux/man-pages/man7/rtnetlink.7.html
[rtnetlink_url]: https://docs.rs/rtnetlink
[non_exhaustive_doc]: https://doc.rust-lang.org/stable/reference/attributes/type_system.html#the-non_exhaustive-attribute
