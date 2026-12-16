# TODO

## Before tagging 1.0.0

### Fix SIT `IFLA_IPTUN_FLAGS` endianness
- `InfoIpTunnel::Ipv6SitFlags` currently parses and emits the SIT flags as
  native-endian `u16`
  (`src/link/link_info/iptunnel.rs`, `parse_u16`/`append_u16`).
- The kernel uses `nla_get_be16()` in
  `net/ipv4/ip_tunnel_core.c:ip_tunnel_netlink_parms()` and
  `nla_put_be16()` in `net/ipv6/sit.c:ipip6_fill_info()`, so the value is
  big-endian on the wire.
- Switch `Ipv6SitFlags` to `parse_u16_be`/`append_u16_be`.
- The existing test in `src/link/tests/iptunnel.rs` uses an iproute2 request
  capture (`01 00`) instead of a kernel-emitted dump (`00 01`). Replace it
  with a real nlmon capture of a SIT device dump and compare the complete
  emitted packet, not only the two-byte payload.

### Reject oversized `Seg6Header` segment lists
- `Seg6Header::emit_value()` in `src/route/seg6.rs` only rejects zero
  segments and casts the segment count and `hdrlen` to `u8`.
- `RplSrh` and `Seg6LocalSrh` already use
  `srh_segment_count()` (`src/route/ipv6_routing.rs`), which enforces 1..=127
  segments; `Seg6Header` should use the same helper.
- Also account for the 40-byte HMAC TLV when checking the maximum SRH length;
  with HMAC enabled the maximum number of segments is lower than 127.
- Add emit tests for 0, 127 and 128 segments, with and without HMAC.

### Fix examples for `netlink-sys` 1.0.0-rc3
- `cargo test --all-features --all-targets` fails to compile the examples
  because `netlink_sys::Socket::new()` now takes `i32`, while the examples pass
  `NETLINK_ROUTE as isize` (for example `examples/dump_routes.rs:12`).
- Update the examples to pass the `i32` constant directly.
- Update the `netlink-sys` dev-dependency from `1.0.0-rc2` to the final release
  when it is available, and re-run `--all-targets`.

## Release housekeeping
- Bump `Cargo.toml` from `1.0.0-rc2` to `1.0.0`.
- Add the post-rc2 changes, including all API breaks, to `CHANGELOG`.
- Re-run `cargo test --all-features --all-targets`, the feature-matrix builds
  and `tools/test_cross_build.sh`.
