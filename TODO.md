# TODO

## Before tagging 1.0.0

### Release housekeeping
- Bump `Cargo.toml` from `1.0.0-rc2` to `1.0.0`.
- Require the final `netlink-packet-core = "1.0.0"` and update the
  `netlink-sys` dev dependency when its final release is available.
- Add post-rc2 changes, including `IFLA_PACING_OFFLOAD`, to `CHANGELOG`.
- Re-run `cargo test --all-targets`, the feature-matrix builds and
  `tools/test_cross_build.sh`.
- Gate Linux-only examples/tests for non-Linux targets. `cargo check --lib
  --target x86_64-unknown-freebsd` passes, while `--all-targets` currently
  fails in examples that use Linux-only `AddressFamily::Bridge` and
  `netlink-sys::Socket::connect`.
