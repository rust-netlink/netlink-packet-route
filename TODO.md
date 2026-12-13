# TODO

## Before tagging 1.0.0

### Parse `RTM_NEWLINKPROP` and `RTM_DELLINKPROP`
- `RouteNetlinkMessage::parse_with_param` handles `RTM_NEWLINK`, `RTM_GETLINK`,
  `RTM_DELLINK` and `RTM_SETLINK`, but not `RTM_NEWLINKPROP` (108) or
  `RTM_DELLINKPROP` (109), even though `NewLinkProp` and `DelLinkProp`
  variants exist.
- Add both message types to the link parse arm and add
  `is_new_link_prop` / `is_del_link_prop` helpers.
- Add a test using a real nlmon capture if one can be produced.

### Add constructors for remaining non-exhaustive public types
- `LinkPhysId`: add `new` and/or `Default`.
- `BridgeMstEntry`: add `new`.
- `BridgeCfm*` value structs (`BridgeCfmMepCreate`, `BridgeCfmMepConfig`,
  `BridgeCfmCcConfig`, `BridgeCfmCcRdi`, `BridgeCfmCcCcmTx`,
  `BridgeCfmCcPeerMep`, `BridgeCfmMepStatus`, `BridgeCfmCcPeerStatus`):
  add constructors and/or `Default`.
- `RouteCacheInfo`, `RouteMfcStats`, `NeighbourCacheInfo`,
  `NeighbourTableConfig`, `NeighbourTableStats` and `Inet6CacheInfo`:
  add `Default` or `new`.
- Empty TC marker structs (`TcActionMirror`, `TcActionNat`,
  `TcActionTunnelKey`, `TcFilterBpf`, `TcFilterU32`, `TcFilterFlower`,
  `TcFilterMatchAll`, `TcQdiscFqCodel`, `TcQdiscIngress`): add `Default` or
  make them unit structs so downstream code can construct them.
- Add a downstream-style compile test that constructs these public types.

### Make TC `KIND` constants consistent
- `TcActionNat::KIND`, `TcQdiscFqCodel::KIND` and `TcQdiscIngress::KIND` are
  currently `pub(crate)`, while the other action/filter marker `KIND`
  constants are public.
- Make them public and test that all marker `KIND` constants are accessible.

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
