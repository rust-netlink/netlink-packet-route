# TODO

## Before tagging 1.0.0

### Preserve unsupported TC options without re-wrapping `TCA_OPTIONS`
- For an unsupported qdisc or class kind, parsing stores the complete outer
  `TCA_OPTIONS` NLA in `TcOption::Other`. Emission then writes that NLA as a
  child of another `TCA_OPTIONS`, adding a second header and corrupting the
  packet.
- This affects common kinds such as HTB, netem, sfq, pfifo and bfifo. The
  replacement needs to preserve both scalar option payloads and nested
  sub-attribute payloads without adding an outer header.
- Add exact parse/emit tests using real nlmon captures for pfifo (scalar
  options) and HTB (nested options).

### Make stats parsing message-type aware and support `RTM_SETSTATS`
- `RTM_NEWSTATS` responses and `RTM_GETSTATS` requests use different
  top-level attribute namespaces. In a GET request, attribute type 1 is
  `IFLA_STATS_GET_FILTERS`, not `IFLA_STATS_LINK_64`.
- Because `Stats64::parse` zero-fills short payloads, the current parser can
  silently interpret an `IFLA_STATS_GET_FILTERS` nest as link statistics and
  then emit a malformed request.
- Add request-specific `GetFilters` attributes, including nested per-stat
  masks, and parse them only for `RTM_GETSTATS`.
- Add `RTM_SETSTATS` (95), a `SetStats` message variant and
  `IFLA_STATS_SET_OFFLOAD_XSTATS_L3_STATS` (`u8`) support.
- Add real nlmon request/reply coverage for a filtered `ip stats` request and
  an L3 offload set request.

### Complete typed coverage for current kernel UAPI
- Address: add `IFA_MC_USERS` as a `u32` attribute and
  `IFA_F_GLOBAL` (`0x1000`) as an `AddressFlags` constant.
- Neighbour: add typed `NDA_NH_ID`, `NDA_FDB_EXT_ATTRS`,
  `NDA_NDM_STATE_MASK` and `NDA_NDM_FLAGS_MASK` support.
- Route: add typed `RTA_DEL_REASON`; keep it marked notification-only so it
  cannot accidentally be re-emitted as a request.
- Rule: add `FRA_DSCP`, `FRA_FLOWLABEL`, `FRA_FLOWLABEL_MASK`,
  `FRA_SPORT_MASK`, `FRA_DPORT_MASK` and `FRA_DSCP_MASK` with their correct
  native or big-endian encodings.
- These currently survive as `Other(DefaultNla)` in most paths, but downstream
  callers cannot inspect or construct them semantically.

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
