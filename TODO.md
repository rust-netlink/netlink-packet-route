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

### NUL-terminate `TCA_ROOT_EXT_WARN_MSG`
- `TcActionMessageAttribute::RootExtWarnMsg` currently emits only the string
  bytes. The kernel creates this attribute with `nla_put_string()`, so the
  emitted NLA must include its terminating NUL.
- The existing semantic parse-back test hides this because it does not compare
  the emitted bytes. Add a wire-level assertion or a real action-error capture.

### Parse `TCA_KIND` before kind-dependent TC attributes
- `VecTcAttribute::parse` starts with an empty kind and updates it only after
  parsing each TLV. A valid message with `TCA_OPTIONS` before `TCA_KIND`
  therefore loses typed option decoding.
- Pre-scan the top-level TLAs for `TCA_KIND` before parsing options while
  preserving the original attribute order. Cover this by reordering TLAs from
  a real u32 or flower capture.

### Decode WEXT association event data from the IE offset
- `WirelessEvent` treats `IW_EV_LCP_LEN` as the complete header for
  `IWEVASSOCREQIE` and `IWEVASSOCRESPIE`. Those events use an `iw_point`
  header, so the actual IE stream starts after the type-specific padding.
- On a 64-bit capture, IEs start at byte 16 rather than byte 8. The current
  parser includes the `iw_point` length and flags in `AssociateRequest` /
  `AssociateResponse`, and emission writes an empty `iw_point` header before
  supplied IEs.
- Update both offsets and the emitted `iw_point.length`/padding. Correct the
  existing real nlmon tests to compare the actual IE bytes and full wire
  packet.

### Fix link attribute wire type and value mismatches
- `NetkitPolicy::from(u32)` does not map `NETKIT_REDIRECT` (7), so a valid
  redirect policy becomes `Other(7)`.
- `LinkXdp::ExpectedFd` is modeled as `u32`, but the kernel policy is
  `NLA_S32`; valid requests can carry `-1`. Use a signed FD and add a negative
  FD round-trip test.
- `LinkAttribute::ProtoDownReason` loses `NLA_F_NESTED` during emission.
  The kernel and iproute2 create it as a nested attribute.
- `LinkAttribute::ProtoInfoInet6` always adds `NLA_F_NESTED`, while the IPv6
  dump path uses a bare `IFLA_PROTINFO`. Emit the flag only for the bridge
  variant.
- AMT local, remote and discovery addresses are typed as generic `IpAddr`,
  allowing 16-byte IPv6 values where the kernel requires 4-byte IPv4
  addresses. Restrict these variants to `Ipv4Addr` or reject IPv6 on emission.

### Preserve unknown `LinkLayerType` and `VlanProtocol` values
- Unknown `ARPHRD_*` values are currently converted to `Void`, and unknown
  VLAN EtherTypes to `Ieee8021Q`. Parsing a packet from a newer kernel can
  therefore change the value when it is emitted again.
- Add `Other(u16)` variants and round-trip unknown wire values without
  normalization.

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

### Reject IPv4 payloads in `IFAL_ADDRESS`
- `AddrLabelAttribute::Address` uses `IpAddr`, accepts a 4-byte payload and
  emits one for `IpAddr::V4`.
- The kernel requires `AF_INET6` and an exact 16-byte `struct in6_addr` for
  `IFAL_ADDRESS`. Use `Ipv6Addr`, or reject IPv4 in both parsing and emission.

### Keep `RTA_CACHEINFO.rta_expires` signed
- The kernel UAPI declares `rta_expires` as `__s32` and deliberately emits
  negative values for expired routes.
- `RouteCacheInfo.expires` and its wire buffer currently use `u32`, exposing
  negative expirations as large positive values. Change them to `i32` and add
  a negative-expiry capture/round-trip test.

### Reject malformed MPLS label stacks
- `VecMplsLabel::parse` consumes complete four-byte labels and silently drops
  any trailing 1-3 bytes. This affects `RTA_NEWDST` and
  `MPLS_IPTUNNEL_DST`.
- Return a decode error unless the payload length is a nonzero multiple of
  four. Add invalid-length tests for route and multipath attributes.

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
