// SPDX-License-Identifier: MIT
use netlink_packet_core::{Nla, NlaBuffer, Parseable, ParseableParametrized};

use crate::{
    neighbour::{
        NeighbourAttribute, NeighbourFdbActivityNotifyFlags,
        NeighbourFdbExtAttribute, NeighbourFlags, NeighbourState,
    },
    AddressFamily,
};

#[test]
fn test_neighbour_nh_id() {
    let raw = [0x08, 0x00, 0x0d, 0x00, 0x2a, 0x00, 0x00, 0x00];
    let parsed = NeighbourAttribute::parse_with_param(
        &NlaBuffer::new(&raw).unwrap(),
        AddressFamily::Bridge,
    )
    .unwrap();
    assert_eq!(parsed, NeighbourAttribute::NhId(42));

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

#[test]
fn test_neighbour_delete_bulk_masks() {
    let state_raw = [0x06, 0x00, 0x10, 0x00, 0x05, 0x00, 0x00, 0x00];
    let state = NeighbourAttribute::parse_with_param(
        &NlaBuffer::new(&state_raw).unwrap(),
        AddressFamily::Bridge,
    )
    .unwrap();
    assert_eq!(
        state,
        NeighbourAttribute::NdmStateMask(
            NeighbourState::Incomplete | NeighbourState::Stale
        )
    );
    let mut emitted = Vec::new();
    state.emit(&mut emitted).unwrap();
    assert_eq!(emitted, state_raw);

    let flags_raw = [0x05, 0x00, 0x11, 0x00, 0x03, 0x00, 0x00, 0x00];
    let flags = NeighbourAttribute::parse_with_param(
        &NlaBuffer::new(&flags_raw).unwrap(),
        AddressFamily::Bridge,
    )
    .unwrap();
    assert_eq!(
        flags,
        NeighbourAttribute::NdmFlagsMask(
            NeighbourFlags::Use | NeighbourFlags::Own
        )
    );
    let mut emitted = Vec::new();
    flags.emit(&mut emitted).unwrap();
    assert_eq!(emitted, flags_raw);
}

#[test]
fn test_neighbour_fdb_ext_attrs() {
    let raw = [
        0x10, 0x00, 0x0e, 0x80, // NDA_FDB_EXT_ATTRS | NLA_F_NESTED
        0x05, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, // ACTIVITY_NOTIFY
        0x04, 0x00, 0x02, 0x00, // DONT_REFRESH
    ];
    let expected = NeighbourAttribute::FdbExtAttrs(vec![
        NeighbourFdbExtAttribute::ActivityNotify(
            NeighbourFdbActivityNotifyFlags::Notify
                | NeighbourFdbActivityNotifyFlags::Inactive,
        ),
        NeighbourFdbExtAttribute::DontRefresh,
    ]);

    let parsed = NeighbourAttribute::parse_with_param(
        &NlaBuffer::new(&raw).unwrap(),
        AddressFamily::Bridge,
    )
    .unwrap();
    assert_eq!(parsed, expected);
    assert_eq!(parsed.kind(), 14 | 0x8000);

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

#[test]
fn test_neighbour_fdb_activity_notify_preserves_unknown_bits() {
    let raw = [0x05, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00];
    let expected = NeighbourFdbExtAttribute::ActivityNotify(
        NeighbourFdbActivityNotifyFlags::from_bits_retain(0x80),
    );

    let parsed =
        NeighbourFdbExtAttribute::parse(&NlaBuffer::new(&raw).unwrap())
            .unwrap();
    assert_eq!(parsed, expected);

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}
