// SPDX-License-Identifier: MIT
use netlink_packet_core::{Emitable, NlaBuffer, Parseable};

use crate::tc::{
    TcAction, TcActionAttribute, TcActionFlags, TcActionFlagsWithSelector,
    TcActionGeneric, TcActionHwStatsFlags, TcActionHwStatsWithSelector,
    TcActionList, TcActionType, TcStats2, TcStatsBasic,
};

#[test]
fn tc_action_generic_parse_back() {
    let orig = TcActionGeneric {
        index: 1,
        capab: 2,
        action: TcActionType::Reclassify,
        refcnt: 3,
        bindcnt: 4,
    };
    let mut buffer = Vec::new();
    orig.emit(&mut buffer).unwrap();
    let parsed = TcActionGeneric::parse(&buffer).unwrap();
    assert_eq!(orig, parsed);
}

#[test]
fn tc_action_parse_back_minimal() {
    let orig = TcAction {
        attributes: vec![TcActionAttribute::Kind("example".into())],
    };
    let mut buffer = Vec::new();
    TcActionList::from(std::slice::from_ref(&orig))
        .emit(&mut buffer)
        .unwrap();
    let parsed =
        TcAction::parse(&NlaBuffer::new(buffer.as_slice()).unwrap()).unwrap();
    assert_eq!(orig, parsed);
}

#[test]
fn tc_action_parse_back_example() {
    let orig = TcAction {
        attributes: vec![
            TcActionAttribute::Kind("example".into()),
            TcActionAttribute::Index(1),
            TcActionAttribute::Cookie(vec![1, 2, 3, 4, 5, 6, 7, 8]),
            TcActionAttribute::Flags(TcActionFlagsWithSelector::new(
                TcActionFlags::SkipHw,
            )),
            TcActionAttribute::HwStats(TcActionHwStatsWithSelector::new(
                TcActionHwStatsFlags::Immediate,
            )),
            TcActionAttribute::UsedHwStats(
                TcActionHwStatsWithSelector::new_with_selector(
                    TcActionHwStatsFlags::Delayed,
                    TcActionHwStatsFlags::Immediate,
                ),
            ),
            TcActionAttribute::InHwCount(99),
            TcActionAttribute::Stats(vec![
                TcStats2::Basic(TcStatsBasic {
                    bytes: 1,
                    packets: 2,
                }),
                TcStats2::BasicHw(TcStatsBasic {
                    bytes: 3,
                    packets: 4,
                }),
            ]),
            TcActionAttribute::Options(vec![]),
        ],
    };
    let mut buffer = Vec::new();
    TcActionList::from(std::slice::from_ref(&orig))
        .emit(&mut buffer)
        .unwrap();
    let parsed =
        TcAction::parse(&NlaBuffer::new(buffer.as_slice()).unwrap()).unwrap();
    assert_eq!(orig, parsed);
}
