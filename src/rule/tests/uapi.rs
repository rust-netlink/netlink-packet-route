// SPDX-License-Identifier: MIT
use netlink_packet_core::{Nla, NlaBuffer, Parseable};

use crate::rule::RuleAttribute;

#[test]
fn test_rule_dscp_and_port_masks() {
    let dscp = vec![
        0x05, 0x00, 0x19, 0x00, 46, 0x00, 0x00, 0x00, // FRA_DSCP
    ];
    let dscp_mask = vec![
        0x05, 0x00, 0x1e, 0x00, 0xfc, 0x00, 0x00, 0x00, // FRA_DSCP_MASK
    ];

    let mut sport_mask = vec![
        0x06, 0x00, 0x1c, 0x00, // FRA_SPORT_MASK
    ];
    sport_mask.extend_from_slice(&0x00ffu16.to_ne_bytes());
    sport_mask.extend_from_slice(&[0x00, 0x00]);

    let mut dport_mask = vec![
        0x06, 0x00, 0x1d, 0x00, // FRA_DPORT_MASK
    ];
    dport_mask.extend_from_slice(&0xff00u16.to_ne_bytes());
    dport_mask.extend_from_slice(&[0x00, 0x00]);

    for (raw, expected) in [
        (dscp, RuleAttribute::Dscp(46)),
        (dscp_mask, RuleAttribute::DscpMask(0xfc)),
        (sport_mask, RuleAttribute::SourcePortMask(0x00ff)),
        (dport_mask, RuleAttribute::DestinationPortMask(0xff00)),
    ] {
        let parsed =
            RuleAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
        assert_eq!(parsed, expected);

        let mut emitted = Vec::new();
        parsed.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw);
    }
}

#[test]
fn test_rule_flowlabel_big_endian() {
    for (raw, expected) in [
        (
            vec![0x08, 0x00, 0x1a, 0x00, 0x12, 0x34, 0x56, 0x78],
            RuleAttribute::Flowlabel(0x1234_5678),
        ),
        (
            vec![0x08, 0x00, 0x1b, 0x00, 0x00, 0x0f, 0xff, 0xff],
            RuleAttribute::FlowlabelMask(0x000f_ffff),
        ),
    ] {
        let parsed =
            RuleAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
        assert_eq!(parsed, expected);

        let mut emitted = Vec::new();
        parsed.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw);
    }
}
