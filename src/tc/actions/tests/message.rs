// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    DefaultNla, EmitWriter, Emitable, NetlinkHeader, NetlinkMessage,
    NetlinkPayload, Nla, NlaBuffer, Parseable, NLM_F_ROOT,
};

use crate::{
    tc::{
        actions::{
            message::{
                TcActionMessage, TcActionMessageAttribute,
                TcActionMessageAttribute::{
                    Actions, Flags, RootCount, RootExtWarnMsg, RootTimeDelta,
                },
                TcActionMessageFlags, TcActionMessageFlagsWithSelector,
            },
            TcActionMessageHeader,
        },
        TcAction,
        TcActionAttribute::{Cookie, FlushCount, Index, Kind},
    },
    AddressFamily, RouteNetlinkMessage,
};

mod mirror {
    use netlink_packet_core::Parseable;

    use crate::{
        tc::{
            actions::{
                message::{
                    TcActionMessage,
                    TcActionMessageAttribute::{Actions, RootCount},
                },
                TcActionMessageHeader,
            },
            TcAction,
            TcActionAttribute::{InHwCount, Kind, Options, Stats, UsedHwStats},
            TcActionGeneric, TcActionHwStatsFlags, TcActionHwStatsWithSelector,
            TcActionMirrorOption::{Params, Tm},
            TcActionOption::Mirror,
            TcActionType::{Pipe, Stolen},
            TcMirror,
            TcMirrorActionType::{EgressRedir, IngressMirror},
            TcStats2::{Basic, BasicHw, Queue},
            TcStatsBasic, TcStatsQueue, TcTimestamp,
        },
        AddressFamily,
    };

    /// Captured `TcActionMessage` examples used for testing.
    mod message {

        /// Capture of request message for
        ///
        /// ```bash
        /// tc actions add action mirred egress redirect dev lo index 1
        /// ```
        pub(super) const CREATE1: &[u8] = &[
            0x00, 0x00, 0x00, 0x00, 0x38, 0x00, 0x01, 0x00, 0x34, 0x00, 0x01,
            0x00, 0x0b, 0x00, 0x01, 0x00, 0x6d, 0x69, 0x72, 0x72, 0x65, 0x64,
            0x00, 0x00, 0x24, 0x00, 0x02, 0x80, 0x20, 0x00, 0x02, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x01, 0x00, 0x00, 0x00,
        ];
        /// Capture of request message for
        ///
        /// ```bash
        /// tc actions add action mirred ingress mirror dev lo index 2
        /// ```
        pub(super) const CREATE2: &[u8] = &[
            0x00, 0x00, 0x00, 0x00, 0x38, 0x00, 0x01, 0x00, 0x34, 0x00, 0x01,
            0x00, 0x0b, 0x00, 0x01, 0x00, 0x6d, 0x69, 0x72, 0x72, 0x65, 0x64,
            0x00, 0x00, 0x24, 0x00, 0x02, 0x80, 0x20, 0x00, 0x02, 0x00, 0x02,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00,
            0x00, 0x01, 0x00, 0x00, 0x00,
        ];
        /// Capture of request message for
        ///
        /// ```bash
        /// tc actions list action mirred
        /// ```
        ///
        /// after the messages in [`CREATE1`] and [`CREATE2`] have been added.
        pub(super) const LIST: &[u8] = &[
            0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x02, 0x00, 0x00,
            0x00, 0x64, 0x01, 0x01, 0x00, 0xb0, 0x00, 0x00, 0x00, 0x0b, 0x00,
            0x01, 0x00, 0x6d, 0x69, 0x72, 0x72, 0x65, 0x64, 0x00, 0x00, 0x44,
            0x00, 0x04, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x14, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18,
            0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x0c, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00,
            0x00, 0x00, 0x08, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48,
            0x00, 0x02, 0x00, 0x20, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00,
            0x00, 0x00, 0x24, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0xb0, 0x00, 0x01, 0x00, 0x0b, 0x00,
            0x01, 0x00, 0x6d, 0x69, 0x72, 0x72, 0x65, 0x64, 0x00, 0x00, 0x44,
            0x00, 0x04, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x14, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18,
            0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x0c, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00,
            0x00, 0x00, 0x08, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48,
            0x00, 0x02, 0x00, 0x20, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00,
            0x00, 0x00, 0x24, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00,
        ];
    }

    #[test]
    fn parse_message1_create() {
        let expected = TcActionMessage {
            header: TcActionMessageHeader {
                family: AddressFamily::Unspec,
            },
            attributes: vec![Actions(vec![TcAction {
                attributes: vec![
                    Kind("mirred".into()),
                    Options(vec![Mirror(Params(TcMirror {
                        generic: TcActionGeneric {
                            index: 1,
                            capab: 0,
                            action: Stolen,
                            refcnt: 0,
                            bindcnt: 0,
                        },
                        eaction: EgressRedir,
                        ifindex: 1,
                    }))]),
                ],
            }])],
        };

        let parsed = TcActionMessage::parse(message::CREATE1).unwrap();
        assert_eq!(parsed, expected);
    }

    #[test]
    fn parse_message2_create() {
        let expected = TcActionMessage {
            header: TcActionMessageHeader {
                family: AddressFamily::Unspec,
            },
            attributes: vec![Actions(vec![TcAction {
                attributes: vec![
                    Kind("mirred".into()),
                    Options(vec![Mirror(Params(TcMirror {
                        generic: TcActionGeneric {
                            index: 2,
                            capab: 0,
                            action: Pipe,
                            refcnt: 0,
                            bindcnt: 0,
                        },
                        eaction: IngressMirror,
                        ifindex: 1,
                    }))]),
                ],
            }])],
        };

        let buf = message::CREATE2;
        let parsed = TcActionMessage::parse(buf).unwrap();
        assert_eq!(parsed, expected);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn parse_message3_list() {
        let expected = TcActionMessage {
            header: TcActionMessageHeader {
                family: AddressFamily::Unspec,
            },
            attributes: vec![
                RootCount(2),
                Actions(vec![
                    TcAction {
                        attributes: vec![
                            Kind("mirred".into()),
                            Stats(vec![
                                Basic(TcStatsBasic {
                                    bytes: 0,
                                    packets: 0,
                                }),
                                BasicHw(TcStatsBasic {
                                    bytes: 0,
                                    packets: 0,
                                }),
                                Queue(TcStatsQueue {
                                    qlen: 0,
                                    backlog: 0,
                                    drops: 0,
                                    requeues: 0,
                                    overlimits: 0,
                                }),
                            ]),
                            UsedHwStats(TcActionHwStatsWithSelector {
                                flags: TcActionHwStatsFlags::empty(),
                                selector: TcActionHwStatsFlags::Immediate
                                    | TcActionHwStatsFlags::Delayed,
                            }),
                            InHwCount(0),
                            Options(vec![
                                Mirror(Params(TcMirror {
                                    generic: TcActionGeneric {
                                        index: 1,
                                        capab: 0,
                                        action: Stolen,
                                        refcnt: 1,
                                        bindcnt: 0,
                                    },
                                    eaction: EgressRedir,
                                    ifindex: 1,
                                })),
                                Mirror(Tm(TcTimestamp {
                                    install: 0,
                                    lastuse: 0,
                                    expires: 0,
                                    firstuse: 0,
                                })),
                            ]),
                        ],
                    },
                    TcAction {
                        attributes: vec![
                            Kind("mirred".into()),
                            Stats(vec![
                                Basic(TcStatsBasic {
                                    bytes: 0,
                                    packets: 0,
                                }),
                                BasicHw(TcStatsBasic {
                                    bytes: 0,
                                    packets: 0,
                                }),
                                Queue(TcStatsQueue {
                                    qlen: 0,
                                    backlog: 0,
                                    drops: 0,
                                    requeues: 0,
                                    overlimits: 0,
                                }),
                            ]),
                            UsedHwStats(TcActionHwStatsWithSelector {
                                flags: TcActionHwStatsFlags::empty(),
                                selector: TcActionHwStatsFlags::Immediate
                                    | TcActionHwStatsFlags::Delayed,
                            }),
                            InHwCount(0),
                            Options(vec![
                                Mirror(Params(TcMirror {
                                    generic: TcActionGeneric {
                                        index: 2,
                                        capab: 0,
                                        action: Pipe,
                                        refcnt: 1,
                                        bindcnt: 0,
                                    },
                                    eaction: IngressMirror,
                                    ifindex: 1,
                                })),
                                Mirror(Tm(TcTimestamp {
                                    install: 0,
                                    lastuse: 0,
                                    expires: 0,
                                    firstuse: 0,
                                })),
                            ]),
                        ],
                    },
                ]),
            ],
        };
        let parsed = TcActionMessage::parse(message::LIST).unwrap();
        assert_eq!(parsed, expected);
    }
}

#[test]
fn tc_action_message_attribute_parse_back_blank_actions() {
    let orig = Actions(vec![]);
    let mut buffer = Vec::new();
    orig.emit(&mut buffer).unwrap();
    let parsed = TcActionMessageAttribute::parse(
        &NlaBuffer::new(buffer.as_slice()).unwrap(),
    )
    .unwrap();
    assert_eq!(orig, parsed);
}

#[test]
fn tc_action_message_attribute_parse_back_example_action() {
    let orig = Actions(vec![TcAction {
        attributes: vec![Kind("example".into())],
    }]);
    let mut buffer = Vec::new();
    orig.emit(&mut buffer).unwrap();
    let parsed = TcActionMessageAttribute::parse(
        &NlaBuffer::new(buffer.as_slice()).unwrap(),
    )
    .unwrap();
    assert_eq!(orig, parsed);
}

#[test]
fn tc_action_message_attribute_parse_back_multiple_example_action() {
    let orig = Actions(vec![
        TcAction {
            attributes: vec![Kind("example1".into())],
        },
        TcAction {
            attributes: vec![
                Kind("example2".into()),
                Index(42),
                Cookie(vec![1, 2, 3, 4, 5, 6]),
            ],
        },
    ]);
    let mut buffer = Vec::new();
    orig.emit(&mut buffer).unwrap();
    let outer = NlaBuffer::new(buffer.as_slice()).unwrap();
    let slot_kinds = outer
        .nlas()
        .unwrap()
        .map(|nla| nla.kind_bare())
        .collect::<Vec<_>>();
    assert_eq!(slot_kinds, vec![1, 2]);
    let parsed = TcActionMessageAttribute::parse(&outer).unwrap();
    assert_eq!(orig, parsed);
}

#[test]
fn tc_action_message_flags_parse_back_default() {
    let orig = TcActionMessageFlagsWithSelector::default();
    let mut buffer = Vec::new();
    orig.emit(&mut buffer).unwrap();
    let parsed = TcActionMessageFlagsWithSelector::parse(
        &NlaBuffer::new(buffer.as_slice()).unwrap(),
    )
    .unwrap();
    assert_eq!(orig, parsed);
}

#[test]
fn tc_action_message_flags_parse_back_example_value() {
    let orig = TcActionMessageFlagsWithSelector {
        flags: TcActionMessageFlags::LargeDump
            | TcActionMessageFlags::TerseDump,
        selector: TcActionMessageFlags::LargeDump,
    };
    let mut buffer = Vec::new();
    orig.emit(&mut buffer).unwrap();
    let parsed = TcActionMessageFlagsWithSelector::parse(
        &NlaBuffer::new(buffer.as_slice()).unwrap(),
    )
    .unwrap();
    assert_eq!(orig, parsed);
}

#[test]
fn tc_action_message_flags_preserve_unknown_bits() {
    let unknown = TcActionMessageFlags::from_bits_retain(0x8000_0000);
    let orig = TcActionMessageFlagsWithSelector {
        flags: unknown,
        selector: unknown,
    };
    let mut buffer = Vec::new();
    orig.emit(&mut buffer).unwrap();
    let parsed = TcActionMessageFlagsWithSelector::parse(
        &NlaBuffer::new(buffer.as_slice()).unwrap(),
    )
    .unwrap();
    assert_eq!(orig, parsed);
    assert_eq!(parsed.flags.bits(), 0x8000_0000);
    assert_eq!(parsed.selector.bits(), 0x8000_0000);
}

#[test]
fn tc_action_message_parse_back_default() {
    let orig = TcActionMessage::default();
    let mut buffer = Vec::new();
    orig.emit(&mut buffer).unwrap();
    let parsed = TcActionMessage::parse(buffer.as_slice()).unwrap();
    assert_eq!(orig, parsed);
}

#[test]
fn tc_action_message_parse_back_example_value() {
    let orig = TcActionMessage {
        header: TcActionMessageHeader {
            family: AddressFamily::Alg,
        },
        attributes: vec![
            Flags(TcActionMessageFlagsWithSelector {
                flags: TcActionMessageFlags::LargeDump,
                selector: TcActionMessageFlags::LargeDump,
            }),
            RootCount(42),
            RootTimeDelta(43),
            RootExtWarnMsg("hello".to_string()),
            TcActionMessageAttribute::Other(DefaultNla::new(
                99,
                vec![1, 2, 3, 4],
            )),
        ],
    };
    let mut buffer = Vec::new();
    orig.emit(&mut buffer).unwrap();
    let parsed = TcActionMessage::parse(buffer.as_slice()).unwrap();
    assert_eq!(orig, parsed);
}

#[test]
fn tc_action_root_time_delta_native_byte_order() {
    // TCA_ROOT_TIME_DELTA is an NLA_U32 attribute: the kernel reads it with
    // nla_get_u32(), i.e. in native byte order. The payload must therefore be
    // the native-endian bytes of the value, not big-endian.
    let value = 0x12345678u32;
    let attr = RootTimeDelta(value);

    let mut payload = Vec::new();
    let mut writer = EmitWriter::new(&mut payload);
    attr.emit_value(&mut writer).unwrap();
    assert_eq!(payload, value.to_ne_bytes());

    let mut raw = Vec::new();
    raw.extend_from_slice(&8u16.to_ne_bytes());
    raw.extend_from_slice(&attr.kind().to_ne_bytes());
    raw.extend_from_slice(&value.to_ne_bytes());
    let buf = NlaBuffer::new(&raw).unwrap();
    assert_eq!(
        TcActionMessageAttribute::parse(&buf).unwrap(),
        RootTimeDelta(value)
    );
}

#[test]
fn tc_action_root_ext_warn_msg_is_nul_terminated() {
    // The kernel creates TCA_ROOT_EXT_WARN_MSG with nla_put_string(), which
    // includes the terminating NUL.
    let attr = RootExtWarnMsg("hello".to_string());
    let mut raw = Vec::new();
    attr.emit(&mut raw).unwrap();
    assert_eq!(
        raw,
        vec![
            0x0a, 0x00, // length = 10
            0x05, 0x00, // type = 5 = TCA_ROOT_EXT_WARN_MSG
            b'h', b'e', b'l', b'l', b'o', 0x00, // "hello\0"
            0x00, 0x00, // NLA padding
        ]
    );
    assert_eq!(
        TcActionMessageAttribute::parse(&NlaBuffer::new(&raw).unwrap())
            .unwrap(),
        attr
    );
}

// nlmon capture of the kernel `RTM_DELACTION` reply on Linux 7.3.8 for
// `tc -echo actions flush action gact`, after:
//
//      tc actions add action gact pass index 1 cookie aabbccdd
//      tc actions add action gact drop index 2
//      tc actions del action gact index 2
#[test]
#[cfg(not(target_endian = "big"))]
fn test_parsing_action_flush_reply() {
    let raw = vec![
        0x30, 0x00, 0x00, 0x00, // length 48
        0x31, 0x00, // RTM_DELACTION 49
        0x00, 0x01, // flags NLM_F_ROOT
        0x3f, 0x25, 0x22, 0x6b, // sequence number
        0x01, 0xbd, 0x04, 0x00, // port number
        0x00, 0x00, 0x00, 0x00, // AF_UNSPEC and padding
        0x1c, 0x00, // length 28
        0x01, 0x00, // TCA_ACT_TAB 1
        0x18, 0x00, // length 24
        0x00, 0x00, // action slot 0
        0x09, 0x00, // length 9
        0x01, 0x00, // TCA_KIND 1
        0x67, 0x61, 0x63, 0x74, 0x00, // 'gact\0'
        0x00, 0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x06, 0x00, // TCA_FCNT 6
        0x01, 0x00, 0x00, 0x00, // 1 action flushed
    ];

    let mut header = NetlinkHeader::default();
    header.length = 48;
    header.message_type = 49;
    header.flags = NLM_F_ROOT;
    header.sequence_number = 0x6b22_253f;
    header.port_number = 0x0004_bd01;

    let expected = NetlinkMessage::new(
        header,
        NetlinkPayload::from(RouteNetlinkMessage::DelAction(TcActionMessage {
            header: TcActionMessageHeader {
                family: AddressFamily::Unspec,
            },
            attributes: vec![Actions(vec![TcAction {
                attributes: vec![Kind("gact".into()), FlushCount(1)],
            }])],
        })),
    );

    assert_eq!(expected, NetlinkMessage::deserialize(&raw).unwrap());

    // The flush reply uses slot 0; emission assigns 1-based slots.
    let mut normalized = raw.clone();
    normalized[26..28].copy_from_slice(&1u16.to_ne_bytes());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, normalized);
}
