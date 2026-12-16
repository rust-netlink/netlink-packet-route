// SPDX-License-Identifier: MIT
use netlink_packet_core::{Emitable, Nla, NlaBuffer, Parseable};

use crate::{
    tc::{
        TcAttribute, TcFqCodelClStats, TcFqCodelQdStats, TcFqCodelXstats,
        TcHandle, TcHeader, TcMessage, TcOption, TcQdiscFqCodelOption, TcStats,
        TcStats2, TcStatsBasic, TcStatsQueue, TcXstats,
    },
    AddressFamily,
};

// Setup:
//  * Connect a OpenVPN
//
// Capture nlmon of this command:
//
//      tc -s qdisc show dev openvpn0
//
// Raw packet modification:
//   * rtnetlink header removed.
#[test]
fn test_get_qdisc_fq_codel() {
    let raw = vec![
        0x00, // AF_UNSPEC
        0x00, 0x00, 0x00, // padding
        0x1c, 0x00, 0x00, 0x00, // iface index: 28
        0x00, 0x00, 0x00, 0x00, // handle 0:0 (TC_H_UNSPEC)
        0xff, 0xff, 0xff, 0xff, // parent u32::MAX (TC_H_ROOT)
        0x02, 0x00, 0x00, 0x00, // info(refcount): 2
        0x0d, 0x00, // length 13
        0x01, 0x00, // TCA_KIND
        0x66, 0x71, 0x5f, 0x63, 0x6f, 0x64, 0x65, 0x6c, 0x00, 0x00, 0x00, 0x00,
        // "fq_codel\0" and 3 bytes pad
        0x44, 0x00, // length 68
        0x02, 0x00, // TCA_OPTIONS for `fq_codel`
        0x08, 0x00, // length 8
        0x01, 0x00, // TCA_FQ_CODEL_TARGET
        0x87, 0x13, 0x00, 0x00, // 4999
        0x08, 0x00, // length 8
        0x02, 0x00, // TCA_FQ_CODEL_LIMIT
        0x00, 0x28, 0x00, 0x00, // 10240
        0x08, 0x00, // length 8
        0x03, 0x00, // TCA_FQ_CODEL_INTERVAL
        0x9f, 0x86, 0x01, 0x00, // 99999
        0x08, 0x00, // length 8
        0x04, 0x00, // TCA_FQ_CODEL_ECN
        0x01, 0x00, 0x00, 0x00, // 1
        0x08, 0x00, // length 8
        0x06, 0x00, // TCA_FQ_CODEL_QUANTUM
        0x3c, 0x05, 0x00, 0x00, // 1340
        0x08, 0x00, // length 8
        0x08, 0x00, // TCA_FQ_CODEL_DROP_BATCH_SIZE
        0x40, 0x00, 0x00, 0x00, // 64
        0x08, 0x00, // length 8
        0x09, 0x00, // TCA_FQ_CODEL_MEMORY_LIMIT
        0x00, 0x00, 0x00, 0x02, // 33554432
        0x08, 0x00, // length 8
        0x05, 0x00, // TCA_FQ_CODEL_FLOWS
        0x00, 0x04, 0x00, 0x00, // 1024
        0x05, 0x00, // length 5
        0x0c, 0x00, // TCA_HW_OFFLOAD
        0x00, 0x00, 0x00, 0x00, // 0 with padding
        0x5c, 0x00, // length 92
        0x07, 0x00, // TCA_STATS2
        0x2c, 0x00, // length 44
        0x04, 0x00, // TCA_STATS_APP
        0x00, 0x00, 0x00, 0x00, // TCA_FQ_CODEL_XSTATS_QDISC
        0x70, 0x01, 0x00, 0x00, // maxpacket: 368
        0x00, 0x00, 0x00, 0x00, // drop_overlimit: 0
        0x00, 0x00, 0x00, 0x00, // ecn_mark: 0
        0x24, 0x00, 0x00, 0x00, // new_flow_count: 36
        0x00, 0x00, 0x00, 0x00, // new_flows_len: 0
        0x00, 0x00, 0x00, 0x00, // old_flows_len: 0
        0x00, 0x00, 0x00, 0x00, // ce_mark: 0
        0x00, 0x00, 0x00, 0x00, // memory_usage: 0
        0x00, 0x00, 0x00, 0x00, // drop_overmemory: 0
        0x14, 0x00, // length 20
        0x01, 0x00, // TCA_STATS_BASIC
        0xe2, 0x47, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // bytes: 14698466
        0xb9, 0x67, 0x01, 0x00, // packets: 92089
        0x00, 0x00, 0x00, 0x00, // padding
        0x18, 0x00, // length 24
        0x03, 0x00, // TCA_STATS_QUEUE
        0x00, 0x00, 0x00, 0x00, // qlen: 0
        0x00, 0x00, 0x00, 0x00, // backlog: 0
        0x00, 0x00, 0x00, 0x00, // drops: 0
        0x00, 0x00, 0x00, 0x00, // requeues: 0
        0x00, 0x00, 0x00, 0x00, // overlimits: 0
        0x2c, 0x00, // length 44
        0x03, 0x00, // TCA_STATS
        0xe2, 0x47, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // bytes: 14698466
        0xb9, 0x67, 0x01, 0x00, // packets: 92089
        0x00, 0x00, 0x00, 0x00, // drops: 0
        0x00, 0x00, 0x00, 0x00, // overlimits: 0
        0x00, 0x00, 0x00, 0x00, // bps: 0
        0x00, 0x00, 0x00, 0x00, // pps: 0
        0x00, 0x00, 0x00, 0x00, // qlen: 0
        0x00, 0x00, 0x00, 0x00, // backlog: 0
        0x00, 0x00, 0x00, 0x00, // padding
        0x2c, 0x00, // length 44
        0x04, 0x00, // TCA_XSTATS
        0x00, 0x00, 0x00, 0x00, // TCA_FQ_CODEL_XSTATS_QDISC
        0x70, 0x01, 0x00, 0x00, // maxpacket: 368
        0x00, 0x00, 0x00, 0x00, // drop_overlimit: 0
        0x00, 0x00, 0x00, 0x00, // ecn_mark: 0
        0x24, 0x00, 0x00, 0x00, // new_flow_count: 36
        0x00, 0x00, 0x00, 0x00, // new_flows_len: 0
        0x00, 0x00, 0x00, 0x00, // old_flows_len: 0
        0x00, 0x00, 0x00, 0x00, // ce_mark: 0
        0x00, 0x00, 0x00, 0x00, // memory_usage: 0
        0x00, 0x00, 0x00, 0x00, // drop_overmemory: 0
    ];

    let expected = TcMessage {
        header: TcHeader {
            family: AddressFamily::Unspec,
            index: 28,
            handle: TcHandle::UNSPEC,
            parent: TcHandle::ROOT,
            info: 2,
        },
        attributes: vec![
            TcAttribute::Kind("fq_codel".to_string()),
            TcAttribute::Options(vec![
                TcOption::FqCodel(TcQdiscFqCodelOption::Target(4999)),
                TcOption::FqCodel(TcQdiscFqCodelOption::Limit(10240)),
                TcOption::FqCodel(TcQdiscFqCodelOption::Interval(99999)),
                TcOption::FqCodel(TcQdiscFqCodelOption::Ecn(true)),
                TcOption::FqCodel(TcQdiscFqCodelOption::Quantum(1340)),
                TcOption::FqCodel(TcQdiscFqCodelOption::DropBatchSize(64)),
                TcOption::FqCodel(TcQdiscFqCodelOption::MemoryLimit(33554432)),
                TcOption::FqCodel(TcQdiscFqCodelOption::Flows(1024)),
            ]),
            TcAttribute::HwOffload(false),
            TcAttribute::Stats2(vec![
                TcStats2::App(TcXstats::FqCodel(TcFqCodelXstats::Qdisc(
                    TcFqCodelQdStats {
                        maxpacket: 368,
                        drop_overlimit: 0,
                        ecn_mark: 0,
                        new_flow_count: 36,
                        new_flows_len: 0,
                        old_flows_len: 0,
                        ce_mark: 0,
                        memory_usage: 0,
                        drop_overmemory: 0,
                    },
                ))),
                TcStats2::Basic(TcStatsBasic {
                    bytes: 14698466,
                    packets: 92089,
                }),
                TcStats2::Queue(TcStatsQueue {
                    qlen: 0,
                    backlog: 0,
                    drops: 0,
                    requeues: 0,
                    overlimits: 0,
                }),
            ]),
            TcAttribute::Stats(TcStats {
                bytes: 14698466,
                packets: 92089,
                drops: 0,
                overlimits: 0,
                bps: 0,
                pps: 0,
                qlen: 0,
                backlog: 0,
            }),
            TcAttribute::Xstats(TcXstats::FqCodel(TcFqCodelXstats::Qdisc(
                TcFqCodelQdStats {
                    maxpacket: 368,
                    drop_overlimit: 0,
                    ecn_mark: 0,
                    new_flow_count: 36,
                    new_flows_len: 0,
                    old_flows_len: 0,
                    ce_mark: 0,
                    memory_usage: 0,
                    drop_overmemory: 0,
                },
            ))),
        ],
    };

    assert_eq!(expected, TcMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

// nlmon capture of the kernel `RTM_NEWTCLASS` reply (netlink header removed)
// on Linux 7.3.8. The capture was triggered by:
//
//      ip link add dummyfq0 type dummy
//      ip addr add 203.0.113.1/24 dev dummyfq0
//      ip link set dummyfq0 up
//      tc qdisc add dev dummyfq0 root handle 1: tbf rate 8bit burst 200 \
//          limit 10000
//      tc qdisc add dev dummyfq0 parent 1:1 handle 10: fq_codel
//      ping -c 5 -i 0.2 -W 1 203.0.113.2
//      tc -s class show dev dummyfq0
#[cfg(not(target_endian = "big"))]
#[test]
fn test_get_class_fq_codel() {
    let raw: Vec<u8> = vec![
        0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x12, 0x02, 0x10, 0x00,
        0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x01, 0x00,
        0x66, 0x71, 0x5f, 0x63, 0x6f, 0x64, 0x65, 0x6c, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x00, 0x07, 0x00, 0x18, 0x00, 0x03, 0x00, 0x02, 0x00, 0x00, 0x00,
        0xc4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x88, 0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x2c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
        0xc4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x04, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x88, 0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    let class_stats = TcFqCodelXstats::Class(TcFqCodelClStats {
        deficit: 1416,
        ldelay: 1,
        count: 0,
        lastcount: 0,
        dropping: 0,
        drop_next: 0,
    });

    let expected = TcMessage {
        header: TcHeader {
            family: AddressFamily::Unspec,
            index: 32,
            handle: TcHandle {
                major: 0x10,
                minor: 0x212,
            },
            parent: TcHandle {
                major: 0x10,
                minor: 0,
            },
            info: 0,
        },
        attributes: vec![
            TcAttribute::Kind("fq_codel".to_string()),
            TcAttribute::Stats2(vec![
                TcStats2::Queue(TcStatsQueue {
                    qlen: 2,
                    backlog: 196,
                    drops: 0,
                    requeues: 0,
                    overlimits: 0,
                }),
                TcStats2::App(TcXstats::FqCodel(class_stats.clone())),
            ]),
            TcAttribute::Stats(TcStats {
                bytes: 0,
                packets: 0,
                drops: 0,
                overlimits: 0,
                bps: 0,
                pps: 0,
                qlen: 2,
                backlog: 196,
            }),
            TcAttribute::Xstats(TcXstats::FqCodel(class_stats)),
        ],
    };

    assert_eq!(expected, TcMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_fq_codel_ecn_is_boolean() {
    let raw = [0x08, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00];
    let parsed =
        TcQdiscFqCodelOption::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
    assert_eq!(parsed, TcQdiscFqCodelOption::Ecn(false));

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
    assert_eq!(parsed.kind(), 4);
}
