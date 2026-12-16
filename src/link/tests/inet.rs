// SPDX-License-Identifier: MIT
use std::mem::size_of;

use netlink_packet_core::{
    DefaultNla, EmitWriter, Emitable, Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

use crate::{
    link::{
        af_spec::InetDevConfBuffer, link_flag::LinkFlags, AfSpecInet,
        AfSpecUnspec, InetDevConf, InetDevConfRequest, LinkAttribute,
        LinkHeader, LinkLayerType, LinkMessage,
    },
    AddressFamily,
};

const IFLA_INET_CONF: u16 = 1;

// nlmon capture of the `RTM_NEWLINK` request (netlink header removed) sent by
// keepalived 2.4.3 to configure its `use_vmac` interface on Linux
// 7.3.8-arch1-1, which applied it. keepalived 2.4.3 and older omit
// `NLA_F_NESTED` on `IFLA_INET_CONF`.
#[test]
fn test_devconf_request_without_nested_flag() {
    #[rustfmt::skip]
    let raw = vec![
        0x00, // interface family AF_UNSPEC
        0x00, // reserved 1
        0x00, 0x00, // link layer type
        0x05, 0x00, 0x00, 0x00, // interface index = 5
        0x00, 0x00, 0x00, 0x00, // flags
        0x00, 0x00, 0x00, 0x00, // change mask
        // attributes
        0x2c, 0x00, 0x1a, 0x00, // IFLA_AF_SPEC
            0x28, 0x00, 0x02, 0x00, // AF_INET
                0x24, 0x00, 0x01, 0x00, // IFLA_INET_CONF
                    0x08, 0x00, 0x13, 0x00, // IPV4_DEVCONF_ARP_IGNORE
                    0x01, 0x00, 0x00, 0x00, //   = 1
                    0x08, 0x00, 0x17, 0x00, // IPV4_DEVCONF_ACCEPT_LOCAL
                    0x01, 0x00, 0x00, 0x00, //   = 1
                    0x08, 0x00, 0x08, 0x00, // IPV4_DEVCONF_RP_FILTER
                    0x00, 0x00, 0x00, 0x00, //   = 0
                    0x08, 0x00, 0x14, 0x00, // IPV4_DEVCONF_PROMOTE_SECONDARIES
                    0x01, 0x00, 0x00, 0x00, //   = 1
    ];
    let expected = LinkMessage {
        header: LinkHeader {
            interface_family: AddressFamily::Unspec,
            index: 5,
            link_layer_type: LinkLayerType::Netrom,
            flags: LinkFlags::empty(),
            change_mask: LinkFlags::empty(),
        },
        attributes: vec![LinkAttribute::AfSpecUnspec(vec![
            AfSpecUnspec::Inet(vec![AfSpecInet::DevConfRequest(vec![
                InetDevConfRequest::ArpIgnore(1),
                InetDevConfRequest::AcceptLocal(1),
                InetDevConfRequest::RpFilter(0),
                InetDevConfRequest::PromoteSecondaries(1),
            ])]),
        ])],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    // Requests are emitted with `NLA_F_NESTED` on `IFLA_INET_CONF`.
    let mut normalized = raw.clone();
    normalized[26..28]
        .copy_from_slice(&(IFLA_INET_CONF | NLA_F_NESTED).to_ne_bytes());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, normalized);
}

#[test]
fn test_devconf_request_emit_forwarding_on() {
    let req =
        AfSpecInet::DevConfRequest(vec![InetDevConfRequest::Forwarding(1)]);
    let mut buf = Vec::new();
    let mut writer = EmitWriter::new(&mut buf);
    req.emit_value(&mut writer).unwrap();
    let val_len = buf.len();

    // Reference bytes captured from iproute2 `ip link set ... inet forwarding
    // on`: Nested NLA entry: len=8, type=IPV4_DEVCONF_FORWARDING(1), val=1
    let expected: &[u8] = &[0x08, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00];
    assert_eq!(val_len, 8);
    assert_eq!(buf.as_slice(), expected);
}

#[test]
fn test_devconf_request_emit_forwarding_off() {
    let req =
        AfSpecInet::DevConfRequest(vec![InetDevConfRequest::Forwarding(0)]);
    let mut buf = Vec::new();
    let mut writer = EmitWriter::new(&mut buf);
    req.emit_value(&mut writer).unwrap();

    let mut expected = Vec::new();
    DefaultNla::new(IFLA_INET_CONF, 0i32.to_ne_bytes().to_vec())
        .emit(&mut expected)
        .unwrap();
    assert_eq!(buf, expected);
}

#[test]
fn test_devconf_request_emit_rp_filter() {
    let req = AfSpecInet::DevConfRequest(vec![InetDevConfRequest::RpFilter(2)]);
    let mut buf = Vec::new();
    let mut writer = EmitWriter::new(&mut buf);
    req.emit_value(&mut writer).unwrap();
    let val_len = buf.len();

    // Nested NLA entry: len=8, type=IPV4_DEVCONF_RP_FILTER(8), val=2
    let expected: &[u8] = &[0x08, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00];
    assert_eq!(val_len, 8);
    assert_eq!(buf.as_slice(), expected);
}

#[test]
fn test_devconf_request_kind_has_nested_flag() {
    let req =
        AfSpecInet::DevConfRequest(vec![InetDevConfRequest::Forwarding(0)]);
    assert!(Nla::is_nested(&req));
    assert_eq!(req.kind(), IFLA_INET_CONF | NLA_F_NESTED);
}

#[test]
fn test_devconf_request_parse_round_trip() {
    let settings = vec![
        InetDevConfRequest::Forwarding(0),
        InetDevConfRequest::RpFilter(2),
    ];
    let request = AfSpecInet::DevConfRequest(settings.clone());
    let mut payload = Vec::new();
    request
        .emit_value(&mut EmitWriter::new(&mut payload))
        .unwrap();

    let mut raw = Vec::new();
    DefaultNla::new(IFLA_INET_CONF | NLA_F_NESTED, payload)
        .emit(&mut raw)
        .unwrap();

    let parsed = AfSpecInet::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
    assert_eq!(parsed, AfSpecInet::DevConfRequest(settings));

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

#[test]
fn test_devconf_request_unsigned_and_signed_round_trip() {
    let settings = vec![
        InetDevConfRequest::Tag(u32::MAX),
        InetDevConfRequest::Igmpv2UnsolicitedReportInterval(u32::MAX - 1),
        InetDevConfRequest::MediumId(-1),
    ];
    let request = AfSpecInet::DevConfRequest(settings.clone());
    let mut payload = Vec::new();
    request
        .emit_value(&mut EmitWriter::new(&mut payload))
        .unwrap();

    let mut raw = Vec::new();
    DefaultNla::new(IFLA_INET_CONF | NLA_F_NESTED, payload)
        .emit(&mut raw)
        .unwrap();

    let parsed = AfSpecInet::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
    assert_eq!(parsed, AfSpecInet::DevConfRequest(settings));
}

#[test]
fn test_devconf_flat_dump_parse() {
    let conf = InetDevConf {
        forwarding: 1,
        mc_forwarding: 1,
        ..Default::default()
    };
    let mut payload = Vec::new();
    conf.emit(&mut payload).unwrap();

    let mut raw = Vec::new();
    DefaultNla::new(IFLA_INET_CONF, payload)
        .emit(&mut raw)
        .unwrap();

    let parsed = AfSpecInet::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
    assert_eq!(parsed, AfSpecInet::DevConf(conf));

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

#[test]
fn test_devconf_flat_emit_forwarding_on() {
    let conf = InetDevConf {
        forwarding: 1,
        ..Default::default()
    };

    let req = AfSpecInet::DevConf(conf);
    let mut buf = Vec::new();
    let mut writer = EmitWriter::new(&mut buf);
    req.emit_value(&mut writer).unwrap();
    let val_len = buf.len();

    // Flat buffer: 132 bytes, first 4 bytes = forwarding=1
    assert_eq!(val_len, size_of::<InetDevConfBuffer>());
    assert_eq!(&buf[0..4], &[0x01, 0x00, 0x00, 0x00]);
}

#[test]
fn test_devconf_flat_kind_no_nested_flag() {
    let conf = InetDevConf::default();
    let req = AfSpecInet::DevConf(conf);
    assert!(!Nla::is_nested(&req));
    assert_eq!(req.kind(), IFLA_INET_CONF);
}
