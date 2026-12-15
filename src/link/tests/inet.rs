// SPDX-License-Identifier: MIT
use std::mem::size_of;

use netlink_packet_core::{
    DefaultNla, EmitWriter, Emitable, Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

use crate::link::{
    af_spec::InetDevConfBuffer, AfSpecInet, InetDevConf, InetDevConfRequest,
};

const IFLA_INET_CONF: u16 = 1;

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
