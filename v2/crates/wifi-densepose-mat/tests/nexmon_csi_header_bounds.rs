//! Bounds of the Nexmon CSI header.
//!
//! An 18-byte datagram passes the short-packet check and then reads one byte
//! past the end of the header. These tests require that read to come back as
//! a format error, on every receiver that feeds bytes into the parser, and
//! they require a following valid datagram to still be parsed. They fail
//! while that read panics.

use std::fs;
use std::future::Future;
use std::io::Write;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use wifi_densepose_mat::integration::{
    AdapterError, CsiPacket, CsiPacketFormat, CsiParser, CsiSource, PcapCsiReader, ReceiverConfig,
    SerialCsiReceiver, UdpCsiReceiver, UdpSourceConfig,
};

fn drive<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .expect("tokio runtime")
        .block_on(future)
}

fn assert_format_error(result: Result<CsiPacket, AdapterError>) {
    match result {
        Err(AdapterError::DataFormat(_)) => {}
        Err(other) => panic!("expected a data-format error, got {other}"),
        Ok(packet) => panic!(
            "expected a data-format error, parsed source {}",
            packet.source_id
        ),
    }
}

/// 19-byte Nexmon header. Byte 18 is the high half of the chip field.
fn nexmon_header(chip: u16, channel: u8, rssi: i8) -> Vec<u8> {
    let mut data = vec![0u8; 19];
    data[0] = 0x11;
    data[1] = 0x22;
    data[2] = rssi as u8;
    data[3] = 0x08;
    data[4] = 0x00;
    data[5..11].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    data[11] = 0x34;
    data[12] = 0x12;
    data[15] = channel;
    let chip_bytes = chip.to_le_bytes();
    data[17] = chip_bytes[0];
    data[18] = chip_bytes[1];
    data
}

fn parser() -> CsiParser {
    CsiParser::new(CsiPacketFormat::NexmonCsi)
}

struct TempPath(PathBuf);

impl TempPath {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!("nexmon-csi-{name}-{nanos}"));
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[test]
fn udp_source_defaults_bind_every_interface_on_port_5500() {
    let source = UdpSourceConfig::default();
    assert_eq!(source.bind_address, "0.0.0.0");
    assert_eq!(source.port, 5500);
    assert!(source.multicast_group.is_none());

    let config = ReceiverConfig::default();
    match config.source {
        CsiSource::Udp(udp) => {
            assert_eq!(udp.bind_address, "0.0.0.0");
            assert_eq!(udp.port, 5500);
        }
        other => panic!("default receiver source is not UDP: {other:?}"),
    }
}

#[test]
fn nexmon_parser_rejects_17_byte_header_as_format_error() {
    let data = &nexmon_header(0x1234, 6, -40)[..17];
    assert_format_error(parser().parse(data));
}

#[test]
fn nexmon_parser_rejects_18_byte_header_as_format_error() {
    // Same buffer the UDP receiver slices out of an 18-byte datagram.
    // A check of `len < 18` still leaves `data[18]` out of range.
    let data = &nexmon_header(0x1234, 6, -40)[..18];
    assert_eq!(data.len(), 18);
    assert_format_error(parser().parse(data));
}

#[test]
fn nexmon_parser_accepts_19_byte_header() {
    let data = nexmon_header(0x1234, 6, -40);
    assert_eq!(data.len(), 19);
    let packet = parser().parse(&data).expect("19-byte header is complete");
    assert_eq!(packet.source_id, "nexmon_4660");
    assert_eq!(packet.rssi, -40);
    assert_eq!(packet.metadata.channel, 6);
    assert_eq!(packet.metadata.sequence_num, 0x1234);
    assert_eq!(packet.metadata.frame_control, 0x0008);
    assert_eq!(packet.metadata.format, CsiPacketFormat::NexmonCsi);
}

#[test]
fn nexmon_parser_accepts_header_plus_one_subcarrier() {
    let mut data = nexmon_header(0x00AB, 11, -55);
    // One I/Q pair sits after the 19-byte header. The header itself must
    // already have been accepted before these bytes are read.
    data.extend_from_slice(&[10, 0, 0, 0]);
    let packet = parser()
        .parse(&data)
        .expect("header plus one subcarrier");
    assert_eq!(packet.source_id, "nexmon_171");
    assert_eq!(packet.metadata.channel, 11);
    assert_eq!(packet.amplitudes.len(), 1);
}

#[test]
fn auto_format_does_not_parse_18_bytes_as_nexmon() {
    let data = &nexmon_header(0x1234, 6, -40)[..18];
    let packet = CsiParser::new(CsiPacketFormat::Auto)
        .parse(data)
        .expect("auto format must not panic on an 18-byte datagram");
    assert_eq!(packet.metadata.format, CsiPacketFormat::RawBinary);
}

#[test]
fn nexmon_udp_18_byte_datagram_is_skipped_and_receiver_continues() {
    drive(async {
        let probe = UdpSocket::bind("127.0.0.1:0").expect("probe socket");
        let port = probe.local_addr().expect("probe addr").port();
        drop(probe);

        let mut config = ReceiverConfig::udp("127.0.0.1", port);
        config.format = CsiPacketFormat::NexmonCsi;
        config.timeout_ms = 2000;
        let mut receiver = UdpCsiReceiver::new(config)
            .await
            .expect("bind nexmon udp receiver");

        let sender = UdpSocket::bind("127.0.0.1:0").expect("sender socket");
        let dest = format!("127.0.0.1:{port}");

        let short = &nexmon_header(0x1234, 6, -40)[..18];
        sender
            .send_to(short, &dest)
            .expect("send 18-byte datagram");

        let first = receiver
            .receive()
            .await
            .expect("18-byte datagram must not fail the receive call");
        assert!(
            first.is_none(),
            "18-byte datagram must not become a CSI packet"
        );
        assert_eq!(receiver.stats().packets_received, 1);
        assert_eq!(receiver.stats().parse_errors, 1);
        assert_eq!(receiver.stats().packets_parsed, 0);

        let valid = nexmon_header(0x1234, 6, -40);
        sender
            .send_to(&valid, &dest)
            .expect("send 19-byte datagram");
        let second = receiver
            .receive()
            .await
            .expect("receiver must still be able to receive")
            .expect("19-byte datagram is a CSI packet");
        assert_eq!(second.source_id, "nexmon_4660");
        assert_eq!(second.rssi, -40);
        assert_eq!(second.metadata.channel, 6);
        assert_eq!(receiver.stats().packets_parsed, 1);
        assert_eq!(receiver.stats().parse_errors, 1);
    });
}

#[test]
fn nexmon_serial_18_byte_frame_is_skipped_and_receiver_continues() {
    let port_file = TempPath::new("serial");
    fs::File::create(port_file.path()).expect("serial stand-in");

    let mut config = ReceiverConfig::serial(port_file.path().to_str().expect("utf8 path"), 115200);
    config.format = CsiPacketFormat::NexmonCsi;
    let mut receiver = SerialCsiReceiver::new(config).expect("serial receiver");
    receiver.start().expect("start");

    // Newline framing keeps the delimiter, so 17 payload bytes plus '\n'
    // is the 18-byte slice the parser indexes past.
    let mut short = nexmon_header(0x1234, 6, -40);
    short.truncate(17);
    short.push(b'\n');
    assert_eq!(short.len(), 18);
    receiver.feed_data(&short);

    let first = receiver
        .receive()
        .expect("18-byte serial frame must not fail the receive call");
    assert!(first.is_none(), "18-byte serial frame is not a CSI packet");
    assert_eq!(receiver.stats().parse_errors, 1);
    assert_eq!(receiver.stats().packets_parsed, 0);

    let mut valid = nexmon_header(0x00AB, 11, -55);
    valid.push(b'\n');
    receiver.feed_data(&valid);
    let second = receiver
        .receive()
        .expect("serial receiver must still be able to receive")
        .expect("framed 19-byte header is a CSI packet");
    assert_eq!(second.source_id, "nexmon_171");
    assert_eq!(second.metadata.channel, 11);
    assert_eq!(receiver.stats().packets_parsed, 1);
}

#[test]
fn nexmon_pcap_18_byte_record_is_skipped_and_reader_continues() {
    let pcap_file = TempPath::new("pcap");
    write_pcap(
        pcap_file.path(),
        &[
            &nexmon_header(0x1234, 6, -40)[..18],
            &nexmon_header(0x00AB, 11, -55),
        ],
    );

    let mut config = ReceiverConfig::pcap(pcap_file.path().to_str().expect("utf8 path"));
    config.format = CsiPacketFormat::NexmonCsi;
    let mut reader = PcapCsiReader::new(config).expect("pcap reader");
    let loaded = reader.load().expect("load pcap");
    assert_eq!(loaded, 2);

    drive(async {
        let first = reader
            .read_next()
            .await
            .expect("18-byte record must not fail the read");
        assert!(first.is_none(), "18-byte record is not a CSI packet");
        assert_eq!(reader.stats().parse_errors, 1);
        assert_eq!(reader.stats().packets_parsed, 0);
        assert_eq!(reader.position(), (1, 2));

        let second = reader
            .read_next()
            .await
            .expect("pcap reader must continue after a short record")
            .expect("19-byte record is a CSI packet");
        assert_eq!(second.source_id, "nexmon_171");
        assert_eq!(second.metadata.channel, 11);
        assert_eq!(reader.stats().packets_parsed, 1);
        assert_eq!(reader.position(), (2, 2));
    });
}

fn write_pcap(path: &Path, payloads: &[&[u8]]) {
    let mut file = fs::File::create(path).expect("create pcap");
    // Classic little-endian PCAP global header. The reader treats each
    // record's payload as the CSI datagram, with no link-layer strip.
    file.write_all(&0xA1B2C3D4u32.to_le_bytes()).unwrap();
    file.write_all(&2u16.to_le_bytes()).unwrap();
    file.write_all(&4u16.to_le_bytes()).unwrap();
    file.write_all(&0i32.to_le_bytes()).unwrap();
    file.write_all(&0u32.to_le_bytes()).unwrap();
    file.write_all(&65535u32.to_le_bytes()).unwrap();
    file.write_all(&1u32.to_le_bytes()).unwrap();
    for payload in payloads {
        let len = payload.len() as u32;
        file.write_all(&0u32.to_le_bytes()).unwrap();
        file.write_all(&0u32.to_le_bytes()).unwrap();
        file.write_all(&len.to_le_bytes()).unwrap();
        file.write_all(&len.to_le_bytes()).unwrap();
        file.write_all(payload).unwrap();
    }
}
