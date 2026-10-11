use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

/// Represents a parsed network packet from a pcap capture.
pub struct Packet {
    buf: Vec<u8>,
    #[allow(dead_code)]
    pub body: Vec<u8>,
    pub time: PacketTime,
    ip_header_len: usize,
    payload_offset: Option<usize>,
}

const MIN_IP_HEADER_LEN: usize = 20;
const MIN_TCP_HEADER_LEN: usize = 20;

/// IPv4 header length and TCP payload offset declared by the headers in `buf`.
/// The offset is `None` when either header is shorter than its minimum or
/// extends past the captured bytes.
///
/// The header length fields are validated once here instead of checking each
/// access: `buf` starts wherever the `0x45 0x00` search landed (or at 0 when
/// it found nothing), so the "IHL" may be any nibble, and every later field
/// read depends on it.
fn header_lengths(buf: &[u8]) -> (usize, Option<usize>) {
    let ip_header_len = buf.first().map_or(0, |b| (b & 0x0F) as usize * 4);
    let payload_offset = (|| {
        if ip_header_len < MIN_IP_HEADER_LEN {
            return None;
        }
        let tcp_header = buf.get(ip_header_len..ip_header_len + MIN_TCP_HEADER_LEN)?;
        let tcp_header_len = (tcp_header[12] >> 4) as usize * 4;
        if tcp_header_len < MIN_TCP_HEADER_LEN {
            return None;
        }
        let payload_offset = ip_header_len + tcp_header_len;
        (payload_offset <= buf.len()).then_some(payload_offset)
    })();
    (ip_header_len, payload_offset)
}

#[derive(Clone, Copy, Default)]
pub struct PacketTime {
    pub secs: i64,
    pub nanos: i64,
}

impl PacketTime {
    pub fn new(secs: i64, usecs: i64) -> Self {
        Self {
            secs,
            nanos: usecs * 1000,
        }
    }

    pub fn unix_nanos(&self) -> i64 {
        self.secs * 1_000_000_000 + self.nanos
    }
}

impl fmt::Display for PacketTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.secs, self.nanos / 1000)
    }
}

impl Packet {
    pub fn new(buf: Vec<u8>, body: Vec<u8>, time: PacketTime) -> Self {
        let (ip_header_len, payload_offset) = header_lengths(&buf);
        Self {
            buf,
            body,
            time,
            ip_header_len,
            payload_offset,
        }
    }

    /// Whether the IPv4 and TCP headers fit in the capture. Addresses, ports
    /// and payload of an invalid packet read as zero / empty.
    pub fn is_valid(&self) -> bool {
        self.payload_offset.is_some()
    }

    fn byte(&self, index: usize) -> u8 {
        self.buf.get(index).copied().unwrap_or(0)
    }

    pub fn source(&self) -> SocketAddrV4 {
        SocketAddrV4::new(self.ipv4_at(12), self.port_at(0))
    }

    pub fn destination(&self) -> SocketAddrV4 {
        SocketAddrV4::new(self.ipv4_at(16), self.port_at(2))
    }

    fn ipv4_at(&self, offset: usize) -> Ipv4Addr {
        Ipv4Addr::new(
            self.byte(offset),
            self.byte(offset + 1),
            self.byte(offset + 2),
            self.byte(offset + 3),
        )
    }

    fn port_at(&self, tcp_offset: usize) -> u16 {
        let offset = self.ip_header_len + tcp_offset;
        u16::from_be_bytes([self.byte(offset), self.byte(offset + 1)])
    }

    pub fn data(&self) -> &[u8] {
        match self.payload_offset {
            Some(offset) => &self.buf[offset..],
            None => &[],
        }
    }

    pub fn data_length(&self) -> u32 {
        self.data().len() as u32
    }

    pub fn is_memcached_request(&self) -> bool {
        self.data().first() == Some(&super::REQ_MAGIC)
    }

    pub fn is_memcached_response(&self) -> bool {
        self.data().first() == Some(&super::RES_MAGIC)
    }

    pub fn memcached_opcode(&self) -> u8 {
        self.data().get(1).copied().unwrap_or(0)
    }

    #[allow(dead_code)]
    pub fn is_memcached_get(&self) -> bool {
        matches!(
            self.memcached_opcode(),
            super::OPCODE_GET | super::OPCODE_GETQ | super::OPCODE_GETK | super::OPCODE_GETKQ
        )
    }

    #[allow(dead_code)]
    pub fn is_memcached_set(&self) -> bool {
        matches!(
            self.memcached_opcode(),
            super::OPCODE_SET | super::OPCODE_ADD | super::OPCODE_REPLACE
        )
    }

    pub fn is_memcached(&self) -> bool {
        self.is_memcached_request() || self.is_memcached_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memcached::test_support::{ip_tcp_packet, CLIENT, SERVER};

    fn packet(buf: Vec<u8>) -> Packet {
        Packet::new(buf, Vec::new(), PacketTime::default())
    }

    #[test]
    fn a_well_formed_packet_exposes_addresses_and_payload() {
        let p = packet(ip_tcp_packet(CLIENT, SERVER, b"payload"));
        assert!(p.is_valid());
        assert_eq!(p.source().to_string(), "10.0.0.1:5000");
        assert_eq!(p.destination().to_string(), "10.0.0.2:11211");
        assert_eq!(p.data(), b"payload");
    }

    #[test]
    fn an_ip_header_length_beyond_the_capture_is_invalid_not_a_panic() {
        // IHL 15 (60 bytes) in a 50-byte capture: the case found in the field.
        let mut buf = vec![0x01; 50];
        buf[0] = 0x4f;
        let p = packet(buf);
        assert!(!p.is_valid());
        assert!(p.data().is_empty());
        let _ = (p.source(), p.destination());
    }

    #[test]
    fn an_ip_header_length_below_20_bytes_is_invalid() {
        let mut buf = ip_tcp_packet(CLIENT, SERVER, b"payload");
        buf[0] = 0x44; // IHL 4 words = 16 bytes
        assert!(!packet(buf).is_valid());
    }

    #[test]
    fn a_tcp_header_cut_off_by_the_capture_is_invalid() {
        let buf = ip_tcp_packet(CLIENT, SERVER, &[]);
        assert!(!packet(buf[..30].to_vec()).is_valid());
    }

    #[test]
    fn a_tcp_data_offset_beyond_the_capture_is_invalid() {
        let mut buf = ip_tcp_packet(CLIENT, SERVER, b"abc");
        buf[32] = 0xf0; // 60-byte TCP header in a 43-byte packet
        assert!(!packet(buf).is_valid());
    }

    #[test]
    fn a_tcp_data_offset_below_20_bytes_is_invalid() {
        let mut buf = ip_tcp_packet(CLIENT, SERVER, b"abc");
        buf[32] = 0x40;
        assert!(!packet(buf).is_valid());
    }

    #[test]
    fn options_in_either_header_move_the_payload() {
        let mut buf = ip_tcp_packet(CLIENT, SERVER, &[]);
        buf[0] = 0x46; // 24-byte IP header
        buf.splice(20..20, [0u8; 4]);
        buf[24 + 12] = 0x60; // 24-byte TCP header
        buf.splice(44..44, [0u8; 4]);
        buf.extend(b"payload");
        assert_eq!(packet(buf).data(), b"payload");
    }

    #[test]
    fn an_empty_capture_is_invalid() {
        assert!(!packet(Vec::new()).is_valid());
    }
}
