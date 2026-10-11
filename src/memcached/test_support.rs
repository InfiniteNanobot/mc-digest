//! Builders for synthetic memcached binary-protocol traffic used by tests.

use super::{REQ_MAGIC, RES_MAGIC};

pub type Endpoint = ([u8; 4], u16);

pub const CLIENT: Endpoint = ([10, 0, 0, 1], 5000);
pub const SERVER: Endpoint = ([10, 0, 0, 2], 11211);

const STATUS_KEY_NOT_FOUND: u16 = 0x0001;

fn frame(magic: u8, opcode: u8, status: u16, extras: &[u8], key: &[u8], value: &[u8]) -> Vec<u8> {
    let total = (extras.len() + key.len() + value.len()) as u32;
    let mut f = vec![magic, opcode];
    f.extend((key.len() as u16).to_be_bytes());
    f.push(extras.len() as u8);
    f.push(0); // data type
    f.extend(status.to_be_bytes());
    f.extend(total.to_be_bytes());
    f.extend([0u8; 12]); // opaque + cas
    f.extend(extras);
    f.extend(key);
    f.extend(value);
    f
}

pub fn request_frame(opcode: u8, extras: &[u8], key: &[u8], value: &[u8]) -> Vec<u8> {
    frame(REQ_MAGIC, opcode, 0, extras, key, value)
}

pub fn response_frame(opcode: u8, extras: &[u8], key: &[u8], value: &[u8]) -> Vec<u8> {
    frame(RES_MAGIC, opcode, 0, extras, key, value)
}

pub fn not_found_response_frame(opcode: u8) -> Vec<u8> {
    frame(RES_MAGIC, opcode, STATUS_KEY_NOT_FOUND, &[], &[], &[])
}

/// `frame` with its `opaque` header field (bytes 12..16) set.
pub fn with_opaque(mut frame: Vec<u8>, opaque: u32) -> Vec<u8> {
    frame[12..16].copy_from_slice(&opaque.to_be_bytes());
    frame
}

/// IPv4 (20 B, no options) + TCP (20 B, no options) header followed by `payload`.
pub fn ip_tcp_packet(src: Endpoint, dst: Endpoint, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x45;
    p[12..16].copy_from_slice(&src.0);
    p[16..20].copy_from_slice(&dst.0);
    p[20..22].copy_from_slice(&src.1.to_be_bytes());
    p[22..24].copy_from_slice(&dst.1.to_be_bytes());
    p[32] = 0x50; // TCP data offset: 5 words
    p.extend(payload);
    p
}

/// A big-endian pcap file; each record is `(seconds, microseconds, IP packet)`.
pub fn pcap_file(records: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
    const ETHERNET_HEADER_LEN: usize = 14;
    let mut file = vec![0u8; 24];
    file[0] = 0xa1; // big-endian magic 0xa1b2c3d4
    for (secs, usecs, ip_packet) in records {
        let len = (ETHERNET_HEADER_LEN + ip_packet.len()) as u32;
        for field in [*secs, *usecs, len, len] {
            file.extend(field.to_be_bytes());
        }
        file.extend([0u8; ETHERNET_HEADER_LEN]);
        file.extend(ip_packet);
    }
    file
}
