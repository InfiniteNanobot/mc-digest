use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::io::{self, Read};
use std::net::SocketAddrV4;
use std::rc::Rc;

use super::memcached_proto::{MemcacheRequest, MemcacheResponse, RequestAndResponse};
use super::packet::{Packet, PacketTime};

/// A TCP connection as `(client, server)`.
type Connection = (SocketAddrV4, SocketAddrV4);

pub struct Reader<R: Read> {
    pub memcached_packet_count: i64,
    pub total_packet_count: i64,
    /// Unanswered requests of each connection, oldest first.
    pending: HashMap<Connection, VecDeque<MemcacheRequest>>,

    reader: R,
    swapped: bool,
    buffed: Vec<Packet>,
    buf_size: usize,
    /// Why reading stopped, delivered after the buffered packets are drained.
    /// `Some(None)` is a clean end of file.
    stopped: Option<Option<io::Error>>,
    header_buf: [u8; 16],
}

impl<R: Read> Reader<R> {
    pub fn new(mut reader: R) -> io::Result<Self> {
        let buf_size = 10;
        let mut file_header = [0u8; 24];
        reader.read_exact(&mut file_header)?;

        let swapped = match file_header[0] {
            0xd4 => true,
            _ => false, // 0xa1 or other
        };

        Ok(Self {
            total_packet_count: 0,
            memcached_packet_count: 0,
            pending: HashMap::new(),
            reader,
            swapped,
            buffed: Vec::with_capacity(buf_size),
            buf_size,
            stopped: None,
            header_buf: [0u8; 16],
        })
    }

    /// Next request paired with its response; `Ok(None)` at a clean end of
    /// the capture, `Err` when the file is truncated or cannot be read.
    pub fn read(&mut self) -> io::Result<Option<RequestAndResponse>> {
        loop {
            let Some(packet) = self.read_from_file()? else {
                return Ok(None);
            };
            self.total_packet_count += 1;

            if !packet.is_valid() || packet.data_length() < 20 || !packet.is_memcached() {
                continue;
            }

            self.memcached_packet_count += 1;

            let is_request = packet.is_memcached_request();
            let source = packet.source();
            let destination = packet.destination();
            let shared = Rc::new(RefCell::new(packet));

            if is_request {
                let pending = self.pending.entry((source, destination)).or_default();
                pending.extend(MemcacheRequest::new_from_packet(&shared));
                continue;
            }

            let res = MemcacheResponse::new(shared);
            if let Some(req) = self.take_answered_request((destination, source), &res) {
                return Ok(Some(RequestAndResponse::new(req, res)));
            }
        }
    }

    /// Removes and returns the request that `res` answers on `connection`.
    ///
    /// memcached answers the requests of one connection in the order they
    /// were sent, and quiet commands (GETQ, GETKQ, ...) send nothing on a
    /// miss. So the answered request is the oldest pending one that `res`
    /// can answer, and every request older than it was a silent miss; those
    /// are discarded so they cannot be paired with a later response.
    ///
    /// Keeping one slot per client (the previous approach) was rejected: a
    /// pipelined request overwrote the one before it, so the first response
    /// was paired with the last request. A plain FIFO without the opcode,
    /// `opaque` and key check was rejected too: after a silent miss, every
    /// following response on the connection would be paired one request too
    /// early.
    fn take_answered_request(
        &mut self,
        connection: Connection,
        res: &MemcacheResponse,
    ) -> Option<MemcacheRequest> {
        let pending = self.pending.get_mut(&connection)?;
        let position = pending.iter_mut().position(|req| res.answers(req))?;
        pending.drain(..position);
        let req = pending.pop_front();
        if pending.is_empty() {
            self.pending.remove(&connection);
        }
        req
    }

    fn read_from_file(&mut self) -> io::Result<Option<Packet>> {
        while self.stopped.is_none() && self.buffed.len() < self.buf_size {
            match self.read_packet() {
                Ok(Some(packet)) => self.buffed.push(packet),
                Ok(None) => self.stopped = Some(None),
                Err(e) => self.stopped = Some(Some(e)),
            }
        }
        self.buffed.sort_by_key(|p| p.time.unix_nanos());

        if self.buffed.is_empty() {
            return match self.stopped.as_mut().and_then(Option::take) {
                Some(e) => Err(e),
                None => Ok(None),
            };
        }
        Ok(Some(self.buffed.remove(0)))
    }

    fn read_uint32(&self, b: &[u8]) -> u32 {
        if self.swapped {
            let mut rev = [b[0], b[1], b[2], b[3]];
            rev.reverse();
            u32::from_be_bytes(rev)
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        }
    }

    /// Next record, `Ok(None)` when the file ends exactly at a record boundary.
    fn read_packet(&mut self) -> io::Result<Option<Packet>> {
        let Some((length, time)) = self.read_packet_header()? else {
            return Ok(None);
        };
        let body = self.read_packet_body(length)?;

        // Find the IP header start (look for 0x45 0x00 pattern)
        let mut s: Option<usize> = None;
        if body.len() >= 2 {
            for i in 0..body.len() - 1 {
                if body[i] == 0x45 && body[i + 1] == 0x00 {
                    s = Some(i);
                    break;
                }
            }
        }
        let start = s.unwrap_or(0);
        let buf = body[start..].to_vec();

        Ok(Some(Packet::new(buf, body, time)))
    }

    fn read_packet_header(&mut self) -> io::Result<Option<(u32, PacketTime)>> {
        // `read_exact` cannot be used here: it reports "no bytes left" and
        // "some bytes left" with the same UnexpectedEof, but the first is the
        // normal end of a capture and the second is a truncated file.
        let filled = read_until_full_or_eof(&mut self.reader, &mut self.header_buf)?;
        if filled == 0 {
            return Ok(None);
        }
        if filled < self.header_buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "truncated pcap record header ({filled} of {} bytes)",
                    self.header_buf.len()
                ),
            ));
        }

        let length = self.read_uint32(&self.header_buf[12..16]);
        let timestamp = self.read_uint32(&self.header_buf[0..4]) as i64;
        let microsec = self.read_uint32(&self.header_buf[4..8]) as i64;
        let time = PacketTime::new(timestamp, microsec);

        Ok(Some((length, time)))
    }

    fn read_packet_body(&mut self, octets: u32) -> Result<Vec<u8>, io::Error> {
        let mut buf = vec![0u8; octets as usize];
        self.reader
            .read_exact(&mut buf)
            .map_err(|e| match e.kind() {
                io::ErrorKind::UnexpectedEof => io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("truncated pcap record ({octets} bytes expected)"),
                ),
                _ => e,
            })?;
        Ok(buf)
    }
}

/// Reads until `buf` is full or the reader is exhausted; returns the bytes read.
fn read_until_full_or_eof(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::memcached::test_support::*;
    use crate::memcached::{OPCODE_GET, OPCODE_GETK, OPCODE_GETKQ, OPCODE_GETQ, OPCODE_NOOP};

    const OTHER_CLIENT: Endpoint = ([10, 0, 0, 3], 6000);

    fn to_server(from: Endpoint, secs: u32, usecs: u32, frames: &[Vec<u8>]) -> (u32, u32, Vec<u8>) {
        (secs, usecs, ip_tcp_packet(from, SERVER, &frames.concat()))
    }

    fn to_client(to: Endpoint, secs: u32, usecs: u32, frame: Vec<u8>) -> (u32, u32, Vec<u8>) {
        (secs, usecs, ip_tcp_packet(SERVER, to, &frame))
    }

    fn get(key: &[u8]) -> Vec<u8> {
        request_frame(OPCODE_GET, &[], key, &[])
    }

    fn hit(opcode: u8, key: &[u8], value: &[u8]) -> Vec<u8> {
        response_frame(opcode, &[0; 4], key, value)
    }

    /// `(key, latency in microseconds)` of every pair in the capture.
    fn pairs(records: &[(u32, u32, Vec<u8>)]) -> Vec<(String, u128)> {
        let mut reader = reader_over(pcap_file(records));
        let mut result = Vec::new();
        while let Some(mut rr) = reader.read().unwrap() {
            result.push((rr.key(), rr.latency().as_micros()));
        }
        result
    }

    #[test]
    fn pipelined_requests_are_paired_with_responses_in_send_order() {
        let records = [
            to_server(CLIENT, 1, 0, &[get(b"a"), get(b"b")]),
            to_client(CLIENT, 1, 100, hit(OPCODE_GET, b"", b"1")),
            to_client(CLIENT, 1, 200, hit(OPCODE_GET, b"", b"22")),
        ];
        assert_eq!(pairs(&records), [("a".into(), 100), ("b".into(), 200)]);
    }

    #[test]
    fn a_response_is_paired_by_opaque_past_silent_quiet_misses() {
        let records = [
            to_server(
                CLIENT,
                1,
                0,
                &[
                    with_opaque(request_frame(OPCODE_GETQ, &[], b"miss", &[]), 1),
                    with_opaque(request_frame(OPCODE_GETQ, &[], b"hit", &[]), 2),
                ],
            ),
            to_client(CLIENT, 1, 100, with_opaque(hit(OPCODE_GETQ, b"", b"v"), 2)),
        ];
        assert_eq!(pairs(&records), [("hit".into(), 100)]);
    }

    #[test]
    fn a_silent_miss_is_not_paired_with_a_later_response_for_the_same_key() {
        let records = [
            to_server(CLIENT, 1, 0, &[request_frame(OPCODE_GETKQ, &[], b"k", &[])]),
            to_server(CLIENT, 5, 0, &[request_frame(OPCODE_GETK, &[], b"k", &[])]),
            to_client(CLIENT, 5, 100, hit(OPCODE_GETK, b"k", b"v")),
        ];
        // Pairing with the first request would report a latency of ~4 s.
        assert_eq!(pairs(&records), [("k".into(), 100)]);
    }

    #[test]
    fn a_noop_response_closes_the_quiet_requests_sent_before_it() {
        let records = [
            to_server(
                CLIENT,
                1,
                0,
                &[
                    request_frame(OPCODE_GETKQ, &[], b"k", &[]),
                    request_frame(OPCODE_NOOP, &[], b"", &[]),
                ],
            ),
            to_client(CLIENT, 1, 50, response_frame(OPCODE_NOOP, &[], b"", &[])),
            to_server(CLIENT, 5, 0, &[request_frame(OPCODE_GETKQ, &[], b"k", &[])]),
            to_client(CLIENT, 5, 100, hit(OPCODE_GETKQ, b"k", b"v")),
        ];
        assert_eq!(pairs(&records), [("".into(), 50), ("k".into(), 100)]);
    }

    #[test]
    fn a_response_is_paired_only_with_a_request_of_the_same_opcode() {
        let records = [
            to_server(CLIENT, 1, 0, &[request_frame(OPCODE_GETQ, &[], b"a", &[])]),
            to_server(CLIENT, 1, 10, &[get(b"b")]),
            to_client(CLIENT, 1, 30, hit(OPCODE_GET, b"", b"v")),
        ];
        assert_eq!(pairs(&records), [("b".into(), 20)]);
    }

    #[test]
    fn getk_responses_are_paired_by_key() {
        let records = [
            to_server(
                CLIENT,
                1,
                0,
                &[
                    request_frame(OPCODE_GETKQ, &[], b"a", &[]),
                    request_frame(OPCODE_GETKQ, &[], b"b", &[]),
                ],
            ),
            to_client(CLIENT, 1, 100, hit(OPCODE_GETKQ, b"b", b"v")),
        ];
        assert_eq!(pairs(&records), [("b".into(), 100)]);
    }

    #[test]
    fn connections_are_paired_independently() {
        let records = [
            to_server(CLIENT, 1, 0, &[get(b"a")]),
            to_server(OTHER_CLIENT, 1, 10, &[get(b"b")]),
            to_client(OTHER_CLIENT, 1, 30, hit(OPCODE_GET, b"", b"v")),
            to_client(CLIENT, 1, 50, hit(OPCODE_GET, b"", b"v")),
        ];
        assert_eq!(pairs(&records), [("b".into(), 20), ("a".into(), 50)]);
    }

    #[test]
    fn a_response_without_a_captured_request_is_ignored() {
        let records = [to_client(CLIENT, 1, 0, hit(OPCODE_GET, b"", b"v"))];
        assert!(pairs(&records).is_empty());
    }

    fn reader_over(file: Vec<u8>) -> Reader<Cursor<Vec<u8>>> {
        Reader::new(Cursor::new(file)).unwrap()
    }

    fn answered_get(secs: u32, key: &[u8]) -> Vec<(u32, u32, Vec<u8>)> {
        vec![
            (
                secs,
                0,
                ip_tcp_packet(CLIENT, SERVER, &request_frame(OPCODE_GET, &[], key, &[])),
            ),
            (
                secs,
                100,
                ip_tcp_packet(
                    SERVER,
                    CLIENT,
                    &response_frame(OPCODE_GET, &[0; 4], &[], b"v"),
                ),
            ),
        ]
    }

    #[test]
    fn a_complete_capture_ends_with_none() {
        let mut reader = reader_over(pcap_file(&answered_get(1, b"a")));
        assert!(reader.read().unwrap().is_some());
        assert!(reader.read().unwrap().is_none());
    }

    #[test]
    fn a_capture_without_records_ends_with_none() {
        assert!(reader_over(pcap_file(&[])).read().unwrap().is_none());
    }

    #[test]
    fn a_truncated_last_record_is_an_error_after_the_complete_pairs() {
        let mut records = answered_get(1, b"a");
        records.extend(answered_get(2, b"b"));
        let mut file = pcap_file(&records);
        file.truncate(file.len() - 1);

        let mut reader = reader_over(file);
        assert!(reader.read().unwrap().is_some());
        let err = reader.read().err().expect("truncation must be reported");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn a_truncated_record_header_is_an_error() {
        let mut file = pcap_file(&answered_get(1, b"a"));
        file.extend([0u8; 7]); // 7 of the 16 header bytes
        let mut reader = reader_over(file);
        assert!(reader.read().unwrap().is_some());
        assert!(reader.read().is_err());
    }

    #[test]
    fn a_read_failure_is_an_error_not_an_end_of_file() {
        struct FailingAfterHeader(Cursor<Vec<u8>>);
        impl Read for FailingAfterHeader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match self.0.read(buf)? {
                    0 => Err(io::Error::other("disk error")),
                    n => Ok(n),
                }
            }
        }
        let mut reader = Reader::new(FailingAfterHeader(Cursor::new(pcap_file(&[])))).unwrap();
        assert_eq!(reader.read().err().unwrap().to_string(), "disk error");
    }
}
