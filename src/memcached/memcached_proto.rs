use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use super::packet::{Packet, PacketTime};

pub const REQ_MAGIC: u8 = 0x80;
pub const RES_MAGIC: u8 = 0x81;

pub const OPCODE_GET: u8 = 0x00;
pub const OPCODE_SET: u8 = 0x01;
pub const OPCODE_ADD: u8 = 0x02;
pub const OPCODE_REPLACE: u8 = 0x03;
#[allow(dead_code)]
pub const OPCODE_DELETE: u8 = 0x04;
#[allow(dead_code)]
pub const OPCODE_INCREMENT: u8 = 0x05;
#[allow(dead_code)]
pub const OPCODE_DECREMENT: u8 = 0x06;
pub const OPCODE_GETQ: u8 = 0x09;
#[allow(dead_code)]
pub const OPCODE_NOOP: u8 = 0x0a;
pub const OPCODE_GETK: u8 = 0x0c;
pub const OPCODE_GETKQ: u8 = 0x0d;
#[allow(dead_code)]
pub const OPCODE_TOUCH: u8 = 0x1c;

const HEADER_LEN: usize = 24;
const OPCODE_OFFSET: usize = 1;
const OPAQUE_OFFSET: usize = 12;

type SharedPacket = Rc<RefCell<Packet>>;

/// Where a request frame ends in the captured payload.
struct RequestFrame {
    /// End of the frame as declared by its header; the next frame starts here.
    declared_end: usize,
    /// End of the bytes actually present: `declared_end` clipped to the payload.
    captured_end: usize,
}

impl RequestFrame {
    /// The frame starting at `offset`, or `None` when its header, extras or
    /// key are not all in `data`, or the header lengths contradict each other.
    ///
    /// The value is allowed to be missing. Requiring the whole frame would
    /// drop every SET larger than one TCP segment (~1.4 KB), because the rest
    /// of its value arrives in later segments that are not reassembled; the
    /// statistics would then only ever see small values. The value size comes
    /// from the header, so the bytes themselves are not needed.
    fn at(data: &[u8], offset: usize) -> Option<RequestFrame> {
        let header = data.get(offset..offset.checked_add(HEADER_LEN)?)?;
        let key_length = u16::from_be_bytes([header[2], header[3]]) as usize;
        let extra_length = header[4] as usize;
        let total_length =
            u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;

        if key_length + extra_length > total_length {
            return None;
        }
        let key_end = offset + HEADER_LEN + extra_length + key_length;
        if key_end > data.len() {
            return None;
        }
        let declared_end = offset.checked_add(HEADER_LEN)?.checked_add(total_length)?;
        Some(RequestFrame {
            declared_end,
            captured_end: declared_end.min(data.len()),
        })
    }
}

pub struct MemcacheRequest {
    packet: SharedPacket,
    body: Vec<u8>,
    key: Option<String>,
}

impl MemcacheRequest {
    pub fn new_from_packet(packet: &SharedPacket) -> Vec<MemcacheRequest> {
        let mut result = Vec::new();
        let data = packet.borrow().data().to_vec();
        let mut offset = 0usize;

        while let Some(frame) = RequestFrame::at(&data, offset) {
            result.push(MemcacheRequest {
                packet: Rc::clone(packet),
                body: data[offset..frame.captured_end].to_vec(),
                key: None,
            });
            offset = frame.declared_end;
        }
        result
    }

    pub fn key_length(&self) -> u32 {
        u16::from_be_bytes([self.body[2], self.body[3]]) as u32
    }

    pub fn extra_length(&self) -> u32 {
        self.body[4] as u32
    }

    pub fn total_length(&self) -> u32 {
        u32::from_be_bytes([self.body[8], self.body[9], self.body[10], self.body[11]])
    }

    pub fn opcode(&self) -> u8 {
        self.body[OPCODE_OFFSET]
    }

    pub fn opaque(&self) -> u32 {
        let o = OPAQUE_OFFSET;
        u32::from_be_bytes([
            self.body[o],
            self.body[o + 1],
            self.body[o + 2],
            self.body[o + 3],
        ])
    }

    pub fn key(&mut self) -> &str {
        if self.key.is_none() {
            let key_len = self.key_length() as usize;
            let extra_len = self.extra_length() as usize;
            let start = 24 + extra_len;
            let end = start + key_len;
            self.key = Some(String::from_utf8_lossy(&self.body[start..end]).into_owned());
        }
        self.key.as_ref().unwrap()
    }

    pub fn set_value_size(&self) -> u32 {
        value_size_of(self.total_length(), self.key_length(), self.extra_length())
    }

    // The opcode is read from this request's own frame. Reading it from the
    // packet's first frame (as a cache lookup on the shared packet did) gives
    // every request of a pipelined packet the opcode of the first one.
    pub fn is_get(&self) -> bool {
        matches!(
            self.body[OPCODE_OFFSET],
            OPCODE_GET | OPCODE_GETQ | OPCODE_GETK | OPCODE_GETKQ
        )
    }

    pub fn is_set(&self) -> bool {
        matches!(
            self.body[OPCODE_OFFSET],
            OPCODE_SET | OPCODE_ADD | OPCODE_REPLACE
        )
    }

    pub fn time(&self) -> PacketTime {
        self.packet.borrow().time
    }
}

pub struct MemcacheResponse {
    packet: SharedPacket,
}

impl MemcacheResponse {
    pub fn new(packet: SharedPacket) -> Self {
        Self { packet }
    }

    /// Header byte at `index`; 0 when the captured packet ends before it.
    ///
    /// A response is a single captured segment that may be cut off anywhere.
    /// Panicking would abort the whole analysis for one bad packet, and
    /// skipping it here would desynchronise request/response pairing, so a
    /// zero (= "no error, no flags, empty") is the least harmful stand-in.
    fn byte_at(&self, index: usize) -> u8 {
        self.packet.borrow().data().get(index).copied().unwrap_or(0)
    }

    pub fn key_length(&self) -> u32 {
        u16::from_be_bytes([self.byte_at(2), self.byte_at(3)]) as u32
    }

    pub fn extra_length(&self) -> u32 {
        self.byte_at(4) as u32
    }

    pub fn total_length(&self) -> u32 {
        u32::from_be_bytes([
            self.byte_at(8),
            self.byte_at(9),
            self.byte_at(10),
            self.byte_at(11),
        ])
    }

    pub fn value_size(&self) -> u32 {
        value_size_of(self.total_length(), self.key_length(), self.extra_length())
    }

    pub fn key(&self) -> String {
        let key_length = self.key_length() as usize;
        let start = HEADER_LEN + self.extra_length() as usize;
        let packet = self.packet.borrow();
        match packet.data().get(start..start + key_length) {
            Some(key) if key_length > 0 => String::from_utf8_lossy(key).into_owned(),
            _ => String::new(),
        }
    }

    pub fn is_compressed(&self) -> bool {
        self.extra_length() != 0 && self.byte_at(27) & 0x02 == 0x02
    }

    pub fn is_not_found(&self) -> bool {
        self.byte_at(6) == 0x00 && self.byte_at(7) == 0x01
    }

    pub fn opaque(&self) -> u32 {
        let o = OPAQUE_OFFSET;
        u32::from_be_bytes([
            self.byte_at(o),
            self.byte_at(o + 1),
            self.byte_at(o + 2),
            self.byte_at(o + 3),
        ])
    }

    /// Whether this response can be the answer to `req`: the server echoes
    /// the request's opcode and `opaque`, and GETK-style responses also carry
    /// the key.
    pub fn answers(&self, req: &mut MemcacheRequest) -> bool {
        req.opcode() == self.byte_at(OPCODE_OFFSET)
            && req.opaque() == self.opaque()
            && (!self.is_with_key() || req.key() == self.key())
    }

    pub fn is_with_key(&self) -> bool {
        matches!(self.byte_at(OPCODE_OFFSET), OPCODE_GETK | OPCODE_GETKQ)
    }

    pub fn time(&self) -> PacketTime {
        self.packet.borrow().time
    }
}

/// Value length implied by the header fields.
///
/// Saturates at 0 instead of wrapping: the header of a damaged response can
/// claim key + extras longer than the body, and a wrapped `u32` would add
/// ~4 GB to the traffic totals.
fn value_size_of(total_length: u32, key_length: u32, extra_length: u32) -> u32 {
    total_length
        .saturating_sub(key_length)
        .saturating_sub(extra_length)
}

pub struct RequestAndResponse {
    pub req: MemcacheRequest,
    pub res: MemcacheResponse,
}

impl RequestAndResponse {
    pub fn new(req: MemcacheRequest, res: MemcacheResponse) -> Self {
        Self { req, res }
    }

    pub fn key(&mut self) -> String {
        self.req.key().to_owned()
    }

    pub fn value_size(&mut self) -> u32 {
        if self.is_get() {
            self.res.value_size()
        } else {
            self.req.set_value_size()
        }
    }

    pub fn is_get(&self) -> bool {
        self.req.is_get()
    }

    pub fn is_set(&self) -> bool {
        self.req.is_set()
    }

    pub fn is_not_found(&self) -> bool {
        self.res.is_not_found()
    }

    pub fn is_compressed(&self) -> bool {
        self.res.is_compressed()
    }

    pub fn time(&self) -> PacketTime {
        self.req.time()
    }

    pub fn latency(&self) -> Duration {
        let req_ns = self.req.time().unix_nanos();
        let res_ns = self.res.time().unix_nanos();
        let diff = (res_ns - req_ns).max(0) as u64;
        Duration::from_nanos(diff)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::memcached::test_support::{
        ip_tcp_packet, not_found_response_frame, request_frame as frame, response_frame, CLIENT,
        SERVER,
    };

    const GET_KEY: &[u8] = b"user:1";

    fn packet_with(payload: &[u8]) -> SharedPacket {
        let raw = ip_tcp_packet(CLIENT, SERVER, payload);
        Rc::new(RefCell::new(Packet::new(
            raw,
            Vec::new(),
            PacketTime::default(),
        )))
    }

    #[test]
    fn a_complete_request_yields_its_key() {
        let packet = packet_with(&frame(OPCODE_GET, &[], GET_KEY, &[]));
        let mut requests = MemcacheRequest::new_from_packet(&packet);
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].key(), "user:1");
    }

    #[test]
    fn pipelined_requests_in_one_packet_are_all_returned() {
        let mut payload = frame(OPCODE_GET, &[], b"a", &[]);
        payload.extend(frame(OPCODE_SET, &[0; 8], b"b", b"value"));
        let requests = MemcacheRequest::new_from_packet(&packet_with(&payload));
        assert_eq!(requests.len(), 2);
    }

    #[test]
    fn each_pipelined_request_is_classified_by_its_own_opcode() {
        let mut payload = frame(OPCODE_GET, &[], b"a", &[]);
        payload.extend(frame(OPCODE_SET, &[0; 8], b"b", b"v"));
        let requests = MemcacheRequest::new_from_packet(&packet_with(&payload));
        assert!(requests[0].is_get() && !requests[0].is_set());
        assert!(requests[1].is_set() && !requests[1].is_get());
    }

    #[test]
    fn add_and_replace_count_as_sets_and_getk_as_a_get() {
        for opcode in [OPCODE_SET, OPCODE_ADD, OPCODE_REPLACE] {
            let requests =
                MemcacheRequest::new_from_packet(&packet_with(&frame(opcode, &[0; 8], b"k", b"v")));
            assert!(requests[0].is_set(), "opcode {opcode:#x}");
        }
        let requests =
            MemcacheRequest::new_from_packet(&packet_with(&frame(OPCODE_GETK, &[], b"k", &[])));
        assert!(requests[0].is_get());
    }

    #[test]
    fn only_getk_responses_carry_a_key() {
        let with_key = response_frame(OPCODE_GETK, &[0; 4], b"k", b"v");
        let without_key = response_frame(OPCODE_GET, &[0; 4], &[], b"v");
        assert!(response_with(&with_key).is_with_key());
        assert!(!response_with(&without_key).is_with_key());
    }

    #[test]
    fn set_value_size_excludes_extras_and_key() {
        let packet = packet_with(&frame(OPCODE_SET, &[0; 8], b"k", b"12345"));
        let requests = MemcacheRequest::new_from_packet(&packet);
        assert_eq!(requests[0].set_value_size(), 5);
    }

    #[test]
    fn a_set_whose_value_continues_in_later_segments_keeps_its_declared_size() {
        let value = vec![b'x'; 5000];
        let full = frame(OPCODE_SET, &[0; 8], b"big", &value);
        let first_segment = &full[..1448];
        let mut requests = MemcacheRequest::new_from_packet(&packet_with(first_segment));
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].key(), "big");
        assert_eq!(requests[0].set_value_size(), 5000);
    }

    #[test]
    fn a_request_whose_key_is_cut_off_is_dropped() {
        let full = frame(OPCODE_GET, &[], b"user:1", &[]);
        let cut = &full[..full.len() - 1];
        assert!(MemcacheRequest::new_from_packet(&packet_with(cut)).is_empty());
    }

    #[test]
    fn a_request_whose_extras_are_cut_off_is_dropped() {
        let full = frame(OPCODE_SET, &[0; 8], b"", b"v");
        assert!(MemcacheRequest::new_from_packet(&packet_with(&full[..HEADER_LEN + 4])).is_empty());
    }

    #[test]
    fn requests_before_one_with_a_cut_off_key_are_kept() {
        let mut payload = frame(OPCODE_GET, &[], b"a", &[]);
        let second = frame(OPCODE_GET, &[], b"b", &[]);
        payload.extend(&second[..second.len() - 1]);
        assert_eq!(
            MemcacheRequest::new_from_packet(&packet_with(&payload)).len(),
            1
        );
    }

    #[test]
    fn key_and_extras_longer_than_the_body_are_rejected() {
        let mut payload = frame(OPCODE_GET, &[], b"abcdef", &[]);
        payload[8..12].copy_from_slice(&2u32.to_be_bytes()); // body shorter than key
        payload.extend([0u8; 16]);
        assert!(MemcacheRequest::new_from_packet(&packet_with(&payload)).is_empty());
    }

    #[test]
    fn a_body_length_of_u32_max_does_not_overflow() {
        let mut payload = frame(OPCODE_SET, &[], b"a", &[]);
        payload[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        let requests = MemcacheRequest::new_from_packet(&packet_with(&payload));
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].set_value_size(), u32::MAX - 1);
    }

    fn response_with(payload: &[u8]) -> MemcacheResponse {
        MemcacheResponse::new(packet_with(payload))
    }

    #[test]
    fn a_response_shorter_than_its_header_reads_as_empty_not_a_panic() {
        let truncated = &[RES_MAGIC, OPCODE_GET, 0, 0, 4, 0, 0, 0, 0, 0, 0, 8][..];
        let response = response_with(truncated);
        assert_eq!(response.key(), "");
        assert!(!response.is_compressed());
        assert!(!response.is_not_found());
    }

    #[test]
    fn response_value_size_never_goes_below_zero() {
        let mut payload = vec![RES_MAGIC, OPCODE_GET, 0, 9, 4, 0, 0, 0];
        payload.extend(2u32.to_be_bytes()); // body 2 B, but key 9 B + extras 4 B claimed
        payload.extend([0u8; 16]);
        assert_eq!(response_with(&payload).value_size(), 0);
    }

    #[test]
    fn not_found_status_is_recognised() {
        let payload = not_found_response_frame(OPCODE_GET);
        assert!(response_with(&payload).is_not_found());
    }

    #[test]
    fn compressed_flag_is_read_from_the_extras() {
        let payload = response_frame(OPCODE_GET, &[0, 0, 0, 0x02], &[], b"v");
        assert!(response_with(&payload).is_compressed());
    }
}
