# Improvements

## Done

### Bugs / robustness (`124deee`)
1. An empty pcap panicked with `attempt to divide by zero` (average latency).
2. Rates were NaN and qps was inf when a count or the capture duration was 0.
3. Requests whose key + extras exceed the body length were sliced out of range.
4. `u32` subtraction in `set_value_size` / `value_size` could underflow.
5. Responses were read at fixed indices (`d[27]`, ...) and panicked when truncated.
6. `total_length + 24` could overflow `u32`.

### Design / maintainability
7. GET/SET was decided from the shared `packet.data_cache`; pipelined requests took the first frame's opcode (`45a8349`).
8. `MemcacheResponse` copied the whole payload on every accessor call (fixed together with 5 in `124deee`).
9. Ranking order of tied keys depended on `HashMap` order (`31c597a`).
10. `uint32_si` used `f32` (`86b9907`).
11. Four clippy warnings; `cargo fmt` not applied (`7dc92eb`).
12. Tests covered `humanize` only (`10b3b04`).

### Second round
18. **Panic on a packet without `0x45 0x00`.** The IP-header search falls back to offset 0, and an arbitrary first byte gives an IHL beyond the buffer (`range start index 60 out of range for slice of length 50`). `transport_data` and `tcp_header_length` index without bounds checks, so a short TCP header panics as well. Reproduced with a 50-byte packet starting with `0x4f`. (`455d9ed`)
19. **Read errors are reported as a normal end of file.** `read_from_file` turns every error into EOF, and `Stat::start` stops at the first `Err`. A truncated last record or an I/O error produces a report that looks complete, and the exit code is 0. (`1da1fba`)
23. **Large SETs are dropped.** Since `124deee`, requests whose value is not fully contained in the packet are discarded. Without TCP reassembly, any SET larger than one segment (~1.4 KB) is dropped, so set counts, traffic and max size are biased toward small values. The header and key are enough for the statistics, so the value should not need to be present (only the key must fit). (`506276e`)
24. **Request/response matching is ambiguous.** Non-GETK requests are keyed only by the client address. Pipelined `GETQ` and other requests on one connection overwrite each other, and responses are paired with the wrong request. The `opaque` field (bytes 12–15) is designed for this matching and should be part of the key. (`4a1a587`)

## Open

### Bugs / robustness
20. **Nanosecond pcap is read as microseconds.** The magic `0xa1b23c4d` / `0x4d3cb2a1` is not recognized, so timestamps and latency are wrong by ×1000. Other magics (including pcapng) are accepted silently instead of being rejected.
21. **Unbounded allocation from the record header.** `read_packet_body` allocates `caplen` bytes as written in the file. A corrupt length (up to 4 GiB) can exhaust memory. The length should be limited by the snaplen from the global header.
22. **Only 0x45 is accepted as the IP header.** The `0x45 0x00` search misses packets whose TOS/DSCP is not 0 and IPv4 headers with options, and it also accepts non-TCP (UDP) packets as TCP. This extends item 13.

### Accuracy of the statistics
25. **Unanswered requests are evicted only by a later response.** Since `4a1a587`, a response discards the older pending requests of its connection, so silent misses no longer pair with later responses. Requests of a connection that never gets another response (closed connection, capture started mid-stream, lost packets) still stay in memory until the end.
26. **Commands other than GET/SET are invisible.** `DELETE`, `INCR`, `TOUCH`, ... are counted in the total, but the report shows only GET and SET rates, which then do not add up to 100%. An "Other" line (or per-opcode counts) is needed.
27. **The compression flag is client-specific.** Bit `0x02` of the flags is one client's convention. Other clients use other bits, so the compressed rate can be wrong. It should be configurable or documented.
28. **The start time uses 0 as "unset".** `start_time_ns == 0` is used as a sentinel. `Option` states the intent and does not depend on the epoch value.

### Performance
29. **Unbuffered file reads.** `File` is read without `BufReader`, which costs two `read` syscalls per packet.
30. **Each packet is copied several times.** The frame (`body`, unused) and the IP packet (`buf`) are separate copies, and requests copy the payload again (the `data_cache` copy was removed in `455d9ed`).

### Output / CLI / tooling
31. **Keys are printed as is.** Binary keys or keys containing tabs or newlines break the tab-separated tables. They should be escaped.
32. **No CI.** `cargo fmt --check`, `cargo clippy -D warnings` and `cargo test` are not run on push (e.g. GitHub Actions).
33. **Only the first response in a packet is read.** Responses to pipelined requests often arrive together in one TCP segment, but `MemcacheResponse` reads only the frame at offset 0, so the others are lost and their requests are later discarded as silent misses. Responses should be split into frames like requests are.

## Not planned (design constraints)
13. The IP header is found by searching for the byte pattern `0x45 0x00`, which can misdetect (see also 22). Decoding the link type from the global header would fix this.
14. Packets are re-ordered by time only within a 10-packet buffer.
15. Only IPv4 and the binary protocol are supported (no IPv6, no ASCII protocol).
16. No TCP reassembly: messages split over several segments are not handled (see 23 for the effect on SET).
17. Minimal argument handling (no `--help`, the number of ranked keys is fixed).
