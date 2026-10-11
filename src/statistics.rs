use std::collections::HashMap;
use std::io::{self, Read};

use crate::humanize;
use crate::memcached::{Reader, RequestAndResponse};

struct KeyStat {
    key: String,
    count: i64,
    size: u32,
    total_size: u64,
}

pub struct Stat<R: Read> {
    get_keys: HashMap<String, KeyStat>,
    set_keys: HashMap<String, KeyStat>,
    total_count: i64,
    max_get_value_size: u32,
    max_get_value_key: String,
    max_set_value_size: u32,
    max_set_value_key: String,
    get_count: i64,
    get_not_found_count: i64,
    get_compressed_count: i64,
    set_count: i64,
    total_set_size: u64,
    total_get_size: u64,
    pub stream: Reader<R>,
    start_time_ns: i64,
    end_time_ns: i64,
    start_time_secs: i64,
    end_time_secs: i64,
    total_latency: i64,
    total_get_latency: i64,
    total_set_latency: i64,
}

impl<R: Read> Stat<R> {
    pub fn new(stream: Reader<R>) -> Self {
        Self {
            get_keys: HashMap::new(),
            set_keys: HashMap::new(),
            total_count: 0,
            max_get_value_size: 0,
            max_get_value_key: String::new(),
            max_set_value_size: 0,
            max_set_value_key: String::new(),
            get_count: 0,
            get_not_found_count: 0,
            get_compressed_count: 0,
            set_count: 0,
            total_set_size: 0,
            total_get_size: 0,
            stream,
            start_time_ns: 0,
            end_time_ns: 0,
            start_time_secs: 0,
            end_time_secs: 0,
            total_latency: 0,
            total_get_latency: 0,
            total_set_latency: 0,
        }
    }

    /// Consumes the capture. On `Err` the statistics hold every pair read
    /// before the error, so a partial report can still be printed.
    pub fn start(&mut self) -> io::Result<()> {
        while let Some(rr) = self.stream.read()? {
            self.dispatch(rr);
        }
        Ok(())
    }

    fn dispatch(&mut self, mut rr: RequestAndResponse) {
        self.total_count += 1;
        self.total_latency += rr.latency().as_nanos() as i64;

        let time = rr.time();
        if self.start_time_ns == 0 {
            self.start_time_ns = time.unix_nanos();
            self.start_time_secs = time.secs;
        }
        self.end_time_ns = time.unix_nanos();
        self.end_time_secs = time.secs;

        if rr.is_get() {
            self.get(&mut rr);
        } else if rr.is_set() {
            self.set(&mut rr);
        }
    }

    fn get(&mut self, rr: &mut RequestAndResponse) {
        self.get_count += 1;
        self.total_get_latency += rr.latency().as_nanos() as i64;

        let value_size = if rr.is_not_found() {
            0
        } else {
            rr.value_size()
        };
        let key = rr.key();
        add_key(&key, value_size, &mut self.get_keys);
        self.total_get_size += value_size as u64;

        if rr.is_not_found() {
            self.get_not_found_count += 1;
        }
        if rr.is_compressed() {
            self.get_compressed_count += 1;
        }
        if !rr.is_not_found() && self.max_get_value_size <= rr.value_size() {
            self.max_get_value_size = value_size;
            self.max_get_value_key = key;
        }
    }

    fn set(&mut self, rr: &mut RequestAndResponse) {
        self.set_count += 1;
        self.total_set_latency += rr.latency().as_nanos() as i64;

        let key = rr.key();
        let vs = rr.value_size();
        add_key(&key, vs, &mut self.set_keys);
        self.total_set_size += vs as u64;

        if self.max_set_value_size <= vs {
            self.max_set_value_size = vs;
            self.max_set_value_key = key;
        }
    }

    fn get_rate(&self) -> f64 {
        percent(self.get_count, self.total_count)
    }

    fn set_rate(&self) -> f64 {
        percent(self.set_count, self.total_count)
    }

    fn queries_per_second(&self, count: i64) -> f64 {
        let duration_ns = self.end_time_ns - self.start_time_ns;
        if duration_ns <= 0 {
            return 0.0;
        }
        count as f64 / (duration_ns as f64 / 1_000_000_000.0)
    }

    fn get_query_second(&self) -> f64 {
        self.queries_per_second(self.get_count)
    }

    fn set_query_second(&self) -> f64 {
        self.queries_per_second(self.set_count)
    }

    fn hit_rate(&self) -> f64 {
        percent(self.get_count - self.get_not_found_count, self.get_count)
    }

    fn compressed_rate(&self) -> f64 {
        percent(
            self.get_compressed_count,
            self.get_count - self.get_not_found_count,
        )
    }

    fn most_popular_get_keys(&self, n: usize) -> Vec<&KeyStat> {
        most_popular_keys(n, &self.get_keys)
    }

    fn most_popular_set_keys(&self, n: usize) -> Vec<&KeyStat> {
        most_popular_keys(n, &self.set_keys)
    }

    fn most_biggest_get_keys(&self, n: usize) -> Vec<&KeyStat> {
        most_biggest_keys(n, &self.get_keys)
    }

    fn most_biggest_set_keys(&self, n: usize) -> Vec<&KeyStat> {
        most_biggest_keys(n, &self.set_keys)
    }

    fn most_trafficked_get_keys(&self, n: usize) -> Vec<&KeyStat> {
        most_trafficked_keys(n, &self.get_keys)
    }

    fn print_summary(&self) {
        println!("Summary:");
        println!(
            "\tDuration: {} sec",
            self.end_time_secs - self.start_time_secs
        );
        println!(
            "\tTotal read packet: {} / Total memcached packet: {}",
            self.stream.total_packet_count, self.stream.memcached_packet_count
        );
        println!(
            "\tTotal request count: {}, Get: {:.2}%, Set: {:.2}%",
            humanize::int_comma(self.total_count),
            self.get_rate(),
            self.set_rate()
        );
        println!(
            "\tMax Get Value Size: {} bytes ({})",
            humanize::uint32_si(self.max_get_value_size),
            self.max_get_value_key
        );
        println!(
            "\tMax Set Value Size: {} bytes ({})",
            humanize::uint32_si(self.max_set_value_size),
            self.max_set_value_key
        );
        println!(
            "\tAverage Latency: {} usec",
            average_usec(self.total_latency, self.total_count)
        );
    }

    pub fn print_basic(&self, num: usize) {
        self.print_summary();
        println!("------------------------------");
        println!();

        println!("Get:");
        println!(
            "\tcount: {} (miss {})",
            humanize::int_comma(self.get_count),
            humanize::int_comma(self.get_not_found_count)
        );
        println!("\tPer second: {:.2} qps", self.get_query_second());
        println!("\thit rate: {:.2}%", self.hit_rate());
        println!("\tcompressed rate: {:.2}%", self.compressed_rate());
        println!(
            "\ttotal traffic: {}B",
            humanize::int64_si(self.total_get_size as i64)
        );
        if self.get_count > 0 {
            println!(
                "\tAverage Latency: {} usec",
                average_usec(self.total_get_latency, self.get_count)
            );
            println!("Most popular keys");
            print_key_table(&self.most_popular_get_keys(num), "Size");
            println!("Most biggest keys");
            print_key_table(&self.most_biggest_get_keys(num), "Size");
            println!("Most trafficked keys");
            print_key_table_total(&self.most_trafficked_get_keys(num));
        }
        println!("------------------------------");
        println!();

        println!("Set:");
        if self.set_count > 0 {
            println!(
                "\tcount: {} (total value size: {} byte, ave: {} byte)",
                humanize::int_comma(self.set_count),
                humanize::uint64_comma(self.total_set_size),
                humanize::uint64_comma(self.total_set_size / self.set_count as u64)
            );
            println!("\tPer second: {:.2} qps", self.set_query_second());
            println!(
                "\tAverage Latency: {} usec",
                average_usec(self.total_set_latency, self.set_count)
            );
            println!("Most popular keys");
            print_key_table(&self.most_popular_set_keys(num), "Size");
            println!("Most biggest keys");
            print_key_table(&self.most_biggest_set_keys(num), "Size");
        } else {
            println!("\tcount: 0");
        }
    }
}

/// `part / whole` as a percentage; 0 when there is nothing to divide by.
///
/// Returning NaN (plain float division) was rejected because it prints as
/// "NaN%" in the report; returning `Option` was rejected because every
/// caller would only map `None` to the same "0.00%".
fn percent(part: i64, whole: i64) -> f64 {
    if whole <= 0 {
        return 0.0;
    }
    part as f64 / whole as f64 * 100.0
}

/// Mean of nanosecond durations in whole microseconds, 0 for no samples.
///
/// Integer division is kept on purpose: the report has always shown whole
/// microseconds, and a float mean would only be truncated again on output.
fn average_usec(total_ns: i64, count: i64) -> i64 {
    if count <= 0 {
        return 0;
    }
    total_ns / count / 1000
}

fn print_key_table(keys: &[&KeyStat], size_label: &str) {
    println!("\tRank\tKey\tTimes\t{}", size_label);
    for (i, v) in keys.iter().enumerate() {
        println!(
            "\t{}\t{}\t{}\t{}B",
            i + 1,
            v.key,
            humanize::int_comma(v.count),
            humanize::uint32_comma(v.size)
        );
    }
}

fn print_key_table_total(keys: &[&KeyStat]) {
    println!("\tRank\tKey\tTimes\tTotalSize");
    for (i, v) in keys.iter().enumerate() {
        println!(
            "\t{}\t{}\t{}\t{}B",
            i + 1,
            v.key,
            humanize::int_comma(v.count),
            humanize::uint64_comma(v.total_size)
        );
    }
}

fn add_key(key: &str, size: u32, m: &mut HashMap<String, KeyStat>) {
    match m.get_mut(key) {
        Some(stat) => {
            stat.count += 1;
            stat.total_size += size as u64;
            if stat.size < size {
                stat.size = size;
            }
        }
        None => {
            m.insert(
                key.to_owned(),
                KeyStat {
                    key: key.to_owned(),
                    count: 1,
                    size,
                    total_size: size as u64,
                },
            );
        }
    }
}

/// Keys ranked by `metric`, largest first; equal metrics are ordered by key.
///
/// The key tie-break is required because `HashMap` iteration order is
/// randomised per process, so ranking by the metric alone made tied rows
/// change between runs of the same capture. A stable sort does not help for
/// the same reason: it preserves an input order that is itself arbitrary.
fn top_keys(
    n: usize,
    key_map: &HashMap<String, KeyStat>,
    metric: fn(&KeyStat) -> u64,
) -> Vec<&KeyStat> {
    let mut keys: Vec<&KeyStat> = key_map.values().collect();
    keys.sort_by(|a, b| metric(b).cmp(&metric(a)).then_with(|| a.key.cmp(&b.key)));
    keys.truncate(n);
    keys
}

fn most_popular_keys(n: usize, key_map: &HashMap<String, KeyStat>) -> Vec<&KeyStat> {
    top_keys(n, key_map, |k| k.count as u64)
}

fn most_biggest_keys(n: usize, key_map: &HashMap<String, KeyStat>) -> Vec<&KeyStat> {
    top_keys(n, key_map, |k| k.size as u64)
}

fn most_trafficked_keys(n: usize, key_map: &HashMap<String, KeyStat>) -> Vec<&KeyStat> {
    top_keys(n, key_map, |k| k.total_size)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::memcached::test_support::*;
    use crate::memcached::{OPCODE_GET, OPCODE_SET};

    fn client_to_server(payload: &[u8]) -> Vec<u8> {
        ip_tcp_packet(CLIENT, SERVER, payload)
    }

    fn server_to_client(payload: &[u8]) -> Vec<u8> {
        ip_tcp_packet(SERVER, CLIENT, payload)
    }

    fn analyze(records: &[(u32, u32, Vec<u8>)]) -> Stat<Cursor<Vec<u8>>> {
        let mut stat = Stat::new(Reader::new(Cursor::new(pcap_file(records))).unwrap());
        stat.start().unwrap();
        stat
    }

    /// One answered GET: request at `secs`.000000, response `latency_us` later.
    fn answered_get(
        secs: u32,
        latency_us: u32,
        key: &[u8],
        value: Option<&[u8]>,
    ) -> [(u32, u32, Vec<u8>); 2] {
        let response = match value {
            Some(v) => response_frame(OPCODE_GET, &[0; 4], &[], v),
            None => not_found_response_frame(OPCODE_GET),
        };
        [
            (
                secs,
                0,
                client_to_server(&request_frame(OPCODE_GET, &[], key, &[])),
            ),
            (secs, latency_us, server_to_client(&response)),
        ]
    }

    fn answered_set(secs: u32, key: &[u8], value: &[u8]) -> [(u32, u32, Vec<u8>); 2] {
        [
            (
                secs,
                0,
                client_to_server(&request_frame(OPCODE_SET, &[0; 8], key, value)),
            ),
            (
                secs,
                10,
                server_to_client(&response_frame(OPCODE_SET, &[], &[], &[])),
            ),
        ]
    }

    #[test]
    fn a_truncated_capture_is_an_error_but_keeps_the_pairs_before_it() {
        let mut records = answered_get(1, 100, b"a", Some(b"v")).to_vec();
        records.extend(answered_get(2, 100, b"b", Some(b"v")));
        let mut file = pcap_file(&records);
        file.truncate(file.len() - 1);

        let mut stat = Stat::new(Reader::new(Cursor::new(file)).unwrap());
        assert!(stat.start().is_err());
        assert_eq!(stat.get_count, 1);
    }

    #[test]
    fn a_set_larger_than_one_segment_counts_with_its_full_size() {
        let value = vec![b'x'; 5000];
        let request = request_frame(OPCODE_SET, &[0; 8], b"big", &value);
        let records = [
            (1, 0, client_to_server(&request[..1448])),
            (1, 1, client_to_server(&request[1448..])), // continuation, not a frame
            (
                1,
                50,
                server_to_client(&response_frame(OPCODE_SET, &[], &[], &[])),
            ),
        ];
        let stat = analyze(&records);
        assert_eq!((stat.set_count, stat.total_set_size), (1, 5000));
        assert_eq!(stat.max_set_value_size, 5000);
    }

    #[test]
    fn one_hit_and_one_miss_make_a_50_percent_hit_rate() {
        let mut records = answered_get(1, 100, b"a", Some(b"0123456789")).to_vec();
        records.extend(answered_get(2, 100, b"b", None));
        let stat = analyze(&records);
        assert_eq!((stat.get_count, stat.get_not_found_count), (2, 1));
        assert_eq!(stat.hit_rate(), 50.0);
    }

    #[test]
    fn get_traffic_is_the_size_of_returned_values_and_misses_count_as_zero() {
        let mut records = answered_get(1, 100, b"a", Some(b"0123456789")).to_vec();
        records.extend(answered_get(2, 100, b"b", None));
        assert_eq!(analyze(&records).total_get_size, 10);
    }

    #[test]
    fn set_traffic_is_the_size_of_the_value_in_the_request() {
        let stat = analyze(&answered_set(1, b"k", b"12345"));
        assert_eq!((stat.set_count, stat.total_set_size), (1, 5));
        assert_eq!(stat.max_set_value_key, "k");
    }

    #[test]
    fn average_latency_is_response_time_minus_request_time() {
        let mut records = answered_get(1, 100, b"a", Some(b"v")).to_vec();
        records.extend(answered_get(2, 300, b"b", Some(b"v")));
        assert_eq!(average_usec(analyze(&records).total_latency, 2), 200);
    }

    #[test]
    fn a_request_without_a_response_is_not_counted() {
        let request = (
            1,
            0,
            client_to_server(&request_frame(OPCODE_GET, &[], b"a", &[])),
        );
        assert_eq!(analyze(&[request]).total_count, 0);
    }

    #[test]
    fn packets_that_are_not_memcached_are_read_but_not_analysed() {
        let noise = (1, 0, client_to_server(&[0x47; 30])); // "GET ..." style text, not binary protocol
        let stat = analyze(&[noise]);
        assert_eq!(
            (
                stat.stream.total_packet_count,
                stat.stream.memcached_packet_count
            ),
            (1, 0)
        );
    }

    #[test]
    fn get_and_set_rates_split_the_requests() {
        let mut records = answered_get(1, 100, b"a", Some(b"v")).to_vec();
        records.extend(answered_get(2, 100, b"a", Some(b"v")));
        records.extend(answered_get(3, 100, b"a", Some(b"v")));
        records.extend(answered_set(4, b"a", b"v"));
        let stat = analyze(&records);
        assert_eq!((stat.get_rate(), stat.set_rate()), (75.0, 25.0));
    }

    #[test]
    fn query_rate_spans_first_to_last_request_time() {
        let mut records = answered_get(10, 100, b"a", Some(b"v")).to_vec();
        records.extend(answered_get(12, 100, b"a", Some(b"v")));
        let stat = analyze(&records);
        assert_eq!(stat.get_query_second(), 1.0); // 2 gets over 2 s
    }

    /// pcap global header only: a capture that contains no packets.
    fn empty_capture_stat() -> Stat<Cursor<Vec<u8>>> {
        let mut global_header = vec![0u8; 24];
        global_header[0] = 0xa1;
        Stat::new(Reader::new(Cursor::new(global_header)).unwrap())
    }

    #[test]
    fn an_empty_capture_reports_zeros_instead_of_panicking() {
        let mut stat = empty_capture_stat();
        stat.start().unwrap();
        stat.print_basic(10);
        assert_eq!(stat.get_rate(), 0.0);
        assert_eq!(stat.set_rate(), 0.0);
        assert_eq!(stat.hit_rate(), 0.0);
        assert_eq!(stat.compressed_rate(), 0.0);
        assert_eq!(stat.get_query_second(), 0.0);
    }

    #[test]
    fn rates_are_percentages() {
        assert_eq!(percent(1, 4), 25.0);
        assert_eq!(percent(0, 4), 0.0);
        assert_eq!(percent(4, 4), 100.0);
    }

    #[test]
    fn a_rate_over_nothing_is_zero_not_nan() {
        assert_eq!(percent(0, 0), 0.0);
        assert!(!percent(3, 0).is_nan());
    }

    #[test]
    fn compressed_rate_counts_only_hits() {
        let mut stat = empty_capture_stat();
        stat.get_count = 10;
        stat.get_not_found_count = 5;
        stat.get_compressed_count = 1;
        assert_eq!(stat.compressed_rate(), 20.0);
    }

    #[test]
    fn compressed_rate_is_zero_when_every_get_missed() {
        let mut stat = empty_capture_stat();
        stat.get_count = 3;
        stat.get_not_found_count = 3;
        assert_eq!(stat.compressed_rate(), 0.0);
    }

    #[test]
    fn average_latency_is_whole_microseconds() {
        assert_eq!(average_usec(3_000_000, 2), 1500);
        assert_eq!(average_usec(1_999, 1), 1);
    }

    #[test]
    fn average_latency_without_samples_is_zero() {
        assert_eq!(average_usec(0, 0), 0);
    }

    #[test]
    fn queries_per_second_divides_by_the_capture_duration() {
        let mut stat = empty_capture_stat();
        stat.start_time_ns = 1_000_000_000;
        stat.end_time_ns = 3_000_000_000;
        assert_eq!(stat.queries_per_second(10), 5.0);
    }

    #[test]
    fn queries_per_second_is_zero_for_a_zero_length_capture() {
        let mut stat = empty_capture_stat();
        stat.start_time_ns = 5;
        stat.end_time_ns = 5;
        assert_eq!(stat.queries_per_second(10), 0.0);
    }

    fn key_names(keys: Vec<&KeyStat>) -> Vec<&str> {
        keys.into_iter().map(|k| k.key.as_str()).collect()
    }

    fn stats_of(accesses: &[(&str, u32)]) -> HashMap<String, KeyStat> {
        let mut m = HashMap::new();
        for &(key, size) in accesses {
            add_key(key, size, &mut m);
        }
        m
    }

    #[test]
    fn popular_keys_are_ordered_by_access_count() {
        let m = stats_of(&[("a", 1), ("b", 1), ("b", 1), ("c", 1), ("c", 1), ("c", 1)]);
        assert_eq!(key_names(most_popular_keys(3, &m)), ["c", "b", "a"]);
    }

    #[test]
    fn biggest_keys_are_ordered_by_their_largest_value() {
        let m = stats_of(&[("a", 10), ("a", 30), ("b", 20)]);
        assert_eq!(key_names(most_biggest_keys(2, &m)), ["a", "b"]);
    }

    #[test]
    fn trafficked_keys_are_ordered_by_summed_value_size() {
        let m = stats_of(&[("big", 100), ("small", 40), ("small", 40), ("small", 40)]);
        assert_eq!(key_names(most_trafficked_keys(2, &m)), ["small", "big"]);
    }

    #[test]
    fn ties_are_broken_by_key_name_so_output_is_reproducible() {
        let m = stats_of(&[("b", 1), ("c", 1), ("a", 1)]);
        assert_eq!(key_names(most_popular_keys(3, &m)), ["a", "b", "c"]);
    }

    #[test]
    fn rankings_are_cut_to_n_entries() {
        let m = stats_of(&[("a", 1), ("b", 1), ("c", 1)]);
        assert_eq!(most_popular_keys(2, &m).len(), 2);
        assert_eq!(most_popular_keys(10, &m).len(), 3);
    }

    #[test]
    fn repeated_access_accumulates_count_and_total_but_keeps_the_max_size() {
        let m = stats_of(&[("k", 5), ("k", 9), ("k", 7)]);
        let k = &m["k"];
        assert_eq!((k.count, k.size, k.total_size), (3, 9, 21));
    }
}
