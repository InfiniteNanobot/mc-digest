mod humanize;
mod memcached;
mod statistics;

use std::fs::File;
use std::process;

use crate::memcached::Reader;
use crate::statistics::Stat;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: mc-digest filename");
        process::exit(1);
    }

    let f = File::open(&args[1]).unwrap_or_else(|e| {
        eprintln!("Error: {}", e);
        process::exit(1);
    });

    let reader = Reader::new(f).unwrap_or_else(|e| {
        eprintln!("Error reading pcap: {}", e);
        process::exit(1);
    });

    let mut stat = Stat::new(reader);
    let result = stat.start();
    // The report is printed even when reading failed: a capture cut short
    // (e.g. copied while tcpdump was still writing) still holds useful data.
    // Only the exit status and the message tell that it is incomplete,
    // instead of silently presenting a partial report as the whole capture.
    stat.print_basic(10);
    if let Err(e) = result {
        eprintln!("Error: {e}; the report covers only the packets before it");
        process::exit(1);
    }
}
