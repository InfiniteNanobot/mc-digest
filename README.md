English | [日本語](README.ja.md)

# mc-digest

`mc-digest` is a CLI tool that analyzes Memcached traffic captured by tcpdump (using the binary protocol) and displays the request count, latency, hit rate, and access statistics for each key.

## Requirements

- Rust 1.96.0 or later (when building from source)
- A capture file in **pcap format**, captured with tcpdump or a similar tool
- Memcached TCP traffic (the default port is 11211)

The following binary protocol operations are currently supported primarily:

- Get: `GET`, `GETQ`, `GETK`, `GETKQ`
- Set: `SET`, `ADD`, `REPLACE`

## Usage

### 1. Capture traffic

Capture both requests and responses. The `-s 0` option saves packets without truncating them.

```console
$ sudo tcpdump -i eth0 -s 0 -w dumpfile.pcap 'tcp port 11211'
```

Press `Ctrl-C` to stop the capture. Packet loss during capture, as well as capturing only one direction of the traffic, may prevent requests and responses from being matched and therefore cause some traffic to be omitted from the statistics.

### 2. Analyze the capture

```console
$ mc-digest dumpfile.pcap
```

Specify one pcap file as the argument. There are no additional options. After reading all packets to be analyzed, the tool prints a summary and Get/Set statistics to standard output.

## Example output

The following example shows the output format. The numbers are for illustrative purposes only.

```text
Summary:
	Duration: 60 sec
	Total read packet: 1,234,567 / Total memcached packet: 987,654
	Total request count: 493,827, Get: 96.00%, Set: 4.00%
	Max Get Value Size: 64.00k bytes (user:profile:123)
	Max Set Value Size: 128.00k bytes (session:abc)
	Average Latency: 842 usec
------------------------------

Get:
	count: 474,074 (miss 12,345)
	Per second: 7901.23 qps
	hit rate: 97.40%
	compressed rate: 18.20%
	total traffic: 1.23G
	Average Latency: 801 usec
Most popular keys
	Rank	Key	Times	Size
	1	user:profile:123	120,000	12,345B
	2	config:feature_flags	98,765	2,048B
Most biggest keys
	Rank	Key	Times	Size
	1	article:large	42	64,000B
	2	user:profile:123	120,000	12,345B
Most trafficked keys
	Rank	Key	Times	TotalSize
	1	user:profile:123	120,000	1,481,400,000B
	2	config:feature_flags	98,765	202,782,720B
------------------------------

Set:
	count: 19,753 (total value size: 2,500,000 byte, ave: 126 byte)
	Per second: 329.22 qps
	Average Latency: 910 usec
Most popular keys
	Rank	Key	Times	Size
	1	session:abc	2,345	1,024B
	2	user:profile:123	1,234	12,345B
Most biggest keys
	Rank	Key	Times	Size
	1	session:large	3	128,000B
	2	user:profile:123	1,234	12,345B
```

### Meaning of each item

- `Duration`: The number of seconds from the start to the end of the matched requests in the capture.
- `Total read packet`: The total number of packets read from the pcap. `Total memcached packet` is the number of packets identified as Memcached packets among them.
- `Total request count`: The total number of requests that could be matched with responses. `Get` and `Set` are the percentages for each type.
- `Per second`: The average QPS for Get/Set during the capture period.
- `hit rate`: The percentage of Get requests that returned a value. `miss` is the number of times a value was not found.
- `compressed rate`: The percentage of Gets that returned a value and had the compression flag set.
- `Size`: The maximum value size for each key. `TotalSize`: The total value size transferred through accesses to the key.
- `Most popular keys`: Keys ordered by access count; `Most biggest keys`: keys ordered by maximum value size; `Most trafficked keys`: keys ordered by traffic volume.

The top 10 keys are displayed separately for Get and Set. The `k`, `M`, `G`, and `T` size suffixes use SI prefixes (multiples of 1,000).

## Build

```console
$ cargo build --release
```

The generated binary is located at `target/release/mc-digest`.

```console
$ target/release/mc-digest dumpfile.pcap
```

There are no dependencies on external crates.
