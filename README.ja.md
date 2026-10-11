[English](README.md) | 日本語

# mc-digest

`mc-digest` は、tcpdump で取得した Memcached の通信（バイナリプロトコル）を解析し、リクエスト数、レイテンシ、ヒット率、キーごとのアクセス状況などを表示する CLI ツールです。

## 必要条件

- Rust 1.96.0 以降（ビルドする場合）
- tcpdump などで取得した **pcap 形式**のキャプチャファイル
- Memcached の TCP 通信（デフォルトポートは 11211）

現在解析できるのは、主に以下のバイナリプロトコルの操作です。

- Get: `GET`, `GETQ`, `GETK`, `GETKQ`
- Set: `SET`, `ADD`, `REPLACE`

## 使い方

### 1. 通信をキャプチャする

リクエストとレスポンスの両方向を含めてキャプチャします。`-s 0` はパケットを省略せず保存するための指定です。

```console
$ sudo tcpdump -i eth0 -s 0 -w dumpfile.pcap 'tcp port 11211'
```

キャプチャを終了するには `Ctrl-C` を押します。キャプチャ中に発生したパケットロスや、片方向だけのキャプチャではリクエストとレスポンスを対応付けられないため、統計に反映されない通信があります。

### 2. 解析する

```console
$ mc-digest dumpfile.pcap
```

引数には pcap ファイルを 1 つ指定します。追加のオプションはありません。解析対象のパケットを読み終えると、標準出力にサマリーと Get/Set の統計を表示します。

## 出力例

以下は出力の形式を示す例です。数値は説明用です。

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

### 項目の意味

- `Duration`: キャプチャ内で対応付けられたリクエストの開始から終了までの秒数。
- `Total read packet`: pcap から読み込んだ全パケット数。`Total memcached packet` はそのうち Memcached と判定されたパケット数。
- `Total request count`: リクエストとレスポンスを対応付けられた総数。`Get` と `Set` はその内訳の割合です。
- `Per second`: キャプチャ期間中の Get/Set の平均 QPS。
- `hit rate`: Get のうち、値が返ったリクエストの割合。`miss` は値が見つからなかった回数です。
- `compressed rate`: 値が返った Get のうち、圧縮フラグが付いていた割合。
- `Size`: キーごとの最大値サイズ、`TotalSize`: キーへのアクセスで転送された値サイズの合計。
- `Most popular keys`: アクセス回数順、`Most biggest keys`: 値の最大サイズ順、`Most trafficked keys`: 転送量順のキー一覧。

キー一覧は Get/Set それぞれ上位 10 件を表示します。サイズ表示の `k`、`M`、`G`、`T` は SI 接頭辞（1,000 倍単位）です。

## ビルド

```console
$ cargo build --release
```

生成されたバイナリは `target/release/mc-digest` にあります。

```console
$ target/release/mc-digest dumpfile.pcap
```

外部クレートへの依存はありません。
