# vdarchd — virtual-disk read service

Single-process service that lets backup operators spot-check virtual disks from
a read-only local binary archive. A local client may repeatedly ask for any
byte range of any image (by image id + logical byte range). The service returns
the image's bytes in logical order, with zeroes wherever no extent exists.

```
make                     # builds bin/vdarchd and bin/vdarch-build
tests/run_tests.py       # end-to-end suite (also ./replay.sh)
```

## Design in one paragraph

The archive is a flat stream of self-delimiting, independently checksummed
records. One image can span many records, records of different images can
interleave, extents can be stored in any order and leave holes. At startup the
service makes **one streaming pass** over the archive, keeping only a compact
extent catalog — never the record payloads. Each extent occupies a packed
13-byte slot: a 40-bit logical offset, a 16-bit record index, a 24-bit offset
of the bytes inside that record's payload, and a 24-bit length. The record
index points at a small per-image table of payload base offsets, so absolute
archive offsets keep their full 64-bit range without widening the slot. Slots
live in fixed-size chunks and are sorted **in place** (no second copy of the
catalog is ever allocated). A read then computes, for the requested logical
range, which parts are holes (write zeroes) and which come from extents (copy
the bytes straight from the archive with `pread` into a 128 KiB buffer).
Memory use is therefore bounded by the descriptor count, not by image size,
request size, or the size of the archive.

## Archive format (`VDARC001`)

All integers are **little-endian**. The archive is just records back to back.
Each record describes part of one image, holds a slice of that image's extent
manifest, and carries the referenced bytes inline.

### Frame — 28 bytes

| off | size | field | meaning |
|----:|-----:|-------|---------|
| 0 | 8 | `magic` | ASCII `VDARC001` |
| 8 | 4 | `body_len` | body length, 24 .. 4 MiB (4194304) |
| 12 | 4 | `frame_crc` | CRC-32 of bytes `[8,12)` then `[16,24)` (body_len, image_id) |
| 16 | 8 | `image_id` | first copy |
| 24 | 4 | `body_crc` | CRC-32 of the body **and the payload that follows it** |

### Body — `body_len` bytes

| off | size | field |
|----:|-----:|-------|
| 0 | 8 | `image_id` (second copy; must match the frame) |
| 8 | 8 | `image_size` — logical capacity of the virtual disk |
| 16 | 4 | `count` — number of extents in this record |
| 20 | 16·`count` | entries: `data_off u64, len u32, reserved u32` |
| 20+16·`count` | 4 | `footer` == `count` |
| 24+16·`count` | P | `payload`: entry 0's bytes, entry 1's bytes, ... |

Invariants: `body_len == 24 + 16·count + P` and `P == Σ entry.len`. Entry *i*'s
data lives at

```
record_off + 28 + 20 + 16·count + 4 + Σ_{j<i} entry[j].len
```

### Trailer — 28 bytes, immediately after the payload

| off | size | field |
|----:|-----:|-------|
| 0 | 8 | `magic` = ASCII `VDARCEND` |
| 8 | 4 | `body_len` (repeat) |
| 12 | 4 | `body_crc` (repeat) |
| 16 | 8 | `image_id` (third copy) |
| 24 | 4 | `trailer_crc` = CRC-32 of the preceding 24 bytes |

So a record is `frame | body | payload | trailer`, i.e. 28 + `body_len` + P + 28
bytes in total. Extents within a manifest may be in any order. One image may
appear in several records (e.g. `count` is capped per record by the 4 MiB body
limit), and its records may be interleaved with other images' records.

### Read semantics

For image *I* let *E* be the union of all extents from all records with
`image_id == I`, sorted by `data_off`. A read of `[off, off+len)`:
* is rejected unless `off + len <= image_size`;
* copies bytes from each extent overlapping the range, and writes zeroes for
  every logical byte not covered by an extent.

### Validity and error handling

A record is rejected (and its image marked **invalid**) when any of these fail:
bad `frame_crc`, `body_crc` or `trailer_crc`; any of the copies of `image_id`
or `body_len` disagree; `footer` mismatch; `body_len` ≠ declared extents +
payload (record data shorter than the declaration); a truncated record at end
of file. An image is also invalid when any extent has `data_off + len >
image_size` or two extents of the image overlap, or when `image_size` differs
between its records.

**Any read of an invalid image returns an error and zero file bytes**; valid
images are unaffected. Validation is done once, at startup, over the whole
record set of the image — a complete, readable request range is still refused
until the entire image has passed.

Damage isolation works in three layers:

1. `body_len` is checksummed by `frame_crc`, so a damaged body is skipped by
   exactly its record length.
2. If the frame is destroyed, the **trailer** at the record's end still carries
   `body_len`, `body_crc` and `image_id`; the reader locates it (its `body_len`
   places it exactly at the record end) and attributes the record to its image.
3. If body-header damage makes the frame useless but the payload is intact,
   the trailer alone fixes the length and owner.

Hence valid images before and after a bad record stay readable, and a record
whose header is damaged is still charged to its own image. Only damage that
destroys the frame, the body header *and* the trailer cannot be attributed to
any image; in that case the service **fails closed** and refuses every read
rather than return silently missing data. (Such bytes are counted in
`lost_bytes`.)

## Service API

```
vdarchd serve  --archive FILE --listen PATH|HOST:PORT [--stats FILE]
vdarchd list   --archive FILE
vdarchd fetch  --listen PATH|HOST:PORT --image ID --offset N --length N --out FILE
```

`--listen` accepts a filesystem path (Unix stream socket) or `host:port`
(TCP). `fetch` is the bundled local client; `--out -` means stdout. `--stats`
writes `peak_rss_kb`, `records`, `damaged_records`, `lost_bytes`, and `images`
on shutdown (SIGTERM/SIGINT).

### Wire protocol

Fixed 32-byte request, then a 16-byte response header followed by `msg` and
then (for reads) `data_len` bytes of image content. All little-endian.

```
request  = "VDRQ" | u32 op | u64 image_id | u64 offset | u64 length | u64 pad
           op 0 = read, 1 = list images (payload: u64 image ids, archive order)
response = u32 status | u32 msg_len | u64 data_len | msg[msg_len] | data[data_len]
           status 0 = ok; 1 = error, in which case data_len is always 0
```

One connection may carry any number of requests sequentially. The service is
single-threaded: it serves one connection at a time, which keeps peak memory
deterministic.

## Memory budget

The 1 TiB image with 192 MiB of data spread across **4,194,304 out-of-order
extents**, reading a 128 MiB range that mixes holes and data, stays under the
64 MiB RSS ceiling — measured at about 62.5 MiB peak for the valid image and
about 11–12 MiB peak for the corrupted one (the invalid image's catalog is
released, see the `[fragmented]` and `[fragmented-broken]` test cases).
Scanned record bodies are bounded by the 4 MiB `body_len` limit; only one
record is buffered at a time; reads stream through a 128 KiB buffer. At
13 bytes per slot the 4,194,304-extent catalog itself is ~52 MiB, sorted in
place so validation never needs a second copy. A safety valve of 6 Mi
descriptors bounds a hostile archive; an image that would exceed it (or the
slot field widths) is marked broken individually rather than growing without
bound, and every other image stays readable.

## Replay the local comparison

The reference implementation `tools/refvd.py` is an independent Python reader
and validator for the same format. One command rebuilds, regenerates the
archives (including every damage kind), runs the service, and diffs every
response against the reference:

```
./replay.sh /tmp/vdarch-replay
```

`tests/run_tests.py` covers: random-range diffs over Unix and TCP sockets,
sparse images (holes read as zero), every damage kind (`bad-crc`, `short`,
`overlap`, `oob`, `bad-frame`, `truncate`, `noisy`), recovery through the
trailer, fail-closed on unattributable loss, the 1 TiB / 128 MiB RSS case for
valid and broken images, the exact 4,194,304-extent fragmentation workload for
both, whole-image rejection (zero returned bytes) when a final record overlaps
an earlier extent by even one byte or declares more data than it stores, and
the SIGTERM lifecycle.

Manual equivalent:

```
make
bin/vdarch-build --out /tmp/a.vda --seed 7 \
    --image 1:1099511627776:168:201326592 --image 2:500000:3:100000
bin/vdarchd list --archive /tmp/a.vda
bin/vdarchd serve --archive /tmp/a.vda --listen /tmp/vd.sock --stats /tmp/stats.txt &
bin/vdarchd fetch --listen /tmp/vd.sock --image 1 --offset 549755813888 \
                  --length 1000000 --out /tmp/got.bin
python3 -I tools/refvd.py read /tmp/a.vda 1 549755813888 1000000 -o /tmp/ref.bin
cmp /tmp/got.bin /tmp/ref.bin && echo identical
kill %1; cat /tmp/stats.txt
```

`bin/vdarch-build --damage KIND:ID` injects faults for negative testing and
prints the expected `ok`/`broken` state of every image:

| kind | fault |
|------|-------|
| `bad-crc` | flip a payload byte (record CRC no longer matches) |
| `short` | declare an extent longer than the payload actually stored |
| `overlap` | append a valid record whose extent overlaps an existing one |
| `oob` | append a valid record whose extent runs past `image_size` |
| `bad-frame` | destroy the frame magic/CRC; the trailer must still recover it |
| `truncate` | cut the file in the middle of one record |
| `noisy` | destroy frame, body header and trailer of a record entirely |
