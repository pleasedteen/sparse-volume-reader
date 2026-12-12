#!/usr/bin/env python3
"""Reference reader for the VDARC001 archive format.

Independent of the C++ implementation: parses the archive, validates every
image with the documented rules, and reproduces the logical content of an
image (zero holes + pattern payload) so the service can be diffed against it.

Usage:
    refvd.py scan ARCHIVE
    refvd.py read ARCHIVE IMAGE OFFSET LENGTH [-o OUT]
"""
import sys


def u32(b, o):
    return int.from_bytes(b[o:o + 4], "little")


def u64(b, o):
    return int.from_bytes(b[o:o + 8], "little")


MAGIC = b"VDARC001"
TMAGIC = b"VDARCEND"
FRAME = 28
TRAILER = 28
BODY_HEADER = 20
BODY_FOOTER = 4
ENTRY = 16
MAX_BODY = 4 << 20
MAX_EXTENTS = (MAX_BODY - BODY_HEADER - BODY_FOOTER) // ENTRY

CRC_TABLE = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (0xEDB88320 ^ (_c >> 1)) if (_c & 1) else (_c >> 1)
    CRC_TABLE.append(_c)


def crc32(data, crc=0xFFFFFFFF):
    for byte in data:
        crc = CRC_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc


def splitmix64(x):
    x = (x + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    x = ((x ^ (x >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    x = ((x ^ (x >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return x ^ (x >> 31)


def pattern(image_id, off, length):
    out = bytearray()
    while length:
        block = off >> 3
        w = splitmix64((image_id * 0x9E3779B97F4A7C15 ^ block) & 0xFFFFFFFFFFFFFFFF)
        chunk = w.to_bytes(8, "little")
        pos = off & 7
        n = min(8 - pos, length)
        out += chunk[pos:pos + n]
        off += n
        length -= n
    return bytes(out)


class Image:
    def __init__(self, image_id):
        self.id = image_id
        self.size = None
        self.extents = []  # (data_off, file_off, len)
        self.broken = None

    def break_(self, why):
        if self.broken is None:
            self.broken = why


def shape_body(b):
    """Recover (body_len, image_id, image_size, count) when the frame is bad."""
    if len(b) < BODY_HEADER:
        return None
    image_id = u64(b, 0)
    image_size = u64(b, 8)
    count = u32(b, 16)
    if count > MAX_EXTENTS:
        return None
    header_end = BODY_HEADER + count * ENTRY
    if header_end + BODY_FOOTER > len(b):
        return None
    if u32(b, header_end) != count:
        return None
    total = header_end + BODY_FOOTER
    for i in range(count):
        total += u32(b, BODY_HEADER + i * ENTRY + 8)
    if total < BODY_HEADER + BODY_FOOTER or total > MAX_BODY or total > len(b):
        return None
    return total, image_id, image_size, count


def trailer_crc(t):
    return crc32(t[:24]) ^ 0xFFFFFFFF


def parse_trailer(t):
    if t[:8] != TMAGIC or len(t) < TRAILER:
        return None
    if u32(t, 24) != trailer_crc(t):
        return None
    bl = u32(t, 8)
    if not (24 <= bl <= MAX_BODY):
        return None
    return bl, u32(t, 12), u64(t, 16)


def scan(path):
    """Returns (data, images, order, stats).

    Mirrors the documented reader rules: a record is frame + body + trailer;
    the trailer is authoritative for the record's extent when the frame is
    damaged. Unattributable garbage is reported in stats["lost"].
    """
    with open(path, "rb") as f:
        data = f.read()
    images = {}
    order = []
    pos = 0
    damaged = 0
    records = 0
    lost = 0
    n = len(data)

    def touch(image_id):
        if image_id not in images:
            images[image_id] = Image(image_id)
            order.append(image_id)
        return images[image_id]

    def take_record(body, image_id, image_size, count, base):
        """Validate a (possibly already CRC-checked) body and commit it."""
        nonlocal damaged, records
        ok = count <= MAX_EXTENTS
        manifest = count * ENTRY
        if ok and BODY_HEADER + manifest + BODY_FOOTER > len(body):
            ok = False
        if ok and u32(body, BODY_HEADER + manifest) != count:
            ok = False
        declared = 0
        payload = BODY_HEADER + manifest + BODY_FOOTER
        if ok:
            for i in range(count):
                declared += u32(body, BODY_HEADER + i * ENTRY + 8)
            if declared != len(body) - payload:
                ok = False
        im = touch(image_id)
        if not ok:
            damaged += 1
            im.break_("malformed record")
            return
        records += 1
        if im.size is None:
            im.size = image_size
        elif im.size != image_size:
            im.break_("image size differs between records")
        at = base + payload
        for i in range(count):
            e = BODY_HEADER + i * ENTRY
            data_off = u64(body, e)
            ln = u32(body, e + 8)
            im.extents.append((data_off, at, ln))
            at += ln

    aligned = True  # pos is a known record boundary
    while pos < n:
        def find_trailer(start, limit):
            at = FRAME
            while at + TRAILER <= limit:
                parsed = parse_trailer(data[start + at:start + at + TRAILER])
                if parsed and FRAME + parsed[0] == at:
                    return at, parsed
                at += 1
            return None, None

        if not aligned:
            # Seek the next offset whose frame or trailer is coherent.
            idx = data.find(MAGIC, pos)
            if idx != pos:
                if idx < 0:
                    lost += n - pos
                    break
                lost += idx - pos
                pos = idx
            if n - pos < FRAME + 24 + TRAILER:
                lost += n - pos
                break
            frame = data[pos:pos + FRAME]
            bl = u32(frame, 8)
            ok_frame = (BODY_HEADER + BODY_FOOTER <= bl <= MAX_BODY and
                        crc32(frame[8:12] + frame[16:24]) ^ 0xFFFFFFFF == u32(frame, 12))
            at, _ = find_trailer(pos, min(n - pos, MAX_BODY + FRAME + TRAILER))
            if not ok_frame and at is None:
                lost += 1
                pos += 1
                continue
            aligned = True
        avail = n - pos
        frame = data[pos:pos + FRAME]
        body_len = u32(frame, 8)
        frame_crc = u32(frame, 12)
        image_id = u64(frame, 16)
        body_crc = u32(frame, 24)
        framed = (BODY_HEADER + BODY_FOOTER <= body_len <= MAX_BODY and
                  crc32(frame[8:12] + frame[16:24]) ^ 0xFFFFFFFF == frame_crc)
        if framed:
            total = FRAME + body_len
            if avail < total + TRAILER:
                damaged += 1
                touch(image_id).break_("truncated record")
                break
            tr = data[pos + FRAME + body_len:pos + FRAME + body_len + TRAILER]
            parsed = parse_trailer(tr)
            body = data[pos + FRAME:pos + FRAME + body_len]
            if (parsed is None or parsed[0] != body_len or parsed[1] != body_crc
                    or parsed[2] != image_id or crc32(body) ^ 0xFFFFFFFF != body_crc
                    or u64(body, 0) != image_id):
                damaged += 1
                touch(image_id).break_("damaged record")
            else:
                take_record(body, image_id, u64(body, 8), u32(body, 16), pos + FRAME)
            pos += total + TRAILER
            continue
        # Frame unusable: accept a trailer whose body_len places it exactly at
        # the record's end.
        at, parsed = find_trailer(pos, min(avail, MAX_BODY + FRAME + TRAILER))
        if at is not None:
            bl, bc, tid = parsed
            if avail < at + TRAILER:
                damaged += 1
                touch(tid).break_("truncated record")
                break
            body = data[pos + FRAME:pos + FRAME + bl]
            if crc32(body) ^ 0xFFFFFFFF != bc or u64(body, 0) != tid:
                damaged += 1
                touch(tid).break_("damaged record")
            else:
                take_record(body, tid, u64(body, 8), u32(body, 16), pos + FRAME)
            pos += at + TRAILER
            continue
        # A body header that can be shaped but whose trailer has not arrived.
        sh = shape_body(data[pos + FRAME:])
        if sh is not None:
            total, bid, bsize, count = sh
            if avail < FRAME + total + TRAILER:
                damaged += 1
                touch(bid).break_("truncated record")
                break
            lost += 1
            pos += FRAME + total + TRAILER
            aligned = False
            continue
        if avail >= FRAME + BODY_HEADER:
            lost += 1
            pos += 1
            aligned = False
            continue
        lost += avail
        break

    for im in images.values():
        if im.broken is None:
            if im.size is None:
                im.break_("no readable record")
            else:
                im.extents.sort()
                prev_end = None
                for (d, fo, ln) in im.extents:
                    if d + ln > im.size:
                        im.break_("extent past image size")
                        break
                    if prev_end is not None and d < prev_end:
                        im.break_("extents overlap")
                        break
                    prev_end = d + ln
    stats = {"damaged": damaged, "records": records, "lost": lost}
    return data, images, order, stats


def read_image(data, im, off, ln):
    """Logical content of [off, off+ln): pattern payload and zero holes."""
    if im.broken:
        raise SystemExit("image is broken: " + im.broken)
    end = off + ln
    out = bytearray(ln)  # zero holes
    for (d, fo, ext_len) in im.extents:
        s = max(d, off)
        e = min(d + ext_len, end)
        if s >= e:
            continue
        out[s - off:e - off] = data[fo + (s - d):fo + (s - d) + (e - s)]
    return bytes(out)


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    cmd = sys.argv[1]
    if cmd == "scan":
        data, images, order, stats = scan(sys.argv[2])
        print(f"archive {sys.argv[2]} corrupted_records {stats['damaged']} "
              f"records {stats['records']} lost_bytes {stats['lost']}")
        for image_id in order:
            im = images[image_id]
            state = "BROKEN " + im.broken if im.broken else "ok"
            stored = sum(x[2] for x in im.extents)
            print(f"image {image_id} size {im.size} extents {len(im.extents)} "
                  f"stored {stored} {state}")
    elif cmd == "read":
        data, images, order, stats = scan(sys.argv[2])
        image_id = int(sys.argv[3])
        off = int(sys.argv[4])
        ln = int(sys.argv[5])
        out_path = None
        argv = sys.argv[6:]
        if argv[:1] == ["-o"]:
            out_path = argv[1]
        im = images.get(image_id)
        if im is None:
            raise SystemExit("unknown image")
        blob = read_image(data, im, off, ln)
        if out_path:
            with open(out_path, "wb") as f:
                f.write(blob)
        else:
            sys.stdout.buffer.write(blob)
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
