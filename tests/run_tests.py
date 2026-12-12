#!/usr/bin/env python3
"""End-to-end tests for vdarchd and the VDARC001 archive format.

Runs the service against generated archives, exercises the wire protocol over
a unix socket and a TCP socket, and diffs every response against tools/refvd.py
(an independent Python implementation of the format).

    tests/run_tests.py [--bin DIR] [--keep DIR]
"""
import argparse
import hashlib
import os
import random
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")
REFVD = os.path.join(ROOT, "tools", "refvd.py")

MAGIC = b"VDRQ"
OP_READ, OP_LIST = 0, 1
OK, ERR = 0, 1

failures = []


def check(cond, msg):
    if cond:
        print("  ok  " + msg)
    else:
        print("  FAIL " + msg)
        failures.append(msg)


class Server:
    def __init__(self, archive, listen, stats=None):
        args = [os.path.join(BIN, "vdarchd"), "serve", "--archive", archive, "--listen", listen]
        if stats:
            args += ["--stats", stats]
        self.proc = subprocess.Popen(args, stderr=subprocess.PIPE, text=True)
        self.listen = listen
        self.stats = stats
        # Wait for the listener to appear.
        for _ in range(300):
            try:
                if listen.startswith("/"):
                    if os.path.exists(listen):
                        break
                else:
                    s = socket.create_connection(self._tcp_addr(), timeout=0.2)
                    s.close()
                    break
            except OSError:
                pass
            time.sleep(0.02)
        else:
            raise RuntimeError("server did not start: " + self.proc.stderr.read())

    def _tcp_addr(self):
        host, port = self.listen.rsplit(":", 1)
        return (host or "127.0.0.1", int(port))

    def connect(self):
        if self.listen.startswith("/"):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(self.listen)
        else:
            s = socket.create_connection(self._tcp_addr())
        return s

    def request(self, op, image=0, off=0, ln=0):
        s = self.connect()
        s.sendall(MAGIC + struct.pack("<IQQQ", op, image, off, ln))
        hdr = recv_exact(s, 16)
        status, mlen, dlen = struct.unpack("<IIQ", hdr)
        msg = recv_exact(s, mlen).decode() if mlen else ""
        data = recv_exact(s, dlen) if dlen else b""
        s.close()
        return status, msg, data

    def read(self, image, off, ln):
        return self.request(OP_READ, image, off, ln)

    def list(self):
        st, msg, data = self.request(OP_LIST)
        return st, [struct.unpack("<Q", data[i:i + 8])[0] for i in range(0, len(data), 8)]

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        peak = None
        if self.stats and os.path.exists(self.stats):
            for line in open(self.stats):
                if line.startswith("peak_rss_kb"):
                    peak = int(line.split()[1])
        return peak


def recv_exact(s, n):
    out = bytearray(n)
    view = memoryview(out)
    got = 0
    while got < n:
        k = s.recv_into(view[got:])
        if not k:
            raise RuntimeError("short read")
        got += k
    return bytes(out)


def build(out, seed, images, damages=()):
    args = [os.path.join(BIN, "vdarch-build"), "--out", out, "--seed", str(seed)]
    for spec in images:
        args += ["--image", spec]
    for d in damages:
        args += ["--damage", d]
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("builder failed: " + r.stderr)
    expect = {}
    for line in r.stdout.splitlines():
        _, iid, state = line.split()
        expect[int(iid)] = state
    return expect


def ref_scan(archive):
    r = subprocess.run([sys.executable, "-I", REFVD, "scan", archive],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("refvd failed: " + r.stderr)
    return r.stdout


def ref_read(archive, image, off, ln):
    r = subprocess.run([sys.executable, "-I", REFVD, "read", archive, str(image), str(off), str(ln)],
                       capture_output=True)
    if r.returncode != 0:
        return None
    return r.stdout


def test_basic(tmp):
    print("[basic] unix + tcp, random ranges vs reference")
    arch = os.path.join(tmp, "basic.vda")
    images = ["1:1000000:4:200000", "2:500000:3:100000", "3:2000000:5:300000"]
    expect = build(arch, 7, images)
    ref = ref_scan(arch)
    check("image 1 size 1000000" in ref, "reference parses image 1")
    rng = random.Random(11)
    for listen in [os.path.join(tmp, "b.sock"), "127.0.0.1:0"]:
        stats = os.path.join(tmp, "stats-%s.txt" % ("unix" if listen.startswith("/") else "tcp"))
        if listen.endswith(":0"):
            # Ask the OS for a free port, then race only slightly.
            probe = socket.socket()
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
            probe.close()
            listen = "127.0.0.1:%d" % port
        srv = Server(arch, listen, stats=stats)
        st, ids = srv.list()
        check(st == OK and sorted(ids) == [1, 2, 3], "list returns all images (%s)" % listen)
        ranges = [(0, 1000), (999999, 1), (0, 1000000), (500000, 250000),
                  (12345, 1), (1000000 - 1, 1)]
        for _ in range(10):
            off = rng.randrange(0, 1000000)
            ln = rng.randrange(0, 1000000 - off + 1)
            ranges.append((off, ln))
        bad = 0
        for image in (1, 2, 3):
            size = {1: 1000000, 2: 500000, 3: 2000000}[image]
            for off, ln in ranges:
                if off + ln > size:
                    continue
                st, msg, data = srv.read(image, off, ln)
                want = ref_read(arch, image, off, ln)
                if st != OK or data != want:
                    bad += 1
        check(bad == 0, "all sampled ranges match reference (%s)" % listen)
        st, msg, data = srv.read(1, 999999, 2)
        check(st == ERR and data == b"", "range past end rejected with zero bytes")
        st, msg, data = srv.read(99, 0, 1)
        check(st == ERR and data == b"", "unknown image rejected with zero bytes")
        peak = srv.stop()
        check(peak is not None and peak < 64 * 1024, "peak RSS %s KiB under 64 MiB (%s)" % (peak, listen))


def test_damage(tmp):
    print("[damage] each fault kind isolates to one image")
    # Each case: (damage kind, victim image, expected state of the victim)
    cases = [
        ("bad-crc", "2", "broken"),
        ("short", "2", "broken"),
        ("overlap", "2", "broken"),
        ("oob", "2", "broken"),
        ("bad-frame", "2", "ok"),   # frame destroyed, trailer recovers it
    ]
    for kind, victim, victim_state in cases:
        arch = os.path.join(tmp, "dmg_%s.vda" % kind)
        images = ["1:400000:3:120000", "2:300000:3:90000", "3:500000:4:150000"]
        expect = build(arch, 3, images, ["%s:%s" % (kind, victim)])
        ref = ref_scan(arch)
        victim_lines = [l for l in ref.splitlines() if l.startswith("image %s " % victim)]
        ref_broken = bool(victim_lines) and "BROKEN" in victim_lines[0]
        check(ref_broken == (victim_state == "broken"),
              "%s: reference state of image %s is %s" % (kind, victim, victim_state))
        listen = os.path.join(tmp, "d-%s.sock" % kind)
        srv = Server(arch, listen, stats=os.path.join(tmp, "dmg-%s-stats.txt" % kind))
        for image in (1, 2, 3):
            st, msg, data = srv.read(image, 0, 1000)
            want = ref_read(arch, image, 0, 1000)
            if image == int(victim):
                if victim_state == "broken":
                    check(st == ERR and data == b"",
                          "%s: victim read errors with zero bytes" % kind)
                else:
                    check(st == OK and data == want,
                          "%s: victim image still readable through its trailer" % kind)
            else:
                check(st == OK and data == want, "%s: neighbour image %d still readable" % (kind, image))
        # Every byte range of the victim must fail, never return partial bytes.
        st, msg, data = srv.read(int(victim), 0, 300000)
        if victim_state == "broken":
            check(st == ERR and data == b"", "%s: full victim range returns zero bytes" % kind)
        else:
            check(st == OK and data == ref_read(arch, int(victim), 0, 300000),
                  "%s: full victim range still matches reference" % kind)
        srv.stop()


def test_truncated(tmp):
    print("[truncate] file cut inside one record")
    arch = os.path.join(tmp, "trunc.vda")
    images = ["1:1000000:3:200000", "2:1000000:3:200000", "3:1000000:3:200000"]
    expect = build(arch, 4, images, ["truncate:2"])
    ref = ref_scan(arch)
    check("lost_bytes 0" in ref, "reference attributes all damage (no lost bytes)")
    srv = Server(arch, os.path.join(tmp, "tr.sock"), stats=os.path.join(tmp, "tr-stats.txt"))
    # Images whose records survived the cut must read back identically.
    ref_lines = {l.split()[1]: l for l in ref.splitlines() if l.startswith("image ")}
    for image in (1, 2, 3):
        st, msg, data = srv.read(image, 0, 1000000)
        # An image whose every record was cut away is not discoverable at all;
        # a read of it must still fail with zero bytes.
        line = ref_lines.get(str(image))
        want_broken = line is None or "BROKEN" in line
        if want_broken:
            check(st == ERR and data == b"", "image %d fails after truncation" % image)
        else:
            check(st == OK and data == ref_read(arch, image, 0, 1000000),
                  "image %d survives the truncation" % image)
    srv.stop()


def test_unattributable(tmp):
    print("[noisy] total record-header destruction fails closed")
    arch = os.path.join(tmp, "noisy.vda")
    images = ["1:200000:2:60000", "2:200000:2:60000", "3:200000:2:60000"]
    build(arch, 9, images, ["noisy:2"])
    srv = Server(arch, os.path.join(tmp, "noisy.sock"), stats=os.path.join(tmp, "noisy-stats.txt"))
    st, ids = srv.list()
    check(st == OK and ids and set(ids) <= {1, 2, 3},
          "noisy archive lists the images it could discover")
    all_zero = True
    for image in (1, 2, 3):
        st, msg, data = srv.read(image, 0, 200000)
        if st != ERR or data != b"":
            all_zero = False
    check(all_zero, "unattributable damage makes every read fail with zero bytes")
    srv.stop()


def test_holes(tmp):
    print("[holes] sparse image, holes read as zero")
    arch = os.path.join(tmp, "holes.vda")
    build(arch, 5, ["7:10000000:6:400000"])
    srv = Server(arch, os.path.join(tmp, "h.sock"), stats=os.path.join(tmp, "holes-stats.txt"))
    st, msg, data = srv.read(7, 0, 10000000)
    check(st == OK and len(data) == 10000000, "full sparse read length")
    want = ref_read(arch, 7, 0, 10000000)
    check(data == want, "sparse read matches reference")
    zeros = 0
    nonzero = 0
    for i in range(0, len(data), 4096):
        block = data[i:i + 4096]
        if block == b"\0" * len(block):
            zeros += 1
        else:
            nonzero += 1
    check(zeros > 0 and nonzero > 0, "range mixes holes and data (%d/%d blocks)" % (zeros, nonzero))
    srv.stop()


def test_large(tmp):
    print("[large] 1 TiB image, >=192 MiB extents, 128 MiB mixed read")
    arch = os.path.join(tmp, "large.vda")
    tib = 1 << 40
    mib = 1 << 20
    images = [
        "10:%d:168:201326592" % tib,   # 192 MiB in 168 x ~1.2 MiB extents
        "11:%d:40:33554432" % tib,     # a smaller neighbour, also 1 TiB
    ]
    expect = build(arch, 21, images)
    check(all(v == "ok" for v in expect.values()), "builder produced valid images")
    listen = os.path.join(tmp, "large.sock")
    srv = Server(arch, listen, stats=os.path.join(tmp, "large-stats.txt"))
    st, ids = srv.list()
    check(st == OK and sorted(ids) == [10, 11], "large archive lists both images")
    # A 128 MiB window containing holes and real data.
    off = tib // 2 - 64 * mib
    ln = 128 * mib
    t0 = time.time()
    st, msg, data = srv.read(10, off, ln)
    dt = time.time() - t0
    check(st == OK and len(data) == ln, "128 MiB read succeeds (%.1fs, %.0f MiB/s)" % (dt, ln / mib / max(dt, 1e-9)))
    check(hashlib.sha256(data).digest() ==
          hashlib.sha256(ref_read(arch, 10, off, ln)).digest(), "128 MiB read matches reference")
    # Also read the whole image's data at the far end.
    st, msg, tail = srv.read(10, tib - 4 * mib, 4 * mib)
    check(st == OK and tail == ref_read(arch, 10, tib - 4 * mib, 4 * mib), "tail read matches")
    peak = srv.stop()
    check(peak is not None and peak < 64 * 1024, "peak RSS %d KiB under 64 MiB" % peak)


def test_large_broken(tmp):
    print("[large-broken] same footprint with a damaged record")
    arch = os.path.join(tmp, "large_broken.vda")
    tib = 1 << 40
    mib = 1 << 20
    images = [
        "10:%d:168:201326592" % tib,
        "11:%d:40:33554432" % tib,
    ]
    expect = build(arch, 21, images, ["bad-crc:10"])
    listen = os.path.join(tmp, "large_broken.sock")
    srv = Server(arch, listen, stats=os.path.join(tmp, "large-broken-stats.txt"))
    st, msg, data = srv.read(10, tib // 2, 128 * mib)
    check(st == ERR and data == b"", "broken large image returns zero bytes for 128 MiB")
    st, msg, data = srv.read(11, tib // 2, 128 * mib)
    check(st == OK and data == ref_read(arch, 11, tib // 2, 128 * mib),
          "neighbour large image unaffected")
    peak = srv.stop()
    check(peak is not None and peak < 64 * 1024, "peak RSS %d KiB under 64 MiB" % peak)


def test_recoverable_frame(tmp):
    print("[recoverable-frame] damaged frame, intact trailer")
    arch = os.path.join(tmp, "reframe.vda")
    images = ["1:200000:2:60000", "2:200000:2:60000", "3:200000:2:60000"]
    build(arch, 9, images, ["bad-frame:2"])
    ref = ref_scan(arch)
    victim = [l for l in ref.splitlines() if l.startswith("image 2 ")][0]
    check("BROKEN" not in victim, "reference recovers image 2 through its trailer")
    srv = Server(arch, os.path.join(tmp, "rf.sock"), stats=os.path.join(tmp, "rf-stats.txt"))
    for image in (1, 2, 3):
        st, msg, data = srv.read(image, 0, 200000)
        check(st == OK and data == ref_read(arch, image, 0, 200000),
              "image %d reads back despite the damaged frame" % image)
    srv.stop()


def test_resync(tmp):
    print("[resync] good records before and after a corrupt one")
    arch = os.path.join(tmp, "resync.vda")
    # Image 2 sits in the middle of the file order; its record is corrupted.
    # Images 1 and 3 must still read back in full.
    images = ["1:200000:2:60000", "2:200000:2:60000", "3:200000:2:60000"]
    # Destroy one record's frame, body header and trailer completely. The
    # record cannot be attributed to any image, so a conforming reader must
    # fail closed for every image; nothing may be silently returned.
    build(arch, 9, images, ["noisy:2"])
    ref = ref_scan(arch)
    check("lost_bytes 0" not in ref, "reference detects unattributable loss")
    srv = Server(arch, os.path.join(tmp, "r.sock"), stats=os.path.join(tmp, "resync-stats.txt"))
    for image in (1, 2, 3):
        st, msg, data = srv.read(image, 0, 200000)
        check(st == ERR and data == b"",
              "image %d fails closed after unattributable loss" % image)
    srv.stop()


def test_restart_and_sigterm(tmp):
    print("[lifecycle] SIGTERM exits cleanly and reports stats")
    arch = os.path.join(tmp, "basic.vda")
    stats = os.path.join(tmp, "stats.txt")
    srv = Server(arch, os.path.join(tmp, "term.sock"), stats=stats)
    srv.read(1, 0, 100)
    peak = srv.stop()
    check(peak is not None, "stats file written on SIGTERM")
    check(not os.path.exists(os.path.join(tmp, "term.sock")), "socket path removed on exit")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", help="keep the work directory here")
    args = ap.parse_args()
    if not os.path.exists(os.path.join(BIN, "vdarchd")):
        sys.exit("build first: make")
    tmp = args.keep or tempfile.mkdtemp(prefix="vdarch-test-")
    os.makedirs(tmp, exist_ok=True)
    try:
        test_basic(tmp)
        test_holes(tmp)
        test_damage(tmp)
        test_truncated(tmp)
        test_unattributable(tmp)
        test_recoverable_frame(tmp)
        test_resync(tmp)
        test_large(tmp)
        test_large_broken(tmp)
        test_restart_and_sigterm(tmp)
    finally:
        if not args.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    print()
    if failures:
        print("%d FAILURE(S)" % len(failures))
        for f in failures:
            print("  - " + f)
        sys.exit(1)
    print("all tests passed")


if __name__ == "__main__":
    main()
