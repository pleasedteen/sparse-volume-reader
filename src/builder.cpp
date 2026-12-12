// vdarch-build - deterministic archive generator for tests and demos.
//
// Usage:
//   vdarch-build --out FILE --seed N [--image ID:SIZE:EXTENTS:DATA_BYTES]...
//                [--damage KIND:ID]...
//
// Each --image creates a virtual disk of SIZE bytes holding DATA_BYTES of
// pseudo-random payload (format::fill_pattern) spread over EXTENTS extents.
// Records of all images are written interleaved and in random order.
//
// --damage injects a fault into the record(s) of one image:
//   bad-crc   flip a payload byte (record CRC no longer matches)
//   short     declare an extent longer than the payload actually present
//   overlap   append a valid record whose extent overlaps an existing one
//   oob       append a valid record whose extent runs past image_size
//   bad-frame damage the frame header so the reader must resync
//   noisy     overwrite a record's magic and frame so the image id is lost
//   truncate  cut the file in the middle of the last record of the image
//   good      (no damage; used for control images)
//
// Every image's expected state after the damage set is printed as
//   expect ID ok|broken
#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <random>
#include <string>
#include <sys/stat.h>
#include <vector>

#include "crc32.hpp"
#include "format.hpp"
#include "pattern.hpp"

namespace {

struct ExtentPlan {
    uint64_t data_off;
    uint32_t len;
};

struct ImagePlan {
    uint64_t id = 0;
    uint64_t size = 0;
    std::vector<ExtentPlan> extents;
};

struct RecordPlan {
    size_t image_idx;
    std::vector<size_t> extents;  // indices into ImagePlan::extents
};

struct Damage {
    std::string kind;
    uint64_t image;
};

struct Writer {
    int fd;
    uint64_t pos = 0;
    bool fail = false;

    void write(const void* p, size_t n) {
        const uint8_t* b = static_cast<const uint8_t*>(p);
        while (n) {
            ssize_t r = ::write(fd, b, n);
            if (r < 0) {
                if (errno == EINTR) continue;
                fail = true;
                return;
            }
            b += r;
            n -= (size_t)r;
            pos += (uint64_t)r;
        }
    }
};

constexpr size_t kMaxPayload = 3u * 1024u * 1024u;

void put_record(Writer& w, uint64_t image_id, uint64_t image_size,
                const std::vector<ExtentPlan>& extents, uint64_t* record_off) {
    uint64_t payload = 0;
    for (const auto& e : extents) payload += e.len;
    uint32_t count = (uint32_t)extents.size();
    uint64_t body_len64 = (uint64_t)vd::kBodyHeader + (uint64_t)count * vd::kEntrySize +
                          vd::kBodyFooter + payload;
    if (body_len64 < vd::kMinBody || body_len64 > vd::kMaxBody) {
        fprintf(stderr, "vdarch-build: record body length %" PRIu64 " out of format bounds\n",
                body_len64);
        w.fail = true;
        return;
    }
    uint32_t body_len = (uint32_t)body_len64;
    std::vector<uint8_t> frame(vd::kFrameSize);
    memcpy(frame.data(), vd::kMagic, 8);
    vd::put_le32(frame.data() + vd::kOffBodyLen, body_len);
    vd::put_le64(frame.data() + vd::kOffImageId, image_id);
    vd::put_le32(frame.data() + vd::kOffFrameCrc,
                 vd::frame_crc(frame.data()));

    std::vector<uint8_t> body(vd::kBodyHeader + count * vd::kEntrySize + vd::kBodyFooter);
    vd::put_le64(body.data(), image_id);
    vd::put_le64(body.data() + 8, image_size);
    vd::put_le32(body.data() + 16, count);
    for (uint32_t i = 0; i < count; ++i) {
        uint8_t* e = body.data() + vd::kBodyHeader + i * vd::kEntrySize;
        vd::put_le64(e, extents[i].data_off);
        vd::put_le32(e + 8, extents[i].len);
        vd::put_le32(e + 12, 0);
    }
    vd::put_le32(body.data() + vd::kBodyHeader + count * vd::kEntrySize, count);
    std::vector<uint8_t> payload_bytes((size_t)payload);
    size_t at = 0;
    for (const auto& e : extents) {
        vd::fill_pattern(image_id, e.data_off, e.len, payload_bytes.data() + at);
        at += e.len;
    }
    std::vector<uint8_t> all;
    all.reserve(vd::kFrameSize + body.size() + payload_bytes.size());
    all.insert(all.end(), frame.begin(), frame.end());
    all.insert(all.end(), body.begin(), body.end());
    all.insert(all.end(), payload_bytes.begin(), payload_bytes.end());
    uint32_t bcrc = vd::crc32(body.data(), body.size());
    uint32_t pcrc = vd::crc32(payload_bytes.data(), payload_bytes.size());
    // body_crc covers body and payload concatenated; compute incrementally.
    (void)bcrc;
    (void)pcrc;
    uint32_t crc = 0xFFFFFFFFu;
    crc = vd::crc32_update(crc, body.data(), body.size());
    crc = vd::crc32_update(crc, payload_bytes.data(), payload_bytes.size()) ^ 0xFFFFFFFFu;
    vd::put_le32(frame.data() + vd::kOffBodyCrc, crc);
    uint8_t trailer[vd::kTrailerSize];
    vd::put_trailer(trailer, body_len, crc, image_id);
    memcpy(all.data(), frame.data(), vd::kFrameSize);
    if (record_off) *record_off = w.pos;
    w.write(all.data(), all.size());
    w.write(trailer, sizeof trailer);
}

struct DamageSite {
    uint64_t image;
    std::vector<uint64_t> record_offsets;  // archive offsets, in write order
    std::vector<uint64_t> trailer_offsets; // matching record-end offsets
    std::vector<uint64_t> payload_offsets;
};

}  // namespace

int main(int argc, char** argv) {
    const char* out = nullptr;
    uint64_t seed = 1;
    std::vector<ImagePlan> images;
    std::vector<Damage> damages;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto need = [&](const char*& v) {
            if (i + 1 >= argc) {
                fprintf(stderr, "vdarch-build: missing value for %s\n", a.c_str());
                exit(2);
            }
            v = argv[++i];
        };
        const char* v;
        if (a == "--out") { need(v); out = v; }
        else if (a == "--seed") { need(v); seed = strtoull(v, nullptr, 0); }
        else if (a == "--image") {
            need(v);
            std::string spec = v;
            std::vector<std::string> f;
            size_t s = 0;
            for (;;) {
                size_t c = spec.find(':', s);
                f.push_back(spec.substr(s, c == std::string::npos ? std::string::npos : c - s));
                if (c == std::string::npos) break;
                s = c + 1;
            }
            if (f.size() != 4) {
                fprintf(stderr, "vdarch-build: --image wants ID:SIZE:EXTENTS:DATA_BYTES\n");
                return 2;
            }
            ImagePlan im;
            im.id = strtoull(f[0].c_str(), nullptr, 0);
            im.size = strtoull(f[1].c_str(), nullptr, 0);
            uint64_t count = strtoull(f[2].c_str(), nullptr, 0);
            uint64_t data = strtoull(f[3].c_str(), nullptr, 0);
            if (count == 0 || data == 0 || data > im.size) {
                fprintf(stderr, "vdarch-build: bad image spec %s\n", v);
                return 2;
            }
            std::mt19937_64 rng(seed ^ (im.id * 0x9E3779B97F4A7C15ull));
            // Split `data` over `count` extents with random weights. Every
            // extent must fit its own address-space band below, so cap each
            // length at the (guaranteed non-empty) band width as well as at
            // the per-record payload limit.
            std::vector<double> w(count);
            double sum = 0;
            for (auto& x : w) { x = 0.25 + std::uniform_real_distribution<double>(0, 1)(rng); sum += x; }
            uint64_t left = data;
            std::vector<uint64_t> lens(count);
            for (uint64_t i = 0; i < count; ++i) {
                uint64_t band_start = (uint64_t)((long double)i * im.size / count);
                uint64_t band_end = (uint64_t)((long double)(i + 1) * im.size / count);
                if (band_end > im.size) band_end = im.size;
                uint64_t band_width = band_end - band_start;
                uint64_t want = (i + 1 == count) ? left : (uint64_t)(w[i] / sum * (double)data);
                want = std::max<uint64_t>(want, 1);
                want = std::min<uint64_t>(want, left);
                want = std::min<uint64_t>(want, kMaxPayload);
                want = std::min<uint64_t>(want, band_width);
                lens[i] = want;
                left -= want;
            }
            // Whatever rounding leaves must go somewhere, but it may never
            // push an extent outside its band (that would make two extents
            // overlap) or past the per-record payload limit. Spread the
            // remainder over extents that still have room.
            for (uint64_t i = 0; left && i < count; ++i) {
                uint64_t band_start = (uint64_t)((long double)i * im.size / count);
                uint64_t band_end = (uint64_t)((long double)(i + 1) * im.size / count);
                if (band_end > im.size) band_end = im.size;
                uint64_t room = std::min<uint64_t>(kMaxPayload, band_end - band_start);
                if (room > lens[i]) {
                    uint64_t add = std::min(left, room - lens[i]);
                    lens[i] += add;
                    left -= add;
                }
            }
            if (left) {
                fprintf(stderr,
                        "vdarch-build: image %" PRIu64 " cannot fit %" PRIu64
                        " data bytes in %" PRIu64 " extents\n", im.id, data, count);
                return 2;
            }
            // Place extent k inside its own band of the logical address space
            // so extents are spread across the whole image (large holes).
            // Bands are disjoint by construction, so even random placement
            // inside a band can never overlap a neighbour.
            std::vector<std::pair<uint64_t, uint64_t>> placed;
            for (uint64_t k = 0; k < count; ++k) {
                uint64_t len = lens[k];
                uint64_t band_start = (uint64_t)((long double)k * im.size / count);
                uint64_t band_end = (uint64_t)((long double)(k + 1) * im.size / count);
                if (band_end > im.size) band_end = im.size;
                uint64_t span = band_end - band_start - len;
                uint64_t off = band_start + (span ? (uint64_t)(rng() % (span + 1)) : 0);
                placed.push_back({off, len});
            }
            std::shuffle(placed.begin(), placed.end(), rng);
            for (auto& p : placed) im.extents.push_back({p.first, (uint32_t)p.second});
            images.push_back(std::move(im));
        } else if (a == "--damage") {
            need(v);
            std::string spec = v;
            size_t c = spec.find(':');
            if (c == std::string::npos) {
                fprintf(stderr, "vdarch-build: --damage wants KIND:ID\n");
                return 2;
            }
            damages.push_back({spec.substr(0, c), strtoull(spec.c_str() + c + 1, nullptr, 0)});
        } else {
            fprintf(stderr, "vdarch-build: unknown option %s\n", a.c_str());
            return 2;
        }
    }
    if (!out) {
        fprintf(stderr, "vdarch-build: --out is required\n");
        return 2;
    }

    std::mt19937_64 rng(seed);
    // Pack each image's extents into records whose whole *body* (manifest +
    // payload) stays within the 4 MiB format limit, then interleave all
    // records randomly. Tracking only the payload here used to let a record
    // of many small extents overflow body_len past kMaxBody, which every
    // conforming reader must reject.
    std::vector<RecordPlan> records;
    for (size_t ii = 0; ii < images.size(); ++ii) {
        const auto& im = images[ii];
        RecordPlan cur{ii, {}};
        size_t body = vd::kBodyHeader + vd::kBodyFooter;
        std::vector<size_t> idx(im.extents.size());
        for (size_t i = 0; i < idx.size(); ++i) idx[i] = i;
        std::shuffle(idx.begin(), idx.end(), rng);  // extents out of logical order
        for (size_t e : idx) {
            size_t with = body + vd::kEntrySize + im.extents[e].len;
            if (!cur.extents.empty() && with > vd::kMaxBody) {
                std::shuffle(cur.extents.begin(), cur.extents.end(), rng);
                records.push_back(std::move(cur));
                cur = RecordPlan{ii, {}};
                body = vd::kBodyHeader + vd::kBodyFooter;
                with = body + vd::kEntrySize + im.extents[e].len;
            }
            if (with > vd::kMaxBody) {
                fprintf(stderr,
                        "vdarch-build: extent of image %" PRIu64 " cannot fit one record\n",
                        im.id);
                return 2;
            }
            cur.extents.push_back(e);
            body = with;
        }
        if (!cur.extents.empty()) {
            std::shuffle(cur.extents.begin(), cur.extents.end(), rng);
            records.push_back(std::move(cur));
        }
    }
    std::shuffle(records.begin(), records.end(), rng);

    int fd = ::open(out, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        fprintf(stderr, "vdarch-build: cannot create %s: %s\n", out, strerror(errno));
        return 1;
    }
    Writer w{fd, 0, false};
    std::map<uint64_t, DamageSite> sites;
    for (const auto& r : records) {
        const ImagePlan& im = images[r.image_idx];
        std::vector<ExtentPlan> ex;
        for (size_t e : r.extents) ex.push_back(im.extents[e]);
        uint64_t rec_off = 0;
        put_record(w, im.id, im.size, ex, &rec_off);
        DamageSite& site = sites[im.id];
        site.image = im.id;
        site.record_offsets.push_back(rec_off);
        uint64_t payload_len = 0;
        for (const auto& e : ex) payload_len += e.len;
        site.trailer_offsets.push_back(rec_off + vd::kFrameSize + vd::kBodyHeader +
                                       ex.size() * vd::kEntrySize + vd::kBodyFooter + payload_len);
        // Payload offsets for the record we just wrote (in manifest order).
        uint64_t po = rec_off + vd::kFrameSize + vd::kBodyHeader + ex.size() * vd::kEntrySize +
                      vd::kBodyFooter;
        for (const auto& e : ex) {
            site.payload_offsets.push_back(po);
            po += e.len;
        }
    }
    if (w.fail) {
        fprintf(stderr, "vdarch-build: write failed\n");
        return 1;
    }

    auto pwrite_all = [&](uint64_t off, const void* p, size_t n) {
        const uint8_t* b = static_cast<const uint8_t*>(p);
        while (n) {
            ssize_t r = ::pwrite(fd, b, n, (off_t)off);
            if (r < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            b += r;
            n -= (size_t)r;
            off += (uint64_t)r;
        }
        return true;
    };
    auto pread_all = [&](uint64_t off, void* p, size_t n) {
        uint8_t* b = static_cast<uint8_t*>(p);
        while (n) {
            ssize_t r = ::pread(fd, b, n, (off_t)off);
            if (r < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            if (r == 0) return false;
            b += r;
            n -= (size_t)r;
            off += (uint64_t)r;
        }
        return true;
    };

    std::map<uint64_t, std::string> expectation;
    for (const auto& im : images) expectation[im.id] = "ok";

    for (const auto& d : damages) {
        auto it = sites.find(d.image);
        if (d.kind == "good") continue;
        if (it == sites.end()) {
            fprintf(stderr, "vdarch-build: damage for unknown image %" PRIu64 "\n", d.image);
            return 2;
        }
        DamageSite& site = it->second;
        expectation[d.image] = "broken";
        if (d.kind == "bad-crc") {
            // Corrupt one payload byte of the image's first record. Flipping a
            // payload byte breaks body_crc, so the record is rejected as a
            // whole; the image is invalid even though other records are fine.
            uint8_t byte = 0;
            uint64_t at = site.payload_offsets.front();
            if (!pread_all(at, &byte, 1) || !pwrite_all(at, &(++byte), 1)) return 1;
        } else if (d.kind == "short") {
            // Declare the first extent 4096 bytes longer than the payload the
            // record actually carries. The body keeps its original length, so
            // the record boundary is untouched; the reader sees declared data
            // larger than the stored payload.
            uint64_t rec_off = site.record_offsets.front();
            uint8_t frame[vd::kFrameSize];
            if (!pread_all(rec_off, frame, sizeof frame)) return 1;
            uint32_t body_len = vd::le32(frame + vd::kOffBodyLen);
            std::vector<uint8_t> rest(body_len);
            if (!pread_all(rec_off + vd::kFrameSize, rest.data(), body_len)) return 1;
            uint32_t count = vd::le32(rest.data() + 16);
            if (count == 0) { fprintf(stderr, "vdarch-build: short needs an extent\n"); return 2; }
            uint64_t first_entry = vd::kBodyHeader;
            uint32_t len = vd::le32(rest.data() + first_entry + 8);
            vd::put_le32(rest.data() + first_entry + 8, len + 4096);
            uint32_t crc = 0xFFFFFFFFu;
            crc = vd::crc32_update(crc, rest.data(), body_len) ^ 0xFFFFFFFFu;
            vd::put_le32(frame + vd::kOffBodyCrc, crc);
            // Frame CRC covers body_len and image_id; recompute it too, so
            // both damage paths agree on the record boundary.
            vd::put_le32(frame + vd::kOffFrameCrc,
                         vd::frame_crc(frame));
            if (!pwrite_all(rec_off, frame, sizeof frame)) return 1;
            if (!pwrite_all(rec_off + vd::kFrameSize, rest.data(), body_len)) return 1;
        } else if (d.kind == "overlap") {
            // Append a structurally valid record whose extent starts 1 byte
            // into an existing extent of the image.
            for (const auto& ip : images) {
                if (ip.id != d.image) continue;
                uint64_t target = ip.extents.front().data_off;
                uint64_t rec_off = 0;
                put_record(w, d.image, ip.size, {{target + 1, 1024}}, &rec_off);
                break;
            }
        } else if (d.kind == "oob") {
            // Append a structurally valid record whose extent runs 512 bytes
            // past the image's logical end.
            for (const auto& ip : images) {
                if (ip.id != d.image) continue;
                uint64_t rec_off = 0;
                put_record(w, d.image, ip.size, {{ip.size - 512, 1024}}, &rec_off);
                break;
            }
        } else if (d.kind == "noisy") {
            // Destroy the frame, the body header and the trailer of one
            // record: no copy of image_id survives and the record's extent is
            // unknowable. A conforming reader must refuse every read rather
            // than guess which image lost data.
            uint64_t rec_off = site.record_offsets.front();
            uint64_t tr_off = site.trailer_offsets.front();
            uint8_t junk[vd::kFrameSize + vd::kBodyHeader];
            for (size_t i = 0; i < sizeof junk; ++i) junk[i] = (uint8_t)(0xA5 + i * 7);
            if (!pwrite_all(rec_off, junk, sizeof junk)) return 1;
            uint8_t tjunk[vd::kTrailerSize];
            for (size_t i = 0; i < sizeof tjunk; ++i) tjunk[i] = (uint8_t)(0x3C + i * 5);
            if (!pwrite_all(tr_off, tjunk, sizeof tjunk)) return 1;
            for (auto& kv : sites) expectation[kv.first] = "broken";
        } else if (d.kind == "truncate") {
            // Chop the file inside the target record's body. Records wholly
            // before the cut stay readable; records erased by it (and their
            // images) are lost.
            uint64_t rec_off = site.record_offsets.back();
            uint8_t frame[vd::kFrameSize];
            if (!pread_all(rec_off, frame, sizeof frame)) return 1;
            uint32_t bl = vd::le32(frame + vd::kOffBodyLen);
            uint64_t cut = rec_off + vd::kFrameSize + std::max<uint32_t>(bl / 2, 1);
            if (ftruncate(fd, (off_t)cut) != 0) return 1;
            for (auto& kv : sites) {
                bool lost = false;
                for (uint64_t ro : kv.second.record_offsets)
                    if (ro >= cut) lost = true;
                for (uint64_t to : kv.second.trailer_offsets)
                    if (to + vd::kTrailerSize > cut) lost = true;
                if (lost) expectation[kv.first] = "broken";
            }
        } else if (d.kind == "bad-frame") {
            // Destroy the magic and the frame checksum but leave image_id and
            // body_len readable: the trailer must let the reader recover and
            // still attribute the record, so the image stays fully readable.
            uint64_t rec_off = site.record_offsets.front();
            uint8_t frame[vd::kFrameSize];
            if (!pread_all(rec_off, frame, sizeof frame)) return 1;
            for (int i = 0; i < 8; ++i) frame[i] = (uint8_t)(0x5A ^ i);
            uint32_t v = vd::le32(frame + vd::kOffFrameCrc) ^ 0xDEADBEEF;
            vd::put_le32(frame + vd::kOffFrameCrc, v);
            if (!pwrite_all(rec_off, frame, sizeof frame)) return 1;
            expectation[d.image] = "ok";  // recoverable through the trailer
        } else {
            fprintf(stderr, "vdarch-build: unknown damage kind %s\n", d.kind.c_str());
            return 2;
        }
    }
    if (w.fail) {
        fprintf(stderr, "vdarch-build: write failed\n");
        return 1;
    }
    close(fd);
    for (const auto& kv : expectation)
        printf("expect %" PRIu64 " %s\n", kv.first, kv.second.c_str());
    return 0;
}
