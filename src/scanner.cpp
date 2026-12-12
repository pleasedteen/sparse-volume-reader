#include "scanner.hpp"

#include <algorithm>
#include <cstring>

#include "crc32.hpp"
#include "format.hpp"

namespace vd {
namespace {
constexpr size_t kFeedChunk = 16u * 1024u;
// Bytes retained while waiting for the remainder of one maximal record.
// kMaxRecord already covers a full 4 MiB body; the feed chunk is only the
// read granularity, so keeping it small trims the window's additive term
// without affecting which records can be parsed.
constexpr size_t kHighWater = kMaxRecord + kFeedChunk;

// Look for a trailer in w[FRAME, avail) whose stored body_len places its own
// start exactly FRAME + body_len bytes after the record start. Returns the
// trailer offset, or 0 when none is found.
uint64_t find_trailer(const uint8_t* w, size_t avail, uint32_t* body_len, uint32_t* body_crc,
                      uint64_t* image_id) {
    size_t at = kFrameSize;
    while (at + kTrailerSize <= avail) {
        const void* hit = memchr(w + at, kTrailerMagic[0], avail - at - kTrailerSize + 1);
        if (!hit) return 0;
        at = (size_t)((const uint8_t*)hit - w);
        if (memcmp(w + at, kTrailerMagic, 8) == 0) {
            uint32_t bl = 0, bc = 0;
            uint64_t id = 0;
            if (parse_trailer(w + at, &bl, &bc, &id) && (uint64_t)kFrameSize + bl == at) {
                *body_len = bl;
                *body_crc = bc;
                *image_id = id;
                return at;
            }
        }
        ++at;
    }
    return 0;
}

}  // namespace

void RecordScanner::drop(size_t n) {
    size_t avail = buf_.size() - head_;
    if (n > avail) n = avail;
    head_ += n;
    if (head_ == buf_.size()) {
        base_ += head_;
        buf_.clear();
        head_ = 0;
    } else if (head_ > (1u << 22)) {
        compact();
    }
}

void RecordScanner::compact() {
    if (head_ == 0) return;
    buf_.erase(buf_.begin(), buf_.begin() + (ptrdiff_t)head_);
    base_ += head_;
    head_ = 0;
}

void RecordScanner::feed(uint64_t off, const uint8_t* data, size_t len) {
    if (len == 0) return;
    if (off != fed_) {
        error_ = "archive input is not contiguous";
        return;
    }
    // One exact reservation at the high-water mark. Letting insert() grow the
    // buffer on its own doubles past the true need (the whole point of
    // kHighWater is to cap the live window), which measured above the RSS
    // budget; a single reserve lands on exactly kHighWater with no overshoot.
    if (buf_.capacity() < kHighWater) buf_.reserve(kHighWater);
    fed_ += len;
    size_t done = 0;
    while (done < len) {
        if (buf_.size() - head_ >= kHighWater) {
            // Window full and the head is not a complete record: give up one
            // byte and resynchronise so a garbage run cannot grow the buffer.
            ++lost_;
            drop(1);
            aligned_ = false;
            continue;
        }
        size_t room = kHighWater - (buf_.size() - head_);
        size_t n = std::min({kFeedChunk, len - done, room});
        buf_.insert(buf_.end(), data + done, data + done + n);
        done += n;
        scan();
    }
}

void RecordScanner::finish() {
    compact();
    // No more bytes will arrive. Drain whatever is buffered: resolve records,
    // and treat any offset that cannot be the start of a complete record as
    // unattributable damage.
    for (;;) {
        size_t before = head_;
        scan();
        if (head_ != before) continue;
        if (buf_.size() == head_) break;
        if (tail_is_truncated()) break;
        // Not a record start: skip one byte and hunt for the next one.
        ++lost_;
        drop(1);
        aligned_ = false;
    }
    size_t leftover = buf_.size() - head_;
    if (leftover) {
        lost_ += leftover;
        drop(leftover);
    }
    buf_.clear();
    head_ = 0;
    buf_.shrink_to_fit();
}

bool RecordScanner::tail_is_truncated() {
    const uint8_t* w = buf_.data() + head_;
    size_t avail = buf_.size() - head_;
    if (avail < kFrameSize) return false;
    uint64_t frame_len = 0;
    uint64_t owner = 0;
    if (memcmp(w, kMagic, 8) == 0) {
        uint32_t body_len = le32(w + kOffBodyLen);
        bool frame_ok = body_len >= kMinBody && body_len <= kMaxBody &&
                        vd::frame_crc(w) == le32(w + kOffFrameCrc);
        if (frame_ok) {
            frame_len = body_len;
            owner = le64(w + kOffImageId);
        }
    }
    if (!frame_len) {
        BodyShape sh;
        if (body_shape(w + kFrameSize, avail - kFrameSize, &sh)) {
            frame_len = sh.len;
            owner = sh.image_id;
        } else {
            return false;
        }
    }
    if (frame_len && avail < (uint64_t)kFrameSize + frame_len + kTrailerSize) {
        ++damaged_;
        on_damaged_record(owner);
        // Consume everything: the rest of this record is the tail of the file.
        drop(avail);
        return true;
    }
    return false;
}

void RecordScanner::resync_to_magic() {
    for (;;) {
        const uint8_t* w = buf_.data() + head_;
        size_t avail = buf_.size() - head_;
        if (avail == 0) return;
        const void* hit = memchr(w, kMagic[0], avail);
        if (!hit) {
            lost_ += avail;
            drop(avail);
            return;
        }
        size_t skip = (size_t)((const uint8_t*)hit - w);
        if (skip) {
            lost_ += skip;
            drop(skip);
            continue;
        }
        if (avail < 8) return;  // need more to decide
        if (memcmp(w, kMagic, 8) != 0) {
            ++lost_;
            drop(1);
            continue;
        }
        if (avail < kFrameSize) return;
        uint32_t body_len = le32(w + kOffBodyLen);
        bool frame_ok = body_len >= kMinBody && body_len <= kMaxBody &&
                        vd::frame_crc(w) == le32(w + kOffFrameCrc);
        if (frame_ok) {
            aligned_ = true;
            return;
        }
        // A self-describing body fixes the record's length even when the frame
        // is gone; scan() will finish the job.
        BodyShape sh;
        if (body_shape(w + kFrameSize, avail - kFrameSize, &sh)) {
            aligned_ = true;
            return;
        }
        // Otherwise the trailer may still identify the record.
        uint32_t tlen = 0, tcrc = 0;
        uint64_t tid = 0;
        if (find_trailer(w, avail, &tlen, &tcrc, &tid)) {
            aligned_ = true;
            return;
        }
        return;  // undecided; the caller waits for more or skips a byte
    }
}

void RecordScanner::scan() {
    for (;;) {
        size_t avail = buf_.size() - head_;
        if (avail == 0) return;
        if (!aligned_) {
            size_t before = head_;
            resync_to_magic();
            if (head_ == before) {
                // Undecided: wait for more input unless the window is full.
                if (buf_.size() - head_ < kHighWater) return;
                ++lost_;
                drop(1);
            }
            continue;
        }
        const uint8_t* w = buf_.data() + head_;
        if (avail < (size_t)kFrameSize + kMinBody + kTrailerSize) return;

        uint32_t body_len = le32(w + kOffBodyLen);
        uint32_t body_crc = le32(w + kOffBodyCrc);
        uint64_t image_id = le64(w + kOffImageId);
        bool frame_ok = memcmp(w, kMagic, 8) == 0 && body_len >= kMinBody &&
                        body_len <= kMaxBody && vd::frame_crc(w) == le32(w + kOffFrameCrc);

        if (frame_ok) {
            uint64_t need = (uint64_t)kFrameSize + body_len + kTrailerSize;
            if (avail < need) return;  // await the rest, or finish()
            uint32_t tlen = 0, tcrc = 0;
            uint64_t tid = 0;
            bool tr_ok = parse_trailer(w + kFrameSize + body_len, &tlen, &tcrc, &tid) &&
                         tlen == body_len && tcrc == body_crc && tid == image_id;
            if (!tr_ok || crc32(w + kFrameSize, body_len) != body_crc) {
                ++damaged_;
                on_damaged_record(image_id);
            } else {
                parse_body(image_id, w + kFrameSize, body_len);
            }
            drop((size_t)need);
            continue;
        }

        // Frame unusable. Its body may still be self-describing.
        BodyShape sh;
        if (avail > kFrameSize && body_shape(w + kFrameSize, avail - kFrameSize, &sh)) {
            uint64_t need = (uint64_t)kFrameSize + sh.len + kTrailerSize;
            if (avail < need) return;
            uint32_t tlen = 0, tcrc = 0;
            uint64_t tid = 0;
            bool tr_ok = parse_trailer(w + kFrameSize + sh.len, &tlen, &tcrc, &tid) &&
                         tlen == sh.len && tid == sh.image_id &&
                         crc32(w + kFrameSize, sh.len) == tcrc;
            if (tr_ok) {
                parse_body(sh.image_id, w + kFrameSize, sh.len);
            } else {
                ++damaged_;
                on_damaged_record(sh.image_id);
            }
            drop((size_t)need);
            continue;
        }

        // Body header unreadable too: only a trailer can reveal the extent.
        uint32_t tlen = 0, tcrc = 0;
        uint64_t tid = 0;
        uint64_t at = find_trailer(w, avail, &tlen, &tcrc, &tid);
        if (at) {
            uint64_t need = at + kTrailerSize;
            if (avail < need) return;
            const uint8_t* body = w + kFrameSize;
            if (crc32(body, tlen) != tcrc || le64(body) != tid) {
                ++damaged_;
                on_damaged_record(tid);
            } else {
                parse_body(tid, body, tlen);
            }
            drop((size_t)need);
            continue;
        }

        // Nothing identifies this record yet. Wait for more input, or give up
        // a byte once the window is full / the stream ended.
        if (avail < kHighWater) return;
        ++lost_;
        drop(1);
        aligned_ = false;
    }
}

void RecordScanner::parse_body(uint64_t image_id, const uint8_t* body, uint64_t body_len) {
    uint64_t body_id = le64(body);
    uint64_t image_size = le64(body + 8);
    uint32_t count = le32(body + 16);
    uint64_t manifest = (uint64_t)count * kEntrySize;
    bool ok = body_id == image_id && count <= kMaxExtents &&
              kBodyHeader + manifest + kBodyFooter <= body_len &&
              le32(body + kBodyHeader + manifest) == count;
    uint64_t payload = 0;
    if (ok) {
        for (uint32_t i = 0; i < count; ++i)
            payload += le32(body + kBodyHeader + (uint64_t)i * kEntrySize + 8);
        if (payload != body_len - kBodyHeader - manifest - kBodyFooter) ok = false;
    }
    if (!ok) {
        ++damaged_;
        on_damaged_record(image_id);
        return;
    }
    uint64_t payload_abs = base_ + head_ + (uint64_t)(body - (buf_.data() + head_)) +
                           kBodyHeader + manifest + kBodyFooter;
    ++records_;
    on_record(image_id, image_size, body, body_len, payload_abs);
}

}  // namespace vd
