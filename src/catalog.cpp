#include "catalog.hpp"

#include <algorithm>
#include <cstring>

#include "format.hpp"

namespace vd {
namespace {

constexpr uint32_t kOffBase = Catalog::kDataOffBytes;                          // 5
constexpr uint32_t kOffIntra = kOffBase + Catalog::kBaseIdxBytes;             // 7
constexpr uint32_t kOffLen = kOffIntra + Catalog::kIntraBytes;                // 10
static_assert(kOffLen + Catalog::kLenBytes == Catalog::kSlotSize, "slot layout");

void put_le_n(uint8_t* p, uint32_t n, uint64_t v) {
    for (uint32_t i = 0; i < n; ++i) {
        p[i] = (uint8_t)(v & 0xff);
        v >>= 8;
    }
}

void put_le24(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
}

void put_le16(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
}

uint64_t get_le_n(const uint8_t* p, uint32_t n) {
    uint64_t v = 0;
    for (int i = (int)n - 1; i >= 0; --i)
        v = (v << 8) | p[i];
    return v;
}

uint32_t get_le24(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}

uint16_t get_le16(const uint8_t* p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

bool fits_le24(uint64_t v) { return v < (1ull << 24); }

// Slot access over the chunked array: logical index -> chunk/local pointer.
const uint8_t* slot_ptr(const Catalog::ImageInfo& im, size_t i) {
    return im.chunks[i >> Catalog::kChunkShift].data() +
           (i & (Catalog::kChunkExtents - 1)) * Catalog::kSlotSize;
}
uint8_t* slot_ptr_mut(Catalog::ImageInfo& im, size_t i) {
    return im.chunks[i >> Catalog::kChunkShift].data() +
           (i & (Catalog::kChunkExtents - 1)) * Catalog::kSlotSize;
}
uint64_t slot_data_off(const uint8_t* s) { return get_le_n(s, Catalog::kDataOffBytes); }
void swap_slots(uint8_t* a, uint8_t* b) {
    for (uint32_t i = 0; i < Catalog::kSlotSize; ++i) std::swap(a[i], b[i]);
}

}  // namespace

void Catalog::ImageInfo::slot_at(size_t i, uint64_t& data_off, uint64_t& file_off,
                                  uint32_t& len) const {
    const uint8_t* s = slot_ptr(*this, i);
    data_off = get_le_n(s, kDataOffBytes);
    uint16_t base_idx = get_le16(s + kOffBase);
    uint32_t intra = get_le24(s + kOffIntra);
    len = get_le24(s + kOffLen);
    file_off = file_offset(base_idx, intra);
}

Catalog::ImageInfo& Catalog::touch(uint64_t id) {
    auto it = images_.find(id);
    if (it == images_.end()) {
        order_.push_back(id);
        it = images_.emplace(id, ImageInfo{}).first;
    }
    return it->second;
}

void Catalog::mark_broken(ImageInfo& im, const std::string& why) {
    if (!im.broken) {
        im.broken = true;
        im.reason = why;
    }
}

void Catalog::release(ImageInfo& im) {
    im.chunks.clear();
    im.chunks.shrink_to_fit();
    im.bases.clear();
    im.bases.shrink_to_fit();
    im.count = 0;
}

void Catalog::on_damaged_record(uint64_t image_id) {
    mark_broken(touch(image_id), "a record carrying this image failed its integrity check");
}

void Catalog::on_record(uint64_t image_id, uint64_t image_size,
                        const uint8_t* body, uint64_t body_len,
                        uint64_t payload_abs) {
    ImageInfo& im = touch(image_id);
    ++im.records;
    if (!im.size_known) {
        im.size = image_size;
        im.size_known = true;
    } else if (im.size != image_size) {
        mark_broken(im, "image size differs between records");
        return;
    }
    if (image_size > kMaxImageSize) {
        mark_broken(im, "image size out of range");
        return;
    }
    uint32_t count = le32(body + 16);
    if (total_extents_ > kMaxTotalExtents - count) {
        mark_broken(im, "archive describes too many extents");
        return;
    }
    if (im.bases.size() >= kMaxBases) {
        mark_broken(im, "image spans too many records");
        return;
    }
    if (im.broken) return;  // already invalid: do not retain more slots

    // One record == one payload base; slots store only the 16-bit record
    // index plus the 24-bit offset inside that record's payload.
    uint16_t base_idx = (uint16_t)im.bases.size();
    im.bases.push_back(payload_abs);

    uint32_t intra = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t* e = body + kBodyHeader + (uint64_t)i * kEntrySize;
        uint64_t data_off = le64(e);
        uint32_t len = le32(e + 8);
        if (data_off >= kMaxDataOff || !fits_le24(intra) || !fits_le24(len)) {
            mark_broken(im, "extent does not fit the catalog encoding");
            return;
        }
        if (im.chunks.empty() || im.chunks.back().size() >= kChunkExtents * kSlotSize)
            im.chunks.emplace_back();
        auto& ch = im.chunks.back();
        size_t at = ch.size();
        ch.resize(at + kSlotSize);
        uint8_t* s = ch.data() + at;
        memset(s, 0, kSlotSize);
        put_le_n(s, kDataOffBytes, data_off);
        put_le16(s + kOffBase, base_idx);
        put_le24(s + kOffIntra, intra);
        put_le24(s + kOffLen, len);
        ++im.count;
        ++total_extents_;
        im.stored += len;
        intra += len;
    }
    (void)body_len;
}

namespace {

// In-place introsort over the chunked slot array, keyed on data_off. The
// sort never allocates a slot-sized auxiliary array: swaps move the fixed
// kSlotSize bytes directly between chunks, so the live catalog stays the only
// large allocation. Only O(log n) stack is used.
class SlotSorter {
public:
    explicit SlotSorter(Catalog::ImageInfo& im) : im_(im), n_((size_t)im.count) {}

    void sort() {
        if (n_ < 2) return;
        introsort(0, n_, depth_limit(n_));
    }

private:
    static size_t depth_limit(size_t n) {
        size_t d = 0;
        while ((size_t(1) << (d + 1)) <= n) ++d;
        return 2 * (d + 1);
    }
    uint64_t key(size_t i) const { return slot_data_off(slot_ptr(im_, i)); }
    void swap_at(size_t a, size_t b) {
        if (a != b) swap_slots(slot_ptr_mut(im_, a), slot_ptr_mut(im_, b));
    }

    void insertion_sort(size_t lo, size_t hi) {
        for (size_t i = lo + 1; i < hi; ++i) {
            size_t j = i;
            while (j > lo) {
                uint64_t a = key(j - 1), b = key(j);
                if (a <= b) break;
                swap_at(j - 1, j);
                --j;
            }
        }
    }

    void sift_down(size_t lo, size_t i, size_t hi) {
        for (;;) {
            size_t child = 2 * (i - lo) + 1 + lo;
            if (child >= hi) return;
            if (child + 1 < hi && key(child) < key(child + 1)) ++child;
            if (key(i) >= key(child)) return;
            swap_at(i, child);
            i = child;
        }
    }

    void heapsort(size_t lo, size_t hi) {
        if (hi - lo < 2) return;
        for (size_t k = lo + (hi - lo) / 2; k-- > lo;) sift_down(lo, k, hi);
        for (size_t end = hi; end > lo + 1;) {
            --end;
            swap_at(lo, end);
            sift_down(lo, lo, end);
        }
    }

    size_t partition(size_t lo, size_t hi) {
        // Median-of-three pivot, parked at hi-1.
        size_t mid = lo + (hi - lo) / 2;
        if (key(mid) < key(lo)) swap_at(mid, lo);
        if (key(hi - 1) < key(lo)) swap_at(hi - 1, lo);
        if (key(hi - 1) < key(mid)) swap_at(hi - 1, mid);
        uint64_t pivot = key(mid);
        swap_at(mid, hi - 1);
        size_t i = lo, j = hi - 1;
        for (;;) {
            do ++i; while (key(i) < pivot);
            do --j; while (key(j) > pivot);
            if (i >= j) break;
            swap_at(i, j);
        }
        swap_at(i, hi - 1);
        return i;
    }

    void introsort(size_t lo, size_t hi, size_t depth) {
        while (hi - lo > 16) {
            if (depth == 0) {
                heapsort(lo, hi);
                return;
            }
            --depth;
            size_t p = partition(lo, hi);
            // Recurse into the smaller side, tail-call the larger.
            if (p - lo < hi - (p + 1)) {
                introsort(lo, p, depth);
                lo = p + 1;
            } else {
                introsort(p + 1, hi, depth);
                hi = p;
            }
        }
        insertion_sort(lo, hi);
    }

    Catalog::ImageInfo& im_;
    size_t n_;
};

}  // namespace

void Catalog::sort_and_validate(ImageInfo& im) {
    if (im.count == 0) {
        mark_broken(im, "image has no readable record");
        release(im);
        return;
    }

    // One in-place pass over all slots: no auxiliary copy of the catalog.
    SlotSorter(im).sort();

    bool bad_oob = false, bad_overlap = false, bad_file = false;
    bool have_prev = false;
    uint64_t prev_end = 0;
    size_t n = (size_t)im.count;
    for (size_t i = 0; i < n; ++i) {
        const uint8_t* s = slot_ptr(im, i);
        uint64_t data_off = slot_data_off(s);
        uint16_t base_idx = get_le16(s + kOffBase);
        uint32_t intra = get_le24(s + kOffIntra);
        uint32_t len = get_le24(s + kOffLen);
        uint64_t file_off = im.file_offset(base_idx, intra);

        if (data_off > im.size || len > im.size - data_off) bad_oob = true;
        if (have_prev && data_off < prev_end) bad_overlap = true;
        if (file_off > archive_size_ || (uint64_t)len > archive_size_ - file_off)
            bad_file = true;
        prev_end = data_off + len;
        have_prev = true;
    }

    if (bad_oob) {
        mark_broken(im, "extent extends past image size");
        release(im);
        return;
    }
    if (bad_overlap) {
        // A single overlapping byte, even on the final record and even though
        // every checksum passed, invalidates the whole image.
        mark_broken(im, "extents overlap");
        release(im);
        return;
    }
    if (bad_file) {
        mark_broken(im, "extent data lies outside the archive");
        release(im);
    }
}

void Catalog::finish() {
    // Drain any record still buffered at end of stream first; that can mark
    // images broken or add trailing unattributable loss.
    RecordScanner::finish();
    // Damage that belongs to no known image could hide missing data for any
    // image, so every image must fail closed.
    bool global_loss = unattributed_loss();
    for (auto& kv : images_) {
        ImageInfo& im = kv.second;
        if (global_loss) mark_broken(im, "archive contains unattributable damage");
        if (!im.size_known) mark_broken(im, "image has no readable record");
        if (im.broken) {
            release(im);
            continue;
        }
        sort_and_validate(im);
    }
}

}  // namespace vd
