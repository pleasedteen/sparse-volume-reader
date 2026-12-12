#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "scanner.hpp"

namespace vd {

// Per-image extent catalog built by a single streaming pass over an archive.
// Keeps only compact descriptors; the data itself is read from the archive on
// demand.
class Catalog : public RecordScanner {
public:
    // Packed 13-byte slot, little-endian:
    //   data_off  u40  logical offset inside the image (up to 1 TiB)
    //   base_idx  u16  index of the record payload base in `bases`
    //   intra     u24  offset of the extent's bytes inside that record's
    //                  payload (a body is <= 4 MiB, so 24 bits always suffice)
    //   len       u24  extent length (one extent's payload is < 4 MiB)
    // The absolute archive offset is bases[base_idx] + intra, which keeps the
    // full 64-bit range for file offsets while the slot stays small. Images
    // whose offsets exceed the 40-bit field, or that span >= 65536 records,
    // are marked broken individually instead of endangering the memory
    // budget. Slots are sorted in place: no second copy of the catalog is
    // ever allocated, which keeps peak RSS inside the service-wide budget.
    static constexpr uint32_t kSlotSize = 13;
    static constexpr uint32_t kDataOffBytes = 5;
    static constexpr uint32_t kBaseIdxBytes = 2;
    static constexpr uint32_t kIntraBytes = 3;
    static constexpr uint32_t kLenBytes = 3;
    static constexpr uint32_t kChunkShift = 14;
    static constexpr uint32_t kChunkExtents = 1u << kChunkShift;  // 208 KiB/chunk
    static constexpr uint64_t kMaxDataOff = 1ull << 40;
    static constexpr uint32_t kMaxBases = 1u << 16;

    struct ImageInfo {
        uint64_t size = 0;
        bool size_known = false;
        bool broken = false;
        std::string reason;
        uint64_t records = 0;
        uint64_t stored = 0;  // bytes described (sum of len)
        uint64_t count = 0;   // number of extent slots
        // Chunks of kChunkExtents packed slots (the last one may be partial).
        // Chunking means appending never reallocates the whole catalog and
        // the sort/merge only needs bounded scratch space.
        std::vector<std::vector<uint8_t>> chunks;
        // Payload base offset (in the archive) of every record seen, in file
        // order. Slot file offsets are bases[base_idx] + intra.
        std::vector<uint64_t> bases;

        void slot_at(size_t i, uint64_t& data_off, uint64_t& file_off,
                     uint32_t& len) const;
        uint64_t file_offset(uint32_t base_idx, uint32_t intra) const {
            return bases[base_idx] + intra;
        }
    };

    // Safety valve against a hostile archive: stop indexing past this many
    // descriptors and mark the offending image broken instead of growing
    // without bound. The documented 1 TiB / 4 Mi-extent workload stays well
    // below it, and the failure is per-image, never archive-wide.
    static constexpr uint64_t kMaxTotalExtents = 6ull * 1024ull * 1024ull;

    void set_archive_size(uint64_t n) { archive_size_ = n; }
    void finish();
    uint64_t total_extents() const { return total_extents_; }

    const std::map<uint64_t, ImageInfo>& images() const { return images_; }
    const ImageInfo* find(uint64_t id) const {
        auto it = images_.find(id);
        return it == images_.end() ? nullptr : &it->second;
    }
    const std::vector<uint64_t>& order() const { return order_; }

protected:
    void on_record(uint64_t image_id, uint64_t image_size,
                   const uint8_t* body, uint64_t body_len,
                   uint64_t payload_abs) override;
    void on_damaged_record(uint64_t image_id) override;

private:
    ImageInfo& touch(uint64_t id);
    static void mark_broken(ImageInfo& im, const std::string& why);
    static void release(ImageInfo& im);
    void sort_and_validate(ImageInfo& im);

    std::map<uint64_t, ImageInfo> images_;
    std::vector<uint64_t> order_;
    uint64_t archive_size_ = 0;
    uint64_t total_extents_ = 0;
};

}  // namespace vd
