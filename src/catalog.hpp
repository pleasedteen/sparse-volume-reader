#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "scanner.hpp"

namespace vd {

// Per-image extent catalog built by a single streaming pass over an archive.
// Keeps only descriptors; the data itself is read from the archive on demand.
class Catalog : public RecordScanner {
public:
    // Packed to 20 bytes: catalogs may hold millions of descriptors.
    struct __attribute__((packed)) Extent {
        uint64_t data_off;
        uint64_t file_off;
        uint32_t len;
    };
    struct ImageInfo {
        uint64_t size = 0;
        bool size_known = false;
        bool broken = false;
        std::string reason;
        uint64_t records = 0;
        uint64_t stored = 0;      // bytes described (sum of len)
        std::vector<Extent> map;  // sorted by data_off, disjoint
    };

    // Hard cap on total extent descriptors. Each descriptor is 20 bytes in
    // the packed catalog, and vector growth can transiently double that, so
    // 1 Mi descriptors keep the live index (~40 MiB peak, measured) safely
    // inside the 64 MiB RSS budget even for a hostile archive.
    static constexpr uint64_t kMaxTotalExtents = 1u * 1024u * 1024u;

    void set_archive_size(uint64_t n) { archive_size_ = n; }
    void finish();
    bool global_overflow() const { return global_overflow_; }
    uint64_t total_extents() const { return total_extents_; }

    const std::map<uint64_t, ImageInfo>& images() const { return images_; }
    const ImageInfo* find(uint64_t id) const {
        auto it = images_.find(id);
        return it == images_.end() ? nullptr : &it->second;
    }
    const std::vector<uint64_t>& order() const { return order_; }

protected:
    void on_record(uint64_t image_id, uint64_t image_size,
                   const std::vector<ExtentDesc>& extents) override;
    void on_damaged_record(uint64_t image_id) override;

private:
    ImageInfo& touch(uint64_t id);
    static void mark_broken(ImageInfo& im, const std::string& why);

    std::map<uint64_t, ImageInfo> images_;
    std::vector<uint64_t> order_;
    uint64_t archive_size_ = 0;
    uint64_t total_extents_ = 0;
    bool global_overflow_ = false;
};

}  // namespace vd
