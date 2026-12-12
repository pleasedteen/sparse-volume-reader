#include "catalog.hpp"

#include <algorithm>

#include "format.hpp"

namespace vd {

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

void Catalog::on_damaged_record(uint64_t image_id) {
    mark_broken(touch(image_id), "a record carrying this image failed its integrity check");
}

void Catalog::on_record(uint64_t image_id, uint64_t image_size,
                        const std::vector<ExtentDesc>& extents) {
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
    if (total_extents_ > kMaxTotalExtents - extents.size()) {
        // Pathological archive: refuse rather than grow without bound.
        mark_broken(im, "archive describes too many extents");
        global_overflow_ = true;
        return;
    }
    total_extents_ += extents.size();
    for (const auto& e : extents) {
        im.map.push_back({e.data_off, e.payload_off, (uint32_t)e.len});
        im.stored += e.len;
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
        if (!im.size_known) {
            mark_broken(im, "image has no readable record");
        }
        if (im.broken) {
            im.map.clear();
            im.map.shrink_to_fit();
            continue;
        }
        std::sort(im.map.begin(), im.map.end(),
                  [](const Extent& a, const Extent& b) { return a.data_off < b.data_off; });
        for (size_t i = 0; i < im.map.size(); ++i) {
            const Extent& e = im.map[i];
            if (e.data_off > im.size || e.len > im.size - e.data_off) {
                mark_broken(im, "extent extends past image size");
                break;
            }
            if (i > 0) {
                const Extent& prev = im.map[i - 1];
                if (prev.len != 0 && e.data_off < prev.data_off + prev.len) {
                    mark_broken(im, "extents overlap");
                    break;
                }
            }
            if (e.file_off > archive_size_ || e.len > archive_size_ - e.file_off) {
                mark_broken(im, "extent data lies outside the archive");
                break;
            }
        }
        if (im.broken) {
            im.map.clear();
            im.map.shrink_to_fit();
        }
    }
}

}  // namespace vd
