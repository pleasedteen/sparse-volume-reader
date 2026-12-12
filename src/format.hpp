// On-disk archive format (little-endian throughout).
//
// The archive is a flat concatenation of self-delimiting, independently
// checksummed records.  Records of one image may repeat and records of
// different images may interleave.  Each record carries part of one image's
// manifest plus the referenced bytes inline.
//
// Record = frame (28) | body (body_len) | payload (P) | trailer (28)
//
// Frame (28 bytes):
//   off  size  field
//   0    8     magic    "VDARC001"
//   8    4     body_len body length, 24 .. 4 MiB
//   12   4     frame_crc CRC-32 of body_len then image_id (offsets 8..12, 16..24)
//   16   8     image_id
//   24   4     body_crc CRC-32 over body and its payload
//
// Body (body_len bytes):
//   0         8       image_id     (second copy, must match frame)
//   8         8       image_size   logical capacity of the virtual disk
//   16        4       count        number of extents in this record
//   20        16*c    entries      entry = data_off u64 | len u32 | pad u32
//   20+16*c   4       footer       == count
//   24+16*c   P       payload      bytes of entry 0, entry 1, ... in order
//
//   body_len must equal 24 + 16*count + P, and P == sum(entry.len).
//
// Trailer (28 bytes, immediately after the payload):
//   0    8   magic     "VDARCEND"
//   8    4   body_len  (repeat)
//   12   4   body_crc  (repeat)
//   16   8   image_id  (third copy)
//   24   4   trailer_crc CRC-32 of the preceding 24 trailer bytes
//
// The payload of entry i starts at
//   record_off + 28 + 20 + 16*count + 4 + sum(len of entries < i)
//
// Extents inside a manifest may be listed in any order; every extent must
// satisfy data_off + len <= image_size; extents of an image must not overlap
// one another.  Bytes of the image not covered by an extent read as zero.
//
// Fault isolation: a record is rejected (and its image marked invalid) when
// frame_crc/body_crc/trailer_crc fail, the image id copies disagree, the footer
// mismatches, body_len disagrees with the declared extents, or the record is
// truncated by end of file.  Because body_len is checksummed by frame_crc, a
// damaged body is skipped by exactly its record length.  If the frame header
// itself is destroyed, the trailer at the record's end recovers body_len,
// body_crc and image_id, so the record is still attributed to its image and
// the stream resumes after it.  Only a region where both the frame and the
// trailer are destroyed cannot be attributed; such junk is skipped so valid
// images before and after it stay readable.
#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>

#include "crc32.hpp"

namespace vd {

constexpr char kMagic[8] = {'V', 'D', 'A', 'R', 'C', '0', '0', '1'};
constexpr char kTrailerMagic[8] = {'V', 'D', 'A', 'R', 'C', 'E', 'N', 'D'};

constexpr uint32_t kFrameSize = 28;
constexpr uint32_t kBodyHeader = 20;  // image_id + image_size + count
constexpr uint32_t kBodyFooter = 4;   // footer == count
constexpr uint32_t kEntrySize = 16;
constexpr uint32_t kMinBody = kBodyHeader + kBodyFooter;               // 24
constexpr uint32_t kMaxBody = 4u * 1024u * 1024u;                      // 4 MiB
constexpr uint32_t kMaxExtents = (kMaxBody - kMinBody) / kEntrySize;
constexpr uint32_t kTrailerSize = 28;
constexpr uint64_t kMaxRecord = (uint64_t)kFrameSize + kMaxBody + kTrailerSize;
constexpr uint64_t kMaxImageSize = 1ull << 60;

constexpr uint32_t kOffBodyLen = 8;
constexpr uint32_t kOffFrameCrc = 12;
constexpr uint32_t kOffImageId = 16;
constexpr uint32_t kOffBodyCrc = 24;

constexpr uint32_t kOffTrailerBodyLen = 8;
constexpr uint32_t kOffTrailerBodyCrc = 12;
constexpr uint32_t kOffTrailerImageId = 16;
constexpr uint32_t kOffTrailerCrc = 24;

inline uint64_t le64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}
inline uint32_t le32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
inline void put_le64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) { p[i] = (uint8_t)(v & 0xff); v >>= 8; }
}
inline void put_le32(uint8_t* p, uint32_t v) {
    for (int i = 0; i < 4; ++i) { p[i] = (uint8_t)(v & 0xff); v >>= 8; }
}

// frame_crc covers body_len (4 bytes at offset 8) followed by image_id
// (8 bytes at offset 16), skipping the CRC field itself.
inline uint32_t frame_crc(const uint8_t* frame) {
    uint32_t c = crc32_update(0xFFFFFFFFu, frame + kOffBodyLen, 4);
    return crc32_update(c, frame + kOffImageId, 8) ^ 0xFFFFFFFFu;
}

// trailer_crc covers the first 24 bytes of the trailer.
inline uint32_t trailer_crc(const uint8_t* t) {
    return crc32(t, kOffTrailerCrc);
}

// Recover a record's exact body length from the body itself.  Used when the
// frame header is damaged and body_len cannot be trusted.  Requires the body
// header, footer and entries to be intact.
struct BodyShape {
    uint64_t len;
    uint64_t image_id;
    uint64_t image_size;
    uint32_t count;
};

inline bool body_shape(const uint8_t* b, uint64_t avail, BodyShape* out) {
    if (avail < kBodyHeader) return false;
    out->image_id = le64(b);
    out->image_size = le64(b + 8);
    uint32_t count = le32(b + 16);
    out->count = count;
    uint64_t manifest = (uint64_t)count * kEntrySize;
    uint64_t header_end = kBodyHeader + manifest;
    if (count > kMaxExtents) return false;
    if (header_end + kBodyFooter > avail) return false;
    if (le32(b + header_end) != count) return false;
    uint64_t sum = 0;
    for (uint32_t i = 0; i < count; ++i)
        sum += le32(b + kBodyHeader + (uint64_t)i * kEntrySize + 8);
    uint64_t total = header_end + kBodyFooter + sum;
    if (total < kMinBody || total > kMaxBody || total > avail) return false;
    out->len = total;
    return true;
}

// Fill a trailer for the record described by (body_len, body_crc, image_id).
inline void put_trailer(uint8_t* t, uint32_t body_len, uint32_t body_crc, uint64_t image_id) {
    memcpy(t, kTrailerMagic, 8);
    put_le32(t + kOffTrailerBodyLen, body_len);
    put_le32(t + kOffTrailerBodyCrc, body_crc);
    put_le64(t + kOffTrailerImageId, image_id);
    put_le32(t + kOffTrailerCrc, trailer_crc(t));
}

// Validate a trailer; on success fills body_len/body_crc/image_id.
inline bool parse_trailer(const uint8_t* t, uint32_t* body_len, uint32_t* body_crc,
                          uint64_t* image_id) {
    if (memcmp(t, kTrailerMagic, 8) != 0) return false;
    if (le32(t + kOffTrailerCrc) != trailer_crc(t)) return false;
    *body_len = le32(t + kOffTrailerBodyLen);
    *body_crc = le32(t + kOffTrailerBodyCrc);
    *image_id = le64(t + kOffTrailerImageId);
    return *body_len >= kMinBody && *body_len <= kMaxBody;
}

}  // namespace vd
