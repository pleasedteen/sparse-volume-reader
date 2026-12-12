#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>

// Deterministic payload pattern shared by the archive builder, the reference
// image generator and the checker. The byte at logical offset `off` of image
// `image_id` depends only on (image_id, off / 8), so it can be generated
// independently at any starting offset.
namespace vd {

inline uint64_t splitmix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}

inline uint64_t pattern_word(uint64_t image_id, uint64_t block) {
    return splitmix64(image_id * 0x9E3779B97F4A7C15ull ^ block);
}

// Fill len bytes of the image with its pattern, starting at logical offset off.
inline void fill_pattern(uint64_t image_id, uint64_t off, size_t len, uint8_t* out) {
    while (len) {
        uint64_t block = off >> 3;
        size_t in_block = (size_t)(off & 7);
        uint64_t w = pattern_word(image_id, block);
        uint8_t tmp[8];
        for (int i = 0; i < 8; ++i) {
            tmp[i] = (uint8_t)(w & 0xff);
            w >>= 8;
        }
        size_t n = 8 - in_block;
        if (n > len) n = len;
        memcpy(out, tmp + in_block, n);
        out += n;
        off += n;
        len -= n;
    }
}

}  // namespace vd
