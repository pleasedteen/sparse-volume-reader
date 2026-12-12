#include "crc32.hpp"

#include <array>

namespace vd {
namespace {

constexpr uint32_t kPoly = 0xEDB88320u;

struct Tables {
    std::array<uint32_t, 256> t0{};
    std::array<uint32_t, 256> t1{};
    std::array<uint32_t, 256> t2{};
    std::array<uint32_t, 256> t3{};
    std::array<uint32_t, 256> t4{};
    std::array<uint32_t, 256> t5{};
    std::array<uint32_t, 256> t6{};
    std::array<uint32_t, 256> t7{};
};

Tables make_tables() {
    Tables t;
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k) c = (c & 1) ? (kPoly ^ (c >> 1)) : (c >> 1);
        t.t0[i] = c;
    }
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = t.t0[i];
        // Slicing-by-8 tables: t[j][i] = t0[t[j-1][i] & 0xff] ^ (t[j-1][i] >> 8)
        for (int j = 1; j < 8; ++j) {
            c = t.t0[c & 0xff] ^ (c >> 8);
            switch (j) {
                case 1: t.t1[i] = c; break;
                case 2: t.t2[i] = c; break;
                case 3: t.t3[i] = c; break;
                case 4: t.t4[i] = c; break;
                case 5: t.t5[i] = c; break;
                case 6: t.t6[i] = c; break;
                case 7: t.t7[i] = c; break;
            }
        }
    }
    return t;
}

const Tables& tables() {
    static const Tables t = make_tables();
    return t;
}

}  // namespace

uint32_t crc32_update(uint32_t crc, const void* data, size_t len) {
    const auto& T = tables();
    const uint8_t* p = static_cast<const uint8_t*>(data);
    while (len >= 8) {
        crc ^= (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
        crc = T.t7[crc & 0xff] ^ T.t6[(crc >> 8) & 0xff] ^ T.t5[(crc >> 16) & 0xff] ^
              T.t4[(crc >> 24) & 0xff] ^ T.t3[p[4]] ^ T.t2[p[5]] ^ T.t1[p[6]] ^ T.t0[p[7]];
        p += 8;
        len -= 8;
    }
    while (len--) crc = T.t0[(crc ^ *p++) & 0xff] ^ (crc >> 8);
    return crc;
}

}  // namespace vd
