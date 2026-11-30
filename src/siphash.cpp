#include "netguard/siphash.hpp"

#include <random>

namespace netguard {

namespace {

inline uint64_t rotl64(uint64_t x, int b) noexcept {
    return (x << b) | (x >> (64 - b));
}

inline uint64_t load_le64(const uint8_t* p) noexcept {
    return (static_cast<uint64_t>(p[0])) |
           (static_cast<uint64_t>(p[1]) << 8) |
           (static_cast<uint64_t>(p[2]) << 16) |
           (static_cast<uint64_t>(p[3]) << 24) |
           (static_cast<uint64_t>(p[4]) << 32) |
           (static_cast<uint64_t>(p[5]) << 40) |
           (static_cast<uint64_t>(p[6]) << 48) |
           (static_cast<uint64_t>(p[7]) << 56);
}

inline void sip_round(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept {
    v0 += v1;
    v1 = rotl64(v1, 13);
    v1 ^= v0;
    v0 = rotl64(v0, 32);

    v2 += v3;
    v3 = rotl64(v3, 16);
    v3 ^= v2;

    v0 += v3;
    v3 = rotl64(v3, 21);
    v3 ^= v0;

    v2 += v1;
    v1 = rotl64(v1, 17);
    v1 ^= v2;
    v2 = rotl64(v2, 32);
}

}  // namespace

SipHashKey generate_random_siphash_key() {
    std::random_device rd;
    const auto next64 = [&rd]() -> uint64_t {
        const uint64_t hi = static_cast<uint64_t>(rd());
        const uint64_t lo = static_cast<uint64_t>(rd());
        return (hi << 32) ^ lo;
    };
    return SipHashKey{next64(), next64()};
}

const SipHashKey& process_siphash_key() {
    static const SipHashKey key = generate_random_siphash_key();
    return key;
}

uint64_t siphash24(const uint8_t* data, std::size_t len, const SipHashKey& key) noexcept {
    uint64_t v0 = 0x736f6d6570736575ULL ^ key.k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ key.k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ key.k0;
    uint64_t v3 = 0x7465646279746573ULL ^ key.k1;

    const std::size_t full_blocks = len / 8;
    const uint8_t* ptr = data;

    for (std::size_t i = 0; i < full_blocks; ++i, ptr += 8) {
        const uint64_t m = load_le64(ptr);
        v3 ^= m;
        sip_round(v0, v1, v2, v3);
        sip_round(v0, v1, v2, v3);
        v0 ^= m;
    }

    uint64_t b = static_cast<uint64_t>(len & 0xFFU) << 56;
    const std::size_t rem = len & 7U;
    switch (rem) {
        case 7: b |= static_cast<uint64_t>(ptr[6]) << 48; [[fallthrough]];
        case 6: b |= static_cast<uint64_t>(ptr[5]) << 40; [[fallthrough]];
        case 5: b |= static_cast<uint64_t>(ptr[4]) << 32; [[fallthrough]];
        case 4: b |= static_cast<uint64_t>(ptr[3]) << 24; [[fallthrough]];
        case 3: b |= static_cast<uint64_t>(ptr[2]) << 16; [[fallthrough]];
        case 2: b |= static_cast<uint64_t>(ptr[1]) << 8;  [[fallthrough]];
        case 1: b |= static_cast<uint64_t>(ptr[0]);       [[fallthrough]];
        case 0: break;
        default: break;
    }

    v3 ^= b;
    sip_round(v0, v1, v2, v3);
    sip_round(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xFFULL;
    sip_round(v0, v1, v2, v3);
    sip_round(v0, v1, v2, v3);
    sip_round(v0, v1, v2, v3);
    sip_round(v0, v1, v2, v3);

    return v0 ^ v1 ^ v2 ^ v3;
}

}  // namespace netguard
