#pragma once

#include <cstddef>
#include <cstdint>

namespace netguard {

struct SipHashKey {
    uint64_t k0 = 0;
    uint64_t k1 = 0;
};

// Generates a process-random 128-bit key using std::random_device (HashDoS defense).
[[nodiscard]] SipHashKey generate_random_siphash_key();

// Process-wide seeded SipHash key (initialized once at startup).
[[nodiscard]] const SipHashKey& process_siphash_key();

// Reference SipHash-2-4 computing a keyed 64-bit MAC over arbitrary byte input.
[[nodiscard]] uint64_t siphash24(const uint8_t* data, std::size_t len, const SipHashKey& key) noexcept;

}  // namespace netguard
