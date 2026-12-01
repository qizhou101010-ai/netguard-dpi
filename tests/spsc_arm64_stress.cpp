// Standalone zero-external-dependency ARM64 (aarch64) SPSC weak-memory-ordering stress test.
// Directly tests netguard::SpscQueue<T> (release/acquire + 64B cache-line separation).
// Cross-compile for aarch64 Linux:
//   aarch64-linux-gnu-g++ -std=c++17 -O2 -pthread -static -Iinclude \
//     tests/spsc_arm64_stress.cpp -o netguard_spsc_arm64_stress
// Run under qemu-aarch64 (or any native ARM64 Linux host):
//   qemu-aarch64 ./netguard_spsc_arm64_stress --rounds 10 --items 200000

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>

#include "netguard/spsc_queue.hpp"

namespace {

struct StressPayload {
    uint64_t seq = 0;
    uint64_t payload_a = 0;
    uint64_t payload_b = 0;
    uint64_t checksum = 0;
};

static_assert(std::is_trivially_copyable_v<StressPayload>);

inline StressPayload make_payload(uint64_t seq) noexcept {
    StressPayload p;
    p.seq = seq;
    p.payload_a = seq * 0x9E3779B97F4A7C15ULL ^ 0xA5A5A5A55A5A5A5AULL;
    p.payload_b = (seq << 17) ^ (seq >> 11) ^ 0xDEADBEEFCAFEBABEULL;
    p.checksum = p.seq ^ p.payload_a ^ p.payload_b ^ 0x13579BDF2468ACE0ULL;
    return p;
}

inline bool verify_payload(const StressPayload& p, uint64_t expected_seq) noexcept {
    const StressPayload exp = make_payload(expected_seq);
    return p.seq == exp.seq &&
           p.payload_a == exp.payload_a &&
           p.payload_b == exp.payload_b &&
           p.checksum == exp.checksum;
}

}  // namespace

int main(int argc, char** argv) {
    uint64_t rounds = 10;
    uint64_t items_per_round = 200000;
    std::size_t queue_cap = 256;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--rounds" && i + 1 < argc) {
            rounds = std::strtoull(argv[++i], nullptr, 10);
        } else if (arg == "--items" && i + 1 < argc) {
            items_per_round = std::strtoull(argv[++i], nullptr, 10);
        } else if (arg == "--cap" && i + 1 < argc) {
            queue_cap = static_cast<std::size_t>(std::strtoull(argv[++i], nullptr, 10));
        }
    }

#if defined(__aarch64__)
    const char* arch = "aarch64 (ARM64 weak memory model)";
#elif defined(__x86_64__)
    const char* arch = "x86_64 (TSO)";
#else
    const char* arch = "unknown";
#endif

    std::cout << "=== NetGuard-DPI SPSC Weak-Memory Stress Harness ===\n"
              << "Arch:   " << arch << "\n"
              << "Rounds: " << rounds << " x " << items_per_round
              << " items (queue_cap=" << queue_cap << ")\n";

    const auto start = std::chrono::steady_clock::now();

    for (uint64_t r = 1; r <= rounds; ++r) {
        netguard::SpscQueue<StressPayload> q(queue_cap);
        std::atomic<bool> failed{false};
        uint64_t push_retries = 0;

        std::thread producer([&]() {
            for (uint64_t seq = 1; seq <= items_per_round; ++seq) {
                const StressPayload p = make_payload(seq);
                while (!q.try_push(p)) {
                    push_retries++;
                    std::this_thread::yield();
                }
            }
        });

        std::thread consumer([&]() {
            StressPayload out{};
            for (uint64_t expected = 1; expected <= items_per_round; ++expected) {
                while (!q.try_pop(out)) {
                    std::this_thread::yield();
                }
                if (!verify_payload(out, expected)) {
                    std::cerr << "[FAIL] Round " << r << " tearing/reorder at seq=" << expected
                              << " got seq=" << out.seq << "\n";
                    failed.store(true, std::memory_order_release);
                    return;
                }
            }
        });

        producer.join();
        consumer.join();

        if (failed.load(std::memory_order_acquire) || !q.empty()) {
            std::cerr << "[FAIL] Round " << r << " failed verification!\n";
            return 1;
        }
    }

    const auto end = std::chrono::steady_clock::now();
    const double sec = std::chrono::duration<double>(end - start).count();
    const double mops = (static_cast<double>(rounds * items_per_round) / sec) / 1e6;
    std::cout << "[PASS] All " << rounds << " rounds verified ZERO tearing/reordering ("
              << (rounds * items_per_round) << " messages in " << sec << "s, "
              << mops << " Mmsg/s)\n";
    return 0;
}
