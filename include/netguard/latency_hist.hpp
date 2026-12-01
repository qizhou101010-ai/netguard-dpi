#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>

namespace netguard {

// Zero-allocation fixed-bucket microsecond latency histogram (per-worker, lock-free merge at end).
// Buckets 0..31 cover 0..31us at 1us resolution; buckets 32..63 cover powers of 2 from 32us upward.
class LatencyHistogram {
public:
    static constexpr std::size_t kBuckets = 64;

    void record_us(uint64_t us) noexcept {
        if (count_ == 0 || us < min_us_) {
            min_us_ = us;
        }
        if (us > max_us_) {
            max_us_ = us;
        }
        sum_us_ += us;
        count_++;
        buckets_[bucket_for_us(us)]++;
    }

    void merge(const LatencyHistogram& other) noexcept {
        if (other.count_ == 0) {
            return;
        }
        if (count_ == 0 || other.min_us_ < min_us_) {
            min_us_ = other.min_us_;
        }
        if (other.max_us_ > max_us_) {
            max_us_ = other.max_us_;
        }
        sum_us_ += other.sum_us_;
        count_ += other.count_;
        for (std::size_t i = 0; i < kBuckets; ++i) {
            buckets_[i] += other.buckets_[i];
        }
    }

    [[nodiscard]] uint64_t count() const noexcept { return count_; }
    [[nodiscard]] uint64_t min_us() const noexcept { return count_ > 0 ? min_us_ : 0; }
    [[nodiscard]] uint64_t max_us() const noexcept { return max_us_; }
    [[nodiscard]] double mean_us() const noexcept {
        return count_ > 0 ? static_cast<double>(sum_us_) / static_cast<double>(count_) : 0.0;
    }

    // Returns upper-bound microsecond estimate for percentile p in [0.0, 1.0].
    [[nodiscard]] uint64_t percentile_us(double p) const noexcept {
        if (count_ == 0) {
            return 0;
        }
        if (p <= 0.0) {
            return min_us_;
        }
        if (p >= 1.0) {
            return max_us_;
        }
        const uint64_t target = std::max<uint64_t>(
            1ULL, static_cast<uint64_t>(p * static_cast<double>(count_) + 0.999999));
        uint64_t acc = 0;
        for (std::size_t b = 0; b < kBuckets; ++b) {
            acc += buckets_[b];
            if (acc >= target) {
                const uint64_t hi = upper_bound_for_bucket(b);
                return hi > max_us_ ? max_us_ : hi;
            }
        }
        return max_us_;
    }

private:
    static std::size_t bucket_for_us(uint64_t us) noexcept {
        if (us < 32ULL) {
            return static_cast<std::size_t>(us);
        }
        // 32..63 -> 32, 64..127 -> 33, ...
        std::size_t b = 32;
        uint64_t v = us >> 6;
        while (v > 0 && b + 1 < kBuckets) {
            v >>= 1;
            b++;
        }
        return b;
    }

    static uint64_t upper_bound_for_bucket(std::size_t b) noexcept {
        if (b < 32U) {
            return static_cast<uint64_t>(b);
        }
        const std::size_t shift = b - 32U;
        if (shift >= 57U) {
            return UINT64_MAX;
        }
        return (64ULL << shift) - 1ULL;
    }

    std::array<uint64_t, kBuckets> buckets_{};
    uint64_t count_ = 0;
    uint64_t min_us_ = 0;
    uint64_t max_us_ = 0;
    uint64_t sum_us_ = 0;
};

}  // namespace netguard
