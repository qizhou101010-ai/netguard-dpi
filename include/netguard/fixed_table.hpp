#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace netguard {

// Pre-allocated fixed-capacity open-addressing hash table with backward-shift deletion
// and bounded O(1) clock-hand eviction (zero hot-path heap allocations, zero tombstones).
// Designed to harden AnomalyDetector and AlertAggregator against spoofed-source floods (Grok A3 #1).
template <typename Key, typename Value>
class FixedHashTable {
public:
    struct Slot {
        bool occupied = false;
        Key key{};
        Value value{};
    };

    explicit FixedHashTable(std::size_t max_entries = 1024)
        : max_entries_(max_entries > 0 ? max_entries : 1),
          capacity_(next_pow2(max_entries_ * 2U)),
          mask_(capacity_ - 1U),
          slots_(capacity_) {}

    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] std::size_t max_entries() const noexcept { return max_entries_; }
    [[nodiscard]] bool empty() const noexcept { return size_ == 0; }
    [[nodiscard]] bool full() const noexcept { return size_ >= max_entries_; }

    [[nodiscard]] Value* find(const Key& key) noexcept {
        std::size_t idx = hash_key(key) & mask_;
        for (std::size_t step = 0; step < capacity_; ++step) {
            Slot& s = slots_[idx];
            if (!s.occupied) {
                return nullptr;
            }
            if (s.key == key) {
                return &s.value;
            }
            idx = (idx + 1U) & mask_;
        }
        return nullptr;
    }

    [[nodiscard]] const Value* find(const Key& key) const noexcept {
        std::size_t idx = hash_key(key) & mask_;
        for (std::size_t step = 0; step < capacity_; ++step) {
            const Slot& s = slots_[idx];
            if (!s.occupied) {
                return nullptr;
            }
            if (s.key == key) {
                return &s.value;
            }
            idx = (idx + 1U) & mask_;
        }
        return nullptr;
    }

    // Inserts key -> value if not present and table is not full.
    // Returns pointer to stored value, or nullptr if full and key absent.
    Value* insert_if_room(const Key& key, const Value& value) noexcept {
        std::size_t idx = hash_key(key) & mask_;
        for (std::size_t step = 0; step < capacity_; ++step) {
            Slot& s = slots_[idx];
            if (!s.occupied) {
                if (size_ >= max_entries_) {
                    return nullptr;
                }
                s.occupied = true;
                s.key = key;
                s.value = value;
                size_++;
                return &s.value;
            }
            if (s.key == key) {
                return &s.value;
            }
            idx = (idx + 1U) & mask_;
        }
        return nullptr;
    }

    // Backward-shift deletion preserves linear-probing invariants with zero tombstones.
    bool erase(const Key& key) noexcept {
        std::size_t idx = hash_key(key) & mask_;
        for (std::size_t step = 0; step < capacity_; ++step) {
            Slot& s = slots_[idx];
            if (!s.occupied) {
                return false;
            }
            if (s.key == key) {
                erase_at_index(idx);
                return true;
            }
            idx = (idx + 1U) & mask_;
        }
        return false;
    }

    // Bounded O(1) clock-hand eviction: inspects at most kMaxScan occupied slots.
    // - If an entry satisfies prefer_pred(key, value), evicts it immediately.
    // - Else if allow_force is true, evicts the first occupied entry encountered at clock_hand_.
    // - Returns true if an entry was evicted (calling on_evict(key, value) before erasure).
    template <typename PreferPred, typename OnEvict>
    bool clock_evict(PreferPred prefer_pred,
                     OnEvict on_evict,
                     bool allow_force = true,
                     std::size_t max_occupied_scan = 16) noexcept {
        if (size_ == 0) {
            return false;
        }
        std::size_t first_occupied = capacity_;
        std::size_t occupied_seen = 0;
        std::size_t steps = 0;
        const std::size_t max_steps = capacity_;

        while (steps < max_steps && occupied_seen < max_occupied_scan) {
            const std::size_t idx = clock_hand_;
            clock_hand_ = (clock_hand_ + 1U) & mask_;
            steps++;

            if (!slots_[idx].occupied) {
                continue;
            }
            if (first_occupied == capacity_) {
                first_occupied = idx;
            }
            occupied_seen++;
            if (prefer_pred(slots_[idx].key, slots_[idx].value)) {
                on_evict(slots_[idx].key, slots_[idx].value);
                erase_at_index(idx);
                return true;
            }
        }

        if (allow_force && first_occupied < capacity_ && slots_[first_occupied].occupied) {
            on_evict(slots_[first_occupied].key, slots_[first_occupied].value);
            erase_at_index(first_occupied);
            return true;
        }
        return false;
    }

    // Visits all occupied slots; if callback returns true, erases that slot cleanly.
    template <typename Fn>
    void erase_if(Fn pred) {
        std::size_t idx = 0;
        while (idx < capacity_) {
            if (!slots_[idx].occupied) {
                idx++;
                continue;
            }
            if (pred(slots_[idx].key, slots_[idx].value)) {
                erase_at_index(idx);
                // Re-check same idx because backward-shift may have moved another entry here.
                continue;
            }
            idx++;
        }
    }

    template <typename Fn>
    void for_each(Fn fn) {
        for (Slot& s : slots_) {
            if (s.occupied) {
                fn(s.key, s.value);
            }
        }
    }

    void clear() noexcept {
        for (Slot& s : slots_) {
            s.occupied = false;
        }
        size_ = 0;
        clock_hand_ = 0;
    }

private:
    static std::size_t next_pow2(std::size_t n) noexcept {
        std::size_t p = 4;
        while (p < n) {
            p <<= 1U;
        }
        return p;
    }

    static std::size_t hash_key(uint64_t k) noexcept {
        // SplitMix64 finalizer: strong avalanche, zero heap/branch overhead.
        k ^= k >> 30;
        k *= 0xBF58476D1CE4E5B9ULL;
        k ^= k >> 27;
        k *= 0x94D049BB133111EBULL;
        k ^= k >> 31;
        return static_cast<std::size_t>(k);
    }

    static std::size_t hash_key(uint32_t k) noexcept {
        return hash_key(static_cast<uint64_t>(k));
    }

    void erase_at_index(std::size_t hole) noexcept {
        slots_[hole].occupied = false;
        size_--;

        std::size_t cur = (hole + 1U) & mask_;
        while (slots_[cur].occupied) {
            const std::size_t natural = hash_key(slots_[cur].key) & mask_;
            // Check if 'cur' is cyclically displaced past 'hole' from its natural slot.
            const std::size_t dist_cur = (cur - natural) & mask_;
            const std::size_t dist_hole = (hole - natural) & mask_;
            if (dist_hole < dist_cur) {
                slots_[hole] = slots_[cur];
                slots_[cur].occupied = false;
                hole = cur;
            }
            cur = (cur + 1U) & mask_;
        }
    }

    std::size_t max_entries_ = 1024;
    std::size_t capacity_ = 2048;
    std::size_t mask_ = 2047;
    std::size_t size_ = 0;
    std::size_t clock_hand_ = 0;
    std::vector<Slot> slots_;
};

}  // namespace netguard
