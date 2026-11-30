#include "netguard/flow_table.hpp"

#include <algorithm>

namespace netguard {

namespace {

inline constexpr uint64_t kUsPerSec = 1'000'000ULL;

inline std::size_t tick_to_slot(uint64_t tick_sec) noexcept {
    return static_cast<std::size_t>(tick_sec & (FlowTable::kWheelSlots - 1));
}

}  // namespace

FlowTable::FlowTable(const FlowTableConfig& config, SipHashKey sip_key)
    : config_(config),
      embryonic_pool_(config.max_embryonic_flows),
      established_pool_(config.max_established_flows),
      flow_map_(0, SymmetricFlowHash{sip_key}) {
    embryonic_free_.reserve(config_.max_embryonic_flows);
    for (std::size_t i = config_.max_embryonic_flows; i > 0; --i) {
        const uint32_t idx = static_cast<uint32_t>(i - 1);
        embryonic_pool_[idx].pool_index = idx;
        embryonic_pool_[idx].pool_kind = PoolKind::EmbryonicPool;
        embryonic_free_.push_back(idx);
    }

    established_free_.reserve(config_.max_established_flows);
    for (std::size_t i = config_.max_established_flows; i > 0; --i) {
        const uint32_t idx = static_cast<uint32_t>(i - 1);
        established_pool_[idx].pool_index = idx;
        established_pool_[idx].pool_kind = PoolKind::EstablishedPool;
        established_free_.push_back(idx);
    }

    flow_map_.reserve(config_.max_embryonic_flows + config_.max_established_flows);
    embryonic_per_slash24_.reserve(config_.max_embryonic_flows);
}

FlowTable::~FlowTable() {
    for (std::size_t s = 0; s < kWheelSlots; ++s) {
        FlowEntry* cur = wheel_heads_[s];
        while (cur != nullptr) {
            FlowEntry* next = cur->wheel_next;
            unlink_and_release(cur, ReleaseReason::Shutdown);
            cur = next;
        }
    }
}

FlowEntry* FlowTable::alloc_from_pool(PoolKind kind) {
    if (kind == PoolKind::EmbryonicPool) {
        if (embryonic_free_.empty()) {
            return nullptr;
        }
        const uint32_t idx = embryonic_free_.back();
        embryonic_free_.pop_back();
        FlowEntry& entry = embryonic_pool_[idx];
        entry = FlowEntry{};
        entry.pool_index = idx;
        entry.pool_kind = PoolKind::EmbryonicPool;
        return &entry;
    }

    if (established_free_.empty()) {
        return nullptr;
    }
    const uint32_t idx = established_free_.back();
    established_free_.pop_back();
    FlowEntry& entry = established_pool_[idx];
    entry = FlowEntry{};
    entry.pool_index = idx;
    entry.pool_kind = PoolKind::EstablishedPool;
    return &entry;
}

void FlowTable::return_to_pool(FlowEntry* entry) {
    const uint32_t idx = entry->pool_index;
    const PoolKind kind = entry->pool_kind;
    entry->state = FlowState::Free;
    entry->tracks_slash24 = false;
    entry->wheel_slot = -1;
    entry->wheel_prev = nullptr;
    entry->wheel_next = nullptr;

    if (kind == PoolKind::EmbryonicPool) {
        embryonic_free_.push_back(idx);
    } else {
        established_free_.push_back(idx);
    }
}

void FlowTable::wheel_link(FlowEntry* entry, uint64_t expire_time_us) {
    entry->expire_time_us = expire_time_us;
    const uint64_t expire_tick = expire_time_us / kUsPerSec;
    const std::size_t slot = tick_to_slot(expire_tick);

    entry->wheel_slot = static_cast<int32_t>(slot);
    entry->wheel_prev = nullptr;
    entry->wheel_next = wheel_heads_[slot];
    if (wheel_heads_[slot] != nullptr) {
        wheel_heads_[slot]->wheel_prev = entry;
    }
    wheel_heads_[slot] = entry;
}

void FlowTable::wheel_unlink(FlowEntry* entry) {
    if (entry->wheel_slot < 0) {
        return;
    }
    const std::size_t slot = static_cast<std::size_t>(entry->wheel_slot);
    if (entry->wheel_prev != nullptr) {
        entry->wheel_prev->wheel_next = entry->wheel_next;
    } else {
        wheel_heads_[slot] = entry->wheel_next;
    }
    if (entry->wheel_next != nullptr) {
        entry->wheel_next->wheel_prev = entry->wheel_prev;
    }
    entry->wheel_prev = nullptr;
    entry->wheel_next = nullptr;
    entry->wheel_slot = -1;
}

void FlowTable::wheel_reschedule(FlowEntry* entry, uint64_t new_expire_time_us) {
    const std::size_t new_slot = tick_to_slot(new_expire_time_us / kUsPerSec);
    if (entry->wheel_slot == static_cast<int32_t>(new_slot)) {
        entry->expire_time_us = new_expire_time_us;
        return;
    }
    wheel_unlink(entry);
    wheel_link(entry, new_expire_time_us);
}

void FlowTable::decrement_slash24(FlowEntry* entry) {
    if (!entry->tracks_slash24) {
        return;
    }
    auto it = embryonic_per_slash24_.find(entry->src_slash24);
    if (it != embryonic_per_slash24_.end()) {
        if (it->second <= 1) {
            embryonic_per_slash24_.erase(it);
        } else {
            it->second--;
        }
    }
    entry->tracks_slash24 = false;
}

void FlowTable::unlink_and_release(FlowEntry* entry, ReleaseReason reason) {
    wheel_unlink(entry);
    decrement_slash24(entry);
    flow_map_.erase(entry->canonical_key);

    if (entry->state == FlowState::Embryonic) {
        stats_.active_embryonic--;
        if (reason == ReleaseReason::Timeout) {
            stats_.expired_embryonic++;
        }
    } else if (entry->state == FlowState::Established) {
        stats_.active_established--;
        if (reason == ReleaseReason::Timeout) {
            stats_.expired_established++;
        }
    } else if (entry->state == FlowState::TimeWait) {
        stats_.active_time_wait--;
        if (reason == ReleaseReason::Timeout) {
            stats_.expired_time_wait++;
        }
    }

    if (reason == ReleaseReason::Shutdown) {
        stats_.released_on_shutdown++;
    }

    // Future M3 hook: single unified ndpi_free_flow() release point lives right here.
    return_to_pool(entry);
}

uint64_t FlowTable::advance_clock(uint64_t now_us) {
    if (!clock_initialized_) {
        clock_initialized_ = true;
        current_now_us_ = now_us;
        last_tick_sec_ = now_us / kUsPerSec;
        return 0;
    }

    if (now_us < current_now_us_) {
        stats_.clock_regressions++;
        return 0;
    }

    current_now_us_ = now_us;
    const uint64_t target_tick = now_us / kUsPerSec;
    if (target_tick < last_tick_sec_) {
        return 0;
    }

    const uint64_t delta_ticks = target_tick - last_tick_sec_;
    const std::size_t slots_to_scan =
        delta_ticks >= kWheelSlots ? kWheelSlots : static_cast<std::size_t>(delta_ticks + 1);

    uint64_t expired = 0;
    for (std::size_t step = 0; step < slots_to_scan; ++step) {
        const std::size_t slot = tick_to_slot(last_tick_sec_ + step);
        FlowEntry* cur = wheel_heads_[slot];
        while (cur != nullptr) {
            FlowEntry* next = cur->wheel_next;
            if (cur->expire_time_us <= current_now_us_) {
                unlink_and_release(cur, ReleaseReason::Timeout);
                expired++;
            }
            cur = next;
        }
    }

    last_tick_sec_ = target_tick;
    return expired;
}

FlowEntry* FlowTable::promote_embryonic(FlowEntry* old_entry, uint64_t now_us) {
    FlowEntry* promoted = alloc_from_pool(PoolKind::EstablishedPool);
    if (promoted == nullptr) {
        stats_.dropped_promotion_pool_full++;
        unlink_and_release(old_entry, ReleaseReason::PromotionPoolFull);
        return nullptr;
    }

    const FlowKey key = old_entry->canonical_key;
    promoted->canonical_key = key;
    promoted->state = FlowState::Established;
    promoted->created_us = old_entry->created_us;
    promoted->last_seen_us = now_us;
    promoted->packet_count = old_entry->packet_count;
    promoted->byte_count = old_entry->byte_count;

    // Detach old embryonic entry cleanly and swap map pointer to promoted entry.
    wheel_unlink(old_entry);
    decrement_slash24(old_entry);
    stats_.active_embryonic--;
    return_to_pool(old_entry);

    flow_map_[key] = promoted;
    wheel_link(promoted, now_us + config_.established_timeout_us);
    stats_.active_established++;
    stats_.promoted_to_established++;
    return promoted;
}

FlowEntry* FlowTable::on_packet(const PacketSlot& slot) {
    advance_clock(slot.timestamp_us);
    const uint64_t now_us = current_now_us_;
    const FlowKey canonical = slot.flow.canonical();

    auto it = flow_map_.find(canonical);
    if (it != flow_map_.end()) {
        FlowEntry* entry = it->second;
        entry->last_seen_us = now_us;
        entry->packet_count++;
        entry->byte_count += slot.wirelen;

        if (entry->state == FlowState::TimeWait) {
            // Keep 5-tuple pinned to old flow until TIME_WAIT finishes.
            stats_.packets_in_time_wait++;
            return entry;
        }

        const bool is_tcp = (slot.l4_proto == static_cast<uint8_t>(L4Protocol::TCP));
        const bool is_close = is_tcp && (slot.tcp_flags.fin == 1 || slot.tcp_flags.rst == 1);

        if (entry->state == FlowState::Embryonic) {
            if (is_close) {
                // Unestablished flows never completed handshake: release immediately
                // so SYN+RST pairs cannot bypass /24 caps and pin embryonic slots in TIME_WAIT.
                unlink_and_release(entry, ReleaseReason::EmbryonicClosed);
                return nullptr;
            }
            if (is_tcp && slot.tcp_flags.ack == 1) {
                return promote_embryonic(entry, now_us);
            }
            wheel_reschedule(entry, now_us + config_.embryonic_timeout_us);
            return entry;
        }

        // Established flow
        if (is_close) {
            stats_.active_established--;
            entry->state = FlowState::TimeWait;
            stats_.active_time_wait++;
            stats_.entered_time_wait++;
            wheel_reschedule(entry, now_us + config_.time_wait_us);
            return entry;
        }

        wheel_reschedule(entry, now_us + config_.established_timeout_us);
        return entry;
    }

    // Admission for a brand-new flow.
    const bool is_tcp_syn_only =
        (slot.l4_proto == static_cast<uint8_t>(L4Protocol::TCP)) &&
        slot.tcp_flags.is_syn_only();

    if (is_tcp_syn_only) {
        const uint32_t slash24 = slot.flow.src_ip & 0xFFFFFF00U;
        const auto slash24_it = embryonic_per_slash24_.find(slash24);
        const uint32_t cur_slash24_count =
            (slash24_it == embryonic_per_slash24_.end()) ? 0U : slash24_it->second;
        if (cur_slash24_count >= config_.max_embryonic_per_slash24) {
            stats_.dropped_embryonic_slash24_cap++;
            return nullptr;
        }

        FlowEntry* entry = alloc_from_pool(PoolKind::EmbryonicPool);
        if (entry == nullptr) {
            stats_.dropped_embryonic_pool_full++;
            return nullptr;
        }

        entry->canonical_key = canonical;
        entry->state = FlowState::Embryonic;
        entry->src_slash24 = slash24;
        entry->tracks_slash24 = true;
        entry->created_us = now_us;
        entry->last_seen_us = now_us;
        entry->packet_count = 1;
        entry->byte_count = slot.wirelen;

        if (slash24_it == embryonic_per_slash24_.end()) {
            embryonic_per_slash24_.emplace(slash24, 1U);
        } else {
            slash24_it->second = cur_slash24_count + 1U;
        }
        flow_map_.emplace(canonical, entry);
        wheel_link(entry, now_us + config_.embryonic_timeout_us);
        stats_.active_embryonic++;
        stats_.created_embryonic++;
        return entry;
    }

    // Non-SYN TCP (mid-stream) or UDP/ICMP goes directly to established pool.
    FlowEntry* entry = alloc_from_pool(PoolKind::EstablishedPool);
    if (entry == nullptr) {
        stats_.dropped_established_pool_full++;
        return nullptr;
    }

    entry->canonical_key = canonical;
    entry->state = FlowState::Established;
    entry->created_us = now_us;
    entry->last_seen_us = now_us;
    entry->packet_count = 1;
    entry->byte_count = slot.wirelen;

    flow_map_.emplace(canonical, entry);
    wheel_link(entry, now_us + config_.established_timeout_us);
    stats_.active_established++;
    stats_.created_established++;
    return entry;
}

FlowEntry* FlowTable::find(const FlowKey& key) const {
    const auto it = flow_map_.find(key.canonical());
    return it == flow_map_.end() ? nullptr : it->second;
}

}  // namespace netguard
