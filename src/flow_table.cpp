#include "netguard/flow_table.hpp"

#include <algorithm>
#include <cstring>

namespace netguard {

namespace {

inline constexpr uint64_t kUsPerSec = 1'000'000ULL;

inline std::size_t tick_to_slot(uint64_t tick_sec) noexcept {
    return static_cast<std::size_t>(tick_sec & (FlowTable::kWheelSlots - 1));
}

inline uint32_t extract_slash24_bucket(const FlowKey& flow) noexcept {
    if (flow.addr_family == 6U) {
        // Group IPv6 by /48 prefix top 32 bits for coarse anti-flood bucketing.
        return (static_cast<uint32_t>(flow.src_ip6[0]) << 24) |
               (static_cast<uint32_t>(flow.src_ip6[1]) << 16) |
               (static_cast<uint32_t>(flow.src_ip6[2]) << 8) |
               static_cast<uint32_t>(flow.src_ip6[3]);
    }
    return flow.src_ip & 0xFFFFFF00U;
}

template <std::size_t N>
void copy_host_bounded(const char* src, std::array<char, N>& dst) noexcept {
    if (src == nullptr || src[0] == '\0') {
        return;
    }
    const std::size_t max_copy = N - 1U;
    std::size_t i = 0;
    while (i < max_copy && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

}  // namespace

FlowTable::FlowTable(const FlowTableConfig& config, SipHashKey sip_key, NdpiModule* ndpi_module)
    : config_(config),
      ndpi_module_(ndpi_module),
      embryonic_pool_(config.max_embryonic_flows),
      established_pool_(config.max_established_flows),
      udp_pool_(config.max_udp_flows),
      tunnel_pool_(config.max_tunnel_flows),
      flow_map_(0, SymmetricFlowHash{sip_key}) {
    auto init_pool = [](std::vector<FlowEntry>& pool,
                        std::vector<uint32_t>& free_stack,
                        PoolKind kind) {
        free_stack.reserve(pool.size());
        for (std::size_t i = pool.size(); i > 0; --i) {
            const uint32_t idx = static_cast<uint32_t>(i - 1);
            pool[idx].pool_index = idx;
            pool[idx].pool_kind = kind;
            free_stack.push_back(idx);
        }
    };

    init_pool(embryonic_pool_, embryonic_free_, PoolKind::EmbryonicPool);
    init_pool(established_pool_, established_free_, PoolKind::EstablishedPool);
    init_pool(udp_pool_, udp_free_, PoolKind::UdpPool);
    init_pool(tunnel_pool_, tunnel_free_, PoolKind::TunnelPool);

    flow_map_.reserve(config_.max_embryonic_flows +
                      config_.max_established_flows +
                      config_.max_udp_flows +
                      config_.max_tunnel_flows);
    embryonic_per_slash24_.reserve(config_.max_embryonic_flows);
    udp_per_slash24_.reserve(config_.max_udp_flows);
}

FlowTable::~FlowTable() {
    release_all_on_shutdown();
}

void FlowTable::release_all_on_shutdown() {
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
    auto alloc_impl = [](std::vector<FlowEntry>& pool,
                         std::vector<uint32_t>& free_stack,
                         PoolKind pool_kind) -> FlowEntry* {
        if (free_stack.empty()) {
            return nullptr;
        }
        const uint32_t idx = free_stack.back();
        free_stack.pop_back();
        FlowEntry& entry = pool[idx];
        entry = FlowEntry{};
        entry.pool_index = idx;
        entry.pool_kind = pool_kind;
        return &entry;
    };

    switch (kind) {
        case PoolKind::EmbryonicPool:
            return alloc_impl(embryonic_pool_, embryonic_free_, PoolKind::EmbryonicPool);
        case PoolKind::EstablishedPool:
            return alloc_impl(established_pool_, established_free_, PoolKind::EstablishedPool);
        case PoolKind::UdpPool:
            return alloc_impl(udp_pool_, udp_free_, PoolKind::UdpPool);
        case PoolKind::TunnelPool:
            return alloc_impl(tunnel_pool_, tunnel_free_, PoolKind::TunnelPool);
    }
    return nullptr;
}

void FlowTable::return_to_pool(FlowEntry* entry) {
    const uint32_t idx = entry->pool_index;
    const PoolKind kind = entry->pool_kind;
    entry->state = FlowState::Free;
    entry->tracks_embryonic_slash24 = false;
    entry->tracks_udp_slash24 = false;
    entry->ndpi_flow = nullptr;
    entry->wheel_slot = -1;
    entry->wheel_prev = nullptr;
    entry->wheel_next = nullptr;

    switch (kind) {
        case PoolKind::EmbryonicPool:
            embryonic_free_.push_back(idx);
            break;
        case PoolKind::EstablishedPool:
            established_free_.push_back(idx);
            break;
        case PoolKind::UdpPool:
            udp_free_.push_back(idx);
            break;
        case PoolKind::TunnelPool:
            tunnel_free_.push_back(idx);
            break;
    }
}

void FlowTable::wheel_link(FlowEntry* entry, uint64_t expire_time_us) {
    entry->expire_time_us = expire_time_us;
    const std::size_t slot = tick_to_slot(expire_time_us / kUsPerSec);
    entry->wheel_slot = static_cast<int32_t>(slot);

    // Keep each wheel bucket sorted ascending by expire_time_us.
    // Scanning backward from tail is O(1) for monotonic arrivals of the same timeout class.
    FlowEntry* pos = wheel_tails_[slot];
    while (pos != nullptr && pos->expire_time_us > expire_time_us) {
        pos = pos->wheel_prev;
    }

    if (pos == nullptr) {
        entry->wheel_prev = nullptr;
        entry->wheel_next = wheel_heads_[slot];
        if (wheel_heads_[slot] != nullptr) {
            wheel_heads_[slot]->wheel_prev = entry;
        } else {
            wheel_tails_[slot] = entry;
        }
        wheel_heads_[slot] = entry;
    } else {
        entry->wheel_prev = pos;
        entry->wheel_next = pos->wheel_next;
        if (pos->wheel_next != nullptr) {
            pos->wheel_next->wheel_prev = entry;
        } else {
            wheel_tails_[slot] = entry;
        }
        pos->wheel_next = entry;
    }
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
    } else {
        wheel_tails_[slot] = entry->wheel_prev;
    }
    entry->wheel_prev = nullptr;
    entry->wheel_next = nullptr;
    entry->wheel_slot = -1;
}

void FlowTable::wheel_reschedule(FlowEntry* entry, uint64_t new_expire_time_us) {
    // Always unlink & re-link in sorted position so ascending bucket order never breaks.
    wheel_unlink(entry);
    wheel_link(entry, new_expire_time_us);
}

void FlowTable::decrement_slash24_counters(FlowEntry* entry) {
    if (entry->tracks_embryonic_slash24) {
        auto it = embryonic_per_slash24_.find(entry->src_slash24);
        if (it != embryonic_per_slash24_.end()) {
            if (it->second <= 1U) {
                embryonic_per_slash24_.erase(it);
            } else {
                it->second--;
            }
        }
        entry->tracks_embryonic_slash24 = false;
    }

    if (entry->tracks_udp_slash24) {
        auto it = udp_per_slash24_.find(entry->src_slash24);
        if (it != udp_per_slash24_.end()) {
            if (it->second <= 1U) {
                udp_per_slash24_.erase(it);
            } else {
                it->second--;
            }
        }
        entry->tracks_udp_slash24 = false;
    }
}

void FlowTable::unlink_and_release(FlowEntry* entry, ReleaseReason reason) {
    wheel_unlink(entry);
    decrement_slash24_counters(entry);
    flow_map_.erase(entry->canonical_key);

    switch (entry->state) {
        case FlowState::Embryonic:
            stats_.active_embryonic--;
            if (reason == ReleaseReason::Timeout) {
                stats_.expired_embryonic++;
            }
            break;
        case FlowState::Established:
            stats_.active_established--;
            if (reason == ReleaseReason::Timeout) {
                stats_.expired_established++;
            }
            break;
        case FlowState::TimeWait:
            stats_.active_time_wait--;
            if (reason == ReleaseReason::Timeout) {
                stats_.expired_time_wait++;
            }
            break;
        case FlowState::UdpActive:
            stats_.active_udp--;
            if (reason == ReleaseReason::Timeout) {
                stats_.expired_udp++;
            }
            break;
        case FlowState::TunnelActive:
            stats_.active_tunnel--;
            if (reason == ReleaseReason::Timeout) {
                stats_.expired_tunnel++;
            }
            break;
        case FlowState::Free:
            break;
    }

    if (reason == ReleaseReason::Shutdown) {
        stats_.released_on_shutdown++;
    }

    // M3 single unified nDPI release point (Grok W1 §1.4 & Muse 3.6):
    // Timeout, EmbryonicClosed, and Shutdown all converge here — zero leak, zero double-free.
    if (entry->ndpi_flow != nullptr) {
        NdpiModule::free_flow(entry->ndpi_flow);
        entry->ndpi_flow = nullptr;
        stats_.ndpi_flows_freed++;
        if (stats_.ndpi_flows_active > 0) {
            stats_.ndpi_flows_active--;
        }
    }

    return_to_pool(entry);
}

bool FlowTable::is_reverse_direction(const PacketSlot& slot, const FlowEntry* entry) noexcept {
    if (slot.flow.addr_family == 6U) {
        return std::memcmp(slot.flow.src_ip6.data(), entry->initiator_ip6.data(), 16) != 0 ||
               slot.flow.src_port != entry->initiator_port;
    }
    return slot.flow.src_ip != entry->initiator_ip ||
           slot.flow.src_port != entry->initiator_port;
}

void FlowTable::inspect_ndpi(FlowEntry* entry, const PacketSlot& slot) {
    if (ndpi_module_ == nullptr || entry == nullptr) {
        return;
    }
    if (entry->state != FlowState::Established && entry->state != FlowState::UdpActive) {
        return;
    }
    if (entry->ndpi_classified) {
        stats_.ndpi_fastpath_skips++;
        return;
    }
    if (slot.payload_len == 0U) {
        // Pure control / zero-payload ACKs do not allocate nDPI state or consume the 16-packet budget.
        return;
    }
    if (slot.l3_offset >= slot.copy_len) {
        return;
    }

    // Grok W1 §1.4: pass exact L3 pointer and remaining L3 length (never Ethernet caplen).
    const uint16_t avail_l3 = static_cast<uint16_t>(slot.copy_len - slot.l3_offset);
    const uint16_t l3_len =
        (slot.l3_total_len > 0U && slot.l3_total_len < avail_l3) ? slot.l3_total_len : avail_l3;
    const uint16_t min_l3 = (slot.is_ipv6 == 1U) ? 40U : 20U;
    if (l3_len < min_l3) {
        return;
    }

    if (entry->ndpi_flow == nullptr) {
        entry->ndpi_flow = NdpiModule::alloc_flow();
        if (entry->ndpi_flow == nullptr) {
            stats_.ndpi_alloc_failures++;
            entry->ndpi_classified = true;
            return;
        }
        stats_.ndpi_flows_allocated++;
        stats_.ndpi_flows_active++;
    }

    entry->ndpi_packets_fed++;
    stats_.ndpi_packets_inspected++;

    const bool reached_limit = (entry->ndpi_packets_fed >= config_.ndpi_max_packets_per_flow);
    const NdpiInspectResult res = ndpi_module_->inspect_packet(
        entry->ndpi_flow,
        slot.bytes.data() + slot.l3_offset,
        l3_len,
        slot.timestamp_us / 1000ULL,
        reached_limit);

    if (res.detected) {
        entry->ndpi_master_proto = res.master_proto;
        entry->ndpi_app_proto = res.app_proto;
        if (!entry->ndpi_proto_counted) {
            entry->ndpi_proto_counted = true;
            if (res.is_tls_or_quic) {
                stats_.ndpi_tls_flows++;
            } else if (res.is_dns) {
                stats_.ndpi_dns_flows++;
            } else if (res.is_http) {
                stats_.ndpi_http_flows++;
            }
        }
    }

    if (res.host_server_name[0] != '\0') {
        if (res.is_tls_or_quic && entry->sni[0] == '\0') {
            copy_host_bounded(res.host_server_name.data(), entry->sni);
            stats_.ndpi_sni_extracted++;
        } else if (res.is_dns && entry->dns_query[0] == '\0') {
            copy_host_bounded(res.host_server_name.data(), entry->dns_query);
        } else if (res.is_http && entry->http_host[0] == '\0') {
            copy_host_bounded(res.host_server_name.data(), entry->http_host);
        }
    }

    // Fast-path cutoff: stop feeding nDPI once extra dissection is finished, nDPI gave up,
    // or the <=16-packet budget is reached.
    if ((res.detected && !res.extra_dissection_possible) ||
        res.failed_with_unknown ||
        reached_limit) {
        entry->ndpi_classified = true;
        stats_.ndpi_flows_classified++;
    }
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
    const uint64_t delta_ticks = target_tick - last_tick_sec_;
    const std::size_t slots_to_scan =
        delta_ticks >= kWheelSlots ? kWheelSlots : static_cast<std::size_t>(delta_ticks + 1);

    uint64_t expired = 0;
    for (std::size_t step = 0; step < slots_to_scan; ++step) {
        const std::size_t slot = tick_to_slot(last_tick_sec_ + step);
        FlowEntry* cur = wheel_heads_[slot];
        while (cur != nullptr) {
            stats_.wheel_nodes_scanned++;
            if (cur->expire_time_us > current_now_us_) {
                // Strictly ascending order guarantees all remaining nodes in this slot are unexpired.
                break;
            }
            FlowEntry* next = cur->wheel_next;
            unlink_and_release(cur, ReleaseReason::Timeout);
            expired++;
            cur = next;
        }
    }

    last_tick_sec_ = target_tick;
    return expired;
}

FlowEntry* FlowTable::promote_embryonic(FlowEntry* old_entry, uint64_t now_us) {
    FlowEntry* promoted = alloc_from_pool(PoolKind::EstablishedPool);
    if (promoted == nullptr) {
        // Fix A2 #2: never delete a valid embryonic flow when established_pool_ is full.
        // Keep the flow in Embryonic state and refresh its embryonic timeout.
        stats_.dropped_promotion_pool_full++;
        wheel_reschedule(old_entry, now_us + config_.embryonic_timeout_us);
        return old_entry;
    }

    const FlowKey key = old_entry->canonical_key;
    promoted->canonical_key = key;
    promoted->state = FlowState::Established;
    promoted->initiator_ip = old_entry->initiator_ip;
    promoted->initiator_port = old_entry->initiator_port;
    promoted->initiator_ip6 = old_entry->initiator_ip6;
    promoted->created_us = old_entry->created_us;
    promoted->last_seen_us = now_us;
    promoted->packet_count = old_entry->packet_count;
    promoted->byte_count = old_entry->byte_count;

    // Transfer any nDPI state defensively (always nullptr for Embryonic due to lazy alloc).
    promoted->ndpi_flow = old_entry->ndpi_flow;
    old_entry->ndpi_flow = nullptr;

    // Detach old embryonic entry cleanly and swap map pointer to promoted entry.
    wheel_unlink(old_entry);
    decrement_slash24_counters(old_entry);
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

    // Fix A2 #1: unreassembled fragments must never enter the flow table or consume quota.
    if (slot.is_fragment == 1U || slot.is_ipv4_fragment == 1U) {
        stats_.dropped_unreassembled_fragment++;
        return nullptr;
    }

    const FlowKey canonical = slot.flow.canonical();

    // Grok W1 §1.2 & T11/T12: ICMP error messages ONLY lookup inner 5-tuple; never create flows.
    if (slot.is_icmp_error == 1U) {
        auto it = flow_map_.find(canonical);
        if (it != flow_map_.end()) {
            stats_.icmp_inner_hit++;
            return it->second;
        }
        stats_.icmp_inner_miss++;
        return nullptr;
    }

    // Fix A2 #1: non-error ICMP packets do not create business flows in established_pool_.
    if (slot.l4_proto == static_cast<uint8_t>(L4Protocol::ICMP)) {
        stats_.dropped_icmp_non_error++;
        return nullptr;
    }

    auto it = flow_map_.find(canonical);
    if (it != flow_map_.end()) {
        FlowEntry* entry = it->second;
        entry->last_seen_us = now_us;
        entry->packet_count++;
        entry->byte_count += slot.wirelen;

        if (entry->state == FlowState::TimeWait) {
            stats_.packets_in_time_wait++;
            return entry;
        }

        if (entry->state == FlowState::UdpActive) {
            wheel_reschedule(entry, now_us + config_.udp_timeout_us);
            inspect_ndpi(entry, slot);
            return entry;
        }

        if (entry->state == FlowState::TunnelActive) {
            stats_.unknown_tunnel_packets++;
            wheel_reschedule(entry, now_us + config_.tunnel_timeout_us);
            return entry;
        }

        const bool is_tcp = (slot.l4_proto == static_cast<uint8_t>(L4Protocol::TCP));
        const bool is_close = is_tcp && (slot.tcp_flags.fin == 1U || slot.tcp_flags.rst == 1U);

        if (entry->state == FlowState::Embryonic) {
            if (is_close) {
                unlink_and_release(entry, ReleaseReason::EmbryonicClosed);
                return nullptr;
            }
            // Fix A2 #1: require reverse SYN-ACK to promote Embryonic -> Established.
            // A forward bare ACK cannot escape the 2s embryonic timeout.
            const bool is_reverse_syn_ack =
                is_tcp &&
                slot.tcp_flags.syn == 1U &&
                slot.tcp_flags.ack == 1U &&
                is_reverse_direction(slot, entry);
            if (is_reverse_syn_ack) {
                FlowEntry* promoted = promote_embryonic(entry, now_us);
                if (promoted != nullptr && promoted->state == FlowState::Established) {
                    inspect_ndpi(promoted, slot);
                }
                return promoted;
            }
            return entry;
        }

        // Established TCP flow
        if (is_close) {
            stats_.active_established--;
            entry->state = FlowState::TimeWait;
            stats_.active_time_wait++;
            stats_.entered_time_wait++;
            wheel_reschedule(entry, now_us + config_.time_wait_us);
            return entry;
        }

        wheel_reschedule(entry, now_us + config_.established_timeout_us);
        inspect_ndpi(entry, slot);
        return entry;
    }

    // Admission for a brand-new flow.
    if (slot.l4_proto == static_cast<uint8_t>(L4Protocol::TCP)) {
        if (slot.tcp_flags.is_syn_only()) {
            const uint32_t slash24 = extract_slash24_bucket(slot.flow);
            const auto slash24_it = embryonic_per_slash24_.find(slash24);
            const uint32_t cur_count =
                (slash24_it == embryonic_per_slash24_.end()) ? 0U : slash24_it->second;
            if (cur_count >= config_.max_embryonic_per_slash24) {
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
            entry->initiator_ip = slot.flow.src_ip;
            entry->initiator_port = slot.flow.src_port;
            entry->initiator_ip6 = slot.flow.src_ip6;
            entry->src_slash24 = slash24;
            entry->tracks_embryonic_slash24 = true;
            entry->created_us = now_us;
            entry->last_seen_us = now_us;
            entry->packet_count = 1;
            entry->byte_count = slot.wirelen;

            if (slash24_it == embryonic_per_slash24_.end()) {
                embryonic_per_slash24_.emplace(slash24, 1U);
            } else {
                slash24_it->second = cur_count + 1U;
            }
            flow_map_.emplace(canonical, entry);
            wheel_link(entry, now_us + config_.embryonic_timeout_us);
            stats_.active_embryonic++;
            stats_.created_embryonic++;
            return entry;
        }

        if (!config_.allow_midstream_tcp) {
            stats_.dropped_midstream_tcp++;
            return nullptr;
        }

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
        inspect_ndpi(entry, slot);
        return entry;
    }

    // Fix A2 #1: UDP uses dedicated udp_pool_ + per-/24 cap, isolated from TCP established_pool_.
    if (slot.l4_proto == static_cast<uint8_t>(L4Protocol::UDP)) {
        const uint32_t slash24 = extract_slash24_bucket(slot.flow);
        const auto slash24_it = udp_per_slash24_.find(slash24);
        const uint32_t cur_count =
            (slash24_it == udp_per_slash24_.end()) ? 0U : slash24_it->second;
        if (cur_count >= config_.max_udp_per_slash24) {
            stats_.dropped_udp_slash24_cap++;
            return nullptr;
        }

        FlowEntry* entry = alloc_from_pool(PoolKind::UdpPool);
        if (entry == nullptr) {
            stats_.dropped_udp_pool_full++;
            return nullptr;
        }

        entry->canonical_key = canonical;
        entry->state = FlowState::UdpActive;
        entry->initiator_ip = slot.flow.src_ip;
        entry->initiator_port = slot.flow.src_port;
        entry->initiator_ip6 = slot.flow.src_ip6;
        entry->src_slash24 = slash24;
        entry->tracks_udp_slash24 = true;
        entry->created_us = now_us;
        entry->last_seen_us = now_us;
        entry->packet_count = 1;
        entry->byte_count = slot.wirelen;

        if (slash24_it == udp_per_slash24_.end()) {
            udp_per_slash24_.emplace(slash24, 1U);
        } else {
            slash24_it->second = cur_count + 1U;
        }
        flow_map_.emplace(canonical, entry);
        wheel_link(entry, now_us + config_.udp_timeout_us);
        stats_.active_udp++;
        stats_.created_udp++;
        inspect_ndpi(entry, slot);
        return entry;
    }

    // Unknown L3 tunnel protocol kept as an outer L3 flow in its own small pool.
    if (slot.is_unknown_tunnel == 1U) {
        stats_.unknown_tunnel_packets++;
        FlowEntry* entry = alloc_from_pool(PoolKind::TunnelPool);
        if (entry == nullptr) {
            stats_.dropped_tunnel_pool_full++;
            return nullptr;
        }
        entry->canonical_key = canonical;
        entry->state = FlowState::TunnelActive;
        entry->created_us = now_us;
        entry->last_seen_us = now_us;
        entry->packet_count = 1;
        entry->byte_count = slot.wirelen;

        flow_map_.emplace(canonical, entry);
        wheel_link(entry, now_us + config_.tunnel_timeout_us);
        stats_.active_tunnel++;
        stats_.created_tunnel++;
        return entry;
    }

    return nullptr;
}

FlowEntry* FlowTable::find(const FlowKey& key) const {
    const auto it = flow_map_.find(key.canonical());
    return it == flow_map_.end() ? nullptr : it->second;
}

}  // namespace netguard
