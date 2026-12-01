#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

struct ndpi_detection_module_struct;
struct ndpi_flow_struct;

namespace netguard {

inline constexpr std::size_t kMaxNdpiHostLen = 128;

struct NdpiInspectResult {
    uint16_t master_proto = 0;
    uint16_t app_proto = 0;
    bool detected = false;
    bool extra_dissection_possible = false;
    bool is_tls_or_quic = false;
    bool is_dns = false;
    bool is_http = false;
    bool gave_up = false;
    bool failed_with_unknown = false;
    std::array<char, kMaxNdpiHostLen> host_server_name{};
};

// Per-worker RAII wrapper around a pinned nDPI 4.14 detection module.
// Strictly owned by a single worker after construction (zero shared hot-path access).
// Global cold-path init/exit is mutex-serialized so multi-worker startup/teardown
// remains 100% ThreadSanitizer clean (e.g., libgcrypt one-time init inside nDPI).
class NdpiModule {
public:
    NdpiModule();
    ~NdpiModule();

    NdpiModule(const NdpiModule&) = delete;
    NdpiModule& operator=(const NdpiModule&) = delete;

    // Runtime size reported by libndpi (never use sizeof(struct ndpi_flow_struct) directly).
    [[nodiscard]] static std::size_t flow_struct_size() noexcept;

    // Allocates and zero-initializes a flow context using libndpi's allocator.
    [[nodiscard]] static ndpi_flow_struct* alloc_flow() noexcept;

    // Single unified destructor calling ndpi_free_flow() (internal data + struct itself).
    static void free_flow(ndpi_flow_struct* flow) noexcept;

    [[nodiscard]] bool is_finalized() const noexcept { return finalized_; }

    // Feeds a single L3 datagram slice (l3_data pointing at IPv4/IPv6 header, l3_len <= remaining copy_len,
    // timestamp in milliseconds, packet direction 0=client->server / 1=server->client) into nDPI.
    // Never retains pointers into l3_data after return.
    [[nodiscard]] NdpiInspectResult inspect_packet(ndpi_flow_struct* flow,
                                                   const uint8_t* l3_data,
                                                   uint16_t l3_len,
                                                   uint64_t timestamp_ms,
                                                   bool giveup_if_unknown,
                                                   uint8_t in_pkt_dir = 0,
                                                   bool seen_flow_beginning = false) noexcept;

    // Returns module-owned static protocol name (caller must NEVER free).
    [[nodiscard]] const char* protocol_name(uint16_t proto_id) const noexcept;

    [[nodiscard]] static uint16_t proto_id_unknown() noexcept;
    [[nodiscard]] static uint16_t proto_id_tls() noexcept;
    [[nodiscard]] static uint16_t proto_id_quic() noexcept;
    [[nodiscard]] static uint16_t proto_id_dns() noexcept;
    [[nodiscard]] static uint16_t proto_id_http() noexcept;

    [[nodiscard]] static bool is_tls_or_quic_proto(uint16_t master, uint16_t app) noexcept;
    [[nodiscard]] static bool is_dns_proto(uint16_t master, uint16_t app) noexcept;
    [[nodiscard]] static bool is_http_proto(uint16_t master, uint16_t app) noexcept;

private:
    ndpi_detection_module_struct* mod_ = nullptr;
    bool finalized_ = false;
};

}  // namespace netguard
