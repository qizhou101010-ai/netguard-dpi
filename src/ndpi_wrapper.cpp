#include "netguard/ndpi_wrapper.hpp"

#include <algorithm>
#include <cstring>
#include <mutex>
#include <stdexcept>

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#pragma GCC diagnostic ignored "-Wshadow"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#endif
extern "C" {
#include <ndpi_api.h>
}
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

namespace netguard {

namespace {

// Serializes cold-path ndpi_init/finalize/exit across threads so one-time global state
// inside nDPI / gcrypt-light never races under ThreadSanitizer.
std::mutex& ndpi_lifecycle_mutex() {
    static std::mutex mu;
    return mu;
}

void copy_cstr_bounded(const char* src, std::array<char, kMaxNdpiHostLen>& dst) noexcept {
    dst.fill('\0');
    if (src == nullptr || src[0] == '\0') {
        return;
    }
    const std::size_t max_copy = dst.size() - 1U;
    std::size_t n = 0;
    while (n < max_copy && src[n] != '\0') {
        dst[n] = src[n];
        ++n;
    }
    dst[n] = '\0';
}

}  // namespace

NdpiModule::NdpiModule() {
    std::lock_guard<std::mutex> lock(ndpi_lifecycle_mutex());
    mod_ = ndpi_init_detection_module(nullptr);
    if (mod_ == nullptr) {
        throw std::runtime_error("ndpi_init_detection_module() returned nullptr");
    }

    NDPI_PROTOCOL_BITMASK all_protos;
    NDPI_BITMASK_SET_ALL(all_protos);
    ndpi_set_protocol_detection_bitmask2(mod_, &all_protos);

    if (ndpi_finalize_initialization(mod_) != 0) {
        ndpi_exit_detection_module(mod_);
        mod_ = nullptr;
        throw std::runtime_error("ndpi_finalize_initialization() failed");
    }
    finalized_ = true;
}

NdpiModule::~NdpiModule() {
    if (mod_ != nullptr) {
        std::lock_guard<std::mutex> lock(ndpi_lifecycle_mutex());
        ndpi_exit_detection_module(mod_);
        mod_ = nullptr;
        finalized_ = false;
    }
}

std::size_t NdpiModule::flow_struct_size() noexcept {
    return static_cast<std::size_t>(ndpi_detection_get_sizeof_ndpi_flow_struct());
}

ndpi_flow_struct* NdpiModule::alloc_flow() noexcept {
    const std::size_t sz = flow_struct_size();
    void* mem = ndpi_flow_malloc(sz);
    if (mem == nullptr) {
        return nullptr;
    }
    std::memset(mem, 0, sz);
    return static_cast<ndpi_flow_struct*>(mem);
}

void NdpiModule::free_flow(ndpi_flow_struct* flow) noexcept {
    if (flow != nullptr) {
        ndpi_free_flow(flow);
    }
}

NdpiInspectResult NdpiModule::inspect_packet(ndpi_flow_struct* flow,
                                             const uint8_t* l3_data,
                                             uint16_t l3_len,
                                             uint64_t timestamp_ms,
                                             bool giveup_if_unknown,
                                             uint8_t in_pkt_dir,
                                             bool seen_flow_beginning) noexcept {
    NdpiInspectResult out{};
    if (mod_ == nullptr || !finalized_ || flow == nullptr || l3_data == nullptr || l3_len < 20U) {
        return out;
    }

    // Fix Grok A3 #2: pass explicit C2S/S2C packet direction via ndpi_flow_input_info.
    struct ndpi_flow_input_info input_info{};
    input_info.in_pkt_dir = in_pkt_dir;
    input_info.seen_flow_beginning = seen_flow_beginning ? 1U : 0U;

    ndpi_protocol proto = ndpi_detection_process_packet(
        mod_,
        flow,
        reinterpret_cast<const unsigned char*>(l3_data),
        static_cast<unsigned short>(l3_len),
        static_cast<u_int64_t>(timestamp_ms),
        &input_info);

    uint16_t master = proto.proto.master_protocol;
    uint16_t app = proto.proto.app_protocol;
    bool detected = (master != NDPI_PROTOCOL_UNKNOWN || app != NDPI_PROTOCOL_UNKNOWN);

    if (!detected && giveup_if_unknown) {
        u_int8_t guessed = 0;
        ndpi_protocol guessed_proto = ndpi_detection_giveup(mod_, flow, &guessed);
        master = guessed_proto.proto.master_protocol;
        app = guessed_proto.proto.app_protocol;
        detected = (master != NDPI_PROTOCOL_UNKNOWN || app != NDPI_PROTOCOL_UNKNOWN);
        out.gave_up = true;
    }

    out.master_proto = master;
    out.app_proto = app;
    out.detected = detected;
    out.extra_dissection_possible =
        (ndpi_extra_dissection_possible(mod_, flow) != 0U);
    out.failed_with_unknown = (flow->fail_with_unknown != 0U);
    out.is_tls_or_quic = is_tls_or_quic_proto(master, app);
    out.is_dns = is_dns_proto(master, app);
    out.is_http = is_http_proto(master, app);

    if (flow->host_server_name[0] != '\0') {
        copy_cstr_bounded(flow->host_server_name, out.host_server_name);
    }

    return out;
}

const char* NdpiModule::protocol_name(uint16_t proto_id) const noexcept {
    if (mod_ == nullptr) {
        return "Unknown";
    }
    const char* name = ndpi_get_proto_name(mod_, proto_id);
    return name != nullptr ? name : "Unknown";
}

uint16_t NdpiModule::proto_id_unknown() noexcept { return NDPI_PROTOCOL_UNKNOWN; }
uint16_t NdpiModule::proto_id_tls() noexcept { return NDPI_PROTOCOL_TLS; }
uint16_t NdpiModule::proto_id_quic() noexcept { return NDPI_PROTOCOL_QUIC; }
uint16_t NdpiModule::proto_id_dns() noexcept { return NDPI_PROTOCOL_DNS; }
uint16_t NdpiModule::proto_id_http() noexcept { return NDPI_PROTOCOL_HTTP; }

bool NdpiModule::is_tls_or_quic_proto(uint16_t master, uint16_t app) noexcept {
    return master == NDPI_PROTOCOL_TLS || app == NDPI_PROTOCOL_TLS ||
           master == NDPI_PROTOCOL_QUIC || app == NDPI_PROTOCOL_QUIC;
}

bool NdpiModule::is_dns_proto(uint16_t master, uint16_t app) noexcept {
    return master == NDPI_PROTOCOL_DNS || app == NDPI_PROTOCOL_DNS;
}

bool NdpiModule::is_http_proto(uint16_t master, uint16_t app) noexcept {
    return master == NDPI_PROTOCOL_HTTP || app == NDPI_PROTOCOL_HTTP;
}

}  // namespace netguard
