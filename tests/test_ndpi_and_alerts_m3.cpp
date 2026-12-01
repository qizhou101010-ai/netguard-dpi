#include <arpa/inet.h>

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include <EthLayer.h>
#include <IPv4Layer.h>
#include <MacAddress.h>
#include <Packet.h>
#include <PayloadLayer.h>
#include <PcapFileDevice.h>
#include <TcpLayer.h>
#include <UdpLayer.h>

#include "netguard/alert.hpp"
#include "netguard/anomaly_detector.hpp"
#include "netguard/engine.hpp"
#include "netguard/flow_table.hpp"
#include "netguard/ndpi_wrapper.hpp"
#include "netguard/packet_parser.hpp"

namespace netguard {
namespace {

void append_be16(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFU));
    buf.push_back(static_cast<uint8_t>(v & 0xFFU));
}

void append_be24(std::vector<uint8_t>& buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFFU));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFU));
    buf.push_back(static_cast<uint8_t>(v & 0xFFU));
}

// Builds a genuine RFC 5246 TLS 1.2 ClientHello record carrying an SNI extension.
std::vector<uint8_t> build_tls_client_hello(const std::string& sni) {
    // SNI extension body
    std::vector<uint8_t> ext;
    append_be16(ext, 0x0000);  // extension_type = server_name
    append_be16(ext, static_cast<uint16_t>(sni.size() + 5));
    append_be16(ext, static_cast<uint16_t>(sni.size() + 3));
    ext.push_back(0x00);       // name_type = host_name
    append_be16(ext, static_cast<uint16_t>(sni.size()));
    ext.insert(ext.end(), sni.begin(), sni.end());

    // ClientHello body
    std::vector<uint8_t> ch_body;
    append_be16(ch_body, 0x0303);  // TLS 1.2
    for (uint8_t i = 0; i < 32; ++i) {
        ch_body.push_back(static_cast<uint8_t>(0xA0U + i));
    }
    ch_body.push_back(0x00);       // Session ID length = 0
    append_be16(ch_body, 4);       // Cipher suites length = 4 bytes (2 suites)
    append_be16(ch_body, 0x1301);  // TLS_AES_128_GCM_SHA256
    append_be16(ch_body, 0xC02F);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    ch_body.push_back(0x01);       // Compression methods length = 1
    ch_body.push_back(0x00);       // Null compression
    append_be16(ch_body, static_cast<uint16_t>(ext.size()));
    ch_body.insert(ch_body.end(), ext.begin(), ext.end());

    // Handshake wrapper
    std::vector<uint8_t> hs;
    hs.push_back(0x01);  // ClientHello
    append_be24(hs, static_cast<uint32_t>(ch_body.size()));
    hs.insert(hs.end(), ch_body.begin(), ch_body.end());

    // TLS Record header
    std::vector<uint8_t> rec;
    rec.push_back(0x16);           // ContentType = Handshake
    append_be16(rec, 0x0301);      // Record version TLS 1.0
    append_be16(rec, static_cast<uint16_t>(hs.size()));
    rec.insert(rec.end(), hs.begin(), hs.end());
    return rec;
}

// Builds a standard RFC 1035 DNS A-record query payload.
std::vector<uint8_t> build_dns_query_payload(const std::string& domain, uint16_t txid = 0x4242) {
    std::vector<uint8_t> dns;
    append_be16(dns, txid);
    append_be16(dns, 0x0100);  // Standard query, RD=1, QR=0
    append_be16(dns, 1);       // QDCOUNT = 1
    append_be16(dns, 0);       // ANCOUNT = 0
    append_be16(dns, 0);       // NSCOUNT = 0
    append_be16(dns, 0);       // ARCOUNT = 0

    std::size_t start = 0;
    while (start < domain.size()) {
        std::size_t dot = domain.find('.', start);
        if (dot == std::string::npos) {
            dot = domain.size();
        }
        const std::size_t len = dot - start;
        dns.push_back(static_cast<uint8_t>(len));
        for (std::size_t i = start; i < dot; ++i) {
            dns.push_back(static_cast<uint8_t>(domain[i]));
        }
        start = dot + 1;
    }
    dns.push_back(0x00);      // Root label
    append_be16(dns, 0x0001); // QTYPE = A
    append_be16(dns, 0x0001); // QCLASS = IN
    return dns;
}

pcpp::Packet build_tcp_packet(const std::string& src_ip,
                              const std::string& dst_ip,
                              uint16_t src_port,
                              uint16_t dst_port,
                              uint32_t seq,
                              uint32_t ack_num,
                              bool syn,
                              bool ack,
                              bool fin,
                              bool psh,
                              const std::vector<uint8_t>& payload,
                              uint64_t ts_us) {
    pcpp::Packet pkt(128 + payload.size());
    pkt.addLayer(new pcpp::EthLayer(pcpp::MacAddress("00:11:22:33:44:55"),
                                    pcpp::MacAddress("66:77:88:99:aa:bb")),
                 true);
    auto* ip = new pcpp::IPv4Layer(pcpp::IPv4Address(src_ip), pcpp::IPv4Address(dst_ip));
    ip->getIPv4Header()->timeToLive = 64;
    pkt.addLayer(ip, true);

    auto* tcp = new pcpp::TcpLayer(src_port, dst_port);
    tcp->getTcpHeader()->sequenceNumber = htonl(seq);
    tcp->getTcpHeader()->ackNumber = htonl(ack_num);
    tcp->getTcpHeader()->synFlag = syn ? 1 : 0;
    tcp->getTcpHeader()->ackFlag = ack ? 1 : 0;
    tcp->getTcpHeader()->finFlag = fin ? 1 : 0;
    tcp->getTcpHeader()->pshFlag = psh ? 1 : 0;
    tcp->getTcpHeader()->windowSize = htons(65535);
    pkt.addLayer(tcp, true);

    if (!payload.empty()) {
        pkt.addLayer(new pcpp::PayloadLayer(payload.data(), payload.size()), true);
    }
    pkt.computeCalculateFields();

    timespec ts{};
    ts.tv_sec = static_cast<time_t>(ts_us / 1'000'000ULL);
    ts.tv_nsec = static_cast<long>((ts_us % 1'000'000ULL) * 1000ULL);
    pkt.getRawPacket()->setPacketTimeStamp(ts);
    return pkt;
}

pcpp::Packet build_udp_packet(const std::string& src_ip,
                              const std::string& dst_ip,
                              uint16_t src_port,
                              uint16_t dst_port,
                              const std::vector<uint8_t>& payload,
                              uint64_t ts_us) {
    pcpp::Packet pkt(128 + payload.size());
    pkt.addLayer(new pcpp::EthLayer(pcpp::MacAddress("00:11:22:33:44:55"),
                                    pcpp::MacAddress("66:77:88:99:aa:bb")),
                 true);
    auto* ip = new pcpp::IPv4Layer(pcpp::IPv4Address(src_ip), pcpp::IPv4Address(dst_ip));
    ip->getIPv4Header()->timeToLive = 64;
    pkt.addLayer(ip, true);
    pkt.addLayer(new pcpp::UdpLayer(src_port, dst_port), true);
    if (!payload.empty()) {
        pkt.addLayer(new pcpp::PayloadLayer(payload.data(), payload.size()), true);
    }
    pkt.computeCalculateFields();

    timespec ts{};
    ts.tv_sec = static_cast<time_t>(ts_us / 1'000'000ULL);
    ts.tv_nsec = static_cast<long>((ts_us % 1'000'000ULL) * 1000ULL);
    pkt.getRawPacket()->setPacketTimeStamp(ts);
    return pkt;
}

PacketSlot to_slot(pcpp::Packet& pkt, const SipHashKey& key) {
    PacketSlot slot{};
    DpiEngine::decode_to_slot(*pkt.getRawPacket(), key, slot);
    return slot;
}

TEST(NdpiAndAlertsM3Test, NdpiModuleFinalizedAndReportsRuntimeFlowSize) {
    NdpiModule mod;
    EXPECT_TRUE(mod.is_finalized());
    EXPECT_GT(NdpiModule::flow_struct_size(), 256U);
    EXPECT_NE(std::string(mod.protocol_name(NdpiModule::proto_id_tls())).find("TLS"),
              std::string::npos);
    EXPECT_NE(std::string(mod.protocol_name(NdpiModule::proto_id_dns())).find("DNS"),
              std::string::npos);
    EXPECT_NE(std::string(mod.protocol_name(NdpiModule::proto_id_http())).find("HTTP"),
              std::string::npos);
}

TEST(NdpiAndAlertsM3Test, TlsSniExtractionAndZeroLeakAcrossAllLifecyclePaths) {
    NdpiModule mod;
    const SipHashKey sip_key{0x1234ULL, 0x5678ULL};

    FlowTableConfig cfg;
    cfg.max_embryonic_flows = 8;
    cfg.max_established_flows = 8;
    cfg.max_udp_flows = 8;
    cfg.time_wait_us = 2'000'000ULL;
    cfg.udp_timeout_us = 2'000'000ULL;

    FlowTable table(cfg, sip_key, &mod);

    // 1. TCP handshake: SYN & SYN-ACK must NOT allocate nDPI state (anti-SYN-flood protection).
    auto syn = build_tcp_packet("10.1.1.10", "10.2.2.20", 51000, 443, 1000, 0,
                                true, false, false, false, {}, 1'000'000ULL);
    auto synack = build_tcp_packet("10.2.2.20", "10.1.1.10", 443, 51000, 2000, 1001,
                                   true, true, false, false, {}, 1'010'000ULL);
    ASSERT_NE(table.on_packet(to_slot(syn, sip_key)), nullptr);
    EXPECT_EQ(table.stats().ndpi_flows_allocated, 0U);
    ASSERT_NE(table.on_packet(to_slot(synack, sip_key)), nullptr);
    EXPECT_EQ(table.stats().ndpi_flows_allocated, 0U);

    // 2. TLS ClientHello -> allocates 1 nDPI flow, identifies TLS, extracts exact SNI.
    const auto ch_payload = build_tls_client_hello("api.example.org");
    auto ch_pkt = build_tcp_packet("10.1.1.10", "10.2.2.20", 51000, 443, 1001, 2001,
                                   false, true, false, true, ch_payload, 1'020'000ULL);
    FlowEntry* tls_entry = table.on_packet(to_slot(ch_pkt, sip_key));
    ASSERT_NE(tls_entry, nullptr);
    EXPECT_EQ(table.stats().ndpi_flows_allocated, 1U);
    EXPECT_TRUE(NdpiModule::is_tls_or_quic_proto(tls_entry->ndpi_master_proto,
                                                 tls_entry->ndpi_app_proto));
    EXPECT_STREQ(tls_entry->sni.data(), "api.example.org");
    EXPECT_EQ(table.stats().ndpi_sni_extracted, 1U);

    // 3. Exit Path A: FIN -> TIME_WAIT -> Timeout -> unlink_and_release() frees nDPI flow
    // (or if nDPI already finished full dissection on ClientHello, it was freed early per Grok A3 #2).
    auto fin = build_tcp_packet("10.1.1.10", "10.2.2.20", 51000, 443, 1001 + static_cast<uint32_t>(ch_payload.size()),
                                2001, false, true, true, false, {}, 1'050'000ULL);
    ASSERT_NE(table.on_packet(to_slot(fin, sip_key)), nullptr);
    if (tls_entry->ndpi_classified) {
        EXPECT_EQ(tls_entry->ndpi_flow, nullptr);
        EXPECT_EQ(table.stats().ndpi_flows_freed, 1U);
    } else {
        EXPECT_EQ(table.stats().ndpi_flows_freed, 0U);
    }

    // 4. Exit Path B: UDP DNS query -> timeout expiration frees nDPI flow.
    const auto dns_payload = build_dns_query_payload("www.github.com");
    auto dns_pkt = build_udp_packet("10.1.1.11", "8.8.8.8", 52000, 53, dns_payload, 1'100'000ULL);
    FlowEntry* dns_entry = table.on_packet(to_slot(dns_pkt, sip_key));
    ASSERT_NE(dns_entry, nullptr);
    EXPECT_TRUE(NdpiModule::is_dns_proto(dns_entry->ndpi_master_proto, dns_entry->ndpi_app_proto));
    EXPECT_STREQ(dns_entry->dns_query.data(), "www.github.com");
    EXPECT_EQ(table.stats().ndpi_flows_allocated, 2U);

    // Advance past both TIME_WAIT (3.05s) and UDP timeout (3.10s) -> both freed!
    table.advance_clock(4'000'000ULL);
    EXPECT_EQ(table.stats().ndpi_flows_freed, 2U);
    EXPECT_EQ(table.stats().ndpi_flows_active, 0U);

    // 5. Exit Path C: Active HTTP flow left open at Shutdown -> release_all_on_shutdown() frees it.
    auto syn2 = build_tcp_packet("10.1.1.12", "10.2.2.21", 53000, 80, 100, 0,
                                 true, false, false, false, {}, 4'100'000ULL);
    auto synack2 = build_tcp_packet("10.2.2.21", "10.1.1.12", 80, 53000, 200, 101,
                                    true, true, false, false, {}, 4'110'000ULL);
    const std::string http_req =
        "GET /health HTTP/1.1\r\nHost: security.netguard.test\r\nUser-Agent: curl/8.0\r\n\r\n";
    std::vector<uint8_t> http_bytes(http_req.begin(), http_req.end());
    auto http_pkt = build_tcp_packet("10.1.1.12", "10.2.2.21", 53000, 80, 101, 201,
                                     false, true, false, true, http_bytes, 4'120'000ULL);
    ASSERT_NE(table.on_packet(to_slot(syn2, sip_key)), nullptr);
    ASSERT_NE(table.on_packet(to_slot(synack2, sip_key)), nullptr);
    FlowEntry* http_entry = table.on_packet(to_slot(http_pkt, sip_key));
    ASSERT_NE(http_entry, nullptr);
    EXPECT_TRUE(NdpiModule::is_http_proto(http_entry->ndpi_master_proto,
                                          http_entry->ndpi_app_proto));
    EXPECT_STREQ(http_entry->http_host.data(), "security.netguard.test");

    table.release_all_on_shutdown();
    EXPECT_EQ(table.stats().ndpi_flows_allocated, 3U);
    EXPECT_EQ(table.stats().ndpi_flows_freed, 3U);
    EXPECT_EQ(table.stats().ndpi_flows_active, 0U);
}

TEST(NdpiAndAlertsM3Test, FastPathStopsFeedingNdpiAfter16Packets) {
    NdpiModule mod;
    const SipHashKey sip_key{0xAAAAULL, 0xBBBBULL};
    FlowTableConfig cfg;
    cfg.ndpi_max_packets_per_flow = 16;
    FlowTable table(cfg, sip_key, &mod);

    // Handshake
    auto syn = build_tcp_packet("10.3.3.1", "10.4.4.1", 40000, 9999, 1000, 0,
                                true, false, false, false, {}, 1'000'000ULL);
    auto synack = build_tcp_packet("10.4.4.1", "10.3.3.1", 9999, 40000, 2000, 1001,
                                   true, true, false, false, {}, 1'010'000ULL);
    ASSERT_NE(table.on_packet(to_slot(syn, sip_key)), nullptr);
    ASSERT_NE(table.on_packet(to_slot(synack, sip_key)), nullptr);

    // Send 30 opaque payload packets on a custom non-standard port (9999)
    std::vector<uint8_t> opaque(48, 0x5AU);
    uint32_t seq = 1001;
    FlowEntry* entry = nullptr;
    for (uint32_t i = 0; i < 30; ++i) {
        opaque[0] = static_cast<uint8_t>(i);
        auto p = build_tcp_packet("10.3.3.1", "10.4.4.1", 40000, 9999, seq, 2001,
                                  false, true, false, true, opaque, 1'020'000ULL + i * 1000ULL);
        seq += static_cast<uint32_t>(opaque.size());
        entry = table.on_packet(to_slot(p, sip_key));
        ASSERT_NE(entry, nullptr);
    }

    EXPECT_TRUE(entry->ndpi_classified);
    EXPECT_LE(entry->ndpi_packets_fed, 16U);
    EXPECT_EQ(table.stats().ndpi_packets_inspected, entry->ndpi_packets_fed);
    EXPECT_EQ(table.stats().ndpi_packets_inspected + table.stats().ndpi_fastpath_skips, 30U);
    EXPECT_GE(table.stats().ndpi_fastpath_skips, 14U);
}

TEST(NdpiAndAlertsM3Test, DnsQnameParserHandlesTunnelingEntropyAndRejectsCompressionLoops) {
    // 1. Benign domain -> low subdomain len, no false positive
    const DnsQueryFeatures benign = analyze_dns_qname("www.github.com");
    EXPECT_TRUE(benign.valid);
    EXPECT_EQ(benign.label_count, 3U);
    EXPECT_EQ(benign.subdomain_len, 3U);

    // 2. High-entropy exfiltration domain -> high entropy & long subdomain
    const DnsQueryFeatures exfil =
        analyze_dns_qname("a9f4b2c7d8e1f0a3b4c5d6e7f8a9b0c1d2e3.exfil.evil.test");
    EXPECT_TRUE(exfil.valid);
    EXPECT_GE(exfil.subdomain_len, 36U);
    EXPECT_GT(exfil.subdomain_entropy, 3.6);

    // 3. Malicious self-referential DNS compression pointer loop -> must return false cleanly
    std::vector<uint8_t> malicious_dns = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x0C,  // compression pointer pointing right back to offset 12!
        0x00, 0x01, 0x00, 0x01
    };
    char out[256]{};
    EXPECT_FALSE(parse_dns_qname(malicious_dns.data(), malicious_dns.size(), false, out, sizeof(out)));
}

TEST(NdpiAndAlertsM3Test, ProducerSideSlidingWindowAggregatesByRuleAndSlash24) {
    SpscQueue<AlertEvent> q(64);
    AlertAggregatorConfig cfg;
    cfg.window_us = 5'000'000ULL;  // 5s window
    AlertAggregator agg(/*worker_id=*/0, q, cfg);

    AlertEvent raw{};
    raw.rule_id = AlertRuleId::SynFlood;
    raw.peer_slash24 = 0xC0A80100U;  // 192.168.1.0/24
    raw.src_ip = 0xC0A80105U;
    raw.dst_ip = 0x0A000001U;

    // 500 hits within 1s from same (SynFlood, /24) -> ONLY 1 EdgeTrigger enqueued, 499 suppressed!
    for (uint64_t i = 0; i < 500; ++i) {
        agg.submit(raw, 1'000'000ULL + i * 1000ULL);
    }
    EXPECT_EQ(agg.stats().raw_alerts_seen, 500U);
    EXPECT_EQ(agg.stats().edge_alerts_emitted, 1U);
    EXPECT_EQ(agg.stats().suppressed_alerts, 499U);
    EXPECT_EQ(agg.stats().summary_alerts_emitted, 0U);

    // Different /24 gets its own immediate EdgeTrigger
    AlertEvent other_net = raw;
    other_net.peer_slash24 = 0xC0A80200U;
    agg.submit(other_net, 1'500'000ULL);
    EXPECT_EQ(agg.stats().edge_alerts_emitted, 2U);

    // Advance past 5s window -> flush_expired emits 1 PeriodicSummary for 192.168.1.0/24 (499 suppressed)
    agg.flush_expired(6'500'000ULL);
    EXPECT_EQ(agg.stats().summary_alerts_emitted, 1U);

    std::vector<AlertEvent> drained;
    AlertEvent ev{};
    while (q.try_pop(ev)) {
        drained.push_back(ev);
    }
    ASSERT_EQ(drained.size(), 3U);
    EXPECT_EQ(drained[0].kind, AlertKind::EdgeTrigger);
    EXPECT_EQ(drained[1].kind, AlertKind::EdgeTrigger);
    EXPECT_EQ(drained[2].kind, AlertKind::PeriodicSummary);
    EXPECT_EQ(drained[2].suppressed_count, 499U);
}

TEST(NdpiAndAlertsM3Test, EndToEndM3EngineDetectsTlsSniDnsTunnelSynFloodPortScanAndWritesJsonl) {
    const std::string pcap_path = "/tmp/netguard_m3_e2e_test.pcap";
    const std::string jsonl_path = "/tmp/netguard_m3_alerts.jsonl";
    std::remove(jsonl_path.c_str());

    {
        pcpp::PcapFileWriterDevice writer(pcap_path, pcpp::LINKTYPE_ETHERNET);
        ASSERT_TRUE(writer.open());

        // 1. TLS flow with SNI
        const auto ch = build_tls_client_hello("secure.deepseek.example");
        auto s1 = build_tcp_packet("10.10.0.5", "10.20.0.5", 41000, 443, 1000, 0,
                                   true, false, false, false, {}, 1'000'000ULL);
        auto s2 = build_tcp_packet("10.20.0.5", "10.10.0.5", 443, 41000, 2000, 1001,
                                   true, true, false, false, {}, 1'005'000ULL);
        auto s3 = build_tcp_packet("10.10.0.5", "10.20.0.5", 41000, 443, 1001, 2001,
                                   false, true, false, true, ch, 1'010'000ULL);
        ASSERT_TRUE(writer.writePacket(*s1.getRawPacket()));
        ASSERT_TRUE(writer.writePacket(*s2.getRawPacket()));
        ASSERT_TRUE(writer.writePacket(*s3.getRawPacket()));

        // 2. Normal DNS + High-Entropy DNS Exfiltration query (> 79 chars to test lossless parser)
        auto benign_dns = build_udp_packet("10.10.0.6", "8.8.8.8", 55001, 53,
                                           build_dns_query_payload("www.example.com"), 1'020'000ULL);
        const std::string tunnel_domain =
            "k8m2x9q4p7v1n6r3t5w8y2z4b9c7d1f6g3h5j8k2m4n7p9q1r3s5t8.tunnel.example.net";
        auto exfil_dns = build_udp_packet("10.10.0.6", "8.8.8.8", 55002, 53,
                                          build_dns_query_payload(tunnel_domain), 1'030'000ULL);
        ASSERT_TRUE(writer.writePacket(*benign_dns.getRawPacket()));
        ASSERT_TRUE(writer.writePacket(*exfil_dns.getRawPacket()));

        // 3. SYN Flood burst from same /24 (192.168.77.x) -> triggers SynFlood & producer suppression
        for (uint32_t i = 1; i <= 80; ++i) {
            const std::string src = "192.168.77." + std::to_string((i % 200) + 1);
            auto syn = build_tcp_packet(src, "10.20.0.10", static_cast<uint16_t>(30000 + i), 80,
                                        5000 + i, 0, true, false, false, false, {},
                                        1'100'000ULL + i * 1000ULL);
            ASSERT_TRUE(writer.writePacket(*syn.getRawPacket()));
        }

        // 4. TCP SYN Port Scan from single host across 25 distinct destination ports
        for (uint16_t p = 0; p < 25; ++p) {
            auto syn = build_tcp_packet("172.16.9.5", "10.20.0.99",
                                        static_cast<uint16_t>(45000 + p),
                                        static_cast<uint16_t>(1000 + p),
                                        7000 + p, 0, true, false, false, false, {},
                                        1'500'000ULL + p * 2000ULL);
            ASSERT_TRUE(writer.writePacket(*syn.getRawPacket()));
        }

        writer.close();
    }

    // Run 1: 1 worker (deterministic single-shard verification of all 3 rules + nDPI + JSONL)
    {
        EngineConfig cfg;
        cfg.num_workers = 1;
        cfg.slots_per_worker = 256;
        cfg.enable_ndpi = true;
        cfg.flow_config.max_embryonic_per_slash24 = 32;
        cfg.anomaly_config.syn_flood_per_slash24_threshold = 30;
        cfg.anomaly_config.port_scan_distinct_ports_threshold = 20;
        cfg.alert_sink_config.jsonl_path = jsonl_path;
        cfg.alert_sink_config.retain_in_memory = true;

        DpiEngine engine(cfg);
        EngineSummary summary;
        std::string error;
        ASSERT_TRUE(engine.run_pcap_file(pcap_path, summary, error)) << error;

        EXPECT_GT(summary.ndpi_flow_struct_size, 0U);
        EXPECT_EQ(summary.total_dropped, 0U);
        EXPECT_EQ(summary.total_dropped_alerts, 0U);
        EXPECT_FALSE(summary.alert_sink_stats.file_open_failed);

        ASSERT_EQ(summary.workers.size(), 1U);
        const auto& w0 = summary.workers[0];
        EXPECT_EQ(w0.flow_stats.ndpi_tls_flows, 1U);
        EXPECT_EQ(w0.flow_stats.ndpi_sni_extracted, 1U);
        EXPECT_GE(w0.flow_stats.ndpi_dns_flows, 2U);
        EXPECT_GT(w0.alert_agg_stats.suppressed_alerts, 40U);

        EXPECT_GE(summary.alert_sink_stats.syn_flood_alerts, 1U);
        EXPECT_EQ(summary.alert_sink_stats.dns_tunnel_alerts, 1U);
        EXPECT_GE(summary.alert_sink_stats.port_scan_alerts, 1U);
        EXPECT_EQ(summary.alert_sink_stats.written_jsonl_lines,
                  summary.alert_sink_stats.consumed_alerts);

        // Verify JSONL file actually contains structured alerts
        std::ifstream ifs(jsonl_path);
        ASSERT_TRUE(ifs.is_open());
        std::string content((std::istreambuf_iterator<char>(ifs)),
                            std::istreambuf_iterator<char>());
        EXPECT_NE(content.find("\"DNS_TUNNELING\""), std::string::npos);
        EXPECT_NE(content.find("\"SYN_FLOOD\""), std::string::npos);
        EXPECT_NE(content.find("\"PORT_SCAN\""), std::string::npos);
        EXPECT_NE(content.find("tunnel.example.net"), std::string::npos);
    }

    // Run 2: 4 workers under ASAN/TSan -> per-worker nDPI modules + per-worker alert SPSC queues
    {
        EngineConfig cfg;
        cfg.num_workers = 4;
        cfg.slots_per_worker = 256;
        cfg.enable_ndpi = true;
        cfg.alert_sink_config.retain_in_memory = true;

        DpiEngine engine(cfg);
        EngineSummary summary;
        std::string error;
        ASSERT_TRUE(engine.run_pcap_file(pcap_path, summary, error)) << error;

        EXPECT_EQ(summary.total_processed, summary.total_read_packets);
        uint64_t total_tls = 0;
        uint64_t total_sni = 0;
        uint64_t total_dns = 0;
        for (const auto& w : summary.workers) {
            EXPECT_EQ(w.slots_returned, cfg.slots_per_worker);
            total_tls += w.flow_stats.ndpi_tls_flows;
            total_sni += w.flow_stats.ndpi_sni_extracted;
            total_dns += w.flow_stats.ndpi_dns_flows;
        }
        EXPECT_EQ(total_tls, 1U);
        EXPECT_EQ(total_sni, 1U);
        EXPECT_GE(total_dns, 2U);
        EXPECT_GE(summary.alert_sink_stats.dns_tunnel_alerts, 1U);
    }

    std::remove(pcap_path.c_str());
    std::remove(jsonl_path.c_str());
}

// Grok W1 Q7: Slow/stalled alert sink must NEVER block worker threads; overflow drops & counts cleanly.
TEST(NdpiAndAlertsM3Test, SlowAlertSinkCausesNonBlockingDropsWithoutStallingWorkers) {
    const std::string pcap_path = "/tmp/netguard_m3_alert_drop_test.pcap";

    {
        pcpp::PcapFileWriterDevice writer(pcap_path, pcpp::LINKTYPE_ETHERNET);
        ASSERT_TRUE(writer.open());

        // 60 high-entropy DNS queries from 60 DISTINCT /24 subnets so every hit creates a fresh
        // EdgeTrigger (bypassing same-/24 suppression) and floods the tiny alert SPSC queue.
        for (uint32_t net = 1; net <= 60; ++net) {
            const std::string src = "10." + std::to_string((net / 250) + 1) + "." +
                                    std::to_string((net % 250) + 1) + ".5";
            const std::string dom =
                "z9x8c7v6b5n4m3k2j1h0g9f8d7s6a5p4o3i2u1.exfil.evil.test";
            auto pkt = build_udp_packet(src, "8.8.8.8", static_cast<uint16_t>(40000 + net), 53,
                                        build_dns_query_payload(dom, static_cast<uint16_t>(net)),
                                        1'000'000ULL + net * 100ULL);
            ASSERT_TRUE(writer.writePacket(*pkt.getRawPacket()));
        }
        writer.close();
    }

    EngineConfig cfg;
    cfg.num_workers = 1;
    cfg.slots_per_worker = 128;
    cfg.alert_queue_capacity = 4;  // Only 3 usable slots!
    cfg.enable_ndpi = false;       // Focus purely on fast worker vs slow sink SPSC pressure
    cfg.alert_sink_config.artificial_sink_delay_us = 2000;  // 2ms per alert simulates slow disk

    DpiEngine engine(cfg);
    EngineSummary summary;
    std::string error;
    ASSERT_TRUE(engine.run_pcap_file(pcap_path, summary, error)) << error;
    std::remove(pcap_path.c_str());

    EXPECT_EQ(summary.total_processed, 60U);
    EXPECT_GT(summary.total_dropped_alerts, 0U);
    EXPECT_EQ(summary.alert_sink_stats.consumed_alerts + summary.total_dropped_alerts, 60U);
    EXPECT_EQ(summary.workers[0].slots_returned, cfg.slots_per_worker);
}

}  // namespace
}  // namespace netguard
