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
#include "netguard/flow_key.hpp"
#include "netguard/flow_table.hpp"
#include "netguard/latency_hist.hpp"
#include "netguard/ndpi_wrapper.hpp"

namespace netguard {
namespace {

void append_be16(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFU));
    buf.push_back(static_cast<uint8_t>(v & 0xFFU));
}

void append_be32(std::vector<uint8_t>& buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 24) & 0xFFU));
    buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFFU));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFU));
    buf.push_back(static_cast<uint8_t>(v & 0xFFU));
}

std::vector<uint8_t> encode_dns_name(const std::string& domain) {
    std::vector<uint8_t> out;
    std::size_t start = 0;
    while (start < domain.size()) {
        std::size_t dot = domain.find('.', start);
        if (dot == std::string::npos) {
            dot = domain.size();
        }
        const std::size_t len = dot - start;
        out.push_back(static_cast<uint8_t>(len));
        for (std::size_t i = start; i < dot; ++i) {
            out.push_back(static_cast<uint8_t>(domain[i]));
        }
        start = dot + 1;
    }
    out.push_back(0x00);
    return out;
}

std::vector<uint8_t> build_dns_query(const std::string& domain, uint16_t txid = 0x1337) {
    std::vector<uint8_t> dns;
    append_be16(dns, txid);
    append_be16(dns, 0x0100);  // QR=0, RD=1
    append_be16(dns, 1);       // QDCOUNT=1
    append_be16(dns, 0);
    append_be16(dns, 0);
    append_be16(dns, 0);
    auto qn = encode_dns_name(domain);
    dns.insert(dns.end(), qn.begin(), qn.end());
    append_be16(dns, 1);  // A
    append_be16(dns, 1);  // IN
    return dns;
}

std::vector<uint8_t> build_dns_txt_response(const std::string& domain,
                                            const std::string& txt_rdata) {
    std::vector<uint8_t> dns;
    append_be16(dns, 0x2468);
    append_be16(dns, 0x8180);  // QR=1 (Response)
    append_be16(dns, 1);       // QDCOUNT=1
    append_be16(dns, 1);       // ANCOUNT=1
    append_be16(dns, 0);
    append_be16(dns, 0);
    auto qn = encode_dns_name(domain);
    dns.insert(dns.end(), qn.begin(), qn.end());
    append_be16(dns, 16);  // QTYPE=TXT
    append_be16(dns, 1);   // IN

    // Answer RR using compression pointer 0xC00C back to question name
    append_be16(dns, 0xC00C);
    append_be16(dns, 16);  // TYPE=TXT
    append_be16(dns, 1);   // CLASS=IN
    append_be32(dns, 60);  // TTL
    append_be16(dns, static_cast<uint16_t>(txt_rdata.size() + 1));
    dns.push_back(static_cast<uint8_t>(txt_rdata.size()));
    dns.insert(dns.end(), txt_rdata.begin(), txt_rdata.end());
    return dns;
}

pcpp::Packet build_tcp_pkt(const std::string& src_ip,
                           const std::string& dst_ip,
                           uint16_t src_port,
                           uint16_t dst_port,
                           uint32_t seq,
                           uint32_t ack_num,
                           bool syn,
                           bool ack,
                           bool fin,
                           bool psh,
                           bool urg,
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
    tcp->getTcpHeader()->urgFlag = urg ? 1 : 0;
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

PacketSlot to_slot(pcpp::Packet& pkt, const SipHashKey& key) {
    PacketSlot s{};
    DpiEngine::decode_to_slot(*pkt.getRawPacket(), key, s);
    return s;
}

// Grok A3 #1: Aggregator overflow folds unseen spoofed prefixes into shard overflow window (0),
// shielding the bounded SpscQueue from being drowned by unbounded EdgeTriggers.
TEST(GrokA3AndM4Test, AggregatorOverflowShieldsSpscQueueUnderSpoofedPrefixFlood) {
    SpscQueue<AlertEvent> q(64);  // 63 usable slots
    AlertAggregatorConfig cfg;
    cfg.max_tracked_keys = 16;
    cfg.window_us = 5'000'000ULL;
    AlertAggregator agg(/*worker_id=*/0, q, cfg);

    // 500 distinct spoofed /24 prefixes within 1s -> table fills at 16, remaining 484 fold into overflow!
    for (uint32_t net = 1; net <= 500; ++net) {
        AlertEvent raw{};
        raw.rule_id = AlertRuleId::SynFlood;
        raw.peer_slash24 = (10U << 24) | ((net / 250U) << 16) | ((net % 250U) << 8);
        raw.peer_prefix = raw.peer_slash24;
        agg.submit(raw, 1'000'000ULL + net * 1000ULL);
    }

    EXPECT_EQ(agg.stats().raw_alerts_seen, 500U);
    EXPECT_EQ(agg.stats().edge_alerts_emitted, 17U);       // 16 table entries + 1 overflow edge
    EXPECT_EQ(agg.stats().overflow_folded_alerts, 484U);   // All 484 excess folded cleanly!
    EXPECT_EQ(agg.stats().dropped_alerts_queue_full, 0U);  // 63-slot SPSC queue completely shielded!

    agg.flush_all(2'000'000ULL);
    EXPECT_EQ(agg.stats().summary_alerts_emitted, 1U);     // 1 overflow PeriodicSummary (483 suppressed)
}

// Grok A3 #1: Embryonic pool-full blames shard-level (prefix=0) not innocent victim; SYN retransmits ignored.
TEST(GrokA3AndM4Test, PoolFullBlamesShardNotVictimAndRetransmitsIgnored) {
    SpscQueue<AlertEvent> q(64);
    AlertAggregator agg(0, q);
    AnomalyConfig acfg;
    acfg.syn_flood_per_slash24_threshold = 50;
    AnomalyDetector det(acfg);

    // Innocent victim packet hits pool-full drop (pool was exhausted by other spoofed traffic)
    PacketSlot victim{};
    victim.l4_proto = static_cast<uint8_t>(L4Protocol::TCP);
    victim.flow = FlowKey{0x0A636305U, 0x0A000001U, 44444, 443, 6, 4};  // 10.99.99.5
    victim.tcp_flags.syn = 1;
    det.on_syn_packet(victim, /*is_new=*/false, /*prefix_cap=*/false, /*pool_full=*/true,
                      1'000'000ULL, agg);

    AlertEvent ev{};
    ASSERT_TRUE(q.try_pop(ev));
    EXPECT_EQ(ev.rule_id, AlertRuleId::SynFlood);
    EXPECT_EQ(ev.peer_prefix, 0U);
    EXPECT_EQ(ev.peer_slash24, 0U);
    EXPECT_STREQ(ev.detail.data(), "syn_flood_shard_pool_full");

    // 100 SYN retransmits on an already-existing flow (is_new=false, no drop) -> ignored, 0 alerts!
    for (int i = 0; i < 100; ++i) {
        det.on_syn_packet(victim, /*is_new=*/false, /*prefix_cap=*/false, /*pool_full=*/false,
                          1'010'000ULL + static_cast<uint64_t>(i) * 1000ULL, agg);
    }
    EXPECT_EQ(det.stats().syn_retransmits_ignored, 100U);
    EXPECT_FALSE(q.try_pop(ev));
}

// Grok A3 #1: IPv6 prefix bucketing uses true 48 bits (src_ip6[0..5]) and JSONL formats IPv6 cleanly.
TEST(GrokA3AndM4Test, Ipv6True48BitPrefixAndAlertSinkJsonlFormatting) {
    FlowKey k1{};
    k1.addr_family = 6;
    k1.src_ip6 = {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    FlowKey k2 = k1;
    k2.src_ip6[5] = 0x02;  // Same /32 (2001:db8::/32), DIFFERENT /48!

    const uint64_t p1 = extract_source_prefix_key(k1);
    const uint64_t p2 = extract_source_prefix_key(k2);
    EXPECT_NE(p1, p2);
    EXPECT_EQ(format_prefix_key(p1, 6), "2001:db8:1::/48");
    EXPECT_EQ(format_prefix_key(p2, 6), "2001:db8:2::/48");

    const std::string jsonl = "/tmp/netguard_a3_ipv6_alert.jsonl";
    std::remove(jsonl.c_str());

    SpscQueue<AlertEvent> q(16);
    AlertEvent ev{};
    ev.timestamp_us = 2'000'000ULL;
    ev.rule_id = AlertRuleId::SynFlood;
    ev.addr_family = 6;
    ev.peer_prefix = p1;
    ev.src_ip6 = k1.src_ip6;
    ev.dst_ip6 = {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9};
    ASSERT_TRUE(q.try_push(ev));

    AlertSinkConfig scfg;
    scfg.jsonl_path = jsonl;
    AlertSink sink({&q}, scfg);
    sink.start();
    sink.stop_and_join();

    std::ifstream ifs(jsonl);
    ASSERT_TRUE(ifs.is_open());
    std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    std::remove(jsonl.c_str());
    EXPECT_NE(content.find("2001:db8:1::/48"), std::string::npos);
    EXPECT_NE(content.find("2001:db8:1:0:0:0:0:1"), std::string::npos);
}

// Grok A3 #2: Short-lived TCP with payload piggybacked on FIN (and half-close response in TimeWait)
// is still classified by nDPI, with in_pkt_dir populated and ndpi_flow freed immediately on classification.
TEST(GrokA3AndM4Test, ShortLivedTcpFinPayloadAndHalfCloseClassifiedAndFreedEarly) {
    NdpiModule mod;
    const SipHashKey sip_key{0x1111ULL, 0x2222ULL};
    FlowTable table(FlowTableConfig{}, sip_key, &mod);

    // 1. Handshake
    auto syn = build_tcp_pkt("10.1.0.1", "10.2.0.1", 42000, 80, 100, 0,
                             true, false, false, false, false, {}, 1'000'000ULL);
    auto synack = build_tcp_pkt("10.2.0.1", "10.1.0.1", 80, 42000, 200, 101,
                                true, true, false, false, false, {}, 1'010'000ULL);
    ASSERT_NE(table.on_packet(to_slot(syn, sip_key)), nullptr);
    ASSERT_NE(table.on_packet(to_slot(synack, sip_key)), nullptr);

    // 2. Client sends HTTP GET + FIN in the same segment!
    const std::string req = "GET /ok HTTP/1.1\r\nHost: short.tcp.test\r\n\r\n";
    std::vector<uint8_t> req_bytes(req.begin(), req.end());
    auto get_fin = build_tcp_pkt("10.1.0.1", "10.2.0.1", 42000, 80, 101, 201,
                                 false, true, /*fin=*/true, true, false, req_bytes, 1'020'000ULL);
    FlowEntry* e = table.on_packet(to_slot(get_fin, sip_key));
    ASSERT_NE(e, nullptr);
    EXPECT_EQ(e->state, FlowState::TimeWait);
    EXPECT_TRUE(NdpiModule::is_http_proto(e->ndpi_master_proto, e->ndpi_app_proto));
    EXPECT_STREQ(e->http_host.data(), "short.tcp.test");

    // 3. Server sends HTTP 200 OK response while flow is already in TimeWait (reverse in_pkt_dir=1)
    const std::string resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
    std::vector<uint8_t> resp_bytes(resp.begin(), resp.end());
    auto resp_pkt = build_tcp_pkt("10.2.0.1", "10.1.0.1", 80, 42000, 201,
                                  101 + static_cast<uint32_t>(req_bytes.size()) + 1,
                                  false, true, false, true, false, resp_bytes, 1'030'000ULL);
    FlowEntry* e2 = table.on_packet(to_slot(resp_pkt, sip_key));
    ASSERT_NE(e2, nullptr);

    // If nDPI finished classification early, ndpi_flow must ALREADY be freed before TimeWait expires!
    if (e2->ndpi_classified) {
        EXPECT_EQ(e2->ndpi_flow, nullptr);
        EXPECT_EQ(table.stats().ndpi_flows_active, 0U);
    }

    table.release_all_on_shutdown();
    EXPECT_EQ(table.stats().ndpi_flows_allocated, table.stats().ndpi_flows_freed);
    EXPECT_EQ(table.stats().ndpi_flows_active, 0U);
}

// Grok A3 #3: DNS removes naked length-only FPs, enforces allowlist, catches 23-byte sliced subdomains,
// inspects QR=1 TXT responses, and reassembles segmented TCP DNS.
TEST(GrokA3AndM4Test, DnsHardenedAgainstFalsePositivesSlicesResponsesAndTcpSegmentation) {
    SpscQueue<AlertEvent> q(64);
    AlertAggregator agg(0, q);
    AnomalyConfig cfg;
    cfg.dns_allowlist_suffixes = {".cloudfront.net"};
    AnomalyDetector det(cfg);

    auto make_dns_slot = [](uint32_t src_ip, uint16_t sport, bool is_tcp,
                            const std::vector<uint8_t>& payload, uint64_t ts_us, uint64_t sym_hash) {
        PacketSlot s{};
        s.timestamp_us = ts_us;
        s.is_ipv4 = 1;
        s.l4_proto = is_tcp ? static_cast<uint8_t>(L4Protocol::TCP)
                            : static_cast<uint8_t>(L4Protocol::UDP);
        s.flow = FlowKey{src_ip, 0x08080808U, sport, 53, s.l4_proto, 4};
        s.sym_hash = sym_hash;
        s.payload_offset = 0;
        s.payload_len = static_cast<uint16_t>(payload.size());
        s.copy_len = static_cast<uint16_t>(payload.size());
        std::memcpy(s.bytes.data(), payload.data(), payload.size());
        return s;
    };

    // 1. Long low-entropy enterprise domain (>100 chars, low entropy) -> 0 alerts! (Grok A3 #3)
    const std::string long_low_ent =
        "aaaaaaaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbb.ccccccccccccccccccccccccc.corp.azure.com";
    det.on_dns_packet(make_dns_slot(0x0A010101U, 40001, false, build_dns_query(long_low_ent), 1'000'000ULL, 1),
                      nullptr, 1'000'000ULL, agg);
    EXPECT_EQ(det.stats().dns_tunnel_hits, 0U);

    // 2. High-entropy allowlisted CDN suffix (.cloudfront.net) -> 0 alerts (Muse A.4 FP-1)
    const std::string cdn_dom = "k8m2x9q4p7v1n6r3t5w8y2z4b9c7d1f6.edge.cloudfront.net";
    det.on_dns_packet(make_dns_slot(0x0A010102U, 40002, false, build_dns_query(cdn_dom), 1'010'000ULL, 2),
                      nullptr, 1'010'000ULL, agg);
    EXPECT_EQ(det.stats().dns_tunnel_hits, 0U);
    EXPECT_EQ(det.stats().dns_allowlisted_skips, 1U);

    // 3. Anti-23-byte slice bypass: 3 queries of 23-char high-entropy subdomains over DIFFERENT UDP ports
    const std::vector<std::string> slices = {
        "a9f4b2c7d8e1f0a3b4c5d6e.evil.test",
        "m3n8p2q7r5t1v9w4x6y0z8a.evil.test",
        "k7j2h5g9f1d4s8a3p6o0i2u.evil.test",
    };
    for (std::size_t i = 0; i < slices.size(); ++i) {
        det.on_dns_packet(make_dns_slot(0x0A010205U, static_cast<uint16_t>(41000 + i), false,
                                        build_dns_query(slices[i]), 1'020'000ULL + i * 1000ULL, 10 + i),
                          nullptr, 1'020'000ULL + i * 1000ULL, agg);
    }
    EXPECT_EQ(det.stats().dns_tunnel_hits, 1U);

    // 4. DNS Response (QR=1) high-entropy TXT answer payload -> detected!
    const std::string txt_exfil = "a9F4b2C7d8E1f0A3b4C5d6E7f8A9b0C1d2E3f4G5h6J7k8L9m0N1p2Q3";
    auto txt_resp = build_dns_txt_response("c2.evil.test", txt_exfil);
    det.on_dns_packet(make_dns_slot(0x0A010305U, 53, false, txt_resp, 1'050'000ULL, 20),
                      nullptr, 1'050'000ULL, agg);
    EXPECT_EQ(det.stats().dns_responses_inspected, 1U);
    EXPECT_EQ(det.stats().dns_tunnel_hits, 2U);

    // 5. Segmented TCP DNS: 2-byte length prefix + query split across two TCP segments!
    const std::string tcp_exfil = "z9x8c7v6b5n4m3k2j1h0g9f8d7s6a5p4.tcpexfil.evil.test";
    auto raw_q = build_dns_query(tcp_exfil);
    std::vector<uint8_t> tcp_dns;
    append_be16(tcp_dns, static_cast<uint16_t>(raw_q.size()));
    tcp_dns.insert(tcp_dns.end(), raw_q.begin(), raw_q.end());

    std::vector<uint8_t> seg1(tcp_dns.begin(), tcp_dns.begin() + 14);
    std::vector<uint8_t> seg2(tcp_dns.begin() + 14, tcp_dns.end());
    det.on_dns_packet(make_dns_slot(0x0A010405U, 42000, true, seg1, 1'060'000ULL, 0x7777ULL),
                      nullptr, 1'060'000ULL, agg);
    EXPECT_EQ(det.stats().dns_tunnel_hits, 2U);  // Waiting for 2nd segment
    det.on_dns_packet(make_dns_slot(0x0A010405U, 42000, true, seg2, 1'061'000ULL, 0x7777ULL),
                      nullptr, 1'061'000ULL, agg);
    EXPECT_EQ(det.stats().dns_tunnel_hits, 3U);  // Reassembled & detected!
}

// Grok A3 #4: Horizontal single-port sweep, 1-hit priority eviction protecting active scanner,
// and TCP stealth scans (FIN/NULL/XMAS).
TEST(GrokA3AndM4Test, HorizontalSweepEvictionResilienceAndStealthScans) {
    SpscQueue<AlertEvent> q(64);
    AlertAggregator agg(0, q);
    AnomalyConfig cfg;
    cfg.max_tracked_scanners = 16;
    cfg.port_scan_distinct_ports_threshold = 20;
    cfg.port_scan_distinct_hosts_threshold = 20;
    cfg.syn_flood_per_slash24_threshold = 1000;
    cfg.syn_flood_global_threshold = 10000;
    AnomalyDetector det(cfg);

    // 1. Horizontal scan: 1 source probes port 22 across 20 distinct destination hosts!
    for (uint32_t host = 1; host <= 20; ++host) {
        PacketSlot s{};
        s.l4_proto = static_cast<uint8_t>(L4Protocol::TCP);
        s.flow = FlowKey{0x0A320001U, 0x0A3C0000U | host, static_cast<uint16_t>(30000 + host), 22, 6, 4};
        s.tcp_flags.syn = 1;
        det.on_syn_packet(s, true, false, false, 1'000'000ULL + host * 1000ULL, agg);
    }
    EXPECT_EQ(det.stats().port_scan_hits, 1U);

    // 2. Eviction resilience: active scanner probes 18 ports, then 200 single-SYN background hosts
    // arrive (exceeding max_tracked_scanners=16 by >12x), then scanner probes ports 19 & 20!
    for (uint16_t p = 1; p <= 18; ++p) {
        PacketSlot s{};
        s.l4_proto = static_cast<uint8_t>(L4Protocol::TCP);
        s.flow = FlowKey{0x0A460063U, 0x0A000001U, static_cast<uint16_t>(40000 + p), static_cast<uint16_t>(100 + p), 6, 4};
        s.tcp_flags.syn = 1;
        det.on_syn_packet(s, true, false, false, 2'000'000ULL + p * 100ULL, agg);
    }
    for (uint32_t bg = 1; bg <= 200; ++bg) {
        PacketSlot s{};
        s.l4_proto = static_cast<uint8_t>(L4Protocol::TCP);
        s.flow = FlowKey{0x0A500000U + bg, 0x0A000002U, 50000, 443, 6, 4};
        s.tcp_flags.syn = 1;
        det.on_syn_packet(s, true, false, false, 2'010'000ULL + bg * 100ULL, agg);
    }
    for (uint16_t p = 19; p <= 20; ++p) {
        PacketSlot s{};
        s.l4_proto = static_cast<uint8_t>(L4Protocol::TCP);
        s.flow = FlowKey{0x0A460063U, 0x0A000001U, static_cast<uint16_t>(40000 + p), static_cast<uint16_t>(100 + p), 6, 4};
        s.tcp_flags.syn = 1;
        det.on_syn_packet(s, true, false, false, 2'050'000ULL + p * 100ULL, agg);
    }
    EXPECT_EQ(det.stats().port_scan_hits, 2U);

    // 3. Stealth XMAS scan (FIN+PSH+URG) across 20 ports triggers PortScan
    for (uint16_t p = 1; p <= 20; ++p) {
        PacketSlot s{};
        s.l4_proto = static_cast<uint8_t>(L4Protocol::TCP);
        s.flow = FlowKey{0x0A5A0009U, 0x0A000009U, 55555, static_cast<uint16_t>(500 + p), 6, 4};
        s.tcp_flags.fin = 1;
        s.tcp_flags.psh = 1;
        s.tcp_flags.urg = 1;
        det.on_stealth_scan_packet(s, 3'000'000ULL + p * 1000ULL, agg);
    }
    EXPECT_EQ(det.stats().stealth_scan_packets, 20U);
    EXPECT_EQ(det.stats().port_scan_hits, 3U);
}

// M4: LatencyHistogram P50/P95/P99 merging & Trusted NAT /24 policy (Muse A.4 FP-2).
TEST(GrokA3AndM4Test, LatencyHistogramPercentilesAndTrustedNatSynThreshold) {
    LatencyHistogram h1;
    LatencyHistogram h2;
    for (uint64_t i = 1; i <= 50; ++i) {
        h1.record_us(5);   // 50 samples at 5us
    }
    for (uint64_t i = 1; i <= 49; ++i) {
        h2.record_us(15);  // 49 samples at 15us
    }
    h2.record_us(200);     // 1 outlier at 200us

    h1.merge(h2);
    EXPECT_EQ(h1.count(), 100U);
    EXPECT_EQ(h1.min_us(), 5U);
    EXPECT_EQ(h1.max_us(), 200U);
    EXPECT_EQ(h1.percentile_us(0.50), 5U);
    EXPECT_EQ(h1.percentile_us(0.95), 15U);
    EXPECT_EQ(h1.percentile_us(0.99), 15U);
    EXPECT_EQ(h1.percentile_us(1.00), 200U);

    // Trusted NAT /24 policy (Muse A.4 FP-2)
    uint64_t trusted_prefix = 0;
    ASSERT_TRUE(parse_ipv4_slash24("203.0.113.0/24", trusted_prefix));

    SpscQueue<AlertEvent> q(32);
    AlertAggregator agg(0, q);
    AnomalyConfig cfg;
    cfg.syn_flood_per_slash24_threshold = 50;
    cfg.trusted_syn_per_slash24_threshold = 200;
    cfg.syn_flood_global_threshold = 500;
    cfg.trusted_syn_prefixes = {trusted_prefix};
    AnomalyDetector det(cfg);

    // 80 SYNs/s from trusted office NAT egress 203.0.113.0/24 -> 0 SynFlood alerts!
    for (uint32_t i = 1; i <= 80; ++i) {
        PacketSlot s{};
        s.l4_proto = static_cast<uint8_t>(L4Protocol::TCP);
        s.flow = FlowKey{0xCB007100U | (i % 200U + 1U), 0x0A000001U, static_cast<uint16_t>(30000 + i), 443, 6, 4};
        s.tcp_flags.syn = 1;
        det.on_syn_packet(s, true, false, false, 1'000'000ULL + i * 1000ULL, agg);
    }
    EXPECT_EQ(det.stats().syn_flood_hits, 0U);
}

// Grok A4 #1: Single anomalous future timestamp must not pin current_now_us_ or freeze timing-wheel expiry.
TEST(GrokA3AndM4Test, ForwardClockJumpRejectedWithoutPoisoningTimingWheel) {
    const SipHashKey sip_key{0x3333ULL, 0x4444ULL};
    FlowTableConfig cfg;
    cfg.max_embryonic_flows = 4;
    cfg.embryonic_timeout_us = 2'000'000ULL;
    cfg.max_clock_forward_jump_us = 60'000'000ULL;  // 60s upper bound
    FlowTable table(cfg, sip_key, nullptr);

    // 1. Normal SYN at t = 1s -> creates embryonic flow expiring at t = 3s.
    auto syn1 = build_tcp_pkt("10.1.0.10", "10.2.0.10", 30001, 80, 100, 0,
                              true, false, false, false, false, {}, 1'000'000ULL);
    ASSERT_NE(table.on_packet(to_slot(syn1, sip_key)), nullptr);
    EXPECT_EQ(table.current_now_us(), 1'000'000ULL);
    EXPECT_EQ(table.stats().active_embryonic, 1U);

    // 2. Malicious/corrupted future timestamp (+10,000s) -> rejected without advancing watermark!
    auto future_syn = build_tcp_pkt("10.1.0.11", "10.2.0.10", 30002, 80, 200, 0,
                                    true, false, false, false, false, {}, 10'001'000'000ULL);
    ASSERT_NE(table.on_packet(to_slot(future_syn, sip_key)), nullptr);
    EXPECT_EQ(table.stats().clock_forward_jumps, 1U);
    EXPECT_EQ(table.stats().clock_regressions, 0U);
    EXPECT_EQ(table.current_now_us(), 1'000'000ULL);

    // 3. Subsequent normal packet at t = 3.5s -> timing wheel advances cleanly and expires BOTH flows!
    auto normal_syn = build_tcp_pkt("10.1.0.12", "10.2.0.10", 30003, 80, 300, 0,
                                    true, false, false, false, false, {}, 3'500'000ULL);
    ASSERT_NE(table.on_packet(to_slot(normal_syn, sip_key)), nullptr);
    EXPECT_EQ(table.stats().clock_regressions, 0U);
    EXPECT_EQ(table.current_now_us(), 3'500'000ULL);
    EXPECT_EQ(table.stats().expired_embryonic, 2U);
    EXPECT_EQ(table.stats().active_embryonic, 1U);
}

// Grok A4 #2: RST on an Established TCP flow releases immediately back to established_pool_ (no 10s TimeWait).
TEST(GrokA3AndM4Test, EstablishedRstReleasesImmediatelyWithoutEnteringTimeWait) {
    const SipHashKey sip_key{0x5555ULL, 0x6666ULL};
    FlowTableConfig cfg;
    cfg.max_embryonic_flows = 16;
    cfg.max_established_flows = 8;
    cfg.time_wait_us = 10'000'000ULL;
    FlowTable table(cfg, sip_key, nullptr);

    // 100 rapid handshakes + RST inside 1 second against an 8-slot established pool:
    // If RST entered 10s TimeWait, slot 9 would fail with dropped_promotion_pool_full!
    for (uint32_t i = 0; i < 100; ++i) {
        const uint16_t sport = static_cast<uint16_t>(40000 + i);
        const uint64_t t = 1'000'000ULL + i * 5'000ULL;
        auto syn = build_tcp_pkt("10.5.0.1", "10.6.0.1", sport, 443, 100, 0,
                                 true, false, false, false, false, {}, t);
        auto synack = build_tcp_pkt("10.6.0.1", "10.5.0.1", 443, sport, 200, 101,
                                    true, true, false, false, false, {}, t + 1'000ULL);
        PacketSlot rst_slot = to_slot(syn, sip_key);
        rst_slot.timestamp_us = t + 2'000ULL;
        rst_slot.tcp_flags.syn = 0;
        rst_slot.tcp_flags.rst = 1;

        ASSERT_NE(table.on_packet(to_slot(syn, sip_key)), nullptr);
        FlowEntry* est = table.on_packet(to_slot(synack, sip_key));
        ASSERT_NE(est, nullptr);
        ASSERT_EQ(est->state, FlowState::Established);
        EXPECT_EQ(table.on_packet(rst_slot), nullptr);
    }

    EXPECT_EQ(table.stats().closed_established_rst, 100U);
    EXPECT_EQ(table.stats().active_time_wait, 0U);
    EXPECT_EQ(table.stats().entered_time_wait, 0U);
    EXPECT_EQ(table.stats().dropped_promotion_pool_full, 0U);
    EXPECT_EQ(table.established_pool_free(), 8U);
}

// Grok A4 #3: Embryonic flow deferred when established_pool_ is full retries promotion on later packets.
TEST(GrokA3AndM4Test, EmbryonicRetriesPromotionAndClassifiesAfterEstablishedPoolFrees) {
    NdpiModule mod;
    const SipHashKey sip_key{0x7777ULL, 0x8888ULL};
    FlowTableConfig cfg;
    cfg.max_embryonic_flows = 8;
    cfg.max_established_flows = 1;  // Single slot to force transient promotion contention
    FlowTable table(cfg, sip_key, &mod);

    // 1. Flow A occupies the sole established slot.
    auto a_syn = build_tcp_pkt("10.7.0.1", "10.8.0.1", 41001, 80, 100, 0,
                               true, false, false, false, false, {}, 1'000'000ULL);
    auto a_synack = build_tcp_pkt("10.8.0.1", "10.7.0.1", 80, 41001, 200, 101,
                                  true, true, false, false, false, {}, 1'010'000ULL);
    ASSERT_NE(table.on_packet(to_slot(a_syn, sip_key)), nullptr);
    FlowEntry* a_est = table.on_packet(to_slot(a_synack, sip_key));
    ASSERT_NE(a_est, nullptr);
    ASSERT_EQ(a_est->state, FlowState::Established);
    EXPECT_EQ(table.established_pool_free(), 0U);

    // 2. Flow B completes SYN + SYN-ACK while established pool is full -> stays Embryonic with saw_reverse_syn_ack=true.
    auto b_syn = build_tcp_pkt("10.7.0.2", "10.8.0.2", 41002, 80, 100, 0,
                               true, false, false, false, false, {}, 1'020'000ULL);
    auto b_synack = build_tcp_pkt("10.8.0.2", "10.7.0.2", 80, 41002, 200, 101,
                                  true, true, false, false, false, {}, 1'030'000ULL);
    ASSERT_NE(table.on_packet(to_slot(b_syn, sip_key)), nullptr);
    FlowEntry* b_deferred = table.on_packet(to_slot(b_synack, sip_key));
    ASSERT_NE(b_deferred, nullptr);
    EXPECT_EQ(b_deferred->state, FlowState::Embryonic);
    EXPECT_TRUE(b_deferred->saw_reverse_syn_ack);
    EXPECT_EQ(table.stats().dropped_promotion_pool_full, 1U);

    // 3. Flow A closes via RST -> established pool immediately frees up.
    PacketSlot a_rst = to_slot(a_syn, sip_key);
    a_rst.timestamp_us = 1'040'000ULL;
    a_rst.tcp_flags.syn = 0;
    a_rst.tcp_flags.rst = 1;
    EXPECT_EQ(table.on_packet(a_rst), nullptr);
    EXPECT_EQ(table.established_pool_free(), 1U);

    // 4. Flow B sends subsequent HTTP GET packet (ACK+PSH, no SYN-ACK retransmit) ->
    //    retries promotion into Established AND immediately classifies HTTP Host!
    const std::string req = "GET /recover HTTP/1.1\r\nHost: retry.promo.test\r\n\r\n";
    std::vector<uint8_t> req_bytes(req.begin(), req.end());
    auto b_get = build_tcp_pkt("10.7.0.2", "10.8.0.2", 41002, 80, 101, 201,
                               false, true, false, true, false, req_bytes, 1'050'000ULL);
    FlowEntry* b_promoted = table.on_packet(to_slot(b_get, sip_key));
    ASSERT_NE(b_promoted, nullptr);
    EXPECT_EQ(b_promoted->state, FlowState::Established);
    EXPECT_EQ(table.stats().promoted_to_established, 2U);
    EXPECT_TRUE(NdpiModule::is_http_proto(b_promoted->ndpi_master_proto, b_promoted->ndpi_app_proto));
    EXPECT_STREQ(b_promoted->http_host.data(), "retry.promo.test");
}

}  // namespace
}  // namespace netguard
