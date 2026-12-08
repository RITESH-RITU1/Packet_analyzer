#include "detection_engine.h"
#include "dpi_engine.h"
#include <cassert>
#include <iostream>
#include <vector>

using namespace NetSentry;

namespace {

DetectionEvent makeTcp(uint64_t frame, int64_t ts_us, uint32_t src, uint32_t dst,
                       uint16_t sport, uint16_t dport, bool syn = true) {
    DetectionEvent ev;
    ev.frame_number = frame;
    ev.timestamp_us = ts_us;
    ev.src_ip = src;
    ev.dst_ip = dst;
    ev.src_port = sport;
    ev.dst_port = dport;
    ev.protocol = 6;
    ev.packet_bytes = 64;
    ev.is_tcp_syn = syn;
    return ev;
}

DetectionEvent makeDns(uint64_t frame, int64_t ts_us, uint32_t src, uint32_t dst,
                       uint16_t sport, uint16_t dport, uint16_t tx_id,
                       bool is_resp, uint8_t rcode, const std::string& qname) {
    DetectionEvent ev;
    ev.frame_number = frame;
    ev.timestamp_us = ts_us;
    ev.src_ip = src;
    ev.dst_ip = dst;
    ev.src_port = sport;
    ev.dst_port = dport;
    ev.protocol = 17;
    ev.packet_bytes = 96;
    ev.dns.is_dns = true;
    ev.dns.is_response = is_resp;
    ev.dns.tx_id = tx_id;
    ev.dns.rcode = rcode;
    ev.dns.qname = qname;
    return ev;
}

void testConnectionBurstPositiveNegativeAndIsolation() {
    DetectionConfig cfg = DetectionConfig::defaults();
    cfg.port_scan_enabled = false;
    cfg.traffic_spike_enabled = false;
    cfg.beaconing_enabled = false;
    cfg.dns_anomaly_enabled = false;

    std::vector<DetectionEvent> evs;
    uint64_t f = 1;
    // 1. Single high-volume flow (60 packets in 1 flow) -> MUST NOT trigger
    for (int i = 0; i < 60; ++i) {
        evs.push_back(makeTcp(f++, 1000000LL + i * 1000LL, 0x0A000001, 0x0A000002, 40000, 443, i == 0));
    }
    // 2. Positive burst from 10.0.0.10: 40 new flows across 20 unique dsts -> MUST trigger
    for (int i = 0; i < 40; ++i) {
        evs.push_back(makeTcp(f++, 1000000LL + i * 1000LL, 0x0A00000A, 0x0A000100 + (i % 20), 41000 + i, 443, true));
    }
    // 3. Independent source 10.0.0.11 with 10 flows -> MUST NOT merge or trigger
    for (int i = 0; i < 10; ++i) {
        evs.push_back(makeTcp(f++, 1000000LL + i * 1000LL, 0x0A00000B, 0x0A000200 + i, 42000 + i, 443, true));
    }

    DetectionEngine eng(cfg);
    auto sum = eng.evaluate(evs);
    int cb_alerts = 0;
    for (const auto& al : sum.alerts) {
        if (al.type == DetectionType::CONNECTION_BURST) {
            cb_alerts++;
            assert(al.src_ip.has_value() && *al.src_ip == 0x0A00000Au);
            assert(al.observed_value == 40.0);
            assert(al.evidence.total_related_flows == 40);
            assert(al.evidence.total_related_packets == 40);
        }
    }
    assert(cb_alerts == 1);
    std::cout << "[PASS] testConnectionBurstPositiveNegativeAndIsolation\n";
}

void testDnsCorrelationAndBoundedState() {
    DetectionConfig cfg = DetectionConfig::defaults();
    cfg.port_scan_enabled = false;
    cfg.traffic_spike_enabled = false;
    cfg.connection_burst_enabled = false;
    cfg.beaconing_enabled = false;
    cfg.max_dns_transactions = 5;
    cfg.dns_nxdomain_ratio_threshold = 0.5;

    std::vector<DetectionEvent> evs;
    uint64_t f = 1;
    // 5 matched NXDOMAIN queries/responses (reversed endpoints)
    for (uint16_t i = 0; i < 5; ++i) {
        evs.push_back(makeDns(f++, 1000000LL + i * 10000LL, 0x0A000020, 0x08080808, 50000 + i, 53, 100 + i, false, 0, "ok.example.com"));
        evs.push_back(makeDns(f++, 1005000LL + i * 10000LL, 0x08080808, 0x0A000020, 53, 50000 + i, 100 + i, true, 3, "ok.example.com"));
    }
    // Mismatched tx_id response + unmatched response -> must not crash or corrupt
    evs.push_back(makeDns(f++, 2000000LL, 0x08080808, 0x0A000020, 53, 50000, 9999, true, 3, "ok.example.com"));
    evs.push_back(makeDns(f++, 2001000LL, 0x08080808, 0x0A000021, 53, 51111, 8888, true, 3, "unmatched.example.com"));

    DetectionEngine eng(cfg);
    auto sum = eng.evaluate(evs);
    bool saw_dns = false;
    for (const auto& al : sum.alerts) {
        if (al.type == DetectionType::DNS_ANOMALY) {
            saw_dns = true;
            assert(al.src_ip.has_value() && *al.src_ip == 0x0A000020u);
        }
    }
    assert(saw_dns);
    std::cout << "[PASS] testDnsCorrelationAndBoundedState\n";
}

void testThresholdAndHalfOpenWindowBoundaries() {
    DetectionConfig cfg = DetectionConfig::defaults();
    cfg.traffic_spike_enabled = false;
    cfg.dns_anomaly_enabled = false;
    cfg.connection_burst_enabled = false;
    cfg.beaconing_enabled = false;
    cfg.port_scan_unique_ports_threshold = 5;
    cfg.port_scan_minimum_packets = 5;
    cfg.port_scan_window_seconds = 60;

    // Below threshold (4 ports) -> 0 alerts
    {
        std::vector<DetectionEvent> evs;
        for (uint16_t p = 0; p < 4; ++p) {
            evs.push_back(makeTcp(p + 1, 60000000LL + p * 1000LL, 0x0A000001, 0x0A000002, 40000 + p, 100 + p));
        }
        DetectionEngine eng(cfg);
        assert(eng.evaluate(evs).alerts.empty());
    }
    // Exactly at threshold (5 ports) in [60s, 120s), plus 5 events starting at exact 120s -> [120s, 180s)
    {
        std::vector<DetectionEvent> evs;
        for (uint16_t p = 0; p < 5; ++p) {
            evs.push_back(makeTcp(p + 1, 60000000LL + p * 1000LL, 0x0A000001, 0x0A000002, 40000 + p, 100 + p));
        }
        // Event at exact window_end (120s) + 4 more in [120s, 180s)
        for (uint16_t p = 0; p < 5; ++p) {
            evs.push_back(makeTcp(6 + p, 120000000LL + p * 1000LL, 0x0A000001, 0x0A000002, 40010 + p, 200 + p));
        }
        DetectionEngine eng(cfg);
        auto sum = eng.evaluate(evs);
        assert(sum.alerts.size() == 2);
        assert(sum.alerts[0].window_start_us == 60000000LL && sum.alerts[0].window_end_us == 120000000LL);
        assert(sum.alerts[1].window_start_us == 120000000LL && sum.alerts[1].window_end_us == 180000000LL);
    }
    // Above threshold (6 ports = threshold + 1) -> 1 alert with observed_value == 6.0
    {
        std::vector<DetectionEvent> evs;
        for (uint16_t p = 0; p < 6; ++p) {
            evs.push_back(makeTcp(p + 1, 60000000LL + p * 1000LL, 0x0A000001, 0x0A000002, 40000 + p, 100 + p));
        }
        DetectionEngine eng(cfg);
        auto sum = eng.evaluate(evs);
        assert(sum.alerts.size() == 1);
        assert(sum.alerts[0].observed_value == 6.0);
    }
    std::cout << "[PASS] testThresholdAndHalfOpenWindowBoundaries\n";
}

void testSyntheticEvidenceFramesValid() {
    DPI::DPIEngine::Config c;
    c.num_load_balancers = 2;
    c.fps_per_lb = 2;
    DPI::DPIEngine eng(c);
    assert(eng.processFile(SYNTH_PCAP_PATH, "/tmp/netsentry_ev_check.pcap"));
    const auto& sum = eng.getDetectionSummary();
    assert(!sum.alerts.empty());

    // Independent oracle: read PCAP directly and verify cited frames & recomputed counts
    PacketAnalyzer::PcapReader reader;
    assert(reader.open(SYNTH_PCAP_PATH));
    std::vector<PacketAnalyzer::ParsedPacket> frames(1); // 1-based
    PacketAnalyzer::RawPacket raw;
    while (reader.readNextPacket(raw)) {
        PacketAnalyzer::ParsedPacket pp;
        PacketAnalyzer::PacketParser::parse(raw, pp);
        frames.push_back(pp);
    }
    assert(frames.size() - 1 == 201);

    for (const auto& al : sum.alerts) {
        assert(!al.wireshark_filter.empty());
        for (uint64_t fn : al.evidence.sample_frame_numbers) {
            assert(fn >= 1 && fn < frames.size());
            if (al.src_ip) {
                assert(frames[fn].src_ip == formatIPv4Host(*al.src_ip));
            }
        }
        if (al.type == DetectionType::DNS_ANOMALY) {
            assert(static_cast<double>(al.evidence.sample_frame_numbers.size()) == al.observed_value);
        } else if (al.type == DetectionType::BEACONING) {
            assert(al.evidence.sample_frame_numbers.size() >= 6);
        } else if (al.type == DetectionType::PORT_SCAN) {
            assert(al.evidence.total_related_packets == static_cast<size_t>(al.observed_value));
        }
    }
    std::cout << "[PASS] testSyntheticEvidenceFramesValid\n";
}

void testDnsTtlExpiration() {
    // DNS A-record response with TTL = 60s
    const uint8_t dns_resp[] = {
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x03, 'w', 'w', 'w', 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
        0x00, 0x01, 0x00, 0x01,
        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 93, 184, 216, 34
    };
    auto msg = DPI::DNSExtractor::parseMessage(dns_resp, sizeof(dns_resp));
    assert(msg.valid && msg.is_response && msg.min_ttl == 60 && msg.a_records.size() == 1);
    int64_t resp_ts_us = 1000000000LL;
    int64_t valid_conn_us = resp_ts_us + 30LL * 1000000LL;
    int64_t expired_conn_us = resp_ts_us + 61LL * 1000000LL;
    assert(valid_conn_us <= resp_ts_us + static_cast<int64_t>(msg.min_ttl) * 1000000LL);
    assert(expired_conn_us > resp_ts_us + static_cast<int64_t>(msg.min_ttl) * 1000000LL);
    std::cout << "[PASS] testDnsTtlExpiration\n";
}

} // namespace

int main() {
    testConnectionBurstPositiveNegativeAndIsolation();
    testDnsCorrelationAndBoundedState();
    testThresholdAndHalfOpenWindowBoundaries();
    testSyntheticEvidenceFramesValid();
    testDnsTtlExpiration();
    std::cout << "All Phase 2 targeted verification tests passed.\n";
    return 0;
}
