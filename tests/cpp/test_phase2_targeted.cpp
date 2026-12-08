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
    // Exactly at threshold (5 ports), with 6th packet on exact window_end (120s) -> belongs to next window
    {
        std::vector<DetectionEvent> evs;
        for (uint16_t p = 0; p < 5; ++p) {
            evs.push_back(makeTcp(p + 1, 60000000LL + p * 1000LL, 0x0A000001, 0x0A000002, 40000 + p, 100 + p));
        }
        evs.push_back(makeTcp(6, 120000000LL, 0x0A000001, 0x0A000002, 40005, 105));
        DetectionEngine eng(cfg);
        auto sum = eng.evaluate(evs);
        assert(sum.alerts.size() == 1);
        assert(sum.alerts[0].window_start_us == 60000000LL);
        assert(sum.alerts[0].window_end_us == 120000000LL);
        assert(sum.alerts[0].observed_value == 5.0);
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
    for (const auto& al : sum.alerts) {
        assert(!al.wireshark_filter.empty());
        for (uint64_t fn : al.evidence.sample_frame_numbers) {
            assert(fn >= 1 && fn <= 201);
        }
    }
    std::cout << "[PASS] testSyntheticEvidenceFramesValid\n";
}

} // namespace

int main() {
    testConnectionBurstPositiveNegativeAndIsolation();
    testDnsCorrelationAndBoundedState();
    testThresholdAndHalfOpenWindowBoundaries();
    testSyntheticEvidenceFramesValid();
    std::cout << "All Phase 2 targeted verification tests passed.\n";
    return 0;
}
