#include "detection_engine.h"
#include "sni_extractor.h"
#include <cassert>
#include <cmath>
#include <iostream>
#include <vector>

using namespace NetSentry;

namespace {

DetectionEvent makeTcp(uint64_t frame, int64_t ts_us, uint32_t src, uint32_t dst,
                       uint16_t sport, uint16_t dport, bool syn = true, uint32_t bytes = 64) {
    DetectionEvent ev;
    ev.frame_number = frame;
    ev.timestamp_us = ts_us;
    ev.src_ip = src;
    ev.dst_ip = dst;
    ev.src_port = sport;
    ev.dst_port = dport;
    ev.protocol = 6;
    ev.packet_bytes = bytes;
    ev.is_tcp_syn = syn;
    return ev;
}

void testPortScanSingleAndMultiTargetAndAllowlist() {
    DetectionConfig cfg = DetectionConfig::defaults();
    cfg.port_scan_unique_ports_threshold = 5;
    cfg.port_scan_minimum_packets = 5;
    IPv4Cidr allow;
    assert(parseIPv4Cidr("10.0.0.250/32", allow));
    cfg.authorised_scanners.push_back(allow);

    std::vector<DetectionEvent> evs;
    uint64_t f = 1;
    // Single-target scan from 10.0.0.50 -> 10.0.0.200
    for (uint16_t p = 100; p < 106; ++p) {
        evs.push_back(makeTcp(f++, 1000000000LL + p * 1000LL, 0x0A000032, 0x0A0000C8, 40000 + p, p));
    }
    // Multi-target scan from 10.0.0.51 -> 10.0.0.201..206
    for (uint16_t i = 0; i < 6; ++i) {
        evs.push_back(makeTcp(f++, 1000000000LL + i * 1000LL, 0x0A000033, 0x0A0000C9 + i, 41000 + i, 80 + i));
    }
    // Allowlisted scanner 10.0.0.250
    for (uint16_t p = 200; p < 206; ++p) {
        evs.push_back(makeTcp(f++, 1000000000LL + p * 1000LL, 0x0A0000FA, 0x0A0000C8, 42000 + p, p));
    }

    DetectionEngine eng(cfg);
    auto sum = eng.evaluate(evs);

    int ps_count = 0;
    bool saw_single = false, saw_multi = false, saw_allow = false;
    for (const auto& al : sum.alerts) {
        if (al.type != DetectionType::PORT_SCAN) continue;
        ps_count++;
        if (al.src_ip == 0x0A000032u) {
            assert(al.dst_ip.has_value() && *al.dst_ip == 0x0A0000C8u);
            assert(!al.allowlisted);
            saw_single = true;
        } else if (al.src_ip == 0x0A000033u) {
            assert(!al.dst_ip.has_value()); // Multi-target must have dst_ip == null
            assert(al.evidence.unique_dst_ips.size() == 6);
            saw_multi = true;
        } else if (al.src_ip == 0x0A0000FAu) {
            assert(al.allowlisted);
            assert(al.severity == Severity::LOW);
            saw_allow = true;
        }
    }
    assert(ps_count == 3 && saw_single && saw_multi && saw_allow);
    std::cout << "[PASS] testPortScanSingleAndMultiTargetAndAllowlist\n";
}

void testTrafficSpikeZeroMadAndWarmup() {
    DetectionConfig cfg = DetectionConfig::defaults();
    cfg.traffic_spike_bucket_seconds = 10;
    cfg.traffic_spike_warmup_buckets = 3;
    cfg.traffic_spike_minimum_packets = 10;
    cfg.traffic_spike_minimum_bytes = 1000;
    cfg.traffic_spike_minimum_new_flows = 10;

    // 3 identical warmup buckets (MAD == 0), then 1 spike bucket (>= 10 packets)
    std::vector<DetectionEvent> evs;
    uint64_t f = 1;
    for (int b = 0; b < 3; ++b) {
        for (int i = 0; i < 2; ++i) {
            uint16_t sp = static_cast<uint16_t>(1000 + f);
            evs.push_back(makeTcp(f++, (b * 10 + i) * 1000000LL, 0x0A000001, 0x0A000002, sp, 80, true, 100));
        }
    }
    for (int i = 0; i < 12; ++i) {
        uint16_t sp = static_cast<uint16_t>(2000 + f);
        evs.push_back(makeTcp(f++, 30 * 1000000LL + i * 1000LL, 0x0A000001, 0x0A000002, sp, 80, true, 100));
    }

    DetectionEngine eng(cfg);
    auto sum = eng.evaluate(evs);
    bool found_spike = false;
    for (const auto& al : sum.alerts) {
        if (al.type == DetectionType::TRAFFIC_SPIKE) found_spike = true;
    }
    assert(found_spike);
    std::cout << "[PASS] testTrafficSpikeZeroMadAndWarmup\n";
}

void testBeaconingAndDnsAndOutbound() {
    DetectionConfig cfg = DetectionConfig::defaults();
    cfg.beaconing_minimum_connections = 5;
    cfg.beaconing_minimum_interval_seconds = 5;
    cfg.beaconing_minimum_observation_seconds = 20;
    cfg.beaconing_maximum_cv = 0.15;

    IPv4Cidr intl;
    assert(parseIPv4Cidr("10.0.0.0/8", intl));
    cfg.internal_cidrs.push_back(intl);
    cfg.unusual_outbound_minimum_bytes_threshold = 500;

    std::vector<DetectionEvent> evs;
    uint64_t f = 1;
    // 5 periodic connections every 10s (ephemeral src_port varies)
    for (int i = 0; i < 5; ++i) {
        evs.push_back(makeTcp(f++, (100 + i * 10) * 1000000LL, 0x0A000005, 0xC633642A, 40000 + i, 8443, true, 200));
    }

    // DNS compression loop safety test
    const uint8_t loop_dns[] = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01
    };
    auto dmsg = DPI::DNSExtractor::parseMessage(loop_dns, sizeof(loop_dns));
    assert(!dmsg.valid);

    // Entropy test: ordinary word vs random
    assert(DetectionEngine::computeLabelEntropy("example") < 2.6);
    assert(DetectionEngine::computeLabelEntropy("a8f9k2m7q4z1x6p3") > 3.5);

    DetectionEngine eng(cfg);
    auto sum = eng.evaluate(evs);
    bool found_beacon = false, found_outbound = false;
    for (const auto& al : sum.alerts) {
        if (al.type == DetectionType::BEACONING) found_beacon = true;
        if (al.type == DetectionType::UNUSUAL_OUTBOUND) found_outbound = true;
    }
    assert(found_beacon && found_outbound);
    std::cout << "[PASS] testBeaconingAndDnsAndOutbound\n";
}

} // namespace

int main() {
    testPortScanSingleAndMultiTargetAndAllowlist();
    testTrafficSpikeZeroMadAndWarmup();
    testBeaconingAndDnsAndOutbound();
    std::cout << "All detection rule tests passed.\n";
    return 0;
}
