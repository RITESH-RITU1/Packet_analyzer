#include "detection_engine.h"
#include <cassert>
#include <cstdio>
#include <fstream>
#include <iostream>

using namespace NetSentry;

namespace {

void testConfigValidation() {
    DetectionConfig cfg;
    std::vector<std::string> warnings;
    std::string err;

    const std::string bad_path = "/tmp/netsentry_bad_cfg.conf";
    {
        std::ofstream out(bad_path);
        out << "[port_scan]\nwindow_seconds=0\n";
    }
    assert(!cfg.loadFromFile(bad_path, warnings, err));
    std::remove(bad_path.c_str());

    const std::string bad_cidr = "/tmp/netsentry_bad_cidr.conf";
    {
        std::ofstream out(bad_cidr);
        out << "[network]\ninternal_cidrs=999.0.0.1/24\n";
    }
    assert(!cfg.loadFromFile(bad_cidr, warnings, err));
    std::remove(bad_cidr.c_str());

    std::cout << "[PASS] testConfigValidation\n";
}

void testLateEventsAndWindowBoundaries() {
    DetectionConfig cfg = DetectionConfig::defaults();
    cfg.out_of_order_tolerance_ms = 2000; // 2s

    std::vector<DetectionEvent> evs;
    // Frame 1 at t=10s
    DetectionEvent e1;
    e1.frame_number = 1;
    e1.timestamp_us = 10000000LL;
    e1.src_ip = 0x0A000001;
    e1.dst_ip = 0x0A000002;
    e1.protocol = 6;
    evs.push_back(e1);

    // Frame 2 at t=5s (5s behind high-water 10s > 2s tolerance => late_events == 1)
    DetectionEvent e2 = e1;
    e2.frame_number = 2;
    e2.timestamp_us = 5000000LL;
    evs.push_back(e2);

    // Frame 3 at t=9s (1s behind high-water 10s <= 2s tolerance => not late)
    DetectionEvent e3 = e1;
    e3.frame_number = 3;
    e3.timestamp_us = 9000000LL;
    evs.push_back(e3);

    DetectionEngine eng(cfg);
    auto sum = eng.evaluate(evs);
    assert(sum.late_events == 1);

    // Fingerprint determinism
    auto fp1 = computeFingerprint(DetectionType::PORT_SCAN, "port_scan", 0x0A000001, std::nullopt, 0, 60000000);
    auto fp2 = computeFingerprint(DetectionType::PORT_SCAN, "port_scan", 0x0A000001, std::nullopt, 0, 60000000);
    auto fp3 = computeFingerprint(DetectionType::PORT_SCAN, "port_scan", 0x0A000002, std::nullopt, 0, 60000000);
    assert(fp1 == fp2);
    assert(fp1 != fp3);

    std::cout << "[PASS] testLateEventsAndWindowBoundaries\n";
}

} // namespace

int main() {
    testConfigValidation();
    testLateEventsAndWindowBoundaries();
    std::cout << "All config and timestamp tests passed.\n";
    return 0;
}
