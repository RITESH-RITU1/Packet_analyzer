#include "dpi_engine.h"
#include <cassert>
#include <cstdio>
#include <iostream>

using namespace DPI;
using namespace NetSentry;

int main() {
    const std::string out1 = "/tmp/netsentry_int_1x1.pcap";
    const std::string out2 = "/tmp/netsentry_int_2x2.pcap";

    DPIEngine::Config c1;
    c1.num_load_balancers = 1;
    c1.fps_per_lb = 1;
    DPIEngine e1(c1);
    assert(e1.processFile(SYNTH_PCAP_PATH, out1));

    DPIEngine::Config c2;
    c2.num_load_balancers = 2;
    c2.fps_per_lb = 2;
    DPIEngine e2(c2);
    assert(e2.processFile(SYNTH_PCAP_PATH, out2));

    const auto& s1 = e1.getDetectionSummary();
    const auto& s2 = e2.getDetectionSummary();

    assert(s1.total_flows_observed == s2.total_flows_observed);
    assert(s1.late_events == s2.late_events);
    assert(s1.alerts.size() == s2.alerts.size());
    for (size_t i = 0; i < s1.alerts.size(); ++i) {
        assert(s1.alerts[i].fingerprint == s2.alerts[i].fingerprint);
        assert(s1.alerts[i].observed_value == s2.alerts[i].observed_value);
        assert(s1.alerts[i].evidence.sample_frame_numbers == s2.alerts[i].evidence.sample_frame_numbers);
    }

    // Verify UNUSUAL_OUTBOUND is UNAVAILABLE when internal_cidrs is empty
    bool outbound_unavail = false;
    for (const auto& rr : s1.rule_results) {
        if (rr.type == DetectionType::UNUSUAL_OUTBOUND && rr.status == RuleStatus::UNAVAILABLE) {
            outbound_unavail = true;
        }
    }
    assert(outbound_unavail);

    std::remove(out1.c_str());
    std::remove(out2.c_str());
    std::cout << "[PASS] test_detection_integration (alerts=" << s1.alerts.size()
              << ", flows=" << s1.total_flows_observed << ")\n";
    return 0;
}
