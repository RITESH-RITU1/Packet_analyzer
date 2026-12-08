#pragma once

#include "detection_config.h"
#include "detection_types.h"
#include <mutex>
#include <string>
#include <vector>

namespace NetSentry {

class DetectionEngine {
public:
    explicit DetectionEngine(DetectionConfig config = DetectionConfig::defaults());

    // Thread-safe event ingestion from workers or reader.
    void addEvent(DetectionEvent event);

    // Clear all ingested events and results.
    void reset();

    // Run deterministic merge + all enabled/available rules.
    DetectionSummary finalize();

    // Convenience: evaluate a batch of events.
    DetectionSummary evaluate(std::vector<DetectionEvent> events);

    const DetectionConfig& config() const { return config_; }

    // Print the NETSENTRY DETECTION REPORT section to stdout.
    static void printReport(const DetectionSummary& summary);

    // Shannon entropy over normalized lowercase alphanumeric label characters.
    static double computeLabelEntropy(const std::string& label);

private:
    DetectionConfig config_;
    std::mutex mutex_;
    std::vector<DetectionEvent> events_;
};

} // namespace NetSentry
