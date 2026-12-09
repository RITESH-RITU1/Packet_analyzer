#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace NetSentry {

enum class DetectionType {
    PORT_SCAN,
    TRAFFIC_SPIKE,
    DNS_ANOMALY,
    CONNECTION_BURST,
    BEACONING,
    UNUSUAL_OUTBOUND
};

enum class RuleStatus {
    EVALUATED,
    INSUFFICIENT_DATA,
    DISABLED,
    UNAVAILABLE
};

enum class Severity {
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
};

inline const char* detectionTypeToString(DetectionType type) {
    switch (type) {
        case DetectionType::PORT_SCAN:        return "PORT_SCAN";
        case DetectionType::TRAFFIC_SPIKE:    return "TRAFFIC_SPIKE";
        case DetectionType::DNS_ANOMALY:      return "DNS_ANOMALY";
        case DetectionType::CONNECTION_BURST: return "CONNECTION_BURST";
        case DetectionType::BEACONING:        return "BEACONING";
        case DetectionType::UNUSUAL_OUTBOUND: return "UNUSUAL_OUTBOUND";
    }
    return "UNKNOWN";
}

inline const char* ruleStatusToString(RuleStatus status) {
    switch (status) {
        case RuleStatus::EVALUATED:         return "EVALUATED";
        case RuleStatus::INSUFFICIENT_DATA: return "INSUFFICIENT_DATA";
        case RuleStatus::DISABLED:          return "DISABLED";
        case RuleStatus::UNAVAILABLE:       return "UNAVAILABLE";
    }
    return "UNKNOWN";
}

inline const char* severityToString(Severity sev) {
    switch (sev) {
        case Severity::LOW:      return "LOW";
        case Severity::MEDIUM:   return "MEDIUM";
        case Severity::HIGH:     return "HIGH";
        case Severity::CRITICAL: return "CRITICAL";
    }
    return "UNKNOWN";
}

struct IPv4Cidr {
    uint32_t network = 0;   // Host byte order
    uint32_t mask = 0;      // Host byte order
    uint8_t prefix_len = 0;
    std::string raw;

    bool contains(uint32_t ip_host_order) const {
        return (ip_host_order & mask) == network;
    }
};

struct DnsSummary {
    bool is_dns = false;
    bool is_response = false;
    uint16_t tx_id = 0;
    uint8_t rcode = 0;
    uint16_t qtype = 0;
    std::string qname;
    std::vector<uint32_t> a_records; // Host byte order IPv4
    uint32_t min_ttl = 0;
    bool truncated = false;
    bool malformed = false;
};

// Lightweight immutable event emitted per packet for deterministic central detection.
struct DetectionEvent {
    uint64_t frame_number = 0;   // 1-based capture frame number
    int64_t timestamp_us = 0;    // Epoch microseconds UTC
    uint64_t flow_id = 0;        // Deterministic flow ID (assigned by first-seen frame)
    uint32_t src_ip = 0;         // Host byte order IPv4
    uint32_t dst_ip = 0;         // Host byte order IPv4
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t protocol = 0;        // 6 = TCP, 17 = UDP
    uint8_t tcp_flags = 0;
    uint32_t packet_bytes = 0;   // Captured packet bytes
    uint32_t payload_bytes = 0;
    bool is_tcp_syn = false;
    bool is_tcp_ack = false;
    bool is_tcp_rst = false;
    bool is_tcp_fin = false;
    bool is_new_flow = false;    // True for first packet of a flow in capture order
    DnsSummary dns;
};

struct DetectionEvidence {
    std::string summary;
    std::vector<std::string> metrics; // Key=value pairs
    std::vector<uint32_t> unique_dst_ips;
    std::vector<uint16_t> unique_dst_ports;
    std::vector<uint64_t> related_flow_ids;
    std::vector<uint64_t> sample_frame_numbers;
    size_t total_related_flows = 0;
    size_t total_related_packets = 0;
    bool evidence_truncated = false;
};

struct DetectionAlert {
    std::string alert_id;
    std::string fingerprint;
    DetectionType type = DetectionType::PORT_SCAN;
    Severity severity = Severity::LOW;
    std::string rule_name;
    int64_t timestamp_us = 0;       // End of observation window
    int64_t window_start_us = 0;    // Inclusive
    int64_t window_end_us = 0;      // Exclusive
    std::optional<uint32_t> src_ip;
    std::optional<uint32_t> dst_ip; // Null when multi-target
    double threshold = 0.0;
    double observed_value = 0.0;
    std::optional<double> confidence; // Null unless meaningfully calculated
    DetectionEvidence evidence;
    std::string explanation;
    std::vector<std::string> recommended_steps;
    std::string wireshark_filter;
    bool allowlisted = false;
    std::string allowlist_entry;
    std::string detection_source = "ENGINE_RULE";
};

struct RuleResult {
    DetectionType type = DetectionType::PORT_SCAN;
    RuleStatus status = RuleStatus::EVALUATED;
    std::string reason;
    size_t evaluated_events = 0;
    size_t alerts_generated = 0;
};

struct FlowSummary {
    uint64_t flow_id = 0;
    uint32_t src_ip = 0;
    uint32_t dst_ip = 0;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t protocol = 0;
    uint64_t packets = 0;
    uint64_t bytes = 0;
    std::string application;
};

struct TimeSeriesPoint {
    int64_t bucket_start_us = 0;
    uint64_t packets = 0;
    uint64_t bytes = 0;
};

struct DetectionSummary {
    std::vector<RuleResult> rule_results;
    std::vector<DetectionAlert> alerts;
    std::vector<FlowSummary> flows;
    std::vector<TimeSeriesPoint> time_series;
    bool flows_truncated = false;
    size_t late_events = 0;
    size_t evicted_events = 0;
    size_t truncated_alerts = 0;
    size_t total_flows_observed = 0;
    bool dns_over_tcp_supported = false;
};

// Formatting & hashing helpers
std::string formatIPv4Host(uint32_t ip_host_order);
bool parseIPv4Host(const std::string& text, uint32_t& out_ip);
bool parseIPv4Cidr(const std::string& text, IPv4Cidr& out_cidr);
std::string computeFingerprint(DetectionType type,
                               const std::string& rule_name,
                               const std::optional<uint32_t>& src_ip,
                               const std::optional<uint32_t>& dst_ip,
                               int64_t window_start_us,
                               int64_t window_end_us);

} // namespace NetSentry
