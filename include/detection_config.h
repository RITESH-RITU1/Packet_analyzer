#pragma once

#include "detection_types.h"
#include <string>
#include <vector>

namespace NetSentry {

struct DetectionConfig {
    // [general]
    bool enabled = true;
    size_t max_alerts = 10000;
    size_t max_evidence_packets = 20;
    int64_t out_of_order_tolerance_ms = 2000;
    size_t max_events_in_memory = 500000;
    size_t max_dns_transactions = 50000;
    int64_t dns_transaction_timeout_ms = 10000;

    // [network]
    std::vector<IPv4Cidr> internal_cidrs;
    std::vector<IPv4Cidr> authorised_scanners;
    std::vector<IPv4Cidr> benign_destinations;

    // [port_scan]
    bool port_scan_enabled = true;
    size_t port_scan_unique_ports_threshold = 30;
    size_t port_scan_unique_hosts_threshold = 10;
    int64_t port_scan_window_seconds = 60;
    size_t port_scan_minimum_packets = 30;

    // [traffic_spike]
    bool traffic_spike_enabled = true;
    int64_t traffic_spike_bucket_seconds = 10;
    size_t traffic_spike_minimum_packets = 100;
    size_t traffic_spike_minimum_bytes = 50000;
    size_t traffic_spike_minimum_new_flows = 20;
    double traffic_spike_multiplier = 5.0;
    size_t traffic_spike_warmup_buckets = 5;

    // [dns_anomaly]
    bool dns_anomaly_enabled = true;
    size_t dns_queries_threshold = 40;
    int64_t dns_window_seconds = 60;
    size_t dns_maximum_label_length = 50;
    size_t dns_minimum_repetitions = 10;
    double dns_entropy_threshold = 3.5;
    double dns_nxdomain_ratio_threshold = 0.5;
    size_t dns_unique_subdomains_threshold = 30;

    // [connection_burst]
    bool connection_burst_enabled = true;
    size_t connection_burst_new_flows_threshold = 40;
    int64_t connection_burst_window_seconds = 60;
    size_t connection_burst_unique_destinations_threshold = 15;

    // [beaconing]
    bool beaconing_enabled = true;
    size_t beaconing_minimum_connections = 6;
    int64_t beaconing_minimum_interval_seconds = 5;
    double beaconing_maximum_cv = 0.15;
    int64_t beaconing_minimum_observation_seconds = 60;

    // [unusual_outbound]
    bool unusual_outbound_enabled = true;
    uint64_t unusual_outbound_minimum_bytes_threshold = 1000000;
    int64_t unusual_outbound_window_seconds = 300;

    // [severity]
    double port_scan_high_multiplier = 2.0;
    double traffic_spike_high_multiplier = 2.0;
    double connection_burst_high_multiplier = 2.0;
    double unusual_outbound_high_multiplier = 2.0;

    static DetectionConfig defaults() { return DetectionConfig{}; }

    bool loadFromFile(const std::string& path,
                      std::vector<std::string>& warnings,
                      std::string& error);

    bool validate(std::string& error) const;
};

} // namespace NetSentry
