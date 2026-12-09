#include "detection_engine.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>

namespace NetSentry {

namespace {

struct CanonicalFlowKey {
    uint32_t ip_a = 0;
    uint32_t ip_b = 0;
    uint16_t port_a = 0;
    uint16_t port_b = 0;
    uint8_t protocol = 0;

    bool operator==(const CanonicalFlowKey& o) const {
        return ip_a == o.ip_a && ip_b == o.ip_b &&
               port_a == o.port_a && port_b == o.port_b &&
               protocol == o.protocol;
    }
};

struct CanonicalFlowKeyHash {
    size_t operator()(const CanonicalFlowKey& k) const {
        size_t h = 0;
        auto mix = [&](uint64_t v) {
            h ^= std::hash<uint64_t>{}(v) + 0x9e3779b9 + (h << 6) + (h >> 2);
        };
        mix(k.ip_a);
        mix(k.ip_b);
        mix(k.port_a);
        mix(k.port_b);
        mix(k.protocol);
        return h;
    }
};

CanonicalFlowKey makeCanonicalKey(const DetectionEvent& ev) {
    bool fwd = (ev.src_ip < ev.dst_ip) ||
               (ev.src_ip == ev.dst_ip && ev.src_port <= ev.dst_port);
    return CanonicalFlowKey{
        fwd ? ev.src_ip : ev.dst_ip,
        fwd ? ev.dst_ip : ev.src_ip,
        fwd ? ev.src_port : ev.dst_port,
        fwd ? ev.dst_port : ev.src_port,
        ev.protocol
    };
}

int64_t alignWindowStart(int64_t ts_us, int64_t window_us) {
    if (ts_us >= 0) return (ts_us / window_us) * window_us;
    return ((ts_us - window_us + 1) / window_us) * window_us;
}

bool matchCidrList(uint32_t ip, const std::vector<IPv4Cidr>& cidrs, std::string& matched_raw) {
    for (const auto& c : cidrs) {
        if (c.contains(ip)) {
            matched_raw = c.raw;
            return true;
        }
    }
    return false;
}

double computeMedian(std::vector<double> vals) {
    if (vals.empty()) return 0.0;
    std::sort(vals.begin(), vals.end());
    size_t n = vals.size();
    if (n % 2 == 1) return vals[n / 2];
    return 0.5 * (vals[n / 2 - 1] + vals[n / 2]);
}

double computeScaledMad(const std::vector<double>& vals, double median) {
    if (vals.empty()) return 0.0;
    std::vector<double> devs;
    devs.reserve(vals.size());
    for (double v : vals) devs.push_back(std::abs(v - median));
    return 1.4826 * computeMedian(std::move(devs));
}

void capVectorU64(std::vector<uint64_t>& vec, size_t max_items, bool& truncated) {
    if (vec.size() > max_items) {
        vec.resize(max_items);
        truncated = true;
    }
}

std::string buildWiresharkFilter(const std::optional<uint32_t>& src_ip,
                                 const std::optional<uint32_t>& dst_ip,
                                 const std::vector<uint64_t>& frames) {
    std::ostringstream oss;
    bool has_ip = false;
    if (src_ip) {
        oss << "ip.src == " << formatIPv4Host(*src_ip);
        has_ip = true;
    }
    if (dst_ip) {
        if (has_ip) oss << " && ";
        oss << "ip.dst == " << formatIPv4Host(*dst_ip);
        has_ip = true;
    }
    if (!frames.empty()) {
        if (has_ip) oss << " && ";
        oss << "(";
        size_t limit = std::min<size_t>(frames.size(), 10);
        for (size_t i = 0; i < limit; ++i) {
            if (i > 0) oss << " || ";
            oss << "frame.number == " << frames[i];
        }
        oss << ")";
    }
    return oss.str();
}

} // namespace

DetectionEngine::DetectionEngine(DetectionConfig config) : config_(std::move(config)) {}

void DetectionEngine::addEvent(DetectionEvent event) {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.push_back(std::move(event));
}

void DetectionEngine::reset() {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.clear();
}

double DetectionEngine::computeLabelEntropy(const std::string& label) {
    std::string norm;
    norm.reserve(label.size());
    for (unsigned char c : label) {
        if (std::isalnum(c)) {
            norm.push_back(static_cast<char>(std::tolower(c)));
        }
    }
    if (norm.empty()) return 0.0;
    size_t counts[256] = {0};
    for (unsigned char c : norm) counts[c]++;
    double n = static_cast<double>(norm.size());
    double ent = 0.0;
    for (size_t c : counts) {
        if (c > 0) {
            double p = static_cast<double>(c) / n;
            ent -= p * std::log2(p);
        }
    }
    return ent;
}

DetectionSummary DetectionEngine::evaluate(std::vector<DetectionEvent> events) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        events_ = std::move(events);
    }
    return finalize();
}

DetectionSummary DetectionEngine::finalize() {
    std::vector<DetectionEvent> local_events;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        local_events = events_;
    }

    DetectionSummary summary;
    summary.dns_over_tcp_supported = false;

    // 1. Sort by capture order (frame_number) to compute late_events and deterministic flow_id.
    std::sort(local_events.begin(), local_events.end(),
              [](const DetectionEvent& a, const DetectionEvent& b) {
                  return a.frame_number < b.frame_number;
              });

    int64_t high_water_ts = 0;
    bool has_high_water = false;
    const int64_t tol_us = config_.out_of_order_tolerance_ms * 1000LL;

    std::unordered_map<CanonicalFlowKey, uint64_t, CanonicalFlowKeyHash> flow_map;
    uint64_t next_flow_id = 1;

    for (auto& ev : local_events) {
        if (!has_high_water) {
            high_water_ts = ev.timestamp_us;
            has_high_water = true;
        } else {
            if (ev.timestamp_us < high_water_ts - tol_us) {
                summary.late_events++;
            }
            if (ev.timestamp_us > high_water_ts) {
                high_water_ts = ev.timestamp_us;
            }
        }

        CanonicalFlowKey key = makeCanonicalKey(ev);
        auto it = flow_map.find(key);
        if (it == flow_map.end()) {
            ev.flow_id = next_flow_id++;
            ev.is_new_flow = true;
            flow_map.emplace(key, ev.flow_id);
        } else {
            ev.flow_id = it->second;
            ev.is_new_flow = false;
        }
    }
    summary.total_flows_observed = flow_map.size();

    // 2. Enforce deterministic memory cap if needed (oldest timestamp_us first, ties by lowest flow_id/frame_number).
    if (local_events.size() > config_.max_events_in_memory) {
        std::sort(local_events.begin(), local_events.end(),
                  [](const DetectionEvent& a, const DetectionEvent& b) {
                      if (a.timestamp_us != b.timestamp_us) return a.timestamp_us < b.timestamp_us;
                      if (a.flow_id != b.flow_id) return a.flow_id < b.flow_id;
                      return a.frame_number < b.frame_number;
                  });
        size_t drop_count = local_events.size() - config_.max_events_in_memory;
        local_events.erase(local_events.begin(), local_events.begin() + static_cast<ptrdiff_t>(drop_count));
        summary.evicted_events = drop_count;
    }

    // 3. Deterministic merge order: ascending (timestamp_us, frame_number).
    std::sort(local_events.begin(), local_events.end(),
              [](const DetectionEvent& a, const DetectionEvent& b) {
                  if (a.timestamp_us != b.timestamp_us) return a.timestamp_us < b.timestamp_us;
                  return a.frame_number < b.frame_number;
              });

    std::map<std::string, DetectionAlert> alert_by_fp;
    auto addAlert = [&](DetectionAlert alert) {
        auto it = alert_by_fp.find(alert.fingerprint);
        if (it == alert_by_fp.end()) {
            alert_by_fp.emplace(alert.fingerprint, std::move(alert));
        }
    };

    // Helper for disabled engine
    if (!config_.enabled) {
        for (DetectionType t : {DetectionType::PORT_SCAN, DetectionType::TRAFFIC_SPIKE,
                                DetectionType::DNS_ANOMALY, DetectionType::CONNECTION_BURST,
                                DetectionType::BEACONING, DetectionType::UNUSUAL_OUTBOUND}) {
            summary.rule_results.push_back({t, RuleStatus::DISABLED, "Global detection disabled", 0, 0});
        }
        return summary;
    }

    // -------------------------------------------------------------------------
    // RULE A: PORT_SCAN
    // -------------------------------------------------------------------------
    {
        RuleResult rr{DetectionType::PORT_SCAN, RuleStatus::EVALUATED, "Evaluated", 0, 0};
        if (!config_.port_scan_enabled) {
            rr.status = RuleStatus::DISABLED;
            rr.reason = "Disabled in configuration";
        } else if (local_events.empty()) {
            rr.status = RuleStatus::INSUFFICIENT_DATA;
            rr.reason = "No events in capture";
        } else {
            const int64_t win_us = config_.port_scan_window_seconds * 1000000LL;
            struct PsKey {
                uint32_t src_ip;
                int64_t win_start;
                bool operator<(const PsKey& o) const {
                    if (src_ip != o.src_ip) return src_ip < o.src_ip;
                    return win_start < o.win_start;
                }
            };
            struct PsAgg {
                std::set<uint16_t> ports;
                std::set<uint32_t> hosts;
                std::set<uint64_t> flows;
                std::vector<uint64_t> frames;
                size_t packets = 0;
                size_t syn_count = 0;
            };
            std::map<PsKey, PsAgg> agg;
            for (const auto& ev : local_events) {
                if (ev.protocol != 6 && ev.protocol != 17) continue;
                rr.evaluated_events++;
                int64_t ws = alignWindowStart(ev.timestamp_us, win_us);
                auto& a = agg[{ev.src_ip, ws}];
                a.packets++;
                if (ev.is_tcp_syn && !ev.is_tcp_ack) a.syn_count++;
                a.ports.insert(ev.dst_port);
                a.hosts.insert(ev.dst_ip);
                a.flows.insert(ev.flow_id);
                a.frames.push_back(ev.frame_number);
            }
            for (const auto& [k, a] : agg) {
                if (a.packets < config_.port_scan_minimum_packets) continue;
                bool port_hit = a.ports.size() >= config_.port_scan_unique_ports_threshold;
                bool host_hit = a.hosts.size() >= config_.port_scan_unique_hosts_threshold;
                if (!port_hit && !host_hit) continue;

                std::optional<uint32_t> single_dst;
                if (a.hosts.size() == 1) single_dst = *a.hosts.begin();

                DetectionAlert al;
                al.type = DetectionType::PORT_SCAN;
                al.rule_name = "port_scan";
                al.window_start_us = k.win_start;
                al.window_end_us = k.win_start + win_us;
                al.timestamp_us = al.window_end_us;
                al.src_ip = k.src_ip;
                al.dst_ip = single_dst;
                al.fingerprint = computeFingerprint(al.type, al.rule_name, al.src_ip, al.dst_ip,
                                                    al.window_start_us, al.window_end_us);
                al.threshold = static_cast<double>(port_hit ? config_.port_scan_unique_ports_threshold
                                                            : config_.port_scan_unique_hosts_threshold);
                al.observed_value = static_cast<double>(port_hit ? a.ports.size() : a.hosts.size());

                std::string allow_entry;
                if (matchCidrList(k.src_ip, config_.authorised_scanners, allow_entry)) {
                    al.allowlisted = true;
                    al.allowlist_entry = allow_entry;
                    al.severity = Severity::LOW;
                } else {
                    al.severity = (al.observed_value >= al.threshold * config_.port_scan_high_multiplier)
                                      ? Severity::HIGH : Severity::MEDIUM;
                }

                al.evidence.unique_dst_ports.assign(a.ports.begin(), a.ports.end());
                al.evidence.unique_dst_ips.assign(a.hosts.begin(), a.hosts.end());
                al.evidence.related_flow_ids.assign(a.flows.begin(), a.flows.end());
                al.evidence.total_related_flows = a.flows.size();
                al.evidence.total_related_packets = a.frames.size();
                al.evidence.sample_frame_numbers = a.frames;
                capVectorU64(al.evidence.sample_frame_numbers, config_.max_evidence_packets, al.evidence.evidence_truncated);
                capVectorU64(al.evidence.related_flow_ids, config_.max_evidence_packets, al.evidence.evidence_truncated);
                al.evidence.summary = "Unique ports=" + std::to_string(a.ports.size()) +
                                      ", unique hosts=" + std::to_string(a.hosts.size()) +
                                      ", SYN packets=" + std::to_string(a.syn_count);
                al.explanation = "Source " + formatIPv4Host(k.src_ip) + " probed " +
                                 std::to_string(a.ports.size()) + " unique ports across " +
                                 std::to_string(a.hosts.size()) + " host(s) in " +
                                 std::to_string(config_.port_scan_window_seconds) + "s window.";
                al.recommended_steps = {
                    "Verify whether the source IP is an authorised vulnerability scanner.",
                    "Inspect target ports and SYN-without-completion ratio in the cited frames."
                };
                al.wireshark_filter = buildWiresharkFilter(al.src_ip, al.dst_ip, al.evidence.sample_frame_numbers);
                addAlert(std::move(al));
                rr.alerts_generated++;
            }
        }
        summary.rule_results.push_back(std::move(rr));
    }

    // -------------------------------------------------------------------------
    // RULE B: TRAFFIC_SPIKE
    // -------------------------------------------------------------------------
    {
        RuleResult rr{DetectionType::TRAFFIC_SPIKE, RuleStatus::EVALUATED, "Evaluated", 0, 0};
        if (!config_.traffic_spike_enabled) {
            rr.status = RuleStatus::DISABLED;
            rr.reason = "Disabled in configuration";
        } else {
            const int64_t bucket_us = config_.traffic_spike_bucket_seconds * 1000000LL;
            struct Bucket {
                size_t packets = 0;
                uint64_t bytes = 0;
                size_t new_flows = 0;
                std::vector<uint64_t> frames;
            };
            std::map<int64_t, Bucket> buckets;
            for (const auto& ev : local_events) {
                rr.evaluated_events++;
                int64_t bs = alignWindowStart(ev.timestamp_us, bucket_us);
                auto& b = buckets[bs];
                b.packets++;
                b.bytes += ev.packet_bytes;
                if (ev.is_new_flow) b.new_flows++;
                b.frames.push_back(ev.frame_number);
            }

            if (buckets.size() <= config_.traffic_spike_warmup_buckets) {
                rr.status = RuleStatus::INSUFFICIENT_DATA;
                rr.reason = "Fewer buckets than required warmup_buckets (" +
                            std::to_string(buckets.size()) + " <= " +
                            std::to_string(config_.traffic_spike_warmup_buckets) + ")";
            } else {
                std::vector<double> hist_pkts, hist_bytes, hist_flows;
                for (const auto& [bs, b] : buckets) {
                    if (hist_pkts.size() < config_.traffic_spike_warmup_buckets) {
                        hist_pkts.push_back(static_cast<double>(b.packets));
                        hist_bytes.push_back(static_cast<double>(b.bytes));
                        hist_flows.push_back(static_cast<double>(b.new_flows));
                        continue;
                    }
                    auto calcThresh = [&](const std::vector<double>& hist, double static_min) {
                        double med = computeMedian(hist);
                        double mad = computeScaledMad(hist, med);
                        if (mad == 0.0) return static_min;
                        return std::max(static_min, med + config_.traffic_spike_multiplier * mad);
                    };

                    double t_pkt = calcThresh(hist_pkts, static_cast<double>(config_.traffic_spike_minimum_packets));
                    double t_byt = calcThresh(hist_bytes, static_cast<double>(config_.traffic_spike_minimum_bytes));
                    double t_flw = calcThresh(hist_flows, static_cast<double>(config_.traffic_spike_minimum_new_flows));

                    bool pkt_spike = static_cast<double>(b.packets) >= t_pkt;
                    bool byt_spike = static_cast<double>(b.bytes) >= t_byt;
                    bool flw_spike = static_cast<double>(b.new_flows) >= t_flw;

                    if (pkt_spike || byt_spike || flw_spike) {
                        DetectionAlert al;
                        al.type = DetectionType::TRAFFIC_SPIKE;
                        al.rule_name = "traffic_spike";
                        al.window_start_us = bs;
                        al.window_end_us = bs + bucket_us;
                        al.timestamp_us = al.window_end_us;
                        al.fingerprint = computeFingerprint(al.type, al.rule_name, std::nullopt, std::nullopt,
                                                            al.window_start_us, al.window_end_us);
                        al.threshold = pkt_spike ? t_pkt : (byt_spike ? t_byt : t_flw);
                        al.observed_value = pkt_spike ? static_cast<double>(b.packets)
                                                      : (byt_spike ? static_cast<double>(b.bytes)
                                                                   : static_cast<double>(b.new_flows));
                        al.severity = (al.observed_value >= al.threshold * config_.traffic_spike_high_multiplier)
                                          ? Severity::HIGH : Severity::MEDIUM;
                        al.evidence.sample_frame_numbers = b.frames;
                        al.evidence.total_related_packets = b.frames.size();
                        capVectorU64(al.evidence.sample_frame_numbers, config_.max_evidence_packets, al.evidence.evidence_truncated);
                        al.evidence.summary = "packets=" + std::to_string(b.packets) +
                                              ", bytes=" + std::to_string(b.bytes) +
                                              ", new_flows=" + std::to_string(b.new_flows);
                        al.explanation = "Traffic exceeded the established baseline during the configured observation period.";
                        al.recommended_steps = {
                            "Check top talkers and new flow sources in the spike bucket.",
                            "Confirm whether scheduled bulk transfers or backups occurred."
                        };
                        al.wireshark_filter = buildWiresharkFilter(std::nullopt, std::nullopt, al.evidence.sample_frame_numbers);
                        addAlert(std::move(al));
                        rr.alerts_generated++;
                        // Anomalous bucket excluded from baseline updates.
                    } else {
                        hist_pkts.push_back(static_cast<double>(b.packets));
                        hist_bytes.push_back(static_cast<double>(b.bytes));
                        hist_flows.push_back(static_cast<double>(b.new_flows));
                    }
                }
            }
        }
        summary.rule_results.push_back(std::move(rr));
    }

    // -------------------------------------------------------------------------
    // RULE C: DNS_ANOMALY (UDP port 53; DNS-over-TCP UNAVAILABLE)
    // -------------------------------------------------------------------------
    {
        RuleResult rr{DetectionType::DNS_ANOMALY, RuleStatus::EVALUATED,
                      "Evaluated (UDP DNS only; DNS-over-TCP UNAVAILABLE)", 0, 0};
        if (!config_.dns_anomaly_enabled) {
            rr.status = RuleStatus::DISABLED;
            rr.reason = "Disabled in configuration";
        } else {
            const int64_t win_us = config_.dns_window_seconds * 1000000LL;
            struct DnsKey {
                uint32_t client_ip;
                int64_t win_start;
                bool operator<(const DnsKey& o) const {
                    if (client_ip != o.client_ip) return client_ip < o.client_ip;
                    return win_start < o.win_start;
                }
            };
            struct DnsAgg {
                size_t queries = 0;
                size_t matched_responses = 0;
                size_t nxdomain_responses = 0;
                size_t long_labels = 0;
                size_t high_entropy_labels = 0;
                std::map<std::string, size_t> domain_counts;
                std::set<std::string> unique_qnames;
                std::vector<uint64_t> frames;
                std::set<uint64_t> flows;
            };
            struct TxKey {
                uint32_t client_ip;
                uint32_t server_ip;
                uint16_t client_port;
                uint16_t tx_id;
                bool operator<(const TxKey& o) const {
                    if (client_ip != o.client_ip) return client_ip < o.client_ip;
                    if (server_ip != o.server_ip) return server_ip < o.server_ip;
                    if (client_port != o.client_port) return client_port < o.client_port;
                    return tx_id < o.tx_id;
                }
            };
            std::map<TxKey, int64_t> pending_tx;
            std::map<DnsKey, DnsAgg> agg;

            for (const auto& ev : local_events) {
                if (!ev.dns.is_dns || ev.dns.malformed) continue;
                rr.evaluated_events++;
                int64_t ws = alignWindowStart(ev.timestamp_us, win_us);
                if (!ev.dns.is_response) {
                    auto& a = agg[{ev.src_ip, ws}];
                    a.queries++;
                    a.frames.push_back(ev.frame_number);
                    a.flows.insert(ev.flow_id);
                    if (!ev.dns.qname.empty()) {
                        a.domain_counts[ev.dns.qname]++;
                        a.unique_qnames.insert(ev.dns.qname);
                        // Check labels (excluding last TLD label)
                        size_t dot = ev.dns.qname.find('.');
                        std::string first_label = (dot == std::string::npos) ? ev.dns.qname : ev.dns.qname.substr(0, dot);
                        if (first_label.size() >= config_.dns_maximum_label_length) a.long_labels++;
                        if (first_label.size() >= 12 && computeLabelEntropy(first_label) >= config_.dns_entropy_threshold) {
                            a.high_entropy_labels++;
                        }
                    }
                    if (pending_tx.size() < config_.max_dns_transactions) {
                        pending_tx[{ev.src_ip, ev.dst_ip, ev.src_port, ev.dns.tx_id}] = ev.timestamp_us;
                    }
                } else {
                    auto it = pending_tx.find({ev.dst_ip, ev.src_ip, ev.dst_port, ev.dns.tx_id});
                    if (it != pending_tx.end()) {
                        int64_t q_ws = alignWindowStart(it->second, win_us);
                        auto& a = agg[{ev.dst_ip, q_ws}];
                        a.matched_responses++;
                        if (ev.dns.rcode == 3) a.nxdomain_responses++;
                        pending_tx.erase(it);
                    }
                }
            }

            if (rr.evaluated_events == 0) {
                rr.status = RuleStatus::INSUFFICIENT_DATA;
                rr.reason = "No valid UDP DNS events observed (DNS-over-TCP UNAVAILABLE)";
            } else {
                for (const auto& [k, a] : agg) {
                    size_t max_rep = 0;
                    for (const auto& [dom, cnt] : a.domain_counts) {
                        if (cnt > max_rep) max_rep = cnt;
                    }
                    double nx_ratio = (a.matched_responses > 0)
                                          ? static_cast<double>(a.nxdomain_responses) / static_cast<double>(a.matched_responses)
                                          : 0.0;

                    bool vol_hit = a.queries >= config_.dns_queries_threshold;
                    bool rep_hit = max_rep >= config_.dns_minimum_repetitions;
                    bool long_hit = a.long_labels > 0;
                    bool ent_hit = a.high_entropy_labels > 0;
                    bool nx_hit = (a.matched_responses >= 5) && (nx_ratio >= config_.dns_nxdomain_ratio_threshold);
                    bool sub_hit = a.unique_qnames.size() >= config_.dns_unique_subdomains_threshold;

                    if (!(vol_hit || rep_hit || long_hit || ent_hit || nx_hit || sub_hit)) continue;

                    DetectionAlert al;
                    al.type = DetectionType::DNS_ANOMALY;
                    al.rule_name = "dns_anomaly";
                    al.window_start_us = k.win_start;
                    al.window_end_us = k.win_start + win_us;
                    al.timestamp_us = al.window_end_us;
                    al.src_ip = k.client_ip;
                    al.fingerprint = computeFingerprint(al.type, al.rule_name, al.src_ip, std::nullopt,
                                                        al.window_start_us, al.window_end_us);
                    al.threshold = static_cast<double>(config_.dns_queries_threshold);
                    al.observed_value = static_cast<double>(a.queries);
                    al.severity = (vol_hit && (ent_hit || nx_hit)) ? Severity::HIGH : Severity::MEDIUM;
                    al.evidence.sample_frame_numbers = a.frames;
                    al.evidence.total_related_packets = a.frames.size();
                    al.evidence.related_flow_ids.assign(a.flows.begin(), a.flows.end());
                    al.evidence.total_related_flows = a.flows.size();
                    capVectorU64(al.evidence.sample_frame_numbers, config_.max_evidence_packets, al.evidence.evidence_truncated);
                    capVectorU64(al.evidence.related_flow_ids, config_.max_evidence_packets, al.evidence.evidence_truncated);
                    al.evidence.summary = "queries=" + std::to_string(a.queries) +
                                          ", max_rep=" + std::to_string(max_rep) +
                                          ", long_labels=" + std::to_string(a.long_labels) +
                                          ", high_entropy=" + std::to_string(a.high_entropy_labels) +
                                          ", nxdomain_ratio=" + std::to_string(nx_ratio);
                    al.explanation = "Unusual DNS query pattern observed from " + formatIPv4Host(k.client_ip) + ".";
                    al.recommended_steps = {
                        "Inspect queried domain names for tunneling, DGA, or misconfigured services.",
                        "Correlate NXDOMAIN responses with endpoint process activity."
                    };
                    al.wireshark_filter = buildWiresharkFilter(al.src_ip, std::nullopt, al.evidence.sample_frame_numbers);
                    addAlert(std::move(al));
                    rr.alerts_generated++;
                }
            }
        }
        summary.rule_results.push_back(std::move(rr));
    }

    // -------------------------------------------------------------------------
    // RULE D: CONNECTION_BURST
    // -------------------------------------------------------------------------
    {
        RuleResult rr{DetectionType::CONNECTION_BURST, RuleStatus::EVALUATED, "Evaluated", 0, 0};
        if (!config_.connection_burst_enabled) {
            rr.status = RuleStatus::DISABLED;
            rr.reason = "Disabled in configuration";
        } else if (local_events.empty()) {
            rr.status = RuleStatus::INSUFFICIENT_DATA;
            rr.reason = "No events in capture";
        } else {
            const int64_t win_us = config_.connection_burst_window_seconds * 1000000LL;
            struct CbKey {
                uint32_t src_ip;
                int64_t win_start;
                bool operator<(const CbKey& o) const {
                    if (src_ip != o.src_ip) return src_ip < o.src_ip;
                    return win_start < o.win_start;
                }
            };
            struct CbAgg {
                std::set<uint64_t> new_flows;
                std::set<uint32_t> dsts;
                std::vector<uint64_t> frames;
            };
            std::map<CbKey, CbAgg> agg;
            for (const auto& ev : local_events) {
                if (!ev.is_new_flow) continue;
                rr.evaluated_events++;
                int64_t ws = alignWindowStart(ev.timestamp_us, win_us);
                auto& a = agg[{ev.src_ip, ws}];
                a.new_flows.insert(ev.flow_id);
                a.dsts.insert(ev.dst_ip);
                a.frames.push_back(ev.frame_number);
            }
            for (const auto& [k, a] : agg) {
                if (a.new_flows.size() >= config_.connection_burst_new_flows_threshold &&
                    a.dsts.size() >= config_.connection_burst_unique_destinations_threshold) {
                    DetectionAlert al;
                    al.type = DetectionType::CONNECTION_BURST;
                    al.rule_name = "connection_burst";
                    al.window_start_us = k.win_start;
                    al.window_end_us = k.win_start + win_us;
                    al.timestamp_us = al.window_end_us;
                    al.src_ip = k.src_ip;
                    al.fingerprint = computeFingerprint(al.type, al.rule_name, al.src_ip, std::nullopt,
                                                        al.window_start_us, al.window_end_us);
                    al.threshold = static_cast<double>(config_.connection_burst_new_flows_threshold);
                    al.observed_value = static_cast<double>(a.new_flows.size());
                    al.severity = (al.observed_value >= al.threshold * config_.connection_burst_high_multiplier)
                                      ? Severity::HIGH : Severity::MEDIUM;
                    al.evidence.unique_dst_ips.assign(a.dsts.begin(), a.dsts.end());
                    al.evidence.related_flow_ids.assign(a.new_flows.begin(), a.new_flows.end());
                    al.evidence.total_related_flows = a.new_flows.size();
                    al.evidence.total_related_packets = a.frames.size();
                    al.evidence.sample_frame_numbers = a.frames;
                    capVectorU64(al.evidence.sample_frame_numbers, config_.max_evidence_packets, al.evidence.evidence_truncated);
                    capVectorU64(al.evidence.related_flow_ids, config_.max_evidence_packets, al.evidence.evidence_truncated);
                    al.evidence.summary = "new_flows=" + std::to_string(a.new_flows.size()) +
                                          ", unique_dsts=" + std::to_string(a.dsts.size());
                    al.explanation = "Source " + formatIPv4Host(k.src_ip) + " initiated " +
                                     std::to_string(a.new_flows.size()) + " new flows to " +
                                     std::to_string(a.dsts.size()) + " unique destinations.";
                    al.recommended_steps = {
                        "Check whether the host is running a browser, crawler, or automated scanner."
                    };
                    al.wireshark_filter = buildWiresharkFilter(al.src_ip, std::nullopt, al.evidence.sample_frame_numbers);
                    addAlert(std::move(al));
                    rr.alerts_generated++;
                }
            }
        }
        summary.rule_results.push_back(std::move(rr));
    }

    // -------------------------------------------------------------------------
    // RULE E: BEACONING
    // -------------------------------------------------------------------------
    {
        RuleResult rr{DetectionType::BEACONING, RuleStatus::EVALUATED, "Evaluated", 0, 0};
        if (!config_.beaconing_enabled) {
            rr.status = RuleStatus::DISABLED;
            rr.reason = "Disabled in configuration";
        } else {
            struct BKey {
                uint32_t src_ip;
                uint32_t dst_ip;
                uint16_t dst_port;
                uint8_t protocol;
                bool operator<(const BKey& o) const {
                    if (src_ip != o.src_ip) return src_ip < o.src_ip;
                    if (dst_ip != o.dst_ip) return dst_ip < o.dst_ip;
                    if (dst_port != o.dst_port) return dst_port < o.dst_port;
                    return protocol < o.protocol;
                }
            };
            struct BAgg {
                std::vector<int64_t> timestamps;
                std::vector<uint64_t> flows;
                std::vector<uint64_t> frames;
            };
            std::map<BKey, BAgg> agg;
            for (const auto& ev : local_events) {
                if (!ev.is_new_flow) continue;
                rr.evaluated_events++;
                auto& a = agg[{ev.src_ip, ev.dst_ip, ev.dst_port, ev.protocol}];
                a.timestamps.push_back(ev.timestamp_us);
                a.flows.push_back(ev.flow_id);
                a.frames.push_back(ev.frame_number);
            }

            bool any_sufficient = false;
            for (const auto& [k, a] : agg) {
                if (a.timestamps.size() < config_.beaconing_minimum_connections) continue;
                int64_t obs_us = a.timestamps.back() - a.timestamps.front();
                if (obs_us < config_.beaconing_minimum_observation_seconds * 1000000LL) continue;
                any_sufficient = true;

                std::vector<double> intervals;
                intervals.reserve(a.timestamps.size() - 1);
                for (size_t i = 1; i < a.timestamps.size(); ++i) {
                    intervals.push_back(static_cast<double>(a.timestamps[i] - a.timestamps[i - 1]));
                }
                double sum = 0.0;
                for (double iv : intervals) sum += iv;
                double mean = sum / static_cast<double>(intervals.size());
                if (mean < static_cast<double>(config_.beaconing_minimum_interval_seconds) * 1000000.0) continue;

                double var = 0.0;
                for (double iv : intervals) {
                    double d = iv - mean;
                    var += d * d;
                }
                double stddev = (intervals.size() > 1)
                                    ? std::sqrt(var / static_cast<double>(intervals.size() - 1))
                                    : 0.0;
                double cv = (mean > 0.0) ? (stddev / mean) : 999.0;

                double jitter_sum = 0.0;
                for (size_t i = 1; i < intervals.size(); ++i) {
                    jitter_sum += std::abs(intervals[i] - intervals[i - 1]);
                }
                double jitter_us = (intervals.size() > 1)
                                       ? (jitter_sum / static_cast<double>(intervals.size() - 1))
                                       : 0.0;

                if (cv <= config_.beaconing_maximum_cv) {
                    DetectionAlert al;
                    al.type = DetectionType::BEACONING;
                    al.rule_name = "beaconing";
                    al.window_start_us = a.timestamps.front();
                    al.window_end_us = a.timestamps.back();
                    al.timestamp_us = a.timestamps.back();
                    al.src_ip = k.src_ip;
                    al.dst_ip = k.dst_ip;
                    al.fingerprint = computeFingerprint(al.type, al.rule_name, al.src_ip, al.dst_ip,
                                                        al.window_start_us, al.window_end_us);
                    al.threshold = config_.beaconing_maximum_cv;
                    al.observed_value = cv;

                    std::string benign_entry;
                    if (matchCidrList(k.dst_ip, config_.benign_destinations, benign_entry)) {
                        al.allowlisted = true;
                        al.allowlist_entry = benign_entry;
                        al.severity = Severity::LOW;
                    } else {
                        al.severity = Severity::MEDIUM;
                    }

                    al.evidence.related_flow_ids = a.flows;
                    al.evidence.sample_frame_numbers = a.frames;
                    al.evidence.total_related_flows = a.flows.size();
                    al.evidence.total_related_packets = a.frames.size();
                    capVectorU64(al.evidence.sample_frame_numbers, config_.max_evidence_packets, al.evidence.evidence_truncated);
                    capVectorU64(al.evidence.related_flow_ids, config_.max_evidence_packets, al.evidence.evidence_truncated);

                    std::ostringstream sum_ss;
                    sum_ss << std::fixed << std::setprecision(4)
                           << "connections=" << a.timestamps.size()
                           << ", mean_interval_s=" << (mean / 1e6)
                           << ", stddev_s=" << (stddev / 1e6)
                           << ", cv=" << cv
                           << ", jitter_s=" << (jitter_us / 1e6);
                    al.evidence.summary = sum_ss.str();
                    al.explanation = "Periodic connection pattern from " + formatIPv4Host(k.src_ip) +
                                     " to " + formatIPv4Host(k.dst_ip) + ":" + std::to_string(k.dst_port) + ".";
                    al.recommended_steps = {
                        "Verify whether the destination is a legitimate NTP, update, or keep-alive service.",
                        "Inspect payload/SNI and endpoint process if destination is unknown."
                    };
                    al.wireshark_filter = buildWiresharkFilter(al.src_ip, al.dst_ip, al.evidence.sample_frame_numbers);
                    addAlert(std::move(al));
                    rr.alerts_generated++;
                }
            }
            if (!any_sufficient && rr.alerts_generated == 0) {
                rr.status = RuleStatus::INSUFFICIENT_DATA;
                rr.reason = "No endpoint pair met minimum_connections and minimum_observation_seconds";
            }
        }
        summary.rule_results.push_back(std::move(rr));
    }

    // -------------------------------------------------------------------------
    // RULE F: UNUSUAL_OUTBOUND
    // -------------------------------------------------------------------------
    {
        RuleResult rr{DetectionType::UNUSUAL_OUTBOUND, RuleStatus::EVALUATED, "Evaluated", 0, 0};
        if (!config_.unusual_outbound_enabled) {
            rr.status = RuleStatus::DISABLED;
            rr.reason = "Disabled in configuration";
        } else if (config_.internal_cidrs.empty()) {
            rr.status = RuleStatus::UNAVAILABLE;
            rr.reason = "internal_cidrs is empty; direction cannot be established";
        } else {
            const int64_t win_us = config_.unusual_outbound_window_seconds * 1000000LL;
            struct OutKey {
                uint32_t src_ip;
                int64_t win_start;
                bool operator<(const OutKey& o) const {
                    if (src_ip != o.src_ip) return src_ip < o.src_ip;
                    return win_start < o.win_start;
                }
            };
            struct OutAgg {
                uint64_t bytes = 0;
                std::set<uint32_t> ext_dsts;
                std::set<uint64_t> flows;
                std::vector<uint64_t> frames;
            };
            std::map<OutKey, OutAgg> agg;
            std::string dummy;
            for (const auto& ev : local_events) {
                bool src_int = matchCidrList(ev.src_ip, config_.internal_cidrs, dummy);
                bool dst_int = matchCidrList(ev.dst_ip, config_.internal_cidrs, dummy);
                if (!src_int || dst_int) continue; // Only internal -> external
                rr.evaluated_events++;
                int64_t ws = alignWindowStart(ev.timestamp_us, win_us);
                auto& a = agg[{ev.src_ip, ws}];
                a.bytes += ev.packet_bytes;
                a.ext_dsts.insert(ev.dst_ip);
                a.flows.insert(ev.flow_id);
                a.frames.push_back(ev.frame_number);
            }
            for (const auto& [k, a] : agg) {
                if (a.bytes >= config_.unusual_outbound_minimum_bytes_threshold) {
                    DetectionAlert al;
                    al.type = DetectionType::UNUSUAL_OUTBOUND;
                    al.rule_name = "unusual_outbound";
                    al.window_start_us = k.win_start;
                    al.window_end_us = k.win_start + win_us;
                    al.timestamp_us = al.window_end_us;
                    al.src_ip = k.src_ip;
                    al.fingerprint = computeFingerprint(al.type, al.rule_name, al.src_ip, std::nullopt,
                                                        al.window_start_us, al.window_end_us);
                    al.threshold = static_cast<double>(config_.unusual_outbound_minimum_bytes_threshold);
                    al.observed_value = static_cast<double>(a.bytes);
                    al.severity = (al.observed_value >= al.threshold * config_.unusual_outbound_high_multiplier)
                                      ? Severity::HIGH : Severity::MEDIUM;
                    al.evidence.unique_dst_ips.assign(a.ext_dsts.begin(), a.ext_dsts.end());
                    al.evidence.related_flow_ids.assign(a.flows.begin(), a.flows.end());
                    al.evidence.total_related_flows = a.flows.size();
                    al.evidence.total_related_packets = a.frames.size();
                    al.evidence.sample_frame_numbers = a.frames;
                    capVectorU64(al.evidence.sample_frame_numbers, config_.max_evidence_packets, al.evidence.evidence_truncated);
                    capVectorU64(al.evidence.related_flow_ids, config_.max_evidence_packets, al.evidence.evidence_truncated);
                    al.evidence.summary = "outbound_bytes=" + std::to_string(a.bytes) +
                                          ", external_dsts=" + std::to_string(a.ext_dsts.size());
                    al.explanation = "Internal host " + formatIPv4Host(k.src_ip) + " sent " +
                                     std::to_string(a.bytes) + " bytes to external destination(s).";
                    al.recommended_steps = {
                        "Verify whether the outbound transfer is an authorised backup or cloud sync."
                    };
                    al.wireshark_filter = buildWiresharkFilter(al.src_ip, std::nullopt, al.evidence.sample_frame_numbers);
                    addAlert(std::move(al));
                    rr.alerts_generated++;
                }
            }
        }
        summary.rule_results.push_back(std::move(rr));
    }

    // Collect alerts up to max_alerts
    size_t idx = 1;
    for (auto& [fp, al] : alert_by_fp) {
        if (summary.alerts.size() >= config_.max_alerts) {
            summary.truncated_alerts++;
            continue;
        }
        al.alert_id = "ALERT-" + std::to_string(idx++);
        summary.alerts.push_back(std::move(al));
    }

    // Build deterministic flow summaries and timeSeries buckets from merged events
    auto portHeuristic = [](uint16_t sp, uint16_t dp, uint8_t proto) -> std::string {
        uint16_t p = (dp < sp && dp > 0) ? dp : sp;
        if (dp == 53 || sp == 53) return "DNS";
        if (dp == 443 || sp == 443) return "HTTPS";
        if (dp == 80 || sp == 80) return "HTTP";
        if (dp == 22 || sp == 22) return "SSH";
        if (dp == 123 || sp == 123) return "NTP";
        if (dp == 51820 || sp == 51820) return "WireGuard";
        if (proto == 6) return "TCP";
        if (proto == 17) return "UDP";
        return "Other";
    };

    std::map<uint64_t, FlowSummary> flow_summaries;
    const int64_t ts_bucket_us = std::max<int64_t>(1, config_.traffic_spike_bucket_seconds) * 1000000LL;
    std::map<int64_t, TimeSeriesPoint> ts_map;

    for (const auto& ev : local_events) {
        auto it = flow_summaries.find(ev.flow_id);
        if (it == flow_summaries.end()) {
            FlowSummary fs;
            fs.flow_id = ev.flow_id;
            fs.src_ip = ev.src_ip;
            fs.dst_ip = ev.dst_ip;
            fs.src_port = ev.src_port;
            fs.dst_port = ev.dst_port;
            fs.protocol = ev.protocol;
            fs.packets = 1;
            fs.bytes = ev.packet_bytes;
            fs.application = portHeuristic(ev.src_port, ev.dst_port, ev.protocol);
            flow_summaries.emplace(ev.flow_id, std::move(fs));
        } else {
            it->second.packets++;
            it->second.bytes += ev.packet_bytes;
        }

        int64_t bstart = alignWindowStart(ev.timestamp_us, ts_bucket_us);
        auto& tp = ts_map[bstart];
        tp.bucket_start_us = bstart;
        tp.packets++;
        tp.bytes += ev.packet_bytes;
    }

    constexpr size_t kMaxReportFlows = 100000;
    for (auto& [fid, fs] : flow_summaries) {
        if (summary.flows.size() >= kMaxReportFlows) {
            summary.flows_truncated = true;
            break;
        }
        summary.flows.push_back(std::move(fs));
    }

    constexpr size_t kMaxBuckets = 240;
    for (auto& [bs, tp] : ts_map) {
        if (summary.time_series.size() >= kMaxBuckets) break;
        summary.time_series.push_back(tp);
    }

    return summary;
}

void DetectionEngine::printReport(const DetectionSummary& summary) {
    std::cout << "\n╔══════════════════════════════════════════════════════════════╗\n";
    std::cout << "║                  NETSENTRY DETECTION REPORT                   ║\n";
    std::cout << "╠══════════════════════════════════════════════════════════════╣\n";
    std::cout << "║ Note: Alerts indicate unusual behaviour requiring review;     ║\n";
    std::cout << "║       they do not independently establish malicious intent.   ║\n";
    std::cout << "╠══════════════════════════════════════════════════════════════╣\n";
    std::cout << "║ Late events: " << std::setw(6) << summary.late_events
              << " | Evicted: " << std::setw(6) << summary.evicted_events
              << " | Truncated: " << std::setw(4) << summary.truncated_alerts << "  ║\n";
    std::cout << "╠══════════════════════════════════════════════════════════════╣\n";
    for (const auto& rr : summary.rule_results) {
        std::cout << "║ " << std::left << std::setw(18) << detectionTypeToString(rr.type)
                  << " | " << std::setw(17) << ruleStatusToString(rr.status)
                  << " | Alerts: " << std::right << std::setw(4) << rr.alerts_generated << "  ║\n";
        if (rr.status != RuleStatus::EVALUATED && !rr.reason.empty()) {
            std::cout << "║   Reason: " << std::left << std::setw(51) << rr.reason.substr(0, 51) << " ║\n";
        }
    }
    std::cout << "╚══════════════════════════════════════════════════════════════╝\n";

    auto printList = [&](bool allowlisted_only, const char* title) {
        std::cout << "\n[" << title << "]\n";
        size_t shown = 0;
        for (const auto& al : summary.alerts) {
            if (al.allowlisted != allowlisted_only) continue;
            shown++;
            std::cout << "  * [" << severityToString(al.severity) << "] " << al.alert_id
                      << " (" << detectionTypeToString(al.type) << ") "
                      << (al.src_ip ? formatIPv4Host(*al.src_ip) : "global")
                      << " -> " << (al.dst_ip ? formatIPv4Host(*al.dst_ip) : "multi/none")
                      << " | obs=" << al.observed_value << " thr=" << al.threshold << "\n"
                      << "    " << al.explanation << "\n"
                      << "    Evidence: " << al.evidence.summary
                      << " | Frames(" << al.evidence.sample_frame_numbers.size()
                      << "/" << al.evidence.total_related_packets << "): ";
            for (size_t i = 0; i < al.evidence.sample_frame_numbers.size(); ++i) {
                if (i > 0) std::cout << ",";
                std::cout << al.evidence.sample_frame_numbers[i];
            }
            std::cout << "\n";
            if (al.allowlisted) {
                std::cout << "    Allowlisted by: " << al.allowlist_entry << "\n";
            }
        }
        if (shown == 0) std::cout << "  (none)\n";
    };

    printList(false, "DETECTED EVENTS");
    printList(true, "ALLOWLISTED OBSERVATIONS");
}

} // namespace NetSentry
