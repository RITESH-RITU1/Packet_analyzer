#include "detection_config.h"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace NetSentry {

std::string formatIPv4Host(uint32_t ip) {
    std::ostringstream oss;
    oss << ((ip >> 24) & 0xFF) << '.'
        << ((ip >> 16) & 0xFF) << '.'
        << ((ip >> 8) & 0xFF) << '.'
        << (ip & 0xFF);
    return oss.str();
}

bool parseIPv4Host(const std::string& text, uint32_t& out_ip) {
    if (text.empty()) return false;
    uint32_t parts[4] = {0, 0, 0, 0};
    size_t idx = 0;
    size_t start = 0;
    for (int i = 0; i < 4; ++i) {
        size_t dot = (i < 3) ? text.find('.', start) : text.size();
        if (i < 3 && dot == std::string::npos) return false;
        if (dot == start || dot - start > 3) return false;
        uint32_t val = 0;
        for (size_t j = start; j < dot; ++j) {
            if (!std::isdigit(static_cast<unsigned char>(text[j]))) return false;
            val = val * 10 + static_cast<uint32_t>(text[j] - '0');
        }
        if (val > 255) return false;
        parts[idx++] = val;
        start = dot + 1;
    }
    if (start != text.size() + 1) return false;
    out_ip = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return true;
}

bool parseIPv4Cidr(const std::string& text, IPv4Cidr& out_cidr) {
    if (text.empty()) return false;
    size_t slash = text.find('/');
    std::string ip_str = (slash == std::string::npos) ? text : text.substr(0, slash);
    uint32_t ip = 0;
    if (!parseIPv4Host(ip_str, ip)) return false;

    uint8_t prefix = 32;
    if (slash != std::string::npos) {
        std::string pfx_str = text.substr(slash + 1);
        if (pfx_str.empty() || pfx_str.size() > 2) return false;
        int p = 0;
        for (char c : pfx_str) {
            if (!std::isdigit(static_cast<unsigned char>(c))) return false;
            p = p * 10 + (c - '0');
        }
        if (p < 0 || p > 32) return false;
        prefix = static_cast<uint8_t>(p);
    }

    uint32_t mask = (prefix == 0) ? 0u : (~0u << (32 - prefix));
    out_cidr.network = ip & mask;
    out_cidr.mask = mask;
    out_cidr.prefix_len = prefix;
    out_cidr.raw = text;
    return true;
}

std::string computeFingerprint(DetectionType type,
                               const std::string& rule_name,
                               const std::optional<uint32_t>& src_ip,
                               const std::optional<uint32_t>& dst_ip,
                               int64_t window_start_us,
                               int64_t window_end_us) {
    // Deterministic FNV-1a 64-bit hash over canonical serialisation
    std::ostringstream canonical;
    canonical << detectionTypeToString(type) << '|'
              << rule_name << '|'
              << (src_ip ? formatIPv4Host(*src_ip) : "null") << '|'
              << (dst_ip ? formatIPv4Host(*dst_ip) : "null") << '|'
              << window_start_us << '|'
              << window_end_us;
    const std::string s = canonical.str();
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : s) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    std::ostringstream hex;
    hex << std::hex << std::setw(16) << std::setfill('0') << h;
    return hex.str();
}

namespace {

std::string trim(const std::string& s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

std::string stripComment(const std::string& s) {
    size_t pos = s.find_first_of(";#");
    return (pos == std::string::npos) ? s : s.substr(0, pos);
}

bool parseBool(const std::string& v, bool& out) {
    std::string l = v;
    std::transform(l.begin(), l.end(), l.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (l == "true" || l == "1" || l == "yes") { out = true; return true; }
    if (l == "false" || l == "0" || l == "no") { out = false; return true; }
    return false;
}

bool parseInt64(const std::string& v, int64_t& out) {
    if (v.empty()) return false;
    try {
        size_t idx = 0;
        long long val = std::stoll(v, &idx, 10);
        if (idx != v.size()) return false;
        out = static_cast<int64_t>(val);
        return true;
    } catch (...) {
        return false;
    }
}

bool parseDouble(const std::string& v, double& out) {
    if (v.empty()) return false;
    try {
        size_t idx = 0;
        double val = std::stod(v, &idx);
        if (idx != v.size()) return false;
        out = val;
        return true;
    } catch (...) {
        return false;
    }
}

bool parseCidrList(const std::string& v, std::vector<IPv4Cidr>& out, std::string& err) {
    out.clear();
    std::stringstream ss(v);
    std::string item;
    while (std::getline(ss, item, ',')) {
        std::string t = trim(item);
        if (t.empty()) continue;
        IPv4Cidr cidr;
        if (!parseIPv4Cidr(t, cidr)) {
            err = "Invalid IPv4 CIDR: '" + t + "'";
            return false;
        }
        out.push_back(cidr);
    }
    return true;
}

} // namespace

bool DetectionConfig::loadFromFile(const std::string& path,
                                   std::vector<std::string>& warnings,
                                   std::string& error) {
    std::ifstream in(path);
    if (!in.is_open()) {
        error = "Could not open config file: " + path;
        return false;
    }

    std::string section;
    std::string line;
    size_t line_no = 0;
    while (std::getline(in, line)) {
        ++line_no;
        std::string clean = trim(stripComment(line));
        if (clean.empty()) continue;

        if (clean.front() == '[' && clean.back() == ']') {
            section = trim(clean.substr(1, clean.size() - 2));
            if (section != "general" && section != "network" &&
                section != "port_scan" && section != "traffic_spike" &&
                section != "dns_anomaly" && section != "connection_burst" &&
                section != "beaconing" && section != "unusual_outbound" &&
                section != "severity") {
                warnings.push_back("Line " + std::to_string(line_no) + ": unknown section [" + section + "]");
            }
            continue;
        }

        size_t eq = clean.find('=');
        if (eq == std::string::npos) {
            error = "Line " + std::to_string(line_no) + ": expected key=value";
            return false;
        }
        std::string key = trim(clean.substr(0, eq));
        std::string val = trim(clean.substr(eq + 1));

        auto badVal = [&](const std::string& msg) {
            error = "Line " + std::to_string(line_no) + " (" + section + "." + key + "): " + msg;
            return false;
        };

        int64_t i64 = 0;
        double dval = 0.0;
        bool bval = false;

        if (section == "general") {
            if (key == "enabled") { if (!parseBool(val, bval)) return badVal("invalid bool"); enabled = bval; }
            else if (key == "max_alerts") { if (!parseInt64(val, i64) || i64 < 0) return badVal("invalid non-negative int"); max_alerts = static_cast<size_t>(i64); }
            else if (key == "max_evidence_packets") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); max_evidence_packets = static_cast<size_t>(i64); }
            else if (key == "out_of_order_tolerance_ms") { if (!parseInt64(val, i64) || i64 < 0) return badVal("must be >= 0"); out_of_order_tolerance_ms = i64; }
            else if (key == "max_events_in_memory") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); max_events_in_memory = static_cast<size_t>(i64); }
            else if (key == "max_dns_transactions") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); max_dns_transactions = static_cast<size_t>(i64); }
            else if (key == "dns_transaction_timeout_ms") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); dns_transaction_timeout_ms = i64; }
            else warnings.push_back("Unknown key: general." + key);
        } else if (section == "network") {
            std::string err;
            if (key == "internal_cidrs") { if (!parseCidrList(val, internal_cidrs, err)) return badVal(err); }
            else if (key == "authorised_scanners") { if (!parseCidrList(val, authorised_scanners, err)) return badVal(err); }
            else if (key == "benign_destinations") { if (!parseCidrList(val, benign_destinations, err)) return badVal(err); }
            else warnings.push_back("Unknown key: network." + key);
        } else if (section == "port_scan") {
            if (key == "enabled") { if (!parseBool(val, bval)) return badVal("invalid bool"); port_scan_enabled = bval; }
            else if (key == "unique_ports_threshold") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); port_scan_unique_ports_threshold = static_cast<size_t>(i64); }
            else if (key == "unique_hosts_threshold") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); port_scan_unique_hosts_threshold = static_cast<size_t>(i64); }
            else if (key == "window_seconds") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); port_scan_window_seconds = i64; }
            else if (key == "minimum_packets") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); port_scan_minimum_packets = static_cast<size_t>(i64); }
            else warnings.push_back("Unknown key: port_scan." + key);
        } else if (section == "traffic_spike") {
            if (key == "enabled") { if (!parseBool(val, bval)) return badVal("invalid bool"); traffic_spike_enabled = bval; }
            else if (key == "bucket_seconds") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); traffic_spike_bucket_seconds = i64; }
            else if (key == "minimum_packets") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); traffic_spike_minimum_packets = static_cast<size_t>(i64); }
            else if (key == "minimum_bytes") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); traffic_spike_minimum_bytes = static_cast<size_t>(i64); }
            else if (key == "minimum_new_flows") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); traffic_spike_minimum_new_flows = static_cast<size_t>(i64); }
            else if (key == "spike_multiplier") { if (!parseDouble(val, dval) || dval <= 0.0) return badVal("must be > 0"); traffic_spike_multiplier = dval; }
            else if (key == "warmup_buckets") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); traffic_spike_warmup_buckets = static_cast<size_t>(i64); }
            else warnings.push_back("Unknown key: traffic_spike." + key);
        } else if (section == "dns_anomaly") {
            if (key == "enabled") { if (!parseBool(val, bval)) return badVal("invalid bool"); dns_anomaly_enabled = bval; }
            else if (key == "queries_threshold") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); dns_queries_threshold = static_cast<size_t>(i64); }
            else if (key == "window_seconds") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); dns_window_seconds = i64; }
            else if (key == "maximum_label_length") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); dns_maximum_label_length = static_cast<size_t>(i64); }
            else if (key == "minimum_repetitions") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); dns_minimum_repetitions = static_cast<size_t>(i64); }
            else if (key == "entropy_threshold") { if (!parseDouble(val, dval) || dval < 0.0) return badVal("must be >= 0"); dns_entropy_threshold = dval; }
            else if (key == "nxdomain_ratio_threshold") { if (!parseDouble(val, dval) || dval < 0.0 || dval > 1.0) return badVal("must be in [0, 1]"); dns_nxdomain_ratio_threshold = dval; }
            else if (key == "unique_subdomains_threshold") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); dns_unique_subdomains_threshold = static_cast<size_t>(i64); }
            else warnings.push_back("Unknown key: dns_anomaly." + key);
        } else if (section == "connection_burst") {
            if (key == "enabled") { if (!parseBool(val, bval)) return badVal("invalid bool"); connection_burst_enabled = bval; }
            else if (key == "new_flows_threshold") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); connection_burst_new_flows_threshold = static_cast<size_t>(i64); }
            else if (key == "window_seconds") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); connection_burst_window_seconds = i64; }
            else if (key == "unique_destinations_threshold") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); connection_burst_unique_destinations_threshold = static_cast<size_t>(i64); }
            else warnings.push_back("Unknown key: connection_burst." + key);
        } else if (section == "beaconing") {
            if (key == "enabled") { if (!parseBool(val, bval)) return badVal("invalid bool"); beaconing_enabled = bval; }
            else if (key == "minimum_connections") { if (!parseInt64(val, i64) || i64 < 3) return badVal("must be >= 3"); beaconing_minimum_connections = static_cast<size_t>(i64); }
            else if (key == "minimum_interval_seconds") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); beaconing_minimum_interval_seconds = i64; }
            else if (key == "maximum_cv") { if (!parseDouble(val, dval) || dval < 0.0) return badVal("must be >= 0"); beaconing_maximum_cv = dval; }
            else if (key == "minimum_observation_seconds") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); beaconing_minimum_observation_seconds = i64; }
            else warnings.push_back("Unknown key: beaconing." + key);
        } else if (section == "unusual_outbound") {
            if (key == "enabled") { if (!parseBool(val, bval)) return badVal("invalid bool"); unusual_outbound_enabled = bval; }
            else if (key == "minimum_bytes_threshold") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); unusual_outbound_minimum_bytes_threshold = static_cast<uint64_t>(i64); }
            else if (key == "window_seconds") { if (!parseInt64(val, i64) || i64 < 1) return badVal("must be >= 1"); unusual_outbound_window_seconds = i64; }
            else warnings.push_back("Unknown key: unusual_outbound." + key);
        } else if (section == "severity") {
            if (key == "port_scan_high_multiplier") { if (!parseDouble(val, dval) || dval < 1.0) return badVal("must be >= 1.0"); port_scan_high_multiplier = dval; }
            else if (key == "traffic_spike_high_multiplier") { if (!parseDouble(val, dval) || dval < 1.0) return badVal("must be >= 1.0"); traffic_spike_high_multiplier = dval; }
            else if (key == "connection_burst_high_multiplier") { if (!parseDouble(val, dval) || dval < 1.0) return badVal("must be >= 1.0"); connection_burst_high_multiplier = dval; }
            else if (key == "unusual_outbound_high_multiplier") { if (!parseDouble(val, dval) || dval < 1.0) return badVal("must be >= 1.0"); unusual_outbound_high_multiplier = dval; }
            else warnings.push_back("Unknown key: severity." + key);
        }
    }

    return validate(error);
}

bool DetectionConfig::validate(std::string& error) const {
    if (max_evidence_packets == 0) { error = "max_evidence_packets must be >= 1"; return false; }
    if (out_of_order_tolerance_ms < 0) { error = "out_of_order_tolerance_ms must be >= 0"; return false; }
    if (port_scan_window_seconds <= 0) { error = "port_scan.window_seconds must be > 0"; return false; }
    if (traffic_spike_bucket_seconds <= 0) { error = "traffic_spike.bucket_seconds must be > 0"; return false; }
    if (traffic_spike_multiplier <= 0.0) { error = "traffic_spike.spike_multiplier must be > 0"; return false; }
    if (dns_window_seconds <= 0) { error = "dns_anomaly.window_seconds must be > 0"; return false; }
    if (dns_nxdomain_ratio_threshold < 0.0 || dns_nxdomain_ratio_threshold > 1.0) {
        error = "dns_anomaly.nxdomain_ratio_threshold must be in [0.0, 1.0]";
        return false;
    }
    if (connection_burst_window_seconds <= 0) { error = "connection_burst.window_seconds must be > 0"; return false; }
    if (beaconing_minimum_connections < 3) { error = "beaconing.minimum_connections must be >= 3"; return false; }
    if (beaconing_maximum_cv < 0.0) { error = "beaconing.maximum_cv must be >= 0"; return false; }
    if (beaconing_minimum_observation_seconds <= 0) { error = "beaconing.minimum_observation_seconds must be > 0"; return false; }
    if (unusual_outbound_window_seconds <= 0) { error = "unusual_outbound.window_seconds must be > 0"; return false; }
    return true;
}

} // namespace NetSentry
