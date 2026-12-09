#include "json_exporter.h"

#include <cstdio>
#include <fstream>
#include <iomanip>
#include <map>
#include <sstream>

namespace NetSentry {

std::string JsonExporter::escapeJsonString(const std::string& input) {
    std::ostringstream oss;
    for (size_t i = 0; i < input.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(input[i]);
        switch (c) {
            case '"':  oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\b': oss << "\\b"; break;
            case '\f': oss << "\\f"; break;
            case '\n': oss << "\\n"; break;
            case '\r': oss << "\\r"; break;
            case '\t': oss << "\\t"; break;
            default:
                if (c < 0x20) {
                    oss << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                        << static_cast<int>(c) << std::dec;
                } else if (c >= 0x80) {
                    // Replace non-ASCII/invalid UTF-8 bytes safely
                    oss << "\\uFFFD";
                } else {
                    oss << static_cast<char>(c);
                }
                break;
        }
    }
    return oss.str();
}

std::string JsonExporter::serialize(const JsonExportInput& d) {
    std::ostringstream o;
    o << "{\n";
    o << "  \"schemaVersion\": \"1.0.0\",\n";
    o << "  \"engineVersion\": \"2.0.0\",\n";
    o << "  \"rulesVersion\": \"1.0.0\",\n";

    // configUsed
    o << "  \"configUsed\": {\n";
    o << "    \"enabled\": " << (d.config.enabled ? "true" : "false") << ",\n";
    o << "    \"maxAlerts\": " << d.config.max_alerts << ",\n";
    o << "    \"maxEvidencePackets\": " << d.config.max_evidence_packets << ",\n";
    o << "    \"outOfOrderToleranceMs\": " << d.config.out_of_order_tolerance_ms << ",\n";
    o << "    \"internalCidrs\": [";
    for (size_t i = 0; i < d.config.internal_cidrs.size(); ++i) {
        if (i > 0) o << ", ";
        o << "\"" << escapeJsonString(d.config.internal_cidrs[i].raw) << "\"";
    }
    o << "]\n";
    o << "  },\n";

    // captureInfo
    o << "  \"captureInfo\": {\n";
    o << "    \"inputFile\": \"" << escapeJsonString(d.input_file) << "\",\n";
    o << "    \"linkType\": " << d.link_type << ",\n";
    o << "    \"snaplen\": " << d.snaplen << ",\n";
    o << "    \"firstPacketUs\": null,\n";
    o << "    \"lastPacketUs\": null,\n";
    o << "    \"lateEvents\": " << d.detection.late_events << ",\n";
    o << "    \"evictedEvents\": " << d.detection.evicted_events << "\n";
    o << "  },\n";

    // packetStats
    o << "  \"packetStats\": {\n";
    o << "    \"totalPackets\": " << d.total_packets << ",\n";
    o << "    \"totalBytes\": " << d.total_bytes << ",\n";
    o << "    \"tcpPackets\": " << d.tcp_packets << ",\n";
    o << "    \"udpPackets\": " << d.udp_packets << ",\n";
    o << "    \"forwardedPackets\": " << d.forwarded_packets << ",\n";
    o << "    \"droppedPackets\": " << d.dropped_packets << "\n";
    o << "  },\n";

    // protocolStats
    uint64_t other = (d.total_packets >= d.tcp_packets + d.udp_packets)
                         ? (d.total_packets - d.tcp_packets - d.udp_packets) : 0;
    o << "  \"protocolStats\": {\n";
    o << "    \"tcp\": " << d.tcp_packets << ",\n";
    o << "    \"udp\": " << d.udp_packets << ",\n";
    o << "    \"other\": " << other << "\n";
    o << "  },\n";

    o << "  \"flows\": [\n";
    for (size_t i = 0; i < d.detection.flows.size(); ++i) {
        const auto& fl = d.detection.flows[i];
        o << "    {\n";
        o << "      \"flowId\": " << fl.flow_id << ",\n";
        o << "      \"srcIp\": \"" << formatIPv4Host(fl.src_ip) << "\",\n";
        o << "      \"dstIp\": \"" << formatIPv4Host(fl.dst_ip) << "\",\n";
        o << "      \"srcPort\": " << fl.src_port << ",\n";
        o << "      \"dstPort\": " << fl.dst_port << ",\n";
        o << "      \"protocol\": " << static_cast<int>(fl.protocol) << ",\n";
        o << "      \"packets\": " << fl.packets << ",\n";
        o << "      \"bytes\": " << fl.bytes << ",\n";
        o << "      \"bytesUp\": null,\n";
        o << "      \"bytesDown\": null,\n";
        o << "      \"application\": \"" << escapeJsonString(fl.application) << "\",\n";
        o << "      \"domain\": null\n";
        o << "    }" << (i + 1 < d.detection.flows.size() ? "," : "") << "\n";
    }
    o << "  ],\n";
    o << "  \"flowsTruncated\": " << (d.detection.flows_truncated ? "true" : "false") << ",\n";

    std::map<std::string, uint64_t> app_counts;
    for (const auto& fl : d.detection.flows) {
        app_counts[fl.application]++;
    }
    o << "  \"applications\": [\n";
    {
        size_t idx = 0;
        for (const auto& [name, cnt] : app_counts) {
            o << "    {\"name\": \"" << escapeJsonString(name) << "\", \"count\": " << cnt << "}"
              << (++idx < app_counts.size() ? "," : "") << "\n";
        }
    }
    o << "  ],\n";

    o << "  \"timeSeries\": [\n";
    for (size_t i = 0; i < d.detection.time_series.size(); ++i) {
        const auto& tp = d.detection.time_series[i];
        o << "    {\"bucketStartUs\": " << tp.bucket_start_us
          << ", \"packets\": " << tp.packets
          << ", \"bytes\": " << tp.bytes << "}"
          << (i + 1 < d.detection.time_series.size() ? "," : "") << "\n";
    }
    o << "  ],\n";

    // ruleResults
    o << "  \"ruleResults\": [\n";
    for (size_t i = 0; i < d.detection.rule_results.size(); ++i) {
        const auto& rr = d.detection.rule_results[i];
        o << "    {\n";
        o << "      \"type\": \"" << detectionTypeToString(rr.type) << "\",\n";
        o << "      \"status\": \"" << ruleStatusToString(rr.status) << "\",\n";
        o << "      \"reason\": \"" << escapeJsonString(rr.reason) << "\",\n";
        o << "      \"evaluatedEvents\": " << rr.evaluated_events << ",\n";
        o << "      \"alertsGenerated\": " << rr.alerts_generated << "\n";
        o << "    }" << (i + 1 < d.detection.rule_results.size() ? "," : "") << "\n";
    }
    o << "  ],\n";

    // alerts
    o << "  \"alerts\": [\n";
    for (size_t i = 0; i < d.detection.alerts.size(); ++i) {
        const auto& al = d.detection.alerts[i];
        o << "    {\n";
        o << "      \"alertId\": \"" << escapeJsonString(al.alert_id) << "\",\n";
        o << "      \"fingerprint\": \"" << escapeJsonString(al.fingerprint) << "\",\n";
        o << "      \"type\": \"" << detectionTypeToString(al.type) << "\",\n";
        o << "      \"severity\": \"" << severityToString(al.severity) << "\",\n";
        o << "      \"ruleName\": \"" << escapeJsonString(al.rule_name) << "\",\n";
        o << "      \"timestampUs\": " << al.timestamp_us << ",\n";
        o << "      \"windowStartUs\": " << al.window_start_us << ",\n";
        o << "      \"windowEndUs\": " << al.window_end_us << ",\n";
        o << "      \"srcIp\": " << (al.src_ip ? ("\"" + formatIPv4Host(*al.src_ip) + "\"") : "null") << ",\n";
        o << "      \"dstIp\": " << (al.dst_ip ? ("\"" + formatIPv4Host(*al.dst_ip) + "\"") : "null") << ",\n";
        o << "      \"threshold\": " << al.threshold << ",\n";
        o << "      \"observedValue\": " << al.observed_value << ",\n";
        o << "      \"confidence\": null,\n";
        o << "      \"explanation\": \"" << escapeJsonString(al.explanation) << "\",\n";
        o << "      \"wiresharkFilter\": \"" << escapeJsonString(al.wireshark_filter) << "\",\n";
        o << "      \"allowlisted\": " << (al.allowlisted ? "true" : "false") << ",\n";
        o << "      \"allowlistEntry\": " << (al.allowlisted ? ("\"" + escapeJsonString(al.allowlist_entry) + "\"") : "null") << ",\n";
        o << "      \"detectionSource\": \"" << escapeJsonString(al.detection_source) << "\",\n";
        o << "      \"evidence\": {\n";
        o << "        \"summary\": \"" << escapeJsonString(al.evidence.summary) << "\",\n";
        o << "        \"totalRelatedFlows\": " << al.evidence.total_related_flows << ",\n";
        o << "        \"totalRelatedPackets\": " << al.evidence.total_related_packets << ",\n";
        o << "        \"evidenceTruncated\": " << (al.evidence.evidence_truncated ? "true" : "false") << ",\n";
        o << "        \"sampleFrameNumbers\": [";
        for (size_t j = 0; j < al.evidence.sample_frame_numbers.size(); ++j) {
            if (j > 0) o << ", ";
            o << al.evidence.sample_frame_numbers[j];
        }
        o << "]\n";
        o << "      }\n";
        o << "    }" << (i + 1 < d.detection.alerts.size() ? "," : "") << "\n";
    }
    o << "  ],\n";

    o << "  \"errors\": [],\n";
    o << "  \"unsupportedFeatures\": [\"IPv6\", \"DNS_OVER_TCP\"]\n";
    o << "}\n";
    return o.str();
}

bool JsonExporter::writeAtomic(const std::string& output_path,
                               const JsonExportInput& data,
                               std::string& error) {
    const std::string tmp_path = output_path + ".tmp";
    {
        std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) {
            error = "Failed to open temp JSON file: " + tmp_path;
            return false;
        }
        const std::string json = serialize(data);
        out.write(json.data(), static_cast<std::streamsize>(json.size()));
        if (!out.good()) {
            error = "Failed writing temp JSON file: " + tmp_path;
            std::remove(tmp_path.c_str());
            return false;
        }
    }
    if (std::rename(tmp_path.c_str(), output_path.c_str()) != 0) {
        error = "Failed to rename temp JSON file to: " + output_path;
        std::remove(tmp_path.c_str());
        return false;
    }
    return true;
}

} // namespace NetSentry
