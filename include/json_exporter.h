#pragma once

#include "detection_config.h"
#include "detection_types.h"
#include <cstdint>
#include <string>
#include <vector>

namespace NetSentry {

struct JsonExportInput {
    std::string input_file;
    uint32_t link_type = 1;
    uint32_t snaplen = 65535;
    uint64_t total_packets = 0;
    uint64_t total_bytes = 0;
    uint64_t tcp_packets = 0;
    uint64_t udp_packets = 0;
    uint64_t forwarded_packets = 0;
    uint64_t dropped_packets = 0;
    DetectionConfig config;
    DetectionSummary detection;
};

class JsonExporter {
public:
    static std::string escapeJsonString(const std::string& input);
    static std::string serialize(const JsonExportInput& data);
    static bool writeAtomic(const std::string& output_path,
                            const JsonExportInput& data,
                            std::string& error);
};

} // namespace NetSentry
