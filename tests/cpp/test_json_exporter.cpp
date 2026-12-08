#include "json_exporter.h"
#include <cassert>
#include <cstdio>
#include <fstream>
#include <iostream>

using namespace NetSentry;

int main() {
    // 1. Escaping & invalid UTF-8 byte replacement
    std::string escaped = JsonExporter::escapeJsonString("a\"b\\c\nd\xFF");
    assert(escaped == "a\\\"b\\\\c\\nd\\uFFFD");

    // 2. Deterministic serialization & atomic write
    JsonExportInput in;
    in.input_file = "test.pcap";
    in.total_packets = 10;
    in.tcp_packets = 8;
    in.udp_packets = 2;
    in.detection.rule_results.push_back({DetectionType::PORT_SCAN, RuleStatus::EVALUATED, "Evaluated", 10, 0});

    std::string j1 = JsonExporter::serialize(in);
    std::string j2 = JsonExporter::serialize(in);
    assert(j1 == j2);
    assert(j1.find("\"schemaVersion\": \"1.0.0\"") != std::string::npos);

    const std::string path = "/tmp/netsentry_json_test.json";
    std::string err;
    assert(JsonExporter::writeAtomic(path, in, err));
    std::ifstream ifs(path);
    assert(ifs.is_open());
    std::remove(path.c_str());

    std::cout << "[PASS] test_json_exporter\n";
    return 0;
}
