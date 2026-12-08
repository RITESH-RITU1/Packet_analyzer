#include "dpi_engine.h"
#include "json_exporter.h"
#include <cassert>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <numeric>
#include <string>
#include <vector>

using namespace DPI;
using namespace NetSentry;

namespace {

void testEmptyPcapNoDeadlock() {
    const std::string empty_pcap = "/tmp/netsentry_empty_p4.pcap";
    const std::string out_pcap = "/tmp/netsentry_empty_p4_out.pcap";
    {
        std::ofstream out(empty_pcap, std::ios::binary);
        // Classic PCAP global header (24 bytes), 0 packets
        uint32_t hdr[6] = {0xa1b2c3d4, 0x00040002, 0, 0, 65535, 1};
        out.write(reinterpret_cast<const char*>(hdr), sizeof(hdr));
    }
    DPIEngine::Config cfg;
    cfg.num_load_balancers = 1;
    cfg.fps_per_lb = 4;
    DPIEngine eng(cfg);
    assert(eng.processFile(empty_pcap, out_pcap));
    assert(eng.getStats().total_packets.load() == 0);
    std::remove(empty_pcap.c_str());
    std::remove(out_pcap.c_str());
    std::cout << "[PASS] testEmptyPcapNoDeadlock\n";
}

void testDeterminismAcross1_2_4_8Workers() {
    std::string baseline_json;
    for (int w : {1, 2, 4, 8}) {
        DPIEngine::Config cfg;
        cfg.num_load_balancers = 1;
        cfg.fps_per_lb = w;
        DPIEngine eng(cfg);
        const std::string out_pcap = "/tmp/netsentry_p4_w" + std::to_string(w) + ".pcap";
        assert(eng.processFile(SYNTH_PCAP_PATH, out_pcap));
        std::remove(out_pcap.c_str());

        auto wcounts = eng.getWorkerPacketCounts();
        assert(static_cast<int>(wcounts.size()) == w);
        uint64_t sum = std::accumulate(wcounts.begin(), wcounts.end(), uint64_t{0});
        assert(sum == eng.getStats().total_packets.load());

        JsonExportInput j_in;
        j_in.input_file = "synthetic.pcap";
        j_in.total_packets = eng.getStats().total_packets.load();
        j_in.total_bytes = eng.getStats().total_bytes.load();
        j_in.tcp_packets = eng.getStats().tcp_packets.load();
        j_in.udp_packets = eng.getStats().udp_packets.load();
        j_in.forwarded_packets = eng.getStats().forwarded_packets.load();
        j_in.dropped_packets = eng.getStats().dropped_packets.load();
        j_in.config = cfg.detection_config;
        j_in.detection = eng.getDetectionSummary();
        std::string j = JsonExporter::serialize(j_in);
        if (w == 1) baseline_json = j;
        else assert(j == baseline_json);
    }
    std::cout << "[PASS] testDeterminismAcross1_2_4_8Workers\n";
}

} // namespace

int main() {
    testEmptyPcapNoDeadlock();
    testDeterminismAcross1_2_4_8Workers();
    std::cout << "All Phase 4 concurrency tests passed.\n";
    return 0;
}
