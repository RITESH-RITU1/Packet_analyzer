#include "types.h"
#include "pcap_reader.h"
#include "packet_parser.h"
#include "dpi_engine.h"

#include <cassert>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <vector>

using namespace DPI;
using namespace PacketAnalyzer;

namespace {

void testApplicationClassification() {
    // Positive tests
    assert(sniToAppType("www.netflix.com") == AppType::NETFLIX);
    assert(sniToAppType("netflix.com") == AppType::NETFLIX);
    assert(sniToAppType("WWW.MICROSOFT.COM") == AppType::MICROSOFT);
    assert(sniToAppType("login.microsoft.com") == AppType::MICROSOFT);
    assert(sniToAppType("twitter.com") == AppType::TWITTER);
    assert(sniToAppType("api.x.com") == AppType::TWITTER);
    assert(sniToAppType("x.com") == AppType::TWITTER);
    assert(sniToAppType("www.youtube.com") == AppType::YOUTUBE);
    assert(sniToAppType("yt3.ggpht.com") == AppType::YOUTUBE);
    assert(sniToAppType("www.google.com") == AppType::GOOGLE);
    assert(sniToAppType("github.com") == AppType::GITHUB);
    assert(sniToAppType("www.apple.com") == AppType::APPLE);
    assert(sniToAppType("www.cloudflare.com") == AppType::CLOUDFLARE);

    // Negative / look-alike tests (must NOT match the target app)
    assert(sniToAppType("notnetflix.com") == AppType::HTTPS);
    assert(sniToAppType("netflix.com.evil.example") == AppType::HTTPS);
    assert(sniToAppType("my-microsoft.com") == AppType::HTTPS);
    assert(sniToAppType("microsoft.com.attacker.org") == AppType::HTTPS);
    assert(sniToAppType("notx.com") == AppType::HTTPS);
    assert(sniToAppType("") == AppType::UNKNOWN);

    std::cout << "[PASS] testApplicationClassification\n";
}

void testPcapValidation() {
    PcapReader reader;
    assert(!reader.open("/tmp/nonexistent_netsentry_test.pcap"));

    // PCAPNG magic rejection
    const std::string pcapng_path = "/tmp/netsentry_test_pcapng.pcapng";
    {
        std::ofstream out(pcapng_path, std::ios::binary);
        uint32_t magic = 0x0a0d0d0a;
        out.write(reinterpret_cast<const char*>(&magic), sizeof(magic));
        char pad[20] = {0};
        out.write(pad, sizeof(pad));
    }
    assert(!reader.open(pcapng_path));
    std::remove(pcapng_path.c_str());

    // Valid test_dpi.pcap
    assert(reader.open(TEST_PCAP_PATH));
    RawPacket pkt;
    size_t count = 0;
    while (reader.readNextPacket(pkt)) {
        ++count;
    }
    assert(count == 77);
    reader.close();

    std::cout << "[PASS] testPcapValidation\n";
}

void testBidirectionalFlowAffinity() {
    FiveTuple fwd{0xC0A80164, 0x8EFAB9CE, 54552, 443, 6};
    FiveTuple rev{0x8EFAB9CE, 0xC0A80164, 443, 54552, 6};

    FiveTupleHash hasher;
    assert(hasher(fwd) == hasher(rev));

    std::cout << "[PASS] testBidirectionalFlowAffinity\n";
}

void testWorkerCountDeterminism() {
    const std::string out1 = "/tmp/netsentry_det_1.pcap";
    const std::string out2 = "/tmp/netsentry_det_2.pcap";

    DPIEngine::Config cfg1;
    cfg1.num_load_balancers = 1;
    cfg1.fps_per_lb = 1;
    DPIEngine eng1(cfg1);
    assert(eng1.processFile(TEST_PCAP_PATH, out1));

    DPIEngine::Config cfg2;
    cfg2.num_load_balancers = 2;
    cfg2.fps_per_lb = 2;
    DPIEngine eng2(cfg2);
    assert(eng2.processFile(TEST_PCAP_PATH, out2));

    const auto& s1 = eng1.getStats();
    const auto& s2 = eng2.getStats();
    assert(s1.total_packets.load() == s2.total_packets.load());
    assert(s1.tcp_packets.load() == s2.tcp_packets.load());
    assert(s1.udp_packets.load() == s2.udp_packets.load());
    assert(s1.forwarded_packets.load() == s2.forwarded_packets.load());
    assert(s1.dropped_packets.load() == s2.dropped_packets.load());

    std::remove(out1.c_str());
    std::remove(out2.c_str());

    std::cout << "[PASS] testWorkerCountDeterminism\n";
}

} // namespace

int main() {
    testApplicationClassification();
    testPcapValidation();
    testBidirectionalFlowAffinity();
    testWorkerCountDeterminism();
    std::cout << "All Phase 1 C++ tests passed.\n";
    return 0;
}
