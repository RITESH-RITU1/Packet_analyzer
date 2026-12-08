#include <iostream>
#include <string>
#include <sstream>
#include <vector>
#include "dpi_engine.h"
#include "json_exporter.h"

using namespace DPI;

void printUsage(const char* program) {
    std::cout << R"(
╔══════════════════════════════════════════════════════════════╗
║                    DPI ENGINE v1.0                            ║
║               Deep Packet Inspection System                   ║
╚══════════════════════════════════════════════════════════════╝

Usage: )" << program << R"( <input.pcap> <output.pcap> [options]

Arguments:
  input.pcap     Input PCAP file (captured user traffic)
  output.pcap    Output PCAP file (filtered traffic to internet)

Options:
  --block-ip <ip>        Block packets from source IP
  --block-app <app>      Block application (e.g., YouTube, Facebook)
  --block-domain <dom>   Block domain (supports wildcards: *.facebook.com)
  --rules <file>         Load blocking rules from file
  --lbs <n>              Number of load balancer threads (default: 2)
  --fps <n>              FP threads per LB (default: 2)
  --verbose              Enable verbose output

Examples:
  )" << program << R"( capture.pcap filtered.pcap
  )" << program << R"( capture.pcap filtered.pcap --block-app YouTube
  )" << program << R"( capture.pcap filtered.pcap --block-ip 192.168.1.50 --block-domain *.tiktok.com
  )" << program << R"( capture.pcap filtered.pcap --rules blocking_rules.txt

Supported Apps for Blocking:
  Google, YouTube, Facebook, Instagram, Twitter/X, Netflix, Amazon,
  Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub

Architecture:
  ┌─────────────┐
  │ PCAP Reader │  Reads packets from input file
  └──────┬──────┘
         │ hash(5-tuple) % num_lbs
         ▼
  ┌──────┴──────┐
  │ Load Balancer │  2 LB threads distribute to FPs
  │   LB0 │ LB1   │
  └──┬────┴────┬──┘
     │         │  hash(5-tuple) % fps_per_lb
     ▼         ▼
  ┌──┴──┐   ┌──┴──┐
  │FP0-1│   │FP2-3│  4 FP threads: DPI, classification, blocking
  └──┬──┘   └──┬──┘
     │         │
     ▼         ▼
  ┌──┴─────────┴──┐
  │ Output Writer │  Writes forwarded packets to output
  └───────────────┘

)";
}

std::vector<std::string> split(const std::string& s) {
    std::vector<std::string> tokens;
    std::istringstream iss(s);
    std::string token;
    while (iss >> token) {
        tokens.push_back(token);
    }
    return tokens;
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        printUsage(argv[0]);
        return 1;
    }
    
    std::string input_file = argv[1];
    std::string output_file = argv[2];
    
    // Parse options
    DPIEngine::Config config;
    config.num_load_balancers = 2;
    config.fps_per_lb = 2;
    
    std::vector<std::string> block_ips;
    std::vector<std::string> block_apps;
    std::vector<std::string> block_domains;
    std::string rules_file;
    std::string json_out_file;
    std::string bench_out_file;
    
    for (int i = 3; i < argc; i++) {
        std::string arg = argv[i];
        
        if (arg == "--block-ip" && i + 1 < argc) {
            block_ips.push_back(argv[++i]);
        } else if (arg == "--block-app" && i + 1 < argc) {
            block_apps.push_back(argv[++i]);
        } else if (arg == "--block-domain" && i + 1 < argc) {
            block_domains.push_back(argv[++i]);
        } else if (arg == "--rules" && i + 1 < argc) {
            rules_file = argv[++i];
        } else if (arg == "--json-out" && i + 1 < argc) {
            json_out_file = argv[++i];
        } else if (arg == "--bench-out" && i + 1 < argc) {
            bench_out_file = argv[++i];
        } else if (arg == "--workers" && i + 1 < argc) {
            std::string w_str = argv[++i];
            try {
                size_t idx = 0;
                long w = std::stol(w_str, &idx, 10);
                if (idx != w_str.size() || w < 1 || w > 64) {
                    std::cerr << "Error: --workers must be an integer in [1, 64]\n";
                    return 1;
                }
                config.num_load_balancers = 1;
                config.fps_per_lb = static_cast<int>(w);
            } catch (...) {
                std::cerr << "Error: --workers must be an integer in [1, 64]\n";
                return 1;
            }
        } else if (arg == "--config" && i + 1 < argc) {
            std::vector<std::string> cfg_warnings;
            std::string cfg_err;
            if (!config.detection_config.loadFromFile(argv[++i], cfg_warnings, cfg_err)) {
                std::cerr << "Error loading detection config: " << cfg_err << "\n";
                return 1;
            }
            for (const auto& w : cfg_warnings) {
                std::cerr << "Config warning: " << w << "\n";
            }
        } else if (arg == "--lbs" && i + 1 < argc) {
            config.num_load_balancers = std::stoi(argv[++i]);
        } else if (arg == "--fps" && i + 1 < argc) {
            config.fps_per_lb = std::stoi(argv[++i]);
        } else if (arg == "--verbose") {
            config.verbose = true;
        } else if (arg == "--help" || arg == "-h") {
            printUsage(argv[0]);
            return 0;
        }
    }
    
    // Create DPI engine
    DPIEngine engine(config);
    
    // Initialize
    if (!engine.initialize()) {
        std::cerr << "Failed to initialize DPI engine\n";
        return 1;
    }
    
    // Load rules from file if specified
    if (!rules_file.empty()) {
        engine.loadRules(rules_file);
    }
    
    // Apply command-line blocking rules
    for (const auto& ip : block_ips) {
        engine.blockIP(ip);
    }
    
    for (const auto& app : block_apps) {
        engine.blockApp(app);
    }
    
    for (const auto& domain : block_domains) {
        engine.blockDomain(domain);
    }
    
    // Process the file
    if (!engine.processFile(input_file, output_file)) {
        std::cerr << "Failed to process file\n";
        return 1;
    }

    if (!json_out_file.empty()) {
        NetSentry::JsonExportInput j_in;
        j_in.input_file = input_file;
        const auto& st = engine.getStats();
        j_in.total_packets = st.total_packets.load();
        j_in.total_bytes = st.total_bytes.load();
        j_in.tcp_packets = st.tcp_packets.load();
        j_in.udp_packets = st.udp_packets.load();
        j_in.forwarded_packets = st.forwarded_packets.load();
        j_in.dropped_packets = st.dropped_packets.load();
        j_in.config = config.detection_config;
        j_in.detection = engine.getDetectionSummary();
        std::string j_err;
        if (!NetSentry::JsonExporter::writeAtomic(json_out_file, j_in, j_err)) {
            std::cerr << "Error writing JSON report: " << j_err << "\n";
            return 1;
        }
        std::cout << "JSON report written to: " << json_out_file << "\n";
    }

    if (!bench_out_file.empty()) {
        auto wcounts = engine.getWorkerPacketCounts();
        std::ofstream bf(bench_out_file);
        if (bf.is_open()) {
            bf << "{\n  \"workers\": " << wcounts.size() << ",\n  \"workerPacketCounts\": [";
            for (size_t k = 0; k < wcounts.size(); ++k) {
                if (k > 0) bf << ", ";
                bf << wcounts[k];
            }
            bf << "]\n}\n";
        }
    }
    
    std::cout << "\nProcessing complete!\n";
    std::cout << "Output written to: " << output_file << "\n";
    
    return 0;
}
