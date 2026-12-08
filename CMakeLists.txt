cmake_minimum_required(VERSION 3.16)
project(PacketAnalyzer VERSION 1.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(Threads REQUIRED)

# Include directories
include_directories(${CMAKE_SOURCE_DIR}/include)

# Basic packet analyzer
add_executable(packet_analyzer
    src/main.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
)

# Multithreaded DPI engine
add_executable(dpi_engine
    src/main_dpi.cpp
    src/dpi_engine.cpp
    src/load_balancer.cpp
    src/fast_path.cpp
    src/connection_tracker.cpp
    src/rule_manager.cpp
    src/sni_extractor.cpp
    src/types.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
)
target_link_libraries(dpi_engine PRIVATE Threads::Threads)

enable_testing()

add_executable(test_phase1
    tests/cpp/test_phase1.cpp
    src/dpi_engine.cpp
    src/load_balancer.cpp
    src/fast_path.cpp
    src/connection_tracker.cpp
    src/rule_manager.cpp
    src/sni_extractor.cpp
    src/types.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
)
target_link_libraries(test_phase1 PRIVATE Threads::Threads)
target_compile_definitions(test_phase1 PRIVATE TEST_PCAP_PATH="${CMAKE_SOURCE_DIR}/test_dpi.pcap")
add_test(NAME phase1_tests COMMAND test_phase1)
