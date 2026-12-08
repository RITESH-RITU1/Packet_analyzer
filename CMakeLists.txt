cmake_minimum_required(VERSION 3.16)
project(PacketAnalyzer VERSION 1.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(ENABLE_TSAN "Enable ThreadSanitizer" OFF)
if(ENABLE_TSAN)
    add_compile_options(-fsanitize=thread -g -O1)
    add_link_options(-fsanitize=thread)
endif()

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
    src/detection_config.cpp
    src/detection_engine.cpp
    src/json_exporter.cpp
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
    src/detection_config.cpp
    src/detection_engine.cpp
    src/json_exporter.cpp
)
target_link_libraries(test_phase1 PRIVATE Threads::Threads)
target_compile_definitions(test_phase1 PRIVATE TEST_PCAP_PATH="${CMAKE_SOURCE_DIR}/test_dpi.pcap")
add_test(NAME phase1_tests COMMAND test_phase1)

add_executable(test_detection_rules
    tests/cpp/test_detection_rules.cpp
    src/detection_config.cpp
    src/detection_engine.cpp
    src/sni_extractor.cpp
)
add_test(NAME detection_rules_tests COMMAND test_detection_rules)

add_executable(test_detection_config_and_time
    tests/cpp/test_detection_config_and_time.cpp
    src/detection_config.cpp
    src/detection_engine.cpp
    src/json_exporter.cpp
)
add_test(NAME detection_config_and_time_tests COMMAND test_detection_config_and_time)

add_executable(test_detection_integration
    tests/cpp/test_detection_integration.cpp
    src/dpi_engine.cpp
    src/load_balancer.cpp
    src/fast_path.cpp
    src/connection_tracker.cpp
    src/rule_manager.cpp
    src/sni_extractor.cpp
    src/types.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/detection_config.cpp
    src/detection_engine.cpp
    src/json_exporter.cpp
)
target_link_libraries(test_detection_integration PRIVATE Threads::Threads)
target_compile_definitions(test_detection_integration PRIVATE SYNTH_PCAP_PATH="${CMAKE_SOURCE_DIR}/tests/fixtures/generated/netsentry_synthetic.pcap")
add_test(NAME detection_integration_tests COMMAND test_detection_integration)

add_executable(test_phase2_targeted
    tests/cpp/test_phase2_targeted.cpp
    src/dpi_engine.cpp
    src/load_balancer.cpp
    src/fast_path.cpp
    src/connection_tracker.cpp
    src/rule_manager.cpp
    src/sni_extractor.cpp
    src/types.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/detection_config.cpp
    src/detection_engine.cpp
    src/json_exporter.cpp
)
target_link_libraries(test_phase2_targeted PRIVATE Threads::Threads)
target_compile_definitions(test_phase2_targeted PRIVATE SYNTH_PCAP_PATH="${CMAKE_SOURCE_DIR}/tests/fixtures/generated/netsentry_synthetic.pcap")
add_test(NAME phase2_targeted_tests COMMAND test_phase2_targeted)

add_executable(test_json_exporter
    tests/cpp/test_json_exporter.cpp
    src/json_exporter.cpp
    src/detection_config.cpp
)
add_test(NAME json_exporter_tests COMMAND test_json_exporter)

add_executable(test_phase4_concurrency
    tests/cpp/test_phase4_concurrency.cpp
    src/dpi_engine.cpp
    src/load_balancer.cpp
    src/fast_path.cpp
    src/connection_tracker.cpp
    src/rule_manager.cpp
    src/sni_extractor.cpp
    src/types.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/detection_config.cpp
    src/detection_engine.cpp
    src/json_exporter.cpp
)
target_link_libraries(test_phase4_concurrency PRIVATE Threads::Threads)
target_compile_definitions(test_phase4_concurrency PRIVATE SYNTH_PCAP_PATH="${CMAKE_SOURCE_DIR}/tests/fixtures/generated/netsentry_synthetic.pcap")
add_test(NAME phase4_concurrency_tests COMMAND test_phase4_concurrency)
