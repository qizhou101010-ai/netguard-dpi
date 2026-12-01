cmake_minimum_required(VERSION 3.20)
project(netguard_dpi VERSION 0.4.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(NETGUARD_ENABLE_ASAN "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(NETGUARD_ENABLE_TSAN "Enable ThreadSanitizer" OFF)
option(NETGUARD_BUILD_TESTS "Build GoogleTest unit tests" ON)

find_package(Threads REQUIRED)
find_package(PcapPlusPlus REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(NDPI REQUIRED IMPORTED_TARGET libndpi)

add_library(netguard_core STATIC
    src/siphash.cpp
    src/flow_key.cpp
    src/packet_parser.cpp
    src/frag_reassembler.cpp
    src/pcap_reader.cpp
    src/ndpi_wrapper.cpp
    src/alert_sink.cpp
    src/anomaly_detector.cpp
    src/flow_table.cpp
    src/engine.cpp
)

target_include_directories(netguard_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(netguard_core PUBLIC
    PcapPlusPlus::Pcap++
    PcapPlusPlus::Packet++
    PcapPlusPlus::Common++
    PkgConfig::NDPI
    Threads::Threads
)

target_compile_options(netguard_core PRIVATE
    -Wall -Wextra -Wpedantic -Wshadow
)

if(NETGUARD_ENABLE_ASAN)
    target_compile_options(netguard_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer -g)
    target_link_options(netguard_core PUBLIC -fsanitize=address,undefined)
elseif(NETGUARD_ENABLE_TSAN)
    target_compile_options(netguard_core PUBLIC -fsanitize=thread -fno-omit-frame-pointer -g)
    target_link_options(netguard_core PUBLIC -fsanitize=thread)
endif()

add_executable(netguard_dpi src/main.cpp)
target_link_libraries(netguard_dpi PRIVATE netguard_core)
target_compile_options(netguard_dpi PRIVATE -Wall -Wextra -Wpedantic -Wshadow)

if(NETGUARD_BUILD_TESTS)
    enable_testing()
    find_package(GTest REQUIRED)

    add_executable(netguard_tests
        tests/test_flow_key.cpp
        tests/test_pcap_reader.cpp
        tests/test_spsc_queue.cpp
        tests/test_flow_table.cpp
        tests/test_reassembly_m25.cpp
        tests/test_engine_m2.cpp
        tests/test_ndpi_and_alerts_m3.cpp
        tests/test_a3_and_m4.cpp
    )
    target_link_libraries(netguard_tests PRIVATE
        netguard_core
        GTest::gtest_main
    )
    target_compile_options(netguard_tests PRIVATE -Wall -Wextra -Wpedantic)

    include(GoogleTest)
    gtest_discover_tests(netguard_tests)
endif()
