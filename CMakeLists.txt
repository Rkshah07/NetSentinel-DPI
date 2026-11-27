cmake_minimum_required(VERSION 3.16)
project(NetSentinelDPI VERSION 2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(Threads REQUIRED)

set(CORE_SOURCES
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
    src/types.cpp
)

# Multi-threaded DPI Engine (Primary)
add_executable(netsentinel_dpi
    src/dpi_mt.cpp
    ${CORE_SOURCES}
)
target_include_directories(netsentinel_dpi PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(netsentinel_dpi PRIVATE Threads::Threads)

# Single-threaded DPI Engine (Reference / Lightweight)
add_executable(netsentinel_simple
    src/main_working.cpp
    ${CORE_SOURCES}
)
target_include_directories(netsentinel_simple PRIVATE ${CMAKE_SOURCE_DIR}/include)
