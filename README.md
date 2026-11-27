# NetSentinel-DPI

**Multi-Threaded Deep Packet Inspection (DPI), TLS SNI Extraction & Stateful Traffic Filtering Engine in C++17**

[![C++17](https://img.shields.io/badge/C%2B%2B-17-blue.svg)](https://isocpp.org/)
[![CMake](https://img.shields.io/badge/Build-CMake%203.16%2B-064F8C.svg)](https://cmake.org/)
[![CI](https://github.com/Rkshah07/NetSentinel-DPI/actions/workflows/ci.yml/badge.svg)](https://github.com/Rkshah07/NetSentinel-DPI/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-38bdf8.svg)](https://rkshah07.github.io/NetSentinel-DPI/)

> **Live Interactive Web Analyzer:** [https://rkshah07.github.io/NetSentinel-DPI/](https://rkshah07.github.io/NetSentinel-DPI/) — inspect binary `.pcap` captures, extract TLS Client Hello SNIs & HTTP `Host` headers, simulate consistent-hash worker distribution, and export filtered `.pcap` files directly in your browser.

---

## Overview

**NetSentinel-DPI** is a zero-dependency **C++17** network packet inspection and traffic classification engine. It ingests raw **PCAP** captures, dissects **Ethernet / IPv4 / TCP / UDP** headers, tracks stateful **5-tuple flows**, extracts application-layer metadata (**TLS Client Hello SNI** and **HTTP `Host` headers**), enforces dynamic **IP, Application, and Domain** blocking policies, and outputs filtered PCAP captures alongside detailed telemetry reports.

### Key Engineering Highlights

- **Multi-Threaded Producer-Consumer Pipeline (`src/dpi_mt.cpp`):** Decouples PCAP ingestion, consistent-hash load balancing (`LoadBalancer`), parallel inspection (`FastPath`), and output serialization using bounded, mutex/condition-variable synchronized queues (`TSQueue<T>`).
- **Consistent 5-Tuple Flow Affinity:** Routes all packets sharing a `(src_ip, dst_ip, src_port, dst_port, protocol)` tuple via `FiveTupleHash` to the same `FastPath` worker thread, enabling lock-free per-worker flow tables (`std::unordered_map`) without cross-thread state contention.
- **Zero-Dependency Binary Protocol Dissection:** Custom portable network-to-host byte-order utilities (`include/platform.h`) and protocol parsers (`src/pcap_reader.cpp`, `src/packet_parser.cpp`) for PCAP global/packet headers, Ethernet frames, variable-length IPv4 options, and TCP/UDP headers.
- **Encrypted Traffic Classification via TLS SNI Inspection (`src/sni_extractor.cpp`):** Parses TLS Handshake (`0x16`) Client Hello (`0x01`) records to locate Extension `0x0000` (Server Name Indication), classifying HTTPS traffic across 18+ application signatures (YouTube, Netflix, Microsoft, GitHub, Cloudflare, Discord, Zoom, etc.) without TLS decryption.
- **Stateful Flow-Level Enforcement:** Marks flows as blocked upon rule match (IP blacklist, `AppType` policy, or domain substring match) and drops all subsequent packets in the same flow.

---

## Tech Stack

| Category | Technologies & Standards |
| --- | --- |
| **Core Engine** | C++17 (`std::thread`, `std::mutex`, `std::condition_variable`, `std::atomic`, `std::unordered_map`, `std::optional`) |
| **Networking & Protocols** | PCAP Binary Format, Ethernet (L2), IPv4 (L3), TCP / UDP (L4), TLS 1.2 / 1.3 Client Hello SNI, HTTP `Host`, DNS |
| **Build & Tooling** | CMake 3.16+, `g++` / `clang++` / MSVC, Python 3 (`generate_test_pcap.py`) |
| **Web Live Analyzer** | HTML5, CSS3, Vanilla JavaScript (`Uint8Array` / `DataView` binary parser), GitHub Pages |
| **CI/CD & DevOps** | GitHub Actions (`ubuntu-latest` automated CMake build & PCAP verification) |

---

## System Architecture

```text
  Input PCAP (capture.pcap)
             │
             ▼
  ┌─────────────────────┐
  │    Reader Thread     │   Parses PCAP + Ethernet/IPv4/TCP/UDP
  └──────────┬──────────┘
             │  hash(5-tuple) % num_lbs
     ┌───────┴───────┐
     ▼               ▼
  ┌──────┐       ┌──────┐
  │ LB 0 │       │ LB 1 │    Load Balancer Threads
  └──┬───┘       └──┬───┘
     │ hash % fps   │ hash % fps
   ┌─┴──┐         ┌─┴──┐
   ▼    ▼         ▼    ▼
 ┌───┐┌───┐     ┌───┐┌───┐
 │FP0││FP1│     │FP2││FP3│   Fast-Path Workers (Per-worker flow table, SNI, Rules)
 └─┬─┘└─┬─┘     └─┬─┘└─┬─┘
   └────┴────┬────┴────┘
             ▼
  ┌─────────────────────┐
  │ Output Writer Thread │   Serializes forwarded packets to filtered.pcap
  └─────────────────────┘
```

---

## Repository Structure

```text
NetSentinel-DPI/
├── CMakeLists.txt              # CMake build for multi-threaded & single-threaded targets
├── generate_test_pcap.py       # Synthetic PCAP generator (TLS SNI, HTTP, DNS, TCP/UDP)
├── test_dpi.pcap               # Sample 77-packet network capture
├── WINDOWS_SETUP.md            # Windows (MSYS2/MinGW, MSVC, WSL) build guide
├── docs/
│   └── index.html              # GitHub Pages interactive PCAP/DPI web analyzer
├── include/
│   ├── types.h                 # FiveTuple, FiveTupleHash, AppType, ConnectionState
│   ├── pcap_reader.h           # PCAP binary file reader
│   ├── packet_parser.h         # L2/L3/L4 protocol parser
│   ├── sni_extractor.h         # TLS Client Hello SNI & HTTP Host extractors
│   ├── platform.h              # Portable endianness conversion helpers
│   ├── thread_safe_queue.h     # Bounded thread-safe queue template
│   ├── load_balancer.h         # Load balancer worker interface
│   ├── fast_path.h             # Fast-path inspection worker interface
│   ├── connection_tracker.h    # Flow state table & lifecycle manager
│   ├── rule_manager.h          # IP / App / Domain rule matching engine
│   └── dpi_engine.h            # Modular DPI orchestrator interface
└── src/
    ├── dpi_mt.cpp              # Multi-threaded DPI engine (primary CLI)
    ├── main_working.cpp        # Single-threaded DPI engine (reference CLI)
    ├── pcap_reader.cpp
    ├── packet_parser.cpp
    ├── sni_extractor.cpp
    ├── types.cpp
    └── ...                     # Modular component implementations
```

---

## Build & Run

### Prerequisites
- C++17 compiler (`g++`, `clang++`, or MSVC)
- CMake 3.16+ (optional; direct `g++` commands also supported)
- Python 3 (optional, only for regenerating `test_dpi.pcap`)

### Option 1: Build with CMake (Linux / macOS / Windows)

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

This produces:
- `build/netsentinel_dpi` — Multi-threaded DPI engine
- `build/netsentinel_simple` — Single-threaded reference engine

### Option 2: Direct `g++` Compilation

```bash
# Multi-threaded engine
g++ -std=c++17 -pthread -O2 -I include -o netsentinel_dpi \
    src/dpi_mt.cpp src/pcap_reader.cpp src/packet_parser.cpp src/sni_extractor.cpp src/types.cpp

# Single-threaded reference engine
g++ -std=c++17 -O2 -I include -o netsentinel_simple \
    src/main_working.cpp src/pcap_reader.cpp src/packet_parser.cpp src/sni_extractor.cpp src/types.cpp
```

### Usage

```bash
# Run on included sample capture with blocking rules
./netsentinel_dpi test_dpi.pcap filtered.pcap \
    --block-app YouTube \
    --block-ip 192.168.1.50 \
    --lbs 2 --fps 2
```

**CLI Options:**
- `--block-ip <ip>` — Drop all traffic from the specified source IPv4 address
- `--block-app <app>` — Block traffic classified as a specific application (e.g., `YouTube`, `Facebook`, `TikTok`, `Netflix`)
- `--block-domain <substr>` — Block traffic whose extracted SNI/Host contains `<substr>`
- `--lbs <n>` — Number of Load Balancer threads (default: `2`)
- `--fps <n>` — Fast-Path worker threads per Load Balancer (default: `2`)

---

## Sample Output (`test_dpi.pcap`)

```text
╔══════════════════════════════════════════════════════════════╗
║         NetSentinel-DPI v2.0 (Multi-Threaded Engine)          ║
╠══════════════════════════════════════════════════════════════╣
║ Load Balancers:  2    FPs per LB:  2    Total FPs:  4     ║
╚══════════════════════════════════════════════════════════════╝

[Rules] Blocked IP: 192.168.1.50
[Rules] Blocked app: YouTube
Opened PCAP file: test_dpi.pcap
  Version: 2.4
  Snaplen: 65535 bytes
  Link type: 1 (Ethernet)
[Reader] Processing packets...
[Reader] Done reading 77 packets

╔══════════════════════════════════════════════════════════════╗
║                      PROCESSING REPORT                        ║
╠══════════════════════════════════════════════════════════════╣
║ Total Packets:                77                           ║
║ Total Bytes:                5738                           ║
║ TCP Packets:                  73                           ║
║ UDP Packets:                   4                           ║
╠══════════════════════════════════════════════════════════════╣
║ Forwarded:                    71                           ║
║ Dropped:                       6                           ║
╠══════════════════════════════════════════════════════════════╣
║ THREAD STATISTICS                                             ║
║   LB0 dispatched:             53                           ║
║   LB1 dispatched:             24                           ║
║   FP0 processed:              53                           ║
║   FP1 processed:               0                           ║
║   FP2 processed:               0                           ║
║   FP3 processed:              24                           ║
╚══════════════════════════════════════════════════════════════╝

[Detected Domains/SNIs]
  - zoom.us -> Zoom
  - www.youtube.com -> YouTube
  - www.facebook.com -> Facebook
  - www.instagram.com -> Instagram
  - open.spotify.com -> Spotify
  - www.google.com -> Google
  - www.amazon.com -> Amazon
  - web.telegram.org -> Telegram
  - discord.com -> Discord
  - www.cloudflare.com -> Cloudflare
  - www.netflix.com -> Netflix
  - www.tiktok.com -> TikTok
  - github.com -> GitHub
  - www.microsoft.com -> Microsoft
  - twitter.com -> Twitter/X
  - www.apple.com -> Apple
```

---

## License

Licensed under the [MIT License](LICENSE).
