# NMEA2000_IPG100

A C++ implementation for interfacing with Maretron IPG100 devices to access NMEA2000 networks over TCP/IP using the reverse-engineered proprietary protocol.

## Overview

The Maretron IPG100 is an ethernet gateway that provides access to NMEA2000 networks via TCP/IP connection. This component implements the NMEA2000 interface using the IPG100's proprietary two-phase protocol discovered through reverse engineering.

## Features

- **Qt-free implementation**: Uses standard POSIX sockets for maximum portability
- **Network discovery**: Automatically discovers IPG100 devices using UDP broadcasts
- **IPG100 proprietary protocol**: Implements the reverse-engineered two-phase protocol
- **Connection management**: Robust connection handling with timeouts and error recovery
- **Cross-platform**: Works on Linux, macOS, and other UNIX-like systems

## Protocol

This implementation uses the **IPG100 proprietary protocol** discovered through reverse engineering:

- **Phase 1**: UDP discovery on port 65499
- **Phase 2**: TCP data streaming on port 65500

See `reverse-engineering/PROTOCOL_REVERSE_ENGINEERING.md` for complete protocol documentation.

## Dependencies

- Standard C++11 compiler
- POSIX socket support (standard on Linux/macOS)
- NMEA2000 library (included in parent project)

## Files

### Core Implementation

- `NMEA2000_IPG100.h/cpp` - Main component implementation
- `CMakeLists.txt` - CMake build configuration
- `Makefile` - Standalone build system

### Protocol Development & Testing

Available in `reverse-engineering/` directory:

- `ipg100_test.cpp` - Standalone protocol test client
- `ipg100_prototype.cpp` - Protocol prototype implementation
- `analyze_tcp.cpp` - TCP data frame analyzer

### Analysis Tools & Scripts

Available in `reverse-engineering/` directory:

- `correlate_traffic.py` - CAN/network traffic correlation
- `analyze_ipg100_tcp.py` - TCP protocol analysis
- `ipg100_monitor.py` - UDP discovery monitoring
- `ipg100_client.py` - Python protocol client

### Captured Data & Logs

Available in `reverse-engineering/` directory:

- `can_n2k_session.log` - CAN bus traffic during analysis
- `udp_n2k_session.log` - UDP discovery traffic
- `ipg100_capture*.pcap` - Network packet captures
- `ipg100_udp_traffic_*.log` - UDP monitoring sessions
- `tcp_data.txt` - Extracted TCP payload data

### Documentation

- `reverse-engineering/PROTOCOL_REVERSE_ENGINEERING.md` - Complete protocol documentation
- `README.md` - This file

## Building

### Standalone Test Client

The test client is now in the `reverse-engineering/` directory:

```bash
cd reverse-engineering
make ipg100_test
./ipg100_test
```

### TCP Analyzer

The analyzer is now in the `reverse-engineering/` directory:

```bash
cd reverse-engineering  
make analyze
./analyze_tcp
```

### Integration with Main Project

Include in your CMake or Makefile as a standard component.

## Usage

### Basic Connection

```cpp
#include "NMEA2000_IPG100.h"

// Create IPG100 interface  
tNMEA2000_IPG100 nmea2000("192.168.50.208", 65500);

// Initialize and open connection
if (nmea2000.open()) {
    std::cout << "Connected to IPG100!" << std::endl;
    // Process NMEA2000 messages...
} else {
    std::cout << "Failed to connect" << std::endl;
}
```

### Device Discovery

The component automatically discovers IPG100 devices using UDP broadcasts on port 65499.

## Development History

This implementation was developed through reverse engineering the IPG100 protocol:

1. **Traffic Capture**: Used N2KAnalyzer under Wine to generate client traffic
2. **Protocol Analysis**: Captured and analyzed UDP/TCP traffic with tcpdump/tshark  
3. **Frame Structure**: Decoded binary frame format through pattern analysis
4. **Implementation**: Built working prototype and test clients
5. **Validation**: Successfully connected to real IPG100 and received NMEA2000 data

## Status

- ✅ **Protocol Discovery**: Complete
- ✅ **UDP Discovery**: Working  
- ✅ **TCP Connection**: Working
- ✅ **Data Reception**: Working
- ✅ **Frame Parsing**: Implemented (needs refinement)
- ✅ **NMEA2000 Integration**: Complete
- 📋 **Live Testing**: Ready for validation

## Testing

### Component Integration Test

```bash
make test
```

### Live IPG100 Testing

```bash
cd reverse-engineering
make test
```
