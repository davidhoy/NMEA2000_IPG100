# IPG100 Protocol Reverse Engineering

This directory contains all the tools, scripts, data, and documentation from the IPG100 protocol reverse engineering effort.

## Protocol Documentation

- `PROTOCOL_REVERSE_ENGINEERING.md` - Complete protocol specification and implementation guide

## Development Tools

### Test & Prototype Clients
- `ipg100_test.cpp` - Standalone protocol test client (working implementation)
- `ipg100_prototype.cpp` - Early prototype implementation
- `Makefile` - Build system for all development tools

### Analysis Tools
- `analyze_tcp.cpp` - TCP data frame analyzer for protocol discovery
- `analyze_ipg100_tcp.py` - Python TCP protocol analysis script
- `correlate_traffic.py` - CAN/network traffic correlation tool

### Monitoring Scripts
- `ipg100_monitor.py` - UDP discovery monitoring
- `ipg100_client.py` - Python protocol client implementation

## Captured Data

### Network Traffic
- `ipg100_capture.pcap` - Network packet capture during N2KAnalyzer session
- `ipg100_capture_fixed.pcap` - Processed packet capture
- `tcp_data.txt` - Extracted TCP payload data for analysis

### CAN Bus Traffic
- `can_n2k_session.log` - CAN bus traffic (22,774 frames during analysis session)

### UDP Discovery Traffic
- `udp_n2k_session.log` - UDP discovery broadcast monitoring
- `ipg100_udp_traffic_*.log` - Multiple UDP monitoring sessions

## Building & Testing

### Build All Tools
```bash
make
```

### Test IPG100 Connection
```bash
make test
# or directly:
./ipg100_test
```

### Analyze TCP Data
```bash
make analyze
# or directly:
./analyze_tcp
```

### Clean Build Files
```bash
make clean
```

## Usage Notes

- The `ipg100_test` client is a working implementation that successfully connects to IPG100 devices
- All captured data is from real IPG100 traffic during reverse engineering
- The analysis tools helped decode the binary protocol structure
- See the main protocol documentation for complete technical details

## Historical Context

This reverse engineering was necessary because:
1. No public IPG100 protocol documentation exists
2. Existing libraries used incorrect protocols (Actisense NGT-1)
3. Direct traffic analysis with N2KAnalyzer revealed the true proprietary protocol

The effort successfully decoded the two-phase IPG100 protocol and created working client implementations.
