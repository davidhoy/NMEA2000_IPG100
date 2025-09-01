# IPG100 Protocol Reverse Engineering

**Component:** NMEA2000_IPG100  
**Date:** September 1, 2025  
**Status:** Protocol Discovered - Implementation In Progress  

## Overview

The Maretron IPG100 Internet Protocol Gateway uses a proprietary two-phase protocol for NMEA2000 data transmission over TCP/IP networks. This document describes our reverse engineering findings and implementation approach.

## Protocol Discovery Process

### Methodology
1. **Network Traffic Capture**: Used tcpdump/tshark to capture IPG100 network communication
2. **CAN Bus Monitoring**: Simultaneous monitoring of NMEA2000 CAN traffic on vcan0
3. **Protocol Analysis**: Used N2KAnalyzer under Wine to generate real client traffic
4. **Data Correlation**: Correlated CAN frames with network packets to understand data flow

### Tools Used
- `tcpdump`/`tshark` for packet capture
- `candump` for CAN bus monitoring
- N2KAnalyzer (Windows application under Wine) for generating client traffic
- Custom Python scripts for UDP monitoring and TCP analysis

## Protocol Architecture

### Two-Phase Communication

#### Phase 1: UDP Discovery (Port 65499)
**Purpose**: Device discovery and network presence announcement

**IPG100 Broadcast Pattern**:
```
Interval: Every 10 seconds
Port: 65499 (UDP broadcast)
Payload: "IPG, return ping ACK" + 12 bytes binary data
Total Length: 34 bytes

Hex Format:
49 50 47 2c 20 72 65 74 75 72 6e 20 70 69 6e 67 20 41 43 4b 00 01 00 00 00 00 [6 bytes device-specific]
```

**Client Response Pattern**:
```
Client broadcasts own discovery response:
Port: 65499 (UDP broadcast)  
Payload: "IPG, return ping ACK"
Total Length: 22 bytes

Hex Format:
49 50 47 2c 20 72 65 74 75 72 6e 20 70 69 6e 67 20 41 43 4b 00 00
```

#### Phase 2: TCP Data Connection (Port 65500)
**Purpose**: High-speed NMEA2000 data streaming

**Connection Flow**:
1. Client discovers IPG100 via UDP broadcast
2. Client initiates TCP connection to `IPG100_IP:65500`
3. Brief handshake exchange (6-byte client request observed)
4. IPG100 begins streaming NMEA2000 frame data
5. Bidirectional communication maintained during session

## Traffic Analysis Results

### Capture Session Data
- **Duration**: ~4 minutes during active N2KAnalyzer session
- **CAN Frames**: 22,774 frames captured from vcan0
- **TCP Packets**: 2,056 data packets on port 65500
- **UDP Packets**: 51 discovery-related packets

### Network Communication Breakdown

#### UDP Discovery Traffic
```
IPG100 (192.168.50.208): Regular "IPG" broadcasts
TSM810c (192.168.50.107): Response "IPG" broadcasts  
Multi-device (192.168.50.249): "IPG", "MBB", "WSV" responses
N2KAnalyzer (172.17.0.1): Docker/Wine client responses
```

#### TCP Data Stream Characteristics
- **Primary Connection**: `192.168.50.208:65500 ↔ Client:dynamic_port`
- **Data Flow**: Continuous streaming from IPG100 to client
- **Payload Sizes**: Variable (6-126 bytes per packet)
- **Frame Rate**: High frequency during active session
- **Content**: Binary NMEA2000 frame data with protocol wrapper

### CAN Bus Activity Correlation

**Top PGNs During Session**:
- `19FA04`: 2,596 frames (Unknown/proprietary)
- `19F307`: 2,188 frames (GNSS Position Data)  
- `19F212`: 1,966 frames (Temperature)
- `19F014`: 1,727 frames (Unknown/proprietary)
- `09FD02`: 1,242 frames (Unknown/proprietary)
- `19F214`: 1,069 frames (Engine Parameters)

## Protocol Implementation

### Discovery Phase Implementation

```cpp
class IPG100Discovery {
private:
    static constexpr int DISCOVERY_PORT = 65499;
    static constexpr const char* DISCOVERY_MSG = "IPG, return ping ACK";
    
public:
    bool DiscoverIPG100(std::string& ipg100_ip);
    void SendDiscoveryResponse();
};
```

### TCP Data Connection Implementation

```cpp
class IPG100Connection {
private:
    static constexpr int DATA_PORT = 65500;
    std::string ipg100_ip;
    int tcp_socket;
    
public:
    bool Connect(const std::string& ip);
    bool SendHandshake();
    bool ReceiveFrames(std::vector<tN2kMsg>& messages);
    void Disconnect();
};
```

### Frame Parsing Strategy

**Observed TCP Payload Pattern**:
```
Sample hex data suggests frame structure:
026X XXXX [frame_data] - Possible length prefix + frame content
```

**Implementation Approach**:
1. Parse TCP stream for frame boundaries
2. Extract NMEA2000 frame data from protocol wrapper
3. Convert to standard `tN2kMsg` format
4. Feed into existing NMEA2000 message processing pipeline

## Integration Architecture

### Component Structure
```
NMEA2000_IPG100/
├── NMEA2000_IPG100.h      # Main interface header
├── NMEA2000_IPG100.cpp    # Implementation  
├── IPG100Discovery.cpp    # UDP discovery logic
├── IPG100Connection.cpp   # TCP data connection
├── IPG100Protocol.cpp     # Frame parsing/protocol handling
└── README.md             # This documentation
```

### Integration with Existing Code
- Inherits from `tNMEA2000` base class
- Implements standard message callback interface
- Compatible with existing PGN handlers and message processing
- Maintains same API as other NMEA2000 transport layers

## Current Status

### ✅ Completed
- [x] Protocol discovery and analysis
- [x] UDP discovery phase understanding
- [x] TCP data connection identification  
- [x] Traffic capture and correlation
- [x] Basic protocol documentation

### 🚧 In Progress
- [x] TCP frame structure reverse engineering  
- [x] Prototype client implementation
- [x] Frame pattern analysis
- [ ] Complete frame parsing algorithm
- [ ] Handshake protocol analysis

### 📋 TODO
- [ ] Complete IPG100 component implementation
- [ ] NMEA2000 data extraction from frames
- [ ] Error handling and reconnection logic
- [ ] Performance optimization
- [ ] Integration testing with real IPG100
- [ ] Documentation completion

## Frame Structure Analysis (Updated)

### Pattern Recognition Results
Analysis of captured TCP data reveals clear frame patterns:

**Frame Start Patterns:**
- `0x02` - Most common frame start byte (appears 9,873 times)
- `0x26` - Less common frame start (47 occurrences)  
- `0x09` - Another frame start pattern (135 occurrences)
- `0x19` - Rare frame start (2 occurrences)

**Preliminary Frame Format:**
```
Byte 0:    Frame Start (0x02, 0x26, 0x09, or 0x19)
Bytes 1-2: Frame sequence number (incrementing)
Byte 3:    Priority/flags  
Bytes 4-7: CAN ID (4 bytes, contains PGN)
Bytes 8+:  Data payload (up to 8 bytes for NMEA 2000)
Bytes N:   Checksum/terminator
```

### Identified PGNs in Live Traffic
Common Parameter Group Numbers (PGNs) found in analysis:
- **127885** (0x1F38D) - Engine parameters
- **129271** (0x1F927) - Position rapid update
- **129209** (0x1F929) - GNSS position data  
- **62093** (0xF28D) - Engine dynamic parameters
- **64901** (0xFD85) - Transmission parameters
- **127629** (0x1F28D) - Engine dynamic parameters

### Prototype Test Results
- ✅ Successfully discovered IPG100 device
- ✅ Established TCP connection on port 65500
- ✅ Received data stream (88 packets in test)
- ✅ First packet: 151 bytes
- ✅ Identified multiple NMEA 2000 PGNs in data stream
- ✅ Frame structure patterns clearly visible

## Technical Specifications

**Network Protocol**: TCP/IP over Ethernet  
**Discovery**: UDP broadcast on port 65499  
**Data Transfer**: TCP stream on port 65500  
**Frame Format**: Binary NMEA2000 with proprietary wrapper  
**Connection**: Client-initiated, persistent during session  
**Performance**: High-frequency streaming capable

## Files Generated During Analysis

- `IPG100_PROTOCOL_ANALYSIS.md`: Detailed analysis results
- `can_n2k_session.log`: CAN bus traffic (22,774 frames)
- `ipg100_capture.pcap`: Network packet capture (2,056 TCP packets)
- `correlate_traffic.py`: CAN/network correlation analysis tool
- `analyze_ipg100_tcp.py`: TCP protocol analysis tool
- `ipg100_monitor.py`: Real-time UDP monitoring script

## Next Steps

1. **Complete TCP frame analysis** to determine exact binary protocol
2. **Implement prototype client** with basic connection and frame parsing
3. **Test with real IPG100** to validate protocol understanding
4. **Integrate with main application** NMEA2000 processing pipeline
5. **Add robust error handling** and connection management

---

*This document will be updated as the implementation progresses and new discoveries are made.*
