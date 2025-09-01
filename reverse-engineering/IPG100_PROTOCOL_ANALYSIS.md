# IPG100 Protocol Analysis Results

## Summary of Capture Session

**Date:** September 1, 2025  
**Duration:** ~4 minutes during N2KAnalyzer session  
**CAN Frames Captured:** 22,774  
**UDP Packets:** 51  
**TCP Connections:** 1 major data connection on port 65500  

## Key Findings

### 1. IPG100 Protocol Structure

The IPG100 uses a **two-phase protocol**:

#### Phase 1: UDP Discovery (Port 65499)
- **Broadcast Discovery**: IPG100 sends "IPG, return ping ACK" every 10 seconds
- **Multi-device Environment**: 
  - 192.168.50.208 (IPG100): "IPG, return ping ACK" + extended data
  - 192.168.50.107 (TSM810c): "IPG, return ping ACK" 
  - 192.168.50.249: "IPG", "MBB", "WSV" (Multi-device response)
  - 172.17.0.1: Docker/Wine responses (N2KAnalyzer)

#### Phase 2: TCP Data Connection (Port 65500)
- **Primary Data Channel**: TCP connection between IPG100 and client
- **High Frequency**: Continuous data streaming during active session
- **Bidirectional**: Both IPG100→Client and Client→IPG100 traffic observed

### 2. Protocol Packet Analysis

#### UDP Discovery Packets
```
IPG100 Discovery (34 bytes):
49 50 47 2c 20 72 65 74 75 72 6e 20 70 69 6e 67 20 41 43 4b 00 01 00 00 00 00 dc ff 7b 24 8c b8 18 00
ASCII: "IPG, return ping ACK" + binary data

Client Discovery (22 bytes):
49 50 47 2c 20 72 65 74 75 72 6e 20 70 69 6e 67 20 41 43 4b 00 00
ASCII: "IPG, return ping ACK"
```

#### TCP Data Packets
- **Connection**: 192.168.50.208:65500 ↔ Client:dynamic_port
- **Payload Sizes**: 6-126 bytes (variable length)
- **Pattern**: Appears to contain NMEA2000 frame data
- **Sample Hex Data**:
  ```
  0268 8015 05f8 f702 5f6c 4fd0 1a3a 1c00 a0b1 f19e a9b6 0300 8001 12e7
  026a 4015 02f8 8500 fffc 41a4 0500 ffff 1194 026b 4080 02fd 8500 ae8b
  ```

### 3. Connection Establishment

1. **Discovery Phase**: Client discovers IPG100 via UDP broadcast
2. **TCP Connection**: Client establishes TCP connection to IPG100:65500
3. **Handshake**: Short handshake exchange (6-byte client request observed)
4. **Data Streaming**: IPG100 begins streaming NMEA2000 data
5. **Keep-alive**: Connection maintained during session

### 4. NMEA2000 Data Correlation

#### CAN Bus Activity (22,774 frames)
Top PGNs during session:
- **19FA04**: 2,596 frames (Unknown/proprietary)
- **19F307**: 2,188 frames (GNSS Position Data)
- **19F212**: 1,966 frames (Temperature)
- **19F014**: 1,727 frames (Unknown/proprietary)
- **09FD02**: 1,242 frames (Unknown/proprietary)

#### Potential Frame Correlation
- TCP payload appears to contain structured frame data
- Possible frame format: `[length][frame_data]` or similar protocol wrapper
- Hex patterns suggest NMEA2000 PGN and data encoding

### 5. Implementation Insights

#### For IPG100 Component Development:

1. **Discovery Implementation**:
   ```cpp
   // UDP broadcast listener on port 65499
   // Respond to "IPG, return ping ACK" broadcasts
   // Look for IPG100 device at 192.168.50.208
   ```

2. **Data Connection**:
   ```cpp
   // TCP client connection to IPG100_IP:65500
   // Send initial handshake (investigate 6-byte pattern)
   // Receive continuous stream of NMEA2000 frames
   // Parse frame structure from TCP payload
   ```

3. **Frame Processing**:
   ```cpp
   // Likely format: [header][length][pgn][src][data][checksum]
   // Need to reverse engineer exact frame structure
   // Convert to standard NMEA2000 frame format for application
   ```

## Next Steps

1. **Frame Structure Analysis**: Decode the exact TCP payload format
2. **Handshake Protocol**: Determine the client authentication/setup sequence
3. **Error Handling**: Implement connection recovery and timeout handling
4. **Integration**: Integrate with existing NMEA2000 message handling
5. **Testing**: Validate with various PGN types and data rates

## Files Generated

- `can_n2k_session.log`: Complete CAN bus traffic (22,774 frames)
- `ipg100_capture.pcap`: TCP/UDP network capture (2,056 TCP packets)
- `ipg100_udp_traffic_*.log`: Detailed UDP packet analysis
- `correlate_traffic.py`: Analysis tool for CAN/network correlation
- `analyze_ipg100_tcp.py`: TCP protocol analyzer

## Technical Specifications

- **Discovery Protocol**: UDP broadcast on port 65499
- **Data Protocol**: TCP stream on port 65500  
- **Frame Rate**: High frequency during active session
- **Payload**: Binary NMEA2000 frame data with protocol wrapper
- **Connection**: Client-initiated TCP connection to IPG100
