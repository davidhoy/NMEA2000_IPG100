/*
 * NMEA2000_IPG100.h
 *
 * Copyright (c) 2025 David Hoy, david@thehoys.com
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 * 
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 * 
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#ifndef NMEA2000_IPG100_H
#define NMEA2000_IPG100_H

// Conditional compilation for debugging features
// Uncomment the line below to enable vcan0 monitoring and comparison features
//#define IPG100_ENABLE_DEBUG_FEATURES

#include "NMEA2000.h"
#include <string>
#include <vector>
#include <queue>
#include <thread>
#include <mutex>
#include <map>

/**
 * @brief NMEA2000 interface for Maretron IPG100 devices
 * 
 * This class implements a NMEA2000 interface that communicates with Maretron IPG100
 * devices using the proprietary Maretron protocol discovered through reverse engineering.
 * 
 * Based on reverse engineering, the IPG100 uses a two-phase protocol:
 * 1. UDP discovery on port 65499 with "IPG, return ping ACK" broadcasts
 * 2. TCP data connection on port 65500 for NMEA2000 frame streaming
 * 
 * Features:
 * - Automatic network discovery of IPG100 devices via UDP broadcast
 * - TCP data streaming with proprietary frame protocol
 * - Standard NMEA2000 CAN frame handling
 * - Connection status monitoring and auto-reconnection
 * - Error reporting and diagnostics
 * 
 * Usage:
 * @code
 * tNMEA2000_IPG100 nmea2000("192.168.1.100");
 * if (nmea2000.open()) {
 *     // Use like any other NMEA2000 interface
 *     nmea2000.ParseMessages();
 * }
 * @endcode
 */

/**
 * @brief NMEA2000 interface for Maretron IPG100 gateway
 * 
 * This class provides connectivity to NMEA2000 networks via the Maretron IPG100
 * Internet Protocol Gateway using the proprietary Maretron UDP protocol.
 * 
 * The IPG100 uses UDP broadcasts on port 65499 for device discovery, sending
 * "IPG, return ping ACK" messages every 10 seconds. After discovery, a TCP
 * connection is established on port 65500 for high-speed NMEA2000 data streaming.
 * 
 * This implementation uses the proprietary IPG100 protocol discovered through
 * reverse engineering with N2KAnalyzer traffic analysis.
 * 
 * Features:
 * - Two-phase IPG100 protocol (UDP discovery + TCP data)
 * - Automatic device discovery and connection establishment
 * - Binary NMEA2000 frame parsing from TCP stream
 * - Standard socket implementation (no Qt dependencies)
 * - Thread-safe operation with background receive processing
 * - Configurable timeout and retry settings
 */
class tNMEA2000_IPG100 : public tNMEA2000
{
protected:
    bool CANSendFrame(unsigned long id, unsigned char len, const unsigned char *buf, bool wait_sent) override;
    bool CANOpen() override;
    bool CANGetFrame(unsigned long &id, unsigned char &len, unsigned char *buf) override;

    // IPG100 Protocol constants (from reverse engineering)
    static constexpr int IPG100_DISCOVERY_PORT = 65499;
    static constexpr int IPG100_DATA_PORT = 65500;
    static constexpr const char* IPG100_DISCOVERY_MSG = "IPG, return ping ACK";
    
    // Socket handles
    int m_udp_socket;        // For discovery phase
    int m_tcp_socket;        // For data streaming
    std::string m_ipAddress; // Discovered or specified IP
    
    // Protocol state
    bool m_connected;
    bool m_discovery_running;
    std::string m_discovered_ip;
    
    // Frame processing
    std::vector<unsigned char> m_receiveBuffer;
    std::queue<std::vector<unsigned char>> m_frameQueue;
    mutable std::mutex m_frameMutex;
    
    // Frame deduplication to reduce load from redundant messages
    struct FrameCache {
        uint32_t can_id;
        std::vector<uint8_t> data;
        std::chrono::steady_clock::time_point timestamp;
    };
    std::map<uint32_t, FrameCache> m_frameCache; // Cache by CAN ID
    mutable std::mutex m_frameCacheMutex;
    
    // Fast Packet assembly
    struct FastPacketAssembly {
        unsigned long canId;
        uint8_t totalLength;
        uint8_t expectedFrames;
        uint8_t receivedFrames;
        std::vector<uint8_t> assembledData;
        bool complete;
        uint32_t timeoutMs;
    };
    std::map<unsigned long, FastPacketAssembly> m_fastPacketMap;
    mutable std::mutex m_fastPacketMutex;
    
    // Background processing
    std::thread m_receiveThread;
    bool m_shouldStop;
    
#ifdef IPG100_ENABLE_DEBUG_FEATURES
    // vcan0 monitoring for transmission verification (DEBUG ONLY)
    std::thread m_vcanMonitorThread;
    int m_vcan_socket;
    bool m_vcanMonitorRunning;
    std::vector<unsigned long> m_transmittedFrameIDs; // Track our TX frame IDs
    mutable std::mutex m_txFrameMutex;
#endif
    
    // Connection settings
    int m_connectTimeoutMs;
    int m_readTimeoutMs;
    
    // IPG100 protocol handling (based on reverse engineering)
    bool discoverIPG100Device();
    bool establishDataConnection();
    bool sendHandshake();
    void sendDiscoveryResponse();
    void receiveLoop();
    bool parseIPG100Frames(const std::vector<unsigned char>& data);
    
    // Fast Packet assembly
    void processFastPacketFrame(unsigned long canId, const uint8_t* data, uint8_t len);
    void cleanupExpiredFastPackets();
    bool isCompleteMessage(unsigned long canId, const uint8_t* data, uint8_t len);
    
    // Socket utilities
    bool connectTcpSocket();
    bool setupUdpDiscovery();
    void closeAllSockets();
    void stopReceiveThread();
    
#ifdef IPG100_ENABLE_DEBUG_FEATURES
    // Traffic comparison for debugging (DEBUG ONLY)
    void compareWithSocketCAN(const std::string& interface_name);
    
    // vcan0 monitoring for transmission verification (DEBUG ONLY)
    void startVcanMonitoring();
    void stopVcanMonitoring();
    void vcanMonitorLoop();
    void recordTransmittedFrame(unsigned long canId);
#endif

public:
    // Constructor - can specify IP address or use auto-discovery
    tNMEA2000_IPG100(const char* ipAddress = nullptr);
    ~tNMEA2000_IPG100();
    
    // Public connection interface
    bool open() { return CANOpen(); }
    
    // Connection management
    bool isConnected() const { return m_connected; }
    std::string getDiscoveredIP() const { return m_discovered_ip; }
    int getDataPort() const { return IPG100_DATA_PORT; }
    
    // Configuration
    void setConnectTimeout(int milliseconds) { m_connectTimeoutMs = milliseconds; }
    void setReadTimeout(int milliseconds) { m_readTimeoutMs = milliseconds; }
    
    // Discovery methods
    static std::vector<std::string> discoverIPG100Devices(int timeoutMs = 10000);
    static bool isIPG100Available(const char* ipAddress, int timeoutMs = 3000);
    
    // Utility methods
    static bool isValidIPAddress(const char* ipAddress);
    static std::string getLastError();
};

#endif /* NMEA2000_IPG100_H_ */
