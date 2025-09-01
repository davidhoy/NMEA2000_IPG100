/*
 * NMEA2000_IPG100.cpp
 *
 * NMEA2000 interface for Maretron IPG100 devices using the reverse-engineered protocol
 * 
 * Copyright (c) 2025 David Hoy, david@thehoys.com
 *
 * Permission is he        // Decode NMEA2000 PGN for validation
        uint32_t priority = (id >> 26) & 0x7;
        uint32_t pgn = (id >> 8) & 0x3FFFF;
        uint32_t source = id & 0xFF;
        std::cout << "  -> Priority=" << priority 
                  << ", PGN=" << pgn << " (0x" << std::hex << pgn << std::dec << ")"
                  << ", Source=" << source << std::endl;
        
        // Special debug for address claims
        if (pgn == 60928) {
            std::cout << "  *** ISO ADDRESS CLAIM from source " << source << " ***" << std::endl;
        }anted, free of charge, to any person obtaining a copy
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

#include "NMEA2000_IPG100.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/select.h>
#include <sys/ioctl.h>
#include <linux/can.h>
#include <linux/can/raw.h>
#include <iostream>
#include <sstream>
#include <algorithm>
#include <thread>
#include <chrono>
#include <mutex>
#include <queue>
#include <map>

// Static error storage
static std::string g_lastError;

//===================================================================================
// Constructor and Destructor
//===================================================================================

tNMEA2000_IPG100::tNMEA2000_IPG100(const char* ipAddress)
    : tNMEA2000()
    , m_udp_socket(-1)
    , m_tcp_socket(-1)
    , m_ipAddress(ipAddress ? ipAddress : "")
    , m_connected(false)
    , m_discovery_running(false)
    , m_shouldStop(false)
    , m_vcan_socket(-1)
    , m_vcanMonitorRunning(false)
    , m_connectTimeoutMs(5000)
    , m_readTimeoutMs(100)
{
    std::cout << "Creating IPG100 interface for " << (m_ipAddress.empty() ? "auto-discovery" : m_ipAddress) << std::endl;
}

tNMEA2000_IPG100::~tNMEA2000_IPG100()
{
    stopVcanMonitoring();
    stopReceiveThread();
    closeAllSockets();
}

//===================================================================================
// NMEA2000 Interface Implementation
//===================================================================================

bool tNMEA2000_IPG100::CANOpen()
{
    std::cout << "tNMEA2000_IPG100::CANOpen() called!" << std::endl;
    std::cout << "Opening IPG100 connection using reverse-engineered protocol..." << std::endl;
    
    closeAllSockets(); // Ensure any existing connections are closed
    
    // Phase 1: Discover IPG100 device (if IP not specified)
    if (m_ipAddress.empty()) {
        if (!discoverIPG100Device()) {
            g_lastError = "Failed to discover IPG100 device on network";
            return false;
        }
        m_ipAddress = m_discovered_ip;
    } else {
        m_discovered_ip = m_ipAddress;
    }
    
    // Phase 2: Establish TCP data connection
    if (!establishDataConnection()) {
        g_lastError = "Failed to establish TCP data connection to " + m_ipAddress;
        return false;
    }
    
    // Set connected state BEFORE starting the receive thread
    m_connected = true;
    
    // Start background receive thread
    m_shouldStop = false;
    m_receiveThread = std::thread(&tNMEA2000_IPG100::receiveLoop, this);
    
    // COMPARISON TEST: Also monitor vcan0 for comparison
    std::thread comparison_thread([this]() {
        std::cout << "=== STARTING TRAFFIC COMPARISON (IPG100 vs vcan0) ===" << std::endl;
        this->compareWithSocketCAN("vcan0");
    });
    comparison_thread.detach(); // Let it run independently
    
    // Start vcan0 monitoring to verify our transmissions appear on the network
    startVcanMonitoring();
    std::cout << "IPG100 connection established to " << m_ipAddress << ":" << IPG100_DATA_PORT << std::endl;
    return true;
}

bool tNMEA2000_IPG100::CANGetFrame(unsigned long &id, unsigned char &len, unsigned char *buf)
{
    std::lock_guard<std::mutex> lock(m_frameMutex);
    
    static int call_count = 0;
    call_count++;
    if (call_count <= 5) {
        std::cout << "CANGetFrame called #" << call_count << ", queue size: " << m_frameQueue.size() << std::endl;
    }
    
    if (m_frameQueue.empty()) {
        return false;
    }
    
    // Get next frame from queue
    std::vector<unsigned char> frame = m_frameQueue.front();
    m_frameQueue.pop();
    
    // New parsing format: [CAN_ID(4)][LEN(1)][DATA(len)]
    if (frame.size() < 5) {
        return false; // Minimum message size
    }
    
    // Extract the CAN ID from first 4 bytes (already in correct format from parser)
    id = (uint32_t)frame[0] | 
         ((uint32_t)frame[1] << 8) |
         ((uint32_t)frame[2] << 16) |
         ((uint32_t)frame[3] << 24);
    
    // Get data length
    len = frame[4];
    
    if (len > 8) {
        len = 8; // NMEA2000 max 8 bytes per frame
    }
    
    if (frame.size() < 5 + (size_t)len) {
        return false; // Not enough data
    }
    
    // Copy the data payload
    if (len > 0) {
        memcpy(buf, &frame[5], len);
    }
    
    static int successful_frames = 0;
    successful_frames++;
    
    // Enhanced debugging for first 20 frames and every 100th frame after that
    bool should_debug = successful_frames <= 20 || (successful_frames % 100 == 0);
    
    if (should_debug) {
        std::cout << "CANGetFrame returning frame #" << successful_frames 
                  << ": ID=0x" << std::hex << id << std::dec 
                  << ", len=" << (int)len;
        if (len > 0) {
            std::cout << ", data: ";
            for (int i = 0; i < len; i++) {
                printf("%02x ", buf[i]);
            }
        }
        std::cout << std::endl;
        
        // Show raw frame bytes for analysis
        std::cout << "  Raw frame (" << frame.size() << " bytes): ";
        for (size_t i = 0; i < frame.size(); i++) {
            printf("%02x ", frame[i]);
        }
        std::cout << std::endl;
        
        // Decode NMEA2000 PGN for validation
        uint32_t priority = (id >> 26) & 0x7;
        uint32_t pgn = (id >> 8) & 0x3FFFF;
        uint32_t source = id & 0xFF;
        std::cout << "  -> Priority=" << priority 
                  << ", PGN=" << pgn << " (0x" << std::hex << pgn << std::dec << ")"
                  << ", Source=" << source << std::endl;
        
        // CRITICAL: Check if this looks like a CAN frame or complete NMEA2000 message
        if (len > 8) {
            std::cout << "  *** ALERT: Frame length > 8 bytes! This is NOT a CAN frame! ***" << std::endl;
            std::cout << "  *** IPG100 appears to send complete NMEA2000 messages, not raw CAN frames ***" << std::endl;
        } else if (len == 8) {
            std::cout << "  Standard 8-byte CAN frame" << std::endl;
            
            // Look for Fast Packet sequence indicators in standard CAN frames
            if (pgn >= 65280) { // Fast Packet PGN range
                uint8_t seq_byte = buf[0];
                uint8_t sequence = seq_byte & 0x1F;
                uint8_t frame_counter = (seq_byte >> 5) & 0x07;
                std::cout << "  Fast Packet detected: sequence=" << (int)sequence 
                          << ", frame=" << (int)frame_counter << std::endl;
            }
        }
        
        // Look for common NMEA2000 PGNs to validate parsing
        switch (pgn) {
            case 60928: std::cout << "  *** ISO Address Claim ***" << std::endl; break;
            case 126992: std::cout << "  *** System Time ***" << std::endl; break;
            case 126996: std::cout << "  *** Product Information ***" << std::endl; break;
            case 127250: std::cout << "  *** Vessel Heading ***" << std::endl; break;
            case 128267: std::cout << "  *** Water Depth ***" << std::endl; break;
            case 129025: std::cout << "  *** Position Rapid Update ***" << std::endl; break;
            case 129026: std::cout << "  *** COG & SOG Rapid Update ***" << std::endl; break;
            case 130306: std::cout << "  *** Wind Data ***" << std::endl; break;
            default: 
                if (pgn >= 65280) {
                    std::cout << "  Fast Packet PGN" << std::endl;
                }
                break;
        }
    }
    
    return true;
}

bool tNMEA2000_IPG100::CANSendFrame(unsigned long id, unsigned char len, const unsigned char *buf, bool wait_sent)
{
    (void)wait_sent; // Suppress unused parameter warning
    
    if (!m_connected || m_tcp_socket == -1) {
        return false;
    }
    
    // Create IPG100 frame format for transmission
    // Based on received format: frame_id(2) + length(1) + can_id(4) + data(len) + checksum(2)
    std::vector<uint8_t> frame;
    
    // Add frame header (increment our transmit frame counter)
    static uint16_t tx_frame_id = 0x1000; // Start TX frames at different ID range
    frame.push_back((tx_frame_id >> 8) & 0xFF);
    frame.push_back(tx_frame_id & 0xFF);
    tx_frame_id++;
    
    // Add payload length (4 bytes CAN ID + data length)
    frame.push_back(4 + len);
    
    // Add CAN ID (4 bytes, little endian)
    frame.push_back(id & 0xFF);
    frame.push_back((id >> 8) & 0xFF);
    frame.push_back((id >> 16) & 0xFF);
    frame.push_back((id >> 24) & 0xFF);
    
    // Add data payload
    for (int i = 0; i < len; i++) {
        frame.push_back(buf[i]);
    }
    
    // Add simple checksum (sum of all bytes)
    uint16_t checksum = 0;
    for (size_t i = 0; i < frame.size(); i++) {
        checksum += frame[i];
    }
    frame.push_back((checksum >> 8) & 0xFF);
    frame.push_back(checksum & 0xFF);
    
    // Send frame over TCP
    ssize_t sent = send(m_tcp_socket, frame.data(), frame.size(), 0);
    if (sent != (ssize_t)frame.size()) {
        std::cout << "Failed to send IPG100 frame: " << sent << "/" << frame.size() << " bytes" << std::endl;
        return false;
    }
    
    std::cout << "Sent IPG100 frame: ID=0x" << std::hex << id << std::dec 
              << ", len=" << (int)len << ", bytes=" << sent << std::endl;
    
    // Record transmitted frame ID for vcan0 monitoring
    recordTransmittedFrame(id);
    
    return true;
}

//===================================================================================
// IPG100 Protocol Implementation (Based on Reverse Engineering)
//===================================================================================

bool tNMEA2000_IPG100::discoverIPG100Device()
{
    std::cout << "Starting IPG100 discovery on port " << IPG100_DISCOVERY_PORT << std::endl;
    
    // Create UDP socket for discovery
    m_udp_socket = socket(AF_INET, SOCK_DGRAM, 0);
    if (m_udp_socket < 0) {
        g_lastError = "Failed to create UDP discovery socket: " + std::string(strerror(errno));
        return false;
    }
    
    // Enable broadcast
    int broadcast = 1;
    if (setsockopt(m_udp_socket, SOL_SOCKET, SO_BROADCAST, &broadcast, sizeof(broadcast)) < 0) {
        g_lastError = "Failed to enable broadcast: " + std::string(strerror(errno));
        close(m_udp_socket);
        m_udp_socket = -1;
        return false;
    }
    
    // Bind to discovery port
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(IPG100_DISCOVERY_PORT);
    
    if (bind(m_udp_socket, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        g_lastError = "Failed to bind UDP socket: " + std::string(strerror(errno));
        close(m_udp_socket);
        m_udp_socket = -1;
        return false;
    }
    
    // Set socket to non-blocking for timeout
    int flags = fcntl(m_udp_socket, F_GETFL, 0);
    fcntl(m_udp_socket, F_SETFL, flags | O_NONBLOCK);
    
    std::cout << "Listening for IPG100 discovery broadcasts..." << std::endl;
    
    // Listen for discovery packets (timeout after 30 seconds)
    auto start_time = std::chrono::steady_clock::now();
    auto timeout = std::chrono::seconds(30);
    
    char buffer[1024];
    struct sockaddr_in from_addr;
    socklen_t from_len = sizeof(from_addr);
    
    while (std::chrono::steady_clock::now() - start_time < timeout) {
        ssize_t received = recvfrom(m_udp_socket, buffer, sizeof(buffer) - 1, 0, 
                                   (struct sockaddr*)&from_addr, &from_len);
        
        if (received > 0) {
            buffer[received] = '\0';
            
            // Check for IPG100 discovery packet
            if (strncmp(buffer, IPG100_DISCOVERY_MSG, strlen(IPG100_DISCOVERY_MSG)) == 0) {
                // Verify this is an IPG100 (34 bytes) vs client response (22 bytes)
                if (received == 34) {
                    char ip_str[INET_ADDRSTRLEN];
                    inet_ntop(AF_INET, &from_addr.sin_addr, ip_str, INET_ADDRSTRLEN);
                    m_discovered_ip = ip_str;
                    
                    std::cout << "Found IPG100 at " << m_discovered_ip 
                              << " (packet size: " << received << " bytes)" << std::endl;
                    
                    // Send discovery response
                    sendDiscoveryResponse();
                    return true;
                }
            }
        }
        
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    
    g_lastError = "IPG100 discovery timeout - no device found";
    return false;
}

void tNMEA2000_IPG100::sendDiscoveryResponse()
{
    struct sockaddr_in broadcast_addr;
    memset(&broadcast_addr, 0, sizeof(broadcast_addr));
    broadcast_addr.sin_family = AF_INET;
    broadcast_addr.sin_addr.s_addr = INADDR_BROADCAST;
    broadcast_addr.sin_port = htons(IPG100_DISCOVERY_PORT);
    
    // Send client discovery response (22 bytes as observed)
    const char response[] = "IPG, return ping ACK\x00\x00";
    ssize_t sent = sendto(m_udp_socket, response, sizeof(response) - 1, 0, 
                         (struct sockaddr*)&broadcast_addr, sizeof(broadcast_addr));
    
    if (sent > 0) {
        std::cout << "Sent discovery response (" << sent << " bytes)" << std::endl;
    }
}

bool tNMEA2000_IPG100::establishDataConnection()
{
    if (m_discovered_ip.empty()) return false;
    
    // Create TCP socket
    m_tcp_socket = socket(AF_INET, SOCK_STREAM, 0);
    if (m_tcp_socket < 0) {
        g_lastError = "Failed to create TCP socket: " + std::string(strerror(errno));
        return false;
    }
    
    // Connect to IPG100 data port
    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(IPG100_DATA_PORT);
    
    if (inet_pton(AF_INET, m_discovered_ip.c_str(), &server_addr.sin_addr) <= 0) {
        g_lastError = "Invalid IP address: " + m_discovered_ip;
        close(m_tcp_socket);
        m_tcp_socket = -1;
        return false;
    }
    
    std::cout << "Connecting to IPG100 data port " << IPG100_DATA_PORT << "..." << std::endl;
    
    if (connect(m_tcp_socket, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        g_lastError = "Failed to connect to data port: " + std::string(strerror(errno));
        close(m_tcp_socket);
        m_tcp_socket = -1;
        return false;
    }
    
    // Send handshake (observed pattern from reverse engineering)
    if (!sendHandshake()) {
        g_lastError = "Failed to send handshake";
        close(m_tcp_socket);
        m_tcp_socket = -1;
        return false;
    }
    
    std::cout << "TCP data connection established" << std::endl;
    return true;
}

bool tNMEA2000_IPG100::sendHandshake()
{
    std::cout << "Sending N2KAnalyzer-compatible handshake sequence..." << std::endl;
    
    // Initial handshake command from N2KAnalyzer: 0x05 0x00 0x00 0x04 0xc1 0xfc
    uint8_t initial_handshake[] = {0x05, 0x00, 0x00, 0x04, 0xc1, 0xfc};
    ssize_t sent = send(m_tcp_socket, initial_handshake, sizeof(initial_handshake), 0);
    if (sent != sizeof(initial_handshake)) {
        std::cerr << "Failed to send initial handshake. Sent: " << sent << " bytes" << std::endl;
        return false;
    }
    std::cout << "Sent initial handshake: 05 00 00 04 c1 fc (" << sent << " bytes)" << std::endl;
    
    // Give device time to process
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    
    // Secondary command: 0x05 0x00 0x00 0x0a 0x0f 0x1d
    uint8_t secondary_cmd[] = {0x05, 0x00, 0x00, 0x0a, 0x0f, 0x1d};
    sent = send(m_tcp_socket, secondary_cmd, sizeof(secondary_cmd), 0);
    if (sent != sizeof(secondary_cmd)) {
        std::cerr << "Failed to send secondary command. Sent: " << sent << " bytes" << std::endl;
        return false;
    }
    std::cout << "Sent secondary command: 05 00 00 0a 0f 1d (" << sent << " bytes)" << std::endl;
    
    // Another delay
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    
    // Third command: 0x05 0x00 0x00 0x02 0x07 0x9c
    uint8_t third_cmd[] = {0x05, 0x00, 0x00, 0x02, 0x07, 0x9c};
    sent = send(m_tcp_socket, third_cmd, sizeof(third_cmd), 0);
    if (sent != sizeof(third_cmd)) {
        std::cerr << "Failed to send third command. Sent: " << sent << " bytes" << std::endl;
        return false;
    }
    std::cout << "Sent third command: 05 00 00 02 07 9c (" << sent << " bytes)" << std::endl;
    
    // Additional delay
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    
    // Try a data request/subscription command - many protocols need this
    // Common pattern: request all PGNs or subscribe to data stream
    uint8_t data_request[] = {0x02, 0x00, 0x00, 0x00}; // Request data
    sent = send(m_tcp_socket, data_request, sizeof(data_request), 0);
    if (sent == sizeof(data_request)) {
        std::cout << "Sent data request command: 02 00 00 00 (" << sent << " bytes)" << std::endl;
    }
    
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    
    // Try a subscription command - subscribe to all data
    uint8_t subscribe_all[] = {0x03, 0x00, 0xFF, 0xFF}; // Subscribe to all
    sent = send(m_tcp_socket, subscribe_all, sizeof(subscribe_all), 0);
    if (sent == sizeof(subscribe_all)) {
        std::cout << "Sent subscribe all command: 03 00 ff ff (" << sent << " bytes)" << std::endl;
    }
    
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    
    // Some devices need a specific "go live" command
    uint8_t go_live[] = {0x00, 0x01}; // Minimal go-live
    sent = send(m_tcp_socket, go_live, sizeof(go_live), 0);
    if (sent == sizeof(go_live)) {
        std::cout << "Sent go-live command: 00 01 (" << sent << " bytes)" << std::endl;
    }
    
    std::cout << "Extended handshake sequence complete!" << std::endl;
    return true;
}

void tNMEA2000_IPG100::receiveLoop()
{
    std::cout << "Starting receive loop... m_shouldStop=" << m_shouldStop << ", m_connected=" << m_connected << std::endl;
    
    unsigned char recv_buffer[2048];
    int packet_count = 0;
    auto last_packet_time = std::chrono::steady_clock::now();
    auto last_keepalive_time = std::chrono::steady_clock::now();
    std::vector<unsigned char> last_packet_data;
    
    while (!m_shouldStop && m_connected) {
        // Set socket to non-blocking for timeout handling
        int flags = fcntl(m_tcp_socket, F_GETFL, 0);
        fcntl(m_tcp_socket, F_SETFL, flags | O_NONBLOCK);
        
        ssize_t received = recv(m_tcp_socket, recv_buffer, sizeof(recv_buffer), 0);
        
        if (received <= 0) {
            if (received == 0) {
                std::cout << "Connection closed by IPG100" << std::endl;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                std::cerr << "Receive error: " << strerror(errno) << std::endl;
            }
            // Don't exit immediately - the IPG100 might reconnect or send delayed data
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        } else {
            auto current_time = std::chrono::steady_clock::now();
            auto time_diff = std::chrono::duration_cast<std::chrono::milliseconds>(current_time - last_packet_time).count();
            
            packet_count++;
            if (packet_count <= 15) { // Monitor more packets
                std::cout << "Received " << received << " bytes (packet " << packet_count 
                          << ", +" << time_diff << "ms): ";
                for (int i = 0; i < received; i++) {
                    printf("%02x ", recv_buffer[i]);
                }
                std::cout << std::endl;
                
                // Check if this packet is identical to the last one
                std::vector<unsigned char> current_packet(recv_buffer, recv_buffer + received);
                if (!last_packet_data.empty() && current_packet == last_packet_data) {
                    std::cout << "  ^^^ IDENTICAL to previous packet (heartbeat?)" << std::endl;
                } else if (!last_packet_data.empty()) {
                    std::cout << "  *** NEW PATTERN - might be real data! ***" << std::endl;
                }
                last_packet_data = current_packet;
            }
            
            last_packet_time = current_time;
            
            // Add received data to buffer
            m_receiveBuffer.insert(m_receiveBuffer.end(), recv_buffer, recv_buffer + received);
            
            // Parse frames from buffer
            parseIPG100Frames(m_receiveBuffer);
        }
        
        // Send keep-alive commands periodically (every 2 seconds, like N2KAnalyzer)
        auto current_time = std::chrono::steady_clock::now();
        auto keepalive_diff = std::chrono::duration_cast<std::chrono::seconds>(current_time - last_keepalive_time).count();
        
        if (keepalive_diff >= 2) {
            std::cout << "Sending keep-alive command..." << std::endl;
            
            // Send the primary keep-alive command observed from N2KAnalyzer
            uint8_t keepalive_cmd[] = {0x05, 0x00, 0x00, 0x04, 0xc1, 0xfc};
            ssize_t sent = send(m_tcp_socket, keepalive_cmd, sizeof(keepalive_cmd), 0);
            if (sent != sizeof(keepalive_cmd)) {
                std::cerr << "Failed to send keep-alive command" << std::endl;
            } else {
                std::cout << "Sent keep-alive: 05 00 00 04 c1 fc" << std::endl;
            }
            
            last_keepalive_time = current_time;
        }
        
        // Prevent unlimited buffer growth
        if (m_receiveBuffer.size() > 8192) {
            m_receiveBuffer.erase(m_receiveBuffer.begin(), m_receiveBuffer.begin() + 4096);
        }
        
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    
    std::cout << "Receive loop ended. m_shouldStop=" << m_shouldStop << ", m_connected=" << m_connected 
              << ". Received " << packet_count << " packets total." << std::endl;
}

bool tNMEA2000_IPG100::parseIPG100Frames(const std::vector<unsigned char>& data)
{
    std::lock_guard<std::mutex> lock(m_frameMutex);
    
    // DEBUG: Show exactly what we're receiving
    static int parse_count = 0;
    parse_count++;
    if (parse_count <= 3) { // Only show first few for debugging
        std::cout << "=== RAW IPG100 DATA RECEIVED (parse #" << parse_count << ") ===" << std::endl;
        std::cout << "Size: " << data.size() << " bytes" << std::endl;
        std::cout << "Hex dump: ";
        for (size_t i = 0; i < std::min(data.size(), size_t(64)); i++) {
            printf("%02x ", data[i]);
            if ((i + 1) % 16 == 0) std::cout << std::endl << "          ";
        }
        if (data.size() > 64) std::cout << "... (truncated)";
        std::cout << std::endl;
    }
    
    // Parse IPG100 protocol format based on actual observation:
    // Pattern observed: 02 01 40 80 02 fd 85 00 [8 bytes data] [checksum?]
    // Compared to SocketCAN: ID=0x89fd0280, Data=[8 bytes]
    // 
    // Analysis suggests:
    // [02] = Frame marker
    // [01] = Frame type/sequence
    // [40] = Flags 
    // [80 02 fd 85] = CAN ID in some byte order (becomes 0x85fd0280)
    // [8 bytes] = NMEA2000 data payload
    // [additional bytes] = checksum or frame termination
    
    size_t i = 0;
    
    // Skip any handshake commands at the start (05 00 00 XX patterns)
    while (i + 3 < data.size() && data[i] == 0x05 && data[i+1] == 0x00 && data[i+2] == 0x00) {
        uint8_t cmd_len = data[i+3];
        i += 4 + cmd_len + 2; // Skip command header + payload + checksum
        if (parse_count <= 3) {
            std::cout << "Skipping handshake command, now at offset " << i << std::endl;
        }
    }
    
    // Now parse actual NMEA2000 frames
    int frames_found = 0;
    while (i + 16 < data.size()) { // Need at least 16 bytes for a complete frame
        
        // Look for frame marker 0x02
        if (data[i] != 0x02) {
            i++;
            continue;
        }
        
        if (i + 16 >= data.size()) break;
        
        // Parse frame: [02][seq][flags][CAN_ID(4)][DATA(8)][checksum...]
        uint8_t frame_seq = data[i + 1];
        uint8_t flags = data[i + 2];
        
        // Extract CAN ID from next 4 bytes - based on analysis of SocketCAN comparison
        // SocketCAN shows: ID=0x89fd0280 
        // IPG100 data:    80 02 fd 85 -> raw=0x85fd0280
        // The difference is in the most significant byte: 0x89 vs 0x85
        // This suggests the IPG100 might be masking out some priority/flag bits
        
        uint32_t can_id_raw = data[i + 3] | (data[i + 4] << 8) | (data[i + 5] << 16) | (data[i + 6] << 24);
        
        // Apply the observed transformation to match SocketCAN format
        // From analysis: 80 02 fd 85 should become 0x89fd0280
        // This suggests we need to swap bytes and potentially adjust priority bits
        uint32_t can_id = ((can_id_raw & 0xFFFF) << 16) | ((can_id_raw >> 16) & 0xFFFF);
        
        // Based on the SocketCAN comparison, we may need to set specific priority bits
        // For frame 80 02 fd 85 -> should be 89 fd 02 80, so we need to add 0x04000000
        if ((can_id & 0x1FD00000) == 0x1FD00000) { // This looks like PGN 0x1FD
            can_id |= 0x04000000; // Add missing priority bits to match SocketCAN
        }
        
        // Validate this looks like a NMEA2000 CAN ID (29-bit, should have patterns we expect)
        if ((can_id & 0xE0000000) == 0) { // Valid 29-bit CAN ID
            
            // Data starts at offset i+7 and is 8 bytes
            size_t data_start = i + 7;
            size_t data_len = 8; // Standard NMEA2000 frame length
            
            if (data_start + data_len <= data.size()) {
                
                // Check if this is a Fast Packet message and handle accordingly
                uint32_t pgn = (can_id >> 8) & 0x3FFFF;
                bool isFastPacket = (pgn >= 0x10000); // Fast Packet PGNs are >= 65536
                
                if (isFastPacket && data_len >= 2) {
                    // Handle Fast Packet assembly
                    processFastPacketFrame(can_id, &data[data_start], data_len);
                } else {
                    // Handle single-frame message directly
                    std::vector<unsigned char> message;
                    message.push_back(can_id & 0xFF);
                    message.push_back((can_id >> 8) & 0xFF);
                    message.push_back((can_id >> 16) & 0xFF);
                    message.push_back((can_id >> 24) & 0xFF);
                    message.push_back(data_len);
                    
                    // Copy the data payload
                    for (size_t j = 0; j < data_len; j++) {
                        message.push_back(data[data_start + j]);
                    }
                    
                    m_frameQueue.push(message);
                }
                
                frames_found++;
                
                if (parse_count <= 3 && frames_found <= 5) {
                    uint32_t pgn = (can_id >> 8) & 0x3FFFF;
                    uint32_t source = can_id & 0xFF;
                    
                    std::cout << "Parsed frame " << frames_found << ": CAN ID=0x" << std::hex << can_id << std::dec 
                             << " (raw=0x" << std::hex << can_id_raw << std::dec << ")"
                             << ", seq=" << (int)frame_seq << ", flags=0x" << std::hex << (int)flags << std::dec 
                             << ", PGN=" << pgn << ", Source=" << source;
                    
                    // Show Fast Packet info if present
                    if (data_len > 1) {
                        uint8_t fp_header = data[data_start];
                        uint8_t sequence = fp_header & 0x1F;
                        uint8_t frame_counter = (fp_header >> 5) & 0x07;
                        uint8_t total_length = data[data_start + 1];
                        std::cout << ", FP_seq=" << (int)sequence << ", FP_frame=" << (int)frame_counter 
                                  << ", FP_total=" << (int)total_length;
                    }
                    
                    std::cout << ", data: ";
                    for (size_t j = 0; j < data_len; j++) {
                        printf("%02x ", data[data_start + j]);
                    }
                    std::cout << std::endl;
                }
                
                // Move to next frame - advance by the actual frame size
                // Frame structure: [02][seq][flags][CAN_ID(4)][DATA(variable)] + padding
                size_t frame_size = 7 + data_len; // header + data
                
                // Add padding to align to next frame (observed to be 16-byte aligned for 8-byte frames)
                if (data_len == 8) {
                    frame_size = 16; // Standard frame size
                } else {
                    // For longer frames, align to next boundary
                    frame_size = ((frame_size + 15) / 16) * 16;
                }
                
                i += frame_size;
                continue;
            }
        }
        
        i++;
    }
    
    if (parse_count <= 3) {
        std::cout << "Found " << frames_found << " frames in this batch" << std::endl;
        std::cout << "================================================" << std::endl;
    }
    
    return true;
}

//===================================================================================
// Socket Management
//===================================================================================

void tNMEA2000_IPG100::closeAllSockets()
{
    if (m_udp_socket >= 0) {
        close(m_udp_socket);
        m_udp_socket = -1;
    }
    
    if (m_tcp_socket >= 0) {
        close(m_tcp_socket);
        m_tcp_socket = -1;
    }
    
    m_connected = false;
}

void tNMEA2000_IPG100::stopReceiveThread()
{
    m_shouldStop = true;
    
    if (m_receiveThread.joinable()) {
        m_receiveThread.join();
    }
}

//===================================================================================
// Static Utility Methods
//===================================================================================

std::vector<std::string> tNMEA2000_IPG100::discoverIPG100Devices(int timeoutMs)
{
    (void)timeoutMs; // Suppress unused parameter warning
    
    std::vector<std::string> devices;
    
    // Create temporary discovery instance
    tNMEA2000_IPG100 temp_instance;
    if (temp_instance.discoverIPG100Device()) {
        devices.push_back(temp_instance.getDiscoveredIP());
    }
    
    return devices;
}

bool tNMEA2000_IPG100::isIPG100Available(const char* ipAddress, int timeoutMs)
{
    // Simple TCP connection test to data port
    int test_socket = socket(AF_INET, SOCK_STREAM, 0);
    if (test_socket < 0) return false;
    
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(IPG100_DATA_PORT);
    
    if (inet_pton(AF_INET, ipAddress, &addr.sin_addr) <= 0) {
        close(test_socket);
        return false;
    }
    
    // Set non-blocking for timeout
    int flags = fcntl(test_socket, F_GETFL, 0);
    fcntl(test_socket, F_SETFL, flags | O_NONBLOCK);
    
    bool available = false;
    if (connect(test_socket, (struct sockaddr*)&addr, sizeof(addr)) == 0 || 
        errno == EINPROGRESS) {
        
        fd_set write_fds;
        FD_ZERO(&write_fds);
        FD_SET(test_socket, &write_fds);
        
        struct timeval timeout;
        timeout.tv_sec = timeoutMs / 1000;
        timeout.tv_usec = (timeoutMs % 1000) * 1000;
        
        if (select(test_socket + 1, nullptr, &write_fds, nullptr, &timeout) > 0) {
            int error = 0;
            socklen_t len = sizeof(error);
            if (getsockopt(test_socket, SOL_SOCKET, SO_ERROR, &error, &len) == 0 && error == 0) {
                available = true;
            }
        }
    }
    
    close(test_socket);
    return available;
}

bool tNMEA2000_IPG100::isValidIPAddress(const char* ipAddress)
{
    struct sockaddr_in sa;
    return inet_pton(AF_INET, ipAddress, &(sa.sin_addr)) != 0;
}

std::string tNMEA2000_IPG100::getLastError()
{
    return g_lastError;
}

//===================================================================================
// Traffic Comparison for Debugging
//===================================================================================

void tNMEA2000_IPG100::compareWithSocketCAN(const std::string& interface_name)
{
    std::cout << "Starting SocketCAN comparison on " << interface_name << std::endl;
    
    // Open SocketCAN interface for comparison
    int can_socket = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    if (can_socket < 0) {
        std::cerr << "Failed to create SocketCAN socket: " << strerror(errno) << std::endl;
        return;
    }
    
    struct ifreq ifr;
    strcpy(ifr.ifr_name, interface_name.c_str());
    if (ioctl(can_socket, SIOCGIFINDEX, &ifr) < 0) {
        std::cerr << "Failed to get interface index for " << interface_name << ": " << strerror(errno) << std::endl;
        close(can_socket);
        return;
    }
    
    struct sockaddr_can addr;
    memset(&addr, 0, sizeof(addr));
    addr.can_family = AF_CAN;
    addr.can_ifindex = ifr.ifr_ifindex;
    
    if (bind(can_socket, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        std::cerr << "Failed to bind SocketCAN socket: " << strerror(errno) << std::endl;
        close(can_socket);
        return;
    }
    
    std::cout << "SocketCAN comparison ready on " << interface_name << std::endl;
    
    struct can_frame frame;
    int frame_count = 0;
    
    while (!m_shouldStop && frame_count < 20) { // Compare first 20 frames
        ssize_t nbytes = read(can_socket, &frame, sizeof(frame));
        if (nbytes > 0) {
            frame_count++;
            std::cout << "SocketCAN Frame #" << frame_count 
                      << ": ID=0x" << std::hex << frame.can_id << std::dec
                      << ", DLC=" << (int)frame.can_dlc
                      << ", Data: ";
            for (int i = 0; i < frame.can_dlc; i++) {
                printf("%02x ", frame.data[i]);
            }
            std::cout << std::endl;
            
            // Decode NMEA2000 info for comparison
            uint32_t priority = (frame.can_id >> 26) & 0x7;
            uint32_t pgn = (frame.can_id >> 8) & 0x3FFFF;
            uint32_t source = frame.can_id & 0xFF;
            std::cout << "  -> Priority=" << priority 
                      << ", PGN=" << pgn << " (0x" << std::hex << pgn << std::dec << ")"
                      << ", Source=" << source << std::endl;
        }
        
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    
    close(can_socket);
    std::cout << "SocketCAN comparison finished" << std::endl;
}

//===================================================================================
// vcan0 Monitoring for Transmission Verification
//===================================================================================

void tNMEA2000_IPG100::startVcanMonitoring()
{
    if (m_vcanMonitorRunning) {
        return; // Already running
    }
    
    std::cout << "=== STARTING VCAN0 TRANSMISSION MONITORING ===" << std::endl;
    std::cout << "This will show if our IPG100 transmitted frames appear on the physical network" << std::endl;
    
    m_vcanMonitorRunning = true;
    m_vcanMonitorThread = std::thread(&tNMEA2000_IPG100::vcanMonitorLoop, this);
}

void tNMEA2000_IPG100::stopVcanMonitoring()
{
    if (!m_vcanMonitorRunning) {
        return;
    }
    
    m_vcanMonitorRunning = false;
    
    if (m_vcanMonitorThread.joinable()) {
        m_vcanMonitorThread.join();
    }
    
    if (m_vcan_socket >= 0) {
        close(m_vcan_socket);
        m_vcan_socket = -1;
    }
}

void tNMEA2000_IPG100::vcanMonitorLoop()
{
    // Setup SocketCAN socket for vcan0
    m_vcan_socket = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    if (m_vcan_socket < 0) {
        std::cout << "Failed to create vcan0 monitoring socket: " << strerror(errno) << std::endl;
        return;
    }
    
    struct ifreq ifr;
    strcpy(ifr.ifr_name, "vcan0");
    if (ioctl(m_vcan_socket, SIOCGIFINDEX, &ifr) < 0) {
        std::cout << "Failed to get vcan0 interface index: " << strerror(errno) << std::endl;
        close(m_vcan_socket);
        m_vcan_socket = -1;
        return;
    }
    
    struct sockaddr_can addr;
    memset(&addr, 0, sizeof(addr));
    addr.can_family = AF_CAN;
    addr.can_ifindex = ifr.ifr_ifindex;
    
    if (bind(m_vcan_socket, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        std::cout << "Failed to bind to vcan0: " << strerror(errno) << std::endl;
        close(m_vcan_socket);
        m_vcan_socket = -1;
        return;
    }
    
    // Set socket to non-blocking
    int flags = fcntl(m_vcan_socket, F_GETFL, 0);
    fcntl(m_vcan_socket, F_SETFL, flags | O_NONBLOCK);
    
    std::cout << "vcan0 monitoring active - watching for our transmitted frames..." << std::endl;
    
    can_frame frame;
    while (m_vcanMonitorRunning) {
        ssize_t nbytes = read(m_vcan_socket, &frame, sizeof(frame));
        
        if (nbytes == sizeof(frame)) {
            // Check if this frame ID matches any of our transmitted frames
            std::lock_guard<std::mutex> lock(m_txFrameMutex);
            auto it = std::find(m_transmittedFrameIDs.begin(), m_transmittedFrameIDs.end(), frame.can_id);
            
            if (it != m_transmittedFrameIDs.end()) {
                std::cout << "*** TRANSMISSION VERIFIED! *** IPG100 frame appeared on vcan0: ID=0x" 
                          << std::hex << frame.can_id << std::dec 
                          << ", len=" << (int)frame.can_dlc << std::endl;
                
                // Remove from list to avoid duplicate reports
                m_transmittedFrameIDs.erase(it);
            }
        } else if (nbytes < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            // Real error
            break;
        }
        
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    
    if (m_vcan_socket >= 0) {
        close(m_vcan_socket);
        m_vcan_socket = -1;
    }
    
    std::cout << "vcan0 monitoring stopped" << std::endl;
}

void tNMEA2000_IPG100::recordTransmittedFrame(unsigned long canId)
{
    std::lock_guard<std::mutex> lock(m_txFrameMutex);
    
    // Keep only recent transmissions (avoid memory growth)
    if (m_transmittedFrameIDs.size() > 100) {
        m_transmittedFrameIDs.erase(m_transmittedFrameIDs.begin(), m_transmittedFrameIDs.begin() + 50);
    }
    
    m_transmittedFrameIDs.push_back(canId);
    std::cout << "Tracking transmitted frame ID 0x" << std::hex << canId << std::dec 
              << " for vcan0 verification" << std::endl;
}

//===================================================================================
// Fast Packet Assembly
//===================================================================================

void tNMEA2000_IPG100::processFastPacketFrame(unsigned long canId, const uint8_t* data, uint8_t len)
{
    std::lock_guard<std::mutex> lock(m_fastPacketMutex);
    
    if (len < 2) return; // Need at least sequence and length bytes
    
    uint8_t fp_header = data[0];
    uint8_t frame_counter = (fp_header >> 5) & 0x07;
    
    // Generate a unique key for this message (strip source address for assembly)
    unsigned long assemblyKey = canId & 0xFFFFFF00UL; // Remove source, keep PGN/priority
    
    if (frame_counter == 0) {
        // First frame - initialize assembly
        if (len < 2) return;
        
        uint8_t total_length = data[1];
        if (total_length == 0 || total_length > 223) return; // Invalid length
        
        FastPacketAssembly& assembly = m_fastPacketMap[assemblyKey];
        assembly.canId = canId;
        assembly.totalLength = total_length;
        assembly.expectedFrames = (total_length + 5) / 6; // 6 bytes data per subsequent frame, 6 in first
        assembly.receivedFrames = 1;
        assembly.assembledData.clear();
        assembly.assembledData.resize(total_length, 0xFF); // Initialize with 0xFF
        assembly.complete = false;
        assembly.timeoutMs = 5000; // 5 second timeout
        
        // Copy first frame data (skip sequence and length bytes)
        size_t first_frame_data_len = std::min((size_t)(len - 2), (size_t)6);
        if (first_frame_data_len > 0) {
            memcpy(&assembly.assembledData[0], &data[2], first_frame_data_len);
        }
        
        // Check if this is a single-frame message
        if (total_length <= 6) {
            assembly.complete = true;
            
            // Create complete message and queue it
            std::vector<unsigned char> message;
            message.push_back(canId & 0xFF);
            message.push_back((canId >> 8) & 0xFF);
            message.push_back((canId >> 16) & 0xFF);
            message.push_back((canId >> 24) & 0xFF);
            message.push_back(total_length);
            
            for (size_t i = 0; i < total_length; i++) {
                message.push_back(assembly.assembledData[i]);
            }
            
            {
                std::lock_guard<std::mutex> frame_lock(m_frameMutex);
                m_frameQueue.push(message);
            }
            
            std::cout << "*** FAST PACKET SINGLE FRAME COMPLETE: total=" << (int)total_length 
                     << " bytes ***" << std::endl;
            
            // Remove from assembly map
            m_fastPacketMap.erase(assemblyKey);
        }
    } else {
        // Subsequent frame
        auto it = m_fastPacketMap.find(assemblyKey);
        if (it == m_fastPacketMap.end()) {
            // No first frame received - ignore
            return;
        }
        
        FastPacketAssembly& assembly = it->second;
        if (assembly.complete) return;
        
        // Calculate data offset for this frame
        size_t data_offset = 6 + (frame_counter - 1) * 6; // First frame has 6 bytes, subsequent have 6 each
        size_t frame_data_len = std::min((size_t)(len - 1), (size_t)6); // Skip sequence byte
        
        if (data_offset + frame_data_len <= assembly.assembledData.size()) {
            memcpy(&assembly.assembledData[data_offset], &data[1], frame_data_len);
            assembly.receivedFrames++;
            
            // Check if assembly is complete
            size_t bytes_assembled = 6 + (assembly.receivedFrames - 1) * 6;
            if (bytes_assembled >= assembly.totalLength) {
                assembly.complete = true;
                
                // Create complete message and queue it
                std::vector<unsigned char> message;
                message.push_back(canId & 0xFF);
                message.push_back((canId >> 8) & 0xFF);
                message.push_back((canId >> 16) & 0xFF);
                message.push_back((canId >> 24) & 0xFF);
                message.push_back(assembly.totalLength);
                
                for (size_t i = 0; i < assembly.totalLength; i++) {
                    message.push_back(assembly.assembledData[i]);
                }
                
                {
                    std::lock_guard<std::mutex> frame_lock(m_frameMutex);
                    m_frameQueue.push(message);
                }
                
                std::cout << "*** FAST PACKET ASSEMBLY COMPLETE: " << assembly.receivedFrames 
                         << " frames, " << (int)assembly.totalLength << " bytes ***" << std::endl;
                
                // Remove from assembly map
                m_fastPacketMap.erase(it);
            }
        }
    }
}

void tNMEA2000_IPG100::cleanupExpiredFastPackets()
{
    std::lock_guard<std::mutex> lock(m_fastPacketMutex);
    
    auto it = m_fastPacketMap.begin();
    
    while (it != m_fastPacketMap.end()) {
        // For simplicity, just clean up incomplete assemblies periodically
        // In a more sophisticated implementation, we'd track timestamps
        if (!it->second.complete) {
            it = m_fastPacketMap.erase(it);
        } else {
            ++it;
        }
    }
}

bool tNMEA2000_IPG100::isCompleteMessage(unsigned long canId, const uint8_t* data, uint8_t len)
{
    if (len < 1) return false;
    
    // Check if this is a Fast Packet message
    uint32_t pgn = (canId >> 8) & 0x3FFFF;
    
    // Fast Packet PGNs are those >= 65536 (0x10000) except for some specific ones
    bool isFastPacket = (pgn >= 0x10000);
    
    if (!isFastPacket) {
        return true; // Single frame message
    }
    
    // For Fast Packet messages, check the frame counter
    uint8_t fp_header = data[0];
    uint8_t frame_counter = (fp_header >> 5) & 0x07;
    
    if (frame_counter == 0 && len >= 2) {
        uint8_t total_length = data[1];
        return (total_length <= 6); // Single frame if fits in 6 bytes
    }
    
    return false; // Multi-frame message
}
