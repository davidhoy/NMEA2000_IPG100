/*
 * NMEA2000_IPG100_prototype.cpp
 * 
 * Prototype implementation based on reverse engineering of IPG100 protocol
 * This file demonstrates the two-phase IPG100 protocol discovered through
 * traffic analysis with N2KAnalyzer.
 * 
 * Protocol Summary:
 * 1. UDP Discovery: Listen for "IPG, return ping ACK" broadcasts on port 65499
 * 2. TCP Connection: Connect to IPG100 on port 65500 for NMEA2000 data streaming
 * 3. Frame Processing: Parse binary NMEA2000 frames from TCP payload
 */

#include "NMEA2000_IPG100.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <iostream>
#include <thread>
#include <chrono>
#include <mutex>
#include <queue>

// Static error storage
static std::string g_lastError;

class IPG100PrototypeConnection {
private:
    std::string discovered_ip;
    int udp_socket = -1;
    int tcp_socket = -1;
    bool connected = false;
    std::thread receive_thread;
    std::mutex frame_mutex;
    std::queue<tN2kCANMsg> frame_queue;
    
    // IPG100 Protocol constants (from reverse engineering)
    static constexpr int DISCOVERY_PORT = 65499;
    static constexpr int DATA_PORT = 65500;
    static constexpr const char* DISCOVERY_MSG = "IPG, return ping ACK";
    
public:
    IPG100PrototypeConnection() = default;
    ~IPG100PrototypeConnection() { disconnect(); }
    
    bool discover_and_connect() {
        std::cout << "Starting IPG100 discovery and connection process..." << std::endl;
        
        // Phase 1: UDP Discovery
        if (!discover_device()) {
            std::cerr << "Failed to discover IPG100 device" << std::endl;
            return false;
        }
        
        std::cout << "Discovered IPG100 at: " << discovered_ip << std::endl;
        
        // Phase 2: TCP Connection
        if (!connect_tcp()) {
            std::cerr << "Failed to establish TCP connection" << std::endl;
            return false;
        }
        
        std::cout << "Successfully connected to IPG100 data stream" << std::endl;
        
        // Start receiving thread
        connected = true;
        receive_thread = std::thread(&IPG100PrototypeConnection::receive_loop, this);
        
        return true;
    }
    
    void disconnect() {
        connected = false;
        
        if (receive_thread.joinable()) {
            receive_thread.join();
        }
        
        if (tcp_socket >= 0) {
            close(tcp_socket);
            tcp_socket = -1;
        }
        
        if (udp_socket >= 0) {
            close(udp_socket);
            udp_socket = -1;
        }
    }
    
    bool get_next_frame(tN2kCANMsg& msg) {
        std::lock_guard<std::mutex> lock(frame_mutex);
        if (frame_queue.empty()) return false;
        
        msg = frame_queue.front();
        frame_queue.pop();
        return true;
    }
    
    bool is_connected() const { return connected; }
    std::string get_discovered_ip() const { return discovered_ip; }

private:
    bool discover_device() {
        // Create UDP socket for discovery
        udp_socket = socket(AF_INET, SOCK_DGRAM, 0);
        if (udp_socket < 0) {
            g_lastError = "Failed to create UDP socket: " + std::string(strerror(errno));
            return false;
        }
        
        // Enable broadcast
        int broadcast = 1;
        if (setsockopt(udp_socket, SOL_SOCKET, SO_BROADCAST, &broadcast, sizeof(broadcast)) < 0) {
            g_lastError = "Failed to enable broadcast: " + std::string(strerror(errno));
            close(udp_socket);
            udp_socket = -1;
            return false;
        }
        
        // Bind to discovery port
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = INADDR_ANY;
        addr.sin_port = htons(DISCOVERY_PORT);
        
        if (bind(udp_socket, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
            g_lastError = "Failed to bind UDP socket: " + std::string(strerror(errno));
            close(udp_socket);
            udp_socket = -1;
            return false;
        }
        
        // Set socket to non-blocking for timeout
        int flags = fcntl(udp_socket, F_GETFL, 0);
        fcntl(udp_socket, F_SETFL, flags | O_NONBLOCK);
        
        std::cout << "Listening for IPG100 discovery broadcasts on port " << DISCOVERY_PORT << std::endl;
        
        // Listen for discovery packets (timeout after 30 seconds)
        auto start_time = std::chrono::steady_clock::now();
        auto timeout = std::chrono::seconds(30);
        
        char buffer[1024];
        struct sockaddr_in from_addr;
        socklen_t from_len = sizeof(from_addr);
        
        while (std::chrono::steady_clock::now() - start_time < timeout) {
            ssize_t received = recvfrom(udp_socket, buffer, sizeof(buffer) - 1, 0, 
                                       (struct sockaddr*)&from_addr, &from_len);
            
            if (received > 0) {
                buffer[received] = '\0';
                
                // Check for IPG100 discovery packet
                if (strncmp(buffer, DISCOVERY_MSG, strlen(DISCOVERY_MSG)) == 0) {
                    // Verify this is an IPG100 (34 bytes) vs client response (22 bytes)
                    if (received == 34) {
                        char ip_str[INET_ADDRSTRLEN];
                        inet_ntop(AF_INET, &from_addr.sin_addr, ip_str, INET_ADDRSTRLEN);
                        discovered_ip = ip_str;
                        
                        std::cout << "Found IPG100 at " << discovered_ip 
                                  << " (packet size: " << received << " bytes)" << std::endl;
                        
                        // Send discovery response
                        send_discovery_response();
                        return true;
                    }
                }
            }
            
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        
        g_lastError = "IPG100 discovery timeout - no device found";
        return false;
    }
    
    void send_discovery_response() {
        struct sockaddr_in broadcast_addr;
        memset(&broadcast_addr, 0, sizeof(broadcast_addr));
        broadcast_addr.sin_family = AF_INET;
        broadcast_addr.sin_addr.s_addr = INADDR_BROADCAST;
        broadcast_addr.sin_port = htons(DISCOVERY_PORT);
        
        // Send client discovery response (22 bytes as observed)
        const char response[] = "IPG, return ping ACK\x00\x00";
        ssize_t sent = sendto(udp_socket, response, sizeof(response) - 1, 0, 
                             (struct sockaddr*)&broadcast_addr, sizeof(broadcast_addr));
        
        if (sent > 0) {
            std::cout << "Sent discovery response (" << sent << " bytes)" << std::endl;
        }
    }
    
    bool connect_tcp() {
        if (discovered_ip.empty()) return false;
        
        // Create TCP socket
        tcp_socket = socket(AF_INET, SOCK_STREAM, 0);
        if (tcp_socket < 0) {
            g_lastError = "Failed to create TCP socket: " + std::string(strerror(errno));
            return false;
        }
        
        // Connect to IPG100 data port
        struct sockaddr_in server_addr;
        memset(&server_addr, 0, sizeof(server_addr));
        server_addr.sin_family = AF_INET;
        server_addr.sin_port = htons(DATA_PORT);
        
        if (inet_pton(AF_INET, discovered_ip.c_str(), &server_addr.sin_addr) <= 0) {
            g_lastError = "Invalid IP address: " + discovered_ip;
            close(tcp_socket);
            tcp_socket = -1;
            return false;
        }
        
        std::cout << "Connecting to IPG100 data port " << DATA_PORT << "..." << std::endl;
        
        if (connect(tcp_socket, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
            g_lastError = "Failed to connect to data port: " + std::string(strerror(errno));
            close(tcp_socket);
            tcp_socket = -1;
            return false;
        }
        
        // Send handshake (observed 6-byte pattern from N2KAnalyzer)
        const unsigned char handshake[] = {0x04, 0x74, 0x00, 0x00, 0x39, 0xce};
        if (send(tcp_socket, handshake, sizeof(handshake), 0) < 0) {
            g_lastError = "Failed to send handshake: " + std::string(strerror(errno));
            close(tcp_socket);
            tcp_socket = -1;
            return false;
        }
        
        std::cout << "Handshake sent, connection established" << std::endl;
        return true;
    }
    
    void receive_loop() {
        std::vector<unsigned char> buffer;
        unsigned char recv_buffer[2048];
        
        std::cout << "Starting receive loop..." << std::endl;
        
        while (connected) {
            ssize_t received = recv(tcp_socket, recv_buffer, sizeof(recv_buffer), 0);
            
            if (received <= 0) {
                if (received == 0) {
                    std::cout << "Connection closed by IPG100" << std::endl;
                } else {
                    std::cerr << "Receive error: " << strerror(errno) << std::endl;
                }
                connected = false;
                break;
            }
            
            // Add received data to buffer
            buffer.insert(buffer.end(), recv_buffer, recv_buffer + received);
            
            // Process frames from buffer
            process_buffer(buffer);
            
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        
        std::cout << "Receive loop ended" << std::endl;
    }
    
    void process_buffer(std::vector<unsigned char>& buffer) {
        // Look for potential frame patterns in the buffer
        // Based on captured data, frames seem to start with 0x02
        
        while (buffer.size() >= 16) { // Minimum frame size
            bool frame_found = false;
            
            for (size_t i = 0; i < buffer.size() - 15; i++) {
                if (buffer[i] == 0x02) {
                    // Potential frame start - try to extract frame
                    if (extract_frame(buffer, i)) {
                        // Remove processed data
                        buffer.erase(buffer.begin(), buffer.begin() + i + 16);
                        frame_found = true;
                        break;
                    }
                }
            }
            
            if (!frame_found) {
                // No frame found, remove some old data to prevent buffer overflow
                if (buffer.size() > 4096) {
                    buffer.erase(buffer.begin(), buffer.begin() + 1024);
                    std::cout << "Buffer cleanup: removed 1024 bytes" << std::endl;
                }
                break;
            }
        }
    }
    
    bool extract_frame(const std::vector<unsigned char>& buffer, size_t offset) {
        if (offset + 16 > buffer.size()) return false;
        
        // This is a prototype - the exact frame format needs more analysis
        // Based on captured hex data, we need to reverse engineer:
        // - Frame length/boundaries
        // - CAN ID location
        // - Data payload location
        
        // For now, create a mock frame to test the pipeline
        tN2kCANMsg msg;
        
        // Extract potential CAN ID (this is a guess based on captured data)
        unsigned long can_id = 0;
        can_id |= (unsigned long)buffer[offset + 3] << 24;
        can_id |= (unsigned long)buffer[offset + 4] << 16;
        can_id |= (unsigned long)buffer[offset + 5] << 8;
        can_id |= (unsigned long)buffer[offset + 6];
        
        // Extract data (8 bytes starting at some offset)
        unsigned char can_data[8];
        size_t data_offset = offset + 8; // Adjust based on actual protocol
        
        if (data_offset + 8 <= buffer.size()) {
            memcpy(can_data, &buffer[data_offset], 8);
            
            // Create NMEA2000 message
            msg.N2kCANMsgBuf.id = can_id;
            msg.N2kCANMsgBuf.len = 8;
            memcpy(msg.N2kCANMsgBuf.buf, can_data, 8);
            
            // Add to queue
            std::lock_guard<std::mutex> lock(frame_mutex);
            frame_queue.push(msg);
            
            if (frame_queue.size() == 1) { // First frame
                std::cout << "First frame extracted: ID=0x" << std::hex << can_id 
                          << ", Data=" << std::hex;
                for (int i = 0; i < 8; i++) {
                    std::cout << " " << (int)can_data[i];
                }
                std::cout << std::dec << std::endl;
            }
            
            return true;
        }
        
        return false;
    }
};

// Test program
int main() {
    std::cout << "IPG100 Protocol Prototype Test" << std::endl;
    std::cout << "==============================" << std::endl;
    
    IPG100PrototypeConnection connection;
    
    if (connection.discover_and_connect()) {
        std::cout << "Connection successful! Monitoring for frames..." << std::endl;
        
        // Monitor for frames
        int frame_count = 0;
        auto start_time = std::chrono::steady_clock::now();
        
        while (connection.is_connected() && 
               std::chrono::steady_clock::now() - start_time < std::chrono::seconds(60)) {
            
            tN2kCANMsg msg;
            if (connection.get_next_frame(msg)) {
                frame_count++;
                
                if (frame_count <= 10 || frame_count % 100 == 0) {
                    std::cout << "Frame " << frame_count 
                              << ": ID=0x" << std::hex << msg.N2kCANMsgBuf.id 
                              << ", Len=" << std::dec << (int)msg.N2kCANMsgBuf.len
                              << ", Data=";
                    for (int i = 0; i < msg.N2kCANMsgBuf.len; i++) {
                        std::cout << " " << std::hex << (int)msg.N2kCANMsgBuf.buf[i];
                    }
                    std::cout << std::dec << std::endl;
                }
            }
            
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        
        std::cout << "Total frames received: " << frame_count << std::endl;
    } else {
        std::cerr << "Failed to connect: " << g_lastError << std::endl;
        return 1;
    }
    
    return 0;
}
