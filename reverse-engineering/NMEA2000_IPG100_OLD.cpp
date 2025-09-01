/*
 * NMEA2000_IPG100.cpp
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
#include <iostream>
#include <sstream>
#include <algorithm>
#include <thread>
#include <chrono>
#include <mutex>
#include <queue>

// Static error storage
static std::string g_lastError;

tNMEA2000_IPG100::tNMEA2000_IPG100(const char* ipAddress)
    : tNMEA2000()
    , m_udp_socket(-1)
    , m_tcp_socket(-1)
    , m_ipAddress(ipAddress ? ipAddress : "")
    , m_connected(false)
    , m_discovery_running(false)
    , m_shouldStop(false)
    , m_connectTimeoutMs(5000)
    , m_readTimeoutMs(100)
{
    std::cout << "Creating IPG100 interface for " << (m_ipAddress.empty() ? "auto-discovery" : m_ipAddress) << std::endl;
}

tNMEA2000_IPG100::~tNMEA2000_IPG100()
{
    stopReceiveThread();
    closeAllSockets();
}

bool tNMEA2000_IPG100::CANOpen()
{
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
    
    // Start background receive thread
    m_shouldStop = false;
    m_receiveThread = std::thread(&tNMEA2000_IPG100::receiveLoop, this);
    
    m_connected = true;
    std::cout << "IPG100 connection established to " << m_ipAddress << ":" << IPG100_DATA_PORT << std::endl;
    return true;
}

bool tNMEA2000_IPG100::connectSocket()
{
    // Create socket
    m_socket = socket(AF_INET, SOCK_STREAM, 0);
    if (m_socket < 0) {
        g_lastError = "Failed to create socket: " + std::string(strerror(errno));
        return false;
    }
    
    // Set socket to non-blocking for timeout control
    int flags = fcntl(m_socket, F_GETFL, 0);
    if (flags < 0 || fcntl(m_socket, F_SETFL, flags | O_NONBLOCK) < 0) {
        g_lastError = "Failed to set socket non-blocking: " + std::string(strerror(errno));
        closeSocket();
        return false;
    }
    
    // Setup server address
    struct sockaddr_in serverAddr;
    memset(&serverAddr, 0, sizeof(serverAddr));
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(m_port);
    
    if (inet_pton(AF_INET, m_ipAddress.c_str(), &serverAddr.sin_addr) <= 0) {
        g_lastError = "Invalid IP address: " + m_ipAddress;
        closeSocket();
        return false;
    }
    
    // Attempt connection
    int result = connect(m_socket, (struct sockaddr*)&serverAddr, sizeof(serverAddr));
    if (result < 0 && errno != EINPROGRESS) {
        g_lastError = "Failed to connect: " + std::string(strerror(errno));
        closeSocket();
        return false;
    }
    
    // Wait for connection with timeout
    if (result < 0) { // EINPROGRESS case
        fd_set writeSet;
        FD_ZERO(&writeSet);
        FD_SET(m_socket, &writeSet);
        
        struct timeval timeout;
        timeout.tv_sec = m_connectTimeoutMs / 1000;
        timeout.tv_usec = (m_connectTimeoutMs % 1000) * 1000;
        
        result = select(m_socket + 1, nullptr, &writeSet, nullptr, &timeout);
        if (result <= 0) {
            g_lastError = result == 0 ? "Connection timeout" : "Select error: " + std::string(strerror(errno));
            closeSocket();
            return false;
        }
        
        // Check if connection succeeded
        int error;
        socklen_t errorLen = sizeof(error);
        if (getsockopt(m_socket, SOL_SOCKET, SO_ERROR, &error, &errorLen) < 0 || error != 0) {
            g_lastError = "Connection failed: " + std::string(strerror(error));
            closeSocket();
            return false;
        }
    }
    
    // Set socket back to blocking mode for easier data handling
    flags = fcntl(m_socket, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(m_socket, F_SETFL, flags & ~O_NONBLOCK);
    }
    
    m_connected = true;
    m_receiveBuffer.clear();
    
    std::cout << "Successfully connected to IPG100 at " << m_ipAddress << ":" << m_port << std::endl;
    return true;
}

void tNMEA2000_IPG100::closeSocket()
{
    if (m_socket >= 0) {
        close(m_socket);
        m_socket = -1;
    }
    m_connected = false;
}

bool tNMEA2000_IPG100::CANGetFrame(unsigned long &id, unsigned char &len, unsigned char *buf)
{
    if (!m_connected || m_socket < 0) {
        return false;
    }
    
    // Read new data from socket
    unsigned char tempBuffer[1024];
    int bytesRead = readSocket(tempBuffer, sizeof(tempBuffer), m_readTimeoutMs);
    
    if (bytesRead > 0) {
        // Append to receive buffer
        m_receiveBuffer.insert(m_receiveBuffer.end(), tempBuffer, tempBuffer + bytesRead);
    } else if (bytesRead < 0) {
        // Error occurred
        m_connected = false;
        return false;
    }
    
    // Try to parse a frame from the buffer
    if (m_receiveBuffer.size() > 0) {
        return parseActisenseFrame(m_receiveBuffer, id, len, buf);
    }
    
    return false;
}

bool tNMEA2000_IPG100::CANSendFrame(unsigned long id, unsigned char len, const unsigned char *buf, bool wait_sent)
{
    (void)wait_sent; // Unused parameter
    
    if (!m_connected || m_socket < 0) {
        return false;
    }
    
    std::vector<unsigned char> frame = createActisenseFrame(id, len, buf);
    
    int bytesWritten = writeSocket(frame.data(), frame.size());
    if (bytesWritten != (int)frame.size()) {
        std::cout << "Failed to send frame to IPG100: " << g_lastError << std::endl;
        return false;
    }
    
    return true;
}

int tNMEA2000_IPG100::readSocket(unsigned char* buffer, int maxBytes, int timeoutMs)
{
    if (m_socket < 0) return -1;
    
    fd_set readSet;
    FD_ZERO(&readSet);
    FD_SET(m_socket, &readSet);
    
    struct timeval timeout;
    timeout.tv_sec = timeoutMs / 1000;
    timeout.tv_usec = (timeoutMs % 1000) * 1000;
    
    int result = select(m_socket + 1, &readSet, nullptr, nullptr, &timeout);
    if (result <= 0) {
        return result; // 0 = timeout, -1 = error
    }
    
    ssize_t bytesRead = recv(m_socket, buffer, maxBytes, 0);
    if (bytesRead < 0) {
        g_lastError = "Socket read error: " + std::string(strerror(errno));
        return -1;
    }
    
    return (int)bytesRead;
}

int tNMEA2000_IPG100::writeSocket(const unsigned char* buffer, int bytes)
{
    if (m_socket < 0) return -1;
    
    ssize_t bytesWritten = send(m_socket, buffer, bytes, 0);
    if (bytesWritten < 0) {
        g_lastError = "Socket write error: " + std::string(strerror(errno));
        return -1;
    }
    
    return (int)bytesWritten;
}

bool tNMEA2000_IPG100::parseActisenseFrame(const std::vector<unsigned char>& data, unsigned long &id, unsigned char &len, unsigned char *buf)
{
    // Simple Actisense NGT-1 frame parser
    // Looking for: ESC STX [len] [data...] [checksum] ESC ETX
    
    if (data.size() < 6) return false;
    
    size_t startPos = std::string::npos;
    for (size_t i = 0; i < data.size() - 1; i++) {
        if (data[i] == ESC && data[i+1] == STX) {
            startPos = i;
            break;
        }
    }
    
    if (startPos == std::string::npos) return false;
    
    if (startPos + 3 >= data.size()) return false;
    
    unsigned char frameLen = data[startPos + 2];
    
    if (startPos + frameLen + 5 > data.size()) return false;
    
    // Extract N2K frame data (simplified - real implementation needs proper Actisense parsing)
    if (frameLen >= 11) { // Minimum N2K frame size
        // Extract CAN ID and data
        id = ((unsigned long)data[startPos + 6] << 24) |
             ((unsigned long)data[startPos + 5] << 16) |
             ((unsigned long)data[startPos + 4] << 8) |
             ((unsigned long)data[startPos + 3]);
        
        len = std::min((int)frameLen - 7, 8); // Max 8 bytes CAN data
        
        for (int i = 0; i < len; i++) {
            buf[i] = data[startPos + 7 + i];
        }
        
        // Remove processed data from buffer (modify the buffer)
        const_cast<std::vector<unsigned char>&>(m_receiveBuffer).erase(
            const_cast<std::vector<unsigned char>&>(m_receiveBuffer).begin(),
            const_cast<std::vector<unsigned char>&>(m_receiveBuffer).begin() + startPos + frameLen + 3);
        
        return true;
    }
    
    return false;
}

std::vector<unsigned char> tNMEA2000_IPG100::createActisenseFrame(unsigned long id, unsigned char len, const unsigned char *buf)
{
    std::vector<unsigned char> frame;
    
    // Simple Actisense frame creation (simplified - real implementation needs proper protocol)
    frame.push_back(ESC);
    frame.push_back(STX);
    frame.push_back(len + 4); // data length + 4 bytes for ID
    
    // Add CAN ID (little endian)
    frame.push_back((unsigned char)(id & 0xFF));
    frame.push_back((unsigned char)((id >> 8) & 0xFF));
    frame.push_back((unsigned char)((id >> 16) & 0xFF));
    frame.push_back((unsigned char)((id >> 24) & 0xFF));
    
    // Add data
    for (int i = 0; i < len; i++) {
        frame.push_back(buf[i]);
    }
    
    // Add checksum (simple sum - should be proper Actisense checksum)
    unsigned char checksum = 0;
    for (size_t i = 2; i < frame.size(); i++) {
        checksum += frame[i];
    }
    frame.push_back(checksum);
    
    frame.push_back(ESC);
    frame.push_back(ETX);
    
    return frame;
}

std::vector<std::string> tNMEA2000_IPG100::discoverIPG100Devices(int timeoutMs)
{
    std::vector<std::string> foundDevices;
    
    // Get local network interfaces
    std::vector<std::string> networks = getLocalNetworkInterfaces();
    
    for (const std::string& network : networks) {
        // Extract network base (e.g., "192.168.1" from "192.168.1.100/24")
        size_t slashPos = network.find('/');
        std::string networkAddr = network.substr(0, slashPos);
        size_t lastDot = networkAddr.find_last_of('.');
        if (lastDot == std::string::npos) continue;
        
        std::string networkBase = networkAddr.substr(0, lastDot + 1);
        
        // Common IPG100 IP addresses
        std::vector<int> commonLastOctets = {100, 200, 50, 150, 10, 20, 30};
        
        for (int lastOctet : commonLastOctets) {
            std::string testIP = networkBase + std::to_string(lastOctet);
            
            if (isIPG100Available(testIP.c_str(), 2597, timeoutMs / 10)) {
                foundDevices.push_back("IPG100 (" + testIP + ")");
                std::cout << "Found IPG100 at " << testIP << std::endl;
            }
        }
    }
    
    return foundDevices;
}

bool tNMEA2000_IPG100::isIPG100Available(const char* ipAddress, int port, int timeoutMs)
{
    return testTcpConnection(ipAddress, port, timeoutMs);
}

bool tNMEA2000_IPG100::testTcpConnection(const char* ipAddress, int port, int timeoutMs)
{
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        return false;
    }
    
    // Set non-blocking
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(sock, F_SETFL, flags | O_NONBLOCK);
    }
    
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    
    if (inet_pton(AF_INET, ipAddress, &addr.sin_addr) <= 0) {
        close(sock);
        return false;
    }
    
    int result = connect(sock, (struct sockaddr*)&addr, sizeof(addr));
    bool success = false;
    
    if (result == 0) {
        success = true;
    } else if (errno == EINPROGRESS) {
        fd_set writeSet;
        FD_ZERO(&writeSet);
        FD_SET(sock, &writeSet);
        
        struct timeval timeout;
        timeout.tv_sec = timeoutMs / 1000;
        timeout.tv_usec = (timeoutMs % 1000) * 1000;
        
        if (select(sock + 1, nullptr, &writeSet, nullptr, &timeout) > 0) {
            int error;
            socklen_t errorLen = sizeof(error);
            if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &error, &errorLen) == 0 && error == 0) {
                success = true;
            }
        }
    }
    
    close(sock);
    return success;
}

std::vector<std::string> tNMEA2000_IPG100::getLocalNetworkInterfaces()
{
    std::vector<std::string> interfaces;
    
    struct ifaddrs *ifaddr, *ifa;
    
    if (getifaddrs(&ifaddr) == -1) {
        return interfaces;
    }
    
    for (ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == nullptr) continue;
        
        // Only interested in IPv4 interfaces that are up
        if (ifa->ifa_addr->sa_family != AF_INET) continue;
        if (!(ifa->ifa_flags & IFF_UP)) continue;
        if (ifa->ifa_flags & IFF_LOOPBACK) continue;
        
        struct sockaddr_in* addr = (struct sockaddr_in*)ifa->ifa_addr;
        struct sockaddr_in* netmask = (struct sockaddr_in*)ifa->ifa_netmask;
        
        char addrStr[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &addr->sin_addr, addrStr, INET_ADDRSTRLEN);
        
        // Calculate prefix length from netmask
        uint32_t mask = ntohl(netmask->sin_addr.s_addr);
        int prefixLen = __builtin_popcount(mask);
        
        std::ostringstream oss;
        oss << addrStr << "/" << prefixLen;
        interfaces.push_back(oss.str());
    }
    
    freeifaddrs(ifaddr);
    return interfaces;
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
