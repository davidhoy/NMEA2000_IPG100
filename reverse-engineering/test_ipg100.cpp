#include <iostream>
#include "NMEA2000_IPG100.h"

int main() {
    std::cout << "Testing NMEA2000_IPG100 component..." << std::endl;
    
    // Test network discovery
    std::cout << "\n1. Testing network discovery..." << std::endl;
    auto devices = tNMEA2000_IPG100::discoverIPG100Devices(1000); // 1 second timeout for fast test
    std::cout << "Found " << devices.size() << " IPG100 devices:" << std::endl;
    for (const auto& device : devices) {
        std::cout << "  - " << device << std::endl;
    }
    
    // Test IP address validation
    std::cout << "\n2. Testing IP address validation..." << std::endl;
    std::vector<std::string> testIPs = {
        "192.168.1.100",
        "10.0.0.1",
        "invalid.ip",
        "256.256.256.256",
        "127.0.0.1"
    };
    
    for (const auto& ip : testIPs) {
        bool valid = tNMEA2000_IPG100::isValidIPAddress(ip.c_str());
        std::cout << "  " << ip << ": " << (valid ? "Valid" : "Invalid") << std::endl;
    }
    
    // Test connectivity to common local addresses (should fail unless there's an actual IPG100)
    std::cout << "\n3. Testing connectivity..." << std::endl;
    std::vector<std::string> testHosts = {
        "127.0.0.1",       // Localhost
        "192.168.1.100",   // Common IPG100 address
    };
    
    for (const auto& host : testHosts) {
        bool available = tNMEA2000_IPG100::isIPG100Available(host.c_str(), 2597, 500);
        std::cout << "  " << host << ":2597 - " << (available ? "Available" : "Not available") << std::endl;
    }
    
    // Test error handling
    std::cout << "\n4. Testing basic interface creation..." << std::endl;
    try {
        tNMEA2000_IPG100 interface("127.0.0.1", 2597);
        std::cout << "  Interface created successfully" << std::endl;
        std::cout << "  IP Address: " << interface.getIpAddress() << std::endl;
        std::cout << "  Port: " << interface.getPort() << std::endl;
        std::cout << "  Connected: " << (interface.isConnected() ? "Yes" : "No") << std::endl;
    } catch (const std::exception& e) {
        std::cout << "  Error creating interface: " << e.what() << std::endl;
    }
    
    std::cout << "\nTest completed successfully!" << std::endl;
    return 0;
}
