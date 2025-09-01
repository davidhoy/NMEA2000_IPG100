/*
 * analyze_tcp.cpp
 * 
 * Analyzes captured TCP data from IPG100 to understand frame structure
 * Helps reverse engineer the exact binary protocol format
 */

#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <sstream>
#include <iomanip>
#include <regex>

class TCPDataAnalyzer {
private:
    std::vector<std::vector<unsigned char>> packets;
    
public:
    bool loadTcpdumpFile(const std::string& filename) {
        std::ifstream file(filename);
        if (!file.is_open()) {
            std::cerr << "Failed to open " << filename << std::endl;
            return false;
        }
        
        std::string line;
        std::vector<unsigned char> current_packet;
        bool in_packet = false;
        
        while (std::getline(file, line)) {
            // Look for packet headers
            if (line.find("IP 192.168.50.208.65500") != std::string::npos && 
                line.find("length") != std::string::npos) {
                // New packet from IPG100
                if (!current_packet.empty()) {
                    packets.push_back(current_packet);
                    current_packet.clear();
                }
                in_packet = true;
                continue;
            }
            
            // Look for hex data lines
            if (in_packet && line.find("0x") != std::string::npos) {
                parseHexLine(line, current_packet);
            }
        }
        
        // Add last packet
        if (!current_packet.empty()) {
            packets.push_back(current_packet);
        }
        
        std::cout << "Loaded " << packets.size() << " packets from " << filename << std::endl;
        return true;
    }
    
    void parseHexLine(const std::string& line, std::vector<unsigned char>& packet) {
        // Extract hex bytes from tcpdump format
        // Format: "        0x0030:  b025 4ac5 0271 4002 07f3 8d00 2902 1400"
        
        size_t colon_pos = line.find(':');
        if (colon_pos == std::string::npos) return;
        
        std::string hex_part = line.substr(colon_pos + 1);
        std::istringstream iss(hex_part);
        std::string hex_pair;
        
        while (iss >> hex_pair) {
            if (hex_pair.length() == 4) {
                // Parse pairs like "b025"
                try {
                    unsigned char byte1 = std::stoi(hex_pair.substr(0, 2), nullptr, 16);
                    unsigned char byte2 = std::stoi(hex_pair.substr(2, 2), nullptr, 16);
                    packet.push_back(byte1);
                    packet.push_back(byte2);
                } catch (...) {
                    // Skip invalid hex
                }
            }
        }
    }
    
    void analyzeFramePatterns() {
        std::cout << "\nFrame Pattern Analysis" << std::endl;
        std::cout << "======================" << std::endl;
        
        for (size_t i = 0; i < std::min((size_t)10, packets.size()); i++) {
            const auto& packet = packets[i];
            
            std::cout << "\nPacket " << (i + 1) << " (" << packet.size() << " bytes):" << std::endl;
            
            // Show first 32 bytes in hex
            std::cout << "Hex: ";
            for (size_t j = 0; j < std::min((size_t)32, packet.size()); j++) {
                std::cout << std::hex << std::setfill('0') << std::setw(2) 
                          << (int)packet[j] << " ";
            }
            if (packet.size() > 32) std::cout << "...";
            std::cout << std::dec << std::endl;
            
            // Look for potential frame boundaries
            findFrameBoundaries(packet, i + 1);
        }
    }
    
    void findFrameBoundaries(const std::vector<unsigned char>& packet, int packet_num) {
        // Look for common frame start patterns
        std::vector<unsigned char> patterns = {0x02, 0x26, 0x19, 0x09};
        
        for (unsigned char pattern : patterns) {
            std::vector<size_t> positions;
            for (size_t i = 0; i < packet.size(); i++) {
                if (packet[i] == pattern) {
                    positions.push_back(i);
                }
            }
            
            if (!positions.empty()) {
                std::cout << "  Pattern 0x" << std::hex << (int)pattern 
                          << " at positions: ";
                for (size_t pos : positions) {
                    std::cout << std::dec << pos << " ";
                }
                std::cout << std::endl;
                
                // Analyze frame candidates starting with this pattern
                for (size_t pos : positions) {
                    if (pos + 16 <= packet.size()) {
                        analyzeFrameCandidate(packet, pos, packet_num);
                    }
                }
            }
        }
    }
    
    void analyzeFrameCandidate(const std::vector<unsigned char>& packet, 
                              size_t offset, int packet_num) {
        if (offset + 16 > packet.size()) return;
        
        std::cout << "    Frame candidate at offset " << offset << ": ";
        
        // Show 16 bytes
        for (size_t i = 0; i < 16; i++) {
            std::cout << std::hex << std::setfill('0') << std::setw(2) 
                      << (int)packet[offset + i] << " ";
        }
        std::cout << std::dec << std::endl;
        
        // Try to identify potential CAN ID and data
        if (offset + 16 <= packet.size()) {
            // Potential CAN ID from different positions
            for (int id_offset = 1; id_offset <= 4; id_offset++) {
                if (offset + id_offset + 4 <= packet.size()) {
                    unsigned long potential_id = 0;
                    potential_id |= (unsigned long)packet[offset + id_offset] << 24;
                    potential_id |= (unsigned long)packet[offset + id_offset + 1] << 16;
                    potential_id |= (unsigned long)packet[offset + id_offset + 2] << 8;
                    potential_id |= (unsigned long)packet[offset + id_offset + 3];
                    
                    // Check if this looks like a reasonable NMEA2000 CAN ID
                    if (isReasonableCAN_ID(potential_id)) {
                        std::cout << "      Potential CAN ID at +" << id_offset 
                                  << ": 0x" << std::hex << potential_id << std::dec;
                        
                        // Extract potential PGN
                        unsigned long pgn = (potential_id >> 8) & 0x1FFFF;
                        std::cout << " (PGN: " << pgn << ")" << std::endl;
                    }
                }
            }
        }
    }
    
    bool isReasonableCAN_ID(unsigned long id) {
        // Check if this could be a valid NMEA2000 CAN ID
        // NMEA2000 uses 29-bit identifiers
        if (id > 0x1FFFFFFF) return false;
        
        // Extract PGN
        unsigned long pgn = (id >> 8) & 0x1FFFF;
        
        // Known NMEA2000 PGN ranges
        if (pgn >= 0x1F000 && pgn <= 0x1FFFF) return true; // ISO defined
        if (pgn >= 0x1E000 && pgn <= 0x1EFFF) return true; // Manufacturer specific
        if (pgn >= 0x0F000 && pgn <= 0x0FFFF) return true; // Fast packet
        if (pgn >= 0x00000 && pgn <= 0x0EFFF) return true; // Single frame
        
        return false;
    }
    
    void analyzeCommonPatterns() {
        std::cout << "\nCommon Pattern Analysis" << std::endl;
        std::cout << "=======================" << std::endl;
        
        // Count frequency of byte patterns
        std::map<unsigned char, int> byte_frequency;
        std::map<std::pair<unsigned char, unsigned char>, int> pair_frequency;
        
        for (const auto& packet : packets) {
            for (size_t i = 0; i < packet.size(); i++) {
                byte_frequency[packet[i]]++;
                
                if (i + 1 < packet.size()) {
                    pair_frequency[{packet[i], packet[i+1]}]++;
                }
            }
        }
        
        std::cout << "Most common bytes:" << std::endl;
        std::vector<std::pair<int, unsigned char>> sorted_bytes;
        for (const auto& p : byte_frequency) {
            sorted_bytes.push_back({p.second, p.first});
        }
        std::sort(sorted_bytes.rbegin(), sorted_bytes.rend());
        
        for (size_t i = 0; i < std::min((size_t)10, sorted_bytes.size()); i++) {
            std::cout << "  0x" << std::hex << (int)sorted_bytes[i].second 
                      << ": " << std::dec << sorted_bytes[i].first << " times" << std::endl;
        }
    }
};

int main(int argc, char* argv[]) {
    if (argc != 2) {
        std::cout << "Usage: " << argv[0] << " <tcpdump_output_file>" << std::endl;
        std::cout << "Analyzes TCP data from IPG100 to understand frame structure" << std::endl;
        return 1;
    }
    
    TCPDataAnalyzer analyzer;
    
    if (!analyzer.loadTcpdumpFile(argv[1])) {
        return 1;
    }
    
    analyzer.analyzeFramePatterns();
    analyzer.analyzeCommonPatterns();
    
    std::cout << "\nAnalysis complete. Use findings to refine frame parsing logic." << std::endl;
    
    return 0;
}
