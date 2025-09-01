#!/usr/bin/env python3
"""
IPG100 TCP Protocol Analyzer
Analyzes the captured TCP traffic to understand the IPG100 data protocol
"""
import subprocess
import re
import sys
from datetime import datetime

class IPG100TCPAnalyzer:
    def __init__(self, pcap_file):
        self.pcap_file = pcap_file
        
    def extract_tcp_data(self):
        """Extract TCP payload data from pcap"""
        print("Extracting TCP data from pcap file...")
        
        try:
            # Use tcpdump to extract TCP data on port 65500
            cmd = ["sudo", "tcpdump", "-r", self.pcap_file, "-n", "-X", "port", "65500"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode != 0:
                print(f"tcpdump error: {result.stderr}")
                return []
                
            return result.stdout.split('\n')
            
        except subprocess.TimeoutExpired:
            print("tcpdump command timed out")
            return []
        except Exception as e:
            print(f"Error running tcpdump: {e}")
            return []
    
    def parse_tcp_packets(self, tcpdump_lines):
        """Parse TCP packets from tcpdump output"""
        packets = []
        current_packet = None
        
        for line in tcpdump_lines:
            # Look for packet headers
            packet_match = re.match(r'(\d+:\d+:\d+\.\d+).*IP\s+([0-9.]+)\.(\d+)\s+>\s+([0-9.]+)\.(\d+).*length\s+(\d+)', line)
            if packet_match:
                if current_packet and current_packet['data']:
                    packets.append(current_packet)
                    
                current_packet = {
                    'timestamp': packet_match.group(1),
                    'src_ip': packet_match.group(2),
                    'src_port': int(packet_match.group(3)),
                    'dst_ip': packet_match.group(4),
                    'dst_port': int(packet_match.group(5)),
                    'length': int(packet_match.group(6)),
                    'data': [],
                    'hex_data': ''
                }
                continue
            
            # Look for hex data lines
            hex_match = re.match(r'\s+0x[0-9a-f]+:\s+([0-9a-f\s]+)', line)
            if hex_match and current_packet:
                hex_data = hex_match.group(1).replace(' ', '')
                current_packet['data'].append(hex_data)
                current_packet['hex_data'] += hex_data
        
        # Add the last packet
        if current_packet and current_packet['data']:
            packets.append(current_packet)
            
        return packets
    
    def analyze_payload_patterns(self, packets):
        """Analyze payload patterns in TCP data"""
        print(f"\nAnalyzing {len(packets)} TCP packets...")
        
        ipg100_to_client = [p for p in packets if p['src_port'] == 65500]
        client_to_ipg100 = [p for p in packets if p['dst_port'] == 65500]
        
        print(f"IPG100 → Client: {len(ipg100_to_client)} packets")
        print(f"Client → IPG100: {len(client_to_ipg100)} packets")
        
        # Analyze IPG100 transmissions
        print("\n" + "="*60)
        print("IPG100 TRANSMISSIONS (first 10 packets)")
        print("="*60)
        
        for i, packet in enumerate(ipg100_to_client[:10]):
            print(f"\nPacket {i+1} - {packet['timestamp']} ({packet['length']} bytes)")
            
            # Try to decode as potential NMEA2000 frames
            hex_data = packet['hex_data']
            
            # Look for patterns that might be NMEA2000 message headers
            if len(hex_data) >= 16:  # At least 8 bytes
                print(f"  Hex: {hex_data[:64]}{'...' if len(hex_data) > 64 else ''}")
                
                # Look for potential frame delimiters or headers
                self.analyze_frame_structure(hex_data)
        
        # Analyze client requests
        print("\n" + "="*60)
        print("CLIENT REQUESTS")
        print("="*60)
        
        for i, packet in enumerate(client_to_ipg100):
            print(f"\nRequest {i+1} - {packet['timestamp']} ({packet['length']} bytes)")
            hex_data = packet['hex_data']
            print(f"  Hex: {hex_data}")
            
            # Try to decode as ASCII
            try:
                ascii_data = bytes.fromhex(hex_data).decode('ascii', errors='ignore')
                if ascii_data.strip():
                    print(f"  ASCII: '{ascii_data.strip()}'")
            except:
                pass
    
    def analyze_frame_structure(self, hex_data):
        """Analyze potential NMEA2000 frame structure"""
        try:
            # Convert hex string to bytes
            data_bytes = bytes.fromhex(hex_data)
            
            # Look for common NMEA2000 patterns
            if len(data_bytes) >= 8:
                # Check for potential frame headers (common in proprietary protocols)
                for i in range(0, len(data_bytes) - 7, 1):
                    # Look for what might be frame length + frame data
                    potential_length = data_bytes[i]
                    if 8 <= potential_length <= 128 and i + potential_length < len(data_bytes):
                        frame_data = data_bytes[i+1:i+1+potential_length]
                        print(f"    Potential frame at offset {i}: len={potential_length}, data={frame_data.hex()}")
                        
                        # Look for NMEA2000-like patterns (PGN, source, etc.)
                        if len(frame_data) >= 8:
                            # Bytes that might be PGN or CAN ID
                            id_candidate = int.from_bytes(frame_data[:4], 'big')
                            print(f"      ID candidate: 0x{id_candidate:08X}")
        
        except Exception as e:
            print(f"    Frame analysis error: {e}")
    
    def run_analysis(self):
        """Run complete analysis"""
        print("IPG100 TCP Protocol Analysis")
        print("="*60)
        print(f"Analyzing: {self.pcap_file}")
        print(f"Time: {datetime.now()}")
        print()
        
        # Extract TCP data
        tcpdump_lines = self.extract_tcp_data()
        if not tcpdump_lines:
            print("No TCP data extracted")
            return
        
        # Parse packets
        packets = self.parse_tcp_packets(tcpdump_lines)
        if not packets:
            print("No TCP packets parsed")
            return
        
        # Analyze patterns
        self.analyze_payload_patterns(packets)
        
        print(f"\nAnalysis complete. Found {len(packets)} TCP data packets.")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 analyze_ipg100_tcp.py <pcap_file>")
        sys.exit(1)
        
    analyzer = IPG100TCPAnalyzer(sys.argv[1])
    analyzer.run_analysis()
