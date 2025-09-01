#!/usr/bin/env python3
"""
CAN and UDP Traffic Correlator
Analyzes synchronized CAN bus and IPG100 UDP traffic to identify patterns
"""
import re
import sys
from datetime import datetime

class TrafficCorrelator:
    def __init__(self, can_log_file, udp_log_file):
        self.can_log_file = can_log_file
        self.udp_log_file = udp_log_file
        self.can_frames = []
        self.udp_packets = []
        
    def parse_can_log(self):
        """Parse CAN traffic log file"""
        print(f"Parsing CAN log: {self.can_log_file}")
        
        with open(self.can_log_file, 'r') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('nohup'):
                    continue
                    
                # Parse format: (timestamp) interface id#data
                match = re.match(r'\(([0-9.]+)\)\s+(\w+)\s+([0-9A-F]+)#([0-9A-F]*)', line)
                if match:
                    timestamp = float(match.group(1))
                    interface = match.group(2)
                    can_id = match.group(3)
                    data = match.group(4)
                    
                    self.can_frames.append({
                        'timestamp': timestamp,
                        'interface': interface,
                        'id': can_id,
                        'data': data,
                        'raw_line': line
                    })
        
        print(f"Parsed {len(self.can_frames)} CAN frames")
        
    def parse_udp_log(self):
        """Parse UDP traffic log file"""
        print(f"Parsing UDP log: {self.udp_log_file}")
        
        with open(self.udp_log_file, 'r') as f:
            content = f.read()
            
        # Split by packet entries
        packets = re.split(r'\n(?=\d+\.\d+)', content)
        
        for packet in packets:
            if not packet.strip():
                continue
                
            lines = packet.strip().split('\n')
            if len(lines) < 3:
                continue
                
            # Parse timestamp and addresses
            header_match = re.match(r'([0-9.]+)\s+([0-9.]+\.[0-9.]+\.[0-9.]+\.[0-9.]+):(\d+)\s+->\s+([^:]+):(\d+)\s+\[(\d+)\s+bytes\]', lines[0])
            if not header_match:
                continue
                
            timestamp = float(header_match.group(1))
            src_ip = header_match.group(2)
            src_port = int(header_match.group(3))
            dst = header_match.group(4)
            dst_port = int(header_match.group(5))
            size = int(header_match.group(6))
            
            ascii_data = ""
            hex_data = ""
            
            for line in lines[1:]:
                if line.strip().startswith('ASCII:'):
                    ascii_data = line.split('ASCII:', 1)[1].strip()
                elif line.strip().startswith('HEX:'):
                    hex_data = line.split('HEX:', 1)[1].strip()
            
            self.udp_packets.append({
                'timestamp': timestamp,
                'src_ip': src_ip,
                'src_port': src_port,
                'dst': dst,
                'dst_port': dst_port,
                'size': size,
                'ascii': ascii_data,
                'hex': hex_data,
                'raw_packet': packet
            })
        
        print(f"Parsed {len(self.udp_packets)} UDP packets")
        
    def find_correlations(self, time_window=1.0):
        """Find CAN frames and UDP packets within time windows"""
        print(f"\nLooking for correlations within {time_window}s windows...")
        
        correlations = []
        
        for udp_packet in self.udp_packets:
            # Skip discovery packets for now
            if "IPG, return ping ACK" in udp_packet['ascii']:
                continue
                
            udp_time = udp_packet['timestamp']
            
            # Find CAN frames within time window
            nearby_can_frames = []
            for can_frame in self.can_frames:
                time_diff = abs(can_frame['timestamp'] - udp_time)
                if time_diff <= time_window:
                    nearby_can_frames.append((can_frame, time_diff))
            
            if nearby_can_frames:
                # Sort by time difference
                nearby_can_frames.sort(key=lambda x: x[1])
                
                correlations.append({
                    'udp_packet': udp_packet,
                    'can_frames': nearby_can_frames,
                    'time_window': time_window
                })
        
        print(f"Found {len(correlations)} potential correlations")
        return correlations
        
    def analyze_patterns(self):
        """Analyze patterns in the traffic"""
        print("\n" + "="*60)
        print("TRAFFIC ANALYSIS")
        print("="*60)
        
        # UDP packet analysis
        print(f"\nUDP Packets ({len(self.udp_packets)} total):")
        
        discovery_packets = [p for p in self.udp_packets if "IPG, return ping ACK" in p['ascii']]
        data_packets = [p for p in self.udp_packets if "IPG, return ping ACK" not in p['ascii']]
        
        print(f"  Discovery packets: {len(discovery_packets)}")
        print(f"  Data packets: {len(data_packets)}")
        
        if discovery_packets:
            print(f"  Discovery interval: ~{discovery_packets[1]['timestamp'] - discovery_packets[0]['timestamp']:.1f}s")
            
        # CAN frame analysis
        print(f"\nCAN Frames ({len(self.can_frames)} total):")
        
        # Group by PGN (first 3 bytes of ID for 29-bit)
        pgn_counts = {}
        for frame in self.can_frames:
            if len(frame['id']) == 8:  # 29-bit ID
                pgn = frame['id'][:6]  # First 3 bytes (6 hex chars)
                pgn_counts[pgn] = pgn_counts.get(pgn, 0) + 1
        
        print("  Top PGNs:")
        for pgn, count in sorted(pgn_counts.items(), key=lambda x: x[1], reverse=True)[:10]:
            print(f"    {pgn}: {count} frames")
            
        # Look for correlations
        correlations = self.find_correlations()
        
        if correlations:
            print(f"\nPOTENTIAL CORRELATIONS:")
            for i, corr in enumerate(correlations[:5]):  # Show first 5
                udp = corr['udp_packet']
                print(f"\n{i+1}. UDP packet at {udp['timestamp']:.6f}")
                print(f"   From: {udp['src_ip']}:{udp['src_port']}")
                print(f"   Data: {udp['ascii'][:50]}...")
                print(f"   Hex:  {udp['hex'][:50]}...")
                
                print(f"   Nearby CAN frames ({len(corr['can_frames'])}):")
                for can_frame, time_diff in corr['can_frames'][:3]:  # Show first 3
                    print(f"     {can_frame['id']}#{can_frame['data']} (+{time_diff:.3f}s)")
        
    def generate_report(self):
        """Generate a detailed report"""
        self.parse_can_log()
        self.parse_udp_log()
        self.analyze_patterns()

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python3 correlate_traffic.py <can_log> <udp_log>")
        sys.exit(1)
        
    can_log = sys.argv[1]
    udp_log = sys.argv[2]
    
    correlator = TrafficCorrelator(can_log, udp_log)
    correlator.generate_report()
