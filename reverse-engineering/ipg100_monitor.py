#!/usr/bin/env python3
"""
Enhanced IPG100 UDP Traffic Monitor
Captures and logs all UDP traffic from IPG100 device with timestamps
"""
import socket
import struct
import time
import threading
from datetime import datetime

class IPG100Monitor:
    def __init__(self, ipg100_ip="192.168.50.208"):
        self.ipg100_ip = ipg100_ip
        self.running = False
        self.log_file = f"ipg100_udp_traffic_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        
    def log_packet(self, timestamp, src_ip, src_port, dst_ip, dst_port, data):
        """Log packet information with timestamp"""
        log_entry = f"{timestamp:.6f} {src_ip}:{src_port} -> {dst_ip}:{dst_port} [{len(data)} bytes]\n"
        
        # Try to decode as ASCII first
        try:
            ascii_data = data.decode('ascii', errors='ignore').strip()
            if ascii_data:
                log_entry += f"  ASCII: {ascii_data}\n"
        except:
            pass
        
        # Show hex dump for binary data
        hex_data = ' '.join(f'{b:02x}' for b in data[:64])  # First 64 bytes
        if len(data) > 64:
            hex_data += "..."
        log_entry += f"  HEX:   {hex_data}\n"
        log_entry += "\n"
        
        print(log_entry, end='')
        
        with open(self.log_file, 'a') as f:
            f.write(log_entry)
    
    def listen_broadcast(self):
        """Listen for broadcast packets on port 65499"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(('', 65499))
            sock.settimeout(1.0)
            
            print(f"Listening for broadcast packets on port 65499...")
            
            while self.running:
                try:
                    data, addr = sock.recvfrom(1024)
                    timestamp = time.time()
                    self.log_packet(timestamp, addr[0], addr[1], "broadcast", 65499, data)
                except socket.timeout:
                    continue
                except Exception as e:
                    print(f"Broadcast listener error: {e}")
                    
        except Exception as e:
            print(f"Failed to bind broadcast socket: {e}")
    
    def listen_directed(self, port):
        """Listen for directed packets on a specific port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(('', port))
            sock.settimeout(1.0)
            
            print(f"Listening for directed packets on port {port}...")
            
            while self.running:
                try:
                    data, addr = sock.recvfrom(1024)
                    timestamp = time.time()
                    self.log_packet(timestamp, addr[0], addr[1], "local", port, data)
                except socket.timeout:
                    continue
                except Exception as e:
                    print(f"Directed listener error on port {port}: {e}")
                    
        except Exception as e:
            print(f"Failed to bind directed socket on port {port}: {e}")
    
    def start_monitoring(self):
        """Start all monitoring threads"""
        self.running = True
        
        print(f"Starting IPG100 UDP Monitor")
        print(f"Target IP: {self.ipg100_ip}")
        print(f"Log file: {self.log_file}")
        print(f"Timestamp: {datetime.now()}")
        print("-" * 50)
        
        # Create log file header
        with open(self.log_file, 'w') as f:
            f.write(f"IPG100 UDP Traffic Monitor\n")
            f.write(f"Started: {datetime.now()}\n")
            f.write(f"Target: {self.ipg100_ip}\n")
            f.write("-" * 50 + "\n\n")
        
        # Start listeners
        threads = []
        
        # Broadcast listener
        broadcast_thread = threading.Thread(target=self.listen_broadcast)
        broadcast_thread.daemon = True
        broadcast_thread.start()
        threads.append(broadcast_thread)
        
        # Try some common ports for directed traffic
        for port in [65500, 65501, 65502, 4001, 4002, 10110, 10111]:
            try:
                thread = threading.Thread(target=self.listen_directed, args=(port,))
                thread.daemon = True
                thread.start()
                threads.append(thread)
            except:
                pass
        
        return threads
    
    def stop_monitoring(self):
        """Stop monitoring"""
        self.running = False
        print("\nStopping monitor...")

if __name__ == "__main__":
    monitor = IPG100Monitor()
    
    try:
        threads = monitor.start_monitoring()
        
        print("Monitor running. Press Ctrl+C to stop...")
        while True:
            time.sleep(1)
            
    except KeyboardInterrupt:
        monitor.stop_monitoring()
        print("Monitor stopped.")
