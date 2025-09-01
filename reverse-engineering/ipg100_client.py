#!/usr/bin/env python3
"""
IPG100 Connection Attempt
Try to establish a data connection with the IPG100 device
"""
import socket
import struct
import time
import threading
from datetime import datetime

class IPG100Client:
    def __init__(self, ipg100_ip="192.168.50.208"):
        self.ipg100_ip = ipg100_ip
        self.discovery_port = 65499
        self.running = False
        
    def send_discovery_response(self):
        """Send response to IPG100 discovery broadcast"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            
            # Send a response to the discovery packet
            response_data = b"IPG, return ping ACK\x00\x00"
            
            print(f"Sending discovery response to {self.ipg100_ip}:{self.discovery_port}")
            sock.sendto(response_data, (self.ipg100_ip, self.discovery_port))
            
            sock.close()
            return True
            
        except Exception as e:
            print(f"Failed to send discovery response: {e}")
            return False
    
    def try_connect_port(self, port):
        """Try to connect to a specific port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2.0)
            
            # Try various connection messages
            messages = [
                b"CONNECT",
                b"HELLO",
                b"START",
                b"BEGIN",
                b"IPG_CONNECT",
                b"CLIENT_CONNECT",
                b"\x01\x00\x00\x00",  # Simple binary
                b"N2K_REQUEST",
                b"DATA_REQUEST",
            ]
            
            for msg in messages:
                print(f"  Trying message '{msg.decode('ascii', errors='ignore')}' on port {port}")
                sock.sendto(msg, (self.ipg100_ip, port))
                
                try:
                    data, addr = sock.recvfrom(1024)
                    print(f"  *** RESPONSE from {addr}: {data}")
                    return port, data
                except socket.timeout:
                    continue
                    
            sock.close()
            
        except Exception as e:
            print(f"  Error on port {port}: {e}")
            
        return None, None
    
    def scan_ports(self):
        """Scan common ports for IPG100 services"""
        print(f"Scanning ports on {self.ipg100_ip}...")
        
        # Common marine/NMEA ports
        ports_to_try = [
            65499,  # Discovery port
            65500, 65501, 65502, 65503,  # Nearby ports
            4001, 4002, 4003,  # Common marine ports
            10110, 10111, 10112,  # NMEA TCP ports
            2000, 2001, 2002,  # Common UDP ports
            8080, 8081, 8082,  # HTTP-like ports
            23,     # Telnet
            513,    # rlogin
            1024, 1025, 1026,  # Unprivileged ports
        ]
        
        responses = []
        
        for port in ports_to_try:
            result_port, data = self.try_connect_port(port)
            if result_port:
                responses.append((result_port, data))
                
        return responses
    
    def listen_for_responses(self, duration=30):
        """Listen for any responses on multiple ports"""
        print(f"Listening for responses for {duration} seconds...")
        
        listeners = []
        
        # Set up listeners on multiple ports
        ports = [65500, 65501, 65502, 4001, 4002, 10110, 10111]
        
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(('', port))
                sock.settimeout(1.0)
                listeners.append((port, sock))
                print(f"  Listening on port {port}")
            except Exception as e:
                print(f"  Failed to bind port {port}: {e}")
        
        start_time = time.time()
        
        while time.time() - start_time < duration:
            for port, sock in listeners:
                try:
                    data, addr = sock.recvfrom(1024)
                    timestamp = time.time()
                    print(f"\n*** RECEIVED on port {port} from {addr} at {timestamp:.6f}")
                    print(f"    ASCII: {data.decode('ascii', errors='ignore')}")
                    print(f"    HEX:   {' '.join(f'{b:02x}' for b in data)}")
                    
                except socket.timeout:
                    continue
                except Exception as e:
                    print(f"    Error on port {port}: {e}")
        
        # Close all listeners
        for port, sock in listeners:
            sock.close()
    
    def attempt_connection(self):
        """Main connection attempt sequence"""
        print("="*60)
        print("IPG100 CONNECTION ATTEMPT")
        print("="*60)
        print(f"Target: {self.ipg100_ip}")
        print(f"Time: {datetime.now()}")
        print()
        
        # Step 1: Send discovery response
        print("Step 1: Sending discovery response...")
        self.send_discovery_response()
        time.sleep(2)
        
        # Step 2: Scan ports
        print("\nStep 2: Scanning ports...")
        responses = self.scan_ports()
        
        if responses:
            print(f"\nFound {len(responses)} responses:")
            for port, data in responses:
                print(f"  Port {port}: {data}")
        else:
            print("\nNo responses found during port scan")
        
        # Step 3: Listen for incoming connections
        print("\nStep 3: Listening for incoming data...")
        self.listen_for_responses(30)
        
        print("\nConnection attempt completed.")

if __name__ == "__main__":
    client = IPG100Client()
    client.attempt_connection()
