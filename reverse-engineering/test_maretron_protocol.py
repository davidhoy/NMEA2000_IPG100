#!/usr/bin/env python3
"""
Simple test to validate IPG100 discovery and communication
"""
import socket
import time
import struct

def discover_ipg100_devices(timeout_seconds=10):
    """Discover IPG100 devices on the network"""
    print(f"Discovering IPG100 devices for {timeout_seconds} seconds...")
    
    # Create UDP socket for listening
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('', 65499))
    sock.settimeout(1.0)  # 1 second timeout for non-blocking
    
    discovered_devices = {}
    start_time = time.time()
    
    try:
        while time.time() - start_time < timeout_seconds:
            try:
                data, addr = sock.recvfrom(1024)
                
                # Check if this is an IPG discovery packet
                if b"IPG, return ping ACK" in data:
                    ip_address = addr[0]
                    
                    if ip_address not in discovered_devices:
                        print(f"Found IPG device at {ip_address}")
                        print(f"  Full packet: {data}")
                        print(f"  Hex: {' '.join(f'{b:02x}' for b in data)}")
                        
                        # Try to decode additional information
                        if len(data) > 22:  # More than just the text
                            extra_data = data[21:]  # After "IPG, return ping ACK\x00"
                            print(f"  Extra data: {' '.join(f'{b:02x}' for b in extra_data)}")
                        
                        discovered_devices[ip_address] = {
                            'address': addr,
                            'data': data,
                            'first_seen': time.time()
                        }
                        print(f"  Source port: {addr[1]}")
                        print("-" * 50)
                
            except socket.timeout:
                continue
                
    except KeyboardInterrupt:
        print("Discovery interrupted")
        
    finally:
        sock.close()
    
    return discovered_devices

def test_ipg100_communication(ip_address, port=65499):
    """Test communication with a specific IPG100"""
    print(f"Testing communication with IPG100 at {ip_address}:{port}")
    
    # Try sending different types of packets to see what the IPG100 responds to
    test_packets = [
        b"ping",
        b"hello",
        b"N2K_REQUEST",
        b"GET_DATA",
        struct.pack('!I', 0x12345678),  # 4-byte integer
    ]
    
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    
    for i, packet in enumerate(test_packets):
        try:
            print(f"Test {i+1}: Sending {packet}")
            sock.sendto(packet, (ip_address, port))
            
            # Wait for response
            try:
                response, addr = sock.recvfrom(1024)
                print(f"  Response: {response}")
                print(f"  From: {addr}")
            except socket.timeout:
                print("  No response")
                
        except Exception as e:
            print(f"  Error: {e}")
            
        time.sleep(0.5)
    
    sock.close()

if __name__ == "__main__":
    print("=== Maretron IPG100 Discovery and Communication Test ===\n")
    
    # Discover devices
    devices = discover_ipg100_devices(15)
    
    if devices:
        print(f"\nDiscovered {len(devices)} IPG device(s):")
        for ip, info in devices.items():
            print(f"  {ip} (port {info['address'][1]})")
        
        # Test communication with the first device
        first_ip = list(devices.keys())[0]
        print(f"\nTesting communication with {first_ip}...")
        test_ipg100_communication(first_ip)
        
    else:
        print("No IPG devices found")
        
    print("\nTest complete!")
