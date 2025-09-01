#!/usr/bin/env python3
import socket
import time

# Create UDP socket
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(('', 65499))  # Listen on port 65499

print("Listening for IPG100 discovery packets...")

try:
    while True:
        data, addr = sock.recvfrom(1024)
        print(f"Received from {addr}: {data}")
        
        # Decode the data
        try:
            text = data.decode('ascii', errors='ignore')
            print(f"ASCII: {text}")
        except:
            pass
            
        # Show hex
        hex_data = ' '.join(f'{b:02x}' for b in data)
        print(f"Hex: {hex_data}")
        
        # If this is the IPG discovery packet, try to respond
        if b"IPG, return ping ACK" in data:
            print("Detected IPG100 discovery packet!")
            # Try sending a response
            response = b"ping ACK received"
            sock.sendto(response, addr)
            print(f"Sent response to {addr}")
        
        print("-" * 50)
        
except KeyboardInterrupt:
    print("Stopping...")
finally:
    sock.close()
