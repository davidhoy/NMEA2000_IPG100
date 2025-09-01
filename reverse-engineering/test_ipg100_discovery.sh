#!/bin/bash

echo "=== IPG100 Network Discovery Test ==="
echo ""

# Common IPG100 IP addresses to check
IPG_IPS=("192.168.1.100" "192.168.1.200" "192.168.0.100" "192.168.0.200" "10.0.0.100")

echo "Scanning for IPG100 devices..."
for ip in "${IPG_IPS[@]}"; do
    echo -n "Testing $ip:2597... "
    
    # Test TCP connectivity to Actisense port
    if timeout 3 bash -c "</dev/tcp/$ip/2597" 2>/dev/null; then
        echo "✅ FOUND IPG100!"
        
        # Try to get some basic info
        echo "  - Testing web interface at http://$ip"
        if curl -s --connect-timeout 3 "http://$ip" >/dev/null 2>&1; then
            echo "  - ✅ Web interface accessible"
        else
            echo "  - ❌ Web interface not accessible"
        fi
        
        echo "  - Testing Actisense NGT-1 port"
        echo "    (This IPG100 will appear in your app's interface dropdown)"
        
    else
        echo "❌ No response"
    fi
done

echo ""
echo "=== Network Interface Scan ==="
echo "Your current network interfaces:"
ip route | grep -E "^(default|[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)" | while read line; do
    echo "  $line"
done

echo ""
echo "=== Test Complete ==="
echo "If an IPG100 was found, restart your app to see it in the interface dropdown."
