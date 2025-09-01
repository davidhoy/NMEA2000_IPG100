# Makefile for IPG100 prototype testing
# Based on reverse engineering of IPG100 protocol

CXX = g++
CXXFLAGS = -std=c++11 -Wall -Wextra -O2 -g
INCLUDES = -I../external/NMEA2000/src -I.
LIBS = -lpthread

# Simple standalone test (no NMEA2000 lib dependency)
ipg100_test: ipg100_test.cpp
	$(CXX) $(CXXFLAGS) -o ipg100_test ipg100_test.cpp $(LIBS)

# Target for the prototype test (requires NMEA2000 lib)
ipg100_prototype: ipg100_prototype.cpp
	$(CXX) $(CXXFLAGS) $(INCLUDES) -o ipg100_prototype ipg100_prototype.cpp $(LIBS)

# Enhanced analyzer for TCP data
analyze_tcp: analyze_tcp.cpp
	$(CXX) $(CXXFLAGS) -o analyze_tcp analyze_tcp.cpp

# Clean targets
clean:
	rm -f ipg100_test ipg100_prototype analyze_tcp

# Test with real IPG100 (if available)
test: ipg100_test
	@echo "Starting IPG100 protocol test..."
	@echo "This will attempt to discover and connect to an IPG100 device"
	@echo "Make sure an IPG100 is available on the network"
	./ipg100_test

# Analyze captured TCP data
analyze: analyze_tcp
	@echo "Analyzing captured TCP data..."
	@if [ -f ../../ipg100_capture.pcap ]; then \
		sudo tcpdump -r ../../ipg100_capture.pcap -n -X port 65500 > tcp_data.txt 2>/dev/null || true; \
		if [ -f tcp_data.txt ]; then \
			./analyze_tcp tcp_data.txt; \
		else \
			echo "Failed to extract TCP data from pcap"; \
		fi \
	else \
		echo "No pcap file found. Run captures first."; \
	fi

.PHONY: clean test analyze
