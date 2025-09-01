# Makefile for NMEA2000_IPG100 Component
# Core component implementation

CXX = g++
CXXFLAGS = -std=c++11 -Wall -Wextra -O2 -g
INCLUDES = -I../external/NMEA2000/src -I.

# Core component object
NMEA2000_IPG100.o: NMEA2000_IPG100.cpp NMEA2000_IPG100.h
	$(CXX) $(CXXFLAGS) $(INCLUDES) -c NMEA2000_IPG100.cpp

# Static library
libNMEA2000_IPG100.a: NMEA2000_IPG100.o
	ar rcs libNMEA2000_IPG100.a NMEA2000_IPG100.o

# Integration test
test_integration: test_integration.cpp
	$(CXX) $(CXXFLAGS) -o test_integration test_integration.cpp

# Clean
clean:
	rm -f *.o libNMEA2000_IPG100.a test_integration

# Development tools (in reverse-engineering directory)
dev-tools:
	cd reverse-engineering && $(MAKE)

dev-clean:
	cd reverse-engineering && $(MAKE) clean

# Test targets
test: test_integration
	@echo "Running integration test..."
	./test_integration

.PHONY: clean dev-tools dev-clean test
