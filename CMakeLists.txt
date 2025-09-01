# NMEA2000_IPG100 Component
cmake_minimum_required(VERSION 3.10)

# Add the NMEA2000_IPG100 library
add_library(NMEA2000_IPG100 STATIC
    NMEA2000_IPG100.h
    NMEA2000_IPG100.cpp
)

# Set include directories
target_include_directories(NMEA2000_IPG100 PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../external/NMEA2000/src
)

# No Qt dependencies - pure C++ with standard libraries
# Required system libraries for socket operations
if(UNIX)
    # No additional libraries needed - using standard POSIX sockets
endif()

# Set compiler features
target_compile_features(NMEA2000_IPG100 PRIVATE cxx_std_11)

# Optional: Set properties
set_target_properties(NMEA2000_IPG100 PROPERTIES
    CXX_STANDARD 11
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
)

# Installation (optional)
install(TARGETS NMEA2000_IPG100
    ARCHIVE DESTINATION lib
    LIBRARY DESTINATION lib
    RUNTIME DESTINATION bin
)

install(FILES NMEA2000_IPG100.h
    DESTINATION include/NMEA2000_IPG100
)
