cmake_minimum_required(VERSION 3.16)
project(openwips_sensor LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)

find_package(glog QUIET)
if(NOT glog_FOUND)
    message(FATAL_ERROR
        "glog 미발견. 설치 후 재시도:\n"
        "  apt:    sudo apt install libgoogle-glog-dev\n"
        "  dnf:    sudo dnf install glog-devel\n"
        "  pacman: sudo pacman -S google-glog")
endif()

find_package(nlohmann_json 3 QUIET)
if(NOT nlohmann_json_FOUND)
    message(FATAL_ERROR
        "nlohmann_json 미발견. 설치 후 재시도:\n"
        "  apt:    sudo apt install nlohmann-json3-dev\n"
        "  dnf:    sudo dnf install nlohmann-json-devel\n"
        "  pacman: sudo pacman -S nlohmann-json")
endif()

find_package(CURL QUIET)
if(NOT CURL_FOUND)
    message(FATAL_ERROR
        "CURL 미발견. 설치 후 재시도:\n"
        "  apt:    sudo apt install libcurl4-openssl-dev\n"
        "  dnf:    sudo dnf install libcurl-devel\n"
        "  pacman: sudo pacman -S curl")
endif()

find_package(SQLite3 REQUIRED)   # CMake 3.14+ 기본 제공 → SQLite::SQLite3

find_library(PCAP_LIBRARY pcap REQUIRED)


add_executable(sensor
    src/sensor.cpp
    src/attack/attack.cpp
    src/common/allowList.cpp
    src/capture/capture.cpp
    src/common/common.cpp
    src/common/model.cpp
    src/param.cpp
    src/db/db.cpp
    src/db/sync/sync.cpp
    src/hopping/hopping.cpp
    src/param.cpp
)

target_include_directories(sensor PRIVATE
    ${CMAKE_SOURCE_DIR}/src
    ${SQLite3_INCLUDE_DIRS}
)

target_link_libraries(sensor PRIVATE
    glog::glog
    nlohmann_json::nlohmann_json
    Threads::Threads
    CURL::libcurl
    ${SQLite3_LIBRARIES}
    ${PCAP_LIBRARY}
)

include(GNUInstallDirs)
install(TARGETS sensor
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
