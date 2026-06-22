cmake_minimum_required(VERSION 3.19)
project(Sensor LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Qt6 6.5 REQUIRED COMPONENTS Core)

qt_standard_project_setup()

qt_add_executable(Sensor
    src/common/common.cpp
    src/hopping/hopping.cpp
    src/capture/capture.cpp
    src/attack/attack.cpp
    src/db/db.cpp
    src/db/sync/sync.cpp

    include/common/common.h
    include/hopping/hopping.h
    include/capture/capture.h
    include/attack/attack.h
    include/db/db.h
    include/db/sync/sync.h

    sensor.cpp
)

target_include_directories(Sensor PRIVATE include)

target_link_libraries(Sensor
    PRIVATE
        Qt6::Core
)

install(TARGETS Sensor
    BUNDLE  DESTINATION .
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
