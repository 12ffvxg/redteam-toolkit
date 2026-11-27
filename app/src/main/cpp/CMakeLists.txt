cmake_minimum_required(VERSION 3.22.1)
project(redteam-app-native LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(redteam-native SHARED native-lib.cpp)

target_link_libraries(redteam-native
    android
    log
)

find_library(scanner_lib scanner)
find_library(mitm_lib mitm)

if(scanner_lib)
    target_link_libraries(redteam-native ${scanner_lib})
endif()

if(mitm_lib)
    target_link_libraries(redteam-native ${mitm_lib})
endif()