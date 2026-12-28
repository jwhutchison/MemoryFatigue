cmake_minimum_required(VERSION 3.21)

project(
    MemoryFatigue
    VERSION 2.1.0
    LANGUAGES CXX)

option(FATIGUE_TESTS "Build the tests" ${PROJECT_IS_TOP_LEVEL})
option(FATIGUE_STATIC "Link the tools statically, so that they run on any distribution" OFF)
option(FATIGUE_SANITIZE "Build with address and undefined behavior sanitizers" OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release)
endif()

set(FATIGUE_PATH fatigue)
FILE(GLOB FATIGUE_SRC ${FATIGUE_PATH}/*.cpp)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(FATIGUE_SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

include_directories(
    ${FATIGUE_PATH}
    include/
)

# Compile the sources once and share them with every target
add_library(
    fatigue_objects OBJECT
    ${FATIGUE_SRC}
)
set_target_properties(fatigue_objects PROPERTIES POSITION_INDEPENDENT_CODE ON)

add_library(
    memoryfatigue SHARED
    $<TARGET_OBJECTS:fatigue_objects>
)

add_executable(
    fatigue
    main.cpp
    $<TARGET_OBJECTS:fatigue_objects>
)

target_compile_definitions(fatigue PRIVATE FATIGUE_VERSION="${PROJECT_VERSION}")

add_executable(
    demo
    demo.cpp
    $<TARGET_OBJECTS:fatigue_objects>
)

# Game-specific patchers

add_executable(
    sekiropatcher
    patchers/sekiro/main.cpp
    $<TARGET_OBJECTS:fatigue_objects>
)

if(FATIGUE_STATIC)
    foreach(name fatigue sekiropatcher)
        target_link_options(${name} PRIVATE -static -s)
    endforeach()
endif()

if(FATIGUE_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
