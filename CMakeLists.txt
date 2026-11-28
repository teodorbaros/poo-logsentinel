cmake_minimum_required(VERSION 3.28)

# NOTE: update EXECUTABLE_NAME in .github/workflows/cmake.yml when changing executable name in this file
# for now, the project name is used as the executable name
set(MAIN_PROJECT_NAME "oop")
set(MAIN_EXECUTABLE_NAME "${MAIN_PROJECT_NAME}_main")
set(MAIN_LIBRARY_NAME "${MAIN_PROJECT_NAME}")
set(TESTS_EXECUTABLE_NAME "${MAIN_PROJECT_NAME}_test")

# needs to be before `project()` to take effect
option(CMAKE_EXPORT_COMPILE_COMMANDS "Export compilation database" ON)

project(${MAIN_PROJECT_NAME})
# set(CMAKE_PROJECT_VERSION_MAJOR 0)
# set(CMAKE_PROJECT_VERSION_MINOR 0)
# set(CMAKE_PROJECT_VERSION_PATCH 1)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

include(cmake/Options.cmake)
include(cmake/CompilerFlags.cmake)
include(cmake/CopyHelper.cmake)

include(CTest)
include(cmake/RegisterTests.cmake)

###############################################################################

# External dependencies with FetchContent

include(FetchContent)

set(FETCHCONTENT_QUIET OFF CACHE INTERNAL "Override verbose output" FORCE)
set(FETCHCONTENT_UPDATES_DISCONNECTED ON CACHE INTERNAL "Override update strategy" FORCE)

# NOTE: Also update env vars used for caching in
#     - .github/actions/configure-cmake/action.yml
#     - .github/workflows/cmake.yml
set(FTXUI_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(FTXUI_BUILD_DOCS OFF CACHE BOOL "" FORCE)
set(FTXUI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(FTXUI_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
    ftxui
    SYSTEM
    GIT_REPOSITORY https://github.com/ArthurSonzogni/FTXUI.git
    GIT_TAG        v6.1.9
    GIT_SHALLOW    1
    GIT_PROGRESS   ON
)
FetchContent_Declare(
    CLI11
    SYSTEM
    GIT_REPOSITORY https://github.com/CLIUtils/CLI11.git
    GIT_TAG        v2.7.2
    GIT_SHALLOW    1
    GIT_PROGRESS   ON
)
FetchContent_Declare(
    json
    SYSTEM
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG        v3.12.0
    GIT_SHALLOW    1
    GIT_PROGRESS   ON
)

FetchContent_MakeAvailable(ftxui CLI11 json)

###############################################################################

# External dependencies with find_package

# find_package(Threads REQUIRED)

###############################################################################

# Configure sources

# always STATIC (simpler); TBD if we ever want dynamic for this; BUILD_SHARED_LIBS is for ext deps
add_library(${MAIN_LIBRARY_NAME} STATIC)

# NOTE: update EXECUTABLE_NAME in .github/workflows/cmake.yml when changing name here
add_executable(${MAIN_EXECUTABLE_NAME}
    app/main.cpp
    app/Exceptions.cpp
    app/Timestamp.cpp
    app/Ipv4Address.cpp
    app/IpRange.cpp
    app/IpList.cpp
    app/FirewallBlockAdvisor.cpp
    app/SubnetEscalator.cpp
    app/LogEntry.cpp
    app/FirewallEntry.cpp
    app/DnsEntry.cpp
    app/Alert.cpp
    app/DetectionPolicy.cpp
    app/IpTracker.cpp
    app/PortScanTracker.cpp
    app/LogSource.cpp
    app/EntryOps.cpp
    app/SshLogSource.cpp
    app/FirewallLogSource.cpp
    app/DnsLogSource.cpp
    app/FtpEntry.cpp
    app/FtpLogSource.cpp
    app/HttpsEntry.cpp
    app/HttpsLogSource.cpp
    app/VpnEntry.cpp
    app/VpnLogSource.cpp
    app/Analyzer.cpp
    app/Statistics.cpp
    app/ConsoleBox.cpp
    app/CommandInfo.cpp
    app/HelpTopic.cpp
    app/LocalLogCollector.cpp
    app/SiemConsoleApp.cpp
    app/TuiApp.cpp
)
target_sources(${MAIN_LIBRARY_NAME}
    PRIVATE
        src/Example.cpp
        src/internal/Detail.cpp
)

# NOTE: Add all defined targets (e.g. executables, libraries, etc. )
# NOTE: RUN_SANITIZERS is optional, if it's not present it will default to true
set_compiler_flags(RUN_SANITIZERS ${USE_ASAN} TARGET_NAMES ${MAIN_EXECUTABLE_NAME} ${MAIN_LIBRARY_NAME})

###############################################################################

# Configure includes

# app/ needs no include dir of its own: it inherits include/ by linking the library
target_include_directories(${MAIN_LIBRARY_NAME} PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_include_directories(${MAIN_LIBRARY_NAME} PRIVATE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>
)

# use SYSTEM so cppcheck and clang-tidy do not report warnings from these directories
# vendored external deps should be private by default
# a public dep is an interface commitment, shared by app/ and tests/
target_include_directories(${MAIN_LIBRARY_NAME} SYSTEM PUBLIC
    ${EXT_PUBLIC_DIR}
)
target_include_directories(${MAIN_LIBRARY_NAME} SYSTEM PRIVATE
    ${EXT_PRIVATE_DIR}
)

# target_include_directories(${MAIN_EXECUTABLE_NAME} SYSTEM PRIVATE ${<SomeLib>_SOURCE_DIR}/include)

###############################################################################

# Link libraries

target_link_libraries(${MAIN_EXECUTABLE_NAME} PRIVATE
    ${MAIN_LIBRARY_NAME}
    ftxui::screen
    ftxui::dom
    ftxui::component
    CLI11::CLI11
    nlohmann_json::nlohmann_json
)

# FTXUI is compiled (CLI11 and json are header-only): with ASan it needs the same sanitizer flags as our code,
# MSVC refuses to link instrumented and uninstrumented objects together (LNK2038 annotate_*)
if(USE_ASAN)
    foreach(FTXUI_TARGET IN ITEMS screen dom component)
        set_custom_stdlib_and_sanitizers(${FTXUI_TARGET} true)
    endforeach()
endif()

# target_link_directories(${MAIN_EXECUTABLE_NAME} PRIVATE ${<SomeLib>_BINARY_DIR}/lib)
# target_link_libraries(${MAIN_EXECUTABLE_NAME} <SomeLib>)

###############################################################################

# copy binaries to "bin" folder; these are uploaded as artifacts on each release
# DESTINATION_DIR is set as "bin" in cmake/Options.cmake
install(TARGETS ${MAIN_EXECUTABLE_NAME} DESTINATION ${DESTINATION_DIR})
install(TARGETS ${MAIN_LIBRARY_NAME} ARCHIVE DESTINATION lib)

# with BUILD_SHARED_LIBS=ON, FTXUI is a .dll/.dylib/.so: ship it next to the executable and look for it there
if(BUILD_SHARED_LIBS)
    install(TARGETS screen dom component
        RUNTIME DESTINATION ${DESTINATION_DIR}
        LIBRARY DESTINATION ${DESTINATION_DIR}
        ARCHIVE DESTINATION lib
    )
    if(APPLE)
        set_target_properties(${MAIN_EXECUTABLE_NAME} PROPERTIES INSTALL_RPATH "@executable_path")
    elseif(UNIX)
        set_target_properties(${MAIN_EXECUTABLE_NAME} PROPERTIES INSTALL_RPATH "$ORIGIN")
    endif()
endif()
install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/include/
    DESTINATION include
    FILES_MATCHING
        PATTERN "*.h"
        PATTERN "*.hpp"
)
if(APPLE)
    install(FILES ${CMAKE_SOURCE_DIR}/launcher.command DESTINATION ${DESTINATION_DIR})
endif()

copy_files(FILES tastatura.txt DIRECTORY assets COPY_TO_DESTINATION TARGET_NAME ${MAIN_EXECUTABLE_NAME})
# copy_files(FILES tastatura.txt config.json DIRECTORY images sounds COPY_TO_DESTINATION TARGET_NAME ${MAIN_EXECUTABLE_NAME})
# copy_files(DIRECTORY images sounds COPY_TO_DESTINATION TARGET_NAME ${MAIN_EXECUTABLE_NAME})

###############################################################################

# Tests; BUILD_TESTING is declared in cmake/Options.cmake, include(CTest) enables it. No framework on main

if(BUILD_TESTING)
    add_subdirectory(tests)
endif()
