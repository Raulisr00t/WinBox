cmake_minimum_required(VERSION 3.20)
project(WinBox LANGUAGES CXX)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "WinBox currently builds for x64 only")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
# Static CRT: the sensor is injected into arbitrary processes and must not depend on a
# VC++ runtime being present next to them.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

add_compile_definitions(UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
add_compile_options(/W4 /permissive- /utf-8)

# ---- in-process sensor
add_library(winbox_hook SHARED
    hook/dllmain.cpp
    hook/engine.cpp
    hook/detours.cpp
    hook/ipc.cpp
    hook/runtime.cpp
    hook/isolation.cpp
)
target_link_libraries(winbox_hook PRIVATE ntdll)
target_link_options(winbox_hook PRIVATE /INCREMENTAL:NO)

# ---- controller
add_executable(winbox
    controller/main.cpp
    controller/session.cpp
)
target_link_libraries(winbox PRIVATE userenv advapi32)
add_dependencies(winbox winbox_hook)

# ---- test sample
add_executable(behavior_sample tests/behavior_sample.cpp)
target_link_libraries(behavior_sample PRIVATE ws2_32)
