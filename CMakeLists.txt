cmake_minimum_required(VERSION 3.20)
project(WinBox LANGUAGES CXX ASM_MASM)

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
add_compile_options($<$<COMPILE_LANGUAGE:CXX>:/W4> $<$<COMPILE_LANGUAGE:CXX>:/permissive-> $<$<COMPILE_LANGUAGE:CXX>:/utf-8>)

# ---- in-process sensor
add_library(winbox_hook SHARED
    hook/dllmain.cpp
    hook/engine.cpp
    hook/detours.cpp
    hook/ipc.cpp
    hook/runtime.cpp
    hook/isolation.cpp
    hook/dirmerge.cpp
    hook/dns.cpp
    hook/monitor.cpp
    hook/monitor_thunk.asm
    hook/generic.cpp
    hook/generic_thunk.asm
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

# ---- fake internet (runs inside the sample's AppContainer) + its stand-in payload
add_executable(winbox_fakenet fakenet/main.cpp)
target_link_libraries(winbox_fakenet PRIVATE ws2_32)
add_executable(winbox_fakepayload fakenet/payload.cpp)
add_dependencies(winbox winbox_fakenet winbox_fakepayload)

# ---- test sample
add_executable(behavior_sample tests/behavior_sample.cpp)
target_link_libraries(behavior_sample PRIVATE ws2_32)
