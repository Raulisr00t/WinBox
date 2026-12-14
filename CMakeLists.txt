cmake_minimum_required(VERSION 3.20)
project(WinBox VERSION 1.0.0 LANGUAGES CXX ASM_MASM RC)

# the build's commit (shown in version information and the release's SBOM; read at configure time)
execute_process(COMMAND git rev-parse --short=10 HEAD WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
                OUTPUT_VARIABLE WB_COMMIT OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
if(NOT WB_COMMIT)
    set(WB_COMMIT "unknown")
endif()
# Version information for WinBox's own tools. Not for the sensor, the fake internet or the stand-in
# payload: those sit where a sample can read them, and "WinBox" in them would be a tell.
function(wb_version target description)
    set(WB_NAME ${target})
    set(WB_DESCRIPTION "${description}")
    configure_file(${CMAKE_SOURCE_DIR}/cmake/version.rc.in ${CMAKE_BINARY_DIR}/version/${target}.rc @ONLY)
    target_sources(${target} PRIVATE ${CMAKE_BINARY_DIR}/version/${target}.rc)
endfunction()


set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
# Static CRT: the sensor is injected into arbitrary processes and must not depend on a
# VC++ runtime being present next to them.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

add_compile_definitions(UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
add_compile_options($<$<COMPILE_LANGUAGE:CXX>:/W4> $<$<COMPILE_LANGUAGE:CXX>:/permissive-> $<$<COMPILE_LANGUAGE:CXX>:/utf-8>)

# ---- in-process sensor (x64: winbox_hook.dll; the x86 configuration builds winbox_hook32.dll
# for 32-bit programs under WoW64 - see build.cmd)
set(WB_SENSOR_SOURCES
    hook/dllmain.cpp
    hook/engine.cpp
    hook/detours_common.cpp
    hook/detours_fs.cpp
    hook/detours_reg.cpp
    hook/detours_proc.cpp
    hook/detours_mem.cpp
    hook/detours_sys.cpp
    hook/detours_net.cpp
    hook/ipc.cpp
    hook/runtime.cpp
    hook/isolation.cpp
    hook/dirmerge.cpp
    hook/exports.cpp
    hook/extras.cpp
    hook/memory.cpp
    hook/timewarp.cpp
    hook/amsi.cpp
    hook/rpc.cpp
    hook/ui.cpp
    hook/dns.cpp
    hook/monitor.cpp
    hook/generic.cpp
    hook/hwprofile.cpp
    hook/cryptbuf.cpp
    hook/tlsaccept.cpp
    hook/evasion.cpp
    hook/wmi.cpp
    hook/wmibroker.cpp
    hook/selfprotect.cpp
    hook/user.cpp
    hook/identity.cpp
)
if(CMAKE_SIZEOF_VOID_P EQUAL 4)
    set(CMAKE_ASM_MASM_FLAGS "${CMAKE_ASM_MASM_FLAGS} /safeseh")
    add_library(winbox_hook32 SHARED ${WB_SENSOR_SOURCES}
        hook/x86/precall_thunk32.asm hook/x86/generic_thunk32.asm hook/x86/gate32.asm)
    target_link_libraries(winbox_hook32 PRIVATE ntdll)
    # frame pointers: RtlCaptureStackBackTrace walks EBP chains on x86 - without them the walk
    # stops inside the sensor and origin attribution never reaches the program's own frames
    target_compile_options(winbox_hook32 PRIVATE /Oy-)
    target_link_options(winbox_hook32 PRIVATE /INCREMENTAL:NO /SAFESEH)
    # 32-bit test programs (the tests folder is kept out of the public repository: optional)
    if(EXISTS "${CMAKE_SOURCE_DIR}/tests/behavior_sample.cpp")
        add_executable(behavior_sample32 tests/behavior_sample.cpp)
        target_link_libraries(behavior_sample32 PRIVATE ws2_32 bcrypt crypt32)
        add_executable(evasion_tests32 tests/evasion_tests.cpp)
        target_link_libraries(evasion_tests32 PRIVATE ws2_32 ole32 advapi32 user32 gdi32)
    endif()
    return()
endif()

add_library(winbox_hook SHARED
    hook/dllmain.cpp
    hook/engine.cpp
    hook/detours_common.cpp
    hook/detours_fs.cpp
    hook/detours_reg.cpp
    hook/detours_proc.cpp
    hook/detours_mem.cpp
    hook/detours_sys.cpp
    hook/detours_net.cpp
    hook/ipc.cpp
    hook/runtime.cpp
    hook/isolation.cpp
    hook/dirmerge.cpp
    hook/exports.cpp
    hook/extras.cpp
    hook/memory.cpp
    hook/timewarp.cpp
    hook/amsi.cpp
    hook/rpc.cpp
    hook/precall_thunk.asm
    hook/ui.cpp
    hook/dns.cpp
    hook/monitor.cpp
    hook/monitor_thunk.asm
    hook/generic.cpp
    hook/generic_thunk.asm
    hook/hwprofile.cpp
    hook/cryptbuf.cpp
    hook/tlsaccept.cpp
    hook/evasion.cpp
    hook/wmi.cpp
    hook/wmibroker.cpp
    hook/selfprotect.cpp
    hook/user.cpp
    hook/identity.cpp
)
target_link_libraries(winbox_hook PRIVATE ntdll)
target_link_options(winbox_hook PRIVATE /INCREMENTAL:NO)

# ---- controller: parses untrusted input from the sandbox, so it gets the extra checks
add_executable(winbox
    controller/main.cpp
    controller/session.cpp
    controller/evidence.cpp
    controller/rules.cpp
    controller/report.cpp
    controller/console.cpp
    controller/desktop.cpp
    controller/livedin.cpp
    controller/batch.cpp
    controller/perebuild.cpp
    controller/stix.cpp
    controller/server.cpp
    controller/yara.cpp
    controller/config.cpp
    controller/fetch.cpp
    controller/microvm.cpp
    controller/vmpool.cpp
    controller/vmrecv.cpp
    controller/etw.cpp
    controller/screens.cpp
    controller/sigma.cpp
    controller/diag.cpp
    controller/db.cpp
    controller/hosts.cpp
    controller/diff.cpp
    controller/util.cpp
)
target_compile_options(winbox PRIVATE /sdl /guard:cf)
target_link_options(winbox PRIVATE /guard:cf /DYNAMICBASE /NXCOMPAT)
target_link_libraries(winbox PRIVATE userenv advapi32 bcrypt ole32 ws2_32 wintrust winhttp crypt32 winsqlite3 tdh windowscodecs dbghelp)
add_dependencies(winbox winbox_hook)

# ---- fake internet (runs inside the sample's AppContainer) + its stand-in payload
# ---- the agent inside WinBox's micro-VM (built into the image by winbox_image.exe)
add_executable(winbox_guest guest/agent.cpp guest/firstlogon.cpp controller/diag.cpp)
target_compile_options(winbox_guest PRIVATE /sdl /guard:cf)
target_link_options(winbox_guest PRIVATE /guard:cf)
target_link_libraries(winbox_guest PRIVATE ws2_32 ole32 oleaut32 wbemuuid taskschd netapi32 bcrypt uuid dbghelp)
add_dependencies(winbox winbox_guest)

# ---- the micro-VM image builder (administrator: it builds a bootable disk)
add_executable(winbox_image image/main.cpp image/imagebuild.cpp controller/microvm.cpp controller/vmrecv.cpp controller/fetch.cpp controller/util.cpp controller/diag.cpp)
target_compile_options(winbox_image PRIVATE /sdl /guard:cf)
target_link_options(winbox_image PRIVATE /guard:cf "/MANIFESTUAC:level='requireAdministrator'")
target_link_libraries(winbox_image PRIVATE advapi32 bcrypt crypt32 userenv ws2_32 ole32 winhttp virtdisk dbghelp)
add_dependencies(winbox winbox_image)

add_executable(winbox_fakenet fakenet/main.cpp fakenet/tls.cpp)
target_compile_options(winbox_fakenet PRIVATE /sdl /guard:cf)
target_link_options(winbox_fakenet PRIVATE /guard:cf)
target_link_libraries(winbox_fakenet PRIVATE ws2_32)
add_executable(winbox_fakepayload fakenet/payload.cpp)
add_dependencies(winbox winbox_fakenet winbox_fakepayload)

# ---- detection rules next to winbox.exe
add_custom_target(winbox_rules ALL
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/bin/rules
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${CMAKE_SOURCE_DIR}/rules/default.rules ${CMAKE_BINARY_DIR}/bin/rules/default.rules
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${CMAKE_SOURCE_DIR}/rules/default.yar ${CMAKE_BINARY_DIR}/bin/rules/default.yar
    COMMAND ${CMAKE_COMMAND} -E copy_directory ${CMAKE_SOURCE_DIR}/rules/sigma ${CMAKE_BINARY_DIR}/bin/rules/sigma
    DEPENDS ${CMAKE_SOURCE_DIR}/rules/default.rules ${CMAKE_SOURCE_DIR}/rules/default.yar)

# ---- tests: a benign sample that exercises every detection, an evasion-technique suite and a
# protocol fuzzer for the controller
# (optional: the tests folder is kept out of the public repository)
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/behavior_sample.cpp")
    add_executable(behavior_sample tests/behavior_sample.cpp)
    target_link_libraries(behavior_sample PRIVATE ws2_32 bcrypt crypt32)
    add_executable(evasion_tests tests/evasion_tests.cpp)
    target_link_libraries(evasion_tests PRIVATE ws2_32 ole32 advapi32 user32 gdi32)
    add_executable(tls_selftest tests/tls_selftest.cpp fakenet/tls.cpp)
    target_link_libraries(tls_selftest PRIVATE ws2_32)
    add_executable(parser_fuzz tests/parser_fuzz.cpp fakenet/tls.cpp controller/yara.cpp controller/rules.cpp controller/config.cpp
                   controller/util.cpp)
    target_link_libraries(parser_fuzz PRIVATE ws2_32 bcrypt crypt32 advapi32 userenv)
    add_executable(microvm_selftest tests/microvm_selftest.cpp controller/microvm.cpp controller/vmrecv.cpp controller/etw.cpp controller/sigma.cpp controller/fetch.cpp controller/util.cpp controller/diag.cpp controller/vmpool.cpp image/imagebuild.cpp)
    target_link_libraries(microvm_selftest PRIVATE advapi32 bcrypt crypt32 userenv ws2_32 ole32 winhttp tdh dbghelp)
    add_executable(proto_fuzz tests/proto_fuzz.cpp)
endif()

# ---- AddressSanitizer and fuzzing: separate build folders (see README, "Testing")
#   cmake -S . -B build-asan -G Ninja -DCMAKE_BUILD_TYPE=Release -DWINBOX_ASAN=ON   the controller under ASan
#   cmake -S . -B build-fuzz -G Ninja -DCMAKE_BUILD_TYPE=Release -DWINBOX_FUZZ=ON   libFuzzer targets (fuzz/)
option(WINBOX_ASAN "AddressSanitizer for the controller, the image builder and the self-tests" OFF)
option(WINBOX_FUZZ "libFuzzer + AddressSanitizer targets for every parser of untrusted input (fuzz/)" OFF)
get_filename_component(WB_CL_DIR "${CMAKE_CXX_COMPILER}" DIRECTORY)
function(wb_asan target)  # the sensor is never instrumented: it runs inside arbitrary processes
    target_compile_options(${target} PRIVATE /fsanitize=address /Zi)
    target_link_options(${target} PRIVATE /INCREMENTAL:NO /DEBUG)
    add_custom_command(TARGET ${target} POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy_if_different
                       "${WB_CL_DIR}/clang_rt.asan_dynamic-x86_64.dll" $<TARGET_FILE_DIR:${target}>)
endfunction()
if(WINBOX_ASAN)
    foreach(t winbox winbox_image winbox_guest)
        wb_asan(${t})
    endforeach()
    foreach(t microvm_selftest parser_fuzz)
        if(TARGET ${t})
            wb_asan(${t})
        endif()
    endforeach()
endif()
if(WINBOX_FUZZ)
    set(WB_FUZZ_PARSERS fakenet/tls.cpp controller/yara.cpp controller/rules.cpp controller/config.cpp controller/util.cpp)
    function(wb_fuzz name define)
        add_executable(${name} fuzz/fuzz_targets.cpp ${ARGN})
        target_compile_definitions(${name} PRIVATE ${define})
        target_compile_options(${name} PRIVATE /fsanitize=fuzzer)
        wb_asan(${name})
        target_link_libraries(${name} PRIVATE ws2_32 bcrypt crypt32 advapi32 userenv ole32 winhttp tdh)
    endfunction()
    wb_fuzz(fuzz_tls            WB_FUZZ_TLS            ${WB_FUZZ_PARSERS})
    wb_fuzz(fuzz_yara_rules     WB_FUZZ_YARA_RULES     ${WB_FUZZ_PARSERS})
    wb_fuzz(fuzz_yara_scan      WB_FUZZ_YARA_SCAN      ${WB_FUZZ_PARSERS})
    wb_fuzz(fuzz_rules          WB_FUZZ_RULES          ${WB_FUZZ_PARSERS})
    wb_fuzz(fuzz_config         WB_FUZZ_CONFIG         ${WB_FUZZ_PARSERS})
    wb_fuzz(fuzz_sigma_rule     WB_FUZZ_SIGMA_RULE     controller/sigma.cpp controller/util.cpp)
    wb_fuzz(fuzz_sigma_events   WB_FUZZ_SIGMA_EVENTS   controller/sigma.cpp controller/util.cpp)
    wb_fuzz(fuzz_session_name   WB_FUZZ_SESSION_NAME   controller/vmrecv.cpp controller/util.cpp)
    wb_fuzz(fuzz_wim_xml        WB_FUZZ_WIM_XML        image/imagebuild.cpp controller/util.cpp)
endif()

# ---- version information, and the release: cmake --build build --target release (cmake/release.cmake)
#   -DWINBOX_SIGN_THUMBPRINT=<thumbprint>   sign every binary with that certificate from the Windows store
wb_version(winbox "WinBox - malware analysis sandbox")
wb_version(winbox_image "WinBox micro-VM image builder")
wb_version(winbox_guest "WinBox micro-VM guest agent")
set(WINBOX_SIGN_THUMBPRINT "" CACHE STRING "Authenticode: thumbprint of the code-signing certificate (Windows certificate store)")
set(WINBOX_TIMESTAMP_URL "http://timestamp.digicert.com" CACHE STRING "Authenticode: RFC 3161 timestamp server")
find_program(WB_SIGNTOOL signtool HINTS "$ENV{WindowsSdkVerBinPath}/x64")
add_custom_target(release
    COMMAND ${CMAKE_COMMAND} -DBIN=${CMAKE_BINARY_DIR}/bin -DSRC=${CMAKE_SOURCE_DIR} -DOUT=${CMAKE_SOURCE_DIR}/dist
            -DVERSION=${PROJECT_VERSION} -DCOMMIT=${WB_COMMIT} -DSIGN_THUMBPRINT=${WINBOX_SIGN_THUMBPRINT}
            -DTIMESTAMP_URL=${WINBOX_TIMESTAMP_URL} -DSIGNTOOL=${WB_SIGNTOOL} -P ${CMAKE_SOURCE_DIR}/cmake/release.cmake
    DEPENDS winbox winbox_image winbox_guest winbox_hook winbox_fakenet winbox_fakepayload winbox_rules
    VERBATIM)
