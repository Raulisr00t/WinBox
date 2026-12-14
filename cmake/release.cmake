# release.cmake - the release folder and zip: cmake --build build --target release
#
# Run by the "release" target (CMakeLists.txt) with -D: BIN (build\bin), SRC (the source tree),
# OUT (dist), VERSION, COMMIT, SIGN_THUMBPRINT (optional), TIMESTAMP_URL, SIGNTOOL.
#   1. dist\WinBox-<version>-x64\: the programs, the rules, README.md, winbox_arch.html
#   2. Authenticode (when SIGN_THUMBPRINT is set): every binary signed (SHA-256, RFC 3161 timestamp)
#      with the certificate of that thumbprint from the Windows certificate store, then verified
#   3. SHA256SUMS.txt - every file
#   4. sbom.cdx.json - CycloneDX 1.5: each binary with its SHA-256 and signature state; no
#      third-party components (Windows' own libraries only)
#   5. WinBox-<version>-x64.zip
cmake_minimum_required(VERSION 3.20)

set(NAME "WinBox-${VERSION}-x64")
set(DIST "${OUT}/${NAME}")
set(BINARIES winbox.exe winbox_image.exe winbox_guest.exe winbox_hook.dll winbox_hook32.dll winbox_fakenet.exe winbox_fakepayload.exe)

foreach(b IN LISTS BINARIES)
    if(NOT EXISTS "${BIN}/${b}")
        message(FATAL_ERROR "${BIN}/${b} is missing - build everything first (build.cmd builds the 32-bit sensor too)")
    endif()
endforeach()

file(REMOVE_RECURSE "${DIST}" "${OUT}/${NAME}.zip")
file(MAKE_DIRECTORY "${DIST}")
foreach(b IN LISTS BINARIES)
    file(COPY "${BIN}/${b}" DESTINATION "${DIST}")
endforeach()
file(COPY "${BIN}/rules" DESTINATION "${DIST}")
foreach(doc README.md winbox_arch.html)
    if(EXISTS "${SRC}/${doc}")
        file(COPY "${SRC}/${doc}" DESTINATION "${DIST}")
    endif()
endforeach()

# ---- 2. Authenticode
set(SIGNED "false")
if(SIGN_THUMBPRINT)
    if(NOT SIGNTOOL)
        message(FATAL_ERROR "signtool.exe (Windows SDK) not found")
    endif()
    foreach(b IN LISTS BINARIES)
        execute_process(COMMAND "${SIGNTOOL}" sign /sha1 "${SIGN_THUMBPRINT}" /fd SHA256 /tr "${TIMESTAMP_URL}" /td SHA256 "${DIST}/${b}"
                        RESULT_VARIABLE rc OUTPUT_QUIET)
        if(NOT rc EQUAL 0)
            message(FATAL_ERROR "signing ${b} failed (${rc})")
        endif()
        execute_process(COMMAND "${SIGNTOOL}" verify /pa "${DIST}/${b}" RESULT_VARIABLE rc OUTPUT_QUIET ERROR_QUIET)
        if(NOT rc EQUAL 0)
            message(FATAL_ERROR "the signature of ${b} does not verify (${rc})")
        endif()
    endforeach()
    set(SIGNED "true")
    message(STATUS "signed and verified: ${BINARIES}")
else()
    message(STATUS "not signed (configure with -DWINBOX_SIGN_THUMBPRINT=<certificate thumbprint> to sign)")
endif()

# ---- 3. SHA256SUMS.txt
file(GLOB_RECURSE ALL RELATIVE "${DIST}" "${DIST}/*")
list(SORT ALL)
set(SUMS "")
foreach(f IN LISTS ALL)
    file(SHA256 "${DIST}/${f}" h)
    string(APPEND SUMS "${h}  ${f}\n")
endforeach()
file(WRITE "${DIST}/SHA256SUMS.txt" "${SUMS}")

# ---- 4. sbom.cdx.json (CycloneDX 1.5)
string(UUID SERIAL NAMESPACE 6ba7b811-9dad-11d1-80b4-00c04fd430c8 NAME "${NAME}-${COMMIT}" TYPE SHA1)
string(TIMESTAMP NOW "%Y-%m-%dT%H:%M:%SZ" UTC)
set(COMPONENTS "")
foreach(b IN LISTS BINARIES)
    file(SHA256 "${DIST}/${b}" h)
    if(COMPONENTS)
        string(APPEND COMPONENTS ",\n")
    endif()
    string(APPEND COMPONENTS "    {\"type\": \"application\", \"bom-ref\": \"${b}\", \"name\": \"${b}\", \"version\": \"${VERSION}\",\n"
                             "     \"hashes\": [{\"alg\": \"SHA-256\", \"content\": \"${h}\"}],\n"
                             "     \"properties\": [{\"name\": \"winbox:authenticode-signed\", \"value\": \"${SIGNED}\"}]}")
endforeach()
file(WRITE "${DIST}/sbom.cdx.json"
"{
  \"bomFormat\": \"CycloneDX\",
  \"specVersion\": \"1.5\",
  \"serialNumber\": \"urn:uuid:${SERIAL}\",
  \"version\": 1,
  \"metadata\": {
    \"timestamp\": \"${NOW}\",
    \"component\": {\"type\": \"application\", \"bom-ref\": \"winbox\", \"name\": \"WinBox\", \"version\": \"${VERSION}\",
                  \"description\": \"Windows malware analysis sandbox\",
                  \"properties\": [{\"name\": \"winbox:commit\", \"value\": \"${COMMIT}\"},
                                 {\"name\": \"winbox:third-party-components\", \"value\": \"none - Windows' own libraries only (WinHTTP, winsqlite3, WIMGAPI, HCS, virtdisk, WIC, TDH)\"}]}
  },
  \"components\": [
${COMPONENTS}
  ],
  \"dependencies\": [{\"ref\": \"winbox\", \"dependsOn\": [")
set(FIRST TRUE)
foreach(b IN LISTS BINARIES)
    if(FIRST)
        file(APPEND "${DIST}/sbom.cdx.json" "\"${b}\"")
        set(FIRST FALSE)
    else()
        file(APPEND "${DIST}/sbom.cdx.json" ", \"${b}\"")
    endif()
endforeach()
file(APPEND "${DIST}/sbom.cdx.json" "]}]\n}\n")

# ---- 5. the zip
execute_process(COMMAND "${CMAKE_COMMAND}" -E tar cf "${OUT}/${NAME}.zip" --format=zip "${NAME}" WORKING_DIRECTORY "${OUT}" RESULT_VARIABLE rc)
if(NOT rc EQUAL 0)
    message(FATAL_ERROR "the zip could not be written")
endif()
message(STATUS "release: ${OUT}/${NAME}.zip")
