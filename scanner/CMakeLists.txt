add_library(star_core STATIC
    src/win_utils.cpp
    src/crypto_sigs.cpp
    src/aho_corasick.cpp
    src/zip_reader.cpp
    src/class_parser.cpp
    src/mini_json.cpp
    src/correlator.cpp
    src/html_report.cpp
    src/modules/mod_environment.cpp
    src/modules/mod_memory.cpp
    src/modules/mod_injection.cpp
    src/modules/mod_jars.cpp
    src/modules/mod_forensics.cpp
    src/modules/mod_tampering.cpp
)

add_dependencies(star_core generate_signatures)

target_include_directories(star_core PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_compile_definitions(star_core PUBLIC
    UNICODE
    _UNICODE
    NOMINMAX
    WIN32_LEAN_AND_MEAN
    _CRT_SECURE_NO_WARNINGS
)

if(MSVC)
    target_compile_options(star_core PUBLIC /W4 /EHsc /utf-8)
endif()

# Explicitly WinAPI + standard library only. NO ws2_32, winhttp, or wininet.
target_link_libraries(star_core PUBLIC
    kernel32
    user32
    gdi32
    d2d1
    dwrite
    dwmapi
    advapi32
    shell32
    comctl32
    bcrypt
    wintrust
    crypt32
    wevtapi
    psapi
    ntdll
)

add_executable(StarScanner WIN32
    src/main.cpp
    src/ui_win32.cpp
    resources/app.rc
)

target_link_libraries(StarScanner PRIVATE star_core)

if(MSVC)
    target_compile_options(StarScanner PRIVATE /W4 /EHsc /utf-8)
    set_target_properties(StarScanner PROPERTIES
        LINK_FLAGS "/MANIFEST:EMBED /MANIFESTINPUT:\"${CMAKE_CURRENT_SOURCE_DIR}/resources/app.manifest\""
    )
endif()
