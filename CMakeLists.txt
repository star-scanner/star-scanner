cmake_minimum_required(VERSION 3.20)
project(StarScanner VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

find_package(Python3 REQUIRED COMPONENTS Interpreter)

set(SIG_JSON "${CMAKE_SOURCE_DIR}/signatures/signatures.json")
set(SIG_SCRIPT "${CMAKE_SOURCE_DIR}/scripts/build_signatures.py")
set(SIG_HEADER "${CMAKE_SOURCE_DIR}/scanner/src/generated/signatures_blob.hpp")

add_custom_command(
    OUTPUT "${SIG_HEADER}"
    COMMAND "${Python3_EXECUTABLE}" "${SIG_SCRIPT}" --input "${SIG_JSON}" --output "${SIG_HEADER}"
    DEPENDS "${SIG_JSON}" "${SIG_SCRIPT}"
    COMMENT "Validating and encrypting Star Scanner signatures..."
    VERBATIM
)

add_custom_target(generate_signatures DEPENDS "${SIG_HEADER}")

add_subdirectory(scanner)
add_subdirectory(tests)
