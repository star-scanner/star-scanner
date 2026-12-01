add_executable(star_tests
    test_main.cpp
    test_aho_corasick.cpp
    test_correlator.cpp
    test_mod_analyzer.cpp
    test_environment.cpp
    test_report.cpp
)

target_link_libraries(star_tests PRIVATE star_core)

if(MSVC)
    target_compile_options(star_tests PRIVATE /W4 /EHsc /utf-8)
endif()
