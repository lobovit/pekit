cmake_minimum_required(VERSION 3.16)
project(pekit_native C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_executable(pekit
    src/main.c
    src/pe.c
    src/report.c
    src/hash.c
)

enable_testing()
add_executable(pekit_tests
    tests/test_pekit.c
    src/pe.c
    src/hash.c
)
target_include_directories(pekit_tests PRIVATE src)
add_test(NAME pekit_tests COMMAND pekit_tests)

if (MSVC)
    target_compile_options(pekit PRIVATE /W4)
    target_compile_options(pekit_tests PRIVATE /W4)
else()
    target_compile_options(pekit PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wformat=2 -Wnull-dereference
    )
    target_compile_options(pekit_tests PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wformat=2 -Wnull-dereference
    )
endif()

if (WIN32)
    # fopen/strerror are fine here; silence the MSVC deprecation noise.
    target_compile_definitions(pekit PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_definitions(pekit_tests PRIVATE _CRT_SECURE_NO_WARNINGS)
    if (CMAKE_C_COMPILER_ID STREQUAL "GNU")
        target_link_libraries(pekit PRIVATE m)
        target_link_libraries(pekit_tests PRIVATE m)
    endif()
else()
    target_link_libraries(pekit PRIVATE m)
    target_link_libraries(pekit_tests PRIVATE m)
endif()

set_target_properties(pekit pekit_tests PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}
)
