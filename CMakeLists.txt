cmake_minimum_required(VERSION 3.16)
project(pekit_native C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_executable(pekit
    src/main.c
    src/pe.c
    src/report.c
    src/hash.c
)

if (MSVC)
    target_compile_options(pekit PRIVATE /W4)
else()
    target_compile_options(pekit PRIVATE -Wall -Wextra -Wpedantic)
endif()

if (WIN32)
    # fopen/strerror are fine here; silence the MSVC deprecation noise.
    target_compile_definitions(pekit PRIVATE _CRT_SECURE_NO_WARNINGS)
    if (CMAKE_C_COMPILER_ID STREQUAL "GNU")
        target_link_libraries(pekit PRIVATE m)
    endif()
else()
    target_link_libraries(pekit PRIVATE m)
endif()

set_target_properties(pekit PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}
)
