cmake_minimum_required(VERSION 3.22.1)
project(detectany_native LANGUAGES C CXX)

# One native library contains the guarded platform interfaces and ELF reader.
add_library(detectany_native SHARED
        native.cpp
        raw_syscalls.cpp
        elf_inspect.cpp
        props.cpp
        probes.cpp
        guard.cpp)

if (DA_ONLINE)
    target_compile_definitions(detectany_native PRIVATE DA_ONLINE=1)
endif ()

if (CMAKE_BUILD_TYPE STREQUAL "Debug")
    if (DA_PILOT)
        target_compile_definitions(detectany_native PRIVATE DA_PILOT=1)
        target_sources(detectany_native PRIVATE ../../debug/cpp/path_codec.c ../../debug/cpp/smaps_count.c)
    endif ()
    target_sources(detectany_native PRIVATE ../../debug/cpp/linker_coverage.cpp ../../debug/cpp/identity.cpp)
    target_link_libraries(detectany_native dl)
endif ()

target_link_libraries(detectany_native log)

target_compile_options(detectany_native PRIVATE
        -Wall
        -Wextra
        -fvisibility=hidden
        -ffunction-sections
        -fdata-sections)

# Free r7 on 32-bit ARM so Thumb frame pointer allocation does not conflict with the syscall ABI.
if (${ANDROID_ABI} STREQUAL "armeabi-v7a")
    target_compile_options(detectany_native PRIVATE -fomit-frame-pointer)
endif ()

# Keep these flags in every build variant to support 16 KB pages.
target_link_options(detectany_native PRIVATE
        "-Wl,-z,max-page-size=16384"
        "-Wl,-z,common-page-size=16384"
        "-Wl,--gc-sections"
        "-Wl,--hash-style=both")
