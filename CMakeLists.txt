cmake_minimum_required(VERSION 3.16)
project(trace-ebpf C)

set(CMAKE_C_STANDARD 11)

find_program(CLANG_EXECUTABLE clang REQUIRED)
find_program(BPFTOOL_EXECUTABLE bpftool REQUIRED)

add_custom_command(
    OUTPUT ${CMAKE_BINARY_DIR}/trace.bpf.o
    COMMAND ${CLANG_EXECUTABLE}
            -O2 -g -target bpf
            -c ${CMAKE_SOURCE_DIR}/bpf/trace.bpf.c
            -o ${CMAKE_BINARY_DIR}/trace.bpf.o
    DEPENDS ${CMAKE_SOURCE_DIR}/bpf/trace.bpf.c
            ${CMAKE_SOURCE_DIR}/bpf/events.h
            ${CMAKE_SOURCE_DIR}/bpf/vmlinux.h
    VERBATIM
)

add_custom_command(
    OUTPUT ${CMAKE_BINARY_DIR}/trace.skel.h
    COMMAND /bin/sh -c
            "${BPFTOOL_EXECUTABLE} gen skeleton ${CMAKE_BINARY_DIR}/trace.bpf.o > ${CMAKE_BINARY_DIR}/trace.skel.h"
    DEPENDS ${CMAKE_BINARY_DIR}/trace.bpf.o
    VERBATIM
)

add_custom_target(bpf_skel ALL
    DEPENDS ${CMAKE_BINARY_DIR}/trace.skel.h
)

add_executable(trace user/main.c)
add_dependencies(trace bpf_skel)

target_include_directories(trace PRIVATE
    ${CMAKE_BINARY_DIR}
    ${CMAKE_SOURCE_DIR}/bpf
)

target_link_libraries(trace PRIVATE bpf elf z)

# ── test / benchmark binaries ──────────────────────────────────────
add_executable(tcp_echo_server tests/tcp_echo_server.c)
add_executable(tcp_flood_client tests/tcp_flood_client.c)
add_executable(noise tests/noise.c)
