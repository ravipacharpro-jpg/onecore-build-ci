cmake_minimum_required(VERSION 3.22.1)
project("core_rt")

add_library(
    core_rt
    SHARED
    native_tee_shield.cpp
)

target_compile_options(core_rt PRIVATE -fvisibility=hidden -fno-rtti -fno-exceptions -O2)
target_link_options(core_rt PRIVATE -Wl,--strip-all -Wl,--exclude-libs,ALL)

target_link_libraries(
    core_rt
    dl
)
