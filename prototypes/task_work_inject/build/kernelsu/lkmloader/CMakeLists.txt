cmake_minimum_required(VERSION 3.22)

project(lkmloader VERSION 1.0.0 LANGUAGES CXX)

option(LKMLOADER_STRIP_ANDROID_BINARY "Strip the Android binary" ON)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(lkmloader
    src/main.cpp
    src/loader.cpp
    src/vermagic.cpp
)
target_include_directories(lkmloader PRIVATE src)
target_compile_options(lkmloader PRIVATE
    -Wall
    -Wextra
    -Wpedantic
)

if(ANDROID)
    target_compile_options(lkmloader PRIVATE
        -Oz
        -fPIE
        -ffunction-sections
        -fdata-sections
        -fvisibility=hidden
        -fvisibility-inlines-hidden
    )
    target_link_options(lkmloader PRIVATE
        -pie
        -Wl,--gc-sections
    )
    if(LKMLOADER_STRIP_ANDROID_BINARY)
        target_link_options(lkmloader PRIVATE -Wl,--strip-all)
    endif()
endif()
