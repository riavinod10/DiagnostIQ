cmake_minimum_required(VERSION 3.15)
project(demo_cpp CXX)

set(CMAKE_CXX_STANDARD 17)

find_package(OpenSSL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(CURL REQUIRED)
find_package(PNG REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(fmt REQUIRED)

add_executable(demo_cpp src/main.cpp)
target_link_libraries(demo_cpp OpenSSL::SSL ZLIB::ZLIB CURL::libcurl PNG::PNG SQLite::SQLite3 fmt::fmt)
