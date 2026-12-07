cmake_minimum_required(VERSION 3.20.0)

project(dns_ns_client C)

if(CMAKE_COMPILER_IS_GNUCC OR CMAKE_C_COMPILER_ID MATCHES "Clang")
    add_compile_options(-Wall -Wextra -Wpedantic -g)
endif()

add_executable(dnsnsget)

target_sources(dnsnsget PRIVATE 
    src/main.c
    src/dns.c
    src/dnsnsget.c
)

target_include_directories(dnsnsget PRIVATE 
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)