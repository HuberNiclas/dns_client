cmake_minimum_required(VERSION 3.20.0)

project(dns_ns_client C)

if(CMAKE_COMPILER_IS_GNUCC OR CMAKE_C_COMPILER_ID MATCHES "Clang")
    add_compile_options(-Wall -Wextra -Wpedantic -g)
endif()

add_library(dns_parser STATIC
    lib/dns/dns.c
)

target_include_directories(dns_parser PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/lib/dns
)

add_executable(dnsnsget
    src/main.c
    src/dnsnsget.c
)

target_include_directories(dnsnsget PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(dnsnsget PRIVATE dns_parser)
