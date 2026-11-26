cmake_minimum_required(VERSION 3.13)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    project(DealerlessFSSCaseStudies LANGUAGES CXX)
    get_filename_component(DEALERLESS_FSS_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
    set(DEALERLESS_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    add_subdirectory("${DEALERLESS_FSS_ROOT}" dealerless-fss)
endif()

add_executable(PROXIMITY_BENCH proximity.cpp ../benchmark/helper/common.cpp)
target_include_directories(PROXIMITY_BENCH PRIVATE ../benchmark/helper)
target_link_libraries(PROXIMITY_BENCH PRIVATE dfss dfss_legacy)

add_executable(HAVERSINE_BENCH haversine.cpp ../benchmark/helper/common.cpp)
target_include_directories(HAVERSINE_BENCH PRIVATE ../benchmark/helper)
target_link_libraries(HAVERSINE_BENCH PRIVATE dfss dfss_legacy)

add_executable(BIOMETRIC_BENCH biometric.cpp ../benchmark/helper/common.cpp)
target_include_directories(BIOMETRIC_BENCH PRIVATE ../benchmark/helper)
target_link_libraries(BIOMETRIC_BENCH PRIVATE dfss dfss_legacy)
