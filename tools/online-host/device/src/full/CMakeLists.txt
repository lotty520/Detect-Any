cmake_minimum_required(VERSION 3.22.1)
project(local_smaps LANGUAGES C)

# Reuse the existing bounded pilot reader only in the isolated L2 test application.
add_library(local_smaps SHARED ../../../../../core/native-platform/src/debug/cpp/smaps_count.c)
target_link_options(local_smaps PRIVATE "-Wl,-z,max-page-size=16384" "-Wl,-z,common-page-size=16384")
