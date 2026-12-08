cmake_minimum_required(VERSION 3.22.1)
project("locwanxposed")

add_library(flutter_patcher SHARED flutter_patcher.cpp)
target_link_libraries(flutter_patcher log)
