cmake_minimum_required(VERSION 3.21)
project(CursorKittyLlamaWorker LANGUAGES C CXX)

set(LLAMA_CPP_SOURCE "" CACHE PATH "Path to the pinned, locally checked out llama.cpp source")
if(NOT LLAMA_CPP_SOURCE OR NOT EXISTS "${LLAMA_CPP_SOURCE}/CMakeLists.txt")
    message(FATAL_ERROR "LLAMA_CPP_SOURCE must point to a local llama.cpp checkout")
endif()

execute_process(
    COMMAND git -C "${LLAMA_CPP_SOURCE}" rev-parse HEAD
    OUTPUT_VARIABLE LLAMA_CPP_REVISION
    OUTPUT_STRIP_TRAILING_WHITESPACE
    RESULT_VARIABLE LLAMA_CPP_GIT_RESULT
)
if(NOT LLAMA_CPP_GIT_RESULT EQUAL 0 OR
   NOT LLAMA_CPP_REVISION STREQUAL "fd36a77cf9f29abaabf0ab43dbd0667110077e15")
    message(FATAL_ERROR "llama.cpp source revision does not match the approved b13735 pin")
endif()

# Build only the in-process CPU inference library. No server, curl/model router,
# example tool, network backend, GPU backend, or llama.cpp test binaries.
set(LLAMA_BUILD_IS_DEV OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_COMMON OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_SERVER OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_APP OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_UI OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_MTMD OFF CACHE BOOL "" FORCE)
set(GGML_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(GGML_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(GGML_METAL OFF CACHE BOOL "" FORCE)
set(GGML_CUDA OFF CACHE BOOL "" FORCE)
set(GGML_VULKAN OFF CACHE BOOL "" FORCE)
set(GGML_SYCL OFF CACHE BOOL "" FORCE)
set(GGML_OPENCL OFF CACHE BOOL "" FORCE)
set(GGML_RPC OFF CACHE BOOL "" FORCE)
set(GGML_BLAS OFF CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)

add_subdirectory("${LLAMA_CPP_SOURCE}" "${CMAKE_BINARY_DIR}/llama.cpp")

add_executable(KittyAIWorker worker.c)
target_compile_definitions(KittyAIWorker PRIVATE CURSORKITTY_WITH_LLAMA=1)
target_compile_options(KittyAIWorker PRIVATE -Wall -Wextra -Werror -O2)
target_link_libraries(KittyAIWorker PRIVATE llama)
set_target_properties(KittyAIWorker PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED YES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED YES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)
