find_package(GTest QUIET)

if(NOT GTest_FOUND)
    message(FATAL_ERROR
        "GoogleTest not found. Install GTest development packages "
        "(for example: pacman -S gtest) and reconfigure.")
endif()

add_executable(vaultx_tests
    integration/test_credential_crud.cpp
    integration/test_vault_lifecycle.cpp
    unit/test_cipher.cpp
    unit/test_circular_queue.cpp
    unit/test_cli.cpp
    unit/test_credential_payload.cpp
    unit/test_credential_record.cpp
    unit/test_doubly_linked_list.cpp
    unit/test_file_io.cpp
    unit/test_graph.cpp
    unit/test_hash_table.cpp
    unit/test_kdf.cpp
    unit/test_secure_memory.cpp
    unit/test_smoke.cpp
    unit/test_sodium_runtime.cpp
    unit/test_stack.cpp
    unit/test_trie.cpp
    unit/test_vault_file.cpp
    unit/test_vault_format.cpp
    unit/test_vault_session.cpp
)

target_link_libraries(vaultx_tests
    PRIVATE vaultx_core GTest::gtest GTest::gtest_main vx_warnings vx_sanitizers)

target_include_directories(vaultx_tests PRIVATE
    "${PROJECT_SOURCE_DIR}/tests")

include(GoogleTest)
gtest_discover_tests(vaultx_tests)
