# Core library: application logic, crypto wrappers, storage, DSA, UI.
add_library(vaultx_core STATIC
    app/VaultManager.cpp
    app/VaultSession.cpp
    crypto/Cipher.cpp
    crypto/KeyDerivation.cpp
    crypto/SecureMemory.cpp
    crypto/SodiumRuntime.cpp
    dsa/CircularQueue.cpp
    dsa/DoublyLinkedList.cpp
    dsa/Graph.cpp
    dsa/HashTable.cpp
    dsa/Stack.cpp
    dsa/Trie.cpp
    models/CredentialRecord.cpp
    models/Ids.cpp
    models/ServiceKey.cpp
    models/UndoAction.cpp
    storage/CredentialPayload.cpp
    storage/FileIO.cpp
    storage/VaultFile.cpp
    storage/VaultFormat.cpp
    ui/CLI.cpp
)

target_include_directories(vaultx_core
    PUBLIC "${PROJECT_SOURCE_DIR}/include")

target_link_libraries(vaultx_core
    PUBLIC ${VX_SODIUM_TARGET}
    PRIVATE vx_warnings vx_sanitizers)

target_compile_features(vaultx_core PUBLIC cxx_std_20)

# Application entry point.
add_executable(vaultx
    main.cpp
)

target_link_libraries(vaultx
    PRIVATE vaultx_core vx_warnings vx_sanitizers)
