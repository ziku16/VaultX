# Benchmark tooling. Not linked into the vaultx application.
add_executable(vaultx_kdf_benchmark
    kdf_benchmark.cpp
)

target_link_libraries(vaultx_kdf_benchmark
    PRIVATE vaultx_core vx_warnings)
