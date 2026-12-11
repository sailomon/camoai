# Memory and concurrency tests

Use the [normal build prerequisites](../README.md), CMake 3.24+, Ninja and a Clang or GCC toolchain with sanitizer runtimes. Run these commands from the repository root. Each preset builds the proxy and its tests together in a separate `build/quality` directory.

```sh
cmake --preset asan-ubsan
cmake --build --preset asan-ubsan -j 4
ctest --preset asan-ubsan

cmake --preset tsan
cmake --build --preset tsan -j 4
ctest --preset tsan
```

AddressSanitizer checks memory access. UndefinedBehaviorSanitizer detects invalid operations. ThreadSanitizer checks data races in a separate build. A clean run only covers the schedules and inputs exercised. HTTP suites get a 300-second timeout under instrumentation. Inspect the first diagnostic and `Testing/Temporary/LastTest.log` in the relevant build directory if a run fails. Optional NER and agent fixtures require their usual configuration flags on the preset configure command.

On macOS, when `leaks` is available, the regular uninstrumented suite also checks the core test process and the offline scanner at exit. Run those checks separately with `ctest --test-dir build -L memory --output-on-failure`. These checks do not inspect spawned proxy processes. On supported Linux toolchains, ASan can run LeakSanitizer at exit.

The [configuration guide](README.md) lists runtime settings. Production builds default to `CAMOAI_SANITIZER=none`.
