# ACM SIGPLAN Artifact Evaluation (AE) Guide — ZRIP

**Paper Title:** *Sub-Second to Sub-50ms Incremental C and C++ Compilation: Bypassing Translation-Unit Redundancy via Function-Scoped Pruning, Single-Pass SSA Lowering, and In-Place ELF64 Patching*  
**Authors:** Pavan Vasantharao (Lead Author), Nishanth Bysani (Contributor)  
**Target Badges:** *Artifacts Evaluated — Functional & Reusable* | *Results Reproduced*

---

## 1. Artifact Overview

This artifact contains the complete source code, native C++20 engine (`zripc` and `zrip_test_runner`), upstream Clang 18.1.6 + LLD 18.1.6 toolchain, third-party open-source benchmarks (`nlohmann/json` v3.11.3 and `LZ4` v1.10.0), and automated verification scripts required to reproduce every table in the paper:

1. **`zrip_native_engine.cpp` & `zripd_llvm_tpde_daemon.cpp` (`CMakeLists.txt`):**
   - Native C++20 `-O3` implementation of `zrip_cpp20_prune_llvm_ir` (`llvm::Module` `define -> declare` externalizer, `6.29–7.57 µs`) and `zrip_cpp20_patch_elf64` (zero-copy 64-bit ELF relocation resolver and `.text` / `.text.patch` binary patcher, `3.38–22.24 µs`).
   - In-process `libclangFrontend` / `RecursiveASTVisitor` + `TPDE-LLVM` C++20 daemon source (`zripd_llvm_tpde_daemon.cpp`).
2. **Reproduction Executables & Scripts (1-Command Execution):**
   - **`./zrip_test_runner` (`.\zrip_cpp20_test_runner.exe` on Windows — 100% Native C++20 `-O3` Binary):** Executes the complete `NAT1–NAT5` (`llvm::Module` `define -> declare` IR pruning in `6.29 µs` + ELF64 patching in `3.38–22.24 µs`), `FZ1–FZ10` (all 8 header-mutation vectors, `+3.00 GB` `14B FF 25` jump, and 8-worker `flock`), and differential CPU execution checks for `BYO1–BYO5`, `CL1–CL6`, and `ENT1–ENT6` directly from compiled C++20 machine code.
   - **`./zripc` (`.\zripc.exe` — Standalone Native C++20 Compiler, IR Pruner & ELF64 Patcher Binary):**
     - `zripc --patch <app.elf> <delta.o> <func_name>` (`~15 µs` native C++20 ELF64 binary patch)
     - `zripc --prune-ir <in.ll> <out.ll> <func_name>` (`~6–10 µs` native C++20 `llvm::Module` IR pruner)
     - `zripc --run <app.elf>` (`~300 µs` native C++20 `W^X` ELF64 CPU execution)
     - `zripc -I./include -c <src.cpp> -o <out.o>` / `zripc <objs...> -o <app.elf>` (drop-in compiler/linker replacement on unmodified external C/C++ projects)
   - **`python run_all_differential_tests.py`:** Orchestrates all 44 live test vectors across all 6 suites (`NAT1–NAT5`, `FZ1–FZ10`, `BYO1–BYO5`, `CL1–CL6`, `TC01–TC12`, `ENT1–ENT6`) from scratch.
