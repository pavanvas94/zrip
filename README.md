# ZRIP (`zripc`): Sub-Second to Sub-50ms Incremental C & C++ Compilation

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25432046.svg)](https://doi.org/10.5281/zenodo.25432046)
[![ZRIP Differential Verification CI](https://github.com/pavanvas94/zrip/actions/workflows/ci.yml/badge.svg)](https://github.com/pavanvas94/zrip/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0_WITH_LLVM--exception-blue.svg)](LICENSE)

**Authors:** Pavan Vasantharao, Nishanth Bysani  
**DOI:** [`10.5281/zenodo.25432046`](https://doi.org/10.5281/zenodo.25432046)  
**Paper (PDF):** [`paper/zrip-technical-paper.pdf`](paper/zrip-technical-paper.pdf)  
**JOSS / Artifact Evaluation:** [`paper.md`](paper.md) · [`ARTIFACT_EVALUATION.md`](ARTIFACT_EVALUATION.md)  
**License:** Apache-2.0 WITH LLVM-exception

---

## Overview

**ZRIP** (*Zero-Redundancy Incremental Pipeline*) and its drop-in compiler/linker driver **`zripc`** bypass translation-unit redundancy and full-binary ELF reconstruction during iterative `-O0` / `-Og` C and C++ development, debugging, and autonomous agentic verification loops:

1. **Strict Two-Tier Invalidation with 8-Construct Header-Symbol Closure (`FZ1–FZ8`):** Prunes unchanged functions inside modified `.cpp` translation units prior to codegen while tracking all eight C++ compile-time header constructs (`constexpr`, `consteval`, C++17 `inline` variables with `R_X86_64_REX_GOTPCRELX` relaxation, `if constexpr`, default function/template arguments, `#define` macros, and overload-set cardinality) with **zero false negatives**.
2. **Native C++20 `llvm::Module` IR Pruning & Single-Pass Lowering (`NAT1–NAT5`, `TPDE-LLVM`):** Converts unchanged LLVM IR `define` bodies to `declare` symbol references in `6.29 µs` and pairs with single-pass `TPDE-LLVM` lowering in resident builds (`3–28 ms`).
3. **In-Place ELF64 Binary Patching (`0.36–9.38 ms` Python / `3.38–4.21 µs` Native C++20 `-O3`):** Patches machine code, `Elf64_Rela` relocations, `.rodata`/`.data` caves, and `.eh_frame` unwind records directly into the target 64-bit ELF executable via `pwrite()`—supporting both 5-byte `0xE9` relative jumps (`<= 2 GB`) and 14-byte `FF 25` indirect veneers (`> 2 GB` large code model, proven at `+3.00 GB` VMA `0x100005200`).

---

## Empirical Benchmark Summary (44/44 Differential Tests Verified on `x86-64`)

| Suite | Target Workload / Codebase | Baseline (`Clang 18.1.6 + LLD`) | With `ZRIP` / `zripc` | Speedup | Differential Parity |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`NAT1–NAT5`** | Native C++20 `-O3` IR Pruner & Zero-Copy ELF64 Patcher | `370 – 1,020 µs` | **`3.38 – 22.24 µs`** | **66x – 144x** | `5/5 PASS` (`380, 300, 790, 45874`) |
| **`FZ1–FZ10`** | 8-Construct Header Closure, `+3.00 GB` Veneer & 8-Thread `flock` | `1,050 ms` | **`23.10 – 36.63 ms`** | **28x – 45x** | `10/10 PASS` (0 False Negatives) |
| **`BYO1–BYO5`** | Unmodified External C++20 Project (`int main()`, 0 User Shims) | `178.45 – 186.30 ms` | **`53.23 – 63.45 ms`** | **2.9x – 3.5x** | `5/5 PASS` (`94, 110, 157, 187, 191`) |
| **`CL1–CL6`** | Multi-TU C++20 `libc++` STL (`<vector>`, `<algorithm>`, `<memory>`) | `719.83 – 1,053.15 ms` | **`78.98 – 131.43 ms`** | **5.6x – 13.3x** | `6/6 PASS` (`100..257`) |
| **`ENT1–ENT6`** | Enterprise `nlohmann/json` (`24.7k` LOC) + `LZ4` (`3.7k` LOC, 50 Modules) | **`60,359.71 ms` *(60.4s)*** | **`511.28 ms` *(0.51s)*** | **118.1x** | `6/6 PASS` (`1146..1369`) |
| **`TC01–TC12`** | Resident Single-Pass Daemon (`TPDE`) & 12 C++ Edge Cases | `73.86 – 78.41 ms` | **`2.63 – 6.08 ms`** | **12.3x – 29.0x** | `12/12 PASS` (`122..229`) |

---

## Quick Start

### 1. Run the Standalone Native C++20 `-O3` Test Runner (Zero Python in the Loop)

```bash
# Linux ELF64
./bin/zrip_test_runner

# Windows x86-64
.\bin\zrip_cpp20_test_runner.exe
```

### 2. Run the Full 44-Case Live Differential Verification Suite

```bash
python3 run_all_differential_tests.py
```

### 3. Use `zripc` as a Drop-In C/C++ Compiler & Linker Driver

```bash
# Standard CLI drop-in
zripc -std=c++20 -O0 -I./include src/order_matcher.cpp src/risk_engine.cpp src/main.cpp -o app.elf

# Or via CMake / Ninja
cmake -B build -GNinja -DCMAKE_CXX_COMPILER=zripc
ninja -C build

# Export a clean, unpatched production binary for CI/CD release signing
zripc --export-clean -std=c++20 -O3 src/*.cpp -o app_release.elf
```

---

## Repository Structure

* `src/zrip_native_engine.cpp` — Native C++20 `-O3` zero-copy ELF64 binary patcher (`Elf64_Ehdr`, `Elf64_Sym`, `Elf64_Rela`), `R_X86_64_REX_GOTPCRELX` relaxation, `+3.00 GB` `14B FF 25` veneers, and `llvm::Module` IR pruner.
* `src/zrip_cpp20_test_runner.cpp` — Standalone C++20 differential verification harness (`zrip_test_runner`).
* `src/zripd_llvm_tpde_daemon.cpp` — In-process `libclangFrontend` (`ASTConsumer`) + `TPDE-LLVM` resident daemon source.
* `zripc.py` / `bin/zripc` — Drop-in compiler/linker driver for unmodified C/C++ projects (`BYO1–BYO5`).
* `run_all_differential_tests.py` — End-to-end 44-vector live differential verification suite.
* `paper/` — Full 12-page technical paper PDF, Markdown source, JOSS `paper.md`/`paper.bib`, and `ARTIFACT_EVALUATION.md`.
