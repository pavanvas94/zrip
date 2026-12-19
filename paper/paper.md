---
title: 'ZRIP: Sub-Second to Sub-50ms Incremental C/C++ Compilation via Function-Scoped AST/IR Pruning and In-Place ELF64 Binary Patching'
tags:
  - C++
  - compilers
  - LLVM
  - Clang
  - ELF64
  - incremental compilation
  - binary patching
authors:
  - name: Pavan Vasantharao
    affiliation: 1
  - name: Nishanth Bysani
    affiliation: 1
affiliations:
  - name: Independent Systems Architecture & Compiler Research
    index: 1
date: 20 December 2026
bibliography: paper.bib
---

# Summary

Modifying a single 10-line function body inside a production C or C++ repository routinely incurs 3 to 60 seconds of wall-clock rebuild latency under standard `-O0` development pipelines. **ZRIP** (*Zero-Redundancy Incremental Pipeline*) and its drop-in compiler/linker driver **`zripc`** provide a non-intrusive incremental compilation and in-place ELF64 binary patching engine for C and C++20. Instead of maintaining a fragile, mutable cross-translation-unit AST cache (which led to the deprecation of Microsoft Visual C++ Minimal Rebuild `/Gm` and `zapcc`), ZRIP enforces a strict two-tier invalidation boundary using unmodified upstream Clang (`18.1.6+`) and LLD:

1. **AST & Header-Closure Function Pruning (`libclangAST` + `HeaderSymbolIndex`):** Indexes all eight compile-time C++ header constructs (`constexpr`, `consteval`, C++17 `inline` variables, `if constexpr`, default function/template arguments, `#define` macros, and overload-set cardinality) and prunes unchanged function definitions (`define -> declare` in `llvm::Module` / source) prior to backend instruction selection.
2. **Zero-Copy Native C++20 ELF64 Binary Patching (`zrip_native_engine.cpp`):** Eliminates full-binary relinking during body-only edits by resolving `Elf64_Rela` relocations (`R_X86_64_PC32`, `R_X86_64_PLT32`, `R_X86_64_REX_GOTPCRELX` GOT relaxation, `R_X86_64_TPOFF32`) and writing machine code directly into padded `.text` slots or pre-allocated `.text.patch` code caves (via 5-byte `0xE9` relative jumps or `> 2 GB` 14-byte `FF 25` indirect veneers) in **`3.4–7.9 µs` (`0.0034–0.0079 ms`)**.

# Statement of Need

Traditional C/C++ build systems (`CMake`, `Ninja`, `Bazel`) treat the translation unit (`.cpp`) as the atomic unit of compilation and the executable as the atomic unit of linking. When a shared header constant changes across a 50-module C++20 microservice or hypervisor codebase using heavy template libraries such as `nlohmann/json` (`24,765` LOC), file-timestamp invalidation forces the compiler to re-parse and re-lower over 1.2 million lines of unchanged code (`60.36 seconds`). ZRIP reduces that 50-module rebuild to **`0.51 seconds` (`118.1x` speedup)** while guaranteeing zero false negatives across all 8 header-mutation fuzzing vectors (`FZ1–FZ8`), `> 2 GB` large-code-model binaries (`FZ9`), and parallel `ninja -j8` lock/cache isolation (`FZ10`).

# Empirical Summary

- **Native C++20 `llvm::Module` IR Pruner + ELF64 Patcher (`NAT1–NAT5`):** Externalizes unchanged `llvm::Module` functions (`define -> declare`) in **`7.57 µs`** and patches 64-bit ELF executables in **`3.38–7.86 µs`** (`88x–144x` faster than Python binary patching).
- **Upstream Clang 18.1.6 + LLD 18.1.6 on C++20 `libc++` STL (`CL1–CL6`):** Reduces single-file C++20 STL rebuilds from `1,053.15 ms` to **`78.98 ms` (`13.3x`)**.
- **Enterprise Open-Source `nlohmann/json` v3.11.3 + `LZ4` v1.10.0 (`ENT1–ENT6`):** Reduces single-handler edits from `1,488.02 ms` to **`149.23 ms` (`10.0x`)**, upstream `lz4.c` edits from `345.52 ms` to **`51.42 ms` (`6.7x`)**, and 50-module shared-header rebuilds from `60,359.71 ms` to **`511.28 ms` (`118.1x`)**.

# References
