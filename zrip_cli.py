import os
import sys
import json
import time
from run_clang18_stl_benchmarks import (
    CLANG_PROJ_DIR, TRAD_ELF_DIR, ZRIP_ELF_DIR, CPP_UNITS,
    write_clang18_stl_project, StandardClang18Pipeline, ZRIPClang18Pipeline,
    run_clang18_benchmarks
)
from zrip_clang18_elf_engine import SCRATCH_DIR, execute_elf64_on_cpu
from run_v1_validation_suite import run_v1_suite

STATE_FILE = os.path.join(ZRIP_ELF_DIR, "zrip_cli_state.pkl")
ELF_TRAD = os.path.join(TRAD_ELF_DIR, "vswitch_clang18_trad.elf")
ELF_ZRIP = os.path.join(ZRIP_ELF_DIR, "vswitch_clang18_zrip.elf")

def save_state(zrip: ZRIPClang18Pipeline):
    import pickle
    with open(STATE_FILE, "wb") as f:
        pickle.dump(zrip, f)

def load_state() -> ZRIPClang18Pipeline:
    import pickle
    if not os.path.exists(STATE_FILE):
        print("ZRIP state not initialized yet. Running 'init' first...")
        return cmd_init()
    with open(STATE_FILE, "rb") as f:
        return pickle.load(f)

def cmd_init():
    print("=== Initializing C++20 STL Workspace & Baseline Build (Clang 18.1.6 + LLD 18.1.6) ===")
    write_clang18_stl_project(extra_struct_fields=False)
    trad = StandardClang18Pipeline()
    zrip = ZRIPClang18Pipeline()

    m_trad = trad.compile_and_link(CPP_UNITS, ELF_TRAD)
    m_zrip = zrip.build_baseline(ELF_ZRIP)
    save_state(zrip)

    ret_val = execute_elf64_on_cpu(ELF_ZRIP)
    print(f"Workspace directory : {CLANG_PROJ_DIR}")
    print(f"Baseline ELF64 exe  : {ELF_ZRIP}")
    print(f"Standard Cold Build : {m_trad['total_ms']:.2f} ms")
    print(f"ZRIP Baseline Build : {m_zrip['total_ms']:.2f} ms")
    print(f"CPU Execution Result: {ret_val}")
    print("\nReady! You can now edit any .cpp file in:")
    print(f"  {CLANG_PROJ_DIR}")
    print("and run: python zrip_cli.py compare packet_router.cpp")
    return zrip

def cmd_patch(cpp_file: str):
    zrip = load_state()
    m_zrip = zrip.incremental_patch(cpp_file, ELF_ZRIP)
    save_state(zrip)
    ret_val = execute_elf64_on_cpu(ELF_ZRIP)
    print(f"=== ZRIP Incremental Patch: {cpp_file} ===")
    print(f"  Stage 1 (AST/Source Prune)  : {m_zrip['prune_ms']:.2f} ms (Compiled: {m_zrip['compiled']}, Pruned: {m_zrip['pruned']})")
    print(f"  Stage 2 (Clang 18 -cc1 .pch): {m_zrip['clang_delta_ms']:.2f} ms")
    print(f"  Stage 3 (ELF64 In-Place)    : {m_zrip['patch_ms']:.2f} ms [{m_zrip['actions']}]")
    print(f"  Total ZRIP Turnaround       : {m_zrip['total_ms']:.2f} ms")
    print(f"  Native x86-64 CPU Return    : {ret_val}")

def cmd_compare(cpp_file: str):
    zrip = load_state()
    trad = StandardClang18Pipeline()

    m_trad = trad.compile_and_link([cpp_file], ELF_TRAD)
    m_zrip = zrip.incremental_patch(cpp_file, ELF_ZRIP)
    save_state(zrip)

    ret_trad = execute_elf64_on_cpu(ELF_TRAD)
    ret_zrip = execute_elf64_on_cpu(ELF_ZRIP)
    speedup = m_trad["total_ms"] / max(m_zrip["total_ms"], 0.001)

    print(f"=== Side-by-Side Comparison on {cpp_file} ===")
    print(f"  Without ZRIP (Clang 18 + LLD): {m_trad['total_ms']:7.2f} ms (Compile: {m_trad['compile_ms']:.2f} ms | LLD Link: {m_trad['link_ms']:.2f} ms)")
    print(f"  With ZRIP    (In-Place Patch): {m_zrip['total_ms']:7.2f} ms (Prune: {m_zrip['prune_ms']:.2f} ms | Clang Delta: {m_zrip['clang_delta_ms']:.2f} ms | ELF64 Patch: {m_zrip['patch_ms']:.2f} ms)")
    print(f"  Patch Mechanism              : {m_zrip['actions']}")
    print(f"  CPU Execution Return Value   : Without ZRIP = {ret_trad} | With ZRIP = {ret_zrip} ({'EXACT MATCH' if ret_trad == ret_zrip else 'MISMATCH!'})")
    print(f"  Total Speedup                : {speedup:.1f}x faster (Linker step: {m_trad['link_ms']/max(m_zrip['patch_ms'], 0.001):.1f}x faster)")

def print_help():
    print("""ZRIP Interactive CLI — Usage:
  python zrip_cli.py init                    # Initialize C++20 STL project & build baseline ELF64 binary
  python zrip_cli.py patch <file.cpp>        # Incrementally compile & patch <file.cpp> in-place with ZRIP
  python zrip_cli.py compare <file.cpp>      # Compare Standard Clang 18 + LLD vs. ZRIP on your edit in <file.cpp>
  python zrip_cli.py suite                   # Run full CL1-CL6 (Clang 18 STL) & TC01-TC12 (12 Edge-Case) suites
""")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print_help()
        sys.exit(0)
    cmd = sys.argv[1].lower()
    if cmd == "init":
        cmd_init()
    elif cmd == "patch" and len(sys.argv) >= 3:
        cmd_patch(sys.argv[2])
    elif cmd == "compare" and len(sys.argv) >= 3:
        cmd_compare(sys.argv[2])
    elif cmd == "suite":
        print("--- Running Experiment Set A: Upstream Clang 18.1.6 + LLD 18.1.6 (CL1-CL6) ---")
        run_clang18_benchmarks()
        print("\n--- Running Experiment Set B: Resident Single-Pass TPDE & 12 Edge-Cases (TC01-TC12) ---")
        run_v1_suite()
    else:
        print_help()
