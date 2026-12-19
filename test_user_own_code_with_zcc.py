#!/usr/bin/env python3
"""
test_user_own_code_with_zcc.py
End-to-End Verification of `zcc.py` on an Unmodified External User C++20 Codebase ("Bring Your Own Code").

Key properties of the user codebase tested here:
  - Standard `int main()` entry point (NO `rt_shim.cpp`, NO `run_entry`, NO `_start` written by the user)
  - Zero `__attribute__((aligned(64)))` annotations in the user's source code
  - Custom header directory (`-I./include`) and `-DENABLE_AUDIT=1` compiler flags
  - Custom `struct OrderQuote`, C++ `class RiskLimits` with out-of-line method `RiskLimits::evaluate_exposure`,
    `bool`, `uint32_t`, `int`, `constexpr`, and `#define` macros
"""

import os
import shutil
import subprocess
from zrip_clang18_elf_engine import SCRATCH_DIR, execute_elf64_on_cpu

USER_PROJ_DIR = os.path.join(SCRATCH_DIR, "user_own_cpp_project")
ZCC_SCRIPT    = os.path.join(SCRATCH_DIR, "zcc.py")
ZCC_CACHE     = os.path.join(SCRATCH_DIR, ".zcc_cache")


def run_zcc(args):
    cmd = ["python", ZCC_SCRIPT] + args
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"zcc failed ({' '.join(args)}):\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}")
    return res.stdout.strip()


def write_user_project(
    leverage_const: int = 5,
    extra_struct_field: bool = False,
    matcher_variant: str = "base"
):
    inc_dir = os.path.join(USER_PROJ_DIR, "include")
    src_dir = os.path.join(USER_PROJ_DIR, "src")
    bld_dir = os.path.join(USER_PROJ_DIR, "build")
    os.makedirs(inc_dir, exist_ok=True)
    os.makedirs(src_dir, exist_ok=True)
    os.makedirs(bld_dir, exist_ok=True)

    venue_field = "    int venue_tag;\n" if extra_struct_field else ""
    with open(os.path.join(inc_dir, "trading_types.h"), "w", encoding="utf-8") as f:
        f.write(f"""#pragma once
#include <stdint.h>

#define FEE_BPS 2
constexpr int kMaxLeverage = {leverage_const};

struct OrderQuote {{
    int price_ticks;
    int quantity;
    int side;
{venue_field}}};

class RiskLimits {{
public:
    int base_limit;
    explicit RiskLimits(int lim) : base_limit(lim) {{}}
    int evaluate_exposure(int notional, int active_positions) const;
}};

int match_limit_order(int bid_ticks, int ask_ticks, int qty);
int compute_maker_rebate(int qty);
int validate_tick_band(int price_ticks);
int compute_portfolio_var(int exposure);
""")

    if matcher_variant == "base":
        match_body = """int match_limit_order(int bid_ticks, int ask_ticks, int qty) {
    if (bid_ticks < ask_ticks) return 0;
    return (bid_ticks - ask_ticks + 1) * qty - FEE_BPS;
}"""
        method_body = """int RiskLimits::evaluate_exposure(int notional, int active_positions) const {
    return (notional / base_limit) + active_positions;
}"""
    elif matcher_variant == "edit_1line":
        match_body = """int match_limit_order(int bid_ticks, int ask_ticks, int qty) {
    if (bid_ticks < ask_ticks) return 0;
    return (bid_ticks - ask_ticks + 5) * qty - FEE_BPS;
}"""
        method_body = """int RiskLimits::evaluate_exposure(int notional, int active_positions) const {
    return (notional / base_limit) + active_positions;
}"""
    elif matcher_variant == "expand_method":
        match_body = """int match_limit_order(int bid_ticks, int ask_ticks, int qty) {
    if (bid_ticks < ask_ticks) return 0;
    return (bid_ticks - ask_ticks + 5) * qty - FEE_BPS;
}"""
        method_body = """int RiskLimits::evaluate_exposure(int notional, int active_positions) const {
    volatile int acc = (notional / base_limit) + active_positions;
    for (int i = 1; i <= 6; ++i) {
        acc += (notional ^ (i * 7)) & 15;
    }
    return acc;
}"""

    with open(os.path.join(src_dir, "order_matcher.cpp"), "w", encoding="utf-8") as f:
        f.write(f"""#include "trading_types.h"

int compute_maker_rebate(int qty) {{
    return qty * 3;
}}

int validate_tick_band(int price_ticks) {{
    return (price_ticks > 0 && price_ticks < 100000) ? 10 : 0;
}}

{match_body}

{method_body}
""")

    with open(os.path.join(src_dir, "risk_engine.cpp"), "w", encoding="utf-8") as f:
        f.write("""#include "trading_types.h"

int unused_risk_helper_a(int x) { return x + 11; }
int unused_risk_helper_b(int x) { return x * 4; }

int compute_portfolio_var(int exposure) {
    return exposure * kMaxLeverage + sizeof(OrderQuote);
}
""")

    with open(os.path.join(src_dir, "main.cpp"), "w", encoding="utf-8") as f:
        f.write("""#include "trading_types.h"

int main() {
    RiskLimits risk(10);
    int fill = match_limit_order(105, 100, 4);        // base: (5+1)*4 - 2 = 22
    int rebate = compute_maker_rebate(4);             // 12
    int valid = validate_tick_band(105);              // 10
    int exp_score = risk.evaluate_exposure(50, 3);    // base: 5 + 3 = 8
    int var_score = compute_portfolio_var(6);         // base: 6*5 + 12 = 42
    return fill + rebate + valid + exp_score + var_score; // base total = 94
}
""")


def verify_user_own_code_workflow():
    if os.path.exists(USER_PROJ_DIR):
        shutil.rmtree(USER_PROJ_DIR)
    if os.path.exists(ZCC_CACHE):
        shutil.rmtree(ZCC_CACHE)

    inc = os.path.join(USER_PROJ_DIR, "include")
    src = os.path.join(USER_PROJ_DIR, "src")
    bld = os.path.join(USER_PROJ_DIR, "build")
    elf_out = os.path.join(bld, "trading_app.elf")
    clean_elf = os.path.join(bld, "trading_app_clean.elf")

    print("=== Testing `zcc.py` on External Unmodified User C++20 Project (`int main()`, classes, structs, `-I./include`) ===")

    # 1. BYO1: Cold Baseline Build
    write_user_project(leverage_const=5, extra_struct_field=False, matcher_variant="base")
    out1 = run_zcc(["-I", inc, "-DENABLE_AUDIT=1", "-c", os.path.join(src, "order_matcher.cpp"), "-o", os.path.join(bld, "order_matcher.o")])
    out2 = run_zcc(["-I", inc, "-DENABLE_AUDIT=1", "-c", os.path.join(src, "risk_engine.cpp"),   "-o", os.path.join(bld, "risk_engine.o")])
    out3 = run_zcc(["-I", inc, "-DENABLE_AUDIT=1", "-c", os.path.join(src, "main.cpp"),          "-o", os.path.join(bld, "main.o")])
    out_link1 = run_zcc([
        os.path.join(bld, "order_matcher.o"),
        os.path.join(bld, "risk_engine.o"),
        os.path.join(bld, "main.o"),
        "-o", elf_out
    ])
    ret1 = execute_elf64_on_cpu(elf_out)
    assert ret1 == 94, f"BYO1 expected 94, got {ret1}"
    print(f"  [BYO1: Cold Baseline Build (`int main()`, 0 user shims)] -> Return = {ret1} (Exact == 94)\n"
          f"         {out_link1}")

    # 2. BYO2: 1-Line Edit Inside `src/order_matcher.cpp` (`match_limit_order`)
    write_user_project(leverage_const=5, extra_struct_field=False, matcher_variant="edit_1line")
    out_c2 = run_zcc(["-I", inc, "-DENABLE_AUDIT=1", "-c", os.path.join(src, "order_matcher.cpp"), "-o", os.path.join(bld, "order_matcher.o")])
    out_l2 = run_zcc([
        os.path.join(bld, "order_matcher.o"),
        os.path.join(bld, "risk_engine.o"),
        os.path.join(bld, "main.o"),
        "-o", elf_out
    ])
    ret2 = execute_elf64_on_cpu(elf_out)
    assert "3 pruned" in out_c2 and "In-Place ELF64 Patch" in out_l2
    assert ret2 == 110, f"BYO2 expected 110, got {ret2}"
    print(f"  [BYO2: 1-Line Edit in `order_matcher.cpp`] -> Return = {ret2} (Exact == 110)\n"
          f"         {out_c2}\n         {out_l2}")

    # 3. BYO3: Out-of-Line C++ Class Method `RiskLimits::evaluate_exposure` Outgrows Slot -> `.text.patch` Cave
    write_user_project(leverage_const=5, extra_struct_field=False, matcher_variant="expand_method")
    out_c3 = run_zcc(["-I", inc, "-DENABLE_AUDIT=1", "-c", os.path.join(src, "order_matcher.cpp"), "-o", os.path.join(bld, "order_matcher.o")])
    out_l3 = run_zcc([
        os.path.join(bld, "order_matcher.o"),
        os.path.join(bld, "risk_engine.o"),
        os.path.join(bld, "main.o"),
        "-o", elf_out
    ])
    ret3 = execute_elf64_on_cpu(elf_out)
    # Verify differential parity against `--export-clean` full LLD link!
    run_zcc([
        "--export-clean",
        os.path.join(bld, "order_matcher.o"),
        os.path.join(bld, "risk_engine.o"),
        os.path.join(bld, "main.o"),
        "-o", clean_elf
    ])
    ret3_clean = execute_elf64_on_cpu(clean_elf)
    assert ret3 == ret3_clean, f"BYO3 differential mismatch: patched={ret3} vs clean={ret3_clean}"
    print(f"  [BYO3: Class Method `RiskLimits::evaluate_exposure` Expansion to `.text.patch`] -> Return = {ret3} == Clean LLD {ret3_clean}\n"
          f"         {out_c3}\n         {out_l3}")

    # 4. BYO4: Shared Header `constexpr kMaxLeverage` Edit (`5 -> 10`) in `include/trading_types.h` (`.cpp` files untouched!)
    write_user_project(leverage_const=10, extra_struct_field=False, matcher_variant="expand_method")
    out_c4_a = run_zcc(["-I", inc, "-DENABLE_AUDIT=1", "-c", os.path.join(src, "order_matcher.cpp"), "-o", os.path.join(bld, "order_matcher.o")])
    out_c4_b = run_zcc(["-I", inc, "-DENABLE_AUDIT=1", "-c", os.path.join(src, "risk_engine.cpp"),   "-o", os.path.join(bld, "risk_engine.o")])
    out_l4 = run_zcc([
        os.path.join(bld, "order_matcher.o"),
        os.path.join(bld, "risk_engine.o"),
        os.path.join(bld, "main.o"),
        "-o", elf_out
    ])
    ret4 = execute_elf64_on_cpu(elf_out)
    assert "0 functions changed" in out_c4_a and "compute_portfolio_var" in out_c4_b
    assert ret4 == ret3 + 30, f"BYO4 expected {ret3 + 30}, got {ret4}"
    print(f"  [BYO4: Header `constexpr` Edit (`trading_types.h` only)] -> Return = {ret4} (Exact == {ret3 + 30})\n"
          f"         {out_c4_a}\n         {out_c4_b}\n         {out_l4}")

    # 5. BYO5: Shared Header `struct OrderQuote` ABI Layout Change (`12B -> 16B`) -> Automatic Tier-2 Fallback
    write_user_project(leverage_const=10, extra_struct_field=True, matcher_variant="expand_method")
    out_c5 = run_zcc(["-I", inc, "-DENABLE_AUDIT=1", "-c", os.path.join(src, "risk_engine.cpp"), "-o", os.path.join(bld, "risk_engine.o")])
    out_l5 = run_zcc([
        os.path.join(bld, "order_matcher.o"),
        os.path.join(bld, "risk_engine.o"),
        os.path.join(bld, "main.o"),
        "-o", elf_out
    ])
    ret5 = execute_elf64_on_cpu(elf_out)
    assert "Baseline LLD 18.1.6 Link" in out_l5 and ret5 == ret4 + 4
    print(f"  [BYO5: Header `struct OrderQuote` ABI Mutation (`12B -> 16B` Tier-2 Fallback)] -> Return = {ret5} (Exact == {ret4 + 4})\n"
          f"         {out_l5}")

    print("\nALL 5 BRING-YOUR-OWN-CODE (`BYO1–BYO5`) USER PROJECT WORKFLOW TESTS PASSED!")


if __name__ == "__main__":
    verify_user_own_code_workflow()
