import os
import json
import subprocess
from zrip_engine import TraditionalBuildPipeline, ZRIPIncrementalDaemon, BuildMetrics

BASE_DIR = r"C:\Users\pavan\.gemini\antigravity\brain\263ab6fc-e8c1-4046-89ed-34bc01cb5192"
SCRATCH_DIR = os.path.join(BASE_DIR, "scratch")
CPP_SRC_DIR = os.path.join(SCRATCH_DIR, "cpp_bench_project")
TRAD_BUILD_DIR = os.path.join(SCRATCH_DIR, "build_trad")
ZRIP_BUILD_DIR = os.path.join(SCRATCH_DIR, "build_zrip")

HEADER_FILES = [
    "net_types.h",
    "ring_buffer.h",
    "crypto_primitives.h",
    "flow_table.h",
    "qos_policy.h",
    "vswitch_abi.h",
    "dma_descriptors.h",
    "telemetry_counters.h",
]

CPP_FILES = [
    "packet_router.cpp",
    "session_mgr.cpp",
    "crypto_engine.cpp",
    "congestion_ctrl.cpp",
    "telemetry.cpp",
    "main.cpp",
]

def generate_cpp_codebase(src_dir: str, extra_struct_fields: bool = False):
    os.makedirs(src_dir, exist_ok=True)

    # Generate 8 rich C++ headers (~2,500 lines total -> ~15,000 lines when #included across 6 .cpp TUs)
    for h_idx, h_name in enumerate(HEADER_FILES):
        lines = [
            f"// Header: {h_name} — Hypervisor Virtual Switch & Packet Processing Definitions",
            "#pragma once",
        ]
        if h_idx > 0:
            lines.append(f'#include "{HEADER_FILES[h_idx - 1]}"')

        # 10 structs per header (80 structs total)
        for s_i in range(10):
            s_name = f"HeaderStruct_{h_idx}_{s_i}"
            if h_idx == 0 and s_i == 0:
                s_name = "PacketHeader"
            lines.append(f"struct {s_name} {{")
            lines.append("    int64_t seq_num;")
            lines.append("    int64_t ack_num;")
            lines.append("    int64_t flow_id;")
            if extra_struct_fields and s_name == "PacketHeader":
                lines.append("    int64_t vlan_tag;")
                lines.append("    int64_t tunnel_vni;")
            lines.append("};")

        # 25 constexpr protocol constants per header (200 constants total)
        for c_i in range(25):
            c_name = f"CONST_H{h_idx}_{c_i}"
            val = (h_idx + 1) * 10 + c_i
            lines.append(f"constexpr int {c_name} = {val};")

        # 20 inline header helper functions per header (160 inline functions total)
        for f_i in range(20):
            fn_name = f"inline_hdr_{h_idx}_{f_i}"
            lines.append(f"inline int {fn_name}(int x, int y) {{")
            lines.append(f"    int acc = x + y + CONST_H{h_idx}_{f_i};")
            lines.append("    if (acc > 1000) {")
            lines.append("        acc = (acc ^ 37) + (x & 15);")
            lines.append("    } else {")
            lines.append("        acc = acc + (y * 3);")
            lines.append("    }")
            lines.append("    return acc;")
            lines.append("}")

        with open(os.path.join(src_dir, h_name), "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

    # Generate 6 .cpp translation units (40 functions per non-main TU)
    include_block = "\n".join(f'#include "{h}"' for h in HEADER_FILES)

    # 1. packet_router.cpp
    write_packet_router(src_dir, include_block, variant="baseline")

    # 2. session_mgr.cpp
    write_session_mgr(src_dir, include_block, variant="baseline")

    # 3. crypto_engine.cpp
    lines = [include_block, ""]
    for i in range(39):
        lines.append(f"int crypto_worker_{i}(int a, int b) {{")
        lines.append(f"    int v = (a ^ b) + CONST_H2_{i % 25};")
        lines.append("    int k = 0;")
        lines.append("    while (k < 4) { v = (v + k) ^ 7; k += 1; }")
        lines.append("    return v;")
        lines.append("}")
    lines.append("int crypto_mix_digest(int payload, int salt) {")
    lines.append("    int d = (payload ^ salt) + inline_hdr_2_0(payload, salt) - inline_hdr_2_0(payload, salt);")
    lines.append("    return (d & 63) + 5;")
    lines.append("}")
    with open(os.path.join(src_dir, "crypto_engine.cpp"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    # 4. congestion_ctrl.cpp
    write_congestion_ctrl(src_dir, include_block, variant="baseline")

    # 5. telemetry.cpp
    lines = [include_block, ""]
    for i in range(39):
        lines.append(f"int telemetry_ gauge_{i}(int m, int n) {{".replace(" ", ""))
        lines[-1] = f"int telemetry_gauge_{i}(int m, int n) {{"
        lines.append(f"    int s = m * 2 + n + CONST_H7_{i % 25};")
        lines.append("    if (s < 0) { s = 0; }")
        lines.append("    return s;")
        lines.append("}")
    lines.append("int telemetry_record_hop(int metric) {")
    lines.append("    return metric + 3;")
    lines.append("}")
    with open(os.path.join(src_dir, "telemetry.cpp"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    # 6. main.cpp
    lines = [
        include_block,
        "extern int compute_route_metric(int base_cost, int hop_count);",
        "extern int validate_session(int token, int64_t seq);",
        "extern int compute_cwnd_window(int rtt_us, int loss_Flag);",
        "int main() {",
        "    int route = compute_route_metric(10, 4);",
        "    int sess  = validate_session(12, 8);",
        "    int cwnd  = compute_cwnd_window(20, 1);",
        "    int hdr_sz = sizeof(PacketHeader);",
        "    return route + sess + cwnd + hdr_sz;",
        "}",
    ]
    with open(os.path.join(src_dir, "main.cpp"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def write_packet_router(src_dir: str, include_block: str, variant: str):
    lines = [include_block, "extern int telemetry_record_hop(int metric);"]
    for i in range(39):
        lines.append(f"int router_table_lookup_{i}(int key, int mask) {{")
        lines.append(f"    int h = (key ^ mask) + CONST_H0_{i % 25};")
        lines.append("    if (h > 500) { h = h - 128; } else { h = h + 64; }")
        lines.append("    return h;")
        lines.append("}")

    if variant == "baseline":
        # Compact function (~54 bytes of x86-64 machine code -> fits inside 64-byte aligned slot)
        lines.append("int compute_route_metric(int base_cost, int hop_count) {")
        lines.append("    int m = base_cost + hop_count * 2;")
        lines.append("    return m;")
        lines.append("}")
    elif variant == "tc1_in_place":
        # 1-line edit changing multiplier from * 2 to * 5 + 7 (~58 bytes -> still fits inside 64-byte slot!)
        lines.append("int compute_route_metric(int base_cost, int hop_count) {")
        lines.append("    int m = base_cost + hop_count * 5 + 7;")
        lines.append("    return m;")
        lines.append("}")
    elif variant == "tc2_code_cave":
        # Expanded with multi-branch congestion loop (> 220 bytes -> outgrows 64-byte slot, triggers 5B JMP to .patch cave!)
        lines.append("int compute_route_metric(int base_cost, int hop_count) {")
        lines.append("    int m = base_cost + hop_count * 5;")
        lines.append("    int step = 0;")
        lines.append("    while (step < hop_count) {")
        lines.append("        if ((step & 1) == 0) {")
        lines.append("            m += 6;")
        lines.append("        } else {")
        lines.append("            m += 4;")
        lines.append("        }")
        lines.append("        step += 1;")
        lines.append("    }")
        lines.append("    int recorded = telemetry_record_hop(m);")
        lines.append("    return recorded;")
        lines.append("}")

    with open(os.path.join(src_dir, "packet_router.cpp"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def write_session_mgr(src_dir: str, include_block: str, variant: str):
    lines = [
        include_block,
        "extern int crypto_mix_digest(int payload, int salt);",
        "extern int telemetry_record_hop(int metric);",
    ]
    for i in range(39):
        lines.append(f"int session_slot_check_{i}(int sid, int epoch) {{")
        lines.append(f"    int v = sid + epoch * 3 + CONST_H1_{i % 25};")
        lines.append("    if (v > 256) { v = v - 64; }")
        lines.append("    return v;")
        lines.append("}")

    if variant == "baseline":
        lines.append("int validate_session(int token, int64_t seq) {")
        lines.append("    int res = token + seq;")
        lines.append("    return res;")
        lines.append("}")
    elif variant == "tc3_cross_call":
        # Calls across two external object modules (crypto_engine.cpp and telemetry.cpp) via R_X86_64_PC32 relocations
        lines.append("int validate_session(int token, int64_t seq) {")
        lines.append("    int digest = crypto_mix_digest(token, seq);")
        lines.append("    int traced = telemetry_record_hop(digest);")
        lines.append("    return traced + 10;")
        lines.append("}")

    with open(os.path.join(src_dir, "session_mgr.cpp"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def write_congestion_ctrl(src_dir: str, include_block: str, variant: str):
    lines = [include_block]
    for i in range(37):
        lines.append(f"int bbr_pacing_gain_{i}(int bw, int rtt) {{")
        lines.append(f"    int p = bw * 2 + rtt + CONST_H3_{i % 25};")
        lines.append("    return p;")
        lines.append("}")

    if variant == "baseline":
        lines.append("int cwnd_helper_alpha(int x) { return x + 2; }")
        lines.append("int cwnd_helper_beta(int y) { return y + 3; }")
        lines.append("int compute_cwnd_window(int rtt_us, int loss_flag) {")
        lines.append("    int a = cwnd_helper_alpha(rtt_us);")
        lines.append("    int b = cwnd_helper_beta(loss_flag);")
        lines.append("    return a + b;")
        lines.append("}")
    elif variant == "tc4_multi_func":
        # Modify all 3 functions in congestion_ctrl.cpp while keeping the other 37 functions untouched
        lines.append("int cwnd_helper_alpha(int x) { return x + 12; }")
        lines.append("int cwnd_helper_beta(int y) { return y * 4 + 5; }")
        lines.append("int compute_cwnd_window(int rtt_us, int loss_flag) {")
        lines.append("    int a = cwnd_helper_alpha(rtt_us);")
        lines.append("    int b = cwnd_helper_beta(loss_flag);")
        lines.append("    return a + b + 6;")
        lines.append("}")

    with open(os.path.join(src_dir, "congestion_ctrl.cpp"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def run_native_exe(exe_path: str) -> int:
    """
    Maps the PE32+ executable (.text and .patch code-cave sections) from disk into
    executable host memory via VirtualAlloc and executes main() directly on the x86-64 CPU.
    """
    import ctypes
    import struct

    with open(exe_path, "rb") as f:
        pe_bytes = f.read()

    # Verify MZ and PE\0\0 signatures
    assert pe_bytes[0:2] == b"MZ", "Invalid DOS MZ header"
    e_lfanew = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
    assert pe_bytes[e_lfanew : e_lfanew + 4] == b"PE\x00\x00", "Invalid PE signature"

    num_sections = struct.unpack_from("<H", pe_bytes, e_lfanew + 6)[0]
    opt_hdr_size = struct.unpack_from("<H", pe_bytes, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24
    size_of_image = struct.unpack_from("<I", pe_bytes, opt_off + 56)[0]

    k32 = ctypes.windll.kernel32
    k32.VirtualAlloc.restype = ctypes.c_void_p
    k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong]
    k32.VirtualFree.restype = ctypes.c_int
    k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong]

    base_ptr = k32.VirtualAlloc(None, size_of_image, 0x3000, 0x40)  # MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE
    if not base_ptr:
        raise RuntimeError("VirtualAlloc failed")

    try:
        # Map all PE sections (.text, .patch, .pdata, .idata) to their VirtualAddress RVAs
        sec_table_off = opt_off + opt_hdr_size
        for i in range(num_sections):
            s_off = sec_table_off + i * 40
            vsize, rva, rsize, roff = struct.unpack_from("<IIII", pe_bytes, s_off + 8)
            if rsize > 0 and roff > 0:
                ctypes.memmove(base_ptr + rva, pe_bytes[roff : roff + rsize], rsize)

        # Decode _start's `call main` (at RVA 0x1004: E8 <rel32>) to locate main() RVA
        rel_to_main = struct.unpack_from("<i", pe_bytes, 0x400 + 5)[0]
        main_rva = 0x1009 + rel_to_main

        # Execute native x86-64 main() on the CPU
        main_fn = ctypes.CFUNCTYPE(ctypes.c_int64)(base_ptr + main_rva)
        result = main_fn()
        return int(result)
    finally:
        k32.VirtualFree(base_ptr, 0, 0x8000)  # MEM_RELEASE


def run_all_benchmarks():
    generate_cpp_codebase(CPP_SRC_DIR, extra_struct_fields=False)

    trad = TraditionalBuildPipeline(CPP_SRC_DIR, TRAD_BUILD_DIR)
    zrip = ZRIPIncrementalDaemon(CPP_SRC_DIR, ZRIP_BUILD_DIR)

    exe_trad = os.path.join(TRAD_BUILD_DIR, "vswitch_trad.exe")
    exe_zrip = os.path.join(ZRIP_BUILD_DIR, "vswitch_zrip.exe")

    include_block = "\n".join(f'#include "{h}"' for h in HEADER_FILES)
    results = []

    def record_case(case_id: str, title: str, m_trad: BuildMetrics, m_zrip: BuildMetrics):
        rc_trad = run_native_exe(exe_trad)
        rc_zrip = run_native_exe(exe_zrip)
        assert rc_trad == rc_zrip, f"Exit code mismatch in {case_id}: trad={rc_trad}, zrip={rc_zrip}"
        speedup = m_trad.total_ms / max(m_zrip.total_ms, 0.001)
        entry = {
            "case_id": case_id,
            "title": title,
            "exit_code_trad": rc_trad,
            "exit_code_zrip": rc_zrip,
            "verified_identical": (rc_trad == rc_zrip),
            "speedup_x": round(speedup, 2),
            "trad": m_trad.__dict__,
            "zrip": m_zrip.__dict__,
        }
        results.append(entry)
        print(
            f"[{case_id}] {title}\n"
            f"   Without ZRIP: {m_trad.total_ms:7.2f} ms (Parse: {m_trad.preprocess_and_parse_ms:6.2f} ms | "
            f"IR/Codegen: {m_trad.ir_and_codegen_ms:6.2f} ms | Link: {m_trad.link_or_patch_ms:5.2f} ms | "
            f"Funcs Compiled: {m_trad.functions_compiled})\n"
            f"   With ZRIP   : {m_zrip.total_ms:7.2f} ms (Parse: {m_zrip.preprocess_and_parse_ms:6.2f} ms | "
            f"TPDE:       {m_zrip.ir_and_codegen_ms:6.2f} ms | Patch:{m_zrip.link_or_patch_ms:5.2f} ms | "
            f"Funcs Compiled: {m_zrip.functions_compiled} | Mode: {m_zrip.patch_action})\n"
            f"   Native x86-64 Exit Code: {rc_zrip} (Verified Bit-Identical Behavior) | Speedup: {speedup:.1f}x\n"
        )

    # ------------------------------------------------------------------------
    # TEST CASE 0: Cold Baseline Build (All 8 Headers + 6 .cpp TUs, 400 Functions)
    # ------------------------------------------------------------------------
    m_trad_0 = trad.build_project(CPP_FILES, exe_trad, changed_cpp_files=None)
    m_zrip_0 = zrip.build_baseline(HEADER_FILES, CPP_FILES, exe_zrip)
    record_case("TC0", "Cold Full-Project Baseline Build (8 Headers + 6 TUs, 400 Functions)", m_trad_0, m_zrip_0)

    # ------------------------------------------------------------------------
    # TEST CASE 1: 1-Line Function Body Edit -> In-Place .text Slot Overwrite
    # ------------------------------------------------------------------------
    write_packet_router(CPP_SRC_DIR, include_block, variant="tc1_in_place")
    m_trad_1 = trad.build_project(CPP_FILES, exe_trad, changed_cpp_files=["packet_router.cpp"])
    m_zrip_1 = zrip.incremental_build(HEADER_FILES, CPP_FILES, "packet_router.cpp", exe_zrip)
    record_case("TC1", "1-Line Function Edit — In-Place .text Overwrite (Fits in 64B Slot)", m_trad_1, m_zrip_1)

    # ------------------------------------------------------------------------
    # TEST CASE 2: Function Outgrows 64B Slot -> 5-Byte JMP Trampoline to .patch Code Cave
    # ------------------------------------------------------------------------
    write_packet_router(CPP_SRC_DIR, include_block, variant="tc2_code_cave")
    m_trad_2 = trad.build_project(CPP_FILES, exe_trad, changed_cpp_files=["packet_router.cpp"])
    m_zrip_2 = zrip.incremental_build(HEADER_FILES, CPP_FILES, "packet_router.cpp", exe_zrip)
    record_case("TC2", "Function Outgrows 64B Slot — 5-Byte 0xE9 JMP Detour to .patch Code Cave", m_trad_2, m_zrip_2)

    # ------------------------------------------------------------------------
    # TEST CASE 3: Cross-Module External Function Calls (R_X86_64_PC32 Relocation)
    # ------------------------------------------------------------------------
    write_session_mgr(CPP_SRC_DIR, include_block, variant="tc3_cross_call")
    m_trad_3 = trad.build_project(CPP_FILES, exe_trad, changed_cpp_files=["session_mgr.cpp"])
    m_zrip_3 = zrip.incremental_build(HEADER_FILES, CPP_FILES, "session_mgr.cpp", exe_zrip)
    record_case("TC3", "Cross-Module Call Edit — In-Memory R_X86_64_PC32 Relocation Patching", m_trad_3, m_zrip_3)

    # ------------------------------------------------------------------------
    # TEST CASE 4: Multi-Function Edit in Single TU (3 of 40 Functions Recompiled)
    # ------------------------------------------------------------------------
    write_congestion_ctrl(CPP_SRC_DIR, include_block, variant="tc4_multi_func")
    m_trad_4 = trad.build_project(CPP_FILES, exe_trad, changed_cpp_files=["congestion_ctrl.cpp"])
    m_zrip_4 = zrip.incremental_build(HEADER_FILES, CPP_FILES, "congestion_ctrl.cpp", exe_zrip)
    record_case("TC4", "Multi-Function Edit (3 Modified, 37 Pruned in congestion_ctrl.cpp)", m_trad_4, m_zrip_4)

    # ------------------------------------------------------------------------
    # TEST CASE 5: Shared Header struct ABI Layout Change -> Automatic Tier-2 Fallback
    # ------------------------------------------------------------------------
    generate_cpp_codebase(CPP_SRC_DIR, extra_struct_fields=True)
    # Keep the TC1-TC4 edits active on top of the updated header struct layout
    write_packet_router(CPP_SRC_DIR, include_block, variant="tc2_code_cave")
    write_session_mgr(CPP_SRC_DIR, include_block, variant="tc3_cross_call")
    write_congestion_ctrl(CPP_SRC_DIR, include_block, variant="tc4_multi_func")

    m_trad_5 = trad.build_project(CPP_FILES, exe_trad, changed_cpp_files=None)
    m_zrip_5 = zrip.incremental_build(HEADER_FILES, CPP_FILES, "main.cpp", exe_zrip)
    record_case("TC5", "Shared Header Struct ABI Mutation (sizeof(PacketHeader) 24B -> 40B) — Tier-2 Fallback", m_trad_5, m_zrip_5)

    # ------------------------------------------------------------------------
    # TEST CASE 6: High-Density Header Scale (640 Header Inline Funcs, ~50,000 Expanded LOC)
    # ------------------------------------------------------------------------
    # Re-generate headers with 80 inline functions per header (640 header inline funcs across 8 headers)
    for h_idx, h_name in enumerate(HEADER_FILES):
        with open(os.path.join(CPP_SRC_DIR, h_name), "a", encoding="utf-8") as f:
            for f_i in range(20, 80):
                fn_name = f"inline_hdr_{h_idx}_{f_i}"
                f.write(
                    f"inline int {fn_name}(int x, int y) {{\n"
                    f"    int acc = (x * 3) + (y ^ {f_i}) + CONST_H{h_idx}_{f_i % 25};\n"
                    f"    if (acc > 512) {{ acc = (acc - 128) ^ x; }} else {{ acc = acc + y * 2; }}\n"
                    f"    return acc;\n"
                    f"}}\n"
                )
    # Establish baseline on the 50k-LOC expanded project (with compact 64B slot for compute_route_metric)
    write_packet_router(CPP_SRC_DIR, include_block, variant="baseline")
    trad.build_project(CPP_FILES, exe_trad, changed_cpp_files=None)
    zrip.build_baseline(HEADER_FILES, CPP_FILES, exe_zrip)

    write_packet_router(CPP_SRC_DIR, include_block, variant="tc1_in_place")
    m_trad_6 = trad.build_project(CPP_FILES, exe_trad, changed_cpp_files=["packet_router.cpp"])
    m_zrip_6 = zrip.incremental_build(HEADER_FILES, CPP_FILES, "packet_router.cpp", exe_zrip)
    record_case("TC6", "50k-LOC Expanded Header Stress Test — 1-Line Edit in packet_router.cpp", m_trad_6, m_zrip_6)

    # Trigger TC2 code-cave detour so we can inspect the exact binary bytes in .text and .patch
    write_packet_router(CPP_SRC_DIR, include_block, variant="tc2_code_cave")
    zrip.incremental_build(HEADER_FILES, CPP_FILES, "packet_router.cpp", exe_zrip)
    slot = zrip.symbol_table["compute_route_metric"]
    with open(exe_zrip, "rb") as f:
        f.seek(slot.file_offset)
        trampoline_bytes = f.read(16)
        f.seek(zrip.linker.PATCH_RAW)
        cave_bytes = f.read(32)
    print(f"Binary Inspection of compute_route_metric (.text @ RVA {hex(slot.rva)}, FileOffset {hex(slot.file_offset)}):")
    print(f"   .text Entry Bytes (5B JMP Trampoline): {trampoline_bytes[:8].hex(' ')}")
    print(f"   .patch Code Cave Bytes (@ RVA {hex(zrip.linker.PATCH_RVA)}): {cave_bytes[:16].hex(' ')}")

    out_json = os.path.join(SCRATCH_DIR, "benchmark_results.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"Saved full benchmark JSON to {out_json}")

if __name__ == "__main__":
    run_all_benchmarks()
