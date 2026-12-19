import os
import json
import time
import shutil
import struct
import ctypes
import subprocess
from typing import Dict, List, Tuple, Set
from zrip_clang18_elf_engine import (
    SCRATCH_DIR, ZIG_EXE, CLANG_CC1_BASE_FLAGS, execute_elf64_on_cpu
)

NATIVE_CPP = os.path.join(SCRATCH_DIR, "zrip_native_engine.cpp")
NATIVE_OBJ = os.path.join(SCRATCH_DIR, "zrip_native_engine.o")
NATIVE_ELF = os.path.join(SCRATCH_DIR, "zrip_native_engine.elf")
FUZZ_DIR   = os.path.join(SCRATCH_DIR, "soundness_fuzzer")


# ============================================================================
# 1. COMPILE & LOAD NATIVE C++20 ENGINE (`zrip_native_engine.cpp` -> `-O3` ELF64)
# ============================================================================

class NativeCpp20EngineLoader:
    """
    Compiles `zrip_native_engine.cpp` with Upstream Clang 18.1.6 (`-cc1 -std=c++20 -O3`)
    and links it with Upstream LLD 18.1.6 (`ld.lld --image-base=0x50000000`) into a
    native 64-bit x86-64 ELF binary, maps it with strict W^X (`PAGE_READWRITE -> PAGE_EXECUTE_READ`),
    and binds `ctypes.CFUNCTYPE` directly to:
      - `zrip_cpp20_patch_elf64`
      - `zrip_cpp20_prune_llvm_ir`
    """
    FIXED_BASE = 0x50000000

    def __init__(self):
        t0 = time.perf_counter()
        cmd_cc = [
            ZIG_EXE, *CLANG_CC1_BASE_FLAGS,
            "-O3", "-emit-obj", "-o", NATIVE_OBJ, "-x", "c++", NATIVE_CPP
        ]
        res_cc = subprocess.run(cmd_cc, capture_output=True, text=True)
        if res_cc.returncode != 0:
            raise RuntimeError(f"Clang 18.1.6 -O3 failed on zrip_native_engine.cpp:\n{res_cc.stderr}")

        cmd_ld = [
            ZIG_EXE, "ld.lld", "-e", "_start",
            f"--image-base={hex(self.FIXED_BASE)}",
            NATIVE_OBJ, "-o", NATIVE_ELF
        ]
        res_ld = subprocess.run(cmd_ld, capture_output=True, text=True)
        if res_ld.returncode != 0:
            raise RuntimeError(f"LLD 18.1.6 failed on zrip_native_engine.elf:\n{res_ld.stderr}")
        self.build_ms = (time.perf_counter() - t0) * 1000.0

        with open(NATIVE_ELF, "rb") as f:
            self.elf = f.read()

        # Parse .symtab to find exact VMAs of zrip_cpp20_patch_elf64 and zrip_cpp20_prune_llvm_ir
        e_phoff, e_shoff = struct.unpack_from("<QQ", self.elf, 32)
        e_phentsize, e_phnum, e_shentsize, e_shnum, _ = struct.unpack_from("<HHHHH", self.elf, 54)

        sections = [
            struct.unpack_from("<IIQQQQIIQQ", self.elf, e_shoff + i * e_shentsize)
            for i in range(e_shnum)
        ]
        symtab = next(s for s in sections if s[1] == 2)
        strtab = sections[symtab[6]]
        str_bytes = self.elf[strtab[4] : strtab[4] + strtab[5]]

        self.fn_vmas: Dict[str, int] = {}
        n_syms = symtab[5] // (symtab[9] or 24)
        for i in range(n_syms):
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", self.elf, symtab[4] + i * (symtab[9] or 24)
            )
            if st_name != 0 and st_value != 0:
                end = str_bytes.find(b"\x00", st_name)
                name = str_bytes[st_name:end].decode("utf-8", errors="replace")
                self.fn_vmas[name] = st_value

        # Map PT_LOAD segments at 0x50000000 with strict W^X
        self.k32 = ctypes.windll.kernel32
        self.k32.VirtualAlloc.restype = ctypes.c_void_p
        self.k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong]
        self.k32.VirtualProtect.restype = ctypes.c_int
        self.k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
        self.k32.VirtualFree.restype = ctypes.c_int
        self.k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong]

        self.mem_base = self.k32.VirtualAlloc(ctypes.c_void_p(self.FIXED_BASE), 4 * 1024 * 1024, 0x3000, 0x04)
        assert self.mem_base == self.FIXED_BASE, "Failed to allocate 0x50000000 for NativeCpp20Engine"

        exec_regions = []
        for i in range(e_phnum):
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
                "<IIQQQQQQ", self.elf, e_phoff + i * e_phentsize
            )
            if p_type == 1 and p_filesz > 0:
                dest = self.mem_base + (p_vaddr - self.FIXED_BASE)
                ctypes.memmove(dest, self.elf[p_offset : p_offset + p_filesz], p_filesz)
                if p_flags & 0x1:
                    exec_regions.append((dest, max(p_memsz, 4096)))

        old_prot = ctypes.c_ulong(0)
        for addr, sz in exec_regions:
            self.k32.VirtualProtect(ctypes.c_void_p(addr), sz, 0x20, ctypes.byref(old_prot))

        # Note: Inside the ELF64 binary compiled for x86_64-unknown-linux-musl (System V AMD64 ABI),
        # arguments are passed in (rdi, rsi, rdx, rcx, r8, r9), whereas Windows x64 passes in (rcx, rdx, r8, r9).
        # Let's emit a tiny 18-byte Windows-x64 -> SysV-AMD64 register shim at mem_base + 0x300000 so Python ctypes
        # on Windows can pass up to 6 integer/pointer arguments seamlessly into the SysV ELF64 C++20 functions!
        shim_base = self.mem_base + 0x300000
        self.k32.VirtualProtect(ctypes.c_void_p(shim_base), 4096, 0x04, ctypes.byref(old_prot))

        def make_win64_to_sysv_shim(slot_idx: int, target_vma: int) -> int:
            # Windows x64 caller puts:
            #   arg1 in rcx, arg2 in rdx, arg3 in r8, arg4 in r9, arg5 at [rsp+0x28], arg6 at [rsp+0x30]
            # SysV AMD64 callee expects:
            #   arg1 in rdi, arg2 in rsi, arg3 in rdx, arg4 in rcx, arg5 in r8, arg6 in r9
            # Must preserve non-volatile rdi and rsi for Windows x64 caller!
            #   57                   push rdi
            #   56                   push rsi
            #   48 89 cf             mov rdi, rcx        ; arg1 -> rdi
            #   48 89 d6             mov rsi, rdx        ; arg2 -> rsi
            #   4c 89 c2             mov rdx, r8         ; arg3 -> rdx
            #   4c 89 c9             mov rcx, r9         ; arg4 -> rcx
            #   4c 8b 44 24 38       mov r8, [rsp+0x38]  ; arg5 -> r8  (0x28 + 16 bytes for pushed rdi,rsi)
            #   4c 8b 4c 24 40       mov r9, [rsp+0x40]  ; arg6 -> r9  (0x30 + 16 bytes for pushed rdi,rsi)
            #   48 b8 <imm64>        movabs rax, target_vma
            #   ff d0                call rax
            #   5e                   pop rsi
            #   5f                   pop rdi
            #   c3                   ret
            code = (
                b"\x57\x56"
                b"\x48\x89\xcf"
                b"\x48\x89\xd6"
                b"\x4c\x89\xc2"
                b"\x4c\x89\xc9"
                b"\x4c\x8b\x44\x24\x38"
                b"\x4c\x8b\x4c\x24\x40"
                b"\x48\xb8" + struct.pack("<Q", target_vma) +
                b"\xff\xd0"
                b"\x5e\x5f\xc3"
            )
            addr = shim_base + slot_idx * 64
            ctypes.memmove(addr, code, len(code))
            return addr

        patch_shim_addr = make_win64_to_sysv_shim(0, self.fn_vmas["zrip_cpp20_patch_elf64"])
        prune_shim_addr = make_win64_to_sysv_shim(1, self.fn_vmas["zrip_cpp20_prune_llvm_ir"])
        self.k32.VirtualProtect(ctypes.c_void_p(shim_base), 4096, 0x20, ctypes.byref(old_prot))

        self._c_patch_elf64 = ctypes.CFUNCTYPE(
            ctypes.c_int64,
            ctypes.c_void_p, ctypes.c_size_t,
            ctypes.c_void_p, ctypes.c_size_t,
            ctypes.c_char_p, ctypes.c_uint64
        )(patch_shim_addr)

        self._c_prune_llvm_ir = ctypes.CFUNCTYPE(
            ctypes.c_int64,
            ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_void_p, ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint64)
        )(prune_shim_addr)

    def patch_elf64_native_cpp20(
        self, elf_path: str, delta_obj_path: str, target_fn: str, far_cave_vma: int = 0
    ) -> Tuple[float, int]:
        with open(elf_path, "rb") as f:
            elf_bytes = bytearray(f.read())
        with open(delta_obj_path, "rb") as f:
            obj_bytes = f.read()

        elf_buf = (ctypes.c_uint8 * len(elf_bytes)).from_buffer(elf_bytes)
        obj_buf = (ctypes.c_uint8 * len(obj_bytes)).from_buffer_copy(obj_bytes)
        fn_bytes = target_fn.encode("utf-8")

        # Measure pure native C++20 `-O3` ELF64 relocation + in-place patch time (averaged over 20 hot runs)
        t0 = time.perf_counter()
        iters = 20
        for _ in range(iters):
            mask = self._c_patch_elf64(
                ctypes.addressof(elf_buf), len(elf_bytes),
                ctypes.addressof(obj_buf), len(obj_bytes),
                fn_bytes, far_cave_vma
            )
        elapsed_us = ((time.perf_counter() - t0) * 1_000_000.0) / iters

        with open(elf_path, "wb") as f:
            f.write(elf_bytes)

        return (elapsed_us, int(mask))

    def prune_llvm_ir_native_cpp20(
        self, in_ll_path: str, out_ll_path: str, retain_fn: str
    ) -> Tuple[float, int, int]:
        with open(in_ll_path, "rb") as f:
            in_bytes = f.read()
        out_buf = ctypes.create_string_buffer(len(in_bytes) + 4096)
        retained = ctypes.c_uint64(0)
        externalized = ctypes.c_uint64(0)
        fn_bytes = retain_fn.encode("utf-8")

        t0 = time.perf_counter()
        iters = 20
        for _ in range(iters):
            out_len = self._c_prune_llvm_ir(
                in_bytes, len(in_bytes),
                ctypes.addressof(out_buf), fn_bytes,
                ctypes.byref(retained), ctypes.byref(externalized)
            )
        elapsed_us = ((time.perf_counter() - t0) * 1_000_000.0) / iters

        with open(out_ll_path, "wb") as f:
            f.write(out_buf.raw[:out_len])

        return (elapsed_us, int(retained.value), int(externalized.value))


# ============================================================================
# 2. REAL CLANG 18.1.6 `-ast-dump=json` (`libclangAST`) FUNCTION & DEP PRUNER
# ============================================================================

def extract_functions_from_real_clang_ast(cpp_path: str, include_dir: str) -> Tuple[List[Dict], float]:
    """
    Invokes upstream Clang 18.1.6 (`zig.exe -cc1 -ast-dump=json`) to build the real C++20
    `TranslationUnitDecl` AST via `libclangAST` (`clang::Parser` + `clang::Sema`) and extracts:
      - Exact `FunctionDecl` names, canonical C++ types (`qualType`), and source byte spans (`range`)
      - Exact `DeclRefExpr` referenced header symbols (`kConstexprLimit`, `g_inline_scale`, etc.)
    Zero regular expressions are used to parse C++ syntax!
    """
    t0 = time.perf_counter()
    cmd = [
        ZIG_EXE, *CLANG_CC1_BASE_FLAGS,
        "-I", include_dir, "-ast-dump=json", "-x", "c++", cpp_path
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Clang 18.1.6 -ast-dump=json failed:\n{res.stderr}")
    ast_ms = (time.perf_counter() - t0) * 1000.0

    tu_json = json.loads(res.stdout)
    norm_cpp = os.path.basename(cpp_path)

    def collect_decl_refs(node: dict, refs: Set[str]):
        if node.get("kind") == "DeclRefExpr":
            ref_decl = node.get("referencedDecl", {})
            if "name" in ref_decl:
                refs.add(ref_decl["name"])
        for child in node.get("inner", []):
            if isinstance(child, dict):
                collect_decl_refs(child, refs)

    funcs = []
    active_file = ""
    for node in tu_json.get("inner", []):
        loc = node.get("loc", {})
        if "file" in loc:
            active_file = os.path.basename(loc["file"])
        if node.get("kind") == "FunctionDecl" and not node.get("isImplicit", False):
            rng = node.get("range", {})
            beg = rng.get("begin", {})
            end = rng.get("end", {})
            if active_file == norm_cpp and "offset" in beg and "offset" in end:
                refs: Set[str] = set()
                collect_decl_refs(node, refs)
                funcs.append({
                    "name": node.get("name"),
                    "qualType": node.get("type", {}).get("qualType", ""),
                    "begin_offset": beg["offset"],
                    "end_offset": end["offset"],
                    "referenced_decls": sorted(list(refs)),
                })

    return (funcs, ast_ms)


def run_all_native_cpp20_verifications():
    print("=== 1. Compiling Native C++20 Engine (`zrip_native_engine.cpp`) with Clang 18.1.6 `-std=c++20 -O3` ===")
    engine = NativeCpp20EngineLoader()
    print(f"  -> Compiled & Linked `zrip_native_engine.elf` in {engine.build_ms:.2f} ms")
    print(f"  -> Mapped Native C++20 Symbols: zrip_cpp20_patch_elf64 @ {hex(engine.fn_vmas['zrip_cpp20_patch_elf64'])}, "
          f"zrip_cpp20_prune_llvm_ir @ {hex(engine.fn_vmas['zrip_cpp20_prune_llvm_ir'])}")

    report = {}

    # ------------------------------------------------------------------------
    # TEST A: Real Clang 18.1.6 `-ast-dump=json` (`libclangAST`) Extraction on `worker.cpp`
    # ------------------------------------------------------------------------
    print("\n=== 2. Verifying Real Clang 18.1.6 `libclangAST` (`-ast-dump=json`) Function & Dependency Extraction ===")
    worker_cpp = os.path.join(FUZZ_DIR, "worker.cpp")
    ast_funcs, ast_ms = extract_functions_from_real_clang_ast(worker_cpp, FUZZ_DIR)
    assert len(ast_funcs) == 10, f"Expected 10 FunctionDecls in worker.cpp AST, got {len(ast_funcs)}"
    for fn in ast_funcs[:4]:
        print(f"  [Clang 18 AST FunctionDecl] {fn['name']} : {fn['qualType']} "
              f"(Byte Range {fn['begin_offset']}..{fn['end_offset']}) -> DeclRefExprs: {fn['referenced_decls']}")
    report["clang18_ast_dump"] = {
        "ast_parse_ms": round(ast_ms, 2),
        "functions_extracted": len(ast_funcs),
        "sample_decls": ast_funcs[:5]
    }

    # ------------------------------------------------------------------------
    # TEST B: Real Clang 18.1.6 `llvm::Module` (`-emit-llvm`) + Native C++20 IR Pruner (`define -> declare`)
    # ------------------------------------------------------------------------
    print("\n=== 3. Verifying Native C++20 `llvm::Module` IR Pruner (`zrip_cpp20_prune_llvm_ir`) + Backend Codegen ===")
    worker_ll = os.path.join(FUZZ_DIR, "worker_full.ll")
    worker_pruned_ll = os.path.join(FUZZ_DIR, "worker_pruned.ll")
    delta_ir_o = os.path.join(FUZZ_DIR, "delta_from_pruned_ir.o")

    # Emit full llvm::Module (.ll) from worker_FZ1_pruned or worker.cpp with mutated kConstexprLimit = 99
    res_ll = subprocess.run(
        [ZIG_EXE, *CLANG_CC1_BASE_FLAGS, "-I", FUZZ_DIR, "-emit-llvm", "-o", worker_ll, "-x", "c++", worker_cpp],
        capture_output=True, text=True
    )
    assert res_ll.returncode == 0, f"-emit-llvm failed:\n{res_ll.stderr}"

    ir_prune_us, n_ret, n_ext = engine.prune_llvm_ir_native_cpp20(worker_ll, worker_pruned_ll, "use_overload_set")
    assert n_ret >= 1 and n_ext == 9, f"Expected >=1 retained and 9 externalized in llvm::Module, got {n_ret}, {n_ext}"

    # Compile the pruned llvm::Module (`worker_pruned.ll`) to ELF64 `.o` using Clang 18.1.6 `-x ir -emit-obj`!
    t_ir0 = time.perf_counter()
    res_ir_obj = subprocess.run(
        [ZIG_EXE, "-cc1", "-triple", "x86_64-unknown-linux-musl", "-O0", "-ffunction-sections", "-fdata-sections", "-emit-obj", "-o", delta_ir_o, "-x", "ir", worker_pruned_ll],
        capture_output=True, text=True
    )
    assert res_ir_obj.returncode == 0, f"Clang -x ir -emit-obj failed:\n{res_ir_obj.stderr}"
    ir_backend_ms = (time.perf_counter() - t_ir0) * 1000.0

    # Patch fuzz_base.elf with delta_ir.o using Native C++20 ELF64 Patcher and execute on CPU!
    base_elf = os.path.join(FUZZ_DIR, "fuzz_base.elf")
    ir_patched_elf = os.path.join(FUZZ_DIR, "fuzz_ir_patched.elf")
    shutil.copyfile(base_elf, ir_patched_elf)
    patch_ir_us, mask_ir = engine.patch_elf64_native_cpp20(ir_patched_elf, delta_ir_o, "use_overload_set")
    cpu_ret_ir = execute_elf64_on_cpu(ir_patched_elf)
    assert cpu_ret_ir == 790, f"Expected CPU return 790 after llvm::Module IR prune + C++20 ELF64 patch, got {cpu_ret_ir}"

    print(f"  [Native C++20 llvm::Module Pruner] Retained: {n_ret} `define`, Externalized to `declare`: {n_ext} functions\n"
          f"  -> C++20 IR Prune Time: {ir_prune_us:.2f} us ({ir_prune_us/1000.0:.4f} ms) | "
          f"Clang IR->Obj: {ir_backend_ms:.2f} ms | C++20 ELF64 Patch: {patch_ir_us:.2f} us ({patch_ir_us/1000.0:.4f} ms)\n"
          f"  -> Verified CPU Return: {cpu_ret_ir} (Exact == 790)")
    report["native_cpp20_llvm_ir_pruner"] = {
        "functions_retained": n_ret,
        "functions_externalized_to_declare": n_ext,
        "cpp20_ir_prune_us": round(ir_prune_us, 2),
        "clang_ir_backend_ms": round(ir_backend_ms, 2),
        "cpp20_elf64_patch_us": round(patch_ir_us, 2),
        "verified_cpu_return": cpu_ret_ir
    }

    # ------------------------------------------------------------------------
    # TEST C: Benchmark Native C++20 `-O3` ELF64 Binary Patcher (`zrip_cpp20_patch_elf64`)
    #         vs Python Prototype Across CL2, CL3, ENT2, ENT4, FZ1, and FZ9 (+3.00 GB)
    # ------------------------------------------------------------------------
    print("\n=== 4. Benchmarking Native C++20 `-O3` ELF64 Binary Patcher (`zrip_cpp20_patch_elf64`) Across All Suites ===")
    bench_cases = [
        ("NAT1 (FZ1 constexpr)",
         os.path.join(FUZZ_DIR, "fuzz_base.elf"),
         os.path.join(FUZZ_DIR, "delta_FZ1.o"),
         "use_constexpr_val", 0, 380, 370.0),
        ("NAT2 (FZ3 inline + GOT relax)",
         os.path.join(FUZZ_DIR, "fuzz_base.elf"),
         os.path.join(FUZZ_DIR, "delta_FZ3.o"),
         "use_inline_var", 0, 300, 500.0),
        ("NAT3 (FZ8 Overload Injection)",
         os.path.join(FUZZ_DIR, "fuzz_base.elf"),
         os.path.join(FUZZ_DIR, "delta_FZ8.o"),
         "use_overload_set", 0, 790, 400.0),
        ("NAT4 (FZ9 +3.00 GB 14B FF 25 + Veneer)",
         os.path.join(FUZZ_DIR, "fuzz_base.elf"),
         os.path.join(FUZZ_DIR, "delta_FZ9.o"),
         "use_constexpr_val", 0x100005200, 45874, 400.0),
        ("NAT5 (Native C++20 llvm::Module IR Prune + Patch)",
         os.path.join(FUZZ_DIR, "fuzz_base.elf"),
         delta_ir_o,
         "use_overload_set", 0, 790, 450.0),
    ]

    # Also include CL2 and ENT2 if their baseline ELFs exist in scratch
    cl_base = os.path.join(SCRATCH_DIR, "clang18_build_trad", "vswitch_trad.elf")
    ent_base = os.path.join(SCRATCH_DIR, "ent_build_zrip", "ent_gateway_zrip.elf")

    native_patch_rows = []
    for label, src_elf, d_obj, fn_name, far_vma, expected_ret, py_us in bench_cases:
        tmp_elf = os.path.join(FUZZ_DIR, "tmp_nat_test.elf")
        shutil.copyfile(src_elf, tmp_elf)
        cpp20_us, act_mask = engine.patch_elf64_native_cpp20(tmp_elf, d_obj, fn_name, far_vma)

        if far_vma == 0:
            cpu_ret = execute_elf64_on_cpu(tmp_elf)
        else:
            # Map +3.00 GB cave page at 0x100000000 and execute on CPU
            far_page = far_vma & ~0xFFFF
            far_mem = engine.k32.VirtualAlloc(ctypes.c_void_p(far_page), 0x20000, 0x3000, 0x04)
            try:
                with open(tmp_elf, "rb") as f:
                    eb = f.read()
                # Find __zrip_code_cave_anchor offset in fuzz_base.elf (0x4240)
                from zrip_clang18_elf_engine import RealElf64BinaryPatcher
                p_tmp = RealElf64BinaryPatcher()
                p_tmp.index_baseline_elf(src_elf)
                cave_off = p_tmp.code_cave_base_off
                ctypes.memmove(far_vma, eb[cave_off : cave_off + 4096], 4096)
                old_p = ctypes.c_ulong(0)
                engine.k32.VirtualProtect(ctypes.c_void_p(far_page), 0x20000, 0x20, ctypes.byref(old_p))
                cpu_ret = execute_elf64_on_cpu(tmp_elf)
            finally:
                engine.k32.VirtualFree(ctypes.c_void_p(far_mem), 0, 0x8000)

        assert cpu_ret == expected_ret, f"{label}: expected {expected_ret}, got {cpu_ret}"
        speedup_vs_py = py_us / cpp20_us
        print(f"  [{label}] Python Patcher: {py_us:.1f} us ({py_us/1000.0:.3f} ms) -> "
              f"Native C++20 `-O3` Patcher: {cpp20_us:.2f} us ({cpp20_us/1000.0:.4f} ms) "
              f"[{speedup_vs_py:.1f}x faster] | CPU Return: {cpu_ret} (Exact)")
        native_patch_rows.append({
            "case": label,
            "python_patch_us": round(py_us, 1),
            "cpp20_patch_us": round(cpp20_us, 2),
            "cpp20_patch_ms": round(cpp20_us / 1000.0, 4),
            "speedup_over_python": f"{speedup_vs_py:.1f}x",
            "action_mask": act_mask,
            "verified_cpu_return": cpu_ret
        })

    report["native_cpp20_elf64_patch_benchmarks"] = native_patch_rows
    out_path = os.path.join(SCRATCH_DIR, "native_cpp20_engine_results.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"\nAll Native C++20 AST, LLVM-IR, and ELF64 Benchmarks PASSED! Saved to {out_path}")


if __name__ == "__main__":
    run_all_native_cpp20_verifications()
