import os
import time
import subprocess

scratch = r"C:\Users\pavan\.gemini\antigravity\brain\263ab6fc-e8c1-4046-89ed-34bc01cb5192\scratch"
zig = os.path.join(scratch, "zig-windows-x86_64-0.13.0", "zig.exe")

env = os.environ.copy()
env["ZIG_GLOBAL_CACHE_DIR"] = os.path.join(scratch, "zig_cache")
env["ZIG_LOCAL_CACHE_DIR"] = os.path.join(scratch, "zig_local_cache")

test_cpp = os.path.join(scratch, "test_stl.cpp")
with open(test_cpp, "w", encoding="utf-8") as f:
    f.write("""#include <vector>
#include <algorithm>
#include <numeric>
#include <string>
#include <unordered_map>

int run_stl_test(int base) {
    std::vector<int> v = {5, 2, 8, 1, 9, 3};
    std::sort(v.begin(), v.end());
    return std::accumulate(v.begin(), v.end(), base) + v[0] * 10;
}
""")

out_o = os.path.join(scratch, "test_stl.o")
zig_root = os.path.join(scratch, "zig-windows-x86_64-0.13.0")
inc_flags = [
    "-nostdsysteminc", "-nobuiltininc",
    "-isystem", os.path.join(zig_root, "lib", "libcxx", "include"),
    "-isystem", os.path.join(zig_root, "lib", "libcxxabi", "include"),
    "-isystem", os.path.join(zig_root, "lib", "libunwind", "include"),
    "-isystem", os.path.join(zig_root, "lib", "include"),
    "-isystem", os.path.join(zig_root, "lib", "libc", "include", "x86_64-linux-musl"),
    "-isystem", os.path.join(zig_root, "lib", "libc", "include", "generic-musl"),
    "-isystem", os.path.join(zig_root, "lib", "libc", "include", "x86-linux-any"),
    "-isystem", os.path.join(zig_root, "lib", "libc", "include", "any-linux-any"),
    "-D_LIBCPP_HAS_MUSL_LIBC",
    "-D_LIBCPP_DISABLE_VISIBILITY_ANNOTATIONS",
    "-D_LIBCXXABI_DISABLE_VISIBILITY_ANNOTATIONS",
    "-D_LIBCPP_HAS_NO_VENDOR_AVAILABILITY_ANNOTATIONS",
    "-D_LIBCPP_PSTL_CPU_BACKEND_SERIAL",
    "-D_LIBCPP_ABI_VERSION=1",
    "-D_LIBCPP_ABI_NAMESPACE=__1",
    "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_NONE",
    "-fcxx-exceptions",
    "-fexceptions",
]

# Test 1: Emit real Clang 18.1.6 Precompiled Header (.pch) for STL headers
common_h = os.path.join(scratch, "common_stl.h")
with open(common_h, "w", encoding="utf-8") as f:
    f.write("""#pragma once
#include <vector>
#include <algorithm>
#include <numeric>
#include <string>
#include <unordered_map>
#include <memory>
#include <optional>
""")

t_pch0 = time.perf_counter()
res_pch = subprocess.run(
    [zig, "-cc1", "-triple", "x86_64-unknown-linux-musl", "-emit-pch",
     "-std=c++20", "-O0", *inc_flags,
     "-o", "common_stl.h.pch", "-x", "c++-header", "common_stl.h"],
    cwd=scratch, env=env, capture_output=True, text=True
)
t_pch1 = time.perf_counter()
print("PCH generation RC:", res_pch.returncode, f"Time: {(t_pch1-t_pch0)*1000:.2f} ms, Size:", os.path.getsize(os.path.join(scratch, "common_stl.h.pch")) if res_pch.returncode==0 else res_pch.stderr)

# Test 2: Compile test_stl.cpp WITH -include-pch common_stl.h.pch
with open(test_cpp, "w", encoding="utf-8") as f:
    f.write("""int run_stl_test(int base) {
    std::vector<int> v = {5, 2, 8, 1, 9, 3};
    std::sort(v.begin(), v.end());
    return std::accumulate(v.begin(), v.end(), base) + v[0] * 10;
}
""")

t_inc0 = time.perf_counter()
res_inc = subprocess.run(
    [zig, "-cc1", "-triple", "x86_64-unknown-linux-musl", "-emit-obj",
     "-std=c++20", "-O0", "-ffunction-sections", *inc_flags,
     "-include-pch", "common_stl.h.pch",
     "-o", "test_stl_pch.o", "-x", "c++", "test_stl.cpp"],
    cwd=scratch, env=env, capture_output=True, text=True
)
t_inc1 = time.perf_counter()
print("With -include-pch compile RC:", res_inc.returncode, f"Time: {(t_inc1-t_inc0)*1000:.2f} ms, Size:", os.path.getsize(os.path.join(scratch, "test_stl_pch.o")) if res_inc.returncode==0 else res_inc.stderr)

# Test 3: Test real LLVM ld.lld linker via `zig ld.lld --version`
res_lld = subprocess.run([zig, "ld.lld", "--version"], cwd=scratch, env=env, capture_output=True, text=True)
print("ld.lld version:", res_lld.returncode, res_lld.stdout.strip(), res_lld.stderr.strip())
