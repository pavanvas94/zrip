import os
import shutil
import subprocess
from zrip_clang18_elf_engine import SCRATCH_DIR, execute_elf64_on_cpu
from run_clang18_stl_benchmarks import (
    CLANG_PROJ_DIR, CPP_UNITS, write_clang18_stl_project,
    write_clang18_packet_router, write_clang18_session_mgr
)

ZCC_SCRIPT = os.path.join(SCRATCH_DIR, "zcc.py")
ZCC_CACHE  = os.path.join(SCRATCH_DIR, ".zcc_cache")
ZCC_BUILD  = os.path.join(SCRATCH_DIR, "zcc_dropin_build")

if os.path.exists(ZCC_CACHE):
    shutil.rmtree(ZCC_CACHE)
os.makedirs(ZCC_BUILD, exist_ok=True)

write_clang18_stl_project(extra_struct_fields=False)

# 1. Baseline Build using standard drop-in `-c` and link commands!
print("--- 1. Baseline Build via Drop-In `zcc.py` Commands ---")
obj_paths = []
for cpp in CPP_UNITS:
    src_p = os.path.join(CLANG_PROJ_DIR, cpp)
    obj_p = os.path.join(ZCC_BUILD, cpp + ".o")
    obj_paths.append(obj_p)
    r = subprocess.run(["python", ZCC_SCRIPT, "-c", src_p, "-o", obj_p], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    print(" ", r.stdout.strip())

out_elf = os.path.join(ZCC_BUILD, "app_dropin.elf")
r_link = subprocess.run(["python", ZCC_SCRIPT, *obj_paths, "-o", out_elf], capture_output=True, text=True)
assert r_link.returncode == 0, r_link.stderr
print(" ", r_link.stdout.strip())
print("  Baseline CPU Return:", execute_elf64_on_cpu(out_elf))

# 2. Incremental 1-Line Edit via Drop-In `-c packet_router.cpp` + Link Command
print("\n--- 2. Incremental 1-Line Edit via Drop-In `zcc.py -c` & Link ---")
write_clang18_packet_router("cl2_in_place")
router_cpp = os.path.join(CLANG_PROJ_DIR, "packet_router.cpp")
router_obj = os.path.join(ZCC_BUILD, "packet_router.cpp.o")
r1 = subprocess.run(["python", ZCC_SCRIPT, "-c", router_cpp, "-o", router_obj], capture_output=True, text=True)
r2 = subprocess.run(["python", ZCC_SCRIPT, *obj_paths, "-o", out_elf], capture_output=True, text=True)
print(" ", r1.stdout.strip())
print(" ", r2.stdout.strip())
val2 = execute_elf64_on_cpu(out_elf)
print("  Patched CPU Return:", val2)
assert val2 == 119

# 3. Preprocessor __LINE__ Shift Test (Insert 20 comment lines at top of packet_router.cpp -> 0 functions recompiled!)
print("\n--- 3. Insert 20 Lines at Top of packet_router.cpp (__LINE__ Shift Immunity) ---")
with open(router_cpp, "r", encoding="utf-8") as f:
    orig_txt = f.read()
shifted_txt = ("// Shift line\n" * 20) + orig_txt
with open(router_cpp, "w", encoding="utf-8") as f:
    f.write(shifted_txt)

r3 = subprocess.run(["python", ZCC_SCRIPT, "-c", router_cpp, "-o", router_obj], capture_output=True, text=True)
print(" ", r3.stdout.strip())
assert "0 functions changed" in r3.stdout

# 4. C++20 STL Expansion (std::vector + std::sort + make_unique) -> 5B 0xE9 Code-Cave Jump!
print("\n--- 4. C++20 STL Expansion -> 5B 0xE9 Code-Cave Jump via Drop-In `zcc.py` ---")
write_clang18_packet_router("cl3_stl_code_cave")
r4 = subprocess.run(["python", ZCC_SCRIPT, "-c", router_cpp, "-o", router_obj], capture_output=True, text=True)
r5 = subprocess.run(["python", ZCC_SCRIPT, *obj_paths, "-o", out_elf], capture_output=True, text=True)
print(" ", r4.stdout.strip())
print(" ", r5.stdout.strip())
val4 = execute_elf64_on_cpu(out_elf)
print("  Patched CPU Return:", val4)
assert val4 == 169
print("\nDrop-in `zcc.py` driver passed all checks!")
