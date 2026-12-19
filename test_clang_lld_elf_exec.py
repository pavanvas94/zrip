import os
import time
import struct
import ctypes
import subprocess

scratch = r"C:\Users\pavan\.gemini\antigravity\brain\263ab6fc-e8c1-4046-89ed-34bc01cb5192\scratch"
zig_root = os.path.join(scratch, "zig-windows-x86_64-0.13.0")
zig = os.path.join(zig_root, "zig.exe")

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
    "-D_LIBCPP_HAS_NO_EXCEPTIONS",
    "-D_LIBCPP_DISABLE_EXTERN_TEMPLATE",
]

# Write a freestanding C++20 runtime shim (arena bump allocator for operator new/delete + memcpy/memmove/memset)
rt_cpp = os.path.join(scratch, "rt_shim.cpp")
with open(rt_cpp, "w", encoding="utf-8") as f:
    f.write("""#include <cstddef>
#include <cstdint>
#include <new>

alignas(64) static uint8_t g_heap_arena[4 * 1024 * 1024];
static size_t g_heap_offset = 0;

extern "C" void reset_heap_arena() {
    g_heap_offset = 0;
}

void* operator new(size_t size) {
    size_t aligned = (size + 63) & ~size_t(63);
    void* ptr = &g_heap_arena[g_heap_offset];
    g_heap_offset += aligned;
    return ptr;
}

void* operator new(size_t size, std::align_val_t) { return ::operator new(size); }
void* operator new[](size_t size) { return ::operator new(size); }
void* operator new[](size_t size, std::align_val_t) { return ::operator new(size); }
void operator delete(void*) noexcept {}
void operator delete(void*, size_t) noexcept {}
void operator delete(void*, std::align_val_t) noexcept {}
void operator delete(void*, size_t, std::align_val_t) noexcept {}
void operator delete[](void*) noexcept {}
void operator delete[](void*, size_t) noexcept {}
void operator delete[](void*, std::align_val_t) noexcept {}

extern "C" void* memcpy(void* dst, const void* src, size_t n) {
    uint8_t* d = static_cast<uint8_t*>(dst);
    const uint8_t* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

extern "C" void* memmove(void* dst, const void* src, size_t n) {
    uint8_t* d = static_cast<uint8_t*>(dst);
    const uint8_t* s = static_cast<const uint8_t*>(src);
    if (d < s) {
        for (size_t i = 0; i < n; ++i) d[i] = s[i];
    } else if (d > s) {
        for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1];
    }
    return dst;
}

extern "C" void* memset(void* dst, int val, size_t n) {
    uint8_t* d = static_cast<uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) d[i] = static_cast<uint8_t>(val);
    return dst;
}

namespace std { inline namespace __1 {
    void __libcpp_verbose_abort(const char*, ...) { while(1){} }
}}
extern "C" void abort() { while(1){} }
""")

app_cpp = os.path.join(scratch, "stl_exec_test.cpp")
with open(app_cpp, "w", encoding="utf-8") as f:
    f.write("""#include <vector>
#include <algorithm>
#include <numeric>
#include <memory>

extern "C" void reset_heap_arena();

struct FlowPacket {
    int64_t id;
    int64_t weight;
};

extern "C" int64_t run_entry() {
    reset_heap_arena();
    std::vector<int64_t> vals = {42, 7, 19, 3, 88, 12, 5};
    std::sort(vals.begin(), vals.end(), [](int64_t a, int64_t b) { return a < b; });
    auto pkt = std::make_unique<FlowPacket>(FlowPacket{10, vals[0] + vals[6]});
    return std::accumulate(vals.begin(), vals.end(), int64_t(0)) + pkt->weight;
}
""")

# Compile both with Clang 18.1.6 -cc1
for src, obj in [("rt_shim.cpp", "rt_shim.o"), ("stl_exec_test.cpp", "stl_exec_test.o")]:
    r = subprocess.run(
        [zig, "-cc1", "-triple", "x86_64-unknown-linux-musl", "-emit-obj",
         "-std=c++20", "-O0", "-ffunction-sections", *inc_flags,
         "-o", obj, "-x", "c++", src],
        cwd=scratch, capture_output=True, text=True
    )
    assert r.returncode == 0, f"Compile {src} failed: {r.stderr}"

# Link with LLD 18.1.6 (`zig ld.lld`) into an ELF64 executable
r_ld = subprocess.run(
    [zig, "ld.lld", "-e", "run_entry", "--image-base=0x400000", "rt_shim.o", "stl_exec_test.o", "-o", "stl_exec_test.elf"],
    cwd=scratch, capture_output=True, text=True
)
assert r_ld.returncode == 0, f"LLD failed: {r_ld.stderr}"
print("Linked real ELF64 executable with LLD 18.1.6, size:", os.path.getsize(os.path.join(scratch, "stl_exec_test.elf")))

# Parse ELF64 PT_LOAD segments, map into executable memory on host CPU, and run `run_entry`!
with open(os.path.join(scratch, "stl_exec_test.elf"), "rb") as f:
    elf = f.read()

e_entry, e_phoff = struct.unpack_from("<QQ", elf, 24)
e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 54)

k32 = ctypes.windll.kernel32
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong]
k32.VirtualFree.restype = ctypes.c_int
k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong]

# Allocate 8MB arena for ELF image [0x400000 .. 0xC00000]
IMG_BASE = 0x400000
mem_base = k32.VirtualAlloc(None, 8 * 1024 * 1024, 0x3000, 0x40)
try:
    for i in range(e_phnum):
        ph_off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<IIQQQQQQ", elf, ph_off)
        if p_type == 1 and p_filesz > 0:  # PT_LOAD
            dest_off = p_vaddr - IMG_BASE
            ctypes.memmove(mem_base + dest_off, elf[p_offset : p_offset + p_filesz], p_filesz)

    entry_fn = ctypes.CFUNCTYPE(ctypes.c_int64)(mem_base + (e_entry - IMG_BASE))
    res_val = entry_fn()
    # Expected: sum(42,7,19,3,88,12,5) = 176 + (min=3 + max=88 = 91) = 267
    print("Executed real Clang 18.1.6 + LLD 18.1.6 ELF64 C++20 STL binary on CPU! Return value:", res_val)
    assert res_val == 267
finally:
    k32.VirtualFree(mem_base, 0, 0x8000)
