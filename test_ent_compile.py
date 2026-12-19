import os
import subprocess
from zrip_clang18_elf_engine import SCRATCH_DIR, ZIG_EXE, CLANG_CC1_BASE_FLAGS, execute_elf64_on_cpu

ENT_DIR = os.path.join(SCRATCH_DIR, "enterprise_oss")

ent_rt_cpp = os.path.join(ENT_DIR, "ent_rt_shim.cpp")
with open(ent_rt_cpp, "w", encoding="utf-8") as f:
    f.write("""#define _LIBCPP_DISABLE_EXTERN_TEMPLATE 1
#include <cstddef>
#include <cstdint>
#include <new>
#include <string>

template class std::__1::basic_string<char>;

alignas(64) static uint8_t g_heap_arena[8 * 1024 * 1024];
static size_t g_heap_offset = 0;

extern "C" void reset_heap_arena() {
    g_heap_offset = 0;
}

extern "C" __attribute__((section(".text.patch"), aligned(64), used))
void __zrip_code_cave_anchor() {
    asm volatile(".rept 65536\\n.byte 0xcc\\n.endr");
}

extern "C" __attribute__((section(".rodata.patch"), aligned(64), used))
const uint8_t __zrip_rodata_cave_anchor[16384] = {1};

extern "C" __attribute__((section(".data.patch"), aligned(64), used))
uint8_t __zrip_data_cave_anchor[16384] = {1};

extern "C" void* malloc(size_t size) {
    size_t aligned = (size + 63) & ~size_t(63);
    void* ptr = &g_heap_arena[g_heap_offset];
    g_heap_offset += aligned;
    return ptr;
}
extern "C" void free(void*) {}
extern "C" void* calloc(size_t num, size_t size) {
    size_t total = num * size;
    uint8_t* p = static_cast<uint8_t*>(malloc(total));
    for (size_t i = 0; i < total; ++i) p[i] = 0;
    return p;
}

void* operator new(size_t size) { return malloc(size); }
void* operator new(size_t size, std::align_val_t) { return malloc(size); }
void* operator new[](size_t size) { return malloc(size); }
void* operator new[](size_t size, std::align_val_t) { return malloc(size); }
void operator delete(void*) noexcept {}
void operator delete(void*, size_t) noexcept {}
void operator delete(void*, std::align_val_t) noexcept {}
void operator delete(void*, size_t, std::align_val_t) noexcept {}
void operator delete[](void*) noexcept {}
void operator delete[](void*, size_t) noexcept {}
void operator delete[](void*, std::align_val_t) noexcept {}

extern "C" size_t strlen(const char* s) {
    size_t len = 0;
    while (s[len]) ++len;
    return len;
}
extern "C" int memcmp(const void* s1, const void* s2, size_t n) {
    const uint8_t* p1 = static_cast<const uint8_t*>(s1);
    const uint8_t* p2 = static_cast<const uint8_t*>(s2);
    for (size_t i = 0; i < n; ++i) {
        if (p1[i] != p2[i]) return (p1[i] < p2[i]) ? -1 : 1;
    }
    return 0;
}
extern "C" void* memchr(const void* s, int c, size_t n) {
    const uint8_t* p = static_cast<const uint8_t*>(s);
    uint8_t target = static_cast<uint8_t>(c);
    for (size_t i = 0; i < n; ++i) {
        if (p[i] == target) return const_cast<uint8_t*>(&p[i]);
    }
    return nullptr;
}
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

test_cpp = os.path.join(ENT_DIR, "test_ent.cpp")
with open(test_cpp, "w", encoding="utf-8") as f:
    f.write("""#define JSON_NOEXCEPTION 1
#define JSON_NO_IO 1
#define NDEBUG 1
#include "json.hpp"
#include "lz4.h"

using json = nlohmann::json;

extern "C" int64_t test_ent_entry() {
    json j = json::object();
    j["seq"] = 42;
    j["window"] = 1024;
    j["hops"] = json::array({10, 20, 30, 40});

    int64_t raw_payload[8] = {
        j["seq"].get<int64_t>(),
        j["window"].get<int64_t>(),
        j["hops"][0].get<int64_t>(),
        j["hops"][1].get<int64_t>(),
        j["hops"][2].get<int64_t>(),
        j["hops"][3].get<int64_t>(),
        42, 1024
    };

    char compressed[256];
    char decompressed[256];
    int c_size = LZ4_compress_default((const char*)raw_payload, compressed, sizeof(raw_payload), 256);
    int d_size = LZ4_decompress_safe(compressed, decompressed, c_size, 256);

    const int64_t* restored = (const int64_t*)decompressed;
    return restored[0] + restored[1] + restored[2] + restored[5] + d_size;
}
""")

# Compile lz4.c as C++ or C with Clang 18.1.6
res_lz4 = subprocess.run(
    [ZIG_EXE, *CLANG_CC1_BASE_FLAGS, "-I", ENT_DIR, "-emit-obj", "-o", os.path.join(ENT_DIR, "lz4.o"), "-x", "c++", os.path.join(ENT_DIR, "lz4.c")],
    capture_output=True, text=True
)
print("lz4.c compile RC:", res_lz4.returncode, res_lz4.stderr[:400])

res_ent = subprocess.run(
    [ZIG_EXE, *CLANG_CC1_BASE_FLAGS, "-I", ENT_DIR, "-emit-obj", "-o", os.path.join(ENT_DIR, "test_ent.o"), "-x", "c++", test_cpp],
    capture_output=True, text=True
)
res_rt = subprocess.run(
    [ZIG_EXE, *CLANG_CC1_BASE_FLAGS, "-I", ENT_DIR, "-emit-obj", "-o", os.path.join(ENT_DIR, "ent_rt_shim.o"), "-x", "c++", ent_rt_cpp],
    capture_output=True, text=True
)
assert res_rt.returncode == 0, res_rt.stderr

res_ld = subprocess.run(
    [ZIG_EXE, "ld.lld", "-e", "test_ent_entry", "--image-base=0x40000000",
     os.path.join(ENT_DIR, "ent_rt_shim.o"),
     os.path.join(ENT_DIR, "lz4.o"),
     os.path.join(ENT_DIR, "test_ent.o"),
     "-o", os.path.join(ENT_DIR, "test_ent.elf")],
    capture_output=True, text=True
)
print("LLD RC:", res_ld.returncode)
if res_ld.returncode != 0:
    print("LLD STDERR:\n", res_ld.stderr)
else:
    ret = execute_elf64_on_cpu(os.path.join(ENT_DIR, "test_ent.elf"))
    print("Executed real nlohmann/json (v3.11.3) + LZ4 (v1.10.0) ELF64 binary on CPU! Return value:", ret)
