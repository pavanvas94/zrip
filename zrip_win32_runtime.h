// ============================================================================
// zrip_win32_runtime.h
// Cross-Platform (Linux POSIX mmap/mprotect + Windows Win32 VirtualAlloc/VirtualProtect)
// C++20 Runtime & ELF64 W^X Execution Header
// ============================================================================
#pragma once
#include <stdint.h>
#include <stddef.h>

#ifdef _WIN32
extern "C" {
    int printf(const char* fmt, ...);
    int snprintf(char* buf, size_t size, const char* fmt, ...);
    int fflush(void* stream);
    void exit(int status);
    void* fopen(const char* path, const char* mode);
    int fclose(void* f);
    size_t fread(void* ptr, size_t size, size_t count, void* f);
    size_t fwrite(const void* ptr, size_t size, size_t count, void* f);
    int fseek(void* f, long offset, int origin);
    long ftell(void* f);
    void* malloc(size_t size);
    void free(void* ptr);
    int system(const char* cmd);
    const char* strstr(const char* hay, const char* needle);
    int strcmp(const char* a, const char* b);
    int strncmp(const char* a, const char* b, size_t n);
    size_t strlen(const char* s);
    char* strcpy(char* dst, const char* src);
    char* strcat(char* dst, const char* src);

    int __stdcall QueryPerformanceCounter(int64_t* lpPerformanceCount);
    int __stdcall QueryPerformanceFrequency(int64_t* lpFrequency);
    void* __stdcall VirtualAlloc(void* lpAddress, size_t dwSize, uint32_t flAllocationType, uint32_t flProtect);
    int __stdcall VirtualProtect(void* lpAddress, size_t dwSize, uint32_t flNewProtect, uint32_t* lpflOldProtect);
    int __stdcall VirtualFree(void* lpAddress, size_t dwSize, uint32_t dwFreeType);
    char* __stdcall GetCommandLineA();
    uint32_t __stdcall GetFileAttributesA(const char* lpFileName);
    int __stdcall CreateDirectoryA(const char* lpPathName, void* lpSecurityAttributes);
    void __stdcall ExitProcess(uint32_t uExitCode);
}

extern "C" int _fltused __attribute__((weak)) = 0;

static inline double qpc_now_us() {
    static int64_t freq = 0;
    if (freq == 0) QueryPerformanceFrequency(&freq);
    int64_t cnt = 0;
    QueryPerformanceCounter(&cnt);
    return (static_cast<double>(cnt) * 1000000.0) / static_cast<double>(freq);
}

static inline bool file_exists(const char* path) {
    uint32_t attr = GetFileAttributesA(path);
    return (attr != 0xFFFFFFFFU);
}
#else
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

static inline double qpc_now_us() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<double>(ts.tv_sec) * 1000000.0 + static_cast<double>(ts.tv_nsec) / 1000.0;
}

static inline bool file_exists(const char* path) {
    return access(path, F_OK) == 0;
}
#endif

static inline double qpc_now_ms() {
    return qpc_now_us() / 1000.0;
}

static inline uint8_t* load_file_bytes(const char* path, size_t* out_size) {
    FILE* f = reinterpret_cast<FILE*>(fopen(path, "rb"));
    if (!f) {
        *out_size = 0;
        return nullptr;
    }
    fseek(f, 0, 2); // SEEK_END
    long sz = ftell(f);
    fseek(f, 0, 0); // SEEK_SET
    uint8_t* buf = static_cast<uint8_t*>(malloc(static_cast<size_t>(sz) + 64));
    if (sz > 0) {
        size_t r = fread(buf, 1, static_cast<size_t>(sz), f);
        (void)r;
    }
    buf[sz] = 0;
    fclose(f);
    *out_size = static_cast<size_t>(sz);
    return buf;
}

static inline bool write_file_bytes(const char* path, const void* data, size_t size) {
    FILE* f = reinterpret_cast<FILE*>(fopen(path, "wb"));
    if (!f) return false;
    if (size > 0) fwrite(data, 1, size, f);
    fclose(f);
    return true;
}

static inline int parse_win32_cmdline(char* cmd_line, char** argv, int max_args) {
    int argc = 0;
    char* p = cmd_line;
    while (*p && argc < max_args) {
        while (*p == ' ' || *p == '\t') ++p;
        if (!*p) break;
        if (*p == '"') {
            ++p;
            argv[argc++] = p;
            while (*p && *p != '"') ++p;
            if (*p == '"') *p++ = '\0';
        } else {
            argv[argc++] = p;
            while (*p && *p != ' ' && *p != '\t') ++p;
            if (*p) *p++ = '\0';
        }
    }
    return argc;
}

// Executes a 64-bit ELF binary linked at 0x40000000 directly on the host x86-64 CPU
// using strict two-phase W^X (PROT_READ|PROT_WRITE -> PROT_READ|PROT_EXEC).
static inline int64_t execute_elf64_native_wx(const char* elf_path, uint64_t far_cave_vma = 0, uint64_t far_cave_file_off = 0) {
    size_t elf_len = 0;
    uint8_t* elf = load_file_bytes(elf_path, &elf_len);
    if (!elf || elf_len < 64) return -999999;

    uint64_t e_entry = *reinterpret_cast<const uint64_t*>(elf + 24);
    uint64_t e_phoff = *reinterpret_cast<const uint64_t*>(elf + 32);
    uint16_t e_phentsize = *reinterpret_cast<const uint16_t*>(elf + 54);
    uint16_t e_phnum = *reinterpret_cast<const uint16_t*>(elf + 56);

    constexpr uint64_t FIXED_BASE = 0x40000000ULL;
    constexpr size_t MAP_LEN = 16 * 1024 * 1024;
#ifdef _WIN32
    uint8_t* mem = static_cast<uint8_t*>(VirtualAlloc(reinterpret_cast<void*>(FIXED_BASE), MAP_LEN, 0x3000, 0x04));
    if (!mem) {
        free(elf);
        return -999998;
    }
#else
    void* raw_map = mmap(reinterpret_cast<void*>(FIXED_BASE), MAP_LEN, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (raw_map == MAP_FAILED) {
        free(elf);
        return -999998;
    }
    uint8_t* mem = static_cast<uint8_t*>(raw_map);
#endif

    for (uint16_t i = 0; i < e_phnum; ++i) {
        const uint8_t* ph = elf + e_phoff + i * e_phentsize;
        uint32_t p_type = *reinterpret_cast<const uint32_t*>(ph + 0);
        uint64_t p_offset = *reinterpret_cast<const uint64_t*>(ph + 8);
        uint64_t p_vaddr = *reinterpret_cast<const uint64_t*>(ph + 16);
        uint64_t p_filesz = *reinterpret_cast<const uint64_t*>(ph + 32);
        if (p_type == 1 && p_filesz > 0 && p_vaddr >= FIXED_BASE) {
            uint64_t dest_off = p_vaddr - FIXED_BASE;
            for (size_t b = 0; b < p_filesz; ++b) {
                mem[dest_off + b] = elf[p_offset + b];
            }
        }
    }

    uint8_t* far_mem = nullptr;
    uint64_t far_page = far_cave_vma & ~0xFFFFULL;
    if (far_cave_vma != 0) {
        uint64_t orig_vma = far_cave_vma - 0xC0000000ULL;
        uint64_t cave_f_off = far_cave_file_off;
        for (uint16_t i = 0; i < e_phnum; ++i) {
            const uint8_t* ph = elf + e_phoff + i * e_phentsize;
            uint32_t p_type = *reinterpret_cast<const uint32_t*>(ph + 0);
            uint64_t p_offset = *reinterpret_cast<const uint64_t*>(ph + 8);
            uint64_t p_vaddr = *reinterpret_cast<const uint64_t*>(ph + 16);
            uint64_t p_filesz = *reinterpret_cast<const uint64_t*>(ph + 32);
            if (p_type == 1 && orig_vma >= p_vaddr && orig_vma < p_vaddr + p_filesz) {
                cave_f_off = p_offset + (orig_vma - p_vaddr);
                break;
            }
        }
#ifdef _WIN32
        far_mem = static_cast<uint8_t*>(VirtualAlloc(reinterpret_cast<void*>(far_page), 0x20000, 0x3000, 0x04));
        if (far_mem) {
            uint8_t* dst_cave = reinterpret_cast<uint8_t*>(far_cave_vma);
            for (size_t b = 0; b < 4096; ++b) dst_cave[b] = elf[cave_f_off + b];
            uint32_t old_fp = 0;
            VirtualProtect(far_mem, 0x20000, 0x20, &old_fp);
        }
#else
        void* f_map = mmap(reinterpret_cast<void*>(far_page), 0x20000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (f_map != MAP_FAILED) {
            far_mem = static_cast<uint8_t*>(f_map);
            uint8_t* dst_cave = reinterpret_cast<uint8_t*>(far_cave_vma);
            for (size_t b = 0; b < 4096; ++b) dst_cave[b] = elf[cave_f_off + b];
            mprotect(far_mem, 0x20000, PROT_READ | PROT_EXEC);
        }
#endif
    }

    uint8_t* tramp = mem + 0xF00000;
    tramp[0] = 0x57; // push rdi
    tramp[1] = 0x56; // push rsi
    tramp[2] = 0x48; tramp[3] = 0xB8;
    *reinterpret_cast<uint64_t*>(tramp + 4) = e_entry;
    tramp[12] = 0xFF; tramp[13] = 0xD0; // call rax
    tramp[14] = 0x5E; // pop rsi
    tramp[15] = 0x5F; // pop rdi
    tramp[16] = 0xC3; // ret

#ifdef _WIN32
    uint32_t old_prot = 0;
    for (uint16_t i = 0; i < e_phnum; ++i) {
        const uint8_t* ph = elf + e_phoff + i * e_phentsize;
        uint32_t p_type = *reinterpret_cast<const uint32_t*>(ph + 0);
        uint32_t p_flags = *reinterpret_cast<const uint32_t*>(ph + 4);
        uint64_t p_vaddr = *reinterpret_cast<const uint64_t*>(ph + 16);
        uint64_t p_memsz = *reinterpret_cast<const uint64_t*>(ph + 40);
        if (p_type == 1 && (p_flags & 0x1) && p_vaddr >= FIXED_BASE) {
            VirtualProtect(mem + (p_vaddr - FIXED_BASE), p_memsz > 4096 ? p_memsz : 4096, 0x20, &old_prot);
        }
    }
    VirtualProtect(tramp, 4096, 0x20, &old_prot);
#else
    for (uint16_t i = 0; i < e_phnum; ++i) {
        const uint8_t* ph = elf + e_phoff + i * e_phentsize;
        uint32_t p_type = *reinterpret_cast<const uint32_t*>(ph + 0);
        uint32_t p_flags = *reinterpret_cast<const uint32_t*>(ph + 4);
        uint64_t p_vaddr = *reinterpret_cast<const uint64_t*>(ph + 16);
        uint64_t p_memsz = *reinterpret_cast<const uint64_t*>(ph + 40);
        if (p_type == 1 && (p_flags & 0x1) && p_vaddr >= FIXED_BASE) {
            uint64_t page_start = (p_vaddr - FIXED_BASE) & ~0xFFFULL;
            size_t len_aligned = ((p_memsz + 0x1FFFULL) & ~0xFFFULL);
            mprotect(mem + page_start, len_aligned, PROT_READ | PROT_EXEC);
        }
    }
    mprotect(tramp, 4096, PROT_READ | PROT_EXEC);
#endif

    using EntryFn = int64_t (*)();
    EntryFn fn = reinterpret_cast<EntryFn>(tramp);
    int64_t ret = fn();

#ifdef _WIN32
    if (far_mem) VirtualFree(far_mem, 0, 0x8000);
    VirtualFree(mem, 0, 0x8000);
#else
    if (far_mem) munmap(far_mem, 0x20000);
    munmap(mem, MAP_LEN);
#endif
    free(elf);
    return ret;
}
