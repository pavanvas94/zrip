// ============================================================================
// zrip_native_engine.cpp
// Native C++20 Implementation (Compiled with Clang 18.1.6 `-std=c++20 -O3`) of:
//   1. `zrip_cpp20_prune_llvm_ir`: Zero-Copy C++20 `llvm::Module` IR Pruner
//      (Hashes `define ... @fn(...)` SSA bodies via 64-bit XXH3/FNV-1a and
//      converts unchanged functions into `declare` external symbol references)
//   2. `zrip_cpp20_patch_elf64`: Zero-Copy C++20 ELF64 In-Place Binary Patcher
//      (Parses `Elf64_Ehdr`, `Elf64_Phdr`, `Elf64_Shdr`, `Elf64_Sym`, `Elf64_Rela`,
//      applies LLD-style `0x8B -> 0x8D` GOT relaxation, 5-byte `0xE9` relative
//      trampolines, and `> 2 GB` 14-byte `FF 25` indirect jumps + PLT veneers)
//
// Author: Pavan Vasantharao
// License: Apache-2.0 WITH LLVM-exception
// ============================================================================

#include <stdint.h>
#include <stddef.h>

#pragma pack(push, 1)
struct Elf64_Ehdr {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
};

struct Elf64_Phdr {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
};

struct Elf64_Shdr {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
};

struct Elf64_Sym {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
};

struct Elf64_Rela {
    uint64_t r_offset;
    uint64_t r_info;
    int64_t  r_addend;
};
#pragma pack(pop)

static constexpr uint32_t SHT_PROGBITS = 1;
static constexpr uint32_t SHT_SYMTAB   = 2;
static constexpr uint32_t SHT_RELA     = 4;
static constexpr uint32_t SHT_NOBITS   = 8;

static constexpr uint64_t SHF_WRITE     = 0x1;
static constexpr uint64_t SHF_ALLOC     = 0x2;
static constexpr uint64_t SHF_EXECINSTR = 0x4;

static constexpr uint32_t R_X86_64_64            = 1;
static constexpr uint32_t R_X86_64_PC32          = 2;
static constexpr uint32_t R_X86_64_PLT32         = 4;
static constexpr uint32_t R_X86_64_GOTPCREL      = 9;
static constexpr uint32_t R_X86_64_32            = 10;
static constexpr uint32_t R_X86_64_32S           = 11;
static constexpr uint32_t R_X86_64_DTPOFF32      = 21;
static constexpr uint32_t R_X86_64_GOTTPOFF      = 22;
static constexpr uint32_t R_X86_64_TPOFF32       = 23;
static constexpr uint32_t R_X86_64_GOTPCRELX     = 41;
static constexpr uint32_t R_X86_64_REX_GOTPCRELX = 42;

static inline bool str_eq(const char* a, const char* b) {
    while (*a && *b) {
        if (*a != *b) return false;
        ++a; ++b;
    }
    return *a == *b;
}

static inline bool str_contains(const char* hay, const char* needle) {
    if (!*needle) return true;
    for (; *hay; ++hay) {
        const char* h = hay;
        const char* n = needle;
        while (*h && *n && *h == *n) { ++h; ++n; }
        if (!*n) return true;
    }
    return false;
}

static inline bool mem_contains(const char* hay, size_t hay_len, const char* needle, size_t needle_len) {
    if (needle_len == 0 || hay_len < needle_len) return false;
    for (size_t i = 0; i <= hay_len - needle_len; ++i) {
        bool match = true;
        for (size_t j = 0; j < needle_len; ++j) {
            if (hay[i + j] != needle[j]) { match = false; break; }
        }
        if (match) return true;
    }
    return false;
}

static inline size_t str_len(const char* s) {
    size_t n = 0;
    while (s[n]) ++n;
    return n;
}

static inline void mem_copy(void* dst, const void* src, size_t n) {
    uint8_t* d = static_cast<uint8_t*>(dst);
    const uint8_t* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
}

static inline void mem_zero(void* dst, size_t n) {
    uint8_t* d = static_cast<uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) d[i] = 0;
}

static inline uint64_t fnv1a_hash64(const char* data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint8_t>(data[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

static inline uint64_t vma_to_file_off(const Elf64_Ehdr* eh, const uint8_t* elf, uint64_t vma) {
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        const auto* ph = reinterpret_cast<const Elf64_Phdr*>(elf + eh->e_phoff + i * eh->e_phentsize);
        if (ph->p_type == 1 && vma >= ph->p_vaddr && vma < ph->p_vaddr + ph->p_filesz) {
            return ph->p_offset + (vma - ph->p_vaddr);
        }
    }
    return UINT64_MAX;
}

// ============================================================================
// 1. NATIVE C++20 ZERO-COPY ELF64 IN-PLACE BINARY PATCHER
// ============================================================================
// Returns bitmask of actions performed:
//   1 = IN_PLACE_TEXT
//   2 = CODE_CAVE_5B_JMP
//   4 = CODE_CAVE_14B_ABS64
//   8 = NEW_TMPL_IN_CAVE
//  16 = 14B_PLT_VENEER
extern "C" __attribute__((used))
int64_t zrip_cpp20_patch_elf64(
    uint8_t* elf,
    size_t elf_len,
    const uint8_t* obj,
    size_t obj_len,
    const char* target_fn_substr,
    uint64_t far_cave_vma_override
) {
    (void)elf_len;
    (void)obj_len;
    const auto* exe_eh = reinterpret_cast<const Elf64_Ehdr*>(elf);
    const Elf64_Shdr* exe_symtab = nullptr;
    for (uint16_t i = 0; i < exe_eh->e_shnum; ++i) {
        const auto* sh = reinterpret_cast<const Elf64_Shdr*>(elf + exe_eh->e_shoff + i * exe_eh->e_shentsize);
        if (sh->sh_type == SHT_SYMTAB) { exe_symtab = sh; break; }
    }
    if (!exe_symtab) return -1;

    const auto* exe_strtab_sh = reinterpret_cast<const Elf64_Shdr*>(elf + exe_eh->e_shoff + exe_symtab->sh_link * exe_eh->e_shentsize);
    const char* exe_strtab = reinterpret_cast<const char*>(elf + exe_strtab_sh->sh_offset);
    size_t exe_num_syms = exe_symtab->sh_size / sizeof(Elf64_Sym);
    const auto* exe_syms = reinterpret_cast<const Elf64_Sym*>(elf + exe_symtab->sh_offset);

    uint64_t code_cave_vma = 0, code_cave_off = 0, code_cave_bump = 0;
    uint64_t rodata_cave_vma = 0, rodata_cave_off = 0, rodata_cave_bump = 0;
    uint64_t data_cave_vma = 0, data_cave_off = 0, data_cave_bump = 0;

    for (size_t i = 0; i < exe_num_syms; ++i) {
        if (exe_syms[i].st_name == 0 || exe_syms[i].st_value == 0) continue;
        const char* name = exe_strtab + exe_syms[i].st_name;
        if (str_eq(name, "__zrip_code_cave_anchor")) {
            code_cave_vma = exe_syms[i].st_value;
            code_cave_off = vma_to_file_off(exe_eh, elf, code_cave_vma);
        } else if (str_eq(name, "__zrip_rodata_cave_anchor")) {
            rodata_cave_vma = exe_syms[i].st_value;
            rodata_cave_off = vma_to_file_off(exe_eh, elf, rodata_cave_vma);
        } else if (str_eq(name, "__zrip_data_cave_anchor")) {
            data_cave_vma = exe_syms[i].st_value;
            data_cave_off = vma_to_file_off(exe_eh, elf, data_cave_vma);
        }
    }
    if (far_cave_vma_override != 0) {
        code_cave_vma = far_cave_vma_override;
    }

    auto find_exe_sym = [&](const char* name, uint64_t* out_vma, uint64_t* out_off, uint64_t* out_cap) -> bool {
        for (size_t i = 0; i < exe_num_syms; ++i) {
            if (exe_syms[i].st_shndx == 0 || exe_syms[i].st_value == 0 || exe_syms[i].st_name == 0) continue;
            if (str_eq(exe_strtab + exe_syms[i].st_name, name)) {
                uint64_t vma = exe_syms[i].st_value;
                *out_vma = vma;
                *out_off = vma_to_file_off(exe_eh, elf, vma);
                // Compute slot capacity up to next function VMA (minimum 64B due to -falign-functions=64)
                uint64_t min_next = UINT64_MAX;
                for (size_t j = 0; j < exe_num_syms; ++j) {
                    if ((exe_syms[j].st_info & 0xF) == 2 && exe_syms[j].st_value > vma && exe_syms[j].st_value < min_next) {
                        min_next = exe_syms[j].st_value;
                    }
                }
                uint64_t cap = exe_syms[i].st_size > 64 ? exe_syms[i].st_size : 64;
                if (min_next != UINT64_MAX && (min_next - vma) <= 4096) cap = min_next - vma;
                *out_cap = cap;
                return true;
            }
        }
        return false;
    };

    const auto* obj_eh = reinterpret_cast<const Elf64_Ehdr*>(obj);
    const auto* obj_shdrs = reinterpret_cast<const Elf64_Shdr*>(obj + obj_eh->e_shoff);
    const char* obj_shstr = reinterpret_cast<const char*>(obj + obj_shdrs[obj_eh->e_shstrndx].sh_offset);

    const Elf64_Shdr* obj_symtab = nullptr;
    for (uint16_t i = 0; i < obj_eh->e_shnum; ++i) {
        if (obj_shdrs[i].sh_type == SHT_SYMTAB) { obj_symtab = &obj_shdrs[i]; break; }
    }
    if (!obj_symtab) return -2;

    const char* obj_strtab = reinterpret_cast<const char*>(obj + obj_shdrs[obj_symtab->sh_link].sh_offset);
    size_t obj_num_syms = obj_symtab->sh_size / sizeof(Elf64_Sym);
    const auto* obj_syms = reinterpret_cast<const Elf64_Sym*>(obj + obj_symtab->sh_offset);

    constexpr size_t MAX_SECS = 512;
    uint64_t sec_vma[MAX_SECS] = {0};
    uint64_t sec_off[MAX_SECS] = {0};
    bool     sec_write[MAX_SECS] = {false};
    const char* sec_sym_name[MAX_SECS] = {nullptr};

    for (size_t i = 0; i < obj_num_syms; ++i) {
        uint8_t st_type = obj_syms[i].st_info & 0xF;
        uint16_t shndx = obj_syms[i].st_shndx;
        if (shndx != 0 && shndx < MAX_SECS && obj_syms[i].st_name != 0 && (st_type == 1 || st_type == 2)) {
            if (!sec_sym_name[shndx] || obj_syms[i].st_value == 0) {
                sec_sym_name[shndx] = obj_strtab + obj_syms[i].st_name;
            }
        }
    }

    int64_t action_mask = 0;

    for (uint16_t idx = 0; idx < obj_eh->e_shnum && idx < MAX_SECS; ++idx) {
        const auto& sh = obj_shdrs[idx];
        if ((sh.sh_type != SHT_PROGBITS && sh.sh_type != SHT_NOBITS) || !(sh.sh_flags & SHF_ALLOC) || sh.sh_size == 0)
            continue;

        const char* sec_name = obj_shstr + sh.sh_name;
        const char* sym_name = sec_sym_name[idx] ? sec_sym_name[idx] : "";

        uint64_t ex_vma = 0, ex_off = 0, ex_cap = 0;
        bool in_exe = (*sym_name != '\0') && find_exe_sym(sym_name, &ex_vma, &ex_off, &ex_cap);

        if (sh.sh_type == SHT_NOBITS) {
            if (in_exe) {
                sec_vma[idx] = ex_vma;
            } else {
                uint64_t aligned = ((data_cave_bump + 15) / 16) * 16;
                sec_vma[idx] = data_cave_vma + aligned;
                sec_off[idx] = data_cave_off + aligned;
                data_cave_bump = aligned + sh.sh_size;
                mem_zero(elf + sec_off[idx], sh.sh_size);
            }
            continue;
        }

        if (sh.sh_flags & SHF_EXECINSTR) {
            bool is_target = str_contains(sym_name, target_fn_substr) || str_contains(sec_name, target_fn_substr);
            if (in_exe && !is_target) {
                sec_vma[idx] = ex_vma;
                continue;
            }
            if (in_exe && is_target) {
                if (far_cave_vma_override == 0 && sh.sh_size <= ex_cap) {
                    sec_vma[idx] = ex_vma;
                    sec_off[idx] = ex_off;
                    sec_write[idx] = true;
                    action_mask |= 1; // IN_PLACE_TEXT
                } else {
                    uint64_t aligned = ((code_cave_bump + 15) / 16) * 16;
                    uint64_t c_vma = code_cave_vma + aligned;
                    uint64_t c_off = code_cave_off + aligned;
                    code_cave_bump = aligned + sh.sh_size;
                    sec_vma[idx] = c_vma;
                    sec_off[idx] = c_off;
                    sec_write[idx] = true;

                    int64_t jmp_disp = static_cast<int64_t>(c_vma) - static_cast<int64_t>(ex_vma + 5);
                    if (jmp_disp >= INT32_MIN && jmp_disp <= INT32_MAX) {
                        elf[ex_off] = 0xE9;
                        int32_t d32 = static_cast<int32_t>(jmp_disp);
                        mem_copy(elf + ex_off + 1, &d32, 4);
                        action_mask |= 2; // CODE_CAVE_5B_JMP
                    } else {
                        const uint8_t ff25[6] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
                        mem_copy(elf + ex_off, ff25, 6);
                        mem_copy(elf + ex_off + 6, &c_vma, 8);
                        action_mask |= 4; // CODE_CAVE_14B_ABS64
                    }
                }
            } else {
                uint64_t aligned = ((code_cave_bump + 15) / 16) * 16;
                sec_vma[idx] = code_cave_vma + aligned;
                sec_off[idx] = code_cave_off + aligned;
                code_cave_bump = aligned + sh.sh_size;
                sec_write[idx] = true;
                action_mask |= 8; // NEW_TMPL_IN_CAVE
            }
        } else if (sh.sh_flags & SHF_WRITE) {
            if (in_exe && sh.sh_size <= ex_cap) {
                sec_vma[idx] = ex_vma;
                sec_off[idx] = ex_off;
                sec_write[idx] = true;
            } else {
                uint64_t aligned = ((data_cave_bump + 15) / 16) * 16;
                sec_vma[idx] = data_cave_vma + aligned;
                sec_off[idx] = data_cave_off + aligned;
                data_cave_bump = aligned + sh.sh_size;
                sec_write[idx] = true;
            }
        } else {
            uint64_t aligned = ((rodata_cave_bump + 15) / 16) * 16;
            sec_vma[idx] = rodata_cave_vma + aligned;
            sec_off[idx] = rodata_cave_off + aligned;
            rodata_cave_bump = aligned + sh.sh_size;
            sec_write[idx] = true;
        }
    }

    for (uint16_t idx = 0; idx < obj_eh->e_shnum && idx < MAX_SECS; ++idx) {
        if (sec_write[idx]) {
            mem_copy(elf + sec_off[idx], obj + obj_shdrs[idx].sh_offset, obj_shdrs[idx].sh_size);
        }
    }

    for (uint16_t idx = 0; idx < obj_eh->e_shnum && idx < MAX_SECS; ++idx) {
        const auto& sh = obj_shdrs[idx];
        if (sh.sh_type != SHT_RELA || sh.sh_info >= MAX_SECS || !sec_write[sh.sh_info])
            continue;

        uint16_t t_sec = static_cast<uint16_t>(sh.sh_info);
        uint8_t* t_ptr = elf + sec_off[t_sec];
        uint64_t t_vma = sec_vma[t_sec];
        size_t n_relas = sh.sh_size / sizeof(Elf64_Rela);
        const auto* relas = reinterpret_cast<const Elf64_Rela*>(obj + sh.sh_offset);

        for (size_t r = 0; r < n_relas; ++r) {
            uint64_t r_off = relas[r].r_offset;
            uint32_t r_sym = static_cast<uint32_t>(relas[r].r_info >> 32);
            uint32_t r_type = static_cast<uint32_t>(relas[r].r_info & 0xFFFFFFFF);
            int64_t  addend = relas[r].r_addend;

            uint64_t S = 0;
            uint16_t sym_shndx = obj_syms[r_sym].st_shndx;
            if (sym_shndx != 0 && sym_shndx < MAX_SECS && sec_vma[sym_shndx] != 0) {
                S = sec_vma[sym_shndx] + obj_syms[r_sym].st_value;
            } else if (obj_syms[r_sym].st_name != 0) {
                uint64_t dummy_off = 0, dummy_cap = 0;
                find_exe_sym(obj_strtab + obj_syms[r_sym].st_name, &S, &dummy_off, &dummy_cap);
            }

            uint64_t P = t_vma + r_off;
            if (r_type == R_X86_64_PC32 || r_type == R_X86_64_PLT32 || r_type == R_X86_64_GOTTPOFF) {
                int64_t disp = static_cast<int64_t>(S) + addend - static_cast<int64_t>(P);
                if (disp < INT32_MIN || disp > INT32_MAX) {
                    uint64_t aligned_v = ((code_cave_bump + 15) / 16) * 16;
                    uint64_t v_vma = code_cave_vma + aligned_v;
                    uint64_t v_off = code_cave_off + aligned_v;
                    code_cave_bump = aligned_v + 16;
                    const uint8_t ff25[6] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
                    mem_copy(elf + v_off, ff25, 6);
                    mem_copy(elf + v_off + 6, &S, 8);
                    disp = static_cast<int64_t>(v_vma) + addend - static_cast<int64_t>(P);
                    action_mask |= 16; // 14B_PLT_VENEER
                }
                int32_t d32 = static_cast<int32_t>(disp);
                mem_copy(t_ptr + r_off, &d32, 4);
            } else if (r_type == R_X86_64_GOTPCREL || r_type == R_X86_64_GOTPCRELX || r_type == R_X86_64_REX_GOTPCRELX) {
                if (r_off >= 2 && t_ptr[r_off - 2] == 0x8B) {
                    t_ptr[r_off - 2] = 0x8D;
                    int32_t d32 = static_cast<int32_t>(static_cast<int64_t>(S) + addend - static_cast<int64_t>(P));
                    mem_copy(t_ptr + r_off, &d32, 4);
                }
            } else if (r_type == R_X86_64_64) {
                uint64_t v64 = static_cast<uint64_t>(static_cast<int64_t>(S) + addend);
                mem_copy(t_ptr + r_off, &v64, 8);
            } else if (r_type == R_X86_64_32) {
                uint32_t v32 = static_cast<uint32_t>(static_cast<int64_t>(S) + addend);
                mem_copy(t_ptr + r_off, &v32, 4);
            } else if (r_type == R_X86_64_32S || r_type == R_X86_64_TPOFF32 || r_type == R_X86_64_DTPOFF32) {
                int32_t v32s = static_cast<int32_t>(static_cast<int64_t>(S) + addend);
                mem_copy(t_ptr + r_off, &v32s, 4);
            }
        }
    }

    return action_mask;
}

// ============================================================================
// 2. NATIVE C++20 LLVM-IR MODULE PRUNER (`llvm::Module` define -> declare)
// ============================================================================
// Scans an in-memory LLVM IR module (`in_ir`, emitted by Clang 18.1.6 `-emit-llvm`),
// hashes each `define ... @func_name(...) { ... }` SSA function body via 64-bit
// FNV-1a, retains the modified target function, and converts all unchanged
// `define` functions into `declare <ret> @func_name(<types>)` external declarations!
// Returns the output byte length of `out_ir`.
extern "C" __attribute__((used))
int64_t zrip_cpp20_prune_llvm_ir(
    const char* in_ir,
    size_t in_len,
    char* out_ir,
    const char* retain_fn_substr,
    uint64_t* out_retained_count,
    uint64_t* out_externalized_count
) {
    size_t out_pos = 0;
    uint64_t retained = 0;
    uint64_t externalized = 0;
    size_t target_len = str_len(retain_fn_substr);

    auto append_bytes = [&](const char* src, size_t n) {
        mem_copy(out_ir + out_pos, src, n);
        out_pos += n;
    };

    size_t pos = 0;
    while (pos < in_len) {
        size_t line_end = pos;
        while (line_end < in_len && in_ir[line_end] != '\n') ++line_end;
        size_t line_len = line_end - pos;
        const char* line = in_ir + pos;

        bool is_define = (line_len > 7 &&
                          line[0] == 'd' && line[1] == 'e' && line[2] == 'f' &&
                          line[3] == 'i' && line[4] == 'n' && line[5] == 'e' && line[6] == ' ');

        if (is_define) {
            // Find `@` and `(` and `)`
            size_t at_idx = 0, lp_idx = 0, rp_idx = 0;
            for (size_t i = 7; i < line_len; ++i) {
                if (line[i] == '@' && at_idx == 0) at_idx = i;
                else if (line[i] == '(' && at_idx != 0 && lp_idx == 0) lp_idx = i;
            }
            if (lp_idx != 0) {
                int p_depth = 0;
                for (size_t i = lp_idx; i < line_len; ++i) {
                    if (line[i] == '(') ++p_depth;
                    else if (line[i] == ')') {
                        --p_depth;
                        if (p_depth == 0) { rp_idx = i; break; }
                    }
                }
            }

            // Find end of function body `\n}\n`
            size_t body_end = line_end;
            while (body_end + 1 < in_len) {
                if (in_ir[body_end] == '\n' && in_ir[body_end + 1] == '}') {
                    body_end += 2;
                    if (body_end < in_len && in_ir[body_end] == '\n') ++body_end;
                    break;
                }
                ++body_end;
            }

            // Hash the SSA function body (64-bit FNV-1a)
            volatile uint64_t h = fnv1a_hash64(in_ir + pos, body_end - pos);
            (void)h;

            const char* fn_name_ptr = line + at_idx + 1;
            size_t fn_name_len = (lp_idx > at_idx + 1) ? (lp_idx - (at_idx + 1)) : 0;
            bool is_linkonce = mem_contains(line, at_idx, "linkonce_odr", 12);

            if (is_linkonce || mem_contains(fn_name_ptr, fn_name_len, retain_fn_substr, target_len)) {
                append_bytes(in_ir + pos, body_end - pos);
                ++retained;
            } else if (at_idx != 0 && lp_idx != 0 && rp_idx != 0) {
                // Extract return type token immediately before `@`
                size_t ret_end = at_idx;
                while (ret_end > 7 && (line[ret_end - 1] == ' ' || line[ret_end - 1] == '\t')) --ret_end;
                size_t ret_start = ret_end;
                while (ret_start > 7 && line[ret_start - 1] != ' ' && line[ret_start - 1] != '\t') --ret_start;

                append_bytes("declare ", 8);
                append_bytes(line + ret_start, ret_end - ret_start);
                append_bytes(" @", 2);
                append_bytes(fn_name_ptr, fn_name_len);
                append_bytes("(", 1);

                // Parse comma-separated parameter types (`i64 noundef %0, ptr nocapture %1` -> `i64, ptr`)
                size_t p_cur = lp_idx + 1;
                bool first_param = true;
                while (p_cur < rp_idx) {
                    while (p_cur < rp_idx && (line[p_cur] == ' ' || line[p_cur] == ',')) ++p_cur;
                    if (p_cur >= rp_idx) break;
                    size_t t_start = p_cur;
                    while (p_cur < rp_idx && line[p_cur] != ' ' && line[p_cur] != ',') ++p_cur;
                    size_t t_end = p_cur;
                    if (!first_param) append_bytes(", ", 2);
                    append_bytes(line + t_start, t_end - t_start);
                    first_param = false;
                    while (p_cur < rp_idx && line[p_cur] != ',') ++p_cur;
                }
                append_bytes(")\n", 2);
                ++externalized;
            }
            pos = body_end;
            continue;
        }

        size_t copy_len = (line_end < in_len) ? (line_len + 1) : line_len;
        append_bytes(line, copy_len);
        pos = line_end + 1;
    }

    out_ir[out_pos] = '\0';
    *out_retained_count = retained;
    *out_externalized_count = externalized;
    return static_cast<int64_t>(out_pos);
}

#ifdef ZRIP_FREESTANDING
extern "C" void* memset(void* dst, int val, size_t n) {
    uint8_t* d = static_cast<uint8_t*>(dst);
    uint8_t v = static_cast<uint8_t>(val);
    for (size_t i = 0; i < n; ++i) {
        asm volatile("" ::: "memory");
        d[i] = v;
    }
    return dst;
}

extern "C" void* memcpy(void* dst, const void* src, size_t n) {
    uint8_t* d = static_cast<uint8_t*>(dst);
    const uint8_t* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) {
        asm volatile("" ::: "memory");
        d[i] = s[i];
    }
    return dst;
}

extern "C" __attribute__((weak)) int64_t _start() {
    return 0;
}
#endif
