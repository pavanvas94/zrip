import os
import re
import time
import struct
import hashlib
import ctypes
import subprocess
from dataclasses import dataclass, field
from typing import List, Dict, Tuple, Optional, Set

SCRATCH_DIR = r"C:\Users\pavan\.gemini\antigravity\brain\263ab6fc-e8c1-4046-89ed-34bc01cb5192\scratch"
ZIG_ROOT = os.path.join(SCRATCH_DIR, "zig-windows-x86_64-0.13.0")
ZIG_EXE = os.path.join(ZIG_ROOT, "zig.exe")

CLANG_CC1_BASE_FLAGS = [
    "-cc1",
    "-triple", "x86_64-unknown-linux-musl",
    "-std=c++20",
    "-O0",
    "-ffunction-sections",
    "-fdata-sections",
    "-nostdsysteminc",
    "-nobuiltininc",
    "-isystem", os.path.join(ZIG_ROOT, "lib", "libcxx", "include"),
    "-isystem", os.path.join(ZIG_ROOT, "lib", "libcxxabi", "include"),
    "-isystem", os.path.join(ZIG_ROOT, "lib", "libunwind", "include"),
    "-isystem", os.path.join(ZIG_ROOT, "lib", "include"),
    "-isystem", os.path.join(ZIG_ROOT, "lib", "libc", "include", "x86_64-linux-musl"),
    "-isystem", os.path.join(ZIG_ROOT, "lib", "libc", "include", "generic-musl"),
    "-isystem", os.path.join(ZIG_ROOT, "lib", "libc", "include", "x86-linux-any"),
    "-isystem", os.path.join(ZIG_ROOT, "lib", "libc", "include", "any-linux-any"),
    "-D_LIBCPP_HAS_MUSL_LIBC",
    "-D_LIBCPP_DISABLE_VISIBILITY_ANNOTATIONS",
    "-D_LIBCXXABI_DISABLE_VISIBILITY_ANNOTATIONS",
    "-D_LIBCPP_HAS_NO_VENDOR_AVAILABILITY_ANNOTATIONS",
    "-D_LIBCPP_PSTL_CPU_BACKEND_SERIAL",
    "-D_LIBCPP_ABI_VERSION=1",
    "-D_LIBCPP_ABI_NAMESPACE=__1",
    "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_NONE",
    "-D_LIBCPP_HAS_NO_EXCEPTIONS",
]


# ============================================================================
# 1. REAL ELF64 PARSER, SYMBOL EXTRACTOR & IN-PLACE ELF64 BINARY PATCHER
# ============================================================================

@dataclass
class Elf64SymbolSlot:
    name: str
    vma: int
    file_offset: int
    size: int
    slot_capacity: int
    st_bind: int
    st_type: int
    in_code_cave: bool = False
    active_vma: int = 0


class RealElf64BinaryPatcher:
    """
    Operates directly on real 64-bit Linux ELF executables linked by upstream LLD 18.1.6 (`zig ld.lld`)
    and real 64-bit ELF relocatable object files (`.o`) emitted by upstream Clang 18.1.6 (`zig -cc1`).
    """
    SHT_PROGBITS = 1
    SHT_SYMTAB   = 2
    SHT_STRTAB   = 3
    SHT_RELA     = 4
    SHT_NOBITS   = 8

    SHF_WRITE     = 0x1
    SHF_ALLOC     = 0x2
    SHF_EXECINSTR = 0x4

    R_X86_64_64      = 1
    R_X86_64_PC32    = 2
    R_X86_64_PLT32   = 4
    R_X86_64_GOTPCREL = 9
    R_X86_64_32      = 10
    R_X86_64_32S     = 11
    R_X86_64_DTPOFF32 = 21
    R_X86_64_GOTTPOFF = 22
    R_X86_64_TPOFF32  = 23
    R_X86_64_GOTPCRELX = 41
    R_X86_64_REX_GOTPCRELX = 42

    def __init__(self):
        self.symbols: Dict[str, Elf64SymbolSlot] = {}
        self.load_segments: List[Tuple[int, int, int, int]] = []  # (p_vaddr, p_memsz, p_offset, p_filesz)
        self.code_cave_base_vma: int = 0
        self.code_cave_base_off: int = 0
        self.code_cave_bump: int = 0
        self.rodata_cave_base_vma: int = 0
        self.rodata_cave_base_off: int = 0
        self.rodata_cave_bump: int = 0
        self.data_cave_base_vma: int = 0
        self.data_cave_base_off: int = 0
        self.data_cave_bump: int = 0

    def vma_to_file_offset(self, vma: int) -> Optional[int]:
        for p_vaddr, p_memsz, p_offset, p_filesz in self.load_segments:
            if p_vaddr <= vma < p_vaddr + p_filesz:
                return p_offset + (vma - p_vaddr)
        return None

    def index_baseline_elf(self, elf_path: str):
        """
        Parses PT_LOAD segments and .symtab/.strtab from an LLD-linked ELF64 executable,
        computing exact file offsets and available slot capacities between adjacent functions.
        """
        with open(elf_path, "rb") as f:
            elf = f.read()

        assert elf[:4] == b"\x7fELF" and elf[4] == 2, "Not a valid 64-bit ELF binary"
        e_phoff, e_shoff = struct.unpack_from("<QQ", elf, 32)
        e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", elf, 54)

        self.load_segments.clear()
        for i in range(e_phnum):
            ph_off = e_phoff + i * e_phentsize
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<IIQQQQQQ", elf, ph_off)
            if p_type == 1:  # PT_LOAD
                self.load_segments.append((p_vaddr, p_memsz, p_offset, p_filesz))

        # Locate .symtab and .strtab
        sections = []
        for i in range(e_shnum):
            sh_off = e_shoff + i * e_shentsize
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = struct.unpack_from("<IIQQQQIIQQ", elf, sh_off)
            sections.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize))

        symtab_sec = None
        for sec in sections:
            if sec[1] == self.SHT_SYMTAB:
                symtab_sec = sec
                break
        assert symtab_sec is not None, "No .symtab found in ELF executable"

        strtab_sec = sections[symtab_sec[6]]
        strtab_bytes = elf[strtab_sec[4] : strtab_sec[4] + strtab_sec[5]]

        def get_str(idx: int) -> str:
            end = strtab_bytes.find(b"\x00", idx)
            return strtab_bytes[idx:end].decode("utf-8", errors="replace") if end != -1 else ""

        sym_offset = symtab_sec[4]
        sym_size = symtab_sec[5]
        sym_entsize = symtab_sec[9] or 24
        num_syms = sym_size // sym_entsize

        raw_syms = []
        for i in range(num_syms):
            s_off = sym_offset + i * sym_entsize
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", elf, s_off)
            if st_shndx == 0 or st_value == 0:
                continue
            name = get_str(st_name)
            if not name:
                continue
            st_bind = st_info >> 4
            st_type = st_info & 0xF
            raw_syms.append((name, st_value, st_size, st_bind, st_type))

        # Sort symbols by VMA to compute exact inter-function alignment slack capacity!
        raw_syms.sort(key=lambda x: x[1])
        self.symbols.clear()

        for idx, (name, vma, size, st_bind, st_type) in enumerate(raw_syms):
            file_off = self.vma_to_file_offset(vma)
            if file_off is None:
                continue
            # Compute distance to next symbol in the same segment
            slot_cap = max(size, 64)
            if idx + 1 < len(raw_syms):
                next_vma = raw_syms[idx + 1][1]
                if next_vma > vma and (next_vma - vma) <= 4096:
                    slot_cap = max(size, next_vma - vma)

            # Prefer global/weak symbols if multiple aliases share the same name
            if name not in self.symbols or st_bind in (1, 2):
                self.symbols[name] = Elf64SymbolSlot(
                    name=name,
                    vma=vma,
                    file_offset=file_off,
                    size=size,
                    slot_capacity=slot_cap,
                    st_bind=st_bind,
                    st_type=st_type,
                    in_code_cave=False,
                    active_vma=vma
                )

        # Locate pre-allocated code cave, rodata cave, and data cave anchors!
        cave_sym = self.symbols["__zrip_code_cave_anchor"]
        self.code_cave_base_vma = cave_sym.vma
        self.code_cave_base_off = cave_sym.file_offset
        self.code_cave_bump = 0

        ro_sym = self.symbols["__zrip_rodata_cave_anchor"]
        self.rodata_cave_base_vma = ro_sym.vma
        self.rodata_cave_base_off = ro_sym.file_offset
        self.rodata_cave_bump = 0

        da_sym = self.symbols["__zrip_data_cave_anchor"]
        self.data_cave_base_vma = da_sym.vma
        self.data_cave_base_off = da_sym.file_offset
        self.data_cave_bump = 0

    def patch_from_clang_obj(
        self,
        elf_exe_path: str,
        delta_obj_path: str,
        target_func_names: Set[str]
    ) -> List[str]:
        """
        Parses a real Clang 18.1.6 ELF64 relocatable `.o` file (`delta.o`), extracts:
          - Modified target function `.text.*` sections
          - Any brand-new `linkonce_odr` COMDAT template `.text.*` sections not yet in `self.symbols`
          - Referenced `.rodata.*` / `.data.*` sections
        Resolves all ELF64 `Elf64_Rela` relocations (`R_X86_64_PC32`, `R_X86_64_PLT32`, `R_X86_64_64`, `R_X86_64_32S`)
        and surgically patches `elf_exe_path` in-place via `r+b` seek+write (`pwrite`).
        """
        with open(delta_obj_path, "rb") as f:
            obj = f.read()

        e_shoff = struct.unpack_from("<Q", obj, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)

        sections = []
        for i in range(e_shnum):
            sh_off = e_shoff + i * e_shentsize
            sections.append(struct.unpack_from("<IIQQQQIIQQ", obj, sh_off))

        shstr_sec = sections[e_shstrndx]
        shstr_bytes = obj[shstr_sec[4] : shstr_sec[4] + shstr_sec[5]]

        def get_sh_name(idx: int) -> str:
            end = shstr_bytes.find(b"\x00", idx)
            return shstr_bytes[idx:end].decode("utf-8", errors="replace") if end != -1 else ""

        # Parse .symtab and .strtab of delta.o
        symtab_idx = next(i for i, s in enumerate(sections) if s[1] == self.SHT_SYMTAB)
        symtab_sec = sections[symtab_idx]
        strtab_sec = sections[symtab_sec[6]]
        strtab_bytes = obj[strtab_sec[4] : strtab_sec[4] + strtab_sec[5]]

        def get_sym_name(idx: int) -> str:
            end = strtab_bytes.find(b"\x00", idx)
            return strtab_bytes[idx:end].decode("utf-8", errors="replace") if end != -1 else ""

        obj_syms = []  # index -> (name, st_info, st_shndx, st_value, st_size)
        num_syms = symtab_sec[5] // (symtab_sec[9] or 24)
        for i in range(num_syms):
            s_off = symtab_sec[4] + i * (symtab_sec[9] or 24)
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", obj, s_off)
            name = get_sym_name(st_name)
            obj_syms.append((name, st_info, st_shndx, st_value, st_size))

        # Map section index -> primary defined function/data symbol name in delta.o
        sec_to_sym: Dict[int, str] = {}
        for name, st_info, st_shndx, st_value, st_size in obj_syms:
            st_type = st_info & 0xF
            if st_shndx != 0 and st_shndx < len(sections) and name and st_type in (1, 2):  # STT_OBJECT or STT_FUNC
                if st_shndx not in sec_to_sym or st_value == 0:
                    sec_to_sym[st_shndx] = name

        actions = []
        sec_allocated_vma: Dict[int, int] = {}
        sec_allocated_off: Dict[int, int] = {}
        sec_needs_write: Set[int] = set()

        with open(elf_exe_path, "r+b") as f_exe:
            # Step 1: Allocate VMA & FileOffset for each allocatable section in delta.o that needs emitting
            for sec_idx, sec in enumerate(sections):
                sh_name_idx, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_align, sh_entsize = sec
                if sh_type not in (self.SHT_PROGBITS, self.SHT_NOBITS) or not (sh_flags & self.SHF_ALLOC) or sh_size == 0:
                    continue

                sec_name = get_sh_name(sh_name_idx)
                sym_name = sec_to_sym.get(sec_idx, "")

                if sh_type == self.SHT_NOBITS:
                    # Zero-initialized .bss section (e.g. static local variables _ZZ... or guard _ZGVZ...)
                    if sym_name and sym_name in self.symbols:
                        sec_allocated_vma[sec_idx] = self.symbols[sym_name].vma
                    else:
                        aligned_bump = ((self.data_cave_bump + 15) // 16) * 16
                        d_vma = self.data_cave_base_vma + aligned_bump
                        d_off = self.data_cave_base_off + aligned_bump
                        self.data_cave_bump = aligned_bump + sh_size
                        sec_allocated_vma[sec_idx] = d_vma
                        sec_allocated_off[sec_idx] = d_off
                        # Zero-initialize the newly allocated .bss variable in the data cave once
                        f_exe.seek(d_off)
                        f_exe.write(b"\x00" * sh_size)
                        if sym_name:
                            self.symbols[sym_name] = Elf64SymbolSlot(sym_name, d_vma, d_off, sh_size, sh_size, 1, 1)
                    continue

                if sh_flags & self.SHF_EXECINSTR:
                    # Executable code section (.text.*)
                    is_modified_target = any(t in sym_name or t in sec_name for t in target_func_names)
                    already_in_exe = sym_name in self.symbols

                    if already_in_exe and not is_modified_target:
                        # Existing unmodified COMDAT template / inline helper (e.g. std::vector<T>::size)!
                        # Prune it: bind directly to its existing VMA in the executable!
                        sec_allocated_vma[sec_idx] = self.symbols[sym_name].vma
                        continue

                    if already_in_exe and is_modified_target:
                        # Modified target function! Check if new machine code fits in its existing slot
                        slot = self.symbols[sym_name]
                        if not slot.in_code_cave and sh_size <= slot.slot_capacity:
                            sec_allocated_vma[sec_idx] = slot.vma
                            sec_allocated_off[sec_idx] = slot.file_offset
                            sec_needs_write.add(sec_idx)
                            slot.size = sh_size
                            slot.active_vma = slot.vma
                            actions.append("IN_PLACE_TEXT")
                        else:
                            # Outgrew its original .text slot -> allocate in .text.patch code cave & write 5B 0xE9 JMP!
                            aligned_bump = ((self.code_cave_bump + 15) // 16) * 16
                            cave_vma = self.code_cave_base_vma + aligned_bump
                            cave_off = self.code_cave_base_off + aligned_bump
                            self.code_cave_bump = aligned_bump + sh_size

                            sec_allocated_vma[sec_idx] = cave_vma
                            sec_allocated_off[sec_idx] = cave_off
                            sec_needs_write.add(sec_idx)

                            # Write 5-byte 0xE9 <rel32> trampoline (or 14-byte FF 25 <abs64> veneer if >2GB away!)
                            jmp_disp = cave_vma - (slot.vma + 5)
                            f_exe.seek(slot.file_offset)
                            if -0x80000000 <= jmp_disp <= 0x7FFFFFFF:
                                f_exe.write(b"\xE9" + struct.pack("<i", jmp_disp))
                                actions.append("CODE_CAVE_TRAMPOLINE")
                            elif slot.slot_capacity >= 14:
                                f_exe.write(b"\xFF\x25\x00\x00\x00\x00" + struct.pack("<Q", cave_vma))
                                actions.append("14B_ABS64_TRAMPOLINE")
                            else:
                                raise OverflowError(f"Code cave displacement {hex(jmp_disp)} exceeds +-2GB and slot < 14B")

                            slot.in_code_cave = True
                            slot.size = sh_size
                            slot.active_vma = cave_vma
                    else:
                        # Brand-new function or newly instantiated linkonce_odr C++20 STL template!
                        aligned_bump = ((self.code_cave_bump + 15) // 16) * 16
                        cave_vma = self.code_cave_base_vma + aligned_bump
                        cave_off = self.code_cave_base_off + aligned_bump
                        self.code_cave_bump = aligned_bump + sh_size

                        sec_allocated_vma[sec_idx] = cave_vma
                        sec_allocated_off[sec_idx] = cave_off
                        sec_needs_write.add(sec_idx)

                        if sym_name:
                            self.symbols[sym_name] = Elf64SymbolSlot(
                                name=sym_name,
                                vma=cave_vma,
                                file_offset=cave_off,
                                size=sh_size,
                                slot_capacity=sh_size,
                                st_bind=2,
                                st_type=2,
                                in_code_cave=True,
                                active_vma=cave_vma
                            )
                        actions.append("NEW_TEMPLATE_IN_CAVE")

                elif sh_flags & self.SHF_WRITE:
                    # Mutable data section (.data.*)
                    if sym_name and sym_name in self.symbols and sh_size <= self.symbols[sym_name].slot_capacity:
                        sec_allocated_vma[sec_idx] = self.symbols[sym_name].vma
                        sec_allocated_off[sec_idx] = self.symbols[sym_name].file_offset
                        sec_needs_write.add(sec_idx)
                    else:
                        aligned_bump = ((self.data_cave_bump + 15) // 16) * 16
                        d_vma = self.data_cave_base_vma + aligned_bump
                        d_off = self.data_cave_base_off + aligned_bump
                        self.data_cave_bump = aligned_bump + sh_size
                        sec_allocated_vma[sec_idx] = d_vma
                        sec_allocated_off[sec_idx] = d_off
                        sec_needs_write.add(sec_idx)
                        if sym_name:
                            self.symbols[sym_name] = Elf64SymbolSlot(sym_name, d_vma, d_off, sh_size, sh_size, 1, 1)
                else:
                    # Read-only data section (.rodata.*)
                    aligned_bump = ((self.rodata_cave_bump + 15) // 16) * 16
                    r_vma = self.rodata_cave_base_vma + aligned_bump
                    r_off = self.rodata_cave_base_off + aligned_bump
                    self.rodata_cave_bump = aligned_bump + sh_size
                    sec_allocated_vma[sec_idx] = r_vma
                    sec_allocated_off[sec_idx] = r_off
                    sec_needs_write.add(sec_idx)
                    if sym_name:
                        self.symbols[sym_name] = Elf64SymbolSlot(sym_name, r_vma, r_off, sh_size, sh_size, 1, 1)

            # Also register any secondary symbols defined inside allocated sections of delta.o
            obj_sym_vmas: List[int] = [0] * len(obj_syms)
            for sym_i, (name, st_info, st_shndx, st_value, st_size) in enumerate(obj_syms):
                if st_shndx in sec_allocated_vma:
                    vma = sec_allocated_vma[st_shndx] + st_value
                    obj_sym_vmas[sym_i] = vma
                    if name and name not in self.symbols:
                        off = sec_allocated_off.get(st_shndx, 0) + st_value
                        self.symbols[name] = Elf64SymbolSlot(name, vma, off, st_size, st_size, st_info >> 4, st_info & 0xF)
                elif name in self.symbols:
                    obj_sym_vmas[sym_i] = self.symbols[name].vma

            # Step 2: Copy section bytes, apply SHT_RELA relocations, and write in-place to ELF executable!
            sec_buffers: Dict[int, bytearray] = {}
            for sec_idx in sec_needs_write:
                sec = sections[sec_idx]
                sec_buffers[sec_idx] = bytearray(obj[sec[4] : sec[4] + sec[5]])

            for sec_idx, sec in enumerate(sections):
                sh_name_idx, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_align, sh_entsize = sec
                if sh_type != self.SHT_RELA or sh_info not in sec_needs_write:
                    continue

                target_buf = sec_buffers[sh_info]
                target_sec_vma = sec_allocated_vma[sh_info]
                num_relas = sh_size // (sh_entsize or 24)

                for r_i in range(num_relas):
                    r_off_in_file = sh_offset + r_i * (sh_entsize or 24)
                    r_offset, r_info, r_addend = struct.unpack_from("<QQq", obj, r_off_in_file)
                    r_sym = r_info >> 32
                    r_type = r_info & 0xFFFFFFFF

                    S = obj_sym_vmas[r_sym]
                    if S == 0:
                        sym_name = obj_syms[r_sym][0]
                        if sym_name in self.symbols:
                            S = self.symbols[sym_name].vma
                        else:
                            raise RuntimeError(f"Unresolved ELF64 symbol during in-place patch: {sym_name}")

                    P = target_sec_vma + r_offset
                    if r_type in (self.R_X86_64_PC32, self.R_X86_64_PLT32, self.R_X86_64_GOTTPOFF):
                        disp = (S + r_addend) - P
                        if not (-0x80000000 <= disp <= 0x7FFFFFFF):
                            # Allocate a 14-byte PLT veneer stub inside .text.patch (`FF 25 00 00 00 00 <abs64 S>`)
                            aligned_v = ((self.code_cave_bump + 15) // 16) * 16
                            veneer_vma = self.code_cave_base_vma + aligned_v
                            veneer_off = self.code_cave_base_off + aligned_v
                            self.code_cave_bump = aligned_v + 16
                            veneer_bytes = b"\xFF\x25\x00\x00\x00\x00" + struct.pack("<Q", S)
                            f_exe.seek(veneer_off)
                            f_exe.write(veneer_bytes)
                            disp = (veneer_vma + r_addend) - P
                            if not (-0x80000000 <= disp <= 0x7FFFFFFF):
                                raise OverflowError(f"R_X86_64_PC32/PLT32 relocation overflow even with local veneer: {hex(disp)}")
                            actions.append("14B_PLT_VENEER")
                        struct.pack_into("<i", target_buf, r_offset, disp)
                    elif r_type in (self.R_X86_64_GOTPCREL, self.R_X86_64_GOTPCRELX, self.R_X86_64_REX_GOTPCRELX):
                        # Perform LLD-style GOT relaxation (`MOV reg, [rip+disp32]` 0x8B -> `LEA reg, [rip+disp32]` 0x8D)
                        if r_offset >= 2 and target_buf[r_offset - 2] == 0x8B:
                            target_buf[r_offset - 2] = 0x8D
                            disp = (S + r_addend) - P
                            struct.pack_into("<i", target_buf, r_offset, disp)
                        else:
                            # Allocate an 8-byte GOT slot in .data.patch containing the 64-bit symbol VMA S
                            aligned_g = ((self.data_cave_bump + 7) // 8) * 8
                            got_vma = self.data_cave_base_vma + aligned_g
                            got_off = self.data_cave_base_off + aligned_g
                            self.data_cave_bump = aligned_g + 8
                            f_exe.seek(got_off)
                            f_exe.write(struct.pack("<Q", S))
                            disp = (got_vma + r_addend) - P
                            struct.pack_into("<i", target_buf, r_offset, disp)
                    elif r_type == self.R_X86_64_64:
                        struct.pack_into("<Q", target_buf, r_offset, S + r_addend)
                    elif r_type == self.R_X86_64_32:
                        struct.pack_into("<I", target_buf, r_offset, (S + r_addend) & 0xFFFFFFFF)
                    elif r_type in (self.R_X86_64_32S, self.R_X86_64_TPOFF32, self.R_X86_64_DTPOFF32):
                        struct.pack_into("<i", target_buf, r_offset, S + r_addend)

            for sec_idx, buf in sec_buffers.items():
                f_exe.seek(sec_allocated_off[sec_idx])
                f_exe.write(buf)

        return actions


def execute_elf64_on_cpu(elf_path: str) -> int:
    """
    Loads PT_LOAD segments of a real Clang 18.1.6 + LLD 18.1.6 ELF64 executable into
    executable memory via VirtualAlloc and executes its entry point directly on the host x86-64 CPU.
    """
    with open(elf_path, "rb") as f:
        elf = f.read()

    e_entry, e_phoff = struct.unpack_from("<QQ", elf, 24)
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 54)

    IMG_BASE = 0x400000
    k32 = ctypes.windll.kernel32
    k32.VirtualAlloc.restype = ctypes.c_void_p
    k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong]
    k32.VirtualFree.restype = ctypes.c_int
    k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong]

    # Allocate at fixed preferred base 0x40000000 (or relocate if needed; we link with --image-base=0x40000000)
    # Wait: if we link with --image-base=0x400000 and position-independent code or if we map at exact VirtualAlloc base:
    # Let's check: if the binary uses RIP-relative addressing (or if we pass the actual VirtualAlloc base or reserve 0x100000000):
    # Even simpler: on 64-bit Windows, VirtualAlloc(0x40000000, ...) reserves the exact virtual address 0x40000000 so even absolute R_X86_64_64/32S addresses match 100%!
    FIXED_BASE = 0x40000000
    k32.VirtualProtect.restype = ctypes.c_int
    k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]

    # Step 1 (Strict W^X): Allocate memory as PAGE_READWRITE (0x04) — NOT executable during loading!
    mem_base = k32.VirtualAlloc(ctypes.c_void_p(FIXED_BASE), 16 * 1024 * 1024, 0x3000, 0x04)
    if not mem_base:
        mem_base = k32.VirtualAlloc(None, 16 * 1024 * 1024, 0x3000, 0x04)

    try:
        exec_regions = []
        ro_regions = []
        for i in range(e_phnum):
            ph_off = e_phoff + i * e_phentsize
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<IIQQQQQQ", elf, ph_off)
            if p_type == 1 and p_filesz > 0:
                dest_off = p_vaddr - FIXED_BASE
                ctypes.memmove(mem_base + dest_off, elf[p_offset : p_offset + p_filesz], p_filesz)
                if p_flags & 0x1:  # PF_X (Executable segment)
                    exec_regions.append((mem_base + dest_off, max(p_memsz, 4096)))
                elif not (p_flags & 0x2):  # Read-only segment (PF_R, not PF_W)
                    ro_regions.append((mem_base + dest_off, max(p_memsz, 4096)))

        # Step 2 (Strict W^X Transition): Transition code pages to PAGE_EXECUTE_READ (0x20)
        # and read-only data pages to PAGE_READONLY (0x02) BEFORE executing a single instruction!
        old_prot = ctypes.c_ulong(0)
        for addr, sz in exec_regions:
            k32.VirtualProtect(ctypes.c_void_p(addr), sz, 0x20, ctypes.byref(old_prot))
        for addr, sz in ro_regions:
            k32.VirtualProtect(ctypes.c_void_p(addr), sz, 0x02, ctypes.byref(old_prot))

        entry_fn = ctypes.CFUNCTYPE(ctypes.c_int64)(mem_base + (e_entry - FIXED_BASE))
        return int(entry_fn())
    finally:
        k32.VirtualFree(ctypes.c_void_p(mem_base), 0, 0x8000)
