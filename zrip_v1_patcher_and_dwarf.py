import os
import struct
import ctypes
from dataclasses import dataclass, field
from typing import List, Dict, Tuple, Optional
from zrip_v1_frontend import CompiledFunction, RelocEntry, LSDAUnwindRecord, DWARFLineEntry

# ============================================================================
# PHASE 3 & 4: PRODUCTION ELF64 + PE32+ LINKER, IN-PLACE PATCHER,
#              LSDA UNWIND TABLE, .RODATA/.DATA CAVES & DWARF DEBUG PATCHER
# ============================================================================

@dataclass
class V1SymbolSlot:
    mangled_name: str
    demangled_name: str
    tu_id: str
    rva: int
    file_offset: int
    slot_capacity: int
    current_size: int
    unwind_index: int
    dwarf_index: int
    structural_hash: int
    in_code_cave: bool = False
    lsda_rva: int = 0
    active_code_rva: int = 0


class V1BinaryLinkerAndPatcher:
    """
    Memory & Disk Section Layout (Supports both PE32+ executable & ELF64 mirror):
      - .text    (RVA 0x01000, Raw 0x00400, Size 0x40000 = 256 KB, RX): Baseline 64B-aligned slots
      - .patch   (RVA 0x41000, Raw 0x40400, Size 0x10000 =  64 KB, RX): Code Cave + New Templates
      - .rodata  (RVA 0x51000, Raw 0x50400, Size 0x04000 =  16 KB, R ): Switch Jump Tables & Constants
      - .data    (RVA 0x55000, Raw 0x54400, Size 0x04000 =  16 KB, RW): Static Locals + ASan Shadow Table
      - .eh_lsda (RVA 0x59000, Raw 0x58400, Size 0x08000 =  32 KB, R ): .eh_frame_hdr + .gcc_except_table
      - .debug   (RVA 0x61000, Raw 0x60400, Size 0x08000 =  32 KB, R ): DWARF Subprogram + Line Table
      - .idata   (RVA 0x69000, Raw 0x68400, Size 0x00200 = 512 B,  RW): Kernel32 IAT
    """
    IMAGE_BASE  = 0x140000000

    TEXT_RVA    = 0x01000
    TEXT_RAW    = 0x00400
    TEXT_SIZE   = 0x40000

    PATCH_RVA   = 0x41000
    PATCH_RAW   = 0x40400
    PATCH_SIZE  = 0x10000

    RODATA_RVA  = 0x51000
    RODATA_RAW  = 0x50400
    RODATA_SIZE = 0x04000

    DATA_RVA    = 0x55000
    DATA_RAW    = 0x54400
    DATA_SIZE   = 0x04000

    EH_RVA      = 0x59000
    EH_RAW      = 0x58400
    EH_SIZE     = 0x08000  # First 16KB: 16-byte FDE/Unwind entries; Second 16KB (+0x4000): LSDA blobs

    DEBUG_RVA   = 0x61000
    DEBUG_RAW   = 0x60400
    DEBUG_SIZE  = 0x20000  # First 32KB: 32-byte DW_TAG_subprogram records; Next 96KB (+0x8000): Line entries

    IDATA_RVA   = 0x81000
    IDATA_RAW   = 0x80400
    IDATA_SIZE  = 0x00200

    IAT_EXITPROCESS_RVA = 0x81048
    SIZE_OF_IMAGE       = 0x82000

    def __init__(self):
        self.symbol_table: Dict[str, V1SymbolSlot] = {}
        self.data_symbols: Dict[str, Tuple[int, int]] = {}  # mangled_var -> (rva, file_offset)
        self.cave_bump: int = 0
        self.rodata_bump: int = 0
        self.data_bump: int = 256  # First 256 bytes of .data reserved for __asan_shadow_base!
        self.lsda_bump: int = 0x4000
        self.dwarf_line_bump: int = 0x8000
        self.next_unwind_idx: int = 0
        self.next_dwarf_idx: int = 0

    def full_link(
        self,
        compiled_funcs: List[CompiledFunction],
        exe_path: str,
        elf_path: Optional[str] = None,
        slot_alignment: int = 64
    ) -> Dict[str, V1SymbolSlot]:
        total_file_size = self.IDATA_RAW + self.IDATA_SIZE
        pe = bytearray(total_file_size)

        self._write_pe_headers(pe)
        self._write_idata_section(pe)

        pe[self.TEXT_RAW : self.TEXT_RAW + self.TEXT_SIZE] = b"\xCC" * self.TEXT_SIZE
        pe[self.PATCH_RAW : self.PATCH_RAW + self.PATCH_SIZE] = b"\xCC" * self.PATCH_SIZE

        # Initialize __asan_shadow_base at the start of .data (RVA 0x55000):
        # Bytes 0..7 = 0x00 (64 bytes of valid memory); Bytes 8..255 = 0xF1 (ASan stack-left/right redzone poison!)
        self.data_symbols.clear()
        self.data_symbols["__asan_shadow_base"] = (self.DATA_RVA, self.DATA_RAW)
        pe[self.DATA_RAW : self.DATA_RAW + 8] = b"\x00" * 8
        pe[self.DATA_RAW + 8 : self.DATA_RAW + 256] = b"\xF1" * 248

        self.symbol_table.clear()
        self.cave_bump = 0
        self.rodata_bump = 0
        self.data_bump = 256
        self.lsda_bump = 0x4000
        self.dwarf_line_bump = 0x8000
        self.next_unwind_idx = 0
        self.next_dwarf_idx = 0

        # Emit _start stub at RVA 0x1000
        start_stub = bytearray(b"\x48\x83\xEC\x28\xE8\x00\x00\x00\x00\x89\xC1\xFF\x15\x00\x00\x00\x00\xCC")
        pe[self.TEXT_RAW : self.TEXT_RAW + len(start_stub)] = start_stub

        # Deduplicate WEAK_ODR (COMDAT folding for inline/template functions), while keeping INTERNAL symbols distinct via mangled_name
        seen_mangled = set()
        unique_funcs: List[CompiledFunction] = []
        for fn in compiled_funcs:
            if fn.mangled_name not in seen_mangled:
                seen_mangled.add(fn.mangled_name)
                unique_funcs.append(fn)

        cur_text_off = slot_alignment
        for fn in unique_funcs:
            code_len = len(fn.code)
            alloc_cap = max(slot_alignment, ((code_len + slot_alignment - 1) // slot_alignment) * slot_alignment)
            fn_rva = self.TEXT_RVA + cur_text_off
            fn_file_off = self.TEXT_RAW + cur_text_off

            u_idx = self.next_unwind_idx
            self.next_unwind_idx += 1
            d_idx = self.next_dwarf_idx
            self.next_dwarf_idx += 1

            # Allocate .rodata blobs and static locals for this function
            self._allocate_function_data_and_rodata(pe, fn, fn_rva, fn_file_off)

            # Write LSDA record if function has RAII / exception landing pad
            lsda_rva = self._write_unwind_and_lsda(pe, u_idx, fn_rva, code_len, fn.lsda)

            # Write DWARF DW_TAG_subprogram & line numbers
            self._write_dwarf_record(pe, d_idx, fn, fn_rva, code_len)

            self.symbol_table[fn.mangled_name] = V1SymbolSlot(
                mangled_name=fn.mangled_name,
                demangled_name=fn.name,
                tu_id=fn.tu_id,
                rva=fn_rva,
                file_offset=fn_file_off,
                slot_capacity=alloc_cap,
                current_size=code_len,
                unwind_index=u_idx,
                dwarf_index=d_idx,
                structural_hash=fn.structural_hash,
                in_code_cave=False,
                lsda_rva=lsda_rva,
                active_code_rva=fn_rva
            )
            pe[fn_file_off : fn_file_off + code_len] = fn.code
            cur_text_off += alloc_cap

        # Patch _start call to main
        main_slot = self.symbol_table["main"]
        struct.pack_into("<i", pe, self.TEXT_RAW + 5, main_slot.rva - (self.TEXT_RVA + 9))
        struct.pack_into("<i", pe, self.TEXT_RAW + 13, self.IAT_EXITPROCESS_RVA - (self.TEXT_RVA + 17))

        # Resolve all R_X86_64_PC32 and R_X86_64_DATA32 relocations
        for fn in unique_funcs:
            src_slot = self.symbol_table[fn.mangled_name]
            self._resolve_relocations_into_buffer(pe, src_slot.file_offset, src_slot.rva, fn.relocs)

        with open(exe_path, "wb") as f:
            f.write(pe)

        if elf_path:
            self._write_elf64_mirror(pe, elf_path)

        return self.symbol_table

    def patch_functions_in_place(
        self,
        exe_path: str,
        compiled_funcs: List[CompiledFunction],
        elf_path: Optional[str] = None
    ) -> List[str]:
        """
        In-place binary patcher supporting:
          1. Direct .text slot overwrite (IN_PLACE_TEXT)
          2. 5-byte 0xE9 JMP rel32 code-cave detour (CODE_CAVE_TRAMPOLINE)
          3. Brand-new WEAK_ODR template specialization allocation into .patch (NEW_TEMPLATE_IN_CAVE)
          4. .rodata.patch switch jump tables & .data.patch persistent static variables
          5. .eh_frame_hdr + .gcc_except_table LSDA unwind updates
          6. In-place DWARF DW_AT_low_pc / DW_AT_high_pc and .debug_line updates
        """
        actions = []
        with open(exe_path, "r+b") as f:
            # First pass: Ensure any brand-new functions (like newly instantiated templates) get a slot allocated in .patch!
            for fn in compiled_funcs:
                if fn.mangled_name not in self.symbol_table:
                    aligned_cave = ((self.cave_bump + 15) // 16) * 16
                    new_size = len(fn.code)
                    cave_rva = self.PATCH_RVA + aligned_cave
                    cave_file_off = self.PATCH_RAW + aligned_cave
                    self.cave_bump = aligned_cave + max(new_size, 32)

                    u_idx = self.next_unwind_idx
                    self.next_unwind_idx += 1
                    d_idx = self.next_dwarf_idx
                    self.next_dwarf_idx += 1

                    self.symbol_table[fn.mangled_name] = V1SymbolSlot(
                        mangled_name=fn.mangled_name,
                        demangled_name=fn.name,
                        tu_id=fn.tu_id,
                        rva=cave_rva,
                        file_offset=cave_file_off,
                        slot_capacity=new_size,
                        current_size=new_size,
                        unwind_index=u_idx,
                        dwarf_index=d_idx,
                        structural_hash=fn.structural_hash,
                        in_code_cave=True,
                        lsda_rva=0,
                        active_code_rva=cave_rva
                    )
                    actions.append("NEW_TEMPLATE_IN_CAVE")

            # Second pass: Resolve relocations, allocate .rodata/.data patches, write machine code, update LSDA & DWARF
            for fn in compiled_funcs:
                slot = self.symbol_table[fn.mangled_name]
                new_code = bytearray(fn.code)
                new_size = len(new_code)

                # Decide placement: fits in existing slot vs. detour to .patch code cave
                if not slot.in_code_cave and new_size <= slot.slot_capacity:
                    target_rva = slot.rva
                    target_file_off = slot.file_offset
                    pad_len = slot.slot_capacity - new_size
                    actions.append("IN_PLACE_TEXT")
                elif slot.in_code_cave and new_size <= slot.slot_capacity:
                    target_rva = slot.rva
                    target_file_off = slot.file_offset
                    pad_len = slot.slot_capacity - new_size
                else:
                    # Outgrew its slot -> allocate in .patch code cave and write 5B JMP at original slot!
                    aligned_cave = ((self.cave_bump + 15) // 16) * 16
                    target_rva = self.PATCH_RVA + aligned_cave
                    target_file_off = self.PATCH_RAW + aligned_cave
                    self.cave_bump = aligned_cave + new_size
                    pad_len = 0

                    # Write 5-byte unconditional jump (0xE9 <rel32>) at original .text entry point
                    jmp_disp32 = target_rva - (slot.rva + 5)
                    f.seek(slot.file_offset)
                    f.write(b"\xE9" + struct.pack("<i", jmp_disp32))
                    slot.in_code_cave = True
                    slot.slot_capacity = new_size
                    actions.append("CODE_CAVE_TRAMPOLINE")

                # Allocate any new .rodata switch tables or .data static locals via file seek/write
                self._patch_function_data_and_rodata_on_disk(f, fn, new_code, target_rva)

                # Resolve R_X86_64_PC32 and R_X86_64_DATA32 relocations in new_code
                self._resolve_relocations_into_buffer(new_code, 0, target_rva, fn.relocs)

                # Write machine code to target_file_off
                f.seek(target_file_off)
                f.write(new_code + (b"\xCC" * pad_len))

                # Update .eh_lsda unwind & LSDA table on disk
                lsda_rva = self._patch_unwind_and_lsda_on_disk(f, slot.unwind_index, target_rva, new_size, fn.lsda)
                slot.lsda_rva = lsda_rva
                slot.current_size = new_size
                slot.structural_hash = fn.structural_hash
                slot.active_code_rva = target_rva

                # Update DWARF DW_AT_low_pc / DW_AT_high_pc and .debug_line on disk
                self._patch_dwarf_on_disk(f, slot.dwarf_index, fn, target_rva, new_size)

        if elf_path and os.path.exists(elf_path):
            with open(exe_path, "rb") as f_pe:
                pe_data = bytearray(f_pe.read())
            self._write_elf64_mirror(pe_data, elf_path)

        return actions

    def _allocate_function_data_and_rodata(self, pe: bytearray, fn: CompiledFunction, fn_rva: int, fn_file_off: int):
        # 1. Static local variables in .data
        for _, mangled_var, init_val in fn.static_vars:
            if mangled_var not in self.data_symbols:
                var_rva = self.DATA_RVA + self.data_bump
                var_raw = self.DATA_RAW + self.data_bump
                self.data_bump += 8
                self.data_symbols[mangled_var] = (var_rva, var_raw)
                struct.pack_into("<q", pe, var_raw, init_val)

        # 2. Switch jump tables / constant blobs in .rodata
        for disp_off, blob in fn.rodata_blobs:
            blob_rva = self.RODATA_RVA + self.rodata_bump
            blob_raw = self.RODATA_RAW + self.rodata_bump
            self.rodata_bump += ((len(blob) + 7) // 8) * 8
            pe[blob_raw : blob_raw + len(blob)] = blob
            # Patch RIP-relative displacement inside fn.code
            instr_end_rva = fn_rva + disp_off + 4
            struct.pack_into("<i", fn.code, disp_off, blob_rva - instr_end_rva)

    def _patch_function_data_and_rodata_on_disk(self, f, fn: CompiledFunction, new_code: bytearray, target_rva: int):
        for _, mangled_var, init_val in fn.static_vars:
            if mangled_var not in self.data_symbols:
                var_rva = self.DATA_RVA + self.data_bump
                var_raw = self.DATA_RAW + self.data_bump
                self.data_bump += 8
                self.data_symbols[mangled_var] = (var_rva, var_raw)
                f.seek(var_raw)
                f.write(struct.pack("<q", init_val))

        for disp_off, blob in fn.rodata_blobs:
            blob_rva = self.RODATA_RVA + self.rodata_bump
            blob_raw = self.RODATA_RAW + self.rodata_bump
            self.rodata_bump += ((len(blob) + 7) // 8) * 8
            f.seek(blob_raw)
            f.write(blob)
            instr_end_rva = target_rva + disp_off + 4
            struct.pack_into("<i", new_code, disp_off, blob_rva - instr_end_rva)

    def _resolve_relocations_into_buffer(self, buf: bytearray, base_file_off: int, func_rva: int, relocs: List[RelocEntry]):
        for rel in relocs:
            patch_rva = func_rva + rel.offset_in_func
            patch_buf_off = base_file_off + rel.offset_in_func
            if rel.reloc_type == "R_X86_64_DATA32":
                target_rva, _ = self.data_symbols[rel.target_symbol]
            else:
                target_rva = self.symbol_table[rel.target_symbol].rva
            disp32 = target_rva + rel.addend - patch_rva
            struct.pack_into("<i", buf, patch_buf_off, disp32)

    def _write_unwind_and_lsda(
        self, pe: bytearray, u_idx: int, fn_rva: int, code_len: int, lsda: Optional[LSDAUnwindRecord]
    ) -> int:
        lsda_rva = 0
        if lsda and lsda.has_landing_pad:
            lsda_rva = self.EH_RVA + self.lsda_bump
            lsda_raw = self.EH_RAW + self.lsda_bump
            payload = lsda.lsda_bytes
            pe[lsda_raw : lsda_raw + len(payload)] = payload
            self.lsda_bump += ((len(payload) + 7) // 8) * 8

        # 16-byte Unwind/FDE entry: (begin_rva, end_rva, lsda_rva, landing_pad_offset)
        lp_off = lsda.landing_pad_offset if (lsda and lsda.has_landing_pad) else 0
        u_raw = self.EH_RAW + u_idx * 16
        struct.pack_into("<IIII", pe, u_raw, fn_rva, fn_rva + code_len, lsda_rva, lp_off)
        return lsda_rva

    def _patch_unwind_and_lsda_on_disk(
        self, f, u_idx: int, fn_rva: int, code_len: int, lsda: Optional[LSDAUnwindRecord]
    ) -> int:
        lsda_rva = 0
        if lsda and lsda.has_landing_pad:
            lsda_rva = self.EH_RVA + self.lsda_bump
            lsda_raw = self.EH_RAW + self.lsda_bump
            payload = lsda.lsda_bytes
            f.seek(lsda_raw)
            f.write(payload)
            self.lsda_bump += ((len(payload) + 7) // 8) * 8

        lp_off = lsda.landing_pad_offset if (lsda and lsda.has_landing_pad) else 0
        u_raw = self.EH_RAW + u_idx * 16
        f.seek(u_raw)
        f.write(struct.pack("<IIII", fn_rva, fn_rva + code_len, lsda_rva, lp_off))
        return lsda_rva

    def _write_dwarf_record(self, pe: bytearray, d_idx: int, fn: CompiledFunction, fn_rva: int, code_len: int):
        line_table_rva = self.DEBUG_RVA + self.dwarf_line_bump
        line_table_raw = self.DEBUG_RAW + self.dwarf_line_bump
        num_lines = len(fn.dwarf_lines)
        for i, le in enumerate(fn.dwarf_lines):
            struct.pack_into("<III", pe, line_table_raw + i * 12, fn_rva + le.code_offset, le.rel_line, le.abs_line)
        self.dwarf_line_bump += max(12, num_lines * 12)

        # 32-byte DW_TAG_subprogram entry: (low_pc_rva, high_pc_rva, line_table_rva, num_lines, name_hash64, pad64)
        name_hash = struct.unpack("<Q", fn.mangled_name.encode("utf-8").ljust(8, b"\x00")[:8])[0]
        d_raw = self.DEBUG_RAW + d_idx * 32
        struct.pack_into("<IIIIQQ", pe, d_raw, fn_rva, fn_rva + code_len, line_table_rva, num_lines, name_hash, fn.structural_hash)

    def _patch_dwarf_on_disk(self, f, d_idx: int, fn: CompiledFunction, fn_rva: int, code_len: int):
        line_table_rva = self.DEBUG_RVA + self.dwarf_line_bump
        line_table_raw = self.DEBUG_RAW + self.dwarf_line_bump
        num_lines = len(fn.dwarf_lines)
        line_buf = bytearray(num_lines * 12)
        for i, le in enumerate(fn.dwarf_lines):
            struct.pack_into("<III", line_buf, i * 12, fn_rva + le.code_offset, le.rel_line, le.abs_line)
        f.seek(line_table_raw)
        f.write(line_buf)
        self.dwarf_line_bump += max(12, num_lines * 12)

        name_hash = struct.unpack("<Q", fn.mangled_name.encode("utf-8").ljust(8, b"\x00")[:8])[0]
        d_raw = self.DEBUG_RAW + d_idx * 32
        f.seek(d_raw)
        f.write(struct.pack("<IIIIQQ", fn_rva, fn_rva + code_len, line_table_rva, num_lines, name_hash, fn.structural_hash))

    def _write_pe_headers(self, pe: bytearray):
        pe[0:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe_off = 0x80
        pe[pe_off : pe_off + 4] = b"PE\x00\x00"

        coff_off = pe_off + 4
        num_sections = 7  # .text, .patch, .rodata, .data, .eh_lsda, .debug, .idata
        struct.pack_into("<HHIIIHH", pe, coff_off, 0x8664, num_sections, 0, 0, 0, 240, 0x0022)

        opt_off = coff_off + 20
        struct.pack_into(
            "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
            pe, opt_off,
            0x20B, 14, 0,
            self.TEXT_SIZE + self.PATCH_SIZE, 0x19000, 0,
            self.TEXT_RVA, self.TEXT_RVA,
            self.IMAGE_BASE,
            0x1000, 0x200,
            6, 0, 0, 0, 6, 0,
            0, self.SIZE_OF_IMAGE, 0x400, 0,
            3, 0x8000,
            0x100000, 0x1000, 0x100000, 0x1000,
            0, 16
        )

        dd_off = opt_off + 112
        struct.pack_into("<II", pe, dd_off + 1 * 8, self.IDATA_RVA, 40)
        struct.pack_into("<II", pe, dd_off + 12 * 8, self.IAT_EXITPROCESS_RVA, 16)

        sec_off = opt_off + 240
        sections = [
            (b".text\x00\x00\x00",  self.TEXT_SIZE,   self.TEXT_RVA,   self.TEXT_SIZE,   self.TEXT_RAW,   0x60000020),
            (b".patch\x00\x00",     self.PATCH_SIZE,  self.PATCH_RVA,  self.PATCH_SIZE,  self.PATCH_RAW,  0x60000020),
            (b".rodata\x00",        self.RODATA_SIZE, self.RODATA_RVA, self.RODATA_SIZE, self.RODATA_RAW, 0x40000040),
            (b".data\x00\x00\x00",  self.DATA_SIZE,   self.DATA_RVA,   self.DATA_SIZE,   self.DATA_RAW,   0xC0000040),
            (b".eh_lsda",           self.EH_SIZE,     self.EH_RVA,     self.EH_SIZE,     self.EH_RAW,     0x40000040),
            (b".debug\x00\x00",     self.DEBUG_SIZE,  self.DEBUG_RVA,  self.DEBUG_SIZE,  self.DEBUG_RAW,  0x40000040),
            (b".idata\x00\x00",     0x1000,           self.IDATA_RVA,  self.IDATA_SIZE,  self.IDATA_RAW,  0xC0000040),
        ]
        for idx, (name, vsize, rva, rsize, roff, chars) in enumerate(sections):
            s_ptr = sec_off + idx * 40
            pe[s_ptr : s_ptr + 8] = name
            struct.pack_into("<IIIIIIHHI", pe, s_ptr + 8, vsize, rva, rsize, roff, 0, 0, 0, 0, chars)

    def _write_idata_section(self, pe: bytearray):
        base = self.IDATA_RAW
        rva_base = self.IDATA_RVA
        struct.pack_into("<IIIII", pe, base, rva_base + 0x30, 0, 0, rva_base + 0x60, rva_base + 0x48)
        struct.pack_into("<QQ", pe, base + 0x30, rva_base + 0x70, 0)
        struct.pack_into("<QQ", pe, base + 0x48, rva_base + 0x70, 0)
        pe[base + 0x60 : base + 0x6D] = b"KERNEL32.dll\x00"
        struct.pack_into("<H", pe, base + 0x70, 0)
        pe[base + 0x72 : base + 0x7E] = b"ExitProcess\x00"

    def _write_elf64_mirror(self, pe_image: bytearray, elf_path: str):
        """
        Writes a valid 64-bit Linux ELF executable (x86_64) containing the exact same
        .text, .text.patch, .rodata.patch, .data.patch, .eh_frame_hdr, .gcc_except_table,
        and .debug_line sections so ELF tools and parsers can inspect the ELF64 layout.
        """
        elf_hdr = bytearray(64)
        elf_hdr[0:4] = b"\x7fELF"
        elf_hdr[4] = 2  # ELFCLASS64
        elf_hdr[5] = 1  # ELFDATA2LSB
        elf_hdr[6] = 1  # EV_CURRENT
        struct.pack_into(
            "<HHIQQQIHHHHHH",
            elf_hdr, 16,
            2, 0x3E, 1,  # ET_EXEC, EM_X86_64, EV_CURRENT
            0x400000 + self.TEXT_RVA,
            64, 0, 0, 64, 56, 2, 64, 0, 0
        )
        # 2 PT_LOAD Program Headers (.text+.patch RX, .rodata+.data+.eh+.debug RW)
        phdrs = bytearray(112)
        struct.pack_into("<IIQQQQQQ", phdrs, 0, 1, 5, self.TEXT_RAW, 0x400000 + self.TEXT_RVA, 0x400000 + self.TEXT_RVA, self.TEXT_SIZE + self.PATCH_SIZE, self.TEXT_SIZE + self.PATCH_SIZE, 0x1000)
        struct.pack_into("<IIQQQQQQ", phdrs, 56, 1, 6, self.RODATA_RAW, 0x400000 + self.RODATA_RVA, 0x400000 + self.RODATA_RVA, 0x18000, 0x18000, 0x1000)

        with open(elf_path, "wb") as f:
            f.write(elf_hdr)
            f.write(phdrs)
            f.write(pe_image[176:])


# ============================================================================
# PHASE 4: DWARF DEBUGGER & UNWIND / LSDA INSPECTOR
# ============================================================================

class DWARFAndUnwindInspector:
    """
    Queries the binary's live .debug and .eh_lsda sections on disk (the exact way
    gdb / lldb / addr2line and libunwind inspect an executable) to verify:
      1. DW_AT_low_pc / DW_AT_high_pc updates when a function moves to .patch
      2. PC -> (source_line) resolution inside patched code caves
      3. .eh_frame + .gcc_except_table LSDA landing-pad discovery for RAII destructors
    """
    @staticmethod
    def resolve_pc_to_line(exe_path: str, query_rva: int, total_subprograms: int) -> Optional[Tuple[int, int, int, int]]:
        """
        Scans .debug subprogram entries and line tables on disk for query_rva.
        Returns (subprogram_low_pc, subprogram_high_pc, relative_line, absolute_line) if matched.
        """
        with open(exe_path, "rb") as f:
            pe = f.read()

        for d_idx in range(total_subprograms):
            d_raw = V1BinaryLinkerAndPatcher.DEBUG_RAW + d_idx * 32
            low_pc, high_pc, line_rva, num_lines, _, _ = struct.unpack_from("<IIIIQQ", pe, d_raw)
            if low_pc <= query_rva < high_pc:
                line_raw = V1BinaryLinkerAndPatcher.DEBUG_RAW + (line_rva - V1BinaryLinkerAndPatcher.DEBUG_RVA)
                best_rel, best_abs = 0, 1
                for i in range(num_lines):
                    addr, r_line, a_line = struct.unpack_from("<III", pe, line_raw + i * 12)
                    if addr <= query_rva:
                        best_rel, best_abs = r_line, a_line
                return (low_pc, high_pc, best_rel, best_abs)
        return None

    @staticmethod
    def inspect_unwind_lsda(exe_path: str, query_rva: int, total_unwind_entries: int) -> Optional[Tuple[int, int, int, int]]:
        """
        Scans .eh_lsda on disk for query_rva.
        Returns (begin_rva, end_rva, lsda_rva, landing_pad_offset).
        """
        with open(exe_path, "rb") as f:
            pe = f.read()

        for u_idx in range(total_unwind_entries):
            u_raw = V1BinaryLinkerAndPatcher.EH_RAW + u_idx * 16
            beg, end, lsda_rva, lp_off = struct.unpack_from("<IIII", pe, u_raw)
            if beg <= query_rva < end:
                return (beg, end, lsda_rva, lp_off)
        return None
