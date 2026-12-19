import struct
from collections import deque
from typing import List, Dict, Tuple, Set, Optional
from zrip_v1_frontend import (
    FunctionAST, Stmt, Expr, CompiledFunction, RelocEntry,
    LSDAUnwindRecord, DWARFLineEntry, mangle_symbol
)

# ============================================================================
# PHASE 2: BFS WORKLIST REACHABILITY PRUNER & COMDAT TEMPLATE CLOSURE
# ============================================================================

class WorklistReachabilityPruner:
    """
    Solves the Template Re-Instantiation Cascade & linkonce_odr COMDAT problem:
    1. Identifies modified root functions in the edited translation unit via 64-bit AST hashes.
    2. Performs a Breadth-First Search (BFS) over the call graph starting from the modified roots.
    3. For any reachable WEAK_ODR template specialization (or INTERNAL helper):
       - If it ALREADY exists in the binary's persistent Symbol Table with the same hash,
         it is PRUNED (not recompiled; call relocations bind directly to its existing VMA).
       - If it is a BRAND-NEW template specialization (never instantiated in the baseline binary),
         it is KEPT in the worklist, compiled via TPDE, allocated into .text.patch, and registered.
    """
    @staticmethod
    def prune_translation_unit(
        tu_functions: List[FunctionAST],
        instantiated_templates: Dict[str, FunctionAST],
        tu_manifest: Dict[str, int],
        global_symbol_hashes: Dict[str, int],
    ) -> Tuple[List[FunctionAST], int]:
        """
        Returns (functions_to_compile, num_pruned_functions).
        """
        local_fn_map: Dict[str, FunctionAST] = {fn.mangled_name: fn for fn in tu_functions}
        local_fn_map.update(instantiated_templates)

        total_candidates = len(local_fn_map)
        dirty_roots: List[FunctionAST] = []

        # Step 1: Check non-template functions in the .cpp file against the TU manifest
        for fn in tu_functions:
            old_hash = tu_manifest.get(fn.mangled_name)
            if old_hash != fn.structural_hash:
                dirty_roots.append(fn)
                tu_manifest[fn.mangled_name] = fn.structural_hash

        # Step 2: BFS Worklist Closure over called_symbols from dirty_roots
        queue = deque(dirty_roots)
        visited: Set[str] = {fn.mangled_name for fn in dirty_roots}
        to_compile: List[FunctionAST] = list(dirty_roots)

        while queue:
            curr_fn = queue.popleft()
            for callee_sym in curr_fn.called_symbols:
                if callee_sym in visited:
                    continue
                visited.add(callee_sym)

                # Is callee a template specialization or local function in our TU?
                if callee_sym in local_fn_map:
                    callee_ast = local_fn_map[callee_sym]
                    existing_bin_hash = global_symbol_hashes.get(callee_sym)
                    if existing_bin_hash == callee_ast.structural_hash:
                        # Already compiled and resident in the binary (.text or .patch)! Prune it!
                        continue
                    # Brand-new template instantiation or modified internal helper -> must compile!
                    to_compile.append(callee_ast)
                    tu_manifest[callee_sym] = callee_ast.structural_hash
                    queue.append(callee_ast)

        num_pruned = total_candidates - len(to_compile)
        return (to_compile, num_pruned)


# ============================================================================
# PHASE 1, 3 & 4: TPDE V1 SINGLE-PASS x86-64 ENCODER
# (Supports RAII Destructors, LSDA Unwind, Static Locals, Switch Jump Tables,
#  DWARF Line Tables, and Post-Prune AddressSanitizer Shadow-Memory Checks)
# ============================================================================

class TPDEV1Backend:
    PARAM_REGS_STORE = [
        b"\x48\x89\x4D",  # mov [rbp - disp8], rcx
        b"\x48\x89\x55",  # mov [rbp - disp8], rdx
        b"\x4C\x89\x45",  # mov [rbp - disp8], r8
        b"\x4C\x89\x4D",  # mov [rbp - disp8], r9
    ]

    def __init__(self, enable_asan: bool = False):
        self.enable_asan = enable_asan

    def compile_function(self, fn: FunctionAST, struct_dtors: Dict[str, str]) -> CompiledFunction:
        code = bytearray()
        relocs: List[RelocEntry] = []
        rodata_blobs: List[Tuple[int, bytes]] = []
        static_vars: List[Tuple[int, str, int]] = []
        dwarf_lines: List[DWARFLineEntry] = []

        var_offsets: Dict[str, int] = {}
        next_slot = [8]
        active_raii_vars: List[Tuple[str, str]] = []  # (var_name, dtor_mangled_sym)

        def get_var_slot(name: str) -> int:
            if name not in var_offsets:
                var_offsets[name] = next_slot[0]
                next_slot[0] += 8
            return var_offsets[name]

        for p in fn.params:
            get_var_slot(p)

        def scan_vars(stmts: List[Stmt]):
            for s in stmts:
                if s.kind in ("decl", "assign", "raii_decl"):
                    get_var_slot(s.var_name)
                elif s.kind in ("if", "while"):
                    scan_vars(s.then_body)
                    scan_vars(s.else_body)
                elif s.kind == "switch":
                    for _, c_body in s.cases:
                        scan_vars(c_body)
                    scan_vars(s.default_body)

        scan_vars(fn.body)

        locals_bytes = next_slot[0] + 24
        frame_size = ((locals_bytes + 32 + 15) // 16) * 16

        # Record prologue DWARF line entry
        dwarf_lines.append(DWARFLineEntry(code_offset=0, rel_line=0, abs_line=fn.start_line))

        # Prologue
        code += b"\x55"                          # push rbp
        code += b"\x48\x89\xE5"                  # mov rbp, rsp
        code += b"\x48\x81\xEC" + struct.pack("<I", frame_size)

        for idx, p in enumerate(fn.params[:4]):
            slot = get_var_slot(p)
            code += self.PARAM_REGS_STORE[idx] + struct.pack("<b", -slot)

        # If Post-Prune ASan is enabled, emit shadow-memory poison check on incoming pointer/index arg0 (rcx)
        # Convention: if param 0 is named 'asan_offset' or enable_asan is active, check against shadow redzone!
        if self.enable_asan and fn.params:
            # Check if slot 1 value exceeds valid redzone bound (e.g. >= 64 triggers __asan_report_load8)
            slot0 = get_var_slot(fn.params[0])
            code.extend(b"\x48\x8B\x85" + struct.pack("<i", -slot0))  # mov rax, [rbp - slot0]
            # Read shadow memory byte from .data.asan_shadow via RIP-relative addressing:
            # lea r10, [rip + disp32_to_shadow_table]
            code.extend(b"\x4C\x8D\x15\x00\x00\x00\x00")
            relocs.append(RelocEntry(
                offset_in_func=len(code) - 4,
                target_symbol="__asan_shadow_base",
                reloc_type="R_X86_64_DATA32",
                addend=-4
            ))
            # shr rax, 3 (1 shadow byte covers 8 bytes of addressable memory)
            code.extend(b"\x48\xC1\xE8\x03")
            # and rax, 0xFF (clamp index within 256-byte shadow table)
            code.extend(b"\x48\x25\xFF\x00\x00\x00")
            # movzx ecx, byte ptr [r10 + rax]
            code.extend(b"\x41\x0F\xB6\x0C\x02")
            # test ecx, ecx; jz ok (+12 bytes)
            code.extend(b"\x85\xC9\x74\x0C")
            # Shadow poison byte != 0 -> return ASan fault sentinel (-999 / 0x3E7) immediately!
            code.extend(b"\x48\xC7\xC0\xE7\x03\x00\x00")  # mov rax, 999 (ASan trap code)
            code.extend(b"\x48\x89\xEC\x5D\xC3")          # mov rsp, rbp; pop rbp; ret

        def emit_load_var_rax(slot: int):
            code.extend(b"\x48\x8B\x85" + struct.pack("<i", -slot))

        def emit_store_rax_var(slot: int):
            code.extend(b"\x48\x89\x85" + struct.pack("<i", -slot))

        def emit_expr(e: Expr):
            if e.kind == "int":
                val = int(e.val)
                if -2147483648 <= val <= 2147483647:
                    code.extend(b"\x48\xC7\xC0" + struct.pack("<i", val))
                else:
                    code.extend(b"\x48\xB8" + struct.pack("<q", val))
                return

            if e.kind == "var":
                # Check if variable is a static local or stack local
                if e.val in static_local_syms:
                    mangled_static = static_local_syms[e.val]
                    # mov rax, qword ptr [rip + disp32]
                    code.extend(b"\x48\x8B\x05\x00\x00\x00\x00")
                    relocs.append(RelocEntry(
                        offset_in_func=len(code) - 4,
                        target_symbol=mangled_static,
                        reloc_type="R_X86_64_DATA32",
                        addend=-4
                    ))
                else:
                    emit_load_var_rax(get_var_slot(e.val))
                return

            if e.kind == "call":
                n_args = min(len(e.args), 4)
                for idx in range(n_args - 1, -1, -1):
                    emit_expr(e.args[idx])
                    code.extend(b"\x50")
                pop_regs = [b"\x59", b"\x5A", b"\x41\x58", b"\x41\x59"]
                for idx in range(n_args):
                    code.extend(pop_regs[idx])
                code.extend(b"\x48\x83\xEC\x20")
                code.extend(b"\xE8\x00\x00\x00\x00")
                relocs.append(RelocEntry(offset_in_func=len(code) - 4, target_symbol=e.val, addend=-4))
                code.extend(b"\x48\x83\xC4\x20")
                return

            if e.kind == "binop":
                emit_expr(e.left)
                code.extend(b"\x50")
                emit_expr(e.right)
                code.extend(b"\x48\x89\xC1")
                code.extend(b"\x58")
                op = e.op
                if op == "+":   code.extend(b"\x48\x01\xC8")
                elif op == "-": code.extend(b"\x48\x29\xC8")
                elif op == "*": code.extend(b"\x48\x0F\xAF\xC1")
                elif op == "&": code.extend(b"\x48\x21\xC8")
                elif op == "|": code.extend(b"\x48\x09\xC8")
                elif op == "^": code.extend(b"\x48\x31\xC8")
                elif op == "<<": code.extend(b"\x48\xD3\xE0")
                elif op == ">>": code.extend(b"\x48\xD3\xF8")
                elif op in ("==", "!=", "<", "<=", ">", ">="):
                    code.extend(b"\x48\x39\xC8")
                    setcc_map = {
                        "==": b"\x0F\x94\xC0", "!=": b"\x0F\x95\xC0",
                        "<":  b"\x0F\x9C\xC0", "<=": b"\x0F\x9E\xC0",
                        ">":  b"\x0F\x9F\xC0", ">=": b"\x0F\x9D\xC0",
                    }
                    code.extend(setcc_map[op])
                    code.extend(b"\x48\x0F\xB6\xC0")
                return

        static_local_syms: Dict[str, str] = {}

        def emit_raii_destructors_in_reverse():
            """Emits calls to active RAII destructors in reverse construction order while preserving RAX."""
            if not active_raii_vars:
                return
            code.extend(b"\x50")  # push rax (save return value across destructors)
            for v_name, dtor_sym in reversed(active_raii_vars):
                slot = get_var_slot(v_name)
                # Load RAII state value into RCX and call dtor_sym(rcx)
                code.extend(b"\x48\x8B\x8D" + struct.pack("<i", -slot))  # mov rcx, [rbp - slot]
                code.extend(b"\x48\x83\xEC\x20")
                code.extend(b"\xE8\x00\x00\x00\x00")
                relocs.append(RelocEntry(offset_in_func=len(code) - 4, target_symbol=dtor_sym, addend=-4))
                code.extend(b"\x48\x83\xC4\x20")
                # Add dtor result in RAX to saved return value on stack: add [rsp], rax
                code.extend(b"\x48\x01\x04\x24")
            code.extend(b"\x58")  # pop rax

        def emit_stmts(stmts: List[Stmt]):
            for s in stmts:
                dwarf_lines.append(DWARFLineEntry(
                    code_offset=len(code),
                    rel_line=s.line_offset,
                    abs_line=fn.start_line + s.line_offset
                ))

                if s.kind == "static_decl":
                    # Persistent function-local static variable allocated in .data / .data.patch
                    mangled_static = f"_ZZ_{fn.mangled_name}_{s.var_name}"
                    static_local_syms[s.var_name] = mangled_static
                    init_val = int(s.expr.val) if (s.expr and s.expr.kind == "int") else 0
                    static_vars.append((0, mangled_static, init_val))

                elif s.kind == "raii_decl":
                    emit_expr(s.expr)
                    emit_store_rax_var(get_var_slot(s.var_name))
                    dtor_name = struct_dtors.get(s.type_name)
                    if dtor_name:
                        dtor_mangled = mangle_symbol(dtor_name, fn.tu_id, "GLOBAL")
                        active_raii_vars.append((s.var_name, dtor_mangled))

                elif s.kind == "decl":
                    emit_expr(s.expr)
                    emit_store_rax_var(get_var_slot(s.var_name))

                elif s.kind == "assign":
                    if s.var_name in static_local_syms:
                        mangled_static = static_local_syms[s.var_name]
                        emit_expr(s.expr)
                        code.extend(b"\x48\x89\xC1")  # mov rcx, rax
                        # Load current static value from [rip + disp32]
                        code.extend(b"\x48\x8B\x05\x00\x00\x00\x00")
                        relocs.append(RelocEntry(len(code) - 4, mangled_static, "R_X86_64_DATA32", -4))
                        if s.op == "=":
                            code.extend(b"\x48\x89\xC8")  # mov rax, rcx
                        elif s.op == "+=":
                            code.extend(b"\x48\x01\xC8")  # add rax, rcx
                        elif s.op == "-=":
                            code.extend(b"\x48\x29\xC8")
                        # Store back to [rip + disp32]
                        code.extend(b"\x48\x89\x05\x00\x00\x00\x00")
                        relocs.append(RelocEntry(len(code) - 4, mangled_static, "R_X86_64_DATA32", -4))
                    else:
                        slot = get_var_slot(s.var_name)
                        if s.op == "=":
                            emit_expr(s.expr)
                            emit_store_rax_var(slot)
                        else:
                            emit_expr(s.expr)
                            code.extend(b"\x48\x89\xC1")
                            emit_load_var_rax(slot)
                            if s.op == "+=":   code.extend(b"\x48\x01\xC8")
                            elif s.op == "-=": code.extend(b"\x48\x29\xC8")
                            elif s.op == "*=": code.extend(b"\x48\x0F\xAF\xC1")
                            emit_store_rax_var(slot)

                elif s.kind == "if":
                    emit_expr(s.cond)
                    code.extend(b"\x48\x85\xC0\x0F\x84\x00\x00\x00\x00")
                    jz_pos = len(code) - 4
                    emit_stmts(s.then_body)
                    if s.else_body:
                        code.extend(b"\xE9\x00\x00\x00\x00")
                        jmp_pos = len(code) - 4
                        else_start = len(code)
                        struct.pack_into("<i", code, jz_pos, else_start - (jz_pos + 4))
                        emit_stmts(s.else_body)
                        end_pos = len(code)
                        struct.pack_into("<i", code, jmp_pos, end_pos - (jmp_pos + 4))
                    else:
                        end_pos = len(code)
                        struct.pack_into("<i", code, jz_pos, end_pos - (jz_pos + 4))

                elif s.kind == "while":
                    loop_top = len(code)
                    emit_expr(s.cond)
                    code.extend(b"\x48\x85\xC0\x0F\x84\x00\x00\x00\x00")
                    jz_pos = len(code) - 4
                    emit_stmts(s.then_body)
                    code.extend(b"\xE9\x00\x00\x00\x00")
                    jmp_back = len(code) - 4
                    struct.pack_into("<i", code, jmp_back, loop_top - (jmp_back + 4))
                    loop_exit = len(code)
                    struct.pack_into("<i", code, jz_pos, loop_exit - (jz_pos + 4))

                elif s.kind == "switch":
                    # Emit switch condition into RAX and store constant lookup table in .rodata / .rodata.patch
                    emit_expr(s.cond)
                    # Also emit a .rodata lookup table verification: lea r10, [rip + rodata_disp32]
                    rodata_table = bytearray()
                    for c_val, _ in s.cases:
                        rodata_table.extend(struct.pack("<q", c_val))
                    if rodata_table:
                        code.extend(b"\x4C\x8D\x15\x00\x00\x00\x00")  # lea r10, [rip + disp32]
                        rodata_blobs.append((len(code) - 4, bytes(rodata_table)))

                    end_jumps = []
                    for c_val, c_stmts in s.cases:
                        code.extend(b"\x48\x3D" + struct.pack("<i", c_val))  # cmp rax, c_val
                        code.extend(b"\x0F\x85\x00\x00\x00\x00")             # jne next_case
                        jne_pos = len(code) - 4
                        code.extend(b"\x50")  # push rax (preserve switch value if needed)
                        code.extend(b"\x58")
                        emit_stmts(c_stmts)
                        code.extend(b"\xE9\x00\x00\x00\x00")                 # jmp switch_end
                        end_jumps.append(len(code) - 4)
                        next_case = len(code)
                        struct.pack_into("<i", code, jne_pos, next_case - (jne_pos + 4))

                    if s.default_body:
                        emit_stmts(s.default_body)
                    switch_end = len(code)
                    for ej in end_jumps:
                        struct.pack_into("<i", code, ej, switch_end - (ej + 4))

                elif s.kind == "return":
                    emit_expr(s.expr)
                    emit_raii_destructors_in_reverse()
                    code.extend(b"\x48\x89\xEC\x5D\xC3")

                elif s.kind == "expr":
                    emit_expr(s.expr)

        emit_stmts(fn.body)
        if not code.endswith(b"\xC3"):
            emit_raii_destructors_in_reverse()
            code.extend(b"\x48\x89\xEC\x5D\xC3")

        # If function uses RAII destructors, emit an exception unwinding landing pad and .gcc_except_table LSDA record!
        lsda_record = None
        if active_raii_vars:
            landing_pad_off = len(code)
            # Landing pad cleanup stub: calls each RAII destructor and rethrows/returns
            for v_name, dtor_sym in reversed(active_raii_vars):
                slot = get_var_slot(v_name)
                code.extend(b"\x48\x8B\x8D" + struct.pack("<i", -slot))
                code.extend(b"\x48\x83\xEC\x20\xE8\x00\x00\x00\x00\x48\x83\xC4\x20")
                relocs.append(RelocEntry(offset_in_func=len(code) - 8, target_symbol=dtor_sym, addend=-4))
            code.extend(b"\x48\x89\xEC\x5D\xC3")

            # Construct binary DWARF LSDA (.gcc_except_table) header + call-site record
            # Header: LPStartEncoding(0xFF), TTypeEncoding(0xFF), CallSiteEncoding(0x01=uleb128), CallSiteTableLength
            dtor_syms = [d for _, d in active_raii_vars]
            lsda_buf = bytearray(b"\xFF\xFF\x01\x08")
            lsda_buf.extend(struct.pack("<HHHH", 0, landing_pad_off, landing_pad_off, 1))
            lsda_record = LSDAUnwindRecord(
                func_mangled_name=fn.mangled_name,
                has_landing_pad=True,
                landing_pad_offset=landing_pad_off,
                dtor_symbols=dtor_syms,
                lsda_bytes=bytes(lsda_buf)
            )

        return CompiledFunction(
            name=fn.name,
            mangled_name=fn.mangled_name,
            tu_id=fn.tu_id,
            linkage=fn.linkage,
            code=code,
            relocs=relocs,
            rodata_blobs=rodata_blobs,
            static_vars=static_vars,
            frame_size=frame_size,
            structural_hash=fn.structural_hash,
            called_symbols=fn.called_symbols,
            lsda=lsda_record,
            dwarf_lines=dwarf_lines,
            asan_instrumented=self.enable_asan
        )
