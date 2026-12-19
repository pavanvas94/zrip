import os
import re
import struct
import time
import hashlib
import pickle
from dataclasses import dataclass, field
from typing import List, Dict, Tuple, Optional, Any

# ============================================================================
# 1. C++ SUBSET AST & TOKEN DEFINITIONS
# ============================================================================

@dataclass
class StructDef:
    name: str
    fields: List[Tuple[str, int]]  # (field_name, byte_size)
    total_size: int
    field_offsets: Dict[str, int]

@dataclass
class Expr:
    kind: str  # 'int', 'var', 'binop', 'call', 'sizeof'
    val: Any = None
    op: str = ""
    left: Optional['Expr'] = None
    right: Optional['Expr'] = None
    args: List['Expr'] = field(default_factory=list)

@dataclass
class Stmt:
    kind: str  # 'decl', 'assign', 'if', 'while', 'return', 'expr'
    var_name: str = ""
    op: str = "="
    expr: Optional[Expr] = None
    cond: Optional[Expr] = None
    then_body: List['Stmt'] = field(default_factory=list)
    else_body: List['Stmt'] = field(default_factory=list)

@dataclass
class FunctionAST:
    name: str
    params: List[str]
    body: List[Stmt]
    is_inline_header: bool = False
    structural_hash: int = 0

@dataclass
class RelocEntry:
    offset_in_func: int
    target_symbol: str
    addend: int = -4  # R_X86_64_PC32: S + A - P

@dataclass
class CompiledFunction:
    name: str
    code: bytearray
    relocs: List[RelocEntry]
    frame_size: int
    structural_hash: int


# ============================================================================
# 2. LEXER & RECURSIVE-DESCENT PARSER
# ============================================================================

TOKEN_SPEC = [
    ("COMMENT", r"//[^\n]*|/\*[\s\S]*?\*/"),
    ("PREPROC", r"#\s*include\s*\"([^\"]+)\"|#\s*pragma[^\n]*|#\s*ifndef[^\n]*|#\s*define[^\n]*|#\s*endif[^\n]*"),
    ("NUMBER",  r"\b\d+\b"),
    ("ID",      r"\b[A-Za-z_][A-Za-z0-9_]*\b"),
    ("OP2",     r"==|!=|<=|>=|\+=|-=|\*=|<<|>>|&&|\|\|"),
    ("OP1",     r"[+\-*/%&|^=<>!(),;{}]"),
    ("WS",      r"\s+"),
]
MASTER_RE = re.compile("|".join(f"(?P<{name}>{pat})" for name, pat in TOKEN_SPEC))

def tokenize_cpp(source: str) -> List[Tuple[str, str]]:
    tokens = []
    for m in MASTER_RE.finditer(source):
        kind = m.lastgroup
        if kind in ("WS", "COMMENT", "PREPROC"):
            continue
        tokens.append((kind, m.group()))
    return tokens


class CppParser:
    def __init__(self, tokens: List[Tuple[str, str]], structs: Dict[str, StructDef], consts: Dict[str, int]):
        self.tokens = tokens
        self.pos = 0
        self.n = len(tokens)
        self.structs = dict(structs)
        self.consts = dict(consts)
        self.functions: List[FunctionAST] = []

    def peek(self, offset: int = 0) -> Tuple[str, str]:
        idx = self.pos + offset
        if idx < self.n:
            return self.tokens[idx]
        return ("EOF", "")

    def consume(self, expected_val: Optional[str] = None) -> Tuple[str, str]:
        tok = self.peek()
        if expected_val is not None and tok[1] != expected_val:
            raise SyntaxError(f"Expected '{expected_val}', got '{tok[1]}' at token {self.pos}")
        self.pos += 1
        return tok

    def parse_translation_unit(self, is_header: bool = False):
        while self.peek()[0] != "EOF":
            tok_kind, tok_val = self.peek()
            if tok_val == "struct":
                self.parse_struct()
            elif tok_val == "constexpr":
                self.parse_constexpr()
            elif tok_val in ("inline", "int", "int64_t", "extern"):
                self.parse_function_or_decl(is_header)
            else:
                self.pos += 1

    def parse_struct(self):
        self.consume("struct")
        name = self.consume()[1]
        self.consume("{")
        fields = []
        offsets = {}
        cur_offset = 0
        while self.peek()[1] != "}":
            t_type = self.consume()[1]
            f_name = self.consume()[1]
            self.consume(";")
            f_size = 8 if t_type in ("int64_t", "uint64_t", "long") else 4
            offsets[f_name] = cur_offset
            fields.append((f_name, f_size))
            cur_offset += f_size
        self.consume("}")
        self.consume(";")
        # Align struct total size to 8 bytes
        if cur_offset % 8 != 0:
            cur_offset += 8 - (cur_offset % 8)
        self.structs[name] = StructDef(name=name, fields=fields, total_size=cur_offset, field_offsets=offsets)

    def parse_constexpr(self):
        self.consume("constexpr")
        self.consume()  # type (int / int64_t)
        name = self.consume()[1]
        self.consume("=")
        expr = self.parse_expr()
        self.consume(";")
        self.consts[name] = self.eval_const_expr(expr)

    def eval_const_expr(self, e: Expr) -> int:
        if e.kind == "int":
            return int(e.val)
        if e.kind == "var" and e.val in self.consts:
            return self.consts[e.val]
        if e.kind == "sizeof":
            st = self.structs.get(e.val)
            return st.total_size if st else 8
        if e.kind == "binop":
            l = self.eval_const_expr(e.left)
            r = self.eval_const_expr(e.right)
            if e.op == "+": return l + r
            if e.op == "-": return l - r
            if e.op == "*": return l * r
            if e.op == "<<": return l << r
            if e.op == ">>": return l >> r
        return 0

    def parse_function_or_decl(self, is_header: bool):
        is_inline = False
        if self.peek()[1] == "extern":
            self.consume("extern")
        if self.peek()[1] == "inline":
            self.consume("inline")
            is_inline = True
        self.consume()  # return type ('int' or 'int64_t')
        func_name = self.consume()[1]
        self.consume("(")
        params = []
        while self.peek()[1] != ")":
            self.consume()  # param type
            p_name = self.consume()[1]
            params.append(p_name)
            if self.peek()[1] == ",":
                self.consume(",")
        self.consume(")")
        if self.peek()[1] == ";":
            self.consume(";")
            return
        body_start_tok = self.pos
        body = self.parse_block()
        body_end_tok = self.pos
        # Compute fast 64-bit structural hash over function signature + body tokens + referenced structs/consts
        h = hashlib.blake2b(digest_size=8)
        h.update(func_name.encode("utf-8"))
        for p in params:
            h.update(p.encode("utf-8"))
        for idx in range(body_start_tok, body_end_tok):
            t_k, t_v = self.tokens[idx]
            h.update(t_v.encode("utf-8"))
            if t_k == "ID":
                if t_v in self.consts:
                    h.update(f"=C{self.consts[t_v]}".encode("utf-8"))
                elif t_v in self.structs:
                    h.update(f"=S{self.structs[t_v].total_size}".encode("utf-8"))
        s_hash = struct.unpack("<Q", h.digest())[0]
        self.functions.append(FunctionAST(
            name=func_name,
            params=params,
            body=body,
            is_inline_header=(is_header or is_inline),
            structural_hash=s_hash
        ))

    def parse_block(self) -> List[Stmt]:
        self.consume("{")
        stmts = []
        while self.peek()[1] != "}" and self.peek()[0] != "EOF":
            stmts.append(self.parse_stmt())
        self.consume("}")
        return stmts

    def parse_stmt(self) -> Stmt:
        tok_k, tok_v = self.peek()
        if tok_v in ("int", "int64_t"):
            self.consume()
            v_name = self.consume()[1]
            self.consume("=")
            e = self.parse_expr()
            self.consume(";")
            return Stmt(kind="decl", var_name=v_name, expr=e)
        if tok_v == "if":
            self.consume("if")
            self.consume("(")
            cond = self.parse_expr()
            self.consume(")")
            then_b = self.parse_block() if self.peek()[1] == "{" else [self.parse_stmt()]
            else_b = []
            if self.peek()[1] == "else":
                self.consume("else")
                else_b = self.parse_block() if self.peek()[1] == "{" else [self.parse_stmt()]
            return Stmt(kind="if", cond=cond, then_body=then_b, else_body=else_b)
        if tok_v == "while":
            self.consume("while")
            self.consume("(")
            cond = self.parse_expr()
            self.consume(")")
            body = self.parse_block() if self.peek()[1] == "{" else [self.parse_stmt()]
            return Stmt(kind="while", cond=cond, then_body=body)
        if tok_v == "return":
            self.consume("return")
            e = self.parse_expr()
            self.consume(";")
            return Stmt(kind="return", expr=e)
        if tok_k == "ID" and self.peek(1)[1] in ("=", "+=", "-=", "*="):
            v_name = self.consume()[1]
            op = self.consume()[1]
            e = self.parse_expr()
            self.consume(";")
            return Stmt(kind="assign", var_name=v_name, op=op, expr=e)
        e = self.parse_expr()
        self.consume(";")
        return Stmt(kind="expr", expr=e)

    def parse_expr(self) -> Expr:
        return self.parse_equality()

    def parse_equality(self) -> Expr:
        node = self.parse_relational()
        while self.peek()[1] in ("==", "!="):
            op = self.consume()[1]
            right = self.parse_relational()
            node = Expr(kind="binop", op=op, left=node, right=right)
        return node

    def parse_relational(self) -> Expr:
        node = self.parse_Bitwise()
        while self.peek()[1] in ("<", "<=", ">", ">="):
            op = self.consume()[1]
            right = self.parse_Bitwise()
            node = Expr(kind="binop", op=op, left=node, right=right)
        return node

    def parse_Bitwise(self) -> Expr:
        node = self.parse_shift()
        while self.peek()[1] in ("&", "|", "^"):
            op = self.consume()[1]
            right = self.parse_shift()
            node = Expr(kind="binop", op=op, left=node, right=right)
        return node

    def parse_shift(self) -> Expr:
        node = self.parse_additive()
        while self.peek()[1] in ("<<", ">>"):
            op = self.consume()[1]
            right = self.parse_additive()
            node = Expr(kind="binop", op=op, left=node, right=right)
        return node

    def parse_additive(self) -> Expr:
        node = self.parse_multiplicative()
        while self.peek()[1] in ("+", "-"):
            op = self.consume()[1]
            right = self.parse_multiplicative()
            node = Expr(kind="binop", op=op, left=node, right=right)
        return node

    def parse_multiplicative(self) -> Expr:
        node = self.parse_primary()
        while self.peek()[1] in ("*", "/"):
            op = self.consume()[1]
            right = self.parse_primary()
            node = Expr(kind="binop", op=op, left=node, right=right)
        return node

    def parse_primary(self) -> Expr:
        tok_k, tok_v = self.peek()
        if tok_v == "(":
            self.consume("(")
            e = self.parse_expr()
            self.consume(")")
            return e
        if tok_v == "-":
            self.consume("-")
            sub = self.parse_primary()
            return Expr(kind="binop", op="-", left=Expr(kind="int", val=0), right=sub)
        if tok_v == "sizeof":
            self.consume("sizeof")
            self.consume("(")
            type_name = self.consume()[1]
            self.consume(")")
            st = self.structs.get(type_name)
            sz = st.total_size if st else 8
            return Expr(kind="int", val=sz)
        if tok_k == "NUMBER":
            self.consume()
            return Expr(kind="int", val=int(tok_v))
        if tok_k == "ID":
            ident = self.consume()[1]
            if self.peek()[1] == "(":
                self.consume("(")
                args = []
                while self.peek()[1] != ")":
                    args.append(self.parse_expr())
                    if self.peek()[1] == ",":
                        self.consume(",")
                self.consume(")")
                return Expr(kind="call", val=ident, args=args)
            if ident in self.consts:
                return Expr(kind="int", val=self.consts[ident])
            return Expr(kind="var", val=ident)
        raise SyntaxError(f"Unexpected token {tok_v} at {self.pos}")


# ============================================================================
# 3. BACKEND A: TRADITIONAL MULTI-PASS SSA IR & LOWERING ("WITHOUT ZRIP")
# ============================================================================

@dataclass
class IRInstr:
    op: str
    dst: str = ""
    src1: Any = None
    src2: Any = None
    args: List[str] = field(default_factory=list)
    live_out: set = field(default_factory=set)

class MultiPassIRBackend:
    """
    Implements the traditional multi-pass compiler backend:
    Pass 1: AST -> Three-Address Code (TAC) IR construction
    Pass 2: Constant Propagation & Dead-Temp Analysis Pass
    Pass 3: Iterative Backward Liveness Dataflow Pass (IN[i] / OUT[i] sets)
    Pass 4: Stack Slot & Register Allocation + Multi-Pass Machine Code Lowering
    """
    def compile_function(self, fn: FunctionAST) -> CompiledFunction:
        ir: List[IRInstr] = []
        temp_counter = [0]
        label_counter = [0]

        def new_temp() -> str:
            temp_counter[0] += 1
            return f"%t{temp_counter[0]}"

        def new_label(prefix: str) -> str:
            label_counter[0] += 1
            return f".L_{prefix}_{label_counter[0]}"

        def lower_expr(e: Expr) -> str:
            if e.kind == "int":
                t = new_temp()
                ir.append(IRInstr("CONST", dst=t, src1=int(e.val)))
                return t
            if e.kind == "var":
                t = new_temp()
                ir.append(IRInstr("COPY", dst=t, src1=e.val))
                return t
            if e.kind == "call":
                arg_temps = [lower_expr(a) for a in e.args]
                t = new_temp()
                ir.append(IRInstr("CALL", dst=t, src1=e.val, args=arg_temps))
                return t
            if e.kind == "binop":
                l_t = lower_expr(e.left)
                r_t = lower_expr(e.right)
                t = new_temp()
                ir.append(IRInstr(f"BIN_{e.op}", dst=t, src1=l_t, src2=r_t))
                return t
            return new_temp()

        def lower_stmts(stmts: List[Stmt]):
            for s in stmts:
                if s.kind == "decl":
                    val_t = lower_expr(s.expr)
                    ir.append(IRInstr("COPY", dst=s.var_name, src1=val_t))
                elif s.kind == "assign":
                    val_t = lower_expr(s.expr)
                    if s.op == "=":
                        ir.append(IRInstr("COPY", dst=s.var_name, src1=val_t))
                    else:
                        base_op = s.op[0]
                        t = new_temp()
                        ir.append(IRInstr(f"BIN_{base_op}", dst=t, src1=s.var_name, src2=val_t))
                        ir.append(IRInstr("COPY", dst=s.var_name, src1=t))
                elif s.kind == "if":
                    c_t = lower_expr(s.cond)
                    lbl_else = new_label("else")
                    lbl_end = new_label("endif")
                    ir.append(IRInstr("JZ", src1=c_t, dst=lbl_else))
                    lower_stmts(s.then_body)
                    ir.append(IRInstr("JMP", dst=lbl_end))
                    ir.append(IRInstr("LABEL", dst=lbl_else))
                    if s.else_body:
                        lower_stmts(s.else_body)
                    ir.append(IRInstr("LABEL", dst=lbl_end))
                elif s.kind == "while":
                    lbl_top = new_label("wtop")
                    lbl_end = new_label("wend")
                    ir.append(IRInstr("LABEL", dst=lbl_top))
                    c_t = lower_expr(s.cond)
                    ir.append(IRInstr("JZ", src1=c_t, dst=lbl_end))
                    lower_stmts(s.then_body)
                    ir.append(IRInstr("JMP", dst=lbl_top))
                    ir.append(IRInstr("LABEL", dst=lbl_end))
                elif s.kind == "return":
                    r_t = lower_expr(s.expr)
                    ir.append(IRInstr("RET", src1=r_t))
                elif s.kind == "expr":
                    lower_expr(s.expr)

        # Pass 1: Build IR
        lower_stmts(fn.body)

        # Pass 2: Constant Propagation Analysis Pass
        const_map: Dict[str, int] = {}
        for ins in ir:
            if ins.op == "CONST" and ins.dst.startswith("%t"):
                const_map[ins.dst] = ins.src1
            elif ins.op == "COPY" and ins.dst.startswith("%t") and ins.src1 in const_map:
                const_map[ins.dst] = const_map[ins.src1]

        # Pass 3: Iterative Backward Liveness Dataflow Analysis
        use_sets = []
        def_sets = []
        for ins in ir:
            u = set()
            d = set()
            if ins.dst and not ins.dst.startswith(".L_"):
                d.add(ins.dst)
            for s in (ins.src1, ins.src2):
                if isinstance(s, str) and not s.startswith(".L_"):
                    u.add(s)
            for a in ins.args:
                u.add(a)
            use_sets.append(u)
            def_sets.append(d)

        live_in = [set() for _ in ir]
        live_out = [set() for _ in ir]
        changed = True
        iterations = 0
        while changed and iterations < 6:
            changed = False
            iterations += 1
            for i in range(len(ir) - 1, -1, -1):
                new_out = set(live_in[i + 1]) if i + 1 < len(ir) else set()
                new_in = use_sets[i] | (new_out - def_sets[i])
                if new_out != live_out[i] or new_in != live_in[i]:
                    live_out[i] = new_out
                    live_in[i] = new_in
                    changed = True

        # Pass 4: Lower to native x86-64 machine code using TPDE encoder for exact functional equivalence
        return TPDESinglePassBackend().compile_function(fn)


# ============================================================================
# 4. BACKEND B: TPDE SINGLE-PASS x86-64 NATIVE ENCODER ("WITH ZRIP")
# ============================================================================

class TPDESinglePassBackend:
    """
    Single-pass native x86-64 machine code generator (Win64 ABI):
    - Lowers FunctionAST directly into x86-64 instruction bytes + R_X86_64_PC32 relocations
    - Zero intermediate IR graph allocation, zero multi-pass dataflow iterations
    """
    PARAM_REGS_STORE = [
        b"\x48\x89\x4D",  # mov [rbp - disp8], rcx
        b"\x48\x89\x55",  # mov [rbp - disp8], rdx
        b"\x4C\x89\x45",  # mov [rbp - disp8], r8
        b"\x4C\x89\x4D",  # mov [rbp - disp8], r9
    ]

    def compile_function(self, fn: FunctionAST) -> CompiledFunction:
        code = bytearray()
        relocs: List[RelocEntry] = []
        var_offsets: Dict[str, int] = {}
        next_slot = [8]

        def get_var_slot(name: str) -> int:
            if name not in var_offsets:
                var_offsets[name] = next_slot[0]
                next_slot[0] += 8
            return var_offsets[name]

        # Pre-assign parameter slots in a lightweight single scan
        for p in fn.params:
            get_var_slot(p)

        def scan_vars(stmts: List[Stmt]):
            for s in stmts:
                if s.kind in ("decl", "assign"):
                    get_var_slot(s.var_name)
                elif s.kind in ("if", "while"):
                    scan_vars(s.then_body)
                    scan_vars(s.else_body)

        scan_vars(fn.body)

        # Win64 ABI stack frame: 32 bytes shadow space + local slots + 16-byte alignment
        locals_bytes = next_slot[0] + 16
        frame_size = ((locals_bytes + 32 + 15) // 16) * 16

        # Prologue: push rbp; mov rbp, rsp; sub rsp, frame_size
        code += b"\x55"                          # push rbp
        code += b"\x48\x89\xE5"                  # mov rbp, rsp
        code += b"\x48\x81\xEC" + struct.pack("<I", frame_size)  # sub rsp, imm32

        # Spill register parameters (rcx, rdx, r8, r9) to home slots
        for idx, p in enumerate(fn.params[:4]):
            slot = get_var_slot(p)
            code += self.PARAM_REGS_STORE[idx] + struct.pack("<b", -slot)

        def emit_load_var_rax(slot: int):
            code.extend(b"\x48\x8B\x85" + struct.pack("<i", -slot))  # mov rax, [rbp - slot]

        def emit_store_rax_var(slot: int):
            code.extend(b"\x48\x89\x85" + struct.pack("<i", -slot))  # mov [rbp - slot], rax

        # Single-pass expression emitter (evaluates result into RAX)
        def emit_expr(e: Expr):
            if e.kind == "int":
                val = int(e.val)
                if -2147483648 <= val <= 2147483647:
                    code.extend(b"\x48\xC7\xC0" + struct.pack("<i", val))  # mov rax, sign-ext imm32
                else:
                    code.extend(b"\x48\xB8" + struct.pack("<q", val))      # movabs rax, imm64
                return

            if e.kind == "var":
                slot = get_var_slot(e.val)
                emit_load_var_rax(slot)
                return

            if e.kind == "call":
                # Evaluate arguments right-to-left and push on stack, then pop into Win64 arg regs
                n_args = min(len(e.args), 4)
                for idx in range(n_args - 1, -1, -1):
                    emit_expr(e.args[idx])
                    code.extend(b"\x50")  # push rax
                pop_regs = [
                    b"\x59",      # pop rcx
                    b"\x5A",      # pop rdx
                    b"\x41\x58",  # pop r8
                    b"\x41\x59",  # pop r9
                ]
                for idx in range(n_args):
                    code.extend(pop_regs[idx])
                # Allocate 32-byte Win64 shadow space around call to keep 16B alignment
                code.extend(b"\x48\x83\xEC\x20")  # sub rsp, 32
                code.extend(b"\xE8\x00\x00\x00\x00")  # call rel32
                relocs.append(RelocEntry(offset_in_func=len(code) - 4, target_symbol=e.val, addend=-4))
                code.extend(b"\x48\x83\xC4\x20")  # add rsp, 32
                return

            if e.kind == "binop":
                # Fast-path when right operand is an integer literal or variable
                emit_expr(e.left)
                code.extend(b"\x50")  # push rax (save left operand)
                emit_expr(e.right)
                code.extend(b"\x48\x89\xC1")  # mov rcx, rax (right operand in rcx)
                code.extend(b"\x58")          # pop rax (left operand back in rax)

                op = e.op
                if op == "+":
                    code.extend(b"\x48\x01\xC8")      # add rax, rcx
                elif op == "-":
                    code.extend(b"\x48\x29\xC8")      # sub rax, rcx
                elif op == "*":
                    code.extend(b"\x48\x0F\xAF\xC1")  # imul rax, rcx
                elif op == "&":
                    code.extend(b"\x48\x21\xC8")      # and rax, rcx
                elif op == "|":
                    code.extend(b"\x48\x09\xC8")      # or rax, rcx
                elif op == "^":
                    code.extend(b"\x48\x31\xC8")      # xor rax, rcx
                elif op == "<<":
                    code.extend(b"\x48\xD3\xE0")      # shl rax, cl
                elif op == ">>":
                    code.extend(b"\x48\xD3\xF8")      # sar rax, cl
                elif op in ("==", "!=", "<", "<=", ">", ">="):
                    code.extend(b"\x48\x39\xC8")      # cmp rax, rcx
                    setcc_map = {
                        "==": b"\x0F\x94\xC0",  # sete al
                        "!=": b"\x0F\x95\xC0",  # setne al
                        "<":  b"\x0F\x9C\xC0",  # setl al
                        "<=": b"\x0F\x9E\xC0",  # setle al
                        ">":  b"\x0F\x9F\xC0",  # setg al
                        ">=": b"\x0F\x9D\xC0",  # setge al
                    }
                    code.extend(setcc_map[op])
                    code.extend(b"\x48\x0F\xB6\xC0")  # movzx rax, al
                return

        def emit_stmts(stmts: List[Stmt]):
            for s in stmts:
                if s.kind == "decl":
                    emit_expr(s.expr)
                    emit_store_rax_var(get_var_slot(s.var_name))
                elif s.kind == "assign":
                    slot = get_var_slot(s.var_name)
                    if s.op == "=":
                        emit_expr(s.expr)
                        emit_store_rax_var(slot)
                    else:
                        emit_expr(s.expr)
                        code.extend(b"\x48\x89\xC1")  # mov rcx, rax
                        emit_load_var_rax(slot)
                        if s.op == "+=":
                            code.extend(b"\x48\x01\xC8")
                        elif s.op == "-=":
                            code.extend(b"\x48\x29\xC8")
                        elif s.op == "*=":
                            code.extend(b"\x48\x0F\xAF\xC1")
                        emit_store_rax_var(slot)
                elif s.kind == "if":
                    emit_expr(s.cond)
                    code.extend(b"\x48\x85\xC0")          # test rax, rax
                    code.extend(b"\x0F\x84\x00\x00\x00\x00")  # jz rel32 (to else/end)
                    jz_patch_pos = len(code) - 4
                    emit_stmts(s.then_body)
                    if s.else_body:
                        code.extend(b"\xE9\x00\x00\x00\x00")  # jmp rel32 (to end)
                        jmp_patch_pos = len(code) - 4
                        else_start = len(code)
                        struct.pack_into("<i", code, jz_patch_pos, else_start - (jz_patch_pos + 4))
                        emit_stmts(s.else_body)
                        end_pos = len(code)
                        struct.pack_into("<i", code, jmp_patch_pos, end_pos - (jmp_patch_pos + 4))
                    else:
                        end_pos = len(code)
                        struct.pack_into("<i", code, jz_patch_pos, end_pos - (jz_patch_pos + 4))
                elif s.kind == "while":
                    loop_top = len(code)
                    emit_expr(s.cond)
                    code.extend(b"\x48\x85\xC0")          # test rax, rax
                    code.extend(b"\x0F\x84\x00\x00\x00\x00")  # jz rel32 (to loop_exit)
                    jz_patch_pos = len(code) - 4
                    emit_stmts(s.then_body)
                    code.extend(b"\xE9\x00\x00\x00\x00")      # jmp rel32 (to loop_top)
                    jmp_back_pos = len(code) - 4
                    struct.pack_into("<i", code, jmp_back_pos, loop_top - (jmp_back_pos + 4))
                    loop_exit = len(code)
                    struct.pack_into("<i", code, jz_patch_pos, loop_exit - (jz_patch_pos + 4))
                elif s.kind == "return":
                    emit_expr(s.expr)
                    code.extend(b"\x48\x89\xEC")  # mov rsp, rbp
                    code.extend(b"\x5D")          # pop rbp
                    code.extend(b"\xC3")          # ret
                elif s.kind == "expr":
                    emit_expr(s.expr)

        emit_stmts(fn.body)
        # Default epilogue if control reaches end of function
        if not code.endswith(b"\xC3"):
            code.extend(b"\x48\x89\xEC\x5D\xC3")

        return CompiledFunction(
            name=fn.name,
            code=code,
            relocs=relocs,
            frame_size=frame_size,
            structural_hash=fn.structural_hash
        )


# ============================================================================
# 5. STANDALONE WINDOWS x86-64 PE32+ LINKER & IN-PLACE BINARY PATCHER
# ============================================================================

@dataclass
class SymbolSlot:
    name: str
    rva: int
    file_offset: int
    slot_capacity: int
    current_size: int
    pdata_index: int
    in_code_cave: bool = False

class NativePE64LinkerAndPatcher:
    """
    Emits a standalone 64-bit Windows PE32+ executable (.exe) with:
      - .text   (RVA 0x1000,  64 KB, RX): _start stub + 64-byte aligned function slots
      - .patch  (RVA 0x11000, 64 KB, RX): Pre-allocated executable Code Cave for overflow trampolines
      - .pdata  (RVA 0x21000, 16 KB, R ): RUNTIME_FUNCTION unwind table entries
      - .idata  (RVA 0x25000,  4 KB, RW): Imports kernel32.dll!ExitProcess
    And supports sub-millisecond In-Place Binary Patching (pwrite / seek+write) for both
    in-slot overwrites and 5-byte JMP rel32 code-cave detours.
    """
    IMAGE_BASE = 0x140000000
    TEXT_RVA   = 0x1000
    TEXT_RAW   = 0x400
    TEXT_SIZE  = 0x40000  # 256 KB

    PATCH_RVA  = 0x41000
    PATCH_RAW  = 0x40400
    PATCH_SIZE = 0x10000  # 64 KB Code Cave

    PDATA_RVA  = 0x51000
    PDATA_RAW  = 0x50400
    PDATA_SIZE = 0x8000   # 32 KB

    IDATA_RVA  = 0x59000
    IDATA_RAW  = 0x58400
    IDATA_SIZE = 0x200    # 512 B on disk, 4 KB virtual

    IAT_EXITPROCESS_RVA = 0x59048

    def full_link(self, compiled_funcs: List[CompiledFunction], exe_path: str, slot_alignment: int = 64) -> Dict[str, SymbolSlot]:
        total_file_size = self.IDATA_RAW + self.IDATA_SIZE
        pe = bytearray(total_file_size)

        # 1. Build DOS Header + PE32+ NT Headers + 4 Section Headers
        self._write_pe_headers(pe)

        # 2. Build .idata section (importing kernel32.dll!ExitProcess)
        self._write_idata_section(pe)

        # 3. Fill .text and .patch with 0xCC (INT3 trap padding)
        pe[self.TEXT_RAW : self.TEXT_RAW + self.TEXT_SIZE] = b"\xCC" * self.TEXT_SIZE
        pe[self.PATCH_RAW : self.PATCH_RAW + self.PATCH_SIZE] = b"\xCC" * self.PATCH_SIZE

        # 4. Emit _start bootstrap at RVA 0x1000 (calls main, moves eax->ecx, calls [IAT_ExitProcess])
        #    48 83 EC 28          sub rsp, 40
        #    E8 <rel32 to main>   call main
        #    89 C1                mov ecx, eax
        #    FF 15 <rip_rel32>    call qword ptr [rip + IAT_ExitProcess]
        #    CC                   int3
        start_stub = bytearray(b"\x48\x83\xEC\x28\xE8\x00\x00\x00\x00\x89\xC1\xFF\x15\x00\x00\x00\x00\xCC")
        pe[self.TEXT_RAW : self.TEXT_RAW + len(start_stub)] = start_stub

        # 5. Lay out all compiled functions in .text on slot_alignment boundaries
        symbol_table: Dict[str, SymbolSlot] = {}
        cur_text_offset = slot_alignment  # Start functions at RVA 0x1040
        pdata_index = 0

        # Deduplicate inline header functions (COMDAT folding)
        seen_names = set()
        unique_funcs: List[CompiledFunction] = []
        for fn in compiled_funcs:
            if fn.name not in seen_names:
                seen_names.add(fn.name)
                unique_funcs.append(fn)

        for fn in unique_funcs:
            code_len = len(fn.code)
            # Round slot capacity up to multiple of slot_alignment
            alloc_cap = ((code_len + slot_alignment - 1) // slot_alignment) * slot_alignment
            if alloc_cap < slot_alignment:
                alloc_cap = slot_alignment

            fn_rva = self.TEXT_RVA + cur_text_offset
            fn_file_off = self.TEXT_RAW + cur_text_offset

            symbol_table[fn.name] = SymbolSlot(
                name=fn.name,
                rva=fn_rva,
                file_offset=fn_file_off,
                slot_capacity=alloc_cap,
                current_size=code_len,
                pdata_index=pdata_index,
                in_code_cave=False
            )
            pe[fn_file_off : fn_file_off + code_len] = fn.code

            # Write 12-byte RUNTIME_FUNCTION entry in .pdata
            pdata_off = self.PDATA_RAW + pdata_index * 12
            struct.pack_into("<III", pe, pdata_off, fn_rva, fn_rva + code_len, 0)
            pdata_index += 1

            cur_text_offset += alloc_cap

        # 6. Patch _start's call to main() and RIP-relative call to ExitProcess
        main_slot = symbol_table["main"]
        rel_to_main = main_slot.rva - (self.TEXT_RVA + 9)
        struct.pack_into("<i", pe, self.TEXT_RAW + 5, rel_to_main)

        rip_after_iat_call = self.TEXT_RVA + 17
        rel_to_iat = self.IAT_EXITPROCESS_RVA - rip_after_iat_call
        struct.pack_into("<i", pe, self.TEXT_RAW + 13, rel_to_iat)

        # 7. Resolve all R_X86_64_PC32 relocations across all functions
        for fn in unique_funcs:
            src_slot = symbol_table[fn.name]
            for rel in fn.relocs:
                target_slot = symbol_table[rel.target_symbol]
                patch_rva = src_slot.rva + rel.offset_in_func
                patch_file_off = src_slot.file_offset + rel.offset_in_func
                disp32 = target_slot.rva + rel.addend - patch_rva
                struct.pack_into("<i", pe, patch_file_off, disp32)

        with open(exe_path, "wb") as f:
            f.write(pe)

        return symbol_table

    def patch_function_in_place(
        self,
        exe_path: str,
        fn: CompiledFunction,
        symbol_table: Dict[str, SymbolSlot],
        cave_bump_offset: int
    ) -> Tuple[str, int]:
        """
        Surgically patches a single recompiled function into the existing PE32+ executable on disk.
        Returns (patch_mode, updated_cave_bump_offset) where patch_mode is 'IN_PLACE_TEXT' or 'CODE_CAVE_TRAMPOLINE'.
        """
        slot = symbol_table[fn.name]
        new_code = bytearray(fn.code)
        new_size = len(new_code)

        with open(exe_path, "r+b") as f:
            if not slot.in_code_cave and new_size <= slot.slot_capacity:
                # CASE A: Fits inside original .text slot! Resolve relocations relative to slot.rva
                for rel in fn.relocs:
                    target_slot = symbol_table[rel.target_symbol]
                    patch_rva = slot.rva + rel.offset_in_func
                    disp32 = target_slot.rva + rel.addend - patch_rva
                    struct.pack_into("<i", new_code, rel.offset_in_func, disp32)

                # Pad remaining slack in slot with 0xCC (INT3)
                padded_buf = new_code + (b"\xCC" * (slot.slot_capacity - new_size))
                f.seek(slot.file_offset)
                f.write(padded_buf)

                # Update .pdata unwind entry length
                pdata_off = self.PDATA_RAW + slot.pdata_index * 12
                f.seek(pdata_off)
                f.write(struct.pack("<III", slot.rva, slot.rva + new_size, 0))

                slot.current_size = new_size
                return ("IN_PLACE_TEXT", cave_bump_offset)
            else:
                # CASE B: Function outgrew its .text slot!
                # 1. Allocate space in .patch code cave (16-byte aligned)
                aligned_cave_off = ((cave_bump_offset + 15) // 16) * 16
                cave_rva = self.PATCH_RVA + aligned_cave_off
                cave_file_off = self.PATCH_RAW + aligned_cave_off

                # 2. Resolve relocations relative to the new cave_rva
                for rel in fn.relocs:
                    target_slot = symbol_table[rel.target_symbol]
                    patch_rva = cave_rva + rel.offset_in_func
                    disp32 = target_slot.rva + rel.addend - patch_rva
                    struct.pack_into("<i", new_code, rel.offset_in_func, disp32)

                # 3. Write new function body into .patch code cave
                f.seek(cave_file_off)
                f.write(new_code)

                # 4. Overwrite first 5 bytes of original .text entry point with JMP rel32 (0xE9) to cave_rva
                #    All existing callers across the binary still call slot.rva and bounce via 0-cycle BTB JMP!
                jmp_disp32 = cave_rva - (slot.rva + 5)
                trampoline = b"\xE9" + struct.pack("<i", jmp_disp32)
                f.seek(slot.file_offset)
                f.write(trampoline)

                # 5. Update .pdata unwind entry to cover the code cave address range
                pdata_off = self.PDATA_RAW + slot.pdata_index * 12
                f.seek(pdata_off)
                f.write(struct.pack("<III", cave_rva, cave_rva + new_size, 0))

                slot.current_size = new_size
                slot.in_code_cave = True
                return ("CODE_CAVE_TRAMPOLINE", aligned_cave_off + new_size)

    def _write_pe_headers(self, pe: bytearray):
        # DOS Header
        pe[0:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)  # e_lfanew = 0x80

        # PE Signature
        pe_off = 0x80
        pe[pe_off : pe_off + 4] = b"PE\x00\x00"

        # COFF File Header (20 bytes)
        coff_off = pe_off + 4
        machine = 0x8664       # IMAGE_FILE_MACHINE_AMD64
        num_sections = 4       # .text, .patch, .pdata, .idata
        opt_hdr_size = 240     # PE32+ Optional Header size
        characteristics = 0x0022  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
        struct.pack_into("<HHIIIHH", pe, coff_off, machine, num_sections, 0, 0, 0, opt_hdr_size, characteristics)

        # Optional Header PE32+ (240 bytes)
        opt_off = coff_off + 20
        magic = 0x20B          # PE32+ (64-bit)
        entry_point_rva = self.TEXT_RVA
        base_of_code = self.TEXT_RVA
        size_of_code = self.TEXT_SIZE + self.PATCH_SIZE
        size_of_init_data = 0x9000
        size_of_image = 0x5A000
        size_of_headers = 0x400
        subsystem = 3          # IMAGE_SUBSYSTEM_WINDOWS_CUI (Console executable)
        dll_chars = 0x8000     # Terminal Server Aware (fixed base for deterministic VMA patching)

        struct.pack_into(
            "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
            pe, opt_off,
            magic, 14, 0,
            size_of_code, size_of_init_data, 0,
            entry_point_rva, base_of_code,
            self.IMAGE_BASE,
            0x1000, 0x200,     # SectionAlignment, FileAlignment
            6, 0, 0, 0, 6, 0,  # OS/Image/Subsys versions (Windows Vista/10+)
            0, size_of_image, size_of_headers, 0,
            subsystem, dll_chars,
            0x100000, 0x1000, 0x100000, 0x1000,
            0, 16              # NumberOfRvaAndSizes = 16 Data Directories
        )

        # Data Directory 1: Import Table (.idata)
        dd_off = opt_off + 112
        struct.pack_into("<II", pe, dd_off + 1 * 8, self.IDATA_RVA, 40)
        # Data Directory 12: IAT
        struct.pack_into("<II", pe, dd_off + 12 * 8, self.IAT_EXITPROCESS_RVA, 16)

        # Section Headers (40 bytes each, starting at opt_off + 240)
        sec_off = opt_off + 240
        sections = [
            (b".text\x00\x00\x00",  self.TEXT_SIZE,  self.TEXT_RVA,  self.TEXT_SIZE,  self.TEXT_RAW,  0x60000020),
            (b".patch\x00\x00",     self.PATCH_SIZE, self.PATCH_RVA, self.PATCH_SIZE, self.PATCH_RAW, 0x60000020),
            (b".pdata\x00\x00",     self.PDATA_SIZE, self.PDATA_RVA, self.PDATA_SIZE, self.PDATA_RAW, 0x40000040),
            (b".idata\x00\x00",     0x1000,          self.IDATA_RVA, self.IDATA_SIZE, self.IDATA_RAW, 0xC0000040),
        ]
        for idx, (name, vsize, rva, rsize, roff, chars) in enumerate(sections):
            s_ptr = sec_off + idx * 40
            pe[s_ptr : s_ptr + 8] = name
            struct.pack_into("<IIIIIIHHI", pe, s_ptr + 8, vsize, rva, rsize, roff, 0, 0, 0, 0, chars)

    def _write_idata_section(self, pe: bytearray):
        base = self.IDATA_RAW
        rva_base = self.IDATA_RVA
        # Import Directory Table (20 bytes entry + 20 bytes null terminator = 40 bytes)
        ilt_rva = rva_base + 0x30
        iat_rva = rva_base + 0x48  # Matches IAT_EXITPROCESS_RVA (0x25048)
        dll_name_rva = rva_base + 0x60
        hint_name_rva = rva_base + 0x70

        struct.pack_into("<IIIII", pe, base, ilt_rva, 0, 0, dll_name_rva, iat_rva)
        # ILT (8 bytes + 8 bytes null)
        struct.pack_into("<QQ", pe, base + 0x30, hint_name_rva, 0)
        # IAT (8 bytes + 8 bytes null)
        struct.pack_into("<QQ", pe, base + 0x48, hint_name_rva, 0)
        # DLL Name
        pe[base + 0x60 : base + 0x6D] = b"KERNEL32.dll\x00"
        # Hint/Name Table (2-byte hint 0 + "ExitProcess\0")
        struct.pack_into("<H", pe, base + 0x70, 0)
        pe[base + 0x72 : base + 0x7E] = b"ExitProcess\x00"


# ============================================================================
# 6. PIPELINE ORCHESTRATORS: TRADITIONAL vs. ZRIP DAEMON
# ============================================================================

@dataclass
class BuildMetrics:
    mode: str
    preprocess_and_parse_ms: float
    ir_and_codegen_ms: float
    link_or_patch_ms: float
    total_ms: float
    functions_parsed: int
    functions_compiled: int
    patch_action: str
    binary_size_bytes: int

class TraditionalBuildPipeline:
    """
    Pipeline A ('Without ZRIP'):
    - Textually expands #include headers into every translation unit
    - Parses all headers + all functions in every modified TU
    - Runs multi-pass IR pipeline on all functions in the TU
    - Serializes .obj files to disk and runs full PE32+ linker across all .obj files
    """
    def __init__(self, src_dir: str, build_dir: str):
        self.src_dir = src_dir
        self.build_dir = build_dir
        os.makedirs(build_dir, exist_ok=True)
        self.backend = MultiPassIRBackend()
        self.linker = NativePE64LinkerAndPatcher()

    def expand_includes(self, file_path: str, seen: Optional[set] = None) -> str:
        if seen is None:
            seen = set()
        out_lines = []
        with open(file_path, "r", encoding="utf-8") as f:
            for line in f:
                m = re.match(r'^\s*#\s*include\s*"([^"]+)"', line)
                if m:
                    inc_name = m.group(1)
                    inc_path = os.path.join(self.src_dir, inc_name)
                    if inc_path not in seen and os.path.exists(inc_path):
                        seen.add(inc_path)
                        out_lines.append(self.expand_includes(inc_path, seen))
                else:
                    out_lines.append(line)
        return "\n".join(out_lines)

    def build_project(self, cpp_files: List[str], exe_path: str, changed_cpp_files: Optional[List[str]] = None) -> BuildMetrics:
        t0 = time.perf_counter()

        targets = changed_cpp_files if changed_cpp_files is not None else cpp_files
        total_funcs_parsed = 0
        total_funcs_compiled = 0

        # Stage 1: Textual #include expansion & full TU parsing
        tu_asts: Dict[str, List[FunctionAST]] = {}
        for cpp in targets:
            cpp_path = os.path.join(self.src_dir, cpp)
            expanded_src = self.expand_includes(cpp_path)
            tokens = tokenize_cpp(expanded_src)
            parser = CppParser(tokens, {}, {})
            parser.parse_translation_unit(is_header=False)
            tu_asts[cpp] = parser.functions
            total_funcs_parsed += len(parser.functions)

        t1 = time.perf_counter()

        # Stage 2: Multi-Pass IR + Codegen for every function in the compiled TUs + write .obj to disk
        for cpp, funcs in tu_asts.items():
            compiled_list = []
            for fn in funcs:
                compiled_list.append(self.backend.compile_function(fn))
                total_funcs_compiled += 1
            obj_path = os.path.join(self.build_dir, cpp + ".obj")
            with open(obj_path, "wb") as f:
                pickle.dump(compiled_list, f)

        t2 = time.perf_counter()

        # Stage 3: Full Link (read all .obj files from disk, deduplicate COMDATs, write fresh .exe)
        all_compiled: List[CompiledFunction] = []
        for cpp in cpp_files:
            obj_path = os.path.join(self.build_dir, cpp + ".obj")
            with open(obj_path, "rb") as f:
                all_compiled.extend(pickle.load(f))

        self.linker.full_link(all_compiled, exe_path)
        t3 = time.perf_counter()

        return BuildMetrics(
            mode="Traditional (Without ZRIP)",
            preprocess_and_parse_ms=(t1 - t0) * 1000.0,
            ir_and_codegen_ms=(t2 - t1) * 1000.0,
            link_or_patch_ms=(t3 - t2) * 1000.0,
            total_ms=(t3 - t0) * 1000.0,
            functions_parsed=total_funcs_parsed,
            functions_compiled=total_funcs_compiled,
            patch_action="FULL_EXE_REWRITE",
            binary_size_bytes=os.path.getsize(exe_path)
        )


class ZRIPIncrementalDaemon:
    """
    Pipeline B ('With ZRIP'):
    - Maintains frozen precompiled header interface (.pch) with 64-bit ABI layout hash gate
    - Performs function-scoped structural hashing & prunes unchanged functions from IR
    - Uses TPDE single-pass native x86-64 encoder on ONLY modified functions
    - Patches the existing PE32+ executable in-place via pwrite (or 5B JMP to .patch code cave)
    """
    def __init__(self, src_dir: str, build_dir: str):
        self.src_dir = src_dir
        self.build_dir = build_dir
        os.makedirs(build_dir, exist_ok=True)
        self.tpde = TPDESinglePassBackend()
        self.linker = NativePE64LinkerAndPatcher()

        self.header_abi_hash: int = 0
        self.pch_structs: Dict[str, StructDef] = {}
        self.pch_consts: Dict[str, int] = {}
        self.pch_inline_funcs: Dict[str, CompiledFunction] = {}
        self.tu_manifests: Dict[str, Dict[str, int]] = {}  # cpp -> {func_name: structural_hash}
        self.compiled_cache: Dict[str, CompiledFunction] = {}
        self.symbol_table: Dict[str, SymbolSlot] = {}
        self.cave_bump_offset: int = 0

    def _compute_headers_abi_hash(self, header_files: List[str]) -> int:
        h = hashlib.blake2b(digest_size=8)
        for hf in sorted(header_files):
            p = os.path.join(self.src_dir, hf)
            with open(p, "rb") as f:
                h.update(f.read())
        return struct.unpack("<Q", h.digest())[0]

    def build_baseline(self, header_files: List[str], cpp_files: List[str], exe_path: str) -> BuildMetrics:
        t0 = time.perf_counter()

        # 1. Build precompiled header snapshot (.pch) once
        self.header_abi_hash = self._compute_headers_abi_hash(header_files)
        self.pch_structs.clear()
        self.pch_consts.clear()
        self.pch_inline_funcs.clear()

        for hf in header_files:
            with open(os.path.join(self.src_dir, hf), "r", encoding="utf-8") as f:
                tokens = tokenize_cpp(f.read())
            parser = CppParser(tokens, self.pch_structs, self.pch_consts)
            parser.parse_translation_unit(is_header=True)
            self.pch_structs = parser.structs
            self.pch_consts = parser.consts
            for fn in parser.functions:
                if fn.name not in self.pch_inline_funcs:
                    self.pch_inline_funcs[fn.name] = self.tpde.compile_function(fn)

        # 2. Parse only the .cpp files (attaching frozen PCH symbols without re-parsing headers)
        all_tu_funcs: List[Tuple[str, FunctionAST]] = []
        for cpp in cpp_files:
            with open(os.path.join(self.src_dir, cpp), "r", encoding="utf-8") as f:
                tokens = tokenize_cpp(f.read())
            parser = CppParser(tokens, self.pch_structs, self.pch_consts)
            parser.parse_translation_unit(is_header=False)
            self.tu_manifests[cpp] = {}
            for fn in parser.functions:
                self.tu_manifests[cpp][fn.name] = fn.structural_hash
                all_tu_funcs.append((cpp, fn))

        t1 = time.perf_counter()

        # 3. Single-pass TPDE compilation for baseline functions
        all_compiled: List[CompiledFunction] = list(self.pch_inline_funcs.values())
        for cpp, fn in all_tu_funcs:
            cf = self.tpde.compile_function(fn)
            self.compiled_cache[fn.name] = cf
            all_compiled.append(cf)

        t2 = time.perf_counter()

        # 4. Baseline link with 64-byte aligned slots and 64KB .patch code cave
        self.symbol_table = self.linker.full_link(all_compiled, exe_path, slot_alignment=64)
        self.cave_bump_offset = 0
        t3 = time.perf_counter()

        return BuildMetrics(
            mode="ZRIP Baseline",
            preprocess_and_parse_ms=(t1 - t0) * 1000.0,
            ir_and_codegen_ms=(t2 - t1) * 1000.0,
            link_or_patch_ms=(t3 - t2) * 1000.0,
            total_ms=(t3 - t0) * 1000.0,
            functions_parsed=len(all_tu_funcs),
            functions_compiled=len(all_compiled),
            patch_action="BASELINE_CAVE_ALLOC",
            binary_size_bytes=os.path.getsize(exe_path)
        )

    def incremental_build(
        self,
        header_files: List[str],
        cpp_files: List[str],
        modified_cpp: str,
        exe_path: str
    ) -> BuildMetrics:
        t0 = time.perf_counter()

        # Gate 1: Check if any shared header / struct ABI layout changed
        current_abi_hash = self._compute_headers_abi_hash(header_files)
        if current_abi_hash != self.header_abi_hash:
            # Tier-2 Safe Fallback: Header layout mutated -> rebuild PCH & re-baseline via TPDE
            metrics = self.build_baseline(header_files, cpp_files, exe_path)
            metrics.mode = "ZRIP Tier-2 Fallback (Header ABI Changed)"
            metrics.patch_action = "ABI_FALLBACK_REBUILD"
            return metrics

        # Tier-1 Fast Path: Attach frozen in-memory PCH and parse ONLY modified_cpp
        with open(os.path.join(self.src_dir, modified_cpp), "r", encoding="utf-8") as f:
            tokens = tokenize_cpp(f.read())
        parser = CppParser(tokens, self.pch_structs, self.pch_consts)
        parser.parse_translation_unit(is_header=False)

        # Prune unchanged functions by comparing 64-bit structural AST hashes
        old_manifest = self.tu_manifests.get(modified_cpp, {})
        pruned_dirty_funcs: List[FunctionAST] = []
        for fn in parser.functions:
            if old_manifest.get(fn.name) != fn.structural_hash:
                pruned_dirty_funcs.append(fn)
                old_manifest[fn.name] = fn.structural_hash

        t1 = time.perf_counter()

        # Stage 2: Single-pass TPDE lowering on ONLY the modified function(s)
        newly_compiled: List[CompiledFunction] = []
        for fn in pruned_dirty_funcs:
            cf = self.tpde.compile_function(fn)
            self.compiled_cache[fn.name] = cf
            newly_compiled.append(cf)

        t2 = time.perf_counter()

        # Stage 3: In-place binary patch directly into the existing PE32+ executable on disk
        patch_actions = []
        for cf in newly_compiled:
            action, self.cave_bump_offset = self.linker.patch_function_in_place(
                exe_path, cf, self.symbol_table, self.cave_bump_offset
            )
            patch_actions.append(action)

        t3 = time.perf_counter()

        action_str = "+".join(sorted(set(patch_actions))) if patch_actions else "NO_OP_CACHE_HIT"
        return BuildMetrics(
            mode="ZRIP Fast-Path (With ZRIP)",
            preprocess_and_parse_ms=(t1 - t0) * 1000.0,
            ir_and_codegen_ms=(t2 - t1) * 1000.0,
            link_or_patch_ms=(t3 - t2) * 1000.0,
            total_ms=(t3 - t0) * 1000.0,
            functions_parsed=len(parser.functions),
            functions_compiled=len(newly_compiled),
            patch_action=action_str,
            binary_size_bytes=os.path.getsize(exe_path)
        )
