import os
import re
import struct
import time
import hashlib
import ctypes
from dataclasses import dataclass, field
from typing import List, Dict, Tuple, Optional, Set, Any

# ============================================================================
# PHASE 1: C++20 SUBSET AST (TEMPLATES, STRUCTS, RAII, STATIC LOCALS, SWITCH)
# ============================================================================

@dataclass
class StructDef:
    name: str
    fields: List[Tuple[str, int]]
    total_size: int
    field_offsets: Dict[str, int]
    dtor_func: Optional[str] = None  # Optional RAII destructor hook

@dataclass
class TemplateDef:
    name: str
    type_param: str
    params: List[Tuple[str, str]]  # (type_name, param_name)
    body_tokens: List[Tuple[str, str]]

@dataclass
class Expr:
    kind: str  # 'int', 'var', 'binop', 'call', 'sizeof', 'line_macro', 'array_load'
    val: Any = None
    op: str = ""
    left: Optional['Expr'] = None
    right: Optional['Expr'] = None
    args: List['Expr'] = field(default_factory=list)
    type_arg: str = ""  # For template calls like clamp_val<int64_t>(a, b)

@dataclass
class Stmt:
    kind: str  # 'decl', 'static_decl', 'raii_decl', 'assign', 'if', 'while', 'switch', 'return', 'expr', 'asan_check'
    var_name: str = ""
    type_name: str = "int64_t"
    op: str = "="
    expr: Optional[Expr] = None
    cond: Optional[Expr] = None
    then_body: List['Stmt'] = field(default_factory=list)
    else_body: List['Stmt'] = field(default_factory=list)
    cases: List[Tuple[int, List['Stmt']]] = field(default_factory=list)  # For switch statements
    default_body: List['Stmt'] = field(default_factory=list)
    line_offset: int = 0  # Function-relative line offset for DWARF & __LINE__ normalization

@dataclass
class FunctionAST:
    name: str
    mangled_name: str
    tu_id: str
    params: List[str]
    body: List[Stmt]
    linkage: str = "GLOBAL"  # 'GLOBAL', 'WEAK_ODR' (templates/inlines), 'INTERNAL' (static / anon namespace)
    structural_hash: int = 0
    called_symbols: List[str] = field(default_factory=list)
    has_raii_or_try: bool = False
    raii_dtors: List[str] = field(default_factory=list)
    start_line: int = 1

@dataclass
class RelocEntry:
    offset_in_func: int
    target_symbol: str
    reloc_type: str = "R_X86_64_PC32"  # 'R_X86_64_PC32', 'R_X86_64_PLT32', 'R_X86_64_RODATA32', 'R_X86_64_DATA32'
    addend: int = -4

@dataclass
class LSDAUnwindRecord:
    func_mangled_name: str
    has_landing_pad: bool
    landing_pad_offset: int
    dtor_symbols: List[str]
    lsda_bytes: bytes

@dataclass
class DWARFLineEntry:
    code_offset: int
    rel_line: int
    abs_line: int

@dataclass
class CompiledFunction:
    name: str
    mangled_name: str
    tu_id: str
    linkage: str
    code: bytearray
    relocs: List[RelocEntry]
    rodata_blobs: List[Tuple[int, bytes]]  # (offset_in_func_of_disp32, raw_rodata_bytes)
    static_vars: List[Tuple[int, str, int]]  # (offset_in_func_of_disp32, mangled_var_name, init_val)
    frame_size: int
    structural_hash: int
    called_symbols: List[str]
    lsda: Optional[LSDAUnwindRecord] = None
    dwarf_lines: List[DWARFLineEntry] = field(default_factory=list)
    asan_instrumented: bool = False


# ============================================================================
# PHASE 1 & 2: LEXER WITH LINE TRACKING & __LINE__ MACRO NORMALIZATION
# ============================================================================

TOKEN_SPEC_V1 = [
    ("COMMENT", r"//[^\n]*|/\*[\s\S]*?\*/"),
    ("PREPROC", r"#\s*include\s*\"([^\"]+)\"|#\s*pragma[^\n]*"),
    ("NUMBER",  r"\b\d+\b"),
    ("ID",      r"\b[A-Za-z_][A-Za-z0-9_]*\b"),
    ("OP2",     r"==|!=|<=|>=|\+=|-=|\*=|<<|>>|&&|\|\|::"),
    ("OP1",     r"[+\-*/%&|^=<>!(),;{}:~\[\]]"),
    ("NEWLINE", r"\n"),
    ("WS",      r"[ \t\r]+"),
]
MASTER_RE_V1 = re.compile("|".join(f"(?P<{name}>{pat})" for name, pat in TOKEN_SPEC_V1))

def tokenize_cpp_v1(source: str) -> List[Tuple[str, str, int]]:
    """Returns list of (token_kind, token_value, line_number)."""
    tokens = []
    line_num = 1
    for m in MASTER_RE_V1.finditer(source):
        kind = m.lastgroup
        val = m.group()
        if kind == "NEWLINE":
            line_num += 1
            continue
        if kind == "COMMENT":
            line_num += val.count("\n")
            continue
        if kind in ("WS", "PREPROC"):
            continue
        tokens.append((kind, val, line_num))
    return tokens


def mangle_symbol(name: str, tu_id: str, linkage: str, type_arg: str = "") -> str:
    """
    Itanium-style C++ symbol mangling with strict STB_LOCAL (TU_ID) scoping
    so static functions and anonymous namespaces in different TUs never collide.
    """
    if name == "main":
        return "main"
    base = f"_Z{len(name)}{name}"
    if type_arg:
        base += f"I{len(type_arg)}{type_arg}E"
    if linkage == "INTERNAL":
        clean_tu = re.sub(r"[^A-Za-z0-9_]", "_", tu_id)
        return f"_ZL_{clean_tu}_{base}"
    return base


class CppV1Parser:
    """
    Supports:
    - template<typename T> T func(...) definitions and on-demand template instantiation (linkonce_odr)
    - namespace { ... } (anonymous namespaces -> INTERNAL linkage) and `static` functions
    - __LINE__ macro normalization (hashed relative to function start line so line shifts never cascade!)
    - RAII scoped objects (`ScopedLock lock(x);`) and destructor unwind metadata (`.gcc_except_table` LSDA)
    - `static int counter = 0;` persistent function-local statics in `.data.patch`
    - `switch (x) { case 0: ... }` jump-table generation in `.rodata.patch`
    """
    def __init__(
        self,
        tokens: List[Tuple[str, str, int]],
        tu_id: str,
        structs: Dict[str, StructDef],
        consts: Dict[str, int],
        templates: Dict[str, TemplateDef],
    ):
        self.tokens = tokens
        self.pos = 0
        self.n = len(tokens)
        self.tu_id = tu_id
        self.structs = dict(structs)
        self.consts = dict(consts)
        self.templates = dict(templates)
        self.functions: List[FunctionAST] = []
        self.instantiated_templates: Dict[str, FunctionAST] = {}
        self.in_anon_namespace = False

    def peek(self, offset: int = 0) -> Tuple[str, str, int]:
        idx = self.pos + offset
        if idx < self.n:
            return self.tokens[idx]
        return ("EOF", "", self.tokens[-1][2] if self.tokens else 1)

    def consume(self, expected_val: Optional[str] = None) -> Tuple[str, str, int]:
        tok = self.peek()
        if expected_val is not None and tok[1] != expected_val:
            raise SyntaxError(f"Expected '{expected_val}', got '{tok[1]}' at line {tok[2]} (pos {self.pos})")
        self.pos += 1
        return tok

    def parse_translation_unit(self, is_header: bool = False):
        while self.peek()[0] != "EOF":
            tok_kind, tok_val, _ = self.peek()
            if tok_val == "namespace":
                self.consume("namespace")
                if self.peek()[1] == "{":
                    self.consume("{")
                    prev_anon = self.in_anon_namespace
                    self.in_anon_namespace = True
                    while self.peek()[1] != "}" and self.peek()[0] != "EOF":
                        self._parse_top_item(is_header)
                    self.consume("}")
                    self.in_anon_namespace = prev_anon
                else:
                    ns_name = self.consume()[1]
                    self.consume("{")
                    while self.peek()[1] != "}" and self.peek()[0] != "EOF":
                        self._parse_top_item(is_header)
                    self.consume("}")
            else:
                self._parse_top_item(is_header)

    def _parse_top_item(self, is_header: bool):
        tok_kind, tok_val, _ = self.peek()
        if tok_val == "struct":
            self.parse_struct()
        elif tok_val == "constexpr":
            self.parse_constexpr()
        elif tok_val == "template":
            self.parse_template_def()
        elif tok_val in ("inline", "static", "extern", "int", "int64_t"):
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
        dtor_func = None
        while self.peek()[1] != "}":
            if self.peek()[1] == "~":
                self.consume("~")
                self.consume(name)
                self.consume("(")
                self.consume(")")
                self.consume("=")
                dtor_func = self.consume()[1]
                self.consume(";")
            else:
                t_type = self.consume()[1]
                f_name = self.consume()[1]
                self.consume(";")
                f_size = 8 if t_type in ("int64_t", "uint64_t", "long") else 4
                offsets[f_name] = cur_offset
                fields.append((f_name, f_size))
                cur_offset += f_size
        self.consume("}")
        self.consume(";")
        if cur_offset % 8 != 0:
            cur_offset += 8 - (cur_offset % 8)
        self.structs[name] = StructDef(
            name=name, fields=fields, total_size=max(cur_offset, 8), field_offsets=offsets, dtor_func=dtor_func
        )

    def parse_constexpr(self):
        self.consume("constexpr")
        self.consume()
        name = self.consume()[1]
        self.consume("=")
        expr = self.parse_expr(func_start_line=1, called_syms=[], raii_dtors=[])
        self.consume(";")
        self.consts[name] = self.eval_const_expr(expr)

    def eval_const_expr(self, e: Expr) -> int:
        if e.kind == "int":
            return int(e.val)
        if e.kind == "var" and e.val in self.consts:
            return self.consts[e.val]
        if e.kind == "binop":
            l = self.eval_const_expr(e.left)
            r = self.eval_const_expr(e.right)
            if e.op == "+": return l + r
            if e.op == "-": return l - r
            if e.op == "*": return l * r
            if e.op == "<<": return l << r
            if e.op == ">>": return l >> r
        return 0

    def parse_template_def(self):
        self.consume("template")
        self.consume("<")
        self.consume("typename")
        type_param = self.consume()[1]
        self.consume(">")
        if self.peek()[1] == "inline":
            self.consume("inline")
        ret_type = self.consume()[1]
        func_name = self.consume()[1]
        self.consume("(")
        params = []
        while self.peek()[1] != ")":
            p_type = self.consume()[1]
            p_name = self.consume()[1]
            params.append((p_type, p_name))
            if self.peek()[1] == ",":
                self.consume(",")
        self.consume(")")
        # Capture raw tokens of template body { ... }
        brace_depth = 0
        body_toks = []
        while self.peek()[0] != "EOF":
            tk = self.consume()
            body_toks.append((tk[0], tk[1]))
            if tk[1] == "{":
                brace_depth += 1
            elif tk[1] == "}":
                brace_depth -= 1
                if brace_depth == 0:
                    break
        self.templates[func_name] = TemplateDef(
            name=func_name, type_param=type_param, params=params, body_tokens=body_toks
        )

    def instantiate_template(self, tmpl_name: str, concrete_type: str) -> str:
        """
        On-demand C++ template specialization (produces a WEAK_ODR / linkonce_odr function AST).
        """
        mangled = mangle_symbol(tmpl_name, self.tu_id, "WEAK_ODR", type_arg=concrete_type)
        if mangled in self.instantiated_templates:
            return mangled

        tdef = self.templates[tmpl_name]
        # Substitute type_param -> concrete_type in body tokens
        sub_tokens: List[Tuple[str, str, int]] = []
        for idx, (tk, tv) in enumerate(tdef.body_tokens):
            rep = concrete_type if tv == tdef.type_param else tv
            sub_tokens.append((tk, rep, idx // 6 + 1))

        sub_parser = CppV1Parser(sub_tokens, self.tu_id, self.structs, self.consts, self.templates)
        called_syms: List[str] = []
        raii_dtors: List[str] = []
        body = sub_parser.parse_block(func_start_line=1, called_syms=called_syms, raii_dtors=raii_dtors)
        # Merge any nested template instantiations
        self.instantiated_templates.update(sub_parser.instantiated_templates)

        param_names = [p_name for _, p_name in tdef.params]
        h = hashlib.blake2b(digest_size=8)
        h.update(mangled.encode("utf-8"))
        for _, tv, _ in sub_tokens:
            h.update(tv.encode("utf-8"))
        s_hash = struct.unpack("<Q", h.digest())[0]

        fn_ast = FunctionAST(
            name=f"{tmpl_name}<{concrete_type}>",
            mangled_name=mangled,
            tu_id=self.tu_id,
            params=param_names,
            body=body,
            linkage="WEAK_ODR",
            structural_hash=s_hash,
            called_symbols=called_syms,
            has_raii_or_try=bool(raii_dtors),
            raii_dtors=raii_dtors,
            start_line=1
        )
        self.instantiated_templates[mangled] = fn_ast
        return mangled

    def parse_function_or_decl(self, is_header: bool):
        linkage = "INTERNAL" if self.in_anon_namespace else "GLOBAL"
        if self.peek()[1] == "extern":
            self.consume("extern")
        elif self.peek()[1] == "static":
            self.consume("static")
            linkage = "INTERNAL"
        elif self.peek()[1] == "inline":
            self.consume("inline")
            linkage = "WEAK_ODR"
        elif is_header:
            linkage = "WEAK_ODR"

        ret_tok = self.consume()
        func_start_line = ret_tok[2]
        func_name = self.consume()[1]
        self.consume("(")
        params = []
        while self.peek()[1] != ")":
            self.consume()
            p_name = self.consume()[1]
            params.append(p_name)
            if self.peek()[1] == ",":
                self.consume(",")
        self.consume(")")
        if self.peek()[1] == ";":
            self.consume(";")
            return

        mangled = mangle_symbol(func_name, self.tu_id, linkage)
        body_start_pos = self.pos
        called_syms: List[str] = []
        raii_dtors: List[str] = []
        body = self.parse_block(func_start_line=func_start_line, called_syms=called_syms, raii_dtors=raii_dtors)
        body_end_pos = self.pos

        # Compute 64-bit structural hash with __LINE__ normalization:
        # __LINE__ is hashed as (token_line - func_start_line) so adding lines above this function never invalidates it!
        h = hashlib.blake2b(digest_size=8)
        h.update(mangled.encode("utf-8"))
        for p in params:
            h.update(p.encode("utf-8"))
        for idx in range(body_start_pos, body_end_pos):
            tk, tv, tline = self.tokens[idx]
            if tv == "__LINE__":
                rel_line = tline - func_start_line
                h.update(f"__REL_LINE_{rel_line}__".encode("utf-8"))
            else:
                h.update(tv.encode("utf-8"))
                if tk == "ID":
                    if tv in self.consts:
                        h.update(f"=C{self.consts[tv]}".encode("utf-8"))
                    elif tv in self.structs:
                        h.update(f"=S{self.structs[tv].total_size}".encode("utf-8"))

        s_hash = struct.unpack("<Q", h.digest())[0]
        self.functions.append(FunctionAST(
            name=func_name,
            mangled_name=mangled,
            tu_id=self.tu_id,
            params=params,
            body=body,
            linkage=linkage,
            structural_hash=s_hash,
            called_symbols=called_syms,
            has_raii_or_try=bool(raii_dtors),
            raii_dtors=raii_dtors,
            start_line=func_start_line
        ))

    def parse_block(self, func_start_line: int, called_syms: List[str], raii_dtors: List[str]) -> List[Stmt]:
        self.consume("{")
        stmts = []
        while self.peek()[1] != "}" and self.peek()[0] != "EOF":
            stmts.append(self.parse_stmt(func_start_line, called_syms, raii_dtors))
        self.consume("}")
        return stmts

    def parse_stmt(self, func_start_line: int, called_syms: List[str], raii_dtors: List[str]) -> Stmt:
        tok_k, tok_v, tok_line = self.peek()
        rel_line = max(0, tok_line - func_start_line)

        if tok_v == "static":
            self.consume("static")
            t_name = self.consume()[1]
            v_name = self.consume()[1]
            self.consume("=")
            e = self.parse_expr(func_start_line, called_syms, raii_dtors)
            self.consume(";")
            return Stmt(kind="static_decl", var_name=v_name, type_name=t_name, expr=e, line_offset=rel_line)

        if tok_v in ("int", "int64_t"):
            t_name = self.consume()[1]
            v_name = self.consume()[1]
            self.consume("=")
            e = self.parse_expr(func_start_line, called_syms, raii_dtors)
            self.consume(";")
            return Stmt(kind="decl", var_name=v_name, type_name=t_name, expr=e, line_offset=rel_line)

        # Check for RAII struct local declaration: e.g. `ScopedGuard guard(val);`
        if tok_k == "ID" and tok_v in self.structs and self.peek(1)[0] == "ID":
            struct_name = self.consume()[1]
            var_name = self.consume()[1]
            self.consume("(")
            init_expr = self.parse_expr(func_start_line, called_syms, raii_dtors)
            self.consume(")")
            self.consume(";")
            st_def = self.structs[struct_name]
            if st_def.dtor_func:
                dtor_mangled = mangle_symbol(st_def.dtor_func, self.tu_id, "GLOBAL")
                raii_dtors.append(dtor_mangled)
                called_syms.append(dtor_mangled)
            return Stmt(kind="raii_decl", var_name=var_name, type_name=struct_name, expr=init_expr, line_offset=rel_line)

        if tok_v == "if":
            self.consume("if")
            self.consume("(")
            cond = self.parse_expr(func_start_line, called_syms, raii_dtors)
            self.consume(")")
            then_b = self.parse_block(func_start_line, called_syms, raii_dtors) if self.peek()[1] == "{" else [self.parse_stmt(func_start_line, called_syms, raii_dtors)]
            else_b = []
            if self.peek()[1] == "else":
                self.consume("else")
                else_b = self.parse_block(func_start_line, called_syms, raii_dtors) if self.peek()[1] == "{" else [self.parse_stmt(func_start_line, called_syms, raii_dtors)]
            return Stmt(kind="if", cond=cond, then_body=then_b, else_body=else_b, line_offset=rel_line)

        if tok_v == "while":
            self.consume("while")
            self.consume("(")
            cond = self.parse_expr(func_start_line, called_syms, raii_dtors)
            self.consume(")")
            body = self.parse_block(func_start_line, called_syms, raii_dtors) if self.peek()[1] == "{" else [self.parse_stmt(func_start_line, called_syms, raii_dtors)]
            return Stmt(kind="while", cond=cond, then_body=body, line_offset=rel_line)

        if tok_v == "switch":
            self.consume("switch")
            self.consume("(")
            cond = self.parse_expr(func_start_line, called_syms, raii_dtors)
            self.consume(")")
            self.consume("{")
            cases = []
            default_b = []
            while self.peek()[1] != "}" and self.peek()[0] != "EOF":
                if self.peek()[1] == "case":
                    self.consume("case")
                    c_val = int(self.consume()[1])
                    self.consume(":")
                    c_stmts = []
                    while self.peek()[1] not in ("case", "default", "}", "break"):
                        c_stmts.append(self.parse_stmt(func_start_line, called_syms, raii_dtors))
                    if self.peek()[1] == "break":
                        self.consume("break")
                        self.consume(";")
                    cases.append((c_val, c_stmts))
                elif self.peek()[1] == "default":
                    self.consume("default")
                    self.consume(":")
                    while self.peek()[1] not in ("case", "}", "break"):
                        default_b.append(self.parse_stmt(func_start_line, called_syms, raii_dtors))
                    if self.peek()[1] == "break":
                        self.consume("break")
                        self.consume(";")
                else:
                    self.pos += 1
            self.consume("}")
            return Stmt(kind="switch", cond=cond, cases=cases, default_body=default_b, line_offset=rel_line)

        if tok_v == "return":
            self.consume("return")
            e = self.parse_expr(func_start_line, called_syms, raii_dtors)
            self.consume(";")
            return Stmt(kind="return", expr=e, line_offset=rel_line)

        if tok_k == "ID" and self.peek(1)[1] in ("=", "+=", "-=", "*="):
            v_name = self.consume()[1]
            op = self.consume()[1]
            e = self.parse_expr(func_start_line, called_syms, raii_dtors)
            self.consume(";")
            return Stmt(kind="assign", var_name=v_name, op=op, expr=e, line_offset=rel_line)

        e = self.parse_expr(func_start_line, called_syms, raii_dtors)
        self.consume(";")
        return Stmt(kind="expr", expr=e, line_offset=rel_line)

    def parse_expr(self, func_start_line: int, called_syms: List[str], raii_dtors: List[str]) -> Expr:
        return self.parse_equality(func_start_line, called_syms, raii_dtors)

    def parse_equality(self, func_start_line: int, called_syms: List[str], raii_dtors: List[str]) -> Expr:
        node = self.parse_relational(func_start_line, called_syms, raii_dtors)
        while self.peek()[1] in ("==", "!="):
            op = self.consume()[1]
            right = self.parse_relational(func_start_line, called_syms, raii_dtors)
            node = Expr(kind="binop", op=op, left=node, right=right)
        return node

    def parse_relational(self, func_start_line: int, called_syms: List[str], raii_dtors: List[str]) -> Expr:
        node = self.parse_bitwise(func_start_line, called_syms, raii_dtors)
        while self.peek()[1] in ("<", "<=", ">", ">="):
            op = self.consume()[1]
            right = self.parse_bitwise(func_start_line, called_syms, raii_dtors)
            node = Expr(kind="binop", op=op, left=node, right=right)
        return node

    def parse_bitwise(self, func_start_line: int, called_syms: List[str], raii_dtors: List[str]) -> Expr:
        node = self.parse_shift(func_start_line, called_syms, raii_dtors)
        while self.peek()[1] in ("&", "|", "^"):
            op = self.consume()[1]
            right = self.parse_shift(func_start_line, called_syms, raii_dtors)
            node = Expr(kind="binop", op=op, left=node, right=right)
        return node

    def parse_shift(self, func_start_line: int, called_syms: List[str], raii_dtors: List[str]) -> Expr:
        node = self.parse_additive(func_start_line, called_syms, raii_dtors)
        while self.peek()[1] in ("<<", ">>"):
            op = self.consume()[1]
            right = self.parse_additive(func_start_line, called_syms, raii_dtors)
            node = Expr(kind="binop", op=op, left=node, right=right)
        return node

    def parse_additive(self, func_start_line: int, called_syms: List[str], raii_dtors: List[str]) -> Expr:
        node = self.parse_multiplicative(func_start_line, called_syms, raii_dtors)
        while self.peek()[1] in ("+", "-"):
            op = self.consume()[1]
            right = self.parse_multiplicative(func_start_line, called_syms, raii_dtors)
            node = Expr(kind="binop", op=op, left=node, right=right)
        return node

    def parse_multiplicative(self, func_start_line: int, called_syms: List[str], raii_dtors: List[str]) -> Expr:
        node = self.parse_primary(func_start_line, called_syms, raii_dtors)
        while self.peek()[1] in ("*", "/"):
            op = self.consume()[1]
            right = self.parse_primary(func_start_line, called_syms, raii_dtors)
            node = Expr(kind="binop", op=op, left=node, right=right)
        return node

    def parse_primary(self, func_start_line: int, called_syms: List[str], raii_dtors: List[str]) -> Expr:
        tok_k, tok_v, tok_line = self.peek()
        if tok_v == "(":
            self.consume("(")
            e = self.parse_expr(func_start_line, called_syms, raii_dtors)
            self.consume(")")
            return e
        if tok_v == "-":
            self.consume("-")
            sub = self.parse_primary(func_start_line, called_syms, raii_dtors)
            return Expr(kind="binop", op="-", left=Expr(kind="int", val=0), right=sub)
        if tok_v == "sizeof":
            self.consume("sizeof")
            self.consume("(")
            t_name = self.consume()[1]
            self.consume(")")
            st = self.structs.get(t_name)
            sz = st.total_size if st else (8 if t_name in ("int64_t", "uint64_t", "long") else 4)
            return Expr(kind="int", val=sz)
        if tok_v == "__LINE__":
            self.consume("__LINE__")
            # Normalized function-relative line offset
            return Expr(kind="int", val=max(1, tok_line - func_start_line))
        if tok_k == "NUMBER":
            self.consume()
            return Expr(kind="int", val=int(tok_v))
        if tok_k == "ID":
            ident = self.consume()[1]
            # Check for template call: func<Type>(args...)
            if ident in self.templates and self.peek()[1] == "<":
                self.consume("<")
                type_arg = self.consume()[1]
                self.consume(">")
                self.consume("(")
                args = []
                while self.peek()[1] != ")":
                    args.append(self.parse_expr(func_start_line, called_syms, raii_dtors))
                    if self.peek()[1] == ",":
                        self.consume(",")
                self.consume(")")
                mangled_target = self.instantiate_template(ident, type_arg)
                called_syms.append(mangled_target)
                return Expr(kind="call", val=mangled_target, args=args, type_arg=type_arg)

            if self.peek()[1] == "(":
                self.consume("(")
                args = []
                while self.peek()[1] != ")":
                    args.append(self.parse_expr(func_start_line, called_syms, raii_dtors))
                    if self.peek()[1] == ",":
                        self.consume(",")
                self.consume(")")
                # Check if target is an internal/static function in this TU or global
                local_mangled = mangle_symbol(ident, self.tu_id, "INTERNAL")
                global_mangled = mangle_symbol(ident, self.tu_id, "GLOBAL")
                known_local = any(f.mangled_name == local_mangled for f in self.functions)
                target_sym = local_mangled if known_local else global_mangled
                called_syms.append(target_sym)
                return Expr(kind="call", val=target_sym, args=args)

            if ident in self.consts:
                return Expr(kind="int", val=self.consts[ident])
            return Expr(kind="var", val=ident)

        raise SyntaxError(f"Unexpected token '{tok_v}' at line {tok_line}")
