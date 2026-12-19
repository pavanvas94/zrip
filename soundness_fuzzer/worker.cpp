#include "config.h"

__attribute__((aligned(64))) int64_t unaffected_func_a(int64_t x) { return x + 100; }
__attribute__((aligned(64))) int64_t unaffected_func_b(int64_t x) { return x * 2; }

__attribute__((aligned(64))) int64_t use_constexpr_val(int64_t x)   { return x + kConstexprLimit; }
__attribute__((aligned(64))) int64_t use_consteval_fn(int64_t x)    { return x + compute_compile_time_mask(); }
__attribute__((aligned(64))) int64_t use_inline_var(int64_t x)      { return x + g_inline_scale; }
__attribute__((aligned(64))) int64_t use_if_constexpr(int64_t x)    { if constexpr (kEnableFastPath != 0) { return x * 10; } else { return x + 1; } }
__attribute__((aligned(64))) int64_t use_default_fn_arg(int64_t x)  { return apply_offset(x); }
__attribute__((aligned(64))) int64_t use_default_tmpl(int64_t x)    { PolicyBox<> box{x}; return box.eval(); }
__attribute__((aligned(64))) int64_t use_macro_def(int64_t x)       { return x + HEADER_PACKET_SHIFT; }
__attribute__((aligned(64))) int64_t use_overload_set(int64_t x)    { return overloaded_dispatch(42); }
