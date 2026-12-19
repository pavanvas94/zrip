#include "config.h"
int64_t unaffected_func_a(int64_t x);
int64_t unaffected_func_b(int64_t x);
int64_t use_constexpr_val(int64_t x);
int64_t use_consteval_fn(int64_t x);
int64_t use_inline_var(int64_t x);
int64_t use_if_constexpr(int64_t x);
int64_t use_default_fn_arg(int64_t x);
int64_t use_default_tmpl(int64_t x);
int64_t use_macro_def(int64_t x);
int64_t use_overload_set(int64_t x);

extern "C" int64_t _start() {
    int64_t acc = 0;
    acc += unaffected_func_a(10);   // 110
    acc += unaffected_func_b(10);   // 20
    acc += use_constexpr_val(10);   // base: 20
    acc += use_consteval_fn(10);    // base: 25
    acc += use_inline_var(10);      // base: 13
    acc += use_if_constexpr(10);    // base: 11
    acc += use_default_fn_arg(10);  // base: 15
    acc += use_default_tmpl(10);    // base: 20
    acc += use_macro_def(10);       // base: 14
    acc += use_overload_set(10);    // base: 43
    return acc;                     // base total = 291
}
