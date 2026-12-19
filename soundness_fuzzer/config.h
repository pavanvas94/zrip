#pragma once
#include <stdint.h>
#define HEADER_PACKET_SHIFT 4
constexpr int64_t kConstexprLimit = 10;
consteval int64_t compute_compile_time_mask() { return 15; }
inline int64_t g_inline_scale = 3;
constexpr int kEnableFastPath = 0;
inline int64_t apply_offset(int64_t x, int64_t bias = 5) { return x + bias; }
struct DefaultMult2 { static int64_t scale(int64_t v) { return v * 2; } };
struct DefaultMult8 { static int64_t scale(int64_t v) { return v * 8; } };
template <typename Policy = DefaultMult2>
struct PolicyBox { int64_t v; int64_t eval() { return Policy::scale(v); } };
inline int64_t overloaded_dispatch(int64_t v) { return v + 1; }

inline int64_t overloaded_dispatch(int v) { return v + 500; }
