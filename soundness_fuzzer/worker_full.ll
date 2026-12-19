; ModuleID = 'soundness_fuzzer/worker.cpp'
source_filename = "soundness_fuzzer/worker.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-musl"

%struct.PolicyBox = type { i64 }

$_Z12apply_offsetll = comdat any

$_ZN9PolicyBoxI12DefaultMult2E4evalEv = comdat any

$_Z19overloaded_dispatchi = comdat any

$_ZN12DefaultMult25scaleEl = comdat any

$g_inline_scale = comdat any

@g_inline_scale = linkonce_odr global i64 3, comdat, align 8

; Function Attrs: mustprogress noinline nounwind optnone
define dso_local noundef i64 @_Z17unaffected_func_al(i64 noundef %x) #0 align 64 {
entry:
  %x.addr = alloca i64, align 8
  store i64 %x, ptr %x.addr, align 8
  %0 = load i64, ptr %x.addr, align 8
  %add = add nsw i64 %0, 100
  ret i64 %add
}

; Function Attrs: mustprogress noinline nounwind optnone
define dso_local noundef i64 @_Z17unaffected_func_bl(i64 noundef %x) #0 align 64 {
entry:
  %x.addr = alloca i64, align 8
  store i64 %x, ptr %x.addr, align 8
  %0 = load i64, ptr %x.addr, align 8
  %mul = mul nsw i64 %0, 2
  ret i64 %mul
}

; Function Attrs: mustprogress noinline nounwind optnone
define dso_local noundef i64 @_Z17use_constexpr_vall(i64 noundef %x) #0 align 64 {
entry:
  %x.addr = alloca i64, align 8
  store i64 %x, ptr %x.addr, align 8
  %0 = load i64, ptr %x.addr, align 8
  %add = add nsw i64 %0, 10
  ret i64 %add
}

; Function Attrs: mustprogress noinline nounwind optnone
define dso_local noundef i64 @_Z16use_consteval_fnl(i64 noundef %x) #0 align 64 {
entry:
  %x.addr = alloca i64, align 8
  store i64 %x, ptr %x.addr, align 8
  %0 = load i64, ptr %x.addr, align 8
  %add = add nsw i64 %0, 15
  ret i64 %add
}

; Function Attrs: mustprogress noinline nounwind optnone
define dso_local noundef i64 @_Z14use_inline_varl(i64 noundef %x) #0 align 64 {
entry:
  %x.addr = alloca i64, align 8
  store i64 %x, ptr %x.addr, align 8
  %0 = load i64, ptr %x.addr, align 8
  %1 = load i64, ptr @g_inline_scale, align 8
  %add = add nsw i64 %0, %1
  ret i64 %add
}

; Function Attrs: mustprogress noinline nounwind optnone
define dso_local noundef i64 @_Z16use_if_constexprl(i64 noundef %x) #0 align 64 {
entry:
  %x.addr = alloca i64, align 8
  store i64 %x, ptr %x.addr, align 8
  %0 = load i64, ptr %x.addr, align 8
  %add = add nsw i64 %0, 1
  ret i64 %add
}

; Function Attrs: mustprogress noinline nounwind optnone
define dso_local noundef i64 @_Z18use_default_fn_argl(i64 noundef %x) #0 align 64 {
entry:
  %x.addr = alloca i64, align 8
  store i64 %x, ptr %x.addr, align 8
  %0 = load i64, ptr %x.addr, align 8
  %call = call noundef i64 @_Z12apply_offsetll(i64 noundef %0, i64 noundef 5) #1
  ret i64 %call
}

; Function Attrs: mustprogress noinline nounwind optnone
define linkonce_odr noundef i64 @_Z12apply_offsetll(i64 noundef %x, i64 noundef %bias) #0 comdat {
entry:
  %x.addr = alloca i64, align 8
  %bias.addr = alloca i64, align 8
  store i64 %x, ptr %x.addr, align 8
  store i64 %bias, ptr %bias.addr, align 8
  %0 = load i64, ptr %x.addr, align 8
  %1 = load i64, ptr %bias.addr, align 8
  %add = add nsw i64 %0, %1
  ret i64 %add
}

; Function Attrs: mustprogress noinline nounwind optnone
define dso_local noundef i64 @_Z16use_default_tmpll(i64 noundef %x) #0 align 64 {
entry:
  %x.addr = alloca i64, align 8
  %box = alloca %struct.PolicyBox, align 8
  store i64 %x, ptr %x.addr, align 8
  %v = getelementptr inbounds %struct.PolicyBox, ptr %box, i32 0, i32 0
  %0 = load i64, ptr %x.addr, align 8
  store i64 %0, ptr %v, align 8
  %call = call noundef i64 @_ZN9PolicyBoxI12DefaultMult2E4evalEv(ptr noundef nonnull align 8 dereferenceable(8) %box) #1
  ret i64 %call
}

; Function Attrs: mustprogress noinline nounwind optnone
define linkonce_odr noundef i64 @_ZN9PolicyBoxI12DefaultMult2E4evalEv(ptr noundef nonnull align 8 dereferenceable(8) %this) #0 comdat align 2 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %v = getelementptr inbounds %struct.PolicyBox, ptr %this1, i32 0, i32 0
  %0 = load i64, ptr %v, align 8
  %call = call noundef i64 @_ZN12DefaultMult25scaleEl(i64 noundef %0) #1
  ret i64 %call
}

; Function Attrs: mustprogress noinline nounwind optnone
define dso_local noundef i64 @_Z13use_macro_defl(i64 noundef %x) #0 align 64 {
entry:
  %x.addr = alloca i64, align 8
  store i64 %x, ptr %x.addr, align 8
  %0 = load i64, ptr %x.addr, align 8
  %add = add nsw i64 %0, 4
  ret i64 %add
}

; Function Attrs: mustprogress noinline nounwind optnone
define dso_local noundef i64 @_Z16use_overload_setl(i64 noundef %x) #0 align 64 {
entry:
  %x.addr = alloca i64, align 8
  store i64 %x, ptr %x.addr, align 8
  %call = call noundef i64 @_Z19overloaded_dispatchi(i32 noundef 42) #1
  ret i64 %call
}

; Function Attrs: mustprogress noinline nounwind optnone
define linkonce_odr noundef i64 @_Z19overloaded_dispatchi(i32 noundef %v) #0 comdat {
entry:
  %v.addr = alloca i32, align 4
  store i32 %v, ptr %v.addr, align 4
  %0 = load i32, ptr %v.addr, align 4
  %add = add nsw i32 %0, 500
  %conv = sext i32 %add to i64
  ret i64 %conv
}

; Function Attrs: mustprogress noinline nounwind optnone
define linkonce_odr noundef i64 @_ZN12DefaultMult25scaleEl(i64 noundef %v) #0 comdat align 2 {
entry:
  %v.addr = alloca i64, align 8
  store i64 %v, ptr %v.addr, align 8
  %0 = load i64, ptr %v.addr, align 8
  %mul = mul nsw i64 %0, 2
  ret i64 %mul
}

attributes #0 = { mustprogress noinline nounwind optnone "min-legal-vector-width"="0" "no-builtins" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-features"="+cx8,+mmx,+sse,+sse2,+x87" }
attributes #1 = { nobuiltin "no-builtins" }

!llvm.linker.options = !{}
!llvm.module.flags = !{!0}
!llvm.ident = !{!1}

!0 = !{i32 1, !"wchar_size", i32 4}
!1 = !{!"clang version 18.1.6 (https://github.com/ziglang/zig-bootstrap 98bc6bf4fc4009888d33941daf6b600d20a42a56)"}
