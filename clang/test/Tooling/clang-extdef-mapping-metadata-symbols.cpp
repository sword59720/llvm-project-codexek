// RUN: %clang -target x86_64-apple-darwin -std=c++17 -fapple-kext -emit-ast %s -o %t.ast
// RUN: clang-extdef-mapping --codexek-metadata %t.ast -- | FileCheck %s --check-prefix=KEXT
// RUN: %clang -target x86_64-unknown-linux-gnu -std=c++17 -DVARIANTS -emit-ast %s -o %t.ast
// RUN: clang-extdef-mapping --codexek-metadata %t.ast -- | FileCheck %s --check-prefix=VARIANTS
// RUN: %clang -target i386-pc-windows-msvc -std=c++17 -DREGCALL -emit-ast %s -o %t.ast
// RUN: clang-extdef-mapping --codexek-metadata %t.ast -- | FileCheck %s --check-prefixes=REG3,REGCALL
// RUN: %clang -target i386-pc-windows-msvc -std=c++17 -DREGCALL -Xclang -regcall4 -emit-ast %s -o %t.ast
// RUN: clang-extdef-mapping --codexek-metadata %t.ast -- | FileCheck %s --check-prefixes=REG4,REGCALL

// KEXT: "codegen_linkage":"internal","compatibility_reason":"not-external-definition"{{[^}]*}}}{{[^}]*}}"name":"local_inline"
// VARIANTS: "compatibility_reason":"linker-symbol-unavailable"{{[^}]*}}}{{[^}]*}}"name":"clone_dispatch"
// VARIANTS-SAME: "compatibility_reason":"linker-symbol-unavailable"{{[^}]*}}}{{[^}]*}}"name":"regcall_entry"
// VARIANTS-SAME: "name":"regcall_named"{{[^}]*}}"symbol":"named","tls":"none"
// REG3: "regcall_version":3
// REG4: "regcall_version":4
// REGCALL-SAME: "name":"regcall_named"{{[^}]*}}"symbol":"named","tls":"none"

#ifdef VARIANTS
extern "C" __attribute__((target_clones("default", "sse4.2"))) int clone_dispatch(int x) { return x; }
extern "C" __attribute__((regcall)) int regcall_entry(int x) { return x; }
#elif !defined(REGCALL)
inline int local_inline(int x) { return x; }
int use_inline(void) { return local_inline(42); }
#endif

#if defined(VARIANTS) || defined(REGCALL)
extern "C" __attribute__((regcall)) int regcall_named(int x) __asm__("named");
extern "C" __attribute__((regcall)) int regcall_named(int x) { return x; }
#endif
