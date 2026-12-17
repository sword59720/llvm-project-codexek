// RUN: %clang -target x86_64-unknown-linux-gnu -std=c11 -emit-ast %s -o %t.ast
// RUN: clang-extdef-mapping --codexek-metadata %t.ast -- | FileCheck %s --check-prefixes=C11,EVIDENCE
// RUN: %clang -target x86_64-unknown-linux-gnu -std=gnu89 -emit-ast -DALT %s -o %t.ast
// RUN: clang-extdef-mapping --codexek-metadata %t.ast -- | FileCheck %s --check-prefixes=GNU89,ALT
// RUN: clang-extdef-mapping %t.ast -- | FileCheck %s --check-prefix=LEGACY

// C11: "codegen_linkage":"strong-external"{{.*}}"name":"a_extern_inline"
// C11-SAME: "codegen_linkage":"available-externally","compatibility_reason":"not-external-definition"{{[^}]*}}}{{[^}]*}}"name":"b_inline"
// GNU89: "codegen_linkage":"available-externally","compatibility_reason":"not-external-definition"{{[^}]*}}}{{[^}]*}}"name":"a_extern_inline"
// GNU89-SAME: "codegen_linkage":"strong-external"{{[^}]*}}}{{[^}]*}}"name":"b_inline"
// EVIDENCE-SAME: "name":"c_ordinary"{{[^}]*}}"symbol":"symbol_a","tls":"none"
// EVIDENCE-SAME: "name":"d_constant"{{[^}]*}}"tls":"static"
// ALT-SAME: "name":"c_ordinary"{{[^}]*}}"symbol":"symbol_b","tls":"none"
// ALT-SAME: "name":"d_constant"{{[^}]*}}"tls":"none"
// LEGACY-DAG: :c:@F@a_extern_inline
// LEGACY-DAG: :c:@F@b_inline
// LEGACY-DAG: :c:@F@c_ordinary
// LEGACY-DAG: :c:@d_constant

extern inline int a_extern_inline(int x) { return x; }
inline int b_inline(int x) { return x; }
#ifdef ALT
int c_ordinary(void) __asm__("symbol_b");
const int d_constant = 1;
#else
int c_ordinary(void) __asm__("symbol_a");
_Thread_local const int d_constant = 1;
#endif
int c_ordinary(void) { return 0; }
