// RUN: %clang -target i386-unknown-linux-gnu -mregparm=0 -emit-ast %s -o %t.ast
// RUN: clang-extdef-mapping --codexek-metadata %t.ast -- | FileCheck %s --check-prefixes=ZERO,OVERRIDE
// RUN: %clang -target i386-unknown-linux-gnu -mregparm=3 -emit-ast %s -o %t.ast
// RUN: clang-extdef-mapping --codexek-metadata %t.ast -- | FileCheck %s --check-prefixes=THREE,OVERRIDE
// RUN: clang-extdef-mapping --codexek-metadata %s -- -target i386-unknown-linux-gnu -mregparm=3 | FileCheck %s --check-prefixes=THREE,OVERRIDE --implicit-check-not=ast_sha256
// RUN: %clang -target i386-unknown-linux-gnu -mregparm=3 -Xclang -mfloat-abi -Xclang soft -emit-ast %s -o %t.ast
// RUN: clang-extdef-mapping --codexek-metadata %t.ast -- | FileCheck %s --check-prefix=SOFT
// RUN: clang-extdef-mapping --codexek-metadata %s -- -target i386-unknown-linux-gnu -mregparm=3 -Xclang -mfloat-abi -Xclang soft | FileCheck %s --check-prefix=SOFT

// ZERO: "regparm_default":0,"regparm_soft_float":false
// THREE: "regparm_default":3,"regparm_soft_float":false
// SOFT: "regparm_default":3,"regparm_soft_float":true
// OVERRIDE-SAME: "name":"inherit","regparm_override":-1
// OVERRIDE-SAME: "name":"override","regparm_override":1
// OVERRIDE-SAME: "name":"zero","regparm_override":0

int inherit(int a, int b, int c) { return a + b + c; }
__attribute__((regparm(1))) int override(int a, int b, int c) { return a + b + c; }
__attribute__((regparm(0))) int zero(int a, int b, int c) { return a + b + c; }
int float_arg(float a, int b, int c, int d) { return b + c + d; }
