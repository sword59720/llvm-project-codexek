// REQUIRES: aarch64-registered-target
// RUN: %clang -target arm64-apple-macosx14.0 -fno-ptrauth-calls -emit-ast %s -o %t.noauth.ast
// RUN: %clang -target arm64-apple-macosx14.0 -fptrauth-calls -emit-ast %s -o %t.auth.ast
// RUN: clang-extdef-mapping --codexek-metadata %t.noauth.ast -- | FileCheck %s --check-prefixes=NOAUTH,SIGNATURE
// RUN: clang-extdef-mapping --codexek-metadata %t.auth.ast -- | FileCheck %s --check-prefixes=AUTH,SIGNATURE

// NOAUTH: "pointer_auth_calls":false
// AUTH: "pointer_auth_calls":true
// SIGNATURE-SAME: "signature":"int (int (*)(int))"

typedef int (*Callback)(int);
int call(Callback f) { return f(1); }
