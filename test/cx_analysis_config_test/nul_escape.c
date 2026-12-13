// Negative: a \u0000 escape inside a string is rejected; a NUL byte would
// truncate process arguments when a path field is consumed.
//
// RUN: %gen_config nul_escape %t.cfg %s && \
// RUN: not %clang_cx --analyze --cx-analysis-config %t.cfg/task.json %s 2>&1 | FileCheck %s
// CHECK: NUL

int x;