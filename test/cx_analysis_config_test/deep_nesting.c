// Negative: a deeply nested document must be rejected as a configuration
// error with a bounded parser, never crash the engine (no SIGSEGV).
//
// RUN: %gen_config deep_nesting %t.cfg %s && \
// RUN: not %clang_cx --analyze --cx-analysis-config %t.cfg/task.json %s 2>&1 | FileCheck %s
// CHECK: nesting too deep

int x;