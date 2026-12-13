// Negative: an unknown checker name must be rejected by the registry
// validation, not silently ignored.
//
// RUN: %gen_config unknown_checker %t.cfg %s && \
// RUN: not %clang_cx --analyze --cx-analysis-config %t.cfg/task.json %s 2>&1 | FileCheck %s
// CHECK: no.such.checker

int x;