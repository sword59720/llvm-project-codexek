// Negative: duplicate JSON keys are rejected by the strict reader instead
// of silently taking the last value.
//
// RUN: %gen_config dup_key %t.cfg %s && \
// RUN: not %clang_cx --analyze --cx-analysis-config %t.cfg/task.json %s 2>&1 | FileCheck %s
// CHECK: duplicate JSON key

int x;