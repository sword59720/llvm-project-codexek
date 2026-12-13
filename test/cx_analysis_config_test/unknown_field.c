// Negative: unknown shared-config fields are rejected (closed schema).
//
// RUN: %gen_config unknown_field %t.cfg %s && \
// RUN: not %clang_cx --analyze --cx-analysis-config %t.cfg/task.json %s 2>&1 | FileCheck %s
// CHECK: unknown field 'bogus'

int x;