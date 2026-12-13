// Negative: only the supported schema_version is accepted.
//
// RUN: %gen_config bad_version %t.cfg %s && \
// RUN: not %clang_cx --analyze --cx-analysis-config %t.cfg/task.json %s 2>&1 | FileCheck %s
// CHECK: unsupported version 2

int x;