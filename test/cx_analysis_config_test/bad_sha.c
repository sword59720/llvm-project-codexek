// Negative: the task references a shared config whose bytes do not match
// the recorded sha256. The load fails before any analysis runs.
//
// RUN: %gen_config bad_sha %t.cfg %s && \
// RUN: not %clang_cx --analyze --cx-analysis-config %t.cfg/task.json %s 2>&1 | FileCheck %s
// CHECK: digest mismatch

int x;