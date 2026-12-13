// Negative: an unknown output format is rejected at parse time with the
// field path, not deferred to a generic -cc1 error.
//
// RUN: %gen_config bad_format %t.cfg %s && \
// RUN: not %clang_cx --analyze --cx-analysis-config %t.cfg/task.json %s 2>&1 | FileCheck %s
// CHECK: unknown output format 'nope'

int x;