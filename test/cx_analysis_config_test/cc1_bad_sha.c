// Negative on the standalone -cc1 path: digest mismatch must fail the
// invocation there too.
//
// RUN: %gen_config bad_sha %t.cfg %s && \
// RUN: not %cx_cc1 --cx-analysis-config %t.cfg/task.json %s 2>&1 | FileCheck %s
// CHECK: digest mismatch

int x;