// Negative: a task config without the required `cwd` field is rejected.
//
// RUN: %gen_config missing_cwd %t.cfg %s && \
// RUN: not %clang_cx --analyze --cx-analysis-config %t.cfg/task.json %s 2>&1 | FileCheck %s
// CHECK: missing 'cwd'

int x;