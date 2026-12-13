// Negative: an unknown action name is rejected against the closed action
// enumeration.
//
// RUN: %gen_config bad_action %t.cfg %s && \
// RUN: not %clang_cx --analyze --cx-analysis-config %t.cfg/task.json %s 2>&1 | FileCheck %s
// CHECK: unknown action

int x;