// Negative: drive-relative path forms ("x/main.c") are not absolute and
// must be rejected with the field path.
//
// RUN: %gen_config drive_relative_path %t.cfg %s && \
// RUN: not %clang_cx --analyze --cx-analysis-config %t.cfg/task.json %s 2>&1 | FileCheck %s
// CHECK: must be an absolute path

int x;