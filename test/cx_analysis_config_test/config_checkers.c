// Driver path: the frozen checker sequence from the shared config disables
// `core` and enables `security.insecureAPI.gets`, after the language/target
// defaults. The divide-by-zero default checker must stay off, the explicit
// gets checker must stay on.
//
// RUN: %gen_config valid %t.cfg %s && \
// RUN: %clang_cx --analyze --cx-analysis-config %t.cfg/task.json %s 2>&1 | FileCheck %s
// CHECK-NOT: Division by zero
// CHECK: security.insecureAPI.gets

// gets() is removed from modern C standards; declare it explicitly so the
// analyzer still sees the insecure call site.
char *gets(char *s);

int divide_by_zero(void) {
  int z = 0;
  return 1 / z;
}

char buf[16];
void call_gets(void) { gets(buf); }