// Standalone -cc1 path: --cx-analysis-config loads the same checker
// selection the driver renders. Same expectations as the driver test.
//
// RUN: %gen_config valid %t.cfg %s && \
// RUN: %cx_cc1 -analyzer-output=text --cx-analysis-config %t.cfg/task.json %s 2>&1 | FileCheck %s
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