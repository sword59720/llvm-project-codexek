// RUN: %clang -emit-ast -std=c++17 %s -o %t.ast
// RUN: clang-extdef-mapping --codexek-metadata %t.ast -- | FileCheck %s --check-prefixes=METADATA,AST
// RUN: clang-extdef-mapping --codexek-metadata %s -- -std=c++17 | FileCheck %s --check-prefix=METADATA --implicit-check-not=ast_sha256
// RUN: clang-extdef-mapping %t.ast -- | FileCheck %s --check-prefix=LEGACY
// RUN: not clang-extdef-mapping --codexek-metadata %t.ast %t.ast -- 2>&1 | FileCheck %s --check-prefix=ERROR
// RUN: mkdir -p %t.db
// RUN: %python -c "import json,sys; from pathlib import Path; p=Path(sys.argv[2]); Path(sys.argv[1], 'compile_commands.json').write_text(json.dumps([{'directory':str(p.parent), 'file':str(p), 'arguments':['clang', '-std=c++17', '-DVARIANT=' + str(v), str(p)]} for v in range(2)]))" %t.db %s
// RUN: not clang-extdef-mapping --codexek-metadata -p %t.db %s > %t.stdout 2> %t.stderr
// RUN: count 0 < %t.stdout
// RUN: FileCheck %s --check-prefix=COMMANDS < %t.stderr
// RUN: clang-extdef-mapping -p %t.db %s | FileCheck %s --check-prefix=LEGACY-DB

// METADATA: "abi":{
// AST-SAME: "ast_sha256":"{{([0-9a-f]{64})}}"
// METADATA-SAME: "complete":true
// METADATA-SAME: "definitions":[
// METADATA-SAME: "language_linkage":"c","linkage":"external","name":"entry"
// METADATA-SAME: "signature":"int ()","symbol":"{{[^"]+}}","tls":"none","usr":"c:@F@entry"
// METADATA-SAME: "compatibility_reason":"type-abi-unverified"
// METADATA-SAME: "name":"record"
// METADATA-SAME: "file":"{{[^"]*}}clang-extdef-mapping-metadata.cpp","line":{{[0-9]+}}},"language_linkage":"c","linkage":"external","name":"remapped_source"
// METADATA-SAME: "language_linkage":"c","linkage":"external","name":"bridge","regparm_override":-1,"scope":"api"
// METADATA-SAME: "name":"step","regparm_override":-1,"scope":"api","signature":"int (int)"
// METADATA-SAME: "name":"step","regparm_override":-1,"scope":"api","signature":"double (double)"
// METADATA-SAME: "language":"c++","schema_version":2
// LEGACY: {{[0-9]+}}:c:@F@entry {{.*}}.ast
// LEGACY-NOT: ast_sha256
// ERROR: --codexek-metadata expects exactly one TU
// COMMANDS: --codexek-metadata expects exactly one compile command
// LEGACY-DB-COUNT-2: {{[0-9]+}}:c:@F@entry

namespace api {
extern "C" int bridge(void) { return 0; }
int step(int x) { return x; }
double step(double x) { return x; }
}
extern "C" int entry(void) { return 0; }
struct Record { int field; };
int record(Record r) { return r.field; }
static int hidden() { return 0; }

# 42 "remapped.c" 1
extern "C" int remapped_source(void) { return 0; }
