// RUN: mkdir -p %t
// RUN: %python -c "import json,sys; from pathlib import Path; root=Path(sys.argv[1]).resolve(); backing=root/'backing.h'; backing.write_text('#define VALUE 42\n'); (root/'overlay.json').write_text(json.dumps({'version':0,'roots':[{'type':'file','name':(root/'missing.h').as_posix(),'external-contents':backing.as_posix()}]}))" %t
// RUN: %clang -I%t -ivfsoverlay %t/overlay.json -emit-ast %s -o %t/entry.ast
// RUN: clang-extdef-mapping %t/entry.ast -- | FileCheck %s

// CHECK: {{[0-9]+}}:c:@F@entry {{.*}}entry.ast

#include "missing.h"
int entry(void) { return VALUE; }
