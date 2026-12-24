// RUN: rm -rf %t && mkdir -p %t
// RUN: %python %S/Inputs/source-ctu-tolerant.py "%clang" %t
//
// C1: a donor generated under controlled recovery (allow-with-errors) keeps
// an error bit in its AST control block. Source-mode loads admit it, and
// function-level admission (the admitted-body option plus the structural
// body gate) decides which donor bodies import. Clean donors keep the old
// behavior, the object CTU path keeps the strict reader, and a recovered
// caller (C2) keeps cross-TU inlining for provably valid function bodies
// while unproven bodies stay skipped or degrade conservatively.
