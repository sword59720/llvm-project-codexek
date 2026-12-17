// RUN: rm -rf %t && mkdir -p %t
// RUN: %python %S/Inputs/source-ctu.py "%clang" %t
//
// The fixture builds real donor ASTs and a source index, then verifies the
// analyzer output and complete v2 observation stream as structured JSON.
