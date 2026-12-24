//===--- FunctionBodyAdmission.h - codeXek body usability gate --*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// codeXek C1/C2: shared structural usability check for function bodies that
// participate in function-level admission. The same semantics gate foreign
// bodies at CTU import time (Source mode) and callee bodies at inlining time
// (recovered caller TUs), mirroring the analyzer's recovered-body root gate.
//
// The containsErrors bit is not serialized, so on deserialized donor ASTs the
// check relies on the RecoveryExpr nodes themselves, which are serialized.
// On freshly parsed caller TUs both signals are available.
//
//===----------------------------------------------------------------------===//

#ifndef LLVM_CLANG_CROSSTU_FUNCTIONBODYADMISSION_H
#define LLVM_CLANG_CROSSTU_FUNCTIONBODYADMISSION_H

#include "clang/AST/Decl.h"
#include "clang/AST/Expr.h"
#include "clang/AST/RecursiveASTVisitor.h"

namespace clang {
namespace cross_tu {

/// A body is usable only when it carries no invalid declaration, no error
/// recovery node and no unresolved goto. The declaration itself must be
/// checked by the caller (isInvalidDecl) - the visitor walks the body.
/// Implicit declarations are skipped, mirroring the preparation-time usable
/// determination the admitted-body evidence derives from.
class FunctionBodyAdmissionVisitor
    : public RecursiveASTVisitor<FunctionBodyAdmissionVisitor> {
public:
  bool TraverseDecl(Decl *D) {
    if (!D || D->isImplicit())
      return true;
    return RecursiveASTVisitor::TraverseDecl(D);
  }

  bool VisitDecl(Decl *D) { return !D->isInvalidDecl(); }

  bool VisitExpr(Expr *E) {
    return !E->containsErrors() && !isa<RecoveryExpr>(E);
  }

  bool VisitDeclRefExpr(DeclRefExpr *E) {
    return !E->getDecl()->isInvalidDecl();
  }

  bool VisitGotoStmt(GotoStmt *S) {
    // A missing label is an error diagnostic with no structural trace other
    // than the unresolved statement; deserialized ASTs keep it as-is.
    return S->getLabel() != nullptr && S->getLabel()->getStmt() != nullptr;
  }
};

/// True when the body of \p FD may participate in analysis (be imported as a
/// foreign body or inlined as a callee). A body-less declaration is not
/// usable; callers that handle synthesized bodies must check those first.
inline bool usableFunctionBody(const FunctionDecl *FD) {
  if (!FD || !FD->doesThisDeclarationHaveABody())
    return false;
  return FunctionBodyAdmissionVisitor().TraverseStmt(FD->getBody());
}

} // namespace cross_tu
} // namespace clang

#endif // LLVM_CLANG_CROSSTU_FUNCTIONBODYADMISSION_H
