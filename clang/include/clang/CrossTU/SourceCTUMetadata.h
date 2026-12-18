//===--- SourceCTUMetadata.h - codeXek source CTU evidence -------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#ifndef LLVM_CLANG_CROSSTU_SOURCECTUMETADATA_H
#define LLVM_CLANG_CROSSTU_SOURCECTUMETADATA_H

#include "llvm/Support/JSON.h"
#include <optional>

namespace clang {
class ASTContext;
class ASTNameGenerator;
class ASTUnit;
class CodeGenOptions;
class DeclaratorDecl;

namespace cross_tu {

struct SourceCTUABIOptions {
  std::optional<unsigned> Default;
  std::optional<bool> SoftFloat;
  std::optional<unsigned> ARMFloatMode;
};

struct SerializedSourceCTUEvidence {
  std::string Digest;
  SourceCTUABIOptions Options;
};

SourceCTUABIOptions getSourceCTUABIOptions(const CodeGenOptions &Opts);
std::optional<SerializedSourceCTUEvidence>
getSerializedSourceCTUEvidence(const ASTUnit &Unit, llvm::StringRef Path);

llvm::StringRef getSourceCTULanguage(const ASTContext &Ctx);
llvm::json::Object getSourceCTUABI(const ASTContext &Ctx,
                                 SourceCTUABIOptions RegParm);
std::optional<llvm::json::Object>
getSourceCTUDeclaration(const DeclaratorDecl &DD, llvm::StringRef USR,
                        ASTNameGenerator &Names, bool IsDefinition);

} // namespace cross_tu
} // namespace clang

#endif
