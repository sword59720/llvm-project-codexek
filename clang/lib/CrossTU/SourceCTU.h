//===--- SourceCTU.h - codeXek source index consumption ---------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#ifndef LLVM_CLANG_LIB_CROSSTU_SOURCECTU_H
#define LLVM_CLANG_LIB_CROSSTU_SOURCECTU_H

#include "clang/AST/Mangle.h"
#include "clang/Basic/SourceLocation.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/StringMap.h"
#include "llvm/Support/JSON.h"
#include <optional>

struct sqlite3;
struct sqlite3_stmt;

namespace clang {
class ASTUnit;
class CompilerInstance;
class DeclaratorDecl;
class FunctionDecl;

namespace cross_tu {

class SourceCTU {
public:
  struct Artifact {
    std::string Source, Variant, Configuration, Path, Digest;
    llvm::json::Object identity() const;
    bool operator==(const Artifact &Other) const;
  };
  struct Candidate {
    Artifact File;
    llvm::json::Object Definition;
  };
  struct Site {
    std::string Source, Variant, CallerUSR;
    llvm::json::Object Location;
    llvm::json::Object identity() const;
  };

  explicit SourceCTU(CompilerInstance &CI);

  // C1 function-level admission: decide whether a foreign body may be
  // imported based on the donor's recovery state and the admitted-body list.
  bool admitBody(const FunctionDecl *FromFD, const Artifact &File);
  ~SourceCTU();

  Site site(const Decl *Caller, SourceLocation Loc) const;
  Site importSite(const Artifact &File, const Decl *Caller) const;
  std::optional<Candidate>
  select(const DeclaratorDecl &D, llvm::StringRef USR, const Site &At,
         llvm::StringRef Kind, const Artifact *Required = nullptr);

  llvm::StringRef verifyAST(const ASTUnit *Unit, const Artifact &File);
  bool verifyDefinition(const DeclaratorDecl &D, llvm::StringRef USR,
                        const Candidate &Choice) const;

  const Artifact *origin(const FunctionDecl *FD) const;
  void remember(const FunctionDecl *FD, const Artifact &File);
  void record(llvm::StringRef Kind, llvm::json::Object Fields);
  void record(llvm::StringRef Kind,
              std::initializer_list<llvm::json::Object::KV> Fields) {
    record(Kind, llvm::json::Object(Fields));
  }

  struct Import {
    const Artifact &File;
    const Decl *Requested;
    llvm::SmallVector<const FunctionDecl *, 4> Bodies;
    llvm::StringRef Failure = "import-failed";
  };
  Import *Importing = nullptr;

private:
  bool openIndex();

  const ASTContext &Context;
  ASTNameGenerator Names;
  llvm::json::Object ABI;
  std::string Language, EntrySource, EntryVariant, Snapshot, Index, Namespace;
  bool ScopeComplete, OpenAttempted = false, Coverage = false;
  unsigned Dropped = 0, Emitted = 0, EventBytes = 0, CandidateRows = 0;
  llvm::StringMap<unsigned> Counts;
  llvm::DenseMap<const FunctionDecl *, Artifact> Origins;
  // C1: donor source path -> admitted (verified usable) function names.
  // Owned copies: the parsed option value dies with the constructor.
  std::map<std::string, std::set<std::string>> AdmittedBodies;
  std::set<std::string> RecoveredDonors;
  // C1: AST paths whose load replayed the control-block error bit - the
  // donor was generated under controlled recovery even when no admitted
  // evidence was supplied for it.
  std::set<std::string> RecoveredPaths;

  struct LoadedEvidence {
    std::string Digest;
    llvm::json::Object ABI;
  };
  llvm::DenseMap<const ASTUnit *, LoadedEvidence> Loaded;
  sqlite3 *DB = nullptr;
  sqlite3_stmt *Query = nullptr;
};

} // namespace cross_tu
} // namespace clang

#endif
