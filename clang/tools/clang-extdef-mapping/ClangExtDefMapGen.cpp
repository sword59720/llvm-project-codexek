//===- ClangExtDefMapGen.cpp ---------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===--------------------------------------------------------------------===//
//
// Clang tool which creates a list of defined functions and the files in which
// they are defined.
//
//===--------------------------------------------------------------------===//

#include "clang/AST/ASTConsumer.h"
#include "clang/AST/ASTContext.h"
#include "clang/AST/Attr.h"
#include "clang/AST/DeclCXX.h"
#include "clang/AST/Mangle.h"
#include "clang/Basic/DiagnosticOptions.h"
#include "clang/Basic/SourceManager.h"
#include "clang/CrossTU/CrossTranslationUnit.h"
#include "clang/CrossTU/SourceCTUMetadata.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/TextDiagnosticPrinter.h"
#include "clang/Serialization/ASTReader.h"
#include "clang/Tooling/CommonOptionsParser.h"
#include "clang/Tooling/Tooling.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Signals.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Support/VirtualFileSystem.h"
#include "llvm/Support/WithColor.h"
#include <map>
#include <optional>
#include <string>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#endif

using namespace llvm;
using namespace clang;
using namespace clang::cross_tu;
using namespace clang::tooling;

static cl::OptionCategory
    ClangExtDefMapGenCategory("clang-extdef-mapping options");

static cl::opt<bool> EmitMetadata(
    "codexek-metadata",
    cl::desc("Emit a structured codeXek definition map for one TU"),
    cl::cat(ClangExtDefMapGenCategory));

class MapExtDefNamesConsumer : public ASTConsumer {
public:
  MapExtDefNamesConsumer(ASTContext &Context, SourceCTUABIOptions RegParm,
                         StringRef AstFilePath = {}, StringRef AstDigest = {},
                         bool LoadSetErrorState = false)
      : Ctx(Context), SM(Context.getSourceManager()),
        CurrentFileName(AstFilePath.str()), AstHash(AstDigest.str()),
        RegParm(RegParm), LoadSetErrorState(LoadSetErrorState) {
    if (EmitMetadata)
      Names.emplace(Ctx);
  }

  ~MapExtDefNamesConsumer() {
    if (!EmitMetadata)
      llvm::outs() << createCrossTUIndexString(Index);
  }

  void HandleTranslationUnit(ASTContext &Context) override {
    handleDecl(Context.getTranslationUnitDecl());
    if (EmitMetadata)
      writeMetadata();
  }

private:
  void handleDecl(const Decl *D);
  void addIfInMain(const DeclaratorDecl *DD, SourceLocation defStart);
  void addMetadata(const DeclaratorDecl &DD, StringRef USR);
  void writeMetadata();

  ASTContext &Ctx;
  SourceManager &SM;
  llvm::StringMap<std::string> Index;
  std::string CurrentFileName;
  std::string AstHash;
  SourceCTUABIOptions RegParm;

  bool LoadSetErrorState = false;
  std::optional<ASTNameGenerator> Names;
  std::map<std::string, llvm::json::Object> Metadata;
};

void MapExtDefNamesConsumer::handleDecl(const Decl *D) {
  if (!D)
    return;

  if (const auto *FD = dyn_cast<FunctionDecl>(D)) {
    if (FD->isThisDeclarationADefinition())
      if (const Stmt *Body = FD->getBody())
        addIfInMain(FD, Body->getBeginLoc());
  } else if (const auto *VD = dyn_cast<VarDecl>(D)) {
    if (cross_tu::shouldImport(VD, Ctx) && VD->hasInit())
      if (const Expr *Init = VD->getInit())
        addIfInMain(VD, Init->getBeginLoc());
  }

  if (const auto *DC = dyn_cast<DeclContext>(D))
    for (const Decl *D : DC->decls())
      handleDecl(D);
}

void MapExtDefNamesConsumer::addIfInMain(const DeclaratorDecl *DD,
                                         SourceLocation defStart) {
  std::optional<std::string> LookupName =
      CrossTranslationUnitContext::getLookupName(DD);
  if (!LookupName)
    return;
  assert(!LookupName->empty() && "Lookup name should be non-empty.");

  if (EmitMetadata) {
    // The serialized TU can provide external definitions from an included
    // file. Keep the actual definition location in the structured entry.
    addMetadata(*DD, *LookupName);
    return;
  }

  if (CurrentFileName.empty()) {
    CurrentFileName = std::string(
        SM.getFileEntryForID(SM.getMainFileID())->tryGetRealPathName());
    if (CurrentFileName.empty())
      CurrentFileName = "invalid_file";
  }

  switch (DD->getLinkageInternal()) {
  case Linkage::External:
  case Linkage::VisibleNone:
  case Linkage::UniqueExternal:
    if (SM.isInMainFile(defStart))
      Index[*LookupName] = CurrentFileName;
    break;
  case Linkage::Invalid:
    llvm_unreachable("Linkage has not been computed!");
  default:
    break;
  }
}

void MapExtDefNamesConsumer::addMetadata(const DeclaratorDecl &DD,
                                        StringRef USR) {
  auto Record = getSourceCTUDeclaration(DD, USR, *Names, /*IsDefinition=*/true);
  if (!Record)
    return;
  auto [It, Inserted] = Metadata.try_emplace(USR.str(), std::move(*Record));
  if (!Inserted)
    It->second["compatibility_reason"] = "duplicate-definition-in-tu";
}

void MapExtDefNamesConsumer::writeMetadata() {
  llvm::json::Array Definitions;
  for (auto &Entry : Metadata)
    Definitions.push_back(std::move(Entry.second));
  llvm::json::Object Map{
      {"schema_version", 2}, {"language", getSourceCTULanguage(Ctx)},
      // C1: the load of a recovered donor AST sets the error state by
      // design (control-block error bit); that does not invalidate the
      // extracted definition map. Mapping-time diagnostics raised after the
      // load still mark the map incomplete.
      {"complete", LoadSetErrorState ||
                       !Ctx.getDiagnostics().hasErrorOccurred()},
      {"abi", getSourceCTUABI(Ctx, RegParm)},
      {"definitions", std::move(Definitions)}};
  if (!AstHash.empty())
    Map["ast_sha256"] = AstHash;
  llvm::outs() << llvm::json::Value(std::move(Map)) << '\n';
}

class MapExtDefNamesAction : public ASTFrontendAction {
protected:
  std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &CI,
                                                 llvm::StringRef) override {
    return std::make_unique<MapExtDefNamesConsumer>(
        CI.getASTContext(),
        getSourceCTUABIOptions(CI.getCodeGenOpts()));
  }
};

static cl::extrahelp CommonHelp(CommonOptionsParser::HelpMessage);

static IntrusiveRefCntPtr<DiagnosticsEngine> Diags;

static IntrusiveRefCntPtr<DiagnosticsEngine>
GetDiagnosticsEngine(DiagnosticOptions &DiagOpts) {
  if (Diags) {
    // Call reset to make sure we don't mix errors
    Diags->Reset(false);
    return Diags;
  }

  TextDiagnosticPrinter *DiagClient =
      new TextDiagnosticPrinter(llvm::errs(), DiagOpts);
  DiagClient->setPrefix("clang-extdef-mapping");

  auto DiagEngine = llvm::makeIntrusiveRefCnt<DiagnosticsEngine>(
      DiagnosticIDs::create(), DiagOpts, DiagClient);
  Diags.swap(DiagEngine);

  // Retain this one time so it's not destroyed by ASTUnit::LoadFromASTFile
  Diags->Retain();
  return Diags;
}

static CompilerInstance *CI = nullptr;

static bool HandleAST(StringRef AstPath) {
  if (!CI)
    CI = new CompilerInstance();

  auto DiagOpts = std::make_shared<DiagnosticOptions>();
  IntrusiveRefCntPtr<DiagnosticsEngine> DiagEngine =
      GetDiagnosticsEngine(*DiagOpts);

  std::unique_ptr<ASTUnit> Unit = ASTUnit::LoadFromASTFile(
      AstPath, CI->getPCHContainerOperations()->getRawReader(),
      ASTUnit::LoadASTOnly, llvm::vfs::getRealFileSystem(), DiagOpts, DiagEngine,
      CI->getFileSystemOpts(), CI->getHeaderSearchOpts(),
      /*LangOpts=*/nullptr, /*OnlyLocalDecls=*/false,
      /*CaptureDiagnostics=*/CaptureDiagsKind::None,
      /*AllowASTWithCompilerErrors=*/EmitMetadata);

  if (!Unit)
    return false;
  // C1: reading a recovered donor AST sets the diagnostics error state as a
  // side effect of the control-block error bit. That load-time state is
  // expected under the metadata mode; only diagnostics raised while mapping
  // remain fatal for this TU.
  const bool LoadSetErrorState = DiagEngine->hasErrorOccurred();

  SerializedSourceCTUEvidence Evidence;
  if (EmitMetadata) {
    auto Loaded = getSerializedSourceCTUEvidence(*Unit, AstPath);
    if (!Loaded) {
      WithColor::error() << "cannot identify serialized AST bytes for "
                         << AstPath << '\n';
      return false;
    }
    Evidence = std::move(*Loaded);
  }

  FileManager FM(CI->getFileSystemOpts());
  SmallString<128> AbsPath(AstPath);
  FM.makeAbsolutePath(AbsPath);

  MapExtDefNamesConsumer Consumer =
      MapExtDefNamesConsumer(Unit->getASTContext(), Evidence.Options, AbsPath,
                             Evidence.Digest, LoadSetErrorState);
  Consumer.HandleTranslationUnit(Unit->getASTContext());

  return !EmitMetadata || !DiagEngine->hasErrorOccurred() || LoadSetErrorState;
}

static int HandleFiles(ArrayRef<std::string> SourceFiles,
                       CompilationDatabase &compilations) {
  std::vector<std::string> SourcesToBeParsed;

  // Loop over all input files, if they are pre-compiled AST
  // process them directly in HandleAST, otherwise put them
  // on a list for ClangTool to handle.
  for (StringRef Src : SourceFiles) {
    if (Src.ends_with(".ast")) {
      if (!HandleAST(Src)) {
        return 1;
      }
    } else {
      SourcesToBeParsed.push_back(Src.str());
    }
  }

  if (!SourcesToBeParsed.empty()) {
    if (EmitMetadata) {
      auto Path = getAbsolutePath(*llvm::vfs::getRealFileSystem(),
                                  SourcesToBeParsed.front());
      if (!Path) {
        llvm::WithColor::error() << llvm::toString(Path.takeError()) << '\n';
        return 1;
      }
      if (compilations.getCompileCommands(*Path).size() != 1) {
        llvm::WithColor::error()
            << "--codexek-metadata expects exactly one compile command for "
            << *Path << '\n';
        return 1;
      }
    }
    ClangTool Tool(compilations, SourcesToBeParsed);
    return Tool.run(newFrontendActionFactory<MapExtDefNamesAction>().get());
  }

  return 0;
}

int main(int argc, const char **argv) {
#ifdef _WIN32
  // The CRT decodes argv via the ANSI code page, so non-ASCII source paths
  // arrive mangled and the tool reports "no such file or directory". Re-join
  // the process command line through the wide API and re-encode as UTF-8 —
  // the encoding every downstream LLVM/clang path helper expects.
  static std::vector<std::string> ArgStorage;
  static std::vector<const char *> ArgPtrs;
  int WideArgc = 0;
  if (LPWSTR *WideArgv = CommandLineToArgvW(GetCommandLineW(), &WideArgc)) {
    bool Lossless = WideArgc == argc;
    for (int I = 0; I < WideArgc && Lossless; ++I) {
      int Bytes = WideCharToMultiByte(CP_UTF8, 0, WideArgv[I], -1, nullptr, 0,
                                      nullptr, nullptr);
      if (!Bytes) {
        Lossless = false;
        break;
      }
      ArgStorage.emplace_back(Bytes - 1, L'\0');
      if (!WideCharToMultiByte(CP_UTF8, 0, WideArgv[I], -1,
                               ArgStorage.back().data(), Bytes, nullptr,
                               nullptr))
        Lossless = false;
    }
    LocalFree(WideArgv);
    if (Lossless) {
      for (const auto &Arg : ArgStorage)
        ArgPtrs.push_back(Arg.c_str());
      argc = WideArgc;
      argv = ArgPtrs.data();
    }
  }
#endif
  // Print a stack trace if we signal out.
  sys::PrintStackTraceOnErrorSignal(argv[0], false);
  PrettyStackTraceProgram X(argc, argv);

  const char *Overview = "\nThis tool collects the USR name and location "
                         "of external definitions in the source files "
                         "(excluding headers).\n"
                         "Input can be either source files that are compiled "
                         "with compile database or .ast files that are "
                         "created from clang's -emit-ast option.\n";
  auto ExpectedParser = CommonOptionsParser::create(
      argc, argv, ClangExtDefMapGenCategory, cl::OneOrMore, Overview);
  if (!ExpectedParser) {
    llvm::WithColor::error() << llvm::toString(ExpectedParser.takeError());
    return 1;
  }
  CommonOptionsParser &OptionsParser = ExpectedParser.get();
  if (EmitMetadata && OptionsParser.getSourcePathList().size() != 1) {
    llvm::WithColor::error() << "--codexek-metadata expects exactly one TU\n";
    return 1;
  }

  llvm::InitializeAllTargetInfos();
  llvm::InitializeAllTargetMCs();
  llvm::InitializeAllAsmParsers();

  return HandleFiles(OptionsParser.getSourcePathList(),
                     OptionsParser.getCompilations());
}
