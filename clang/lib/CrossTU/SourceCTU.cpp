//===--- SourceCTU.cpp - codeXek source index consumption -----------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "SourceCTU.h"
#include "clang/AST/ASTContext.h"
#include "clang/AST/Decl.h"
#include "clang/Basic/SourceManager.h"
#include "clang/CrossTU/CrossTranslationUnit.h"
#include "clang/CrossTU/SourceCTUMetadata.h"
#include "clang/Frontend/ASTUnit.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/StaticAnalyzer/Core/AnalyzerOptions.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Triple.h"
#include <algorithm>
#include <limits>
#include <tuple>

#ifdef CLANG_ENABLE_CTU_SQLITE
#include <sqlite3.h>
#endif

using namespace clang;
using namespace clang::cross_tu;
using namespace llvm;

namespace {

constexpr unsigned MaxEvents = 4096;
constexpr unsigned MaxRowsPerQuery = 128;
constexpr unsigned MaxRowsPerTask = 32768;
constexpr unsigned MaxEventBytes = 8 * 1024 * 1024;

void emit(json::Object Fields) {
  Fields["v"] = 2;
  llvm::errs() << "codexek-ctu-source: " << json::Value(std::move(Fields))
               << '\n';
}

std::string absolutePath(StringRef Path) {
  if (!sys::path::is_absolute(Path) || Path.contains('\0') ||
      !json::isUTF8(Path))
    return {};
  SmallString<256> Normal(Path);
  sys::path::native(Normal);
  sys::path::remove_dots(Normal, /*remove_dot_dot=*/true);
  return Normal.str().str();
}

json::Object location(const SourceManager &SM, SourceLocation Loc) {
  Loc = SM.getExpansionLoc(Loc);
  if (Loc.isInvalid() || SM.getFilename(Loc).empty())
    return {};
  return json::Object{{"file", SM.getFilename(Loc)}, {"line", SM.getSpellingLineNumber(Loc)},
          {"column", SM.getSpellingColumnNumber(Loc)}};
}

std::string usrFor(const Decl *D) {
  return D ? CrossTranslationUnitContext::getLookupName(D).value_or("") : "";
}

#ifdef CLANG_ENABLE_CTU_SQLITE
std::string text(sqlite3_stmt *Stmt, int Col) {
  if (sqlite3_column_type(Stmt, Col) != SQLITE_TEXT)
    return {};
  const auto *P = reinterpret_cast<const char *>(sqlite3_column_text(Stmt, Col));
  int Size = sqlite3_column_bytes(Stmt, Col);
  StringRef Value = P ? StringRef(P, Size) : StringRef();
  if (Value.contains('\0') || !json::isUTF8(Value))
    return {};
  return Value.str();
}

std::optional<json::Object> parseObject(StringRef Text) {
  auto Parsed = json::parse(Text);
  if (!Parsed) {
    consumeError(Parsed.takeError());
    return std::nullopt;
  }
  if (auto *Obj = Parsed->getAsObject())
    return std::move(*Obj);
  return std::nullopt;
}

// Upward hops from the effective caller's directory to the common ancestor,
// the same proximity metric as the replay index.
unsigned distance(StringRef From, StringRef To) {
  if (From.empty())
    return std::numeric_limits<unsigned>::max();
  From = sys::path::parent_path(From);
  To = sys::path::parent_path(To);
  auto A = sys::path::begin(From), B = sys::path::begin(To);
  while (A != sys::path::end(From) && B != sys::path::end(To) && *A == *B) {
    ++A;
    ++B;
  }
  return std::distance(A, sys::path::end(From));
}

bool bindText(sqlite3_stmt *Stmt, int Index, StringRef Value) {
  return sqlite3_bind_text64(Stmt, Index, Value.data(), Value.size(),
                             SQLITE_TRANSIENT, SQLITE_UTF8) == SQLITE_OK;
}

bool match(const json::Object &A, const json::Object &B, StringRef Key) {
  const auto *L = A.get(Key);
  const auto *R = B.get(Key);
  return L && R && *L == *R;
}

bool hasABIEvidence(const json::Object &ABI, StringRef Language) {
  const Triple Target(ABI.getString("triple").value_or(""));
  if (Target.getArch() == Triple::UnknownArch || !ABI.getString("target_abi") ||
      ABI.getString("data_layout").value_or("").empty() ||
      !ABI.getInteger("language_standard") ||
      (Language != "c" && (Language != "c++" || !ABI.getInteger("cxx_abi"))))
    return false;
  for (StringRef Field : {"big_endian", "char_signed", "wchar_signed",
                          "pointer_auth_calls",
                          "pointer_auth_function_type_discrimination"})
    if (!ABI.getBoolean(Field))
      return false;
  for (StringRef Field : {"pointer_width", "long_width", "wchar_width",
                          "long_double_width"})
    if (ABI.getInteger(Field).value_or(0) <= 0)
      return false;
  const auto RegCall = ABI.getInteger("regcall_version");
  if (Target.isX86() && RegCall != 3 && RegCall != 4)
    return false;
  const auto ArmPCS = ABI.getString("arm_float_pcs");
  if ((Target.isARM() || Target.isThumb()) && ArmPCS != "base" && ArmPCS != "vfp")
    return false;
  const auto RegParm = ABI.getInteger("regparm_default");
  if (Target.getArch() != Triple::x86)
    return RegParm == -1;
  return RegParm && *RegParm >= 0 && *RegParm <= 3 &&
         ABI.getBoolean("regparm_soft_float").has_value();
}

bool validDefinition(const json::Object &Def, sqlite3_stmt *Row) {
  const auto Kind = Def.getString("decl_kind");
  const auto Linkage = Def.getString("linkage");
  const auto LanguageLinkage = Def.getString("language_linkage");
  const auto TLS = Def.getString("tls");
  const auto GVA = Def.getString("codegen_linkage");
  const auto *Position = Def.getObject("def_loc");
  const auto Weak = sqlite3_column_int64(Row, 8);
  if ((Kind != "function" && Kind != "variable") ||
      (Linkage != "external" && Linkage != "visible-none" &&
       Linkage != "unique-external") ||
      (LanguageLinkage != "c" && LanguageLinkage != "c++") ||
      (TLS != "none" && TLS != "static" && TLS != "dynamic") ||
      (GVA != "strong-external" && GVA != "strong-odr" &&
       GVA != "discardable-odr" && GVA != "available-externally" &&
       GVA != "internal") ||
      Def.getString("signature").value_or("").empty() ||
      Def.getString("symbol").value_or("").empty() ||
      !Position || Position->getString("file").value_or("").empty() ||
      Position->getInteger("line").value_or(0) <= 0 ||
      Position->getInteger("column").value_or(0) <= 0 ||
      sqlite3_column_type(Row, 8) != SQLITE_INTEGER ||
      (Weak != 0 && Weak != 1))
    return false;
  if (Kind == "variable")
    return true;
  const auto RegParm = Def.getInteger("regparm_override").value_or(-2);
  const auto CC = Def.getInteger("calling_convention").value_or(-1);
  return TLS == "none" && sqlite3_column_type(Row, 9) == SQLITE_INTEGER &&
         sqlite3_column_type(Row, 10) == SQLITE_INTEGER &&
         CC >= CC_C && CC <= CC_RISCVVLSCall_65536 && RegParm >= -1 &&
         RegParm <= 3;
}

StringRef compareDeclarations(const json::Object &Request, const json::Object &Def) {
  for (StringRef Name : {"decl_kind", "linkage", "language_linkage", "weak"})
    if (!match(Request, Def, Name))
      return "linkage-mismatch";
  if (!match(Request, Def, "signature"))
    return "signature-mismatch";
  if (!match(Request, Def, "tls"))
    return "storage-mismatch";
  if (Request.getString("decl_kind") == "function" &&
      (!match(Request, Def, "calling_convention") ||
       !match(Request, Def, "regparm_override")))
    return "calling-convention-mismatch";
  if (!match(Request, Def, "symbol"))
    return "symbol-mismatch";
  return {};
}
#endif

} // namespace

json::Object SourceCTU::Artifact::identity() const {
  return json::Object{{"source", Source}, {"variant", Variant}, {"configuration", Configuration},
          {"ast", Path}, {"ast_sha256", Digest}};
}

bool SourceCTU::Artifact::operator==(const Artifact &Other) const {
  return std::tie(Source, Variant, Configuration, Path, Digest) ==
         std::tie(Other.Source, Other.Variant, Other.Configuration, Other.Path,
                  Other.Digest);
}

json::Object SourceCTU::Site::identity() const {
  return json::Object{{"source", Source}, {"variant", Variant}, {"usr", CallerUSR},
                      {"location", json::Object(Location)}};
}

SourceCTU::SourceCTU(CompilerInstance &CI)
    : Context(CI.getASTContext()), Names(CI.getASTContext()),
      ABI(getSourceCTUABI(Context, getSourceCTUABIOptions(CI.getCodeGenOpts()))),
      Language(getSourceCTULanguage(Context)) {
  const auto &Opts = CI.getAnalyzerOpts();
  Snapshot = Opts.CodexekCTUSnapshot.str();
  ScopeComplete = Opts.CodexekCTUSourceCoverageComplete && !Snapshot.empty();
  EntrySource = absolutePath(Opts.CodexekCTUEntry);
  if (EntrySource.empty() && Opts.CodexekCTUEntry.empty())
    if (auto Main = Context.getSourceManager().getFileEntryRefForID(
            Context.getSourceManager().getMainFileID())) {
      SmallString<256> Name(Main->getName());
      if (!CI.getVirtualFileSystem().makeAbsolute(Name))
        EntrySource = absolutePath(Name);
    }
  EntryVariant = Opts.CodexekCTUEntryVariant.str();
  SmallString<256> Name(Opts.CTUIndexName);
  if (!sys::path::is_absolute(Name)) {
    Name = Opts.CTUDir;
    sys::path::append(Name, Opts.CTUIndexName);
  }
  Index = absolutePath(Name);

  // C1: admitted-body lists for recovered donors. The product passes a JSON
  // object mapping a recovered donor source path to the USRs of the function
  // bodies verified usable at preparation time. Key presence marks the donor
  // as recovered even for an empty list (a recovered donor without verified
  // bodies must withhold all of them); clean donors are absent.
  json::Value AdmittedRoot(json::Object{});
  if (!llvm::StringRef(Opts.CodexekCTUAdmittedBodies).trim().empty()) {
    llvm::Expected<json::Value> RawAdmitted = json::parse(Opts.CodexekCTUAdmittedBodies);
    if (!RawAdmitted) {
      // Malformed evidence option: unusable, and the conservative direction
      // holds anyway - recovered donors (control-block error bit) withhold
      // every body without any list. Checked explicitly so the assertion
      // build never aborts on an unchecked Expected.
      llvm::errs() << "cx: warning: codexek-ctu-source-admitted-bodies is not "
                      "valid JSON; recovered donors withhold all bodies\n";
      llvm::consumeError(RawAdmitted.takeError());
    } else
      AdmittedRoot = std::move(*RawAdmitted);
  }
  if (const auto *AdmittedObject = AdmittedRoot.getAsObject())
    for (const auto &[Donor, Names] : *AdmittedObject)
      if (const auto *Array = Names.getAsArray()) {
        RecoveredDonors.insert(std::string(Donor.str()));
        for (const auto &Name : *Array)
          if (const auto Spelling = Name.getAsString())
            AdmittedBodies[Donor.str()].insert(std::string(*Spelling));
      }
  emit(json::Object{{"kind", "capture-begin"}, {"index", Index}, {"snapshot", Snapshot},
                    {"entry", EntrySource}, {"entry_variant", EntryVariant},
                    {"language", Language}, {"abi", json::Object(ABI)},
                    {"seq", 0}});
}

SourceCTU::~SourceCTU() {
  json::Object CountsJSON;
  for (const auto &[Name, Count] : Counts)
    CountsJSON[Name] = Count;
  emit(json::Object{{"kind", "capture-end"}, {"index", Index}, {"snapshot", Snapshot},
                    {"counts", std::move(CountsJSON)}, {"dropped", Dropped},
                    {"events_complete", Dropped == 0}, {"seq", Emitted + 1}});
#ifdef CLANG_ENABLE_CTU_SQLITE
  sqlite3_finalize(Query);
  if (DB)
    sqlite3_close(DB);
#endif
}

void SourceCTU::record(StringRef Kind, json::Object Fields) {
  if (Dropped || Emitted == MaxEvents) {
    ++Dropped;
    return;
  }
  Fields["kind"] = Kind;
  Fields["v"] = 2;
  Fields["seq"] = Emitted + 1;
  std::string Line;
  llvm::raw_string_ostream(Line) << json::Value(std::move(Fields));
  if (Line.size() > MaxEventBytes - EventBytes) {
    ++Dropped;
    return;
  }
  EventBytes += Line.size();
  ++Emitted;
  ++Counts[Kind];
  llvm::errs() << "codexek-ctu-source: " << Line << '\n';
}

SourceCTU::Site SourceCTU::site(const Decl *Caller, SourceLocation Loc) const {
  if (const auto *FD = dyn_cast_or_null<FunctionDecl>(Caller))
    if (const auto *File = origin(FD))
      return {File->Source, File->Variant, usrFor(Caller),
              location(Context.getSourceManager(), Loc)};
  return {EntrySource, EntryVariant, usrFor(Caller),
          location(Context.getSourceManager(), Loc)};
}

SourceCTU::Site SourceCTU::importSite(const Artifact &File,
                                     const Decl *Caller) const {
  return {File.Source, File.Variant, usrFor(Caller), {}};
}

const SourceCTU::Artifact *SourceCTU::origin(const FunctionDecl *FD) const {
  const FunctionDecl *Definition = nullptr;
  if (!FD->hasBody(Definition))
    return nullptr;
  auto It = Origins.find(Definition);
  return It == Origins.end() ? nullptr : &It->second;
}

void SourceCTU::remember(const FunctionDecl *FD, const Artifact &File) {
  if (FD->doesThisDeclarationHaveABody())
    Origins.try_emplace(FD, File);
}

bool SourceCTU::openIndex() {
  if (OpenAttempted)
    return Query != nullptr;
  OpenAttempted = true;
#ifdef CLANG_ENABLE_CTU_SQLITE
  if (Index.empty() || !StringRef(Index).ends_with(".db") ||
      sqlite3_open_v2(Index.c_str(), &DB, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX,
                      nullptr) != SQLITE_OK ||
      sqlite3_exec(DB, "PRAGMA query_only=ON; PRAGMA mmap_size=0; "
                       "PRAGMA cache_size=-8192; PRAGMA trusted_schema=OFF;",
                   nullptr, nullptr, nullptr) != SQLITE_OK)
    return false;
  sqlite3_limit(DB, SQLITE_LIMIT_LENGTH, 128 * 1024);
  sqlite3_stmt *Raw = nullptr;
  using Statement = std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>;
  const char *Meta = "SELECT version, namespace, purpose, user_version "
                     "FROM metadata, pragma_user_version";
  if (sqlite3_prepare_v2(DB, Meta, -1, &Raw, nullptr) != SQLITE_OK)
    return false;
  Statement Header(Raw, sqlite3_finalize);
  if (sqlite3_step(Raw) != SQLITE_ROW || sqlite3_column_type(Raw, 0) != SQLITE_INTEGER ||
      sqlite3_column_int64(Raw, 0) != 3 || text(Raw, 2) != "source" ||
      sqlite3_column_int64(Raw, 3) != 3)
    return false;
  Namespace = text(Raw, 1);
  if (Namespace.empty() || sqlite3_step(Raw) != SQLITE_DONE)
    return false;
  const char *Gaps = "SELECT EXISTS(SELECT 1 FROM members WHERE namespace=?1), "
                     "EXISTS(SELECT 1 FROM members WHERE namespace=?1 AND "
                     "(mapping_complete IS NOT 1 OR mapping_bound IS NOT 1 "
                     "OR reason<>''))";
  Raw = nullptr;
  if (sqlite3_prepare_v2(DB, Gaps, -1, &Raw, nullptr) != SQLITE_OK)
    return false;
  Statement Members(Raw, sqlite3_finalize);
  if (!bindText(Raw, 1, Namespace))
    return false;
  if (sqlite3_step(Raw) != SQLITE_ROW)
    return false;
  Coverage = ScopeComplete && sqlite3_column_int(Raw, 0) &&
             !sqlite3_column_int(Raw, 1);
  const char *Candidates = R"sql(
    SELECT d.source, d.variant, d.config_source, d.ast, m.ast_sha256,
           d.decl_kind, d.linkage, d.language_linkage, d.weak, d.calling_convention,
           d.regparm_override, d.codegen_linkage, d.symbol, d.tls, d.signature,
           d.def_loc, d.language, d.abi,
           CASE WHEN m.mapping_complete=1 AND m.mapping_bound=1 AND m.reason=''
                     AND m.ast=d.ast AND m.config_source=d.config_source
                THEN '' ELSE 'artifact-unbound' END AS reason
    FROM definitions d LEFT JOIN members m
      ON d.namespace=m.namespace AND d.source=m.source AND d.variant=m.variant
    WHERE d.namespace=?1 AND d.usr=?2
    UNION ALL
    SELECT d.source, d.variant, d.config_source, '', '',
           d.decl_kind, d.linkage, d.language_linkage, d.weak, d.calling_convention,
           d.regparm_override, d.codegen_linkage, d.symbol, d.tls, d.signature,
           d.def_loc, d.language, d.abi, d.reason
    FROM unavailable_definitions d
    WHERE d.namespace=?1 AND d.usr=?2
  )sql";
  // Both arms stream the namespace/USR range of their primary index. Sorting
  // in SQLite would read the entire range before yielding the first row.
  if (sqlite3_prepare_v2(DB, Candidates, -1, &Query, nullptr) != SQLITE_OK)
    return false;
  record("index-open", {{"namespace", Namespace}, {"coverage_complete", Coverage}});
  return true;
#else
  return false;
#endif
}

std::optional<SourceCTU::Candidate>
SourceCTU::select(const DeclaratorDecl &D, StringRef USR, const Site &At,
                  StringRef Kind, const Artifact *Required) {
  json::Object Event{{"usr", USR}, {"caller", At.identity()},
                     {"coverage_complete", false}};
  if (Required)
    Event["required"] = Required->identity();
  json::Array Candidates;
  std::optional<Candidate> Winner;
  std::optional<ASTNameGenerator> ForeignNames;
  if (&D.getASTContext() != &Context)
    ForeignNames.emplace(D.getASTContext());
  const auto Request = getSourceCTUDeclaration(
      D, USR, ForeignNames ? *ForeignNames : Names, /*IsDefinition=*/false);
  if (Request)
    Event["declaration"] = json::Object(*Request);

  StringRef Result = "no-available-candidate";
  if (!openIndex())
    Result = "index-error";
  else if (USR.empty() || !Request || Request->get("compatibility_reason") ||
           At.Source.empty() || Language == "unsupported")
    Result = "caller-evidence-unavailable";
#ifdef CLANG_ENABLE_CTU_SQLITE
  else {
    sqlite3_reset(Query);
    auto Status = bindText(Query, 1, Namespace) && bindText(Query, 2, USR)
                      ? sqlite3_step(Query)
                      : SQLITE_ERROR;
    unsigned Rows = 0;
    unsigned Best = 0;
    bool CoverageGap = false;
    for (; Status == SQLITE_ROW; Status = sqlite3_step(Query)) {
      if (Rows == MaxRowsPerQuery || CandidateRows == MaxRowsPerTask)
        break;
      ++Rows;
      ++CandidateRows;
      Artifact File{absolutePath(text(Query, 0)), text(Query, 1), text(Query, 2),
                    absolutePath(text(Query, 3)), text(Query, 4)};
      auto Position = parseObject(text(Query, 15));
      const auto CandidateABI = parseObject(text(Query, 17));
      const auto CandidateLanguage = text(Query, 16);
      auto Reason = text(Query, 18);
      const auto GVA = text(Query, 11);
      json::Object Definition{
          {"decl_kind", text(Query, 5)}, {"linkage", text(Query, 6)},
          {"language_linkage", text(Query, 7)},
          {"weak", sqlite3_column_int(Query, 8) != 0},
          {"calling_convention", sqlite3_column_int64(Query, 9)},
          {"regparm_override", sqlite3_column_int64(Query, 10)},
          {"codegen_linkage", GVA}, {"symbol", text(Query, 12)},
          {"tls", text(Query, 13)}, {"signature", text(Query, 14)},
          {"def_loc", Position ? json::Value(json::Object(*Position)) : json::Value(nullptr)}};
      if (Reason.empty()) {
        if (File.Source.empty() || File.Variant.empty() || File.Configuration.empty() ||
            !StringRef(File.Path).ends_with(".ast") || File.Digest.size() != 64 ||
            !llvm::all_of(File.Digest, [](char C) { return llvm::isHexDigit(C); }) ||
            !validDefinition(Definition, Query)) {
          Reason = "invalid-index-row";
          CoverageGap = true;
        } else if (File.Source == EntrySource ||
                   (File.Source == At.Source && !At.Variant.empty() &&
                    File.Variant != At.Variant))
          Reason = "caller-variant-conflict";
        else if (!CandidateABI || !hasABIEvidence(*CandidateABI, CandidateLanguage)) {
          Reason = "abi-evidence-unavailable";
          CoverageGap = true;
        } else if (CandidateLanguage != Language)
          Reason = "language-mismatch";
        else if (!(*CandidateABI == ABI))
          Reason = "abi-mismatch";
        else if (GVA != "strong-external" && GVA != "strong-odr" &&
                 GVA != "discardable-odr")
          Reason = "not-external-definition";
        else
          Reason = compareDeclarations(*Request, Definition).str();
      } else {
        CoverageGap = true;
      }
      unsigned Distance = distance(At.Source, File.Source);
      auto Observation = File.identity();
      Observation["reason"] = Reason;
      Observation["distance"] = Distance;
      Observation["definition"] = json::Object(Definition);
      Observation["language"] = CandidateLanguage;
      if (CandidateABI)
        Observation["abi"] = json::Object(*CandidateABI);
      Candidates.push_back(std::move(Observation));
      if (Reason.empty() &&
          (!Winner || std::tie(Distance, File.Source, File.Variant) <
                          std::tie(Best, Winner->File.Source, Winner->File.Variant))) {
        Best = Distance;
        Winner = Candidate{std::move(File), std::move(Definition)};
      }
    }
    if (Status != SQLITE_DONE) {
      Winner.reset();
      Result = Status == SQLITE_ROW ? "candidate-limit" : "index-error";
    } else {
      Event["coverage_complete"] = Coverage && !CoverageGap;
      if (Winner)
        Result = !Required || Winner->File == *Required ? "selected" : "body-conflict";
      else if (!Rows)
        Result = "no-candidate";
    }
    sqlite3_reset(Query);
  }
#endif
  const auto key = [](const json::Value &Value) {
    const auto &Row = *Value.getAsObject();
    return std::tuple(Row.getString("source").value_or(""),
                      Row.getString("variant").value_or(""),
                      Row.getString("ast").value_or(""),
                      Row.getString("reason").value_or(""));
  };
  llvm::sort(Candidates, [&](const auto &L, const auto &R) {
    return key(L) < key(R);
  });
  Event["result"] = Result;
  Event["candidates"] = std::move(Candidates);
  if (Winner)
    Event["chosen"] = Winner->File.identity();
  if (Result == "selected")
    Event["binding"] = "inferred";
  record(Kind, std::move(Event));
  if (Result != "selected")
    return std::nullopt;
  return Winner;
}

// C1: function-level admission for recovered donors. A donor is recovered
// when the admitted-body evidence option names it, or when its loaded AST
// replayed the control-block error bit. A recovered donor admits exactly
// the bodies verified usable at preparation time; without any evidence
// every body stays withheld while the declaration still imports. Clean
// (error-free) donors admit everything.
// Matching is by USR: qualified names collide across overloads, so a name
// list would admit bodies whose verification was withheld.
bool SourceCTU::admitBody(const FunctionDecl *FromFD, const Artifact &File) {
  if (!RecoveredDonors.count(File.Source) && !RecoveredPaths.count(File.Path))
    return true;
  const auto Admitted = AdmittedBodies.find(File.Source);
  if (Admitted == AdmittedBodies.end())
    return false;
  const auto Usr = usrFor(FromFD);
  return !Usr.empty() && Admitted->second.count(Usr) > 0;
}

StringRef SourceCTU::verifyAST(const ASTUnit *Unit, const Artifact &File) {
  if (!Unit)
    return "load-failed";
  auto [It, Inserted] = Loaded.try_emplace(Unit);
  // Cache the evidence of the initial load, before any import can diagnose
  // this unit. C1: source donor ASTs generated under controlled recovery
  // carry the control-block error bit, so a load-time error status is
  // expected and no longer disqualifies the unit - per-function admission
  // (the body veto) owns the safety decision. The evidence derives from the
  // serialized bytes and is unaffected by later import diagnostics.
  if (Inserted) {
    // The replayed error bit marks the donor as recovered even when the
    // evidence option does not mention it: without verified-body claims
    // every body stays withheld (the declaration still imports).
    if (Unit->getDiagnostics().hasErrorOccurred())
      RecoveredPaths.insert(File.Path);
    if (auto Evidence = getSerializedSourceCTUEvidence(*Unit, File.Path))
      It->second = {std::move(Evidence->Digest),
                    getSourceCTUABI(Unit->getASTContext(), Evidence->Options)};
  }
  if (It->second.Digest.empty())
    return "load-failed";
  if (It->second.Digest != File.Digest)
    return "ast-digest-mismatch";
  if (!(It->second.ABI == ABI) ||
      getSourceCTULanguage(Unit->getASTContext()) != Language)
    return "ast-abi-mismatch";
  return "ok";
}

bool SourceCTU::verifyDefinition(const DeclaratorDecl &D, StringRef USR,
                                 const Candidate &Choice) const {
  auto &Ctx = D.getASTContext();
  ASTNameGenerator FromNames(Ctx);
  auto Actual = getSourceCTUDeclaration(D, USR, FromNames, /*IsDefinition=*/true);
#ifdef CLANG_ENABLE_CTU_SQLITE
  return Actual && !Actual->get("compatibility_reason") &&
         compareDeclarations(*Actual, Choice.Definition).empty() &&
         match(*Actual, Choice.Definition, "codegen_linkage") &&
         match(*Actual, Choice.Definition, "def_loc");
#else
  return false;
#endif
}
