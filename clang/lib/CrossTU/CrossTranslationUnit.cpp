//===--- CrossTranslationUnit.cpp - -----------------------------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
//  This file implements the CrossTranslationUnit interface.
//
//===----------------------------------------------------------------------===//
#include "clang/CrossTU/CrossTranslationUnit.h"
#include "SourceCTU.h"
#include "clang/AST/ASTImporter.h"
#include "clang/AST/Decl.h"
#include "clang/AST/ParentMapContext.h"
#include "clang/Basic/DiagnosticDriver.h"
#include "clang/Basic/TargetInfo.h"
#include "clang/CrossTU/CrossTUDiagnostic.h"
#include "clang/CrossTU/FunctionBodyAdmission.h"
#include "clang/Driver/CreateASTUnitFromArgs.h"
#include "clang/Frontend/ASTUnit.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/TextDiagnosticPrinter.h"
#include "clang/StaticAnalyzer/Core/AnalyzerOptions.h"
#include "clang/UnifiedSymbolResolution/USRGeneration.h"
#include "llvm/ADT/Statistic.h"
#include "llvm/Option/ArgList.h"
#include "llvm/Support/ErrorHandling.h"
#include "llvm/Support/IOSandbox.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/ManagedStatic.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/SaveAndRestore.h"
#include "llvm/Support/YAMLParser.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Triple.h"
#include <algorithm>
#include <fstream>
#include <optional>
#include <sstream>
#include <tuple>
#ifdef CLANG_ENABLE_CTU_SQLITE
#include <sqlite3.h>
#endif

namespace clang {
namespace cross_tu {

// codeXek dependency-capture protocol v1 (N03): every cross-TU observable is
// a single-line JSON object on stderr after the "codexek-ctu: " prefix.
// JSON escaping makes values with spaces and non-ASCII unambiguous — the
// legacy token format only worked while every value was whitespace-free.
// The lifecycle markers give the product a completeness proof it cannot
// fabricate itself: "capture-begin" when the index opens, "capture-end"
// only from real consumer teardown (a killed or crashed engine never
// reaches it), carrying the exact count of every EMITTED event kind so the
// receiver can detect loss even on a zero-exit run.
static void emitCTUEvent(std::initializer_list<llvm::json::Object::KV> Fields) {
  // Object's initializer-list constructor is explicit, so call sites pass
  // the field list and this helper does the direct-initialization.
  llvm::errs() << "codexek-ctu: "
               << llvm::json::Value(llvm::json::Object(Fields)) << "\n";
}

// One connection per analysis process, pinned to an immutable snapshot file.
// Prepared point queries use bounded SQLite pages, without a global symbol map.
struct SQLiteCTUIndex {
#ifdef CLANG_ENABLE_CTU_SQLITE
  sqlite3 *DB = nullptr;
  sqlite3_stmt *Query = nullptr;
  std::string Path;
  // S-L2 (design §438): per-caller link-group closure — absolute source
  // paths linked into the same binary as the analyzed TU, one per line.
  // Empty set = no closure (level-2 directory proximity, current behavior).
  llvm::StringSet<> LinkClosure;
  bool LinkClosureLoaded = false;
  // Called right after the index opens: one engine invocation analyzes one
  // task (one caller), so the closure is per-process and read once.
  // S-L2a v2: closure is a JSON file in the task work directory (readable
  // by the analysis process alongside input.i). Schema:
  // {"schema":2,"groups":[{"binary":"...","sources":["..."]},...]}
  // Each group preserves its binary identity — the engine resolves
  // per-group and compares, enabling C-class conflict detection (LR02).
  // v1 pipe-separated inline paths accepted for backward compatibility.
  struct ClosureGroup {
    std::string Binary;
    llvm::StringSet<> Sources;
  };
  llvm::SmallVector<ClosureGroup, 4> LinkClosureGroups;
  bool LinkClosureIsJson = false;
  static std::optional<std::string> base64Decode(StringRef In) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string Out;
    int vals[4], nv = 0;
    for (char c : In) {
      if (c == '=' || c == '\n' || c == '\r') continue;
      const char *pos = strchr(tbl, c);
      if (!pos) return std::nullopt;
      vals[nv++] = int(pos - tbl);
      if (nv == 4) {
        Out += char((vals[0] << 2) | (vals[1] >> 4));
        Out += char(((vals[1] & 0xF) << 4) | (vals[2] >> 2));
        Out += char(((vals[2] & 0x3) << 6) | vals[3]);
        nv = 0;
      }
    }
    /* handle trailing partial group (no '=' padding) */
    if (nv == 2)
      Out += char((vals[0] << 2) | (vals[1] >> 4));
    else if (nv == 3) {
      Out += char((vals[0] << 2) | (vals[1] >> 4));
      Out += char(((vals[1] & 0xF) << 4) | (vals[2] >> 2));
    }
    return Out;
  }
  void loadLinkClosure(StringRef Value, llvm::vfs::FileSystem &FS) {
    LinkClosureLoaded = true;
    if (Value.empty()) return;
    // v2 base64: decode, then parse as JSON
    if (Value.starts_with("b64:")) {
      auto Decoded = base64Decode(Value.drop_front(4));
      if (Decoded) { loadClosureJson(*Decoded); return; }
      ++LinkClosureErrors;
      emitCTUEvent({{"v", 1},
                    {"kind", "link-closure-error"},
                    {"error", "base64 decode failed"}});
      return;
    }
    if (Value.starts_with("{\"schema\"")) {
      // v2: inline JSON string (the product passes the file CONTENT here
      // to avoid sandbox issues; the file is for audit only)
      loadClosureJson(Value);
      return;
    }
    if (Value.starts_with("/") || llvm::sys::path::is_absolute(Value)) {
      // V2-09: file path — read through the analysis VFS. MemoryBuffer::
      // getFile goes through llvm::sys::fs and hits the IO sandbox the
      // analysis process runs under; VFS reads are the sanctioned channel
      // (the same one AST dumps use).
      auto Buf = FS.getBufferForFile(Value);
      if (Buf) { loadClosureJson((*Buf)->getBuffer()); return; }
      ++LinkClosureErrors;
      emitCTUEvent({{"v", 1},
                    {"kind", "link-closure-error"},
                    {"file", Value.str()},
                    {"error", Buf.getError().message()}});
      return;
    }
    // v1 fallback: pipe-separated paths (flat closure, no group identity).
    // Modeled as ONE synthetic group so per-group resolution has a single
    // code path regardless of the payload version.
    llvm::SmallVector<llvm::StringRef, 16> Items;
    Value.split(Items, '|');
    for (auto &P : Items) {
      auto T = P.trim();
      if (!T.empty()) LinkClosure.insert(T);
    }
    if (!LinkClosure.empty()) {
      ClosureGroup Synthetic;
      Synthetic.Sources = LinkClosure;
      LinkClosureGroups.push_back(std::move(Synthetic));
    }
  }
  void loadClosureJson(StringRef Json) {
    auto Parsed = llvm::json::parse(Json);
    if (!Parsed) {
      // V2-07: consume the Expected or an assertions build aborts on
      // teardown with "Unchecked Expected<T>".
      std::string Msg = llvm::toString(Parsed.takeError());
      ++LinkClosureErrors;
      emitCTUEvent({{"v", 1},
                    {"kind", "link-closure-error"},
                    {"error", "invalid JSON: " + Msg}});
      return;
    }
    auto *Root = Parsed->getAsObject();
    if (!Root) {
      ++LinkClosureErrors;
      emitCTUEvent({{"v", 1},
                    {"kind", "link-closure-error"},
                    {"error", "closure root is not a JSON object"}});
      return;
    }
    auto *Groups = Root->getArray("groups");
    if (!Groups) {
      ++LinkClosureErrors;
      emitCTUEvent({{"v", 1},
                    {"kind", "link-closure-error"},
                    {"error", "closure JSON has no groups array"}});
      return;
    }
    LinkClosureIsJson = true;
    for (const auto &G : *Groups) {
      auto *Go = G.getAsObject();
      if (!Go) continue;
      ClosureGroup cg;
      if (auto Bin = Go->getString("binary")) cg.Binary = Bin->str();
      if (auto *Srcs = Go->getArray("sources"))
        for (const auto &S : *Srcs)
          if (auto Str = S.getAsString()) {
            cg.Sources.insert(Str->str());
            LinkClosure.insert(Str->str()); // flat set for quick membership
          }
      LinkClosureGroups.push_back(std::move(cg));
    }
  }
  ~SQLiteCTUIndex() {
    sqlite3_finalize(Query);
    if (DB) sqlite3_close(DB);
  }
  llvm::Error open(StringRef File) {
    Path = File.str();
    if (sqlite3_open_v2(Path.c_str(), &DB, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX,
                        nullptr) != SQLITE_OK)
      return llvm::make_error<IndexError>(index_error_code::invalid_index_format, Path);
    // No mmap or per-symbol cache. SQLite's page cache is limited to 8 MiB.
    if (sqlite3_exec(DB, "PRAGMA query_only=ON; PRAGMA mmap_size=0; "
                        "PRAGMA cache_size=-8192; PRAGMA trusted_schema=OFF;",
                     nullptr, nullptr, nullptr) != SQLITE_OK)
      return llvm::make_error<IndexError>(index_error_code::invalid_index_format, Path);
    sqlite3_stmt *Meta = nullptr;
    if (sqlite3_prepare_v2(DB, "SELECT version, namespace FROM metadata", -1,
                           &Meta, nullptr) != SQLITE_OK)
      return llvm::make_error<IndexError>(index_error_code::invalid_index_format, Path);
    // Index schema v2 adds the candidate source path used for
    // caller-proximity duplicate resolution.
    bool Valid = sqlite3_step(Meta) == SQLITE_ROW && sqlite3_column_int(Meta, 0) == 2 &&
                 sqlite3_column_type(Meta, 1) == SQLITE_TEXT;
    std::string Namespace;
    if (Valid) Namespace = reinterpret_cast<const char *>(sqlite3_column_text(Meta, 1));
    Valid = Valid && sqlite3_step(Meta) == SQLITE_DONE;
    sqlite3_finalize(Meta);
    if (!Valid || sqlite3_prepare_v2(DB,
        "SELECT ast, source FROM definitions WHERE namespace=?1 AND usr=?2 ORDER BY source",
        -1, &Query, nullptr) != SQLITE_OK)
      return llvm::make_error<IndexError>(index_error_code::invalid_index_format, Path);
    sqlite3_bind_text(Query, 1, Namespace.c_str(), -1, SQLITE_TRANSIENT);
    // N03 lifecycle: the index is now the task's dependency oracle; its
    // identity (path + namespace) anchors the events that follow.
    emitCTUEvent({{"v", 1},
                  {"kind", "capture-begin"},
                  {"index", Path},
                  {"namespace", std::move(Namespace)}});
    return llvm::Error::success();
  }
  // Duplicate definitions resolve by caller proximity: upward directory
  // hops from the calling TU's directory to the lowest common ancestor with
  // each candidate's directory. The SQL ORDER BY source makes equal-distance
  // ties resolve deterministically to the smallest source path. Uncomparable
  // paths (empty / mapped) share the worst distance and also fall back to
  // the lexical order.
  static unsigned dirDistance(StringRef CallerDir, StringRef CandidateDir) {
    if (CallerDir.empty() || CandidateDir.empty())
      return std::numeric_limits<unsigned>::max() / 2;
    SmallVector<StringRef, 32> A, B;
    for (auto I = llvm::sys::path::begin(CallerDir),
              E = llvm::sys::path::end(CallerDir);
         I != E; ++I)
      A.push_back(*I);
    for (auto I = llvm::sys::path::begin(CandidateDir),
              E = llvm::sys::path::end(CandidateDir);
         I != E; ++I)
      B.push_back(*I);
    size_t LCA = 0, Max = std::min(A.size(), B.size());
    while (LCA < Max && A[LCA] == B[LCA]) ++LCA;
    return unsigned(A.size() - LCA);
  }
  // codeXek DU01: a definition that rode along with another import never
  // Shared per-caller selection over a USR's candidate rows: best (smallest)
  // directory distance from the caller's directory; ties and uncomparable
  // distances resolve lexically because the query orders by the source path.
  // Returns the candidate count and, when count >= 1, the chosen source
  // path, the winning distance and the chosen AST file. CR02: a FAILED
  // query (storage error, bind error, non-text row) returns nullopt and is
  // reported as a "query-error" event — callers must never read it as "no
  // definition"; only SQLITE_DONE with zero rows is a genuine miss.
  // S-L2b (LR06): counters for link-resolution family events
  unsigned long LinkResolutions = 0, LinkDefects = 0, LinkConflicts = 0,
                LinkClosureErrors = 0;

  // S-L2b (V2-01/V2-02): link resolution returns an explicit decision,
  // not just a chosen path. NoInfo — no usable closure, level-2 directory
  // proximity (previous behavior); Resolved — every binary containing the
  // caller links the SAME definition (rule A); Ambiguous — some binary's
  // closure holds >= 2 strong definitions of this USR (rule B: a
  // build-consistency defect, NO pick, the caller degrades to "definition
  // unavailable"); Conflict — the binaries disagree on the winner (rule C:
  // recorded, then conservative directory-proximity fallback).
  enum class LinkDecision { NoInfo, Resolved, Ambiguous, Conflict };
  static const char *decisionName(LinkDecision D) {
    switch (D) {
    case LinkDecision::Resolved: return "resolved";
    case LinkDecision::Ambiguous: return "ambiguous";
    case LinkDecision::Conflict: return "conflict";
    }
    return "no-info";
  }

  std::optional<size_t> selectChosen(StringRef USR, StringRef CallerSource,
                      std::string &Chosen, unsigned &Best,
                      std::string &ChosenAST,
                      LinkDecision &Decision) {
    sqlite3_reset(Query);
    if (sqlite3_bind_text(Query, 2, USR.data(), USR.size(), SQLITE_TRANSIENT) != SQLITE_OK)
      return noteQueryError(USR, -1);
    StringRef CallerDir = llvm::sys::path::parent_path(CallerSource);
    // sqlite3_column_text buffers live only until the next step: copy.
    Chosen.clear();
    ChosenAST.clear();
    Best = 0;
    Decision = LinkDecision::NoInfo;
    size_t Rows = 0;
    if (LinkClosureLoaded && !LinkClosureGroups.empty()) {
      // V2-02: decide PER GROUP, then compare the groups' conclusions
      // (plan §438 rules A/B/C). Rows are collected once — re-stepping
      // the finished statement for the proximity fallback would be
      // SQLITE_MISUSE without a reset+rebind.
      struct Cand {
        std::string Source, AST;
      };
      std::vector<Cand> All;
      std::vector<std::vector<size_t>> PerGroup(LinkClosureGroups.size());
      size_t ClosureRows = 0;
      while (true) {
        int RC = sqlite3_step(Query);
        if (RC == SQLITE_DONE) break;
        if (RC != SQLITE_ROW || sqlite3_column_type(Query, 1) != SQLITE_TEXT)
          return noteQueryError(USR, RC);
        Cand C;
        C.Source = reinterpret_cast<const char *>(sqlite3_column_text(Query, 1));
        C.AST = sqlite3_column_type(Query, 0) == SQLITE_TEXT
                    ? reinterpret_cast<const char *>(sqlite3_column_text(Query, 0))
                    : std::string();
        size_t Idx = All.size();
        All.push_back(std::move(C));
        ++Rows;
        for (size_t G = 0; G < LinkClosureGroups.size(); ++G)
          if (LinkClosureGroups[G].Sources.contains(All[Idx].Source)) {
            PerGroup[G].push_back(Idx);
            ++ClosureRows;
          }
      }
      // Rule B first: any binary whose closure contains two or more
      // strong definitions of this USR is a build-consistency defect —
      // report the full per-group candidate sets and forbid a pick (LR03).
      bool Ambiguous = false;
      for (const auto &G : PerGroup)
        if (G.size() >= 2) {
          Ambiguous = true;
          break;
        }
      if (Ambiguous) {
        ++LinkDefects;
        llvm::json::Array JGroups;
        for (size_t G = 0; G < PerGroup.size(); ++G) {
          if (PerGroup[G].size() < 2) continue;
          llvm::json::Array JC;
          for (size_t I : PerGroup[G])
            JC.push_back(llvm::json::Value(All[I].Source));
          llvm::json::Object JG;
          JG["binary"] = LinkClosureGroups[G].Binary;
          JG["candidates"] = std::move(JC);
          JGroups.push_back(llvm::json::Value(std::move(JG)));
        }
        emitCTUEvent({{"v", 1},
                      {"kind", "link-defect"},
                      {"usr", USR.str()},
                      {"caller", CallerSource.str()},
                      {"reason", "multiple-strong-defs-in-closure"},
                      {"groups", std::move(JGroups)},
                      {"all_candidates", uint64_t(Rows)}});
        Decision = LinkDecision::Ambiguous;
        return Rows; // Chosen stays empty: no pick under rule B
      }
      // Compare the per-group winners (each covered group now has at most
      // one in-closure candidate).
      llvm::StringSet<> Winners;
      std::string Winner, WinnerAST;
      for (const auto &G : PerGroup)
        if (G.size() == 1) {
          const Cand &W = All[G.front()];
          if (Winners.insert(W.Source).second && Winners.size() == 1) {
            Winner = W.Source;
            WinnerAST = W.AST;
          }
        }
      if (Winners.size() == 1) {
        // Rule A: every binary containing the caller links the same
        // definition — the link conclusion is authoritative.
        ++LinkResolutions;
        emitCTUEvent({{"v", 1},
                      {"kind", "link-resolution"},
                      {"usr", USR.str()},
                      {"caller", CallerSource.str()},
                      {"chosen", Winner},
                      {"tier", "link-closure"},
                      {"groups", uint64_t(LinkClosureGroups.size())},
                      {"closure_candidates", uint64_t(ClosureRows)},
                      {"all_candidates", uint64_t(Rows)}});
        Chosen = std::move(Winner);
        ChosenAST = std::move(WinnerAST);
        Best = 0; // closure win outranks any distance
        Decision = LinkDecision::Resolved;
        return Rows;
      }
      if (Winners.size() >= 2) {
        // Rule C: the binaries disagree on which definition is linked —
        // record the conflict with the per-group winners, then fall back
        // to conservative directory proximity (plan §438).
        ++LinkConflicts;
        llvm::json::Array JWinners;
        for (size_t G = 0; G < PerGroup.size(); ++G)
          if (PerGroup[G].size() == 1) {
            llvm::json::Object JW;
            JW["binary"] = LinkClosureGroups[G].Binary;
            JW["winner"] = All[PerGroup[G].front()].Source;
            JWinners.push_back(llvm::json::Value(std::move(JW)));
          }
        emitCTUEvent({{"v", 1},
                      {"kind", "link-conflict"},
                      {"usr", USR.str()},
                      {"caller", CallerSource.str()},
                      {"reason", "groups-disagree"},
                      {"winners", std::move(JWinners)},
                      {"all_candidates", uint64_t(Rows)}});
        Decision = LinkDecision::Conflict;
        // fall through to proximity below
      }
      // Winners.empty(): all candidates sit OUTSIDE every group's closure —
      // the link sidecar yields no conclusion for this USR (this is NOT a
      // multi-group conflict, V2-02). Level-2 proximity, no link counter.
      for (const Cand &C : All) {
        unsigned D = dirDistance(CallerDir,
                                 llvm::sys::path::parent_path(C.Source));
        if (Chosen.empty() || D < Best) {
          Best = D;
          Chosen = C.Source;
          ChosenAST = C.AST;
        }
      }
      return Rows;
    }
    while (true) {
      int RC = sqlite3_step(Query);
      if (RC == SQLITE_DONE) break;
      if (RC != SQLITE_ROW || sqlite3_column_type(Query, 1) != SQLITE_TEXT)
        return noteQueryError(USR, RC); // index error, not an empty result
      ++Rows;
      std::string Source = reinterpret_cast<const char *>(sqlite3_column_text(Query, 1));
      std::string AST = sqlite3_column_type(Query, 0) == SQLITE_TEXT
                            ? reinterpret_cast<const char *>(sqlite3_column_text(Query, 0))
                            : std::string();
      unsigned D = dirDistance(CallerDir, llvm::sys::path::parent_path(Source));
      if (Rows == 1 || D < Best) { Best = D; Chosen = std::move(Source); ChosenAST = std::move(AST); }
    }
    return Rows;
  }
  // CR02: one EMITTED query-error event per failed index read; capture-end
  // carries the tally so the product can refuse fine reuse of results that
  // were produced against a broken oracle.
  std::optional<size_t> noteQueryError(StringRef USR, int RC) {
    ++QueryErrors;
    emitCTUEvent({{"v", 1},
                  {"kind", "query-error"},
                  {"usr", USR.str()},
                  {"sqlite_rc", RC}});
    return std::nullopt;
  }
  // codeXek RF01-R: import-time candidate gate — the quiet variant used by
  // the ASTImporter body veto. A foreign body may enter the analyzed TU only
  // if it belongs to the candidate this caller's resolution chooses;
  // single-candidate and non-indexed USRs and index errors never gate. A
  // veto is visible as a distinct "suppressed" event (the product records
  // it per task; unlike "degraded" it does not weaken absence evidence,
  // because the chosen body remains loadable on demand).
  bool mayImportBody(StringRef USR, StringRef CallerSource,
                     StringRef DefinitionFile) {
    std::string Chosen, ChosenAST;
    unsigned Best = 0;
    LinkDecision Decision = LinkDecision::NoInfo;
    auto Rows =
        selectChosen(USR, CallerSource, Chosen, Best, ChosenAST, Decision);
    // FR01 (20261007 review): EVERY body-selection dependency is reported —
    // including single-candidate and read-error cases, which previously
    // produced no event at all. Passenger bodies (functions riding along
    // with an explicitly queried import) influence the analysis exactly
    // like queried ones; the consumer snapshots this USR's candidate set
    // so any later candidate change invalidates the cached result.
    ++BodyGates;
    emitCTUEvent({{"v", 1},
                  {"kind", "body-gate"},
                  {"usr", USR.str()},
                  {"caller", CallerSource.str()},
                  {"chosen", Chosen},
                  {"decision", decisionName(Decision)},
                  {"ast", ChosenAST},
                  {"candidates", Rows ? uint64_t(*Rows) : 0}});
    if (!Rows || *Rows < 2 || Chosen == DefinitionFile.str())
      return true; // query error already reported; never gate on a broken read
    ++Suppressed;
    emitCTUEvent({{"v", 1},
                  {"kind", "suppressed"},
                  {"usr", USR.str()},
                  {"caller", CallerSource.str()},
                  {"rejected", DefinitionFile.str()},
                  {"chosen", std::move(Chosen)},
                  {"candidates", Rows}});
    return false;
  }
  // passed the per-caller resolution. Before such a body inlines, the caller
  // verifies it is the candidate the policy would choose: run the same
  // distance/lexical selection and compare the chosen source with the
  // definition's own file. Non-indexed and single-candidate USRs are always
  // chosen; index errors do not gate (reported elsewhere).
  bool isChosenCandidate(StringRef USR, StringRef CallerSource,
                         StringRef DefinitionFile) {
    std::string Chosen, ChosenAST;
    unsigned Best = 0;
    LinkDecision Decision = LinkDecision::NoInfo;
    auto Rows =
        selectChosen(USR, CallerSource, Chosen, Best, ChosenAST, Decision);
    if (!Rows)
      return true; // query error already reported: do not gate
    if (*Rows < 2) return true;
    bool Verdict = Chosen == DefinitionFile.str();
    // codeXek RF01/RF03: a rejected passenger body degrades conservatively
    // (the To-context cannot hold two bodies of one function, so the chosen
    // candidate cannot be substituted in) — the degradation is recorded
    // explicitly instead of being presented as a successful resolution.
    // With the RF01-R import gate in place this should be unreachable for
    // passengers; it stays as a use-site safety net.
    if (Verdict) ++Kept; else ++Degraded;
    emitCTUEvent({{"v", 1},
                  {"kind", Verdict ? "kept" : "degraded"},
                  {"usr", USR.str()},
                  {"caller", CallerSource.str()},
                  {"imported", DefinitionFile.str()},
                  {"chosen", std::move(Chosen)},
                  {"distance", Best},
                  {"candidates", *Rows}});
    return Verdict;
  }
  // codeXek dependency events: every cross-TU query outcome is reported so
  // the product can do dependency-driven incremental analysis (design
  // part IV §2) — "imported" carries the AST file whose definitions this
  // task actually consumed; "missing" is deduplicated per process because
  // unresolved USRs are re-queried at every call site, and a later
  // appearance of one must re-analyze tasks that conservatively evaluated
  // the call.
  llvm::StringSet<> ReportedMisses;
  // N03 protocol counters — every counter counts EMITTED events (Queries is
  // the raw lookup count and is informational), so the product's received
  // tally must match exactly; any mismatch means the capture is incomplete.
  unsigned long Queries = 0, Imported = 0, Missing = 0, Resolved = 0,
                 Suppressed = 0, Kept = 0, Degraded = 0, QueryErrors = 0,
                 BodyGates = 0;
  llvm::Expected<std::string> lookup(StringRef USR, StringRef CallerSource) {
    ++Queries;
    std::string Chosen, AST;
    unsigned Best = 0;
    LinkDecision Decision = LinkDecision::NoInfo;
    auto Rows = selectChosen(USR, CallerSource, Chosen, Best, AST, Decision);
    if (!Rows) {
      // CR02: the query itself failed — the analyzer still degrades to
      // "definition unavailable" (unchanged), but no "missing" event may
      // claim a completed query found nothing.
      return llvm::make_error<IndexError>(index_error_code::missing_definition);
    }
    if (*Rows == 0) {
      if (ReportedMisses.insert(USR).second) {
        ++Missing;
        emitCTUEvent({{"v", 1},
                      {"kind", "missing"},
                      {"usr", USR.str()},
                      {"caller", CallerSource.str()}});
      }
      return llvm::make_error<IndexError>(index_error_code::missing_definition);
    }
    if (Decision == LinkDecision::Ambiguous) {
      // V2-01 (rule B): importing either definition is forbidden. Degrade
      // to "definition unavailable" exactly like a miss so the analysis
      // CONTINUES conservatively; the link-defect event already emitted is
      // the product's build-consistency signal. Returning an empty-AST
      // success here used to send the loader down the invocations.yaml
      // path and fail the whole task.
      return llvm::make_error<IndexError>(index_error_code::missing_definition);
    }
    if (*Rows >= 2) {
      // codeXek RF03: structured per-query resolution event; the product
      // keeps these per task so every duplicate choice is traceable.
      ++Resolved;
      emitCTUEvent({{"v", 1},
                    {"kind", "resolved"},
                    {"usr", USR.str()},
                    {"caller", CallerSource.str()},
                    {"chosen", std::move(Chosen)},
                    {"distance", Best},
                    {"candidates", *Rows}});
    }
    ++Imported;
    emitCTUEvent({{"v", 1},
                  {"kind", "imported"},
                  {"usr", USR.str()},
                  {"caller", CallerSource.str()},
                  {"ast", AST}}); // copy: AST is the lookup's return value
    return AST;
  }
#endif
};

namespace {

#define DEBUG_TYPE "CrossTranslationUnit"
STATISTIC(NumGetCTUCalled, "The # of getCTUDefinition function called");
STATISTIC(
    NumNotInOtherTU,
    "The # of getCTUDefinition called but the function is not in any other TU");
STATISTIC(NumGetCTUSuccess,
          "The # of getCTUDefinition successfully returned the "
          "requested function's body");
STATISTIC(NumUnsupportedNodeFound, "The # of imports when the ASTImporter "
                                   "encountered an unsupported AST Node");
STATISTIC(NumNameConflicts, "The # of imports when the ASTImporter "
                            "encountered an ODR error");
STATISTIC(NumTripleMismatch, "The # of triple mismatches");
STATISTIC(NumLangMismatch, "The # of language mismatches");
STATISTIC(NumLangDialectMismatch, "The # of language dialect mismatches");
STATISTIC(NumASTLoadThresholdReached,
          "The # of ASTs not loaded because of threshold");

// Same as Triple's equality operator, but we check a field only if that is
// known in both instances.
bool hasEqualKnownFields(const llvm::Triple &Lhs, const llvm::Triple &Rhs) {
  using llvm::Triple;
  if (Lhs.getArch() != Triple::UnknownArch &&
      Rhs.getArch() != Triple::UnknownArch && Lhs.getArch() != Rhs.getArch())
    return false;
  if (Lhs.getSubArch() != Triple::NoSubArch &&
      Rhs.getSubArch() != Triple::NoSubArch &&
      Lhs.getSubArch() != Rhs.getSubArch())
    return false;
  if (Lhs.getVendor() != Triple::UnknownVendor &&
      Rhs.getVendor() != Triple::UnknownVendor &&
      Lhs.getVendor() != Rhs.getVendor())
    return false;
  if (!Lhs.isOSUnknown() && !Rhs.isOSUnknown() &&
      Lhs.getOS() != Rhs.getOS())
    return false;
  if (Lhs.getEnvironment() != Triple::UnknownEnvironment &&
      Rhs.getEnvironment() != Triple::UnknownEnvironment &&
      Lhs.getEnvironment() != Rhs.getEnvironment())
    return false;
  if (Lhs.getObjectFormat() != Triple::UnknownObjectFormat &&
      Rhs.getObjectFormat() != Triple::UnknownObjectFormat &&
      Lhs.getObjectFormat() != Rhs.getObjectFormat())
    return false;
  return true;
}

// FIXME: This class is will be removed after the transition to llvm::Error.
class IndexErrorCategory : public std::error_category {
public:
  const char *name() const noexcept override { return "clang.index"; }

  std::string message(int Condition) const override {
    switch (static_cast<index_error_code>(Condition)) {
    case index_error_code::success:
      // There should not be a success error. Jump to unreachable directly.
      // Add this case to make the compiler stop complaining.
      break;
    case index_error_code::unspecified:
      return "An unknown error has occurred.";
    case index_error_code::missing_index_file:
      return "The index file is missing.";
    case index_error_code::invalid_index_format:
      return "Invalid index file format.";
    case index_error_code::multiple_definitions:
      return "Multiple definitions in the index file.";
    case index_error_code::missing_definition:
      return "Missing definition from the index file.";
    case index_error_code::failed_import:
      return "Failed to import the definition.";
    case index_error_code::failed_to_get_external_ast:
      return "Failed to load external AST source.";
    case index_error_code::failed_to_generate_usr:
      return "Failed to generate USR.";
    case index_error_code::triple_mismatch:
      return "Triple mismatch";
    case index_error_code::lang_mismatch:
      return "Language mismatch";
    case index_error_code::lang_dialect_mismatch:
      return "Language dialect mismatch";
    case index_error_code::load_threshold_reached:
      return "Load threshold reached";
    case index_error_code::invocation_list_ambiguous:
      return "Invocation list file contains multiple references to the same "
             "source file.";
    case index_error_code::invocation_list_file_not_found:
      return "Invocation list file is not found.";
    case index_error_code::invocation_list_empty:
      return "Invocation list file is empty.";
    case index_error_code::invocation_list_wrong_format:
      return "Invocation list file is in wrong format.";
    case index_error_code::invocation_list_lookup_unsuccessful:
      return "Invocation list file does not contain the requested source file.";
    }
    llvm_unreachable("Unrecognized index_error_code.");
  }
};

static llvm::ManagedStatic<IndexErrorCategory> Category;
} // end anonymous namespace

/// Returns a human-readable language/dialect description for diagnostics.
/// Checks flags from highest to lowest standard since they are cumulative
/// (e.g. CPlusPlus20 implies CPlusPlus17).
/// This does not cover all possible languages (e.g. Obj-C or flavors of C),
/// because CTU currently does not differentiate between them.
static std::string getLangDescription(const LangOptions &LO) {
  if (!LO.CPlusPlus)
    return "non-C++";
  if (LO.CPlusPlus29)
    return "C++29";
  if (LO.CPlusPlus26)
    return "C++26";
  if (LO.CPlusPlus23)
    return "C++23";
  if (LO.CPlusPlus20)
    return "C++20";
  if (LO.CPlusPlus17)
    return "C++17";
  if (LO.CPlusPlus14)
    return "C++14";
  if (LO.CPlusPlus11)
    return "C++11";
  return "C++98";
}

char IndexError::ID;

void IndexError::log(raw_ostream &OS) const {
  OS << Category->message(static_cast<int>(Code)) << '\n';
}

std::error_code IndexError::convertToErrorCode() const {
  return std::error_code(static_cast<int>(Code), *Category);
}

/// Parse one line of the input CTU index file.
///
/// @param[in]  LineRef     The input CTU index item in format
///                         "<USR-Length>:<USR> <File-Path>".
/// @param[out] LookupName  The lookup name in format "<USR-Length>:<USR>".
/// @param[out] FilePath    The file path "<File-Path>".
static bool parseCrossTUIndexItem(StringRef LineRef, StringRef &LookupName,
                                  StringRef &FilePath) {
  // `LineRef` is "<USR-Length>:<USR> <File-Path>" now.

  size_t USRLength = 0;
  if (LineRef.consumeInteger(10, USRLength))
    return false;
  assert(USRLength && "USRLength should be greater than zero.");

  if (!LineRef.consume_front(":"))
    return false;

  // `LineRef` is now just "<USR> <File-Path>".

  // Check LookupName length out of bound and incorrect delimiter.
  if (USRLength >= LineRef.size() || ' ' != LineRef[USRLength])
    return false;

  LookupName = LineRef.substr(0, USRLength);
  FilePath = LineRef.substr(USRLength + 1);
  return true;
}

llvm::Expected<llvm::StringMap<std::string>>
parseCrossTUIndex(StringRef IndexPath) {
  std::ifstream ExternalMapFile{std::string(IndexPath)};
  if (!ExternalMapFile)
    return llvm::make_error<IndexError>(index_error_code::missing_index_file,
                                        IndexPath.str());

  llvm::StringMap<std::string> Result;
  std::string Line;
  unsigned LineNo = 1;
  while (std::getline(ExternalMapFile, Line)) {
    // Split lookup name and file path
    StringRef LookupName, FilePathInIndex;
    if (!parseCrossTUIndexItem(Line, LookupName, FilePathInIndex))
      return llvm::make_error<IndexError>(
          index_error_code::invalid_index_format, IndexPath.str(), LineNo);

    // Store paths with posix-style directory separator.
    SmallString<32> FilePath(FilePathInIndex);
    llvm::sys::path::native(FilePath, llvm::sys::path::Style::posix);

    bool InsertionOccurred;
    std::tie(std::ignore, InsertionOccurred) =
        Result.try_emplace(LookupName, FilePath.begin(), FilePath.end());
    if (!InsertionOccurred)
      return llvm::make_error<IndexError>(
          index_error_code::multiple_definitions, IndexPath.str(), LineNo);

    ++LineNo;
  }
  return Result;
}

std::string
createCrossTUIndexString(const llvm::StringMap<std::string> &Index) {
  std::ostringstream Result;
  for (const auto &E : Index)
    Result << E.getKey().size() << ':' << E.getKey().str() << ' '
           << E.getValue() << '\n';
  return Result.str();
}

bool shouldImport(const VarDecl *VD, const ASTContext &ACtx) {
  CanQualType CT = ACtx.getCanonicalType(VD->getType());
  return CT.isConstQualified() && VD->getType().isTrivialType(ACtx);
}

static bool hasBodyOrInit(const FunctionDecl *D, const FunctionDecl *&DefD) {
  return D->hasBody(DefD);
}
static bool hasBodyOrInit(const VarDecl *D, const VarDecl *&DefD) {
  return D->getAnyInitializer(DefD);
}
template <typename T> [[maybe_unused]] static bool hasBodyOrInit(const T *D) {
  const T *Unused;
  return hasBodyOrInit(D, Unused);
}

CrossTranslationUnitContext::CrossTranslationUnitContext(CompilerInstance &CI)
    : Context(CI.getASTContext()), ObjectOnly(CI.getAnalyzerOpts().CodexekCTUObjectOnly), ASTStorage(CI) {
  if (CI.getAnalyzerOpts().IsNaiveCTUEnabled && CI.getAnalyzerOpts().CodexekCTUSource)
    Source = std::make_unique<SourceCTU>(CI);
  if (CI.getAnalyzerOpts().ShouldEmitErrorsOnInvalidConfigValue &&
      !CI.getAnalyzerOpts().CTUDir.empty()) {
    auto S = CI.getVirtualFileSystem().status(CI.getAnalyzerOpts().CTUDir);
    if (!S || S->getType() != llvm::sys::fs::file_type::directory_file)
      CI.getDiagnostics().Report(diag::err_analyzer_config_invalid_input)
          << "ctu-dir"
          << "a filename";
  }
}

CrossTranslationUnitContext::~CrossTranslationUnitContext() {
  // N03: consumer teardown is the real end of the dependency-capture
  // lifecycle. A killed or crashed engine never gets here, so the absence
  // of this marker in a task's stderr means the capture is incomplete and
  // the result must not be finely reused.
  if (!Source)
    ASTStorage.emitCaptureEnd();
}

bool CrossTranslationUnitContext::setLinkClosureFile(StringRef File) {
  // One process = one task = one closure; late mismatched calls are refused.
  if (ASTStorage.LinkClosureFile.empty()) {
    ASTStorage.LinkClosureFile = File.str();
    return true;
  }
  return ASTStorage.LinkClosureFile == File.str();
}

std::optional<std::string>
CrossTranslationUnitContext::getLookupName(const Decl *D) {
  SmallString<128> DeclUSR;
  bool Ret = index::generateUSRForDecl(D, DeclUSR);
  if (Ret)
    return {};
  return std::string(DeclUSR);
}

/// Recursively visits the decls of a DeclContext, and returns one with the
/// given USR.
template <typename T>
const T *
CrossTranslationUnitContext::findDefInDeclContext(const DeclContext *DC,
                                                  StringRef LookupName) {
  assert(DC && "Declaration Context must not be null");
  for (const Decl *D : DC->decls()) {
    const auto *SubDC = dyn_cast<DeclContext>(D);
    if (SubDC)
      if (const auto *ND = findDefInDeclContext<T>(SubDC, LookupName))
        return ND;

    const auto *ND = dyn_cast<T>(D);
    const T *ResultDecl;
    if (!ND || !hasBodyOrInit(ND, ResultDecl))
      continue;
    std::optional<std::string> ResultLookupName = getLookupName(ResultDecl);
    if (!ResultLookupName || *ResultLookupName != LookupName)
      continue;
    return ResultDecl;
  }
  return nullptr;
}

template <typename T>
llvm::Expected<const T *> CrossTranslationUnitContext::getCrossTUDefinitionImpl(
    const T *D, StringRef CrossTUDir, StringRef IndexName,
    bool DisplayCTUProgress, const Decl *Caller, SourceLocation CallLoc) {
  assert(D && "D is missing, bad call to this function!");
  assert(!hasBodyOrInit(D) &&
         "D has a body or init in current translation unit!");
  ++NumGetCTUCalled;
  const std::optional<std::string> LookupName = getLookupName(D);
  if (Source) {
    const auto At = Source->site(Caller, CallLoc);
    const auto USR = LookupName.value_or("");
    const auto Miss = [] {
      return llvm::make_error<IndexError>(index_error_code::missing_definition);
    };
    auto Choice = Source->select(*D, USR, At, "query");
    if (!Choice)
      return Miss();

    auto UnitOrError = ASTStorage.getASTUnitForFile(Choice->File.Path,
                                                   DisplayCTUProgress,
                                                   /*RequireUnit=*/true);
    ASTUnit *Unit = nullptr;
    StringRef Verified;
    if (UnitOrError) {
      Unit = *UnitOrError;
      Verified = Source->verifyAST(Unit, Choice->File);
    } else {
      llvm::handleAllErrors(UnitOrError.takeError(), [&](const IndexError &E) {
        Verified = E.getCode() == index_error_code::load_threshold_reached
                       ? "threshold"
                       : "load-failed";
      });
    }
    Source->record("ast-load", {{"usr", USR}, {"caller", At.identity()},
                                {"artifact", Choice->File.identity()},
                                {"result", Verified}});
    if (Verified != "ok")
      return Miss();

    const T *Definition =
        findDefInDeclContext<T>(Unit->getASTContext().getTranslationUnitDecl(), USR);
    StringRef Result = "definition-not-in-ast";
    if (Definition) {
      Result = "definition-evidence-mismatch";
      if (Source->verifyDefinition(*Definition, USR, *Choice)) {
        SourceCTU::Import Import{Choice->File, Definition, {}};
        llvm::SaveAndRestore Scope(Source->Importing, &Import);
        // An unimportable donor is a loss of information for this call.
        // ASTImporter diagnostics must not change the caller's frontend
        // error state or hide the rest of its analysis.
        auto &Diags = Context.getDiagnostics();
        const bool WasSuppressed = Diags.getSuppressAllDiagnostics();
        Diags.setSuppressAllDiagnostics(true);
        auto Imported = importDefinition(Definition, Unit);
        Diags.setSuppressAllDiagnostics(WasSuppressed);
        Result = Import.Failure;
        if (Imported) {
          auto &Importer = getOrCreateASTImporter(Unit);
          for (const FunctionDecl *FromFD : Import.Bodies)
            if (const auto *ToFD = dyn_cast_or_null<FunctionDecl>(
                    Importer.GetAlreadyImportedOrNull(FromFD)))
              if (!hasError(ToFD))
                Source->remember(ToFD, Choice->File);
          if constexpr (std::is_same_v<T, FunctionDecl>) {
            const auto *Origin = Source->origin(*Imported);
            if (Origin && *Origin == Choice->File && !hasError(*Imported))
              Result = "ok";
            else
              Result = "body-provenance-unavailable";
          } else {
            Result = "ok";
          }
          if (Result == "ok") {
            Source->record("import", {{"usr", USR}, {"caller", At.identity()},
                                      {"artifact", Choice->File.identity()},
                                      {"result", Result}});
            return Imported;
          }
        } else {
          llvm::consumeError(Imported.takeError());
        }
      }
    }
    Source->record("import", {{"usr", USR}, {"caller", At.identity()},
                              {"artifact", Choice->File.identity()},
                              {"result", Result}});
    return Miss();
  }
  if (!LookupName)
    return llvm::make_error<IndexError>(
        index_error_code::failed_to_generate_usr);
  llvm::SmallString<256> CallerSource;
  if (auto MainFile = Context.getSourceManager().getFileEntryRefForID(
          Context.getSourceManager().getMainFileID()))
    CallerSource = MainFile->getName();
  llvm::Expected<ASTUnit *> ASTUnitOrError =
      loadExternalAST(*LookupName, CrossTUDir, IndexName, DisplayCTUProgress,
                      CallerSource);
  if (!ASTUnitOrError)
    return ASTUnitOrError.takeError();
  ASTUnit *Unit = *ASTUnitOrError;
  assert(&Unit->getFileManager() ==
         &Unit->getASTContext().getSourceManager().getFileManager());

  const llvm::Triple &TripleTo = Context.getTargetInfo().getTriple();
  const llvm::Triple &TripleFrom =
      Unit->getASTContext().getTargetInfo().getTriple();
  // The imported AST had been generated for a different target.
  // Some parts of the triple in the loaded ASTContext can be unknown while the
  // very same parts in the target ASTContext are known. Thus we check for the
  // known parts only.
  if (!hasEqualKnownFields(TripleTo, TripleFrom)) {
    // TODO: Pass the SourceLocation of the CallExpression for more precise
    // diagnostics.
    ++NumTripleMismatch;
    ASTStorage.noteImportFailure("triple-mismatch"); // CR01
    return llvm::make_error<IndexError>(index_error_code::triple_mismatch,
                                        std::string(Unit->getMainFileName()),
                                        TripleTo.str(), TripleFrom.str());
  }

  const auto &LangTo = Context.getLangOpts();
  const auto &LangFrom = Unit->getASTContext().getLangOpts();

  // FIXME: Currenty we do not support CTU across C++ and C and across
  // different dialects of C++.
  if (LangTo.CPlusPlus != LangFrom.CPlusPlus) {
    ++NumLangMismatch;
    ASTStorage.noteImportFailure("lang-mismatch"); // CR01
    return llvm::make_error<IndexError>(
        index_error_code::lang_mismatch, std::string(Unit->getMainFileName()),
        getLangDescription(LangTo), getLangDescription(LangFrom));
  }

  // If CPP dialects are different then return with error.
  //
  // Consider this STL code:
  //   template<typename _Alloc>
  //     struct __alloc_traits
  //   #if __cplusplus >= 201103L
  //     : std::allocator_traits<_Alloc>
  //   #endif
  //     { // ...
  //     };
  // This class template would create ODR errors during merging the two units,
  // since in one translation unit the class template has a base class, however
  // in the other unit it has none.
  if (LangTo.CPlusPlus11 != LangFrom.CPlusPlus11 ||
      LangTo.CPlusPlus14 != LangFrom.CPlusPlus14 ||
      LangTo.CPlusPlus17 != LangFrom.CPlusPlus17 ||
      LangTo.CPlusPlus20 != LangFrom.CPlusPlus20) {
    ++NumLangDialectMismatch;
    ASTStorage.noteImportFailure("lang-dialect-mismatch"); // CR01
    return llvm::make_error<IndexError>(index_error_code::lang_dialect_mismatch,
                                        std::string(Unit->getMainFileName()),
                                        getLangDescription(LangTo),
                                        getLangDescription(LangFrom));
  }

  TranslationUnitDecl *TU = Unit->getASTContext().getTranslationUnitDecl();
  if (const T *ResultDecl = findDefInDeclContext<T>(TU, *LookupName))
    return importDefinition(ResultDecl, Unit);
  ASTStorage.noteImportFailure("definition-not-in-ast"); // CR01
  return llvm::make_error<IndexError>(index_error_code::failed_import);
}

llvm::Expected<const FunctionDecl *>
CrossTranslationUnitContext::getCrossTUDefinition(const FunctionDecl *FD,
                                                   StringRef CrossTUDir,
                                                   StringRef IndexName,
                                                   bool DisplayCTUProgress) {
  return getCrossTUDefinitionForCall(FD, CrossTUDir, IndexName,
                                    DisplayCTUProgress, nullptr, {});
}

llvm::Expected<const FunctionDecl *>
CrossTranslationUnitContext::getCrossTUDefinitionForCall(
    const FunctionDecl *FD, StringRef CrossTUDir, StringRef IndexName,
    bool DisplayCTUProgress, const Decl *Caller, SourceLocation CallLoc) {
  if (ObjectOnly)
    return llvm::make_error<IndexError>(index_error_code::failed_import);
  return getCrossTUDefinitionImpl(FD, CrossTUDir, IndexName,
                                  DisplayCTUProgress, Caller, CallLoc);
}

llvm::Expected<const VarDecl *>
CrossTranslationUnitContext::getCrossTUDefinition(const VarDecl *VD,
                                                  StringRef CrossTUDir,
                                                  StringRef IndexName,
                                                  bool DisplayCTUProgress) {
  return getCrossTUDefinitionImpl(VD, CrossTUDir, IndexName,
                                  DisplayCTUProgress, nullptr, VD->getLocation());
}

void CrossTranslationUnitContext::emitCrossTUDiagnostics(const IndexError &IE,
                                                         SourceLocation Loc) {
  switch (IE.getCode()) {
  case index_error_code::missing_index_file:
  case index_error_code::invocation_list_file_not_found:
    // If the external def-map refers to source files, you must provide an
    // invocation list file. Otherwise, CTU does not work at all, so you should
    // check your build and analysis configuration.
    Context.getDiagnostics().Report(Loc, diag::err_ctu_error_opening)
        << IE.getFileName();
    return;

  case index_error_code::invalid_index_format:
    Context.getDiagnostics().Report(Loc, diag::err_extdefmap_parsing)
        << IE.getFileName() << IE.getLineNum();
    return;

  case index_error_code::multiple_definitions:
    Context.getDiagnostics().Report(Loc, diag::warn_multiple_def_index)
        << IE.getLineNum();
    return;

  case index_error_code::triple_mismatch:
    Context.getDiagnostics().Report(Loc, diag::warn_ctu_incompat_triple)
        << IE.getFileName() << IE.getConfigToName() << IE.getConfigFromName();
    return;

  case index_error_code::missing_definition:
    // Ignore missing definitions because it is very common to have some symbols
    // defined outside of the analysis scope: they may be defined in 3-rd party
    // and standard libraries, generated code, and files excluded from the
    // analysis.
    // Even ignoring it with Ignored diagnostic might generate too much traffic.
    return;

  case index_error_code::failed_import:
  case index_error_code::unspecified:
    // Not clear what happened exactly, but the outcome is a missing definition
    // This is not a big deal, and is expected since ASTImporter is incomplete.
    Context.getDiagnostics().Report(Loc, diag::warn_ctu_import_failure)
        << Category->message(static_cast<int>(IE.getCode()));
    return;

  case index_error_code::failed_to_generate_usr:
    // This is unlikely, so it is worth looking into, hence an error.
  case index_error_code::failed_to_get_external_ast:
    // This is suspicious, since the external AST is mentioned in the external
    // defmap, so it should exist.
    Context.getDiagnostics().Report(Loc, diag::err_ctu_import_failure)
        << Category->message(static_cast<int>(IE.getCode()));
    return;

  case index_error_code::load_threshold_reached:
    // This is expected. It is still useful to be aware of, but it is normal
    // operation. Emit the remark only once to avoid noise.
    if (!HasEmittedLoadThresholdRemark) {
      HasEmittedLoadThresholdRemark = true;
      Context.getDiagnostics().Report(
          Loc, diag::remark_ctu_import_threshold_reached);
    }
    return;

  case index_error_code::lang_mismatch:
  case index_error_code::lang_dialect_mismatch:
    // Similar to target triple mismatch.
    Context.getDiagnostics().Report(Loc, diag::warn_ctu_incompat_lang)
        << IE.getFileName() << IE.getConfigToName() << IE.getConfigFromName();
    return;

  case index_error_code::invocation_list_wrong_format:
  case index_error_code::invocation_list_empty:
    // Without parsable invocation list, CTU cannot function.
    Context.getDiagnostics().Report(Loc, diag::err_invlist_parsing)
        << IE.getFileName() << IE.getLineNum();
    return;

  case index_error_code::invocation_list_ambiguous:
    // For automatically generated invocation lists, it is common to list
    // multiple invocations, if a file is compiled in multiple contexts. No need
    // to block CTU because of this.
    Context.getDiagnostics().Report(Loc, diag::warn_multiple_entries_invlist)
        << IE.getFileName();
    return;

  case index_error_code::invocation_list_lookup_unsuccessful:
    // Some files might be missing in the invocation list. It is sad but not
    // fatal, and CTU can take advantage of the definitions in files with known
    // invocations.
    Context.getDiagnostics().Report(Loc, diag::warn_invlist_missing_file)
        << IE.getFileName();
    return;

  case index_error_code::success:
    llvm_unreachable("Success is not an error.");
    return;
  }
  llvm_unreachable("Unrecognized index_error_code.");
}

CrossTranslationUnitContext::ASTUnitStorage::ASTUnitStorage(
    CompilerInstance &CI)
    : Loader(CI, CI.getAnalyzerOpts().CTUDir,
             CI.getAnalyzerOpts().CTUInvocationList),
      LoadGuard(CI.getASTContext().getLangOpts().CPlusPlus
                    ? CI.getAnalyzerOpts().CTUImportCppThreshold
                    : CI.getAnalyzerOpts().CTUImportThreshold),
      DBIndexConfigured(!CI.getAnalyzerOpts().CTUDir.empty() &&
                        llvm::StringRef(CI.getAnalyzerOpts().CTUIndexName)
                            .ends_with(".db")),
      VFS(CI.getVirtualFileSystemPtr()) {}

llvm::Expected<ASTUnit *>
CrossTranslationUnitContext::ASTUnitStorage::getASTUnitForFile(
    StringRef FileName, bool DisplayCTUProgress, bool RequireUnit) {
  // Try the cache first.
  auto ASTCacheEntry = FileASTUnitMap.find(FileName);
  if (ASTCacheEntry == FileASTUnitMap.end()) {

    // Do not load if the limit is reached.
    if (!LoadGuard) {
      ++NumASTLoadThresholdReached;
      // N03: an import capped by the load threshold ran with less
      // information than its dependency set suggests — the capture stays
      // complete (the event arrived) but the product sees the shortfall.
      ++AstErrors;
      if (SQLiteActive)
        emitCTUEvent({{"v", 1},
                      {"kind", "ast-load"},
                      {"ast", FileName.str()},
                      {"result", "threshold"}});
      return llvm::make_error<IndexError>(
          index_error_code::load_threshold_reached);
    }

    auto LoadAttempt = Loader.load(FileName);

    if (!LoadAttempt) {
      // N03: a failed AST load means a definition the index promised never
      // entered the analysis — the task result must not be treated as
      // proof of absence for whatever that body would have revealed.
      ++AstErrors;
      if (SQLiteActive)
        emitCTUEvent({{"v", 1},
                      {"kind", "ast-load"},
                      {"ast", FileName.str()},
                      {"result", "error"}});
      return LoadAttempt.takeError();
    }

    std::unique_ptr<ASTUnit> LoadedUnit = std::move(LoadAttempt.get());
    if (RequireUnit && !LoadedUnit)
      return llvm::make_error<IndexError>(
          index_error_code::failed_to_get_external_ast);

    // Need the raw pointer and the unique_ptr as well.
    ASTUnit *Unit = LoadedUnit.get();

    // Update the cache.
    FileASTUnitMap[FileName] = std::move(LoadedUnit);

    LoadGuard.indicateLoadSuccess();
    ++AstLoads;
    if (SQLiteActive)
      emitCTUEvent({{"v", 1},
                    {"kind", "ast-load"},
                    {"ast", FileName.str()},
                    {"result", "ok"}});

    if (DisplayCTUProgress)
      llvm::errs() << "CTU loaded AST file: " << FileName << "\n";

    return Unit;

  } else {
    // Found in the cache.
    ++AstHits;
    return ASTCacheEntry->second.get();
  }
}

llvm::Expected<ASTUnit *>
CrossTranslationUnitContext::ASTUnitStorage::getASTUnitForFunction(
    StringRef FunctionName, StringRef CrossTUDir, StringRef IndexName,
    bool DisplayCTUProgress, StringRef CallerSource) {
  // Try the cache first.
  auto ASTCacheEntry = NameASTUnitMap.find(FunctionName);
  if (ASTCacheEntry == NameASTUnitMap.end()) {
    // Load the ASTUnit from the pre-dumped AST file specified by ASTFileName.

    auto ASTFile = getFileForFunction(FunctionName, CrossTUDir, IndexName, CallerSource);
    if (!ASTFile) return ASTFile.takeError();

    // Search in the index for the filename where the definition of FunctionName
    // resides.
    if (llvm::Expected<ASTUnit *> FoundForFile =
            getASTUnitForFile(*ASTFile, DisplayCTUProgress)) {

      // Update the cache.
      NameASTUnitMap[FunctionName] = *FoundForFile;
      return *FoundForFile;

    } else {
      return FoundForFile.takeError();
    }
  } else {
    // Found in the cache: a query answered without touching the index or
    // the filesystem (N03 counter; the dependency itself was already
    // reported when the AST was first loaded).
    ++AstHits;
    return ASTCacheEntry->second;
  }
}

llvm::Expected<std::string>
CrossTranslationUnitContext::ASTUnitStorage::getFileForFunction(
    StringRef FunctionName, StringRef CrossTUDir, StringRef IndexName,
    StringRef CallerSource) {
  if (llvm::Error IndexLoadError = ensureCTUIndexLoaded(CrossTUDir, IndexName))

    return std::move(IndexLoadError);
#ifdef CLANG_ENABLE_CTU_SQLITE
  if (DiskIndex) return DiskIndex->lookup(FunctionName, CallerSource);
#endif
  auto It = NameFileMap.find(FunctionName);
  if (It == NameFileMap.end()) {
    ++NumNotInOtherTU;
    return llvm::make_error<IndexError>(index_error_code::missing_definition);
  }
  return It->second;
}

bool CrossTranslationUnitContext::ASTUnitStorage::isChosenCandidate(
    StringRef FunctionName, StringRef CallerSource,
    StringRef DefinitionFile) const {
#ifdef CLANG_ENABLE_CTU_SQLITE
  if (DiskIndex)
    return DiskIndex->isChosenCandidate(FunctionName, CallerSource,
                                        DefinitionFile);
#endif
  (void)FunctionName; (void)CallerSource; (void)DefinitionFile;
  return true; // text index is single-row per USR: no duplicates to resolve
}

bool CrossTranslationUnitContext::ASTUnitStorage::mayImportBody(
    StringRef FunctionName, StringRef CallerSource,
    StringRef DefinitionFile) const {
#ifdef CLANG_ENABLE_CTU_SQLITE
  if (DiskIndex)
    return DiskIndex->mayImportBody(FunctionName, CallerSource, DefinitionFile);
#endif
  (void)FunctionName; (void)CallerSource; (void)DefinitionFile;
  return true; // text index is single-row per USR: no duplicates to resolve
}

void CrossTranslationUnitContext::ASTUnitStorage::ensureLinkClosure() {
#ifdef CLANG_ENABLE_CTU_SQLITE
  // Idempotent: one read per process; the closure file is written by the
  // product per task before the engine invocation starts.
  if (DiskIndex && !DiskIndex->LinkClosureLoaded)
    DiskIndex->loadLinkClosure(LinkClosureFile, *VFS);
#endif
}

llvm::Error CrossTranslationUnitContext::ASTUnitStorage::ensureCTUIndexLoaded(
    StringRef CrossTUDir, StringRef IndexName) {
  // Dont initialize if the map is filled.
  if (IndexLoaded)
    return llvm::Error::success();

  // Get the absolute path to the index file.
  SmallString<256> IndexFile = CrossTUDir;
  if (llvm::sys::path::is_absolute(IndexName))
    IndexFile = IndexName;
  else
    llvm::sys::path::append(IndexFile, IndexName);

#ifdef CLANG_ENABLE_CTU_SQLITE
  if (StringRef(IndexFile).ends_with(".db")) {
    SQLiteActive = true;
    auto Index = std::make_shared<SQLiteCTUIndex>();
    if (auto Error = Index->open(IndexFile)) {
      // N03: an unusable index fails every query without an event trail;
      // count it so capture-end can tell the product this capture observed
      // a broken oracle (repeated per retrying query).
      ++IndexErrors;
      return Error;
    }
    DiskIndex = std::move(Index);
    IndexLoaded = true;
    // S-L2: closure loads AFTER the index is open (DiskIndex is set here);
    // calling earlier left DiskIndex null and silently skipped the closure.
    if (!LinkClosureFile.empty())
      DiskIndex->loadLinkClosure(LinkClosureFile, *VFS);
    return llvm::Error::success();
  }
#endif

  if (auto IndexMapping = parseCrossTUIndex(IndexFile)) {
    // Initialize member map.
    NameFileMap = std::move(*IndexMapping);
    IndexLoaded = true;
    return llvm::Error::success();
  } else {
    // Error while parsing CrossTU index file.
    ++IndexErrors;
    return IndexMapping.takeError();
  };
}

// N03 lifecycle: the one completeness proof the product cannot fabricate.
// Reaching consumer teardown means every cross-TU observable of this
// analysis has been emitted; the marker carries the exact EMITTED-event
// tally so a receiver that lost lines (truncation, pipe drop, redirect
// mid-run) detects the mismatch and treats the capture as incomplete.
// Emitted only when CTU was configured: plain analyses have no cross-TU
// capture to certify, and upstream stderr stays untouched.
void CrossTranslationUnitContext::ASTUnitStorage::emitCaptureEnd() const {
  // Protocol gate (N03): only SQLite-driven analyses — the product's only
  // configuration — carry the marker. Text-index and no-CTU runs keep
  // upstream stderr byte-identical; they have no cross-TU capture contract.
  // S1-R02: a CONFIGURED .db index emits the marker even when it was never
  // opened (zero queries) — absence of the marker then unambiguously means
  // protocol loss, and the consumer may treat it as an incomplete capture.
  if (!SQLiteActive && !DBIndexConfigured)
    return;
  // V2-04: ALL branches emit the full counter set — the consumer's
  // mandatory-field check runs regardless of index_loaded, so a zero-query
  // task that never opened the index still needs the link_* zeros.
  llvm::json::Object End{{"v", 1},
                         {"kind", "capture-end"},
                         {"index_loaded", false},
                         {"ast_loads", AstLoads},
                         {"ast_hits", AstHits},
                         {"ast_errors", AstErrors},
                         {"index_errors", IndexErrors},
                         {"query_errors", 0},
                         {"import_errors", ImportErrors},
                         {"body_gates", 0},
                         {"link_resolutions", 0},
                         {"link_defects", 0},
                         {"link_conflicts", 0},
                         {"link_closure_errors", 0}};
#ifdef CLANG_ENABLE_CTU_SQLITE
  if (DiskIndex) {
    End["index_loaded"] = true;
    End["queries"] = DiskIndex->Queries;
    End["imported"] = DiskIndex->Imported;
    End["missing"] = DiskIndex->Missing;
    End["resolved"] = DiskIndex->Resolved;
    End["suppressed"] = DiskIndex->Suppressed;
    End["kept"] = DiskIndex->Kept;
    End["degraded"] = DiskIndex->Degraded;
    End["query_errors"] = DiskIndex->QueryErrors;
    End["body_gates"] = DiskIndex->BodyGates;
    End["link_resolutions"] = DiskIndex->LinkResolutions;
    End["link_defects"] = DiskIndex->LinkDefects;
    End["link_conflicts"] = DiskIndex->LinkConflicts;
    End["link_closure_errors"] = DiskIndex->LinkClosureErrors;
  }
#endif
  llvm::errs() << "codexek-ctu: " << llvm::json::Value(std::move(End)) << "\n";
}

// CR01: one EMITTED event per definition-import failure, regardless of
// which gate rejected it (triple/language/dialect mismatch, definition
// absent from the loaded AST, or ASTImporter error) — the analyzer's
// behavior is unchanged, but the capture states the result used less
// information than its dependency set claims.
void CrossTranslationUnitContext::ASTUnitStorage::noteImportFailure(
    llvm::StringRef Reason) {
  ++ImportErrors;
  if (SQLiteActive)
    emitCTUEvent({{"v", 1},
                  {"kind", "import-failed"},
                  {"reason", Reason.str()}});
}

llvm::Expected<ASTUnit *> CrossTranslationUnitContext::loadExternalAST(
    StringRef LookupName, StringRef CrossTUDir, StringRef IndexName,
    bool DisplayCTUProgress, StringRef CallerSource) {
  if (Source) {
    // Raw USR queries (e.g. from model summaries) carry no declaration proof.
    // They may not open a replay index or bypass the source candidate gates.
    Source->record("query", {{"usr", LookupName},
                            {"caller", Source->site(nullptr, {}).identity()},
                            {"result", "caller-evidence-unavailable"},
                            {"coverage_complete", false},
                            {"candidates", llvm::json::Array()}});
    return llvm::make_error<IndexError>(index_error_code::missing_definition);
  }
  // FIXME: The current implementation only supports loading decls with
  //        a lookup name from a single translation unit. If multiple
  //        translation units contains decls with the same lookup name an
  //        error will be returned.

  // Try to get the value from the heavily cached storage.
  llvm::Expected<ASTUnit *> Unit = ASTStorage.getASTUnitForFunction(
      LookupName, CrossTUDir, IndexName, DisplayCTUProgress, CallerSource);

  if (!Unit)
    return Unit.takeError();

  // Check whether the backing pointer of the Expected is a nullptr.
  if (!*Unit) {
    ASTStorage.noteImportFailure("ast-unreadable"); // CR01
    return llvm::make_error<IndexError>(
        index_error_code::failed_to_get_external_ast);
  }

  return Unit;
}

CrossTranslationUnitContext::ASTLoader::ASTLoader(
    CompilerInstance &CI, StringRef CTUDir, StringRef InvocationListFilePath)
    : CI(CI), CTUDir(CTUDir), InvocationListFilePath(InvocationListFilePath) {}

CrossTranslationUnitContext::LoadResultTy
CrossTranslationUnitContext::ASTLoader::load(StringRef Identifier) {
  llvm::SmallString<256> Path;
  if (llvm::sys::path::is_absolute(Identifier, PathStyle)) {
    Path = Identifier;
  } else {
    Path = CTUDir;
    llvm::sys::path::append(Path, PathStyle, Identifier);
  }

  // The path is stored in the InvocationList member in posix style. To
  // successfully lookup an entry based on filepath, it must be converted.
  llvm::sys::path::native(Path, PathStyle);

  // Normalize by removing relative path components.
  llvm::sys::path::remove_dots(Path, /*remove_dot_dot*/ true, PathStyle);

  if (Path.ends_with(".ast"))
    return loadFromDump(Path);
  else
    return loadFromSource(Path);
}

CrossTranslationUnitContext::LoadResultTy
CrossTranslationUnitContext::ASTLoader::loadFromDump(StringRef ASTDumpPath) {
  auto DiagOpts = std::make_shared<DiagnosticOptions>();
  const bool SourceMode = CI.getAnalyzerOpts().CodexekCTUSource;
  DiagnosticConsumer *DiagClient = SourceMode
      ? static_cast<DiagnosticConsumer *>(new IgnoringDiagConsumer())
      : static_cast<DiagnosticConsumer *>(
            new TextDiagnosticPrinter(llvm::errs(), *DiagOpts));
  auto Diags = llvm::makeIntrusiveRefCnt<DiagnosticsEngine>(
      DiagnosticIDs::create(), *DiagOpts, DiagClient);
  // Source ASTs carry their own recovery overlays. Keep the client's base
  // filesystem (including any restrictions) but exclude the entry TU's
  // invocation overlays from the donor view.
  auto VFS = SourceMode ? CI.getBaseVirtualFileSystemPtr()
                        : CI.getVirtualFileSystemPtr();
  if (!VFS)
    return llvm::make_error<IndexError>(index_error_code::failed_to_get_external_ast);
  auto HSOpts = CI.getHeaderSearchOpts();
  if (SourceMode) {
    // A prebuilt-module mapping is also part of the entry view. Until it
    // can be supplied by the donor, do not resolve named modules with it.
    HSOpts.PrebuiltModuleFiles.clear();
    HSOpts.PrebuiltModulePaths.clear();
  }
  // C1: source donor ASTs are generated under controlled recovery and
  // carry the control-block error bit. Function-level admission (the body
  // veto and the analysis-side skipped-body gate) owns the safety decision;
  // ordinary (object CTU) loads keep the strict rejection.
  return ASTUnit::LoadFromASTFile(
      ASTDumpPath, CI.getPCHContainerOperations()->getRawReader(),
      ASTUnit::LoadEverything, std::move(VFS), DiagOpts, Diags,
      CI.getFileSystemOpts(), HSOpts,
      /*LangOpts=*/nullptr, /*OnlyLocalDecls=*/false,
      /*CaptureDiagnostics=*/CaptureDiagsKind::None,
      /*AllowASTWithCompilerErrors=*/SourceMode);
}

/// Load the AST from a source-file, which is supposed to be located inside the
/// YAML formatted invocation list file under the filesystem path specified by
/// \p InvocationList. The invocation list should contain absolute paths.
/// \p SourceFilePath is the absolute path of the source file that contains the
/// function definition the analysis is looking for. The Index is built by the
/// \p clang-extdef-mapping tool, which is also supposed to be generating
/// absolute paths.
///
/// Proper diagnostic emission requires absolute paths, so even if a future
/// change introduces the handling of relative paths, this must be taken into
/// consideration.
CrossTranslationUnitContext::LoadResultTy
CrossTranslationUnitContext::ASTLoader::loadFromSource(
    StringRef SourceFilePath) {

  if (llvm::Error InitError = lazyInitInvocationList())
    return std::move(InitError);
  assert(InvocationList);

  auto Invocation = InvocationList->find(SourceFilePath);
  if (Invocation == InvocationList->end())
    return llvm::make_error<IndexError>(
        index_error_code::invocation_list_lookup_unsuccessful,
        SourceFilePath.str());

  const InvocationListTy::mapped_type &InvocationCommand = Invocation->second;

  SmallVector<const char *, 32> CommandLineArgs(InvocationCommand.size());
  std::transform(InvocationCommand.begin(), InvocationCommand.end(),
                 CommandLineArgs.begin(),
                 [](auto &&CmdPart) { return CmdPart.c_str(); });

  auto DiagOpts = std::make_shared<DiagnosticOptions>(CI.getDiagnosticOpts());
  auto *DiagClient = new ForwardingDiagnosticConsumer{CI.getDiagnosticClient()};
  IntrusiveRefCntPtr<DiagnosticIDs> DiagID{
      CI.getDiagnostics().getDiagnosticIDs()};
  auto Diags = llvm::makeIntrusiveRefCnt<DiagnosticsEngine>(DiagID, *DiagOpts,
                                                            DiagClient);

  // This runs the driver which isn't expected to be free of sandbox violations.
  auto BypassSandbox = llvm::sys::sandbox::scopedDisable();
  return CreateASTUnitFromCommandLine(
      CommandLineArgs.begin(), (CommandLineArgs.end()),
      CI.getPCHContainerOperations(), DiagOpts, Diags,
      CI.getHeaderSearchOpts().ResourceDir);
}

llvm::Expected<InvocationListTy>
parseInvocationList(StringRef FileContent, llvm::sys::path::Style PathStyle,
                    StringRef FilePath) {
  InvocationListTy InvocationList;

  /// LLVM YAML parser is used to extract information from invocation list file.
  llvm::SourceMgr SM;
  llvm::yaml::Stream InvocationFile(FileContent, SM);

  auto GetLine = [&SM](const llvm::yaml::Node *N) -> int {
    return N ? SM.FindLineNumber(N->getSourceRange().Start) : 0;
  };
  auto WrongFormatError = [&](const llvm::yaml::Node *N) {
    return llvm::make_error<IndexError>(
        index_error_code::invocation_list_wrong_format, FilePath.str(),
        GetLine(N));
  };

  /// Only the first document is processed.
  llvm::yaml::document_iterator FirstInvocationFile = InvocationFile.begin();

  /// There has to be at least one document available.
  if (FirstInvocationFile == InvocationFile.end())
    return llvm::make_error<IndexError>(
        index_error_code::invocation_list_empty);

  llvm::yaml::Node *DocumentRoot = FirstInvocationFile->getRoot();
  if (!DocumentRoot)
    return llvm::make_error<IndexError>(
        index_error_code::invocation_list_wrong_format);

  /// According to the format specified the document must be a mapping, where
  /// the keys are paths to source files, and values are sequences of invocation
  /// parts.
  auto *Mappings = dyn_cast<llvm::yaml::MappingNode>(DocumentRoot);
  if (!Mappings)
    return WrongFormatError(DocumentRoot);

  for (auto &NextMapping : *Mappings) {
    /// The keys should be strings, which represent a source-file path.
    auto *Key =
        dyn_cast_if_present<llvm::yaml::ScalarNode>(NextMapping.getKey());
    if (!Key)
      return WrongFormatError(NextMapping.getKey());

    SmallString<32> ValueStorage;
    StringRef SourcePath = Key->getValue(ValueStorage);

    // Store paths with PathStyle directory separator.
    SmallString<32> NativeSourcePath(SourcePath);
    llvm::sys::path::native(NativeSourcePath, PathStyle);

    StringRef InvocationKey = NativeSourcePath;

    if (InvocationList.contains(InvocationKey))
      return llvm::make_error<IndexError>(
          index_error_code::invocation_list_ambiguous, InvocationKey.str());

    /// The values should be sequences of strings, each representing a part of
    /// the invocation.
    auto *Args =
        dyn_cast_if_present<llvm::yaml::SequenceNode>(NextMapping.getValue());
    if (!Args)
      return WrongFormatError(NextMapping.getValue());

    for (auto &Arg : *Args) {
      auto *CmdString = dyn_cast<llvm::yaml::ScalarNode>(&Arg);
      if (!CmdString)
        return WrongFormatError(&Arg);
      /// Every conversion starts with an empty working storage, as it is not
      /// clear if this is a requirement of the YAML parser.
      ValueStorage.clear();
      InvocationList[InvocationKey].emplace_back(
          CmdString->getValue(ValueStorage));
    }

    if (InvocationList[InvocationKey].empty())
      return WrongFormatError(Key);
  }

  return InvocationList;
}

llvm::Error CrossTranslationUnitContext::ASTLoader::lazyInitInvocationList() {
  /// Lazily initialize the invocation list member used for on-demand parsing.
  if (InvocationList)
    return llvm::Error::success();
  if (PreviousError)
    return llvm::make_error<IndexError>(*PreviousError);

  llvm::ErrorOr<std::unique_ptr<llvm::MemoryBuffer>> FileContent =
      CI.getVirtualFileSystem().getBufferForFile(InvocationListFilePath);
  if (!FileContent) {
    PreviousError = IndexError(index_error_code::invocation_list_file_not_found,
                               InvocationListFilePath.str());
    return llvm::make_error<IndexError>(*PreviousError);
  }
  std::unique_ptr<llvm::MemoryBuffer> ContentBuffer = std::move(*FileContent);
  assert(ContentBuffer && "If no error was produced after loading, the pointer "
                          "should not be nullptr.");

  llvm::Expected<InvocationListTy> ExpectedInvocationList = parseInvocationList(
      ContentBuffer->getBuffer(), PathStyle, InvocationListFilePath);

  if (!ExpectedInvocationList) {
    llvm::handleAllErrors(
        ExpectedInvocationList.takeError(),
        [this](const IndexError &E) { this->PreviousError = E; });
    return llvm::make_error<IndexError>(*PreviousError);
  }

  InvocationList = *ExpectedInvocationList;

  return llvm::Error::success();
}

template <typename T>
llvm::Expected<const T *>
CrossTranslationUnitContext::importDefinitionImpl(const T *D, ASTUnit *Unit) {
  assert(hasBodyOrInit(D) && "Decls to be imported should have body or init.");

  assert(&D->getASTContext() == &Unit->getASTContext() &&
         "ASTContext of Decl and the unit should match.");
  ASTImporter &Importer = getOrCreateASTImporter(Unit);

  auto ToDeclOrError = Importer.Import(D);
  if (!ToDeclOrError) {
    const char *Reason = "import-error"; // CR01: visible to the consumer
    handleAllErrors(ToDeclOrError.takeError(), [&](const ASTImportError &IE) {
      switch (IE.Error) {
      case ASTImportError::NameConflict:
        ++NumNameConflicts;
        Reason = "name-conflict";
        break;
      case ASTImportError::UnsupportedConstruct:
        ++NumUnsupportedNodeFound;
        Reason = "unsupported-construct";
        break;
      case ASTImportError::Unknown:
        if (Source)
          break;
        llvm_unreachable("Unknown import error happened.");
        break;
      }
    });
    if (Source && Source->Importing)
      Source->Importing->Failure = Reason;
    else
      ASTStorage.noteImportFailure(Reason);
    return llvm::make_error<IndexError>(index_error_code::failed_import);
  }
  auto *ToDecl = cast<T>(*ToDeclOrError);
  if (Source && !hasBodyOrInit(ToDecl))
    return llvm::make_error<IndexError>(index_error_code::failed_import);
  assert(hasBodyOrInit(ToDecl) && "Imported Decl should have body or init.");
  ++NumGetCTUSuccess;

  // Parent map is invalidated after changing the AST.
  ToDecl->getASTContext().getParentMapContext().clear();

  return ToDecl;
}

llvm::Expected<const FunctionDecl *>
CrossTranslationUnitContext::importDefinition(const FunctionDecl *FD,
                                              ASTUnit *Unit) {
  // Object-only mode refuses every function-definition import at every
  // public entry, before any importer state is touched: with the body veto
  // active the importer would still materialize a bodyless target FD, and
  // importDefinitionImpl's hasBodyOrInit assert fires on it.
  if (ObjectOnly)
    return llvm::make_error<IndexError>(index_error_code::failed_import);
  return importDefinitionImpl(FD, Unit);
}

llvm::Expected<const VarDecl *>
CrossTranslationUnitContext::importDefinition(const VarDecl *VD,
                                              ASTUnit *Unit) {
  return importDefinitionImpl(VD, Unit);
}

void CrossTranslationUnitContext::lazyInitImporterSharedSt(
    TranslationUnitDecl *ToTU) {
  if (!ImporterSharedSt)
    ImporterSharedSt = std::make_shared<ASTImporterSharedState>(*ToTU);
}

// The exported marker gates plugins built against the object-only SDK.
extern "C"
#ifdef _WIN32
__declspec(dllexport)
#else
LLVM_EXTERNAL_VISIBILITY
#endif
unsigned clang_codexek_origin_sdk_v1() { return 1; }

llvm::Expected<const VarDecl *>
CrossTranslationUnitContext::importObjectDeclaration(const VarDecl *VD, ASTUnit *Unit) {
  // Stage B1: file-scope C objects and function-scope static locals without
  // any function references. Importing a static-local declaration pulls in
  // its enclosing FunctionDecl as a context declaration (never a body — the
  // body veto stays active for every import from this unit).
  if (!VD || !Unit || &VD->getASTContext() != &Unit->getASTContext() ||
      (!VD->isFileVarDecl() && !VD->isStaticLocal()) ||
      Unit->getASTContext().getLangOpts().CPlusPlus)
    return llvm::make_error<IndexError>(index_error_code::failed_import);
  // ASTImporter can recursively import initializer dependencies. Restrict
  // this entry point to C object graphs without any function references;
  // this prevents incidental function-body imports and leaves the normal
  // importer's cache/body-selection policy untouched for later source calls.
  llvm::SmallPtrSet<const VarDecl *, 16> Seen;
  unsigned Budget = 4096;
  std::function<bool(const Stmt *)> SafeStmt;
  std::function<bool(const VarDecl *)> SafeObject = [&](const VarDecl *V) {
    if (!Seen.insert(V).second) return true;
    if (!Budget-- || (!V->isFileVarDecl() && !V->isStaticLocal())) return false;
    const VarDecl *Definition = nullptr;
    const auto *Init = V->getAnyInitializer(Definition);
    return !Init || SafeStmt(Init);
  };
  SafeStmt = [&](const Stmt *S) {
    if (!S) return true;
    if (!Budget--) return false;
    if (const auto *Ref = dyn_cast<DeclRefExpr>(S)) {
      if (isa<FunctionDecl>(Ref->getDecl())) return false;
      if (const auto *V = dyn_cast<VarDecl>(Ref->getDecl()))
        if (!SafeObject(V)) return false;
    }
    for (const auto *Child : S->children())
      if (!SafeStmt(Child)) return false;
    return true;
  };
  if (!SafeObject(VD))
    return llvm::make_error<IndexError>(index_error_code::failed_import);
  auto Imported = getOrCreateASTImporter(Unit).Import(const_cast<VarDecl *>(VD));
  if (!Imported) return Imported.takeError();
  Context.getParentMapContext().clear();
  return cast<VarDecl>(*Imported);
}

ASTImporter &
CrossTranslationUnitContext::getOrCreateASTImporter(ASTUnit *Unit) {
  ASTContext &From = Unit->getASTContext();

  auto I = ASTUnitImporterMap.find(From.getTranslationUnitDecl());
  if (I != ASTUnitImporterMap.end())
    return *I->second;
  lazyInitImporterSharedSt(Context.getTranslationUnitDecl());
  ASTImporter *NewImporter = new ASTImporter(
      Context, Context.getSourceManager().getFileManager(), From,
      From.getSourceManager().getFileManager(), false, ImporterSharedSt);
  // codeXek RF01-R: candidate selection constrains every body import from
  // this foreign unit — explicit queries and incidental passengers alike.
  NewImporter->setShouldImportFunctionBody(
      [this](const FunctionDecl *FD) { return shouldImportForeignBody(FD); });
  if (Source)
    NewImporter->setShouldImportVariableInitializer(
        [this](const VarDecl *VD) { return shouldImportForeignInitializer(VD); });
  ASTUnitImporterMap[From.getTranslationUnitDecl()].reset(NewImporter);
  return *NewImporter;
}

std::optional<clang::MacroExpansionContext>
CrossTranslationUnitContext::getMacroExpansionContextForSourceLocation(
    const clang::SourceLocation &ToLoc) const {
  // FIXME: Implement: Record such a context for every imported ASTUnit; lookup.
  return std::nullopt;
}

// codeXek DU01: verify that an imported definition (explicitly queried or
// transitively pulled in by another import) is the duplicate-resolution
// winner for THIS caller TU. Bodies of other candidates must not inline —
// their use would make diagnostics depend on import order.
bool CrossTranslationUnitContext::isChosenCandidate(const Decl *D) const {
  return isChosenCandidateForCall(D, nullptr, {});
}

bool CrossTranslationUnitContext::isChosenCandidateForCall(
    const Decl *D, const Decl *Caller, SourceLocation CallLoc) const {
  if (Source) {
    const auto *FD = dyn_cast<FunctionDecl>(D);
    const auto *File = FD ? Source->origin(FD) : nullptr;
    const auto At = Source->site(Caller, CallLoc);
    const auto USR = getLookupName(D).value_or("");
    if (hasError(D)) {
      Source->record("body-check", {{"usr", USR}, {"caller", At.identity()},
                                    {"result", "body-import-error"}});
      return false;
    }
    if (!File || !FD->isExternallyVisible()) {
      const auto *CallerFD = dyn_cast_or_null<FunctionDecl>(Caller);
      const auto *CallerFile = CallerFD ? Source->origin(CallerFD) : nullptr;
      const bool Allowed = File && CallerFile && *File == *CallerFile;
      Source->record("body-check", {{"usr", USR}, {"caller", At.identity()},
                                     {"result", Allowed ? "local-to-donor"
                                                        : "body-provenance-unavailable"}});
      return Allowed;
    }
    return Source->select(*FD, USR, At, "body-check", File).has_value();
  }
  if (hasError(D))
    return false;
  const SourceManager &SM = Context.getSourceManager();
  const std::optional<std::string> LookupName = getLookupName(D);
  if (!LookupName)
    return true;
  StringRef CallerSource;
  if (auto MainFile = SM.getFileEntryRefForID(SM.getMainFileID()))
    CallerSource = MainFile->getName();
  // RF01-M: macro-generated definitions carry the macro-expansion location;
  // resolve the spelling through it so the comparison uses the candidate's
  // actual file. A location that still yields no file cannot be attributed
  // to any candidate — never gate on it.
  StringRef DefinitionFile = SM.getFilename(SM.getExpansionLoc(D->getLocation()));
  if (DefinitionFile.empty())
    return true;
  return ASTStorage.isChosenCandidate(*LookupName, CallerSource,
                                      DefinitionFile);
}

// codeXek RF01-R: unified candidate selection constrains imports. Every
// foreign function body — the one this TU explicitly queries and any that
// rides along with another import — may enter the analyzed AST only if it
// belongs to the candidate this caller's duplicate resolution chooses.
// A non-chosen body is imported as a declaration only (merged into the
// redeclaration chain, parameters and type intact), so it cannot occupy
// the chosen definition's place; the chosen body loads on demand through
// the normal getCrossTUDefinition path. Diagnostics therefore never depend
// on import order. Single-candidate and non-indexed functions never gate;
// index errors never gate (they are reported through the lookup path).
bool CrossTranslationUnitContext::shouldImportForeignBody(
    const FunctionDecl *FromFD) {
  if (ObjectOnly) return false;
  if (Source) {
    auto *Import = Source->Importing;
    if (!Import)
      return false;
    // C1: a serialized invalid declaration never yields a usable body.
    // Record the withholding so the observation stream distinguishes it
    // from load and candidate failures.
    if (FromFD->isInvalidDecl()) {
      const auto At = Source->importSite(Import->File, Import->Requested);
      Source->record("body-rejected", {{"usr", getLookupName(FromFD).value_or("")},
                                       {"caller", At.identity()},
                                       {"result", "body-contains-errors"}});
      return false;
    }
    auto Importer = ASTUnitImporterMap.find(FromFD->getTranslationUnitDecl());
    if (Importer == ASTUnitImporterMap.end())
      return false;
    const auto *To = dyn_cast_or_null<FunctionDecl>(
        Importer->second->GetAlreadyImportedOrNull(FromFD));
    if (To && To->hasBody())
      return false;
    if (FromFD != Import->Requested) {
      const auto At = Source->importSite(Import->File, Import->Requested);
      const auto USR = getLookupName(FromFD).value_or("");
      if (FromFD->isExternallyVisible()) {
        auto Choice = Source->select(*FromFD, USR, At, "body-gate", &Import->File);
        if (!Choice)
          return false;
        if (!Source->verifyDefinition(*FromFD, USR, *Choice)) {
          Source->record("body-rejected", {{"usr", USR}, {"caller", At.identity()},
                                          {"result", "definition-evidence-mismatch"}});
          return false;
        }
      } else {
        Source->record("body-gate", {{"usr", USR}, {"caller", At.identity()},
                                     {"required", Import->File.identity()},
                                     {"result", "local-to-donor"}});
      }
    }
    // C1: function-level admission. A recovered donor admits exactly the
    // bodies verified usable at preparation time; everything else keeps the
    // declaration only. The decision is recorded so the observation stream
    // distinguishes withheld bodies from load or candidate failures.
    if (!Source->admitBody(FromFD, Import->File)) {
      const auto At = Source->importSite(Import->File, Import->Requested);
      Source->record("body-rejected", {{"usr", getLookupName(FromFD).value_or("")},
                                       {"caller", At.identity()},
                                       {"result", "body-not-admitted"}});
      return false;
    }
    // C1: structural safety net on the deserialized AST itself. Clean
    // (error-free) donors pass unchanged; a body carrying invalid nodes,
    // recovery expressions or an unresolved goto is withheld even when no
    // admitted-body evidence was supplied for its donor.
    if (!usableFunctionBody(FromFD)) {
      const auto At = Source->importSite(Import->File, Import->Requested);
      Source->record("body-rejected", {{"usr", getLookupName(FromFD).value_or("")},
                                       {"caller", At.identity()},
                                       {"result", "body-contains-errors"}});
      return false;
    }
    Import->Bodies.push_back(FromFD);
    return true;
  }
  const std::optional<std::string> LookupName = getLookupName(FromFD);
  if (!LookupName)
    return true;
  const SourceManager &FromSM = FromFD->getASTContext().getSourceManager();
  // RF01-M: same expansion-location rule on the import gate — a
  // macro-generated definition must be attributed to its expansion file,
  // and an unattributable location never gates.
  StringRef DefinitionFile =
      FromSM.getFilename(FromSM.getExpansionLoc(FromFD->getLocation()));
  if (DefinitionFile.empty())
    return true;
  StringRef CallerSource;
  if (auto MainFile = Context.getSourceManager().getFileEntryRefForID(
          Context.getSourceManager().getMainFileID()))
    CallerSource = MainFile->getName();
  return ASTStorage.mayImportBody(*LookupName, CallerSource, DefinitionFile);
}

bool CrossTranslationUnitContext::isImportedAsNew(const Decl *ToDecl) const {
  if (Source)
    if (const auto *FD = dyn_cast<FunctionDecl>(ToDecl))
      if (Source->origin(FD))
        return true;
  if (!ImporterSharedSt)
    return false;
  return ImporterSharedSt->isNewDecl(const_cast<Decl *>(ToDecl));
}

bool CrossTranslationUnitContext::shouldImportForeignInitializer(
    const VarDecl *FromVD) {
  if (FromVD->isInvalidDecl())
    return false;
  if (!FromVD->isExternallyVisible())
    return true;
  const auto *Import = Source->Importing;
  if (!Import)
    return false;
  if (FromVD == Import->Requested)
    return true;

  // The entry's AST holds a single global storage binding. Use the same
  // entry-based selection as an explicit external variable query, including
  // when a function nested in a donor refers to the variable.
  const auto At = Source->site(nullptr, {});
  const auto USR = getLookupName(FromVD).value_or("");
  auto Choice = Source->select(*FromVD, USR, At, "initializer-gate", &Import->File);
  if (!Choice)
    return false;
  if (Source->verifyDefinition(*FromVD, USR, *Choice))
    return true;
  Source->record("initializer-rejected", {{"usr", USR}, {"caller", At.identity()},
                                           {"artifact", Import->File.identity()},
                                           {"result", "definition-evidence-mismatch"}});
  return false;
}

void CrossTranslationUnitContext::noteSourceCTUBodyEntry(
    const Decl *D, const Decl *Caller, SourceLocation CallLoc) {
  if (!Source)
    return;
  const auto *FD = dyn_cast<FunctionDecl>(D);
  if (const auto *File = FD ? Source->origin(FD) : nullptr)
    Source->record("body-entered", {{"usr", getLookupName(D).value_or("")},
                                    {"caller", Source->site(Caller, CallLoc).identity()},
                                    {"artifact", File->identity()}});
}

bool CrossTranslationUnitContext::hasError(const Decl *ToDecl) const {
  if (!ImporterSharedSt)
    return false;
  return static_cast<bool>(
      ImporterSharedSt->getImportDeclErrorIfAny(const_cast<Decl *>(ToDecl)));
}

} // namespace cross_tu
} // namespace clang
