//===-- CxAnalysisConfig.h - codexek analysis run configuration -*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// codexek private protocol: the versioned analysis run configuration that
// `cx` publishes next to the sealed Clang engine and passes via the private
// driver option `--cx-analysis-config <task.json>`.
//
//   shared config (analysis-<sha>.json): frozen checker sequence, analyzer
//   budget/recovery settings and plugin modules.
//   task config (task-<sha256>.json): the shared reference (path + digest),
//   action, working directory, source, ordered compiler arguments, per-task
//   overrides and output destination.
//
// The reader deliberately does not use llvm/Support/JSON.h: this protocol is
// closed and versioned, and every field, duplicate JSON key and type must be
// rejected explicitly instead of silently taking the last duplicate value.
//
//===----------------------------------------------------------------------===//

#ifndef CLANG_CXANALYSISCONFIG_CXANALYSISCONFIG_H
#define CLANG_CXANALYSISCONFIG_CXANALYSISCONFIG_H

#include "llvm/ADT/StringRef.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/VirtualFileSystem.h"

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace clang {
namespace cxconfig {

/// Current schema version of the configuration protocol. Bump together with
/// the product-side writer; readers reject every other version.
constexpr int64_t SchemaVersion = 1;

/// One entry of the frozen checker/package enable-disable sequence. The
/// sequence keeps its order: Clang applies the language/target defaults
/// first, then this sequence, and the registry validates names afterwards.
struct CheckerDirective {
  std::string Name;
  bool Enabled;
};

/// A plugin module resolved by the product. Loaded in array order; modules
/// that only register checkers omit the frontend `action`.
struct PluginSpec {
  std::string Id;
  std::string Library;
  std::string Action;
  bool HasAction = false;
  bool Primary = false;
};

/// Analyzer settings shared by a whole run. Fields are optional: missing
/// fields keep the defaults of the consuming action.
struct SharedAnalyzerSettings {
  std::optional<uint64_t> MaxNodes;
  std::optional<bool> AnalyzeHeaders;
  std::optional<bool> CheckerErrorRecover;
  std::optional<bool> SuppressNullReturnPaths;
};

struct SharedConfig {
  std::vector<CheckerDirective> Checkers;
  SharedAnalyzerSettings Analyzer;
  std::vector<PluginSpec> Plugins;
};

/// Per-task analyzer overrides. Overridable fields replace the shared value;
/// fields absent here keep the shared (or action-default) value.
struct TaskAnalyzerSettings {
  std::optional<bool> TolerateSourceErrors;
  std::optional<uint64_t> MaxNodes;
  std::optional<bool> AnalyzeHeaders;
  std::optional<bool> CheckerErrorRecover;
  std::optional<bool> SuppressNullReturnPaths;
};

/// Arguments passed directly to the plugin in the order supplied by the task.
using PluginArguments = std::vector<std::string>;

struct TaskConfig {
  std::string SharedPath;
  std::string SharedSha256; // lowercase hex sha256 of the shared file bytes
  std::string Action;       // analyze | syntax_only | preprocess | emit_ast
  std::string Cwd;
  std::string Source;
  std::vector<std::string> CompilerArguments;
  TaskAnalyzerSettings Analyzer;
  std::vector<std::pair<std::string, PluginArguments>> PluginSettings;
  std::optional<bool> CtuEnabled;
  std::string CtuDirectory, CtuIndex, CtuClosure;
  std::optional<uint64_t> CtuImportLimit, CtuCppImportLimit;
  std::string KbModel, KbInlineModel, RecoveryOutput;
  std::vector<std::pair<std::string, std::string>> AnalyzerOptions;
  bool DriverManaged = false;
  std::string OutputFormat;
  std::string OutputPath;
  // C1: emit an AST even when the TU carries compilable errors. Only valid
  // with action=emit_ast + format=ast; the control block records the error
  // bit so readers without the matching opt-in still refuse the file.
  std::optional<bool> AllowAstWithErrors;
};

/// Task config plus the shared config it references, both validated and
/// digest-checked.
struct AnalysisConfig {
  TaskConfig Task;
  SharedConfig Shared;
};

/// Parses a shared configuration document. Rejects every schema violation
/// (version, duplicate keys, unknown fields, wrong types) and returns a
/// descriptive error.
llvm::Expected<SharedConfig> parseSharedConfig(llvm::StringRef Text);

/// Parses a task configuration document with the same strictness. Does not
/// load or digest-check the referenced shared file.
llvm::Expected<TaskConfig> parseTaskConfig(llvm::StringRef Text);

/// Loads the task configuration from \p TaskPath. Managed tasks are verified
/// against the digest in their filename. The shared configuration is verified
/// against the digest in the task's shared reference.
llvm::Expected<AnalysisConfig>
loadAnalysisConfig(llvm::StringRef TaskPath, llvm::vfs::FileSystem &VFS);

/// Same, from already-resolved documents, used when the caller owns the file
/// bytes (e.g. the cc1 path which also wants the digest check).
llvm::Expected<AnalysisConfig>
loadAnalysisConfig(std::unique_ptr<llvm::MemoryBuffer> TaskBuffer,
                   llvm::vfs::FileSystem &VFS);

} // namespace cxconfig
} // namespace clang

#endif // CLANG_CXANALYSISCONFIG_CXANALYSISCONFIG_H
