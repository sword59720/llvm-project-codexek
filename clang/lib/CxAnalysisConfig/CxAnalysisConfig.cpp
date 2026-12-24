//===-- CxAnalysisConfig.cpp - codexek analysis run configuration --------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// Strict reader for the codexek analysis run configuration protocol.
// Every field, duplicate JSON key and type is rejected explicitly; the
// shared file bytes are digest-checked before parsing.
//
//===----------------------------------------------------------------------===//

#include "clang/CxAnalysisConfig/CxAnalysisConfig.h"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/STLExtras.h"
#include "llvm/ADT/ScopeExit.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/Twine.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/SHA256.h"
#include "llvm/Support/Path.h"

#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <utility>
#include <vector>

using namespace llvm;
using namespace clang::cxconfig;

namespace {

//===----------------------------------------------------------------------===//
// Generic JSON subset value tree
//===----------------------------------------------------------------------===//

struct Node {
  enum class Kind { String, Bool, Number, Array, Object };
  Kind K = Kind::Bool;
  bool BoolVal = false;
  int64_t Num = 0;
  std::string Str;
  std::vector<Node> Arr;
  std::vector<std::pair<std::string, Node>> Obj; // insertion order preserved
  size_t Off = 0;                                // value start, for diagnostics
};

bool isAsciiDigit(char C) { return C >= '0' && C <= '9'; }

bool isAsciiAlpha(char C) {
  return (C >= 'a' && C <= 'z') || (C >= 'A' && C <= 'Z');
}

bool isHexDigit(char C) {
  return isAsciiDigit(C) || (C >= 'a' && C <= 'f') || (C >= 'A' && C <= 'F');
}

int hexDigitValue(char C) {
  if (C >= '0' && C <= '9')
    return C - '0';
  if (C >= 'a' && C <= 'f')
    return C - 'a' + 10;
  return C - 'A' + 10;
}

Error fail(const Twine &Msg) {
  return createStringError(inconvertibleErrorCode(), Msg);
}

//===----------------------------------------------------------------------===//
// JSON subset parser
//
// Strings (with the full escape set, including surrogate pairs), booleans,
// integers, arrays and objects. Fractional/exponential numbers, null, raw
// control characters and duplicate object keys are rejected. This is
// deliberately not llvm/Support/JSON.h, which silently keeps the last
// duplicate key.
//===----------------------------------------------------------------------===//

void encodeUtf8(std::string &Out, unsigned Code) {
  if (Code < 0x80) {
    Out.push_back(static_cast<char>(Code));
    return;
  }
  if (Code < 0x800) {
    Out.push_back(static_cast<char>(0xC0 | (Code >> 6)));
    Out.push_back(static_cast<char>(0x80 | (Code & 0x3F)));
    return;
  }
  if (Code < 0x10000) {
    Out.push_back(static_cast<char>(0xE0 | (Code >> 12)));
    Out.push_back(static_cast<char>(0x80 | ((Code >> 6) & 0x3F)));
    Out.push_back(static_cast<char>(0x80 | (Code & 0x3F)));
    return;
  }
  Out.push_back(static_cast<char>(0xF0 | (Code >> 18)));
  Out.push_back(static_cast<char>(0x80 | ((Code >> 12) & 0x3F)));
  Out.push_back(static_cast<char>(0x80 | ((Code >> 6) & 0x3F)));
  Out.push_back(static_cast<char>(0x80 | (Code & 0x3F)));
}

class Parser {
public:
  explicit Parser(StringRef Text) : Text(Text) {}

  Expected<Node> parseDocument() {
    skipWs();
    if (Pos >= Text.size())
      return failAt("empty document");
    Node Root;
    if (Error E = parseValue(Root))
      return E;
    skipWs();
    if (Pos != Text.size())
      return failAt("trailing content after top-level value");
    return std::move(Root);
  }

private:
  StringRef Text;
  size_t Pos = 0;
  unsigned Depth = 0;

  Error failAt(const Twine &Msg) {
    return fail(Msg + " (offset " + Twine(Pos) + ")");
  }

  bool at(char C) const { return Pos < Text.size() && Text[Pos] == C; }

  void skipWs() {
    while (Pos < Text.size() && (Text[Pos] == ' ' || Text[Pos] == '\t' ||
                                 Text[Pos] == '\r' || Text[Pos] == '\n'))
      ++Pos;
  }

  /// Matches a keyword only if it is not followed by an identifier character,
  /// so that e.g. "truex" does not parse as the literal "true".
  bool tryConsumeLiteral(StringRef Word) {
    if (!Text.substr(Pos).starts_with(Word))
      return false;
    size_t End = Pos + Word.size();
    if (End < Text.size() &&
        (isAsciiDigit(Text[End]) || isAsciiAlpha(Text[End]) ||
         Text[End] == '_'))
      return false;
    Pos = End;
    return true;
  }

  Error parseValue(Node &Out);
  Error parseArray(Node &Out);
  Error parseObject(Node &Out);
  Error parseString(std::string &Out);
  Error parseNumber(Node &Out);
};

Error Parser::parseString(std::string &Out) {
  if (Pos >= Text.size())
    return fail("unexpected end of input");
  if (!at('"'))
    return failAt("expected string");
  ++Pos;
  Out.clear();
  while (true) {
    if (Pos >= Text.size())
      return failAt("unterminated string");
    char C = Text[Pos];
    if (C == '"') {
      ++Pos;
      return Error::success();
    }
    if (C == '\\') {
      ++Pos;
      if (Pos >= Text.size())
        return failAt("unterminated escape");
      char Esc = Text[Pos++];
      switch (Esc) {
      case '"':
        Out.push_back('"');
        break;
      case '\\':
        Out.push_back('\\');
        break;
      case '/':
        Out.push_back('/');
        break;
      case 'b':
        Out.push_back('\b');
        break;
      case 'f':
        Out.push_back('\f');
        break;
      case 'n':
        Out.push_back('\n');
        break;
      case 'r':
        Out.push_back('\r');
        break;
      case 't':
        Out.push_back('\t');
        break;
      case 'u': {
        unsigned Code = 0;
        for (int I = 0; I < 4; ++I) {
          if (Pos >= Text.size() || !isHexDigit(Text[Pos]))
            return failAt("expected 4 hex digits in \\u escape");
          Code = Code * 16 + hexDigitValue(Text[Pos++]);
        }
        if (Code == 0)
          return failAt("\\u0000 (NUL) is not allowed in strings");
        if (Code >= 0xDC00 && Code <= 0xDFFF)
          return failAt("lone low surrogate in \\u escape");
        if (Code >= 0xD800 && Code <= 0xDBFF) {
          if (!Text.substr(Pos).starts_with("\\u"))
            return failAt("unmatched high surrogate in \\u escape");
          Pos += 2;
          unsigned Low = 0;
          for (int I = 0; I < 4; ++I) {
            if (Pos >= Text.size() || !isHexDigit(Text[Pos]))
              return failAt("expected 4 hex digits in \\u escape");
            Low = Low * 16 + hexDigitValue(Text[Pos++]);
          }
          if (Low < 0xDC00 || Low > 0xDFFF)
            return failAt("unmatched high surrogate in \\u escape");
          Code = 0x10000 + ((Code - 0xD800) << 10) + (Low - 0xDC00);
        }
        encodeUtf8(Out, Code);
        break;
      }
      default:
        return failAt(std::string("invalid escape '\\") + Esc + "'");
      }
      continue;
    }
    if (static_cast<unsigned char>(C) < 0x20)
      return failAt("raw control character in string");
    Out.push_back(C);
    ++Pos;
  }
}

Error Parser::parseArray(Node &Out) {
  ++Pos; // '['
  Out.K = Node::Kind::Array;
  Out.Off = Pos - 1;
  skipWs();
  if (at(']')) {
    ++Pos;
    return Error::success();
  }
  while (true) {
    Node Elem;
    if (Error E = parseValue(Elem))
      return E;
    Out.Arr.push_back(std::move(Elem));
    skipWs();
    if (at(',')) {
      ++Pos;
      continue;
    }
    if (at(']')) {
      ++Pos;
      return Error::success();
    }
    return failAt("expected ',' or ']' in array");
  }
}

Error Parser::parseObject(Node &Out) {
  ++Pos; // '{'
  Out.K = Node::Kind::Object;
  Out.Off = Pos - 1;
  skipWs();
  if (at('}')) {
    ++Pos;
    return Error::success();
  }
  while (true) {
    skipWs();
    std::string Key;
    if (Error E = parseString(Key))
      return E;
    for (const auto &KV : Out.Obj)
      if (StringRef(KV.first) == Key)
        return failAt("duplicate JSON key '" + Key + "'");
    skipWs();
    if (!at(':'))
      return failAt("expected ':' after object key");
    ++Pos;
    Node Val;
    if (Error E = parseValue(Val))
      return E;
    Out.Obj.emplace_back(std::move(Key), std::move(Val));
    skipWs();
    if (at(',')) {
      ++Pos;
      continue;
    }
    if (at('}')) {
      ++Pos;
      return Error::success();
    }
    return failAt("expected ',' or '}' in object");
  }
}

Error Parser::parseNumber(Node &Out) {
  size_t Start = Pos;
  bool Negative = false;
  if (at('-')) {
    Negative = true;
    ++Pos;
  }
  if (Pos >= Text.size() || !isAsciiDigit(Text[Pos]))
    return failAt("expected value (string, boolean, integer, array or object)");
  if (Text[Pos] == '0' && Pos + 1 < Text.size() && isAsciiDigit(Text[Pos + 1]))
    return failAt("leading zeros are not allowed in JSON numbers");
  while (Pos < Text.size() && isAsciiDigit(Text[Pos]))
    ++Pos;
  if (Pos < Text.size() &&
      (Text[Pos] == '.' || Text[Pos] == 'e' || Text[Pos] == 'E'))
    return failAt("fractional or exponential numbers are not part of this "
                  "protocol; use integers");
  uint64_t Magnitude = 0;
  bool Overflow = false;
  for (size_t I = Negative ? Start + 1 : Start; I < Pos; ++I) {
    uint64_t Digit = Text[I] - '0';
    if (Magnitude > (UINT64_MAX - Digit) / 10)
      Overflow = true;
    Magnitude = Magnitude * 10 + Digit;
  }
  const uint64_t Int64Max = static_cast<uint64_t>(INT64_MAX);
  if (Overflow || Magnitude > (Negative ? Int64Max + 1 : Int64Max))
    return fail("integer out of range (offset " + Twine(Start) + ")");
  Out.K = Node::Kind::Number;
  if (Negative)
    Out.Num = Magnitude == Int64Max + 1 ? INT64_MIN
                                        : -static_cast<int64_t>(Magnitude);
  else
    Out.Num = static_cast<int64_t>(Magnitude);
  return Error::success();
}

Error Parser::parseValue(Node &Out) {
  // A damaged or hostile document must fail as a configuration error, not
  // as a stack overflow, so recursion is bounded (protocol documents are
  // flat schemas; 16 levels of nesting are already far more than needed).
  constexpr unsigned MaxNestingDepth = 16;
  if (Depth >= MaxNestingDepth)
    return failAt("nesting too deep");
  ++Depth;
  auto PopDepth = llvm::scope_exit([this] { --Depth; });
  skipWs();
  Out.Off = Pos;
  if (at('"')) {
    Out.K = Node::Kind::String;
    return parseString(Out.Str);
  }
  if (at('{'))
    return parseObject(Out);
  if (at('['))
    return parseArray(Out);
  if (tryConsumeLiteral("true")) {
    Out.K = Node::Kind::Bool;
    Out.BoolVal = true;
    return Error::success();
  }
  if (tryConsumeLiteral("false")) {
    Out.K = Node::Kind::Bool;
    Out.BoolVal = false;
    return Error::success();
  }
  if (Text.substr(Pos).starts_with("null"))
    return failAt("null is not part of this protocol");
  return parseNumber(Out);
}

//===----------------------------------------------------------------------===//
// Field extraction helpers (every violation names its field path)
//===----------------------------------------------------------------------===//

const Node *getField(const Node &Obj, StringRef Key) {
  for (const auto &KV : Obj.Obj)
    if (StringRef(KV.first) == Key)
      return &KV.second;
  return nullptr;
}

Error rejectUnknownFields(const Node &N, const Twine &Path,
                          ArrayRef<StringRef> Allowed) {
  for (const auto &KV : N.Obj)
    if (!llvm::is_contained(Allowed, StringRef(KV.first)))
      return fail(Path + ": unknown field '" + KV.first + "' (offset " +
                  Twine(KV.second.Off) + ")");
  return Error::success();
}

Error typeErr(const Twine &Path, const Node &N, const Twine &Want) {
  return fail(Path + ": expected " + Want + " (offset " + Twine(N.Off) + ")");
}

Error requireObject(const Node &N, const Twine &Path) {
  if (N.K != Node::Kind::Object)
    return typeErr(Path, N, "object");
  return Error::success();
}

Error readBool(const Node &N, const Twine &Path, bool &Out) {
  if (N.K != Node::Kind::Bool)
    return typeErr(Path, N, "boolean");
  Out = N.BoolVal;
  return Error::success();
}

Error readOptBool(const Node &N, const Twine &Path,
                  std::optional<bool> &Out) {
  bool Val = false;
  if (Error E = readBool(N, Path, Val))
    return E;
  Out = Val;
  return Error::success();
}

Error readString(const Node &N, const Twine &Path, std::string &Out) {
  if (N.K != Node::Kind::String)
    return typeErr(Path, N, "string");
  Out = N.Str;
  return Error::success();
}

Error readNonEmptyString(const Node &N, const Twine &Path,
                         std::string &Out) {
  if (Error E = readString(N, Path, Out))
    return E;
  if (Out.empty())
    return fail(Path + ": must not be empty (offset " + Twine(N.Off) + ")");
  return Error::success();
}

Error readUint64(const Node &N, const Twine &Path, uint64_t &Out) {
  if (N.K != Node::Kind::Number || N.Num < 0)
    return typeErr(Path, N, "non-negative integer");
  Out = static_cast<uint64_t>(N.Num);
  return Error::success();
}

Error readOptUint64(const Node &N, const Twine &Path,
                    std::optional<uint64_t> &Out) {
  uint64_t Val = 0;
  if (Error E = readUint64(N, Path, Val))
    return E;
  if (Val > std::numeric_limits<unsigned>::max())
    return fail(Path + ": exceeds the analyzer unsigned range");
  Out = Val;
  return Error::success();
}

bool isAbsolutePath(StringRef Path) {
  if (Path.empty())
    return false;
  if (Path.front() == '/')
    return true;
  // Windows: a drive letter only counts with a separator right after
  // ("X:\dir" / "X:/dir"); "X:relative" and "x/main.c" are drive-relative
  // and rejected. UNC paths keep the leading double separator.
  if (Path.size() >= 3 && isAsciiAlpha(Path[0]) && Path[1] == ':' &&
      (Path[2] == '/' || Path[2] == '\\'))
    return true;
  if (Path.starts_with("\\\\"))
    return true;
  return false;
}

Error readAbsolutePath(const Node &N, const Twine &Path, std::string &Out) {
  if (Error E = readNonEmptyString(N, Path, Out))
    return E;
  if (!isAbsolutePath(Out))
    return fail(Path + ": must be an absolute path (offset " + Twine(N.Off) +
                ")");
  return Error::success();
}

/// Reads a sha256 digest, normalized to lowercase hex.
Error readSha256(const Node &N, const Twine &Path, std::string &Out) {
  std::string Hex;
  if (Error E = readNonEmptyString(N, Path, Hex))
    return E;
  for (char &C : Hex)
    if (C >= 'A' && C <= 'Z')
      C = static_cast<char>(C - 'A' + 'a');
  if (Hex.size() != 64 ||
      !llvm::all_of(StringRef(Hex), [](char C) { return isHexDigit(C); }))
    return fail(Path + ": must be 64 hexadecimal characters (offset " +
                Twine(N.Off) + ")");
  Out = std::move(Hex);
  return Error::success();
}

Error parseSchemaVersion(const Node &Root, const Twine &Path) {
  const Node *V = getField(Root, "schema_version");
  if (!V)
    return fail(Path + ": missing 'schema_version'");
  if (V->K != Node::Kind::Number || V->Num < 0)
    return typeErr(Path + ".schema_version", *V, "non-negative integer");
  if (V->Num != SchemaVersion)
    return fail(Path + ".schema_version: unsupported version " +
                Twine(V->Num) + ", expected " + Twine(SchemaVersion) +
                " (offset " + Twine(V->Off) + ")");
  return Error::success();
}

//===----------------------------------------------------------------------===//
// Shared config schema
//===----------------------------------------------------------------------===//

Error parseCheckerArray(const Node &N, const Twine &Path,
                        std::vector<CheckerDirective> &Out) {
  if (N.K != Node::Kind::Array)
    return typeErr(Path, N, "array");
  Out.clear();
  Out.reserve(N.Arr.size());
  for (size_t I = 0; I < N.Arr.size(); ++I) {
    const Node &Entry = N.Arr[I];
    std::string EP = (Path + "[" + Twine(I) + "]").str();
    if (Error E = requireObject(Entry, EP))
      return E;
    static constexpr StringRef Allowed[] = {"name", "enabled"};
    if (Error E = rejectUnknownFields(Entry, EP, Allowed))
      return E;
    const Node *Name = getField(Entry, "name");
    if (!Name)
      return fail(EP + ": missing 'name'");
    const Node *Enabled = getField(Entry, "enabled");
    if (!Enabled)
      return fail(EP + ": missing 'enabled'");
    CheckerDirective Directive;
    if (Error E = readNonEmptyString(*Name, EP + ".name", Directive.Name))
      return E;
    if (Error E = readBool(*Enabled, EP + ".enabled", Directive.Enabled))
      return E;
    Out.push_back(std::move(Directive));
  }
  return Error::success();
}

Error parsePluginArray(const Node &N, const Twine &Path,
                       std::vector<PluginSpec> &Out) {
  if (N.K != Node::Kind::Array)
    return typeErr(Path, N, "array");
  Out.clear();
  Out.reserve(N.Arr.size());
  for (size_t I = 0; I < N.Arr.size(); ++I) {
    const Node &Entry = N.Arr[I];
    std::string EP = (Path + "[" + Twine(I) + "]").str();
    if (Error E = requireObject(Entry, EP))
      return E;
    static constexpr StringRef Allowed[] = {"id", "library", "action", "primary"};
    if (Error E = rejectUnknownFields(Entry, EP, Allowed))
      return E;
    const Node *Id = getField(Entry, "id");
    if (!Id)
      return fail(EP + ": missing 'id'");
    const Node *Library = getField(Entry, "library");
    if (!Library)
      return fail(EP + ": missing 'library'");
    PluginSpec Plugin;
    if (Error E = readNonEmptyString(*Id, EP + ".id", Plugin.Id))
      return E;
    if (Error E = readAbsolutePath(*Library, EP + ".library", Plugin.Library))
      return E;
    if (const Node *Action = getField(Entry, "action")) {
      if (Error E = readNonEmptyString(*Action, EP + ".action", Plugin.Action))
        return E;
      Plugin.HasAction = true;
    }
    if (const Node *Primary = getField(Entry, "primary"))
      if (Error E = readBool(*Primary, EP + ".primary", Plugin.Primary))
        return E;
    if (Plugin.Primary && !Plugin.HasAction)
      return fail(EP + ": primary plugin requires an action");
    Out.push_back(std::move(Plugin));
  }
  return Error::success();
}

Error parseSharedAnalyzer(const Node &N, const Twine &Path,
                          SharedAnalyzerSettings &Out) {
  if (Error E = requireObject(N, Path))
    return E;
  static constexpr StringRef Allowed[] = {
      "max_nodes", "analyze_headers", "checker_error_recover",
      "suppress_null_return_paths"};
  if (Error E = rejectUnknownFields(N, Path, Allowed))
    return E;
  if (const Node *V = getField(N, "max_nodes"))
    if (Error E = readOptUint64(*V, Path + ".max_nodes", Out.MaxNodes))
      return E;
  if (const Node *V = getField(N, "analyze_headers"))
    if (Error E = readOptBool(*V, Path + ".analyze_headers", Out.AnalyzeHeaders))
      return E;
  if (const Node *V = getField(N, "checker_error_recover"))
    if (Error E =
            readOptBool(*V, Path + ".checker_error_recover",
                        Out.CheckerErrorRecover))
      return E;
  if (const Node *V = getField(N, "suppress_null_return_paths"))
    if (Error E = readOptBool(*V, Path + ".suppress_null_return_paths",
                              Out.SuppressNullReturnPaths))
      return E;
  return Error::success();
}

Expected<SharedConfig> mapSharedConfig(const Node &Root) {
  const StringRef Path = "shared config";
  if (Error E = requireObject(Root, Path))
    return E;
  static constexpr StringRef Allowed[] = {"schema_version", "checkers",
                                          "analyzer", "plugins"};
  if (Error E = rejectUnknownFields(Root, Path, Allowed))
    return E;
  if (Error E = parseSchemaVersion(Root, Path))
    return E;
  const Node *Checkers = getField(Root, "checkers");
  if (!Checkers)
    return fail(Path + ": missing 'checkers'");
  SharedConfig Out;
  if (Error E =
          parseCheckerArray(*Checkers, Path + ".checkers", Out.Checkers))
    return E;
  if (const Node *An = getField(Root, "analyzer"))
    if (Error E = parseSharedAnalyzer(*An, Path + ".analyzer", Out.Analyzer))
      return E;
  if (const Node *Pl = getField(Root, "plugins"))
    if (Error E = parsePluginArray(*Pl, Path + ".plugins", Out.Plugins))
      return E;
  return std::move(Out);
}

//===----------------------------------------------------------------------===//
// Task config schema
//===----------------------------------------------------------------------===//

Error parseTaskAnalyzer(const Node &N, const Twine &Path,
                        TaskAnalyzerSettings &Out) {
  if (Error E = requireObject(N, Path))
    return E;
  static constexpr StringRef Allowed[] = {
      "tolerate_source_errors", "max_nodes", "analyze_headers",
      "checker_error_recover", "suppress_null_return_paths"};
  if (Error E = rejectUnknownFields(N, Path, Allowed))
    return E;
  if (const Node *V = getField(N, "tolerate_source_errors"))
    if (Error E = readOptBool(*V, Path + ".tolerate_source_errors",
                              Out.TolerateSourceErrors))
      return E;
  if (const Node *V = getField(N, "max_nodes"))
    if (Error E = readOptUint64(*V, Path + ".max_nodes", Out.MaxNodes))
      return E;
  if (const Node *V = getField(N, "analyze_headers"))
    if (Error E = readOptBool(*V, Path + ".analyze_headers", Out.AnalyzeHeaders))
      return E;
  if (const Node *V = getField(N, "checker_error_recover"))
    if (Error E =
            readOptBool(*V, Path + ".checker_error_recover",
                        Out.CheckerErrorRecover))
      return E;
  if (const Node *V = getField(N, "suppress_null_return_paths"))
    if (Error E = readOptBool(*V, Path + ".suppress_null_return_paths",
                              Out.SuppressNullReturnPaths))
      return E;
  return Error::success();
}

Error parsePluginSettings(const Node &N, const Twine &Path, TaskConfig &Out) {
  if (Error E = requireObject(N, Path))
    return E;
  // Entry names and inner keys are plugin parameters: any key is allowed,
  // every value must be a string, and both orders are preserved.
  for (const auto &Entry : N.Obj) {
    std::string EP = (Path + "[" + Entry.first + "]").str();
    PluginArguments Args;
    if (Entry.second.K == Node::Kind::Array) {
      for (const Node &Argument : Entry.second.Arr) {
        std::string Value;
        if (Error E = readString(Argument, EP, Value))
          return E;
        Args.push_back(std::move(Value));
      }
    } else {
      if (Error E = requireObject(Entry.second, EP))
        return E;
      for (const auto &KV : Entry.second.Obj) {
        std::string Value;
        if (Error E = readString(KV.second, EP + "[" + KV.first + "]", Value))
          return E;
        Args.push_back(KV.first + "=" + Value);
      }
    }
    Out.PluginSettings.emplace_back(Entry.first, std::move(Args));
  }
  return Error::success();
}

Expected<TaskConfig> mapTaskConfig(const Node &Root) {
  const StringRef Path = "task config";
  if (Error E = requireObject(Root, Path))
    return E;
  static constexpr StringRef Allowed[] = {
      "schema_version", "shared", "action", "cwd", "source",
      "compiler_arguments", "driver_managed", "analyzer", "analyzer_options",
      "plugin_settings", "ctu", "kb", "output"};
  if (Error E = rejectUnknownFields(Root, Path, Allowed))
    return E;
  if (Error E = parseSchemaVersion(Root, Path))
    return E;
  TaskConfig Out;

  const Node *Shared = getField(Root, "shared");
  if (!Shared)
    return fail(Path + ": missing 'shared'");
  if (Error E = requireObject(*Shared, Path + ".shared"))
    return E;
  static constexpr StringRef SharedAllowed[] = {"path", "sha256"};
  if (Error E = rejectUnknownFields(*Shared, Path + ".shared", SharedAllowed))
    return E;
  const Node *SPath = getField(*Shared, "path");
  if (!SPath)
    return fail(Path + ".shared: missing 'path'");
  const Node *SSha = getField(*Shared, "sha256");
  if (!SSha)
    return fail(Path + ".shared: missing 'sha256'");
  if (Error E = readAbsolutePath(*SPath, Path + ".shared.path", Out.SharedPath))
    return E;
  if (Error E = readSha256(*SSha, Path + ".shared.sha256", Out.SharedSha256))
    return E;

  const Node *Action = getField(Root, "action");
  if (!Action)
    return fail(Path + ": missing 'action'");
  if (Error E = readNonEmptyString(*Action, Path + ".action", Out.Action))
    return E;
  static constexpr StringRef Actions[] = {"analyze", "syntax_only",
                                          "preprocess", "emit_ast"};
  if (!llvm::is_contained(Actions, StringRef(Out.Action)))
    return fail(Path + ".action: unknown action '" + Out.Action +
                "' (expected analyze, syntax_only, preprocess or emit_ast, "
                "offset " +
                Twine(Action->Off) + ")");

  const Node *Cwd = getField(Root, "cwd");
  if (!Cwd)
    return fail(Path + ": missing 'cwd'");
  if (Error E = readAbsolutePath(*Cwd, Path + ".cwd", Out.Cwd))
    return E;

  const Node *Source = getField(Root, "source");
  if (!Source)
    return fail(Path + ": missing 'source'");
  if (Error E = readAbsolutePath(*Source, Path + ".source", Out.Source))
    return E;

  const Node *Args = getField(Root, "compiler_arguments");
  if (!Args)
    return fail(Path + ": missing 'compiler_arguments'");
  if (Args->K != Node::Kind::Array)
    return typeErr(Path + ".compiler_arguments", *Args, "array");
  Out.CompilerArguments.reserve(Args->Arr.size());
  for (size_t I = 0; I < Args->Arr.size(); ++I) {
    const Node &Elem = Args->Arr[I];
    std::string EP = (Path + ".compiler_arguments[" + Twine(I) + "]").str();
    std::string Arg;
    if (Error E = readString(Elem, EP, Arg))
      return E;
    Out.CompilerArguments.push_back(std::move(Arg));
  }

  if (const Node *An = getField(Root, "analyzer"))
    if (Error E = parseTaskAnalyzer(*An, Path + ".analyzer", Out.Analyzer))
      return E;

  if (const Node *V = getField(Root, "driver_managed"))
    if (Error E = readBool(*V, Path + ".driver_managed", Out.DriverManaged))
      return E;
  if (Out.DriverManaged)
    for (StringRef Arg : Out.CompilerArguments)
      if (Arg == "--cx-analysis-config" || Arg.starts_with("--cx-analysis-config="))
        return fail(Path + ".compiler_arguments cannot supply another analysis configuration");
  if (const Node *Options = getField(Root, "analyzer_options")) {
    if (Error E = requireObject(*Options, Path + ".analyzer_options"))
      return E;
    for (const auto &KV : Options->Obj) {
      std::string Value;
      if (Error E = readNonEmptyString(KV.second, Path + ".analyzer_options." + KV.first, Value))
        return E;
      Out.AnalyzerOptions.emplace_back(KV.first, std::move(Value));
    }
  }
  if (const Node *KB = getField(Root, "kb")) {
    if (Error E = requireObject(*KB, Path + ".kb"))
      return E;
    static constexpr StringRef Allowed[] = {"model", "inline_model"};
    if (Error E = rejectUnknownFields(*KB, Path + ".kb", Allowed))
      return E;
    if (const Node *V = getField(*KB, "model"))
      if (Error E = readAbsolutePath(*V, Path + ".kb.model", Out.KbModel))
        return E;
    if (const Node *V = getField(*KB, "inline_model"))
      if (Error E = readAbsolutePath(*V, Path + ".kb.inline_model", Out.KbInlineModel))
        return E;
  }

  if (const Node *PS = getField(Root, "plugin_settings"))
    if (Error E = parsePluginSettings(*PS, Path + ".plugin_settings", Out))
      return E;

  if (const Node *Ctu = getField(Root, "ctu")) {
    std::string CPath = (Path + ".ctu").str();
    if (Error E = requireObject(*Ctu, CPath))
      return E;
    static constexpr StringRef CtuAllowed[] = {"enabled", "directory", "index", "closure",
                                                 "import_limit", "cpp_import_limit"};
    if (Error E = rejectUnknownFields(*Ctu, CPath, CtuAllowed))
      return E;
    const Node *Enabled = getField(*Ctu, "enabled");
    if (!Enabled)
      return fail(CPath + ": missing 'enabled'");
    bool Val = false;
    if (Error E = readBool(*Enabled, CPath + ".enabled", Val))
      return E;
    Out.CtuEnabled = Val;
    if (const Node *V = getField(*Ctu, "directory"))
      if (Error E = readAbsolutePath(*V, CPath + ".directory", Out.CtuDirectory))
        return E;
    if (const Node *V = getField(*Ctu, "index"))
      if (Error E = readNonEmptyString(*V, CPath + ".index", Out.CtuIndex))
        return E;
    if (const Node *V = getField(*Ctu, "closure"))
      if (Error E = readAbsolutePath(*V, CPath + ".closure", Out.CtuClosure))
        return E;
    if (const Node *V = getField(*Ctu, "import_limit"))
      if (Error E = readOptUint64(*V, CPath + ".import_limit", Out.CtuImportLimit))
        return E;
    if (const Node *V = getField(*Ctu, "cpp_import_limit"))
      if (Error E = readOptUint64(*V, CPath + ".cpp_import_limit", Out.CtuCppImportLimit))
        return E;
    if (Out.DriverManaged && (Val != (!Out.CtuDirectory.empty() && !Out.CtuIndex.empty()) ||
        (!Val && (!Out.CtuDirectory.empty() || !Out.CtuIndex.empty() ||
                  !Out.CtuClosure.empty() || Out.CtuImportLimit || Out.CtuCppImportLimit))))
      return fail(CPath + ": enabled CTU requires a directory and index");

  }

  const Node *Output = getField(Root, "output");
  if (!Output)
    return fail(Path + ": missing 'output'");
  std::string OPath = (Path + ".output").str();
  if (Error E = requireObject(*Output, OPath))
    return E;
  static constexpr StringRef OutputAllowed[] = {"format", "path", "recovery_path",
                                                "allow_with_errors"};
  if (Error E = rejectUnknownFields(*Output, OPath, OutputAllowed))
    return E;
  const Node *Format = getField(*Output, "format");
  if (!Format)
    return fail(OPath + ": missing 'format'");
  const Node *OFile = getField(*Output, "path");
  if (!OFile)
    return fail(OPath + ": missing 'path'");
  if (Error E =
          readNonEmptyString(*Format, OPath + ".format", Out.OutputFormat))
    return E;
  // Closed enumeration matching the -analyzer-output clients so a typo is
  // reported with the field path here instead of a generic -cc1 error.
  static constexpr StringRef OutputFormats[] = {
      "html",           "html-single-file", "plist", "plist-multi-file",
      "plist-html",     "sarif",            "sarif-html", "text",
      "text-minimal", "preprocessed", "ast", "none"};
  if (!llvm::is_contained(OutputFormats, Out.OutputFormat))
    return fail(OPath + ": unknown output format '" + Out.OutputFormat +
                "' (offset " + Twine(Format->Off) + ")");
  if (Error E = readAbsolutePath(*OFile, OPath + ".path", Out.OutputPath))
    return E;

  if (const Node *V = getField(*Output, "recovery_path"))
    if (Error E = readAbsolutePath(*V, OPath + ".recovery_path", Out.RecoveryOutput))
      return E;
  if (const Node *V = getField(*Output, "allow_with_errors"))
    if (Error E = readOptBool(*V, OPath + ".allow_with_errors",
                              Out.AllowAstWithErrors))
      return E;
  if (Out.AllowAstWithErrors.value_or(false) && Out.OutputFormat != "ast")
    return fail(OPath + ": allow_with_errors is only valid with format 'ast'");
  if (Out.DriverManaged &&
      ((Out.Action == "syntax_only") != (Out.OutputFormat == "none") ||
       (Out.Action == "preprocess") != (Out.OutputFormat == "preprocessed") ||
       (Out.Action == "emit_ast") != (Out.OutputFormat == "ast") ||
       (!Out.RecoveryOutput.empty() &&
        (Out.Action != "analyze" || !Out.Analyzer.TolerateSourceErrors.value_or(false)))))
    return fail(OPath + ": format or recovery_path is inconsistent with the action");

  return std::move(Out);
}

//===----------------------------------------------------------------------===//
// Loading
//===----------------------------------------------------------------------===//

Expected<AnalysisConfig> loadSharedConfig(TaskConfig Task, StringRef TaskName,
                                          vfs::FileSystem &VFS) {
  // Binary mode: the digest covers the raw file bytes.
  auto SharedBuf =
      VFS.getBufferForFile(Task.SharedPath, /*FileSize=*/-1,
                           /*RequiresNullTerminator=*/true,
                           /*IsVolatile=*/false, /*IsText=*/false);
  if (!SharedBuf)
    return fail("cannot read shared config '" + Task.SharedPath +
                "' (referenced by task config '" + TaskName + "'): " +
                SharedBuf.getError().message());

  StringRef SharedBytes = (*SharedBuf)->getBuffer();
  SHA256 Hasher;
  Hasher.update(SharedBytes);
  std::string Computed = toHex(Hasher.final(), /*LowerCase=*/true);
  if (Task.SharedSha256 != Computed)
    return fail("shared config '" + Task.SharedPath +
                "' digest mismatch (referenced by task config '" + TaskName +
                "'): expected " + Task.SharedSha256 + ", computed " + Computed);

  Expected<SharedConfig> Shared = parseSharedConfig(SharedBytes);
  if (!Shared)
    return fail("cannot parse shared config '" + Task.SharedPath + "': " +
                toString(Shared.takeError()));

  AnalysisConfig Result;
  Result.Task = std::move(Task);
  Result.Shared = std::move(*Shared);
  return std::move(Result);
}

} // namespace

namespace clang {
namespace cxconfig {

Expected<SharedConfig> parseSharedConfig(StringRef Text) {
  Expected<Node> Root = Parser(Text).parseDocument();
  if (!Root)
    return Root.takeError();
  return mapSharedConfig(*Root);
}

Expected<TaskConfig> parseTaskConfig(StringRef Text) {
  Expected<Node> Root = Parser(Text).parseDocument();
  if (!Root)
    return Root.takeError();
  return mapTaskConfig(*Root);
}

Expected<AnalysisConfig>
loadAnalysisConfig(std::unique_ptr<llvm::MemoryBuffer> TaskBuffer,
                   llvm::vfs::FileSystem &VFS) {
  if (!TaskBuffer)
    return fail("task config buffer is empty");
  StringRef TaskName = TaskBuffer->getBufferIdentifier();
  Expected<TaskConfig> Task = parseTaskConfig(TaskBuffer->getBuffer());
  if (!Task)
    return fail("cannot parse task config '" + TaskName + "': " +
                toString(Task.takeError()));
  const auto Filename = sys::path::filename(TaskName);
  if (Task->DriverManaged || (Filename.starts_with("task-") && Filename.ends_with(".json"))) {
    SHA256 Hasher;
    Hasher.update(TaskBuffer->getBuffer());
    std::string Expected = "task-" + toHex(Hasher.final(), /*LowerCase=*/true) + ".json";
    if (Filename != Expected)
      return fail("task config '" + TaskName + "' digest does not match its filename");
  }
  return loadSharedConfig(std::move(*Task), TaskName, VFS);
}

Expected<AnalysisConfig> loadAnalysisConfig(llvm::StringRef TaskPath,
                                            llvm::vfs::FileSystem &VFS) {
  auto TaskBuf = VFS.getBufferForFile(TaskPath, /*FileSize=*/-1,
                                      /*RequiresNullTerminator=*/true,
                                      /*IsVolatile=*/false, /*IsText=*/false);
  if (!TaskBuf)
    return fail("cannot read task config '" + TaskPath + "': " +
                TaskBuf.getError().message());
  return loadAnalysisConfig(std::move(*TaskBuf), VFS);
}

} // namespace cxconfig
} // namespace clang
