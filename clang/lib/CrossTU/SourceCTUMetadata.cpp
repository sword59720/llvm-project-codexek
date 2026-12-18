//===--- SourceCTUMetadata.cpp - codeXek source CTU evidence --------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "clang/CrossTU/SourceCTUMetadata.h"
#include "clang/AST/ASTContext.h"
#include "clang/AST/Attr.h"
#include "clang/AST/DeclCXX.h"
#include "clang/AST/Mangle.h"
#include "clang/Basic/SourceManager.h"
#include "clang/Basic/TargetInfo.h"
#include "clang/Frontend/ASTUnit.h"
#include "clang/Serialization/ASTReader.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/SHA256.h"

using namespace clang;
using namespace clang::cross_tu;
using namespace llvm;

namespace {

// The printed canonical type alone cannot prove a named type's layout across
// TUs. Preserve such definitions as candidates with missing ABI evidence.
static bool hasPortableTypeEvidence(QualType Q) {
  const clang::Type *T = Q.getCanonicalType().getTypePtr();
  if (isa<BuiltinType>(T))
    return !T->isPlaceholderType();
  if (const auto *P = dyn_cast<PointerType>(T))
    return hasPortableTypeEvidence(P->getPointeeType());
  if (const auto *R = dyn_cast<ReferenceType>(T))
    return hasPortableTypeEvidence(R->getPointeeType());
  if (const auto *A = dyn_cast<ConstantArrayType>(T))
    return hasPortableTypeEvidence(A->getElementType());
  if (const auto *F = dyn_cast<FunctionProtoType>(T))
    return hasPortableTypeEvidence(F->getReturnType()) &&
           llvm::all_of(F->param_types(), hasPortableTypeEvidence);
  return false;
}

static StringRef codegenLinkageName(GVALinkage Linkage) {
  switch (Linkage) {
  case GVA_Internal:
    return "internal";
  case GVA_AvailableExternally:
    return "available-externally";
  case GVA_DiscardableODR:
    return "discardable-odr";
  case GVA_StrongExternal:
    return "strong-external";
  case GVA_StrongODR:
    return "strong-odr";
  }
  llvm_unreachable("unknown code generation linkage");
}

static StringRef tlsName(const VarDecl *VD) {
  switch (VD ? VD->getTLSKind() : VarDecl::TLS_None) {
  case VarDecl::TLS_None:
    return "none";
  case VarDecl::TLS_Static:
    return "static";
  case VarDecl::TLS_Dynamic:
    return "dynamic";
  }
  llvm_unreachable("unknown TLS kind");
}

class SourceABIListener : public ASTReaderListener {
public:
  void ReadX86RegisterParameterOptions(
      uint64_t Default, std::optional<bool> SoftFloat) override {
    if (Default <= 3)
      Options.Default = static_cast<unsigned>(Default);
    Options.SoftFloat = SoftFloat;
  }

  void ReadARMFloatABI(uint64_t Mode) override {
    if (Mode <= 2)
      Options.ARMFloatMode = static_cast<unsigned>(Mode);
  }

  SourceCTUABIOptions Options;
};

} // namespace

SourceCTUABIOptions
clang::cross_tu::getSourceCTUABIOptions(const CodeGenOptions &Opts) {
  const unsigned ARMFloatMode = Opts.FloatABI == "soft" ? 1 :
                                Opts.FloatABI == "hard" ? 2 : 0;
  return {unsigned(Opts.NumRegisterParameters), Opts.FloatABI == "soft",
          ARMFloatMode};
}

std::optional<SerializedSourceCTUEvidence>
clang::cross_tu::getSerializedSourceCTUEvidence(const ASTUnit &Unit,
                                               StringRef Path) {
  auto Reader = Unit.getASTReader();
  const auto *Buffer =
      Reader ? Reader->getModuleManager().getPrimaryModule().Buffer : nullptr;
  if (!Buffer)
    return std::nullopt;

  // The primary buffer is the artifact actually loaded after any VFS
  // redirections. Read both the ABI settings and digest from those bytes.
  SourceABIListener Listener;
  const auto &Triple = Unit.getASTContext().getTargetInfo().getTriple();
  if (Triple.getArch() == llvm::Triple::x86 || Triple.isARM() ||
      Triple.isThumb()) {
    if (ASTReader::readASTFileControlBlock(
            Path, Buffer->getBuffer(), /*FindModuleFileExtensions=*/false,
            Listener, /*ValidateDiagnosticOptions=*/false))
      Listener.Options = {};
  }
  return SerializedSourceCTUEvidence{
      toHex(SHA256::hash(arrayRefFromStringRef(Buffer->getBuffer())),
            /*LowerCase=*/true),
      Listener.Options};
}

StringRef clang::cross_tu::getSourceCTULanguage(const ASTContext &Ctx) {
  const auto &Lang = Ctx.getLangOpts();
  if (Lang.ObjC || Lang.OpenCL || Lang.CUDA)
    return "unsupported";
  return Lang.CPlusPlus ? "c++" : "c";
}

llvm::json::Object clang::cross_tu::getSourceCTUABI(
    const ASTContext &Ctx, SourceCTUABIOptions Options) {
  const auto &Target = Ctx.getTargetInfo();
  const auto &Lang = Ctx.getLangOpts();
  llvm::json::Object ABI{
      {"triple", Target.getTriple().str()}, {"target_abi", Target.getABI().str()},
      {"data_layout", Target.getDataLayoutString()},
      {"language_standard", int(Lang.LangStd)},
      {"big_endian", Target.isBigEndian()},
      {"char_signed", bool(Lang.CharIsSigned)},
      {"wchar_signed", TargetInfo::isTypeSigned(Target.getWCharType())},
      {"pointer_auth_calls", bool(Lang.PointerAuthCalls)},
      {"pointer_auth_function_type_discrimination",
       bool(Lang.PointerAuthFunctionTypeDiscrimination)},
      {"pointer_width", Ctx.getTypeSize(Ctx.VoidPtrTy)},
      {"long_width", Target.getLongWidth()},
      {"wchar_width", Target.getWCharWidth()},
      {"long_double_width", Target.getLongDoubleWidth()}};
  if (Target.getTriple().isX86())
    ABI["regcall_version"] = Lang.RegCall4 ? 4 : 3;
  if (Target.getTriple().getArch() != llvm::Triple::x86) {
    ABI["regparm_default"] = -1;
  } else {
    ABI["regparm_default"] = Options.Default ? llvm::json::Value(*Options.Default)
                                              : llvm::json::Value(nullptr);
    ABI["regparm_soft_float"] =
        Options.SoftFloat ? llvm::json::Value(*Options.SoftFloat)
                          : llvm::json::Value(nullptr);
  }
  const auto &Triple = Target.getTriple();
  if (Triple.isARM() || Triple.isThumb()) {
    // Match the default PCS selected in CodeGenModule for ARM targets.
    ABI["arm_float_pcs"] = nullptr;
    if (Triple.isOSWindows() || Target.getABI() == "aapcs16")
      ABI["arm_float_pcs"] = "vfp";
    else if (Target.getABI() == "apcs-gnu")
      ABI["arm_float_pcs"] = "base";
    else if (const auto Mode = Options.ARMFloatMode)
      ABI["arm_float_pcs"] =
          *Mode == 2 || (*Mode != 1 && Triple.isHardFloatABI()) ? "vfp" : "base";
  }
  if (Lang.CPlusPlus)
    ABI["cxx_abi"] = int(Target.getCXXABI().getKind());
  return ABI;
}

std::optional<llvm::json::Object> clang::cross_tu::getSourceCTUDeclaration(
    const DeclaratorDecl &DD, StringRef USR, ASTNameGenerator &Names,
    bool IsDefinition) {
  const ASTContext &Ctx = DD.getASTContext();
  const SourceManager &SM = Ctx.getSourceManager();
  const char *LinkageName;
  switch (DD.getLinkageInternal()) {
  case Linkage::External: LinkageName = "external"; break;
  case Linkage::VisibleNone: LinkageName = "visible-none"; break;
  case Linkage::UniqueExternal: LinkageName = "unique-external"; break;
  default: return std::nullopt;
  }
  const auto *FD = dyn_cast<FunctionDecl>(&DD);
  const auto *VD = dyn_cast<VarDecl>(&DD);
  const auto *FT = DD.getType()->getAs<FunctionType>();
  const auto *Method = dyn_cast_or_null<CXXMethodDecl>(FD);
  auto LangLinkage = FD ? FD->getLanguageLinkage()
                        : VD->getLanguageLinkage();
  const char *LangLinkageName = LangLinkage == CLanguageLinkage ? "c"
                               : LangLinkage == CXXLanguageLinkage ? "c++"
                                                                  : "none";
  auto Policy = Ctx.getPrintingPolicy();
  Policy.FullyQualifiedName = true;
  const auto *Parent = dyn_cast<NamedDecl>(
      Decl::castFromDeclContext(DD.getDeclContext()->getRedeclContext()));
  auto Loc = SM.getExpansionLoc(DD.getLocation());
  bool InvalidLoc = !Loc.isFileID() || SM.getFilename(Loc).empty();
  llvm::json::Object Position;
  if (!InvalidLoc)
    Position = llvm::json::Object{{"file", SM.getFilename(Loc).str()},
                                  {"line", SM.getSpellingLineNumber(Loc)},
                                  {"column", SM.getSpellingColumnNumber(Loc)}};
  const char *Reason = nullptr;
  if (DD.isInvalidDecl())
    Reason = "invalid-declaration";
  else if (IsDefinition && InvalidLoc)
    Reason = "definition-location-unavailable";
  else if (FD && (!FD->getType()->getAs<FunctionProtoType>() ||
                  FD->getTemplatedKind() != FunctionDecl::TK_NonTemplate))
    Reason = "function-signature-unverified";
  else if ((Method && !Method->isStatic()) || !hasPortableTypeEvidence(DD.getType()))
    Reason = "type-abi-unverified";
  else if (LangLinkage == NoLanguageLinkage)
    Reason = "language-linkage-unavailable";

  StringRef CodegenLinkage;
  std::string Symbol;
  if (!DD.isInvalidDecl() && !DD.getDeclContext()->isDependentContext()) {
    if (IsDefinition) {
      auto GVA = FD ? Ctx.GetGVALinkageForFunction(FD)
                    : Ctx.GetGVALinkageForVariable(VD);
      // Apple Kexts do not coalesce ordinary discardable ODR definitions.
      if (GVA == GVA_DiscardableODR && Ctx.getLangOpts().AppleKext &&
          !DD.hasAttr<WeakAttr>())
        GVA = GVA_Internal;
      CodegenLinkage = codegenLinkageName(GVA);
      if (!Reason && (GVA == GVA_Internal || GVA == GVA_AvailableExternally))
        Reason = "not-external-definition";
    }
    // Multiversion functions can emit dispatchers and multiple bodies.
    // CodeGen can add a regcall prefix beyond ASTNameGenerator's spelling.
    if (!(FD && FD->isMultiVersion()) &&
        (!FT || FT->getCallConv() != CC_X86RegCall || DD.hasAttr<AsmLabelAttr>()))
      Symbol = Names.getName(&DD);
  }
  if (StringRef(Symbol).contains('\0') || !json::isUTF8(Symbol))
    Symbol.clear();
  if (!Reason && Symbol.empty())
    Reason = "linker-symbol-unavailable";

  llvm::json::Object Record{
      {"usr", USR.str()}, {"name", DD.getNameAsString()},
      {"scope", Parent ? Parent->getQualifiedNameAsString() : ""},
      {"decl_kind", FD ? "function" : "variable"}, {"linkage", LinkageName},
      {"language_linkage", LangLinkageName},
      {"weak", DD.hasAttr<WeakAttr>() || DD.hasAttr<WeakRefAttr>()},
      {"codegen_linkage", CodegenLinkage.str()},
      {"symbol", std::move(Symbol)}, {"tls", tlsName(VD).str()},
      {"signature", DD.getType().getCanonicalType().getAsString(Policy)},
      {"def_loc", std::move(Position)}};
  if (FT) {
    Record["calling_convention"] = int(FT->getCallConv());
    Record["regparm_override"] =
        FT->getHasRegParm() ? int(FT->getRegParmType()) : -1;
  }
  if (Reason)
    Record["compatibility_reason"] = Reason;
  return Record;
}
