set(LLVM_LINK_COMPONENTS
  Support
  )

add_clang_library(clangCxAnalysisConfig
  CxAnalysisConfig.cpp

  LINK_LIBS
  clangBasic
  )