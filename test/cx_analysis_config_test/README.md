# --cx-analysis-config 协议测试

对应设计 `codexek/docs/C与C++分析运行配置设计.md` §3 配置协议的引擎侧回归：
共享配置（checker 启停序列、插件、分析器设置）+ 任务配置（shared 引用、动作、
源码与输出）的版本化读取、严格校验（未知字段、重复键、类型、digest）与
checker 选择接入（driver 与独立 `-cc1` 两条路径）。

运行：

```sh
CUSTOM_ANALYSIS_BUILD_DIR=build-reldeb build-reldeb/bin/llvm-lit \
  test/cx_analysis_config_test
```

`gen_config.py` 生成 shared/task fixture（含正确的 sha256）；各 `.c` 文件的
RUN 行驱动 driver 与 `-cc1` 两条路径的正反用例。插件装载（`-load`/`-add-plugin`）
与完整任务编排（compiler_arguments、输出路径）在产品 `codexek` 仓库的 e2e 中
覆盖，这里不构造引擎外部的插件模块。

协议语义备注：`--cx-analysis-config` 多次出现时按 clang `getLastArg` 惯例
后者生效（last-wins）；driver 加载成功后向 cc1 转发该文件引用恰一次，checker
序列由 cc1 从文件应用，插件/分析器设置由 driver 有界渲染。