---
name: mpc-code-locate
description: 定位 cndt-mpc-core 的 Rust 模块、符号、trait 实现和调用关系，优先使用本项目 TokenSave。用于代码位置与职责分析，不用于普通文档问答或直接实施修改。
---

# MPC 代码定位

先读项目根目录 `AGENTS.md` 中的分层与检索规则，确认当前目录属于独立 Rust 工程。

定位 Rust 目录模块时先读 `lib.rs` 或上级 `mod.rs`，沿 `目录/mod.rs` 的声明和显式再导出找到具名实现文件。一个类型的多个 `impl` 可能分布在同一目录的不同文件，检索时覆盖整个目录。

## 检索路径

1. 确认索引状态。若只有 Markdown 标题节点，明确“找到设计约定，尚未找到实现”，不要把 `mpc-engine` 等计划名称作为现成代码。
2. 用 context 定位入口，用 search 查具体符号。可用 MCP；未连接时在工程根目录执行 CLI：

```bash
tokensave tool context --args '{"task":"定位当前需求对应的代码","mode":"explore","include_code":true,"max_code_blocks":3,"max_code_lines":25}' --json
tokensave tool search --args '{"query":"SessionEngine","limit":8}' --json
```

3. 先阅读返回片段，再按需要用 node/body 和 callers/callees/implementations。查参数时使用对应 `tokensave tool <name> --help`，不要猜测 node ID。
4. Rust trait 动态分派、宏生成和 C ABI 不一定被完整建图。结合实现块、注册入口和导出符号补查，不能用零调用者证明代码无用。
5. 零命中先重查一次同义词或实际符号名，必要时 `tokensave sync .`。仍无结果，用 `rg --files` / `rg -n` 精确定位；不反复查询空索引。

## 输出

给出实际文件及行号、模块职责、与当前任务相关的最短调用路径，并区分已读实现与图谱推断。只报告实际出现的 TokenSave 节省数据，不估算。除非用户要求修改，保持只读。
