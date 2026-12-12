# MPC 开发工具配置

## 当前状态

TokenSave 7.10.0 已在本工程初始化。工程已初始化本地 Git 和 Cargo workspace。Rust 构建、SDK 绑定生成和主机验收见 [工程入口](../README.md)。

项目规则位于 [AGENTS.md](../AGENTS.md)，6 个 skills 位于 `.agents/skills/`。其中 [mpc-performance](../.agents/skills/mpc-performance/SKILL.md) 用于性能基线、瓶颈定位与优化回归。该目录是 Codex 的项目级 skill 发现位置；如界面未更新，可重新加载项目或重启客户端。[Codex skills](https://learn.chatgpt.com/docs/build-skills)

## 日常查询

在本工程根目录执行：

```bash
tokensave tool status --json
tokensave tool context --args '{"task":"查找 DKG 状态推进入口","keywords":["DKG","SessionEngine"],"mode":"plan","max_nodes":8}' --json
tokensave tool search --args '{"query":"FFI","limit":5}' --json
tokensave sync .
```

数组参数用 `--args` JSON，避免 CLI 将带引号的数组当作普通词语。具体工具参数以 `tokensave tool <name> --help` 为准。MCP 未加载时，CLI 可完成同样的索引检索。

当前本机配置：

- `.tokensave/config.json`：根目录及排除项。
- `.tokensave/tokensave.db`：本地索引，实际数据库布局以安装版本为准。
- `.codex/config.toml`：本项目 MCP 配置，固定指向当前工程绝对路径，已列入忽略规则。

在其他机器或移动目录后重新初始化，并更新本机 MCP 路径；不要复制旧绝对路径的索引数据库。新环境初始化示例：

```bash
tokensave init . --skip-folder target dist .git .agents .codex local-data
```

`--skip-folder` 是否持久化以生成配置为准；长期排除项保存在 `.tokensave/config.json`，或由 `.gitignore` 管理。当前配置已额外排除 `.agents`、`.codex`、`dist` 和 `local-data`，避免工具说明和运行数据干扰代码查询。文档仍可检索。

## MCP 连接

项目配置使用以下结构；`command` 与 `args` 中的绝对路径应替换为本机实际位置：

```toml
[mcp_servers.tokensave]
command = "/opt/homebrew/bin/tokensave"
args = ["serve", "--path", "/absolute/path/to/cndt-mpc-core"]
startup_timeout_sec = 20
tool_timeout_sec = 60
```

Codex 只在受信任项目中加载项目级配置。配置写入不等于当前会话已经连接；可在 MCP 设置中重启该连接并检查状态，或者先使用 CLI。该配置不改变模型、审批、沙箱或用户级设置。[项目级 MCP 配置](https://learn.chatgpt.com/docs/extend/mcp?surface=cli)

本次不运行 `tokensave install --agent codex`，因为当前版本的 `--local` 不支持 Codex，会涉及全局配置。也不安装全局 Git hook。

## Skill 维护

每个 skill 含 `SKILL.md` 与 `agents/openai.yaml`。保持名称、触发描述和默认提示一致，自动发现保持启用。使用已安装的 `skill-creator/scripts/quick_validate.py` 校验；它验证格式，不替代实际任务效果评估。

共享工程约束集中在 AGENTS.md，skills 只保留对应任务的执行方法。增加新规则应来自明确需求或已验证的问题，不把一次排错经验扩展成无关任务的通用阻碍。
