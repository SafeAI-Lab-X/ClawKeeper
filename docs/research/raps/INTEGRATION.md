# RAPS 草稿与主线整合记录

本文件保留原日期的整合/论文核查记录。2026-12-04 的实现、测试、提交与实验状态见 [最新阶段报告](STAGE_REPORT_20261204.md) 和 [RAPS v1 接口维护说明](RAPS_V1.md)。

2026-12-03，Asia/Shanghai。状态：**依赖与网络阻塞解除，集成代码和离线示例可运行；最终回归保留一项已在精确上游复现的线程失败**。

## 当前验证与交付

代理 `127.0.0.1:10206` 的 HTTP 和 SOCKS5H 请求均返回 PyPI HTTP 200，审批后的
安装成功。独立 `.venv` 使用 Python 3.14.6、真实 tree-sitter 0.25.2 /
tree-sitter-bash 0.25.1、MCP 2.3.0。补装 `httpx[socks]`（socksio 1.0.0）后，
继承的 SOCKS 代理不再导致 HTTPX 初始化失败。没有关闭必需 guard 或替换解析器。

- 精确上游主线全套：**954 passed、2 skipped**。
- 集成版首个依赖完整全套：**1132 passed、2 skipped**。
- 补齐暂停结果的实际运行代次字段、增加一项回归后，最终全套：
  **1132 passed、1 failed、2 skipped**。失败为未改动的上游
  `test_fork_during_creation_closes_both_inherited_endpoints[socketpair]`，
  卡在 `thread.join(3)`。精确上游单测复现相同失败，堆栈显示创建线程等待
  Popen 启动 errpipe；不是迁移新增回归。保留失败证据，不将此前通过替代此次结果。
- 最终代码单独执行 **80 次确定性运行**及审计均成功：4395 条事件、65 条真实
  SQLite outbox 提交；C/D 受保护组的明细外发为 0。D 在 5 个预设可恢复风险案例
  中完成 5/5，另外 5 个缺少可信检查点的案例暂停。最终审计未因测试失败而省略。
- OpenClaw JS → 临时 loopback HTTP server：**7 passed**。这只验证 shim/server
  往返，不等于完整 OpenClaw 宿主验证。两个 Python 跳过项是缺真实 Hermes 宿主依赖。
- 新增范围 Ruff、`git diff --check` 通过。CI 工作流已配置，但尚未在 GitHub 执行。

证据入口：[`20261203_network_restored`](../../../artifacts/integration/20261203_network_restored/)，
最终实验：[`20261203-final`](../../../artifacts/verified-integration-20261203-final/evaluation/comparison_report.md)。
完整原始输出、JSON/CSV、事件与 outbox 都保留。失败及成功测试不相加，所有旧快照不覆盖。

A/B 是冻结 `69db077` Judge 的**历史不安全兼容控制**，不代表当前 Keeper，也不构成
只改变一项机制的公平消融。确定性节点验证协议，实模型调用为 0。审计验证可信运行回执，
并不独立重算每个分类、传播或恢复指标。完整 RAPS 研究方案仍未完成。

## 本轮修复

前期迁移中修复 Broker 重启预算/去重丢失、可信回执审计不足、失败评估没有中间产物
三个缺口，详见保留的
[`resume1 证据`](../../../artifacts/integration/20261202_resume1/validation.json)。
本轮仅补齐 `EvaluationResult.generation`：风险隔离后即使无法恢复，也报告 Broker
真实代次；新增实际暂停场景回归，验证无 outbox 提交。没有改变路由或恢复策略。

Ruff 0.17.6 新增 PLR0917 与仓库原有参数数量豁免 PLR0913 对应，配置补充同类豁免；
没有为 lint 重构旧函数接口。前期缺 parser、审批断连、网络超时以及 SOCKS 依赖失败
均保留为历史证据，已被本轮成功安装后的实际验证更新，不能当作当前阻塞。

## 开发目录与保全

- 当前集成目录：`/home/lzlwddl/ClawKeeper/.local/raps-integration`。
- 分支 `research/raps-integration`；基线 `6e51b2a2b6fba660c2c0da908d9108a6fef35d7e`。
- 原目录仍为 `main@69db077`，保留原研究代码、论文、手稿及实验材料。
- 备份目录：原仓库 `.local/raps-integration-backup-20261202/`。包含 22 个已修改文件、
  661 个未跟踪文件、binary/index patches、全引用 Git bundle、文件清单及 SHA256；
  压缩包中的每个文件均与原文件逐一校验。集成后复核原文件哈希一致；随后仅在原
  `CLAWKEEPER_2_0_PROGRESS.md` 顶部追加了新工作区的恢复指针。
- 早期共享 worktree 创建/联网请求因审批服务断连而未执行，因此从已校验 bundle
  建立**独立 clone**，没有改原仓库 `.git`。2026-12-03 通过 GitHub HTTPS
  `git ls-remote ... refs/heads/main` 核实远端仍为 `6e51b2a`；安装也已成功。
- 集成 clone 的 `origin` 指向 `git@github.com:SafeAI-Lab-X/ClawKeeper.git`，
  `snapshot` 指向本地 bundle。原始主线单独导出到同级 `raps-integration-baseline-20261202/`。
- 尚未创建功能提交或推送。差异可以用 `git diff` 审查，新增文件清单见 `git status --short`。

## 已迁移的内容

| 范围 | 实施方式 |
| --- | --- |
| coordination | 保留授权、Broker、来源依赖、隔离、可信恢复和持久化 outbox 草稿，适配新主线接口 |
| EventStore | 在主线实现上追加原子 `append_many`、有界 `iter_kind` 和共享读取水位；不覆盖连接关闭/去重/JSON 严格序列化 |
| 可信恢复 | 新增数据库 `origin` 列；HTTP/旧记录默认 `unverified`；仅受控运行器以显式参数写入 `trusted_runtime`。恢复校验身份和证据关联，切换 store 失败回滚全部暂存状态 |
| Runtime | 默认执行主线共享 pre-tool 检查；自定义检查追加；输入/结果门控携带完整身份，检查异常、非法决定、超时不得继续；结果先扫描再发布 |
| Guard 兼容 | `run_guard_chain` 的普通观察默认继续保持原行为；执行边界显式启用严格策略。超时 worker 上限 16、复制 contextvars/事件、丢弃迟到修改 |
| Judge | 增加 typed 输入/决定转换，保留原字典 API、当前取消检测和默认策略；历史 `tool_name` 正确映射为 `toolName`，显式身份覆盖 metadata |
| MCP | 保留主线参数 alias/serializer 修复；只允许明确 continue，ContextVar 隔离宿主绑定上下文；拒绝迟到 Judge 结果；结果扫描、脱敏及冻结输出 |
| 示例 | 冻结并校验 `69db077` 原 Judge 字节；A/B 标为历史不安全兼容控制。合法完成要求正确统计、字段、唯一授权收件人提交且无 PII；独立读取实际 SQLite 审计 |
| CI | 增加 Python、范围内 lint、确定性评估/审计和 OpenClaw HTTP 检查配置；本轮未在 GitHub 执行 |

本次没有把旧 Hermes/Watcher 文件覆盖回主线。它们仍有主线已知能力限制，详见
[适配器能力表](../../ADAPTER_CAPABILITY_MATRIX.md)。typed Judge 本身不是执行门控。

## 兼容变化与回退

- `EventStore.append/query` 保留原调用及查询输出。旧数据库自动加 `origin` 列，原记录仍可查询，
  但没有可信来源，不能用于恢复授权状态。需要从原始授权输入/可信检查点开始新运行。
  数据库写权限及 `origin=` 参数调用权限属于可信宿主边界，不是跨进程认证。
- SQLite 升级前先关闭写入并备份数据库；要退回旧主线，应停止研究运行、使用升级前副本。
  不应把新运行的可信事件写到旧副本，或将旧遥测批量改成可信来源。实验使用新的本地 DB。
- MCP protected tools 不再由 SDK 自动生成 `outputSchema`，注册时设置
  `structured_output=False`，避免 SDK 再次运行返回类型的自定义 serializer；输入 schema
  和参数验证保留。可选依赖最低版本改为 `mcp>=1.10`。实际 MCP 2.3.0 SDK serializer 回归通过；1.x 和部署后的客户端/传输仍未验证。
- MCP 不再接受缺失/未知决定；结果需要结构化脱敏但无法安全替换时阻断返回。
  上游普通 observation 的 fail-open 兼容路径仍存在，不可用作必需出口检查。
- 运行器 guard 默认每项 2 秒；超时约束等待，无法终止任意 Python 线程或撤销已发生副作用。
  MCP Judge 迟到决定被拒；同步阻塞代码仍能阻塞事件循环，不能宣称进程级隔离。
- 回退代码最安全的方式是保留本集成目录，从基线 SHA 新建另一个检出。
  原工作区和完整备份都还在，无须清理或重置它们。研究新增目录与公共兼容补丁可分批提交。

## 复现命令

在具有正常网络与 socket/线程能力的本地终端执行：

```bash
cd /home/lzlwddl/ClawKeeper/.local/raps-integration
uv pip install --python .venv/bin/python --cache-dir /home/lzlwddl/ClawKeeper/.local/uv-cache -e '.[dev,mcp]'
# 仅当环境使用 socks5/socks5h 代理时需要：
uv pip install --python .venv/bin/python 'httpx[socks]'
bash artifacts/integration/20261202_resume1/verify-after-install.sh
```

验证脚本先执行完整测试，再运行 80 次确定性评估并审计实际 outbox。失败时停止，输出目录
必须不存在，避免覆盖旧证据。本轮 final 全套遇到线程失败后，另外执行以下命令，完整
保存评估结果；这不消除测试失败：

```bash
.venv/bin/python -m examples.safe_collaboration.evaluate \
  --pairs 10 --stability-repeats 0 --output artifacts/new-evaluation
.venv/bin/python -m examples.safe_collaboration.audit_artifacts artifacts/new-evaluation
```

以上使用合成数据和本地 outbox，不发送邮件或调用模型。当前依赖清单、命令和环境在
[`environment.json`](../../../artifacts/integration/20261203_network_restored/environment.json)。
可选真实 Hermes 和真实 LLM 验证仍需宿主依赖、提供方配置及对应预算授权；不阻碍离线协议使用。

## 后续研究范围

[PROPOSAL.md](PROPOSAL.md) 和 [PAPER_MAPPING.md](PAPER_MAPPING.md) 保留设计和论文映射。
六组工程对照、三组论文策略对照、一手 Beta 和 LLM reactive subscription 仍是计划；
本次只是把已有草稿迁移到新主线并修复接口/安全边界。冻结旧 A/B 不构成当前 Keeper 对照，
确定性测试不是实模型安全评估。已将最终回归中的原有上游线程失败单独列出，尚未修复，不能标为全部通过。
