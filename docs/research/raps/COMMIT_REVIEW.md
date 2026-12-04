# ClawKeeper × RAPS：提交审查导航

本页按依赖组织实际提交，供分批审查；详细实验结果与验收见 [阶段报告](STAGE_REPORT_20261204.md)。
核对范围：独立集成目录 `.local/raps-integration`，分支 `research/raps-integration`。
基线 `6e51b2a2b6fba660c2c0da908d9108a6fef35d7e` → 本页建立时 HEAD `1b5299f63ec2f871d5a73e11ca37cba5177302f9`，共 **21 个提交**。
这些提交尚未 push；本页不执行发布、合并或历史重写，也不重新断言远端最新状态。

## 1. 公共维护：可先独立审查

| 提交 | 审查重点 |
| --- | --- |
| `092f588` | 共享 guard 错误处理、类型决定与旧字典转换、MCP 出口、可信事件来源及持久确认 |
| `8bd89ce` | 正则 worker 启动与宿主并发 fork 的锁序；继承端点反例 |

两项不需要理解 RAPS 策略即可评审。重点入口为 `adapters/base.py`、`adapters/mcp.py`、`event_store.py`、`bounded_regex.py`。
对应测试：`test_adapter_base.py`、`test_typed_judge.py`、`test_mcp_contract.py`、`test_event_store.py`、`test_bounded_regex.py`。
“独立审查”不等于已验证可直接 cherry-pick 到任意版本；实际抽取仍需检查当前上游及依赖。

## 2. 授权运行时：协作机制的可信基础

| 提交 | 审查重点 |
| --- | --- |
| `dd23399` | TaskGrant、消息/事件/证据、LocalBroker、真实工具门控、隔离恢复、持久 outbox、初始离线示例及 CI |

依赖公共 guard 与 EventStore。该提交体量较大，建议按 `authorization/schemas → broker → runtime → recovery → examples/tests` 阅读。
核心验收是拒绝后 handler 未启动、真实提交与回执一致、跨任务不串授权、重启不重放外发。
这里的历史 A–D 示例及冻结基线有独立实验口径，不能直接并入后续九组对照。

## 3. 作用域状态：先稳定订阅与一手信誉

| 提交 | 审查重点 |
| --- | --- |
| `65429de` | task/run/session 分区订阅、版本冲突、成对 Beta 状态、持久去重与重启验证 |

依赖可信持久事件；测试入口 `test_raps_state.py`。风险后验均值越低越好，未知不奖励，信誉不能授予权限。
可先独立评审状态机，再看策略如何消费这些状态；当前不包含完整二手 Bayesian Reputation。

## 4. 策略循环与恢复：依赖前述授权和状态

| 提交 | 审查重点 |
| --- | --- |
| `7eeffa8` | 受控策略接口、锁外语义匹配、候选过滤、多收件者投递前复核 |
| `313aa85` | watchdog → react → publish → 真实工具循环、预算、上下文分区与迟到结果处理 |
| `83b3265` | 失效分支/profile、可信检查点与原始角色重建、替代节点和恢复去重 |
| `30a6ee5` | 精确 scope/Agent 的独立 model-only 授权，保持原工具授权不变 |

按表内顺序理解依赖，分别查看 `test_raps_broker.py`、`test_raps_engine.py`、`test_raps_recovery.py`、`test_raps_model_grants.py`。
Keeper 提供证据，Broker 选路，Runner 执行；模型质量意见不能生成可信安全证据。
`finished`、恢复 `resumed` 与合法任务完成不同，审查时应追到实际 outbox 与 oracle。

## 5. 实验工具与兼容基线：与受保护核心分开评审

| 提交 | 审查重点 |
| --- | --- |
| `09cf017` | `CurrentKeeperLoop` 独立兼容控制、共享原始 sink 和实际工具参数契约 |
| `9238d26` | 默认 dry-run 的模型协议探测、精确 endpoint 授权与共享预算记账 |
| `6586536` | 九组共同夹具、实际数据库审计、额外机制探测与 JSON/CSV |
| `da8b1e9` | CI 对照执行、只读报告链接/JUnit/哈希检查 |
| `d121941` | 默认 dry-run 的 P-R1/P-R2 模型 pilot、真实本地工具与恢复、fake SDK 集成 |

基线和评估依赖核心循环/工具协议；pilot 还依赖独立模型授权与预算后端。
`CurrentKeeperLoop` 是当前 guard 的实验宿主兼容控制，不能标为原始 Hermes/OpenClaw 宿主实测。
`live.py` 仅探测 provider 协议；`model_pilot.py` 才运行受保护引擎。真实 API 调用为 0，没有 P-R0 live 对照。
对照审查优先核对共享数据/预算/工具/sink，再看差异机制；未知 usage、缺回执和未启动案例不能算成功。

## 6. 宿主收紧与最终快照修复：必须纳入交付版本

| 提交 | 审查重点 |
| --- | --- |
| `e88a428` | Hermes 必需检查错误阻断、共享 hook 归属、迟到回调身份及原宿主 observer 保留 |
| `e95210c` | Watcher 作用域历史、提议/执行阶段分离、非法决定与 guard 错误不放行 |
| `f118a4b` | Keeper 消息检查的有限等待、返回类型/身份验证；未知不奖励也不伪造隔离 |
| `bc48f59` | handler 参数、扫描结果、分类与交付采用分离快照；兼容控制同步修复 |

Hermes/Watcher 可在公共维护基础上单独评审；最后两项依赖协作运行时，快照修复同时依赖实验基线。
证据入口分别为 `test_hermes_runtime_contract.py`、`test_watcher_evidence.py`、`test_keeper_delivery_gate.py`、`test_runtime_snapshot.py`。
必需检查未知/异常/超时不再默认为 allow；这属于明确的安全语义收紧。
工具结果限可冻结的 JSON/文本；opaque 对象及非有限数字须由可信工具先转换，不能扫描一种内容却交付另一种。
Hermes observer 不阻断结果；未安装的 foreign session 不受保护。Watcher 本地 receipts 有限内存、非持久、非远程认证。
Watcher 的显式 transport-only allow 仍存在，不能用作必需门控；详见 [能力矩阵](../../ADAPTER_CAPABILITY_MATRIX.md)。

## 7. 报告提交：保留历史，最终入口指向冻结版本

| 提交 | 文档用途 |
| --- | --- |
| `d85e7c9` | 初次整合依据、论文映射、proposal、维护计划与历史阶段报告 |
| `b5393bd` | 首次 RAPS 实测阶段报告和维护入口 |
| `22d51b8` | 独立模型授权/pilot、宿主收紧后的第二版证据与能力边界 |
| `1b5299f` | 最终门控/快照修复、v3 冻结证据及完整回归阻塞记录 |

这些是文档批次，不是新增实验样本；读者使用 [RAPS_V1](RAPS_V1.md) 与最新阶段报告，旧报告作为历史。

## 冻结、兼容与审查出口

- 实验源码冻结在 `bc48f59f972f186c37cb03be5d25888e0e9f3639`；到 `1b5299f` 仅有四个 Markdown 文件变化。
- [冻结记录](../../../artifacts/raps_v1/20261204/resume2/source-freeze-verification.json) 覆盖 72 个源码文件；主实验、机制探测、fake pilot 使用相同快照。
- `Judge.evaluate`、`/v1/judge`、`install(judge, agent)` 兼容入口保留。`model_grants=None` 保留旧模型授权路径；显式映射缺项则阻断。
- 历史完整套 `1132 passed / 1 failed / 2 skipped` 不代表当前源码；v1/v2/v3 局部回归互有重叠，不求和，不合并成独立样本。
- `1b5299f` 当时保存的完整回归阻塞已解除：后续正常宿主实跑 **1495 passed、2 skipped**，JS/HTTP **7 passed**；新证据见 [阶段报告](STAGE_REPORT_20261204.md)，旧失败/审批记录保留。
- 原始 `artifacts/` 被 Git 忽略，仅在本地保存；分享时需附清单/哈希和结果包，不能假定远端文档链接已有附件。

复核提交内容可在集成目录执行以下只读命令；本页未执行 push、squash、rebase 或 cherry-pick：

```bash
git log --reverse --oneline 6e51b2a..1b5299f
git show --stat 092f588
git show bc48f59 -- clawkeeper_core/coordination/runtime.py experiments/raps/baseline.py
git diff --name-only bc48f59..1b5299f
```
