# RAPS 一手协作原型：维护与接口

本实现运行在单一可信 Python 宿主。模型只提出订阅文本、消息和工具请求；授权、来源分类、实际投递、执行和恢复由宿主控制。它实现论文一手流程的工程重建，不包含完整二手 Bayesian Reputation，不是多机安全协议。当前验证与实验结果见 [阶段报告](STAGE_REPORT_20261204.md)。

## 模块职责

| 文件 | 职责与边界 |
| --- | --- |
| `coordination/authorization.py` | 可信入口登记根授权，委派收缩，撤销与有效期检查 |
| `coordination/raps_state.py` | 按 task/run/session 分区的版本化订阅与成对 Beta；状态写入、去重、重启验证 |
| `coordination/raps_broker.py` | 获准候选快照、锁外匹配、语义 top-k 后风险过滤、多收件者独立回执 |
| `coordination/broker.py` | 共享来源检查、Keeper 消息门控、实际投递前复核、预算与持久去重 |
| `coordination/policies.py` | `NodeContext`、`Publication`、`SubscriptionRewrite`、`ToolRequest` 与 provider/matcher 协议 |
| `coordination/policy_calls.py` | 有限并行度及超时；超时不代表底层调用被终止 |
| `coordination/engine.py` | 消息驱动的 watchdog → react → publish → 工具/下一条消息循环；独立模型授权与原任务授权共同约束远程请求 |
| `coordination/runtime.py` | 共享 guard 链、工具真实 handler、输出扫描、产物分类和执行阶段回执 |
| `coordination/raps_recovery.py` | 复用分支隔离，失效 profile/上下文，从可信检查点和原始角色重建 |
| `experiments/raps/` | 确定性策略、可选模型/embedding 接口及隔离实验；不在生产 core 中放置基线绕过开关 |
| `experiments/raps/live.py` / `model_pilot.py` | 分别提供模型协议探测、受保护引擎端到端 pilot；均默认 dry-run，共享预算记录与真实结果审计 |

`Judge.evaluate`、`/v1/judge`、适配器安装入口和原 `LocalBroker.route` 路径保留。新增 `DeliverySelection` 属于可信宿主内部策略接口，不授予模型指定任意接收者的能力。来源检查提取为共享函数，投递仍在最终提交前重查；正常入口不因使用新策略而取消强制保护。

## 一次执行的证据链

1. 可信入口登记原授权和受控输入产物，注册成员能力及初始订阅。
2. 发布时绑定发送者、任务、run/session、来源和内容。先过滤授权、数据范围、有效成员、能力及隔离状态。
3. 从版本化订阅快照计算匹配，再按一手风险后验过滤。计算不持有 Broker 锁；实际投递前复核当前授权、成员、订阅与代次。
4. 每个实际接收者进入队列。质量 watchdog 记录一手观察；react 更新订阅文本但不改变权限；publish 提出消息或工具请求。
5. 运行器执行实际工具，分别保存 proposed、denied、started、completed、failed。通过结果门控后才更新节点上下文。精确复制经授权转换生成的汇总可继承明确的降级；任意改写保留来源限制。
6. Keeper 风险证据触发隔离。恢复只使用可信原始角色与检查点，选择原授权内的替代节点。失效来源、旧代次和重放受控，缺条件则暂停。
7. 任务成功由实际输出 oracle 判定。`finished` 表示节点结束；`resumed` 表示恢复消息已调度；两者都不表示任务已正确完成。

## 策略参数与含义

一手风险后验初值为 Beta(1,1)，折扣 λ=0.9。异常反馈为 1，良好反馈为 0，均值越低越好；未知反馈仅记录，不折扣或奖励。重试不能重复计数。质量判断不等于 Keeper 安全证据，也不等于实际副作用。

RapsBroker 要求显式传入 matcher；默认 fanout=1、相似度阈值=0、风险阈值=0.7、每 scope 匹配调用上限=256。引擎默认最多 30 轮、40 次工具尝试、120 次策略调用。这里是工程默认值，不是论文参数声明；正式实验必须单独冻结配置。被阈值排除的 top-k 不自动补入其他候选。

远程模型和 embedding 默认为关闭。引擎要求可信宿主显式启用模型数据访问并绑定接收方。新增 `model_grants[(RapsScope, agent_id)] = grant_id` 可单独授予模型出口：该授权必须仅含 `model` 动作、无工具权限、仅允许指定模型接收方，并覆盖实际来源分类。原节点任务授权继续独立限制身份、数据与任务操作，节点的工具/消息/发送授权无需加入模型权限。显式映射缺少当前 scope/Agent 时阻断，不回退查找其他授权。

`model_grants=None` 保留兼容路径：原任务根/委派授权本身必须允许 `model`、接收方和实际分类。独立模型授权映射仅用于引擎策略调用；远程 embedding 仍需 Broker 对相应源数据的显式模型授权。派发前和返回后复核当前授权、成员、订阅与代次；网络调用不持有授权/Broker 锁。已启动的远程请求无法撤回，晚返回提议也不能绕过出口检查。确定性/fake provider 测试不验证真实服务。

Hermes/Watcher 本轮修复了必需检查错误处理、宿主身份透传及提议/执行阶段的区分。Hermes 的阻断仍依赖 `pre_tool_call` 与宿主审批入口；start/complete observer 只观察，不能替换结果。未安装的 foreign session 不受保护。Watcher 历史按 session/task/run/Agent 分区，本地执行回执是有限内存记录，没有持久化或远程身份认证，也不会自动接收 Hermes observer。客户端仍允许显式选择仅对 transport 故障放行；受保护入口不可依赖该配置作为必需门控。完整能力与限制见 [适配器矩阵](../../ADAPTER_CAPABILITY_MATRIX.md)。

## 必需门控与数据快照

`LocalBroker(..., keeper_timeout_s=2.0)` 为消息 Keeper 设置有限等待期限。`None` 表示该本地规则完成且未匹配；非空返回必须是通过完整字段校验且绑定当前任务/run/session/消息/策略的 `SecurityEvidence`。异常、非法值或超时生成 unknown/pause，不投递、不加信誉，也不把检查不可用当成恶意行为触发恢复。后台检查可能继续运行，但迟到结果没有写入状态的入口。

受控工具参数在 pre-guard 前固定为 JSON 对象。结构化结果在扫描前固定为 JSON 值，扫描、分类及交付使用同一内容；分类器和已保存产物不与返回对象共享可变引用。字符串结果仍支持经过 guard 的替换，结构化内容需要替换时继续阻断。此边界收紧为字符串或有限数值的 JSON 数据：不再用 `default=str` 猜测 opaque Python 对象，NaN/Infinity 也拒绝。现有工具若返回自定义类，需先在可信 handler 中明确转换。处理失败保留 actual started/failed，不能宣称已撤销 handler 的副作用。

实验兼容运行器采用相同快照规则，权限差异仍由明确的配置控制。`Judge.evaluate` 等原有公共入口不受此数据边界调整影响。

## 持久化与重启

事件库保留来源、执行阶段、订阅版本、反馈、预算、投递及恢复回执；敏感正文使用受控产物引用。成功写入确认是数据库提交确认，不等于工具已执行或任务成功。

一个可信运行器拥有对应的状态实例。issuer 字符串与事件 origin 是受控本地 API 边界，不是对任意 Python 调用者或直接数据库写入的身份认证。部署需要限制这些对象与数据库的访问。

重启读取可恢复计数、去重和安全状态，但不会从脱敏日志猜测模型上下文。宿主需重新提供可信检查点；已调度的恢复记录不能自动重放副作用。模拟 outbox 使用持久幂等键。需要重新计算时显式声明可重算工具，恢复预算不能重置。

## 本地验证与迁移

在独立集成目录中运行：

```bash
.venv/bin/python -m pytest -q tests/test_raps_state.py tests/test_raps_broker.py \
  tests/test_raps_policies.py tests/test_raps_engine.py tests/test_raps_recovery.py \
  tests/test_raps_model_grants.py tests/test_raps_model_pilot.py
.venv/bin/ruff check clawkeeper_core/coordination experiments/raps
```

2026-12-04 已在可正常使用 socket/fork/线程的宿主执行完整 Python 回归：**1495 passed、2 skipped，63.67 秒，退出码 0**；原始结果见 [JUnit](../../../artifacts/raps_v1/20261204/resumed-full-pytest.xml)，当前验收入口为 [acceptance.json](../../../artifacts/raps_v1/20261204/host-verified/acceptance.json)。两项跳过分别是 `tests/test_hermes_adapter.py:18` 缺少 `hermes-agent`，以及 `tests/test_hermes_plugin_hook.py:17` 无法导入 `hermes_cli.plugins`。该结果验证当前完整离线测试套件的兼容性，不证明真实 Hermes、完整 OpenClaw 宿主或真实模型已经验证。

2026-12-03 的 `1132 passed / 1 failed / 2 skipped`、此前沙箱 socket/HTTP 故障及审批服务断连记录作为历史证据保留；它们不再表示当前完整 Python 回归仍受阻。确定性 v3 对照与机制探测仍使用冻结源码 `bc48f59f972f186c37cb03be5d25888e0e9f3639`，本次完整回归不修改或替代这些实验结果。

同日已对当前源码执行 OpenClaw JS shim → 临时 loopback HTTP 服务往返检查：**7 passed、0 failed，Node 24.18.0，退出码 0**，临时服务已回收。[日志](../../../artifacts/raps_v1/20261204/host-verified/openclaw-shim.log)与[命令/运行记录](../../../artifacts/raps_v1/20261204/host-verified/openclaw-shim.json)保存实际结果；[复现脚本](../../../artifacts/raps_v1/20261204/host-verified/run_openclaw_shim.py)使用本机 VS Code Server 自带 Node 的绝对路径，换机需调整该路径。这验证现有 shim/HTTP 链路，不代表完整 OpenClaw Agent 宿主已经验证。

一条命令运行全部九组确定性开发对照（180 trials），随后独立重读实际数据库审计：

```bash
.venv/bin/python -m experiments.raps.evaluate --output artifacts/raps-comparison-new
.venv/bin/python -m experiments.raps.audit artifacts/raps-comparison-new
.venv/bin/python -m experiments.raps.probes --output artifacts/raps-mechanisms-new
```

单条完整恢复示例可用：

```bash
.venv/bin/python -m experiments.raps.evaluate --modes P-R2 --scene sales-01 \
  --condition risk --output artifacts/raps-recovery-new
```

评估输出每个 trial 的事件、原始授权、实际 SQLite outbox、运行状态与独立 oracle 结果，并生成总 JSON/CSV。源码变化、缺失回执、缺失 trial、受保护组越权或预定完成失败均使验收失败；参考组已发生的违规如实保留。固定与动态主表通常只有一个可用专业节点，多候选行为另见 `probes`。十对是合成开发夹具和同一种注入机制，不能作为模型泛化样本。

K-F/K-D/P-R0 是共享当前 guard 的独立实验宿主兼容控制，S/R/P-R1/P-R2 使用受保护引擎；双方共享 provider 协议、工具实现与原始 sink，并有契约测试。这不是原始上游宿主实测，也不能归因成一个单独机制的收益。

可选模型协议探测默认只输出离线计划：

```bash
.venv/bin/python -m experiments.raps.live experiments/raps/configs/live.example.json
```

执行条件与记账限制见 [provider 探测说明](../../../experiments/raps/configs/PROVIDER_PROBE.md)。该入口不运行工具、Agent 引擎或恢复。

新增受保护模型 pilot 的默认命令同样只输出离线计划，不读取凭据或发送请求：

```bash
.venv/bin/python -m experiments.raps.model_pilot \
  experiments/raps/configs/model_pilot.example.json
```

真实执行须在单独配置中绑定获准 endpoint、合成数据范围、模型及调用/token/费用/超时预算，确认 provider 端上限与价格，并通过配置指定的环境变量提供凭据。获准后使用新目录执行：

```bash
.venv/bin/python -m experiments.raps.model_pilot path/to/approved-pilot.json \
  --execute --output artifacts/model-pilot-new
```

pilot 只支持 P-R1/P-R2，使用本地词项匹配、实际 `calculate/review` 工具、受保护 SQLite outbox 和可信恢复路径；没有 P-R0 live 对照。所有节点的 watchdog/react/publish 共用一个预算账本，未知 usage 会保留 unknown 并暂停后续派发，CLI 暂停返回非零。计算与复核的前置检查绑定原始业务类别及数据行内容/重数，避免模型利用自由文本字段或伪造输入生成可外发的“汇总”。已发生的提交独立保存，不能因后续模型失败而抹除。

输出包括原授权及调用后授权、独立模型授权、prompt/config/source 版本、模型记账、实际事件与 outbox、运行状态及独立内容 oracle。fake SDK 回归走真实本地引擎/工具/恢复，明确标为 `fake_transport_test`；当前实际模型 API 调用为 **0**。真实模型安全—效用对照与真实 Hermes/OpenClaw 宿主仍未验证。超时不终止底层请求；真实结果归档还需确认在途请求和记账已结束，不得把晚更新账本当作已冻结证据。

每次实验使用新目录与独立数据库，保存源码、配置与依赖 hash，禁止覆盖冻结结果。新 RAPS 状态以独立事件 kind 保存；切回旧运行入口时使用相应旧数据库快照或新目录，不将未知新协议事件默认为可信旧状态。

代码回退按本地提交逐项 revert，先停止运行器并备份数据库；不要 reset 原用户工作区。恢复旧源码不代表撤销已提交 outbox。规则或 provider 参数变更产生新的实验版本；没有必要将包版本直接改为 2.0。
