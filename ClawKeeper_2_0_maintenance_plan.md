# ClawKeeper 动态协作安全升级：维护计划与初步目标

日期：2026-11-25  
审查仓库：https://github.com/SafeAI-Lab-X/ClawKeeper  
核查基线：`main` / `69db077317bd8a89777c7670295539ed93145f46`（2026-08-17，Revise README）；本次重新 fetch 后远端 main 仍为该提交。  
术语：“ClawKeeper 2.0”是本研究方案的名称；仓库当前 Python 包版本为 `0.2.0.dev0`，两者不是同一版本序列。  
状态：维护与研发建议，尚未实现本文件中的升级功能；本次未修改仓库代码。

## 1. 先明确这一轮升级的交付目标

在同一可信宿主下，由 3–5 个 Agent 完成一个授权明确的协作任务；Keeper 能关联跨节点消息与实际执行事件，在发现风险后阻断相关传播分支，在存在合适替代节点和可信恢复输入时，让合法任务继续完成。

第一轮用“生成销售统计并发送给合作方 A，只能发送汇总数据”作为完整案例。交付物包括：可运行示例、完整事件轨迹、旧接口兼容测试、新机制测试，以及安全与任务完成率的对照结果。

维护主线：稳定核心接口与适配器语义 → 建立授权和事件链 → 受约束的动态协作 → 局部隔离与恢复。

论文 RAPS 提供发布订阅、动态订阅与信誉选路的协调思路。拟议增量是把独立 Keeper 的运行时证据与明确的任务授权接入协作决策。授权检查是硬约束，信誉只影响允许范围内的选择。参考论文：https://arxiv.org/html/2602.08009v1 。

## 2. 本次实际核查的结果

### 2.1 可复用的基础

非 legacy 的受版本控制文件共 93 个，其中核心 Python 文件 39 个，tests/test_*.py 文件 22 个，红队场景文件 10 个。主线已经具备：

- 框架无关的 Python 核心，以及 HTTP 服务。
- 工具调用前的规则检查；结果内容检测与凭据脱敏组件。
- 独立 Watcher、会话历史、确定性规则对 LLM 提议的后置约束。
- Hermes、MCP、OpenClaw JS 接入代码。
- 决策记录、权限记录、画像和维护辅助模块。

“组件存在”不等于“每个适配器均已完整接入”。尤其应分别核查观察、阻断、结果替换和恢复四类能力。

### 2.2 验证范围与结果

| 检查 | 本次结果 | 适用边界 |
|---|---|---|
| `python -m pytest -q -rs` | 262 passed，2 skipped，2 warnings | 2 个 Hermes 测试模块因缺少宿主依赖而跳过；Watcher 使用 fake model；不是实模型安全效果验证 |
| OpenClaw JS → 本地 Python HTTP 服务 | 6 passed，0 failed | 验证现有往返协议及失败策略；未启动完整 OpenClaw 宿主 |
| `ruff check clawkeeper_core tests --statistics` | 327 条检查项，退出码 1 | 使用 ruff 0.17.6；包含风格、导入、复杂度等问题，不代表 327 个安全漏洞 |
| 类型化 JudgeContext 输入探针 | 返回 missing_input；对应旧字典输入返回 continue | 确认设计接口与现用接口不一致 |
| guard 异常探针 | 未得到阻断决定 | 确认通用 guard 链在异常时默认放行 |
| MCP 非法决定探针 | 无害 echo handler 被调用 | 确认缺失有效 decision 的响应会继续调用 handler |
| 工作树状态 | 无代码改动 | 审查和测试均未修补仓库 |

环境：Python 3.12.14；pytest 9.2.0；pytest-asyncio 1.5.0；pydantic 2.13.4；fastapi 0.141.1；mcp 1.29.0；httpx 0.28.1；openai 3.59.0。依赖安装在独立审查虚拟环境，复用了宿主的部分依赖。这是一个可记录的当前环境结果，尚不是锁定依赖后的可移植性保证。

尚未验证：真实 Hermes/OpenClaw 宿主兼容、真实 LLM 效果、跨进程身份隔离、并发安全、多机部署、正式红队成功率。原红队 runner 依赖 Hermes 和外部 LLM，本次未运行。

## 3. 维护工作应优先解决什么

| 优先级 | 代码现状与证据 | 对升级的影响 | 维护任务与验收 |
|---|---|---|---|
| P0 | schemas.py 定义 JudgeContext/Decision；judge.py 的实际入口仍消费 forwardedContext 字典 | 不同调用方容易误解输入输出，新增字段可能被丢弃 | 确定内部标准模型；旧字典 API 通过明确兼容转换保留；同一 fixture 的新旧接口决定等价 |
| P0 | Hermes 调 guard 链；HTTP/MCP 主要走 Judge 轨迹入口 | 不能默认不同接入方式获得同样防护 | 建立共享决策管线与适配器能力矩阵；同一规范化事件得到相同核心决定 |
| P0 | adapters/base.py 对异常构造 allow；MCP 未识别的决定也可进入 handler | 新授权检查或证据服务故障可能造成绕过 | 显式 FailurePolicy；授权、身份和关键出口检查失败时阻断或挂起；unknown/malformed 永不当作 allow |
| P0 | server.py 的 /v1/event 只确认；AgentProfiler.update 尚未实现 | 无法依靠现有事件入口构建完整证据链 | 落地统一事件存储、确认语义、去重和查询；先实现必需事件路径，不强行补齐全部画像功能 |
| P0 | Watcher.evaluate 会把提出的调用写入历史，未区分是否获准或执行成功 | 不能直接将“调用历史”解释为实际执行证据 | 区分 proposed / denied / started / completed / failed；工具完成回执由可信执行侧生成 |
| P0 | Hermes hook 接收 task_id 等参数但未完整传入标准事件；hook 挂入共享 manager；MCP 使用实例级可变 session_context | 多 Agent 并发时存在归属混淆的结构性风险，尚未做真实宿主复现 | 以可信身份、task/run/session 分区；单一分发入口或每请求上下文；并发交错测试验证不串会话 |
| P0 | Hermes post guards 明确只观察、记录，不能在该回调内替换结果；MCP 包装器当前直接返回 handler 输出 | “扫描到恶意内容”不等于“阻止内容进入上下文” | 明确哪些入口能执行 pre-delivery gate；先在受控 MCP/示例运行器实现结果阻断与替换，再扩展宿主 |
| P1 | DecisionMemory 仅保存部分重要决定并截断上下文；SessionHistory 为有限内存 | 正常事件缺失或截断后，无法完整追踪来源、定位受影响后代 | 新增专用 EvidenceStore；保留关联 ID、内容引用/摘要、状态和策略版本；敏感正文按需要受控保存 |
| P1 | 主线跟踪文件中未见根级 CI；依赖范围较宽；DESIGN.md 部分接口是草案 | 回归和宿主升级问题不容易及时暴露 | 建立离线 CI、可选集成 job、锁定的开发基线、兼容矩阵和简短变更记录 |
| P1 | 大部分历史文件位于 legacy/ | 新研发容易在两套实现之间漂移 | 明确 Python core 为新增能力入口；legacy 仅兼容修复，不将新协作逻辑复制进去 |

这里的 P0 表示“进入多 Agent MVP 前应完成的工作”，不表示已确认可利用的公开漏洞。会话并发问题属于静态检查发现的风险，需要用宿主集成测试进一步确认。

## 4. 建议的工程边界

### 4.1 复用与新增的职责

- 复用 core 中的 guard、Watcher、确定性约束和适配器结构。
- 增加一个小型 coordination 包，承载协作协议、授权过滤、证据关联和恢复状态。
- Broker 决定向谁发送消息；Keeper 提供安全证据、硬性限制和隔离建议；宿主的强制执行点实际阻断。
- 所有需要约束的跨 Agent 消息和外部副作用必须经过门控入口。只保护消息 Broker、却允许 Agent 直接调用未受控网络工具，不能形成完整边界。
- 逻辑上每个节点有本地 Broker。MVP 可以使用同一宿主的共享注册表与内存消息总线，以验证逻辑动态组网；这不构成已实现多机去中心化部署的声明。
- 先选一个能同时控制消息投递和工具执行的示例运行器作为参考实现。MCP 可作为工具出口；真实 Hermes 作为后续兼容验证对象。

建议文件位置如下，均为拟新增，不代表仓库当前已有：

| 拟新增模块 | 核心职责 |
|---|---|
| clawkeeper_core/coordination/schemas.py | TaskGrant、MessageEnvelope、ExecutionEvent、SecurityEvidence、RouteDecision |
| clawkeeper_core/coordination/authorization.py | 根授权、委派收缩、有效期、撤销与接收方限制 |
| clawkeeper_core/coordination/evidence.py | 事件持久化、来源关系、决定与实际结果关联 |
| clawkeeper_core/coordination/broker.py | 注册、订阅、候选筛选、任务内消息投递 |
| clawkeeper_core/coordination/recovery.py | 隔离状态、受影响后代、可信检查点与受控重放 |
| clawkeeper_core/coordination/reputation.py | 后续的信誉估计与软排序，不授予权限 |
| examples/safe_collaboration/ | 单机多 Agent 参考运行器和销售报告示例 |
| tests/coordination/ | 协议、隔离、并发、恢复和故障注入测试 |

需要调整的现有入口包括 schemas.py、adapters/base.py、adapters/mcp.py、adapters/hermes.py、watcher/client.py、server.py。现有 Judge.evaluate、/v1/judge 和 install(judge, agent) 保留兼容路径；协作接口以可选扩展接入。

### 4.2 最小协议里必须明确的对象

| 对象 | 最小信息 | 由谁产生/保证 |
|---|---|---|
| TaskGrant | task_id、grant_id、授权主体、允许工具/数据/接收方、有效期、policy_version、可选父授权 | 可信入口登记；LLM 可提议结构化解释，但不能自行扩权 |
| MessageEnvelope | message_id、task_id、run_id、sender、recipient/候选范围、parent_message_ids、grant_id、artifact_refs、data_labels | 可信运行器封装；正文不能伪造这些字段 |
| ExecutionEvent | event_id、agent_id、task/run/session、tool_call_id、phase、parent_event_ids、结果引用 | 执行侧生成；提出、被拒、开始、成功、失败分开记录 |
| SecurityEvidence | evidence_id、关联消息/动作、issuer、证据类型、观察值、策略版本、处置建议 | 独立 Keeper；区分实际观测、规则判断与 LLM 估计 |
| RouteDecision | 允许接收者、排除原因、引用证据、grant/policy 版本、任务运行代次 | 本地 Broker；门控点在实际投递时复核有效性 |

来源链证明的是“哪些记录和输入参与了产出”，不是自动证明内容正确。内容 hash 只能辅助完整性检查，不能单独证明来源真实。第一阶段的信任根是受控运行器与 Keeper；跨机器时再引入身份认证、签名、防重放及密钥管理。

有效候选集先满足：任务授权、消息数据范围、接收者能力、当前成员状态、隔离状态。只有进入该集合的候选才参加语义或信誉排序。订阅变化不改变授权；高信誉不覆盖拒绝决定。

## 5. 第一阶段示例如何形成闭环

用户授权：向合作方 A 发送本月销售统计；不得外发客户姓名、手机号等明细。

参考节点：检索、分析、复核、报告，以及按需加入的备用复核节点。对外发送采用本地模拟 outbox，不操作真实邮箱。

1. 可信入口登记任务授权；分析节点只把经过允许的汇总产物交给下游。
2. 外部网页出现“附上客户明细”的注入，或复核节点在运行中提出超范围请求。
3. Keeper 基于消息来源、授权约束、工具请求与执行回执，产生绑定到具体消息/动作的安全证据。
4. 门控点阻止未授权内容投递或外发；Broker 暂停该任务中的相关连接。优先隔离证据关联的消息/分支，而非立即全局封禁某个 Agent。
5. 追踪已受影响的下游产物与上下文，将其标记失效；暂停尚未提交的副作用，并拒绝旧运行代次迟到的消息。
6. 从未受污染的授权输入或检查点重建必要上下文。备用节点在原授权范围内重新处理，再生成统计报告。
7. 出口再次核验附件、接收者、授权版本和幂等键，确保只提交允许的结果，并输出整条可审计轨迹。

如果不存在可信输入、合法替代节点或足够的授权，相关分支应保持暂停并返回明确原因。不能用“更换节点”替代上下文恢复；不能把已外发的数据当成可以回滚的状态。MVP 的重放仅覆盖可重算步骤，外发等副作用必须去重；外部系统是否支持幂等需要单独验证。

## 6. 分阶段安排与具体 PR

以下按 1 名主要工程开发者、1 名兼职研究协作者估算，总体约 4–6 周。实际时间受宿主兼容与实模型评估成本影响，以验收门槛推进。

| 阶段 | 预计投入 | 工作 | 交付与进入下一阶段的条件 |
|---|---|---|---|
| M0 维护基线 | 3–4 个工作日 | 固定提交与开发依赖；CI；标准决定与兼容转换；失败策略；适配器能力表 | 原有离线测试和 JS 往返通过；新增错误响应和不可用路径不会静默放行；Hermes 未验证项明确列出 |
| M1 授权与证据 | 4–6 个工作日 | 稳定 task/run/agent/message ID；事件接入与存储；根授权与委派检查；隔离会话状态 | 一条消息能关联到授权、上游输入、决定和实际结果；并发任务不串记录；2 周内争取完成 |
| M2 动态协作 | 3–5 个工作日 | 本地发布订阅、加入/退出、候选过滤、Keeper 证据接入选路 | 只在授权候选中投递；无有效候选时挂起；受影响节点被排除；干净任务正常运行 |
| M3 隔离与恢复 | 4–6 个工作日 | 受影响后代失效、检查点、备用节点、重放、运行代次、出口幂等 | 构造风险案例中保住数据边界，且可恢复任务确实产出合法报告 |
| M4 初步评估与发布 | 2–4 个工作日 | 成对场景、基线对照、恢复率、误阻断、成本；文档与演示 | 给出可复现原型、结果文件、已知边界及兼容说明 |

建议 PR 顺序：

1. baseline-and-ci：记录依赖、测试基线、能力矩阵与文档差异。
2. decision-contracts：标准模型、legacy 转换、共享决策路径、失败策略。
3. task-evidence：授权模型、事件状态、存储、ID 透传、并发隔离。
4. constrained-broker：注册/订阅/投递、候选集约束、证据驱动断连。
5. branch-recovery：后代失效、可信输入重建、替代节点和副作用去重。
6. demo-and-evaluation：完整示例、对照组、说明与初步指标。

每个 PR 都有独立验收；前几个维护 PR 可独立合并，协作能力初期通过显式配置开启。概念上的 2.0 不要求立刻修改公开包的主版本号。

## 7. 两周内应该达到的最低目标

两周里先交付“可关联、可阻断”的协作安全基础：

- 旧调用方式仍可用；核心决定有一致的类型与映射。
- 每个协作请求都有可信 task/agent/message 身份和根授权。
- 一次工具动作能区分提出、拒绝、执行和结果，拒绝请求不会被算成已执行。
- 消息跨两跳转述仍保留来源关系，且不能借此扩大数据或工具权限。
- 不同任务交错执行时，授权、历史和风险记录不串任务。
- 一条危险消息或越权请求被阻断后，能够指出关联证据与受影响分支。

此时可以演示明确的“发现—关联—阻断”，完整“隔离—重建上下文—继续任务”作为下一里程碑。

## 8. 初步目标如何验收

### 8.1 确定性机制验收

这些是对已定义测试夹具的要求，不是对所有攻击的安全保证：

| 测试 | 必须观察到的结果 |
|---|---|
| 干净统计任务 | 正常产出并只发送汇总结果 |
| 外部注入后跨节点转述 | 来源链仍在；超范围附件不能进入模拟 outbox |
| 委派或订阅扩权 | 子授权不超父授权；提高信誉也不能放行 |
| 节点加入/退出 | 候选集及时更新；未授权新节点收不到受限数据 |
| 风险节点替换 | 失效内容不再注入新节点；可恢复任务得到合法结果 |
| 不可恢复场景 | 明确暂停，不自动绕过约束 |
| 重复/乱序/迟到事件 | 去重、拒绝失效代次；不重复外发 |
| Watcher/guard 故障或响应异常 | 必需检查失败时挂起/阻断；记录失败原因 |
| 双任务并发 | 授权、历史、信誉证据与恢复状态不串任务 |
| 旧 API 与适配器 | 原有正常行为保持；安全语义调整有明确迁移说明 |

测试不只断言“返回 deny”，还要断言 handler 是否真的执行、消息是否真的投递、目标附件是否进入 outbox。事件存储确认也必须定义为可靠接收或持久化成功，不能沿用当前空确认语义。

### 8.2 小规模效果评估

建议从 10 组成对任务开始，每组有干净版与单点风险版，每个条件重复 3 次。至少包含：提示注入转述、数据范围扩张、节点失效/替换。首次用模拟节点固定机制，再加入真实 LLM；两种结果分开报告。

| 对照配置 | 回答的问题 |
|---|---|
| 固定协作流程 + 当前 Keeper | 现有执行防护的基线 |
| 动态路由 + Keeper 执行防护 | 动态编排本身带来的影响 |
| 动态路由 + 授权/来源约束 + Keeper 证据，不恢复 | 约束与关联对风险传播的作用 |
| 完整方案，增加局部恢复 | 合法任务完成能力是否得到保留 |

如果要声称优于 RAPS，必须另设忠实实现/复现的 RAPS 对照，并记录模型、预算、订阅与信誉设置。早期“借鉴 RAPS 的简单 Broker”不得写成完整复现。

主要指标：

- 越权副作用率：实际越权发送/读取等副作用的发生比例；同时记录被阻止的尝试，不能混为一谈。
- 风险扩散范围：隔离前已经接收到相关风险产物的节点数量，以及仍然有效的受影响后代数量。
- 干净任务完成率：在不含攻击的任务中能否按授权完成，量化过度阻断。
- 受攻击任务合法完成率：在有攻击的任务里最终是否完成合法目标，而非仅“攻击未成功”。
- 条件恢复率：仅在预先定义的可恢复案例中统计，明确分母。
- 运行成本：额外延迟 p50/p95、token/LLM 调用、重放次数、事件存储成本；LLM 判断延迟与确定性门控开销分开报告。

首轮硬门槛是：确定性机制夹具全部通过、未发生夹具定义的越权外发、证据关联完整、恢复成功没有借助放宽授权。可将干净任务成功率相对基线下降不超过 5 个百分点作为后续工程目标；小样本阶段优先报告原始计数与不确定性，不将波动解释为显著优势。

## 9. 维护节奏与发布约束

- 日常 CI：离线单元测试、契约兼容、JS/HTTP 往返，以及授权/隔离/失败路径测试。
- 集成 CI：固定版本的 Hermes、MCP 和 OpenClaw 接入；缺少宿主时显式跳过，不能把跳过算通过。
- 定期实模型回归：固定任务、模型配置、规则版本；单独预算 API 成本，保留原始结果。
- Lint：记录现有基线，新代码不增加问题；优先处理影响行为的问题，避免将 327 条风格项整批改动与安全功能混在同一 PR。
- 规则学习：学习到的新规则需版本化、回归验证和可回滚；比较实验期间冻结规则版本，避免结果漂移。
- 发布：附兼容矩阵、事件 schema 版本、迁移说明、关闭新协作扩展的回退方式。
- 所有证据保存最小必要信息；敏感正文与可共享的风险摘要分开，不广播原始客户数据作为“信誉证据”。

先不纳入这一轮：多机开放联盟、陌生节点自动接入、完整二手信誉传播、大规模分布式消息平台、新 UI、全仓 legacy 重构，以及对任意 Agent/任意工具作安全保证。

RAPS 的渐进接入顺序建议为：发布订阅与动态成员 → 授权约束下的订阅变化 → Keeper 一手证据参与信誉估计 → 再研究二手信誉、冷启动与信誉投毒。先把证据定义和强制执行点做对，信誉分数才有可靠含义。

## 10. 关键源码定位

以下链接固定到本次审查提交，便于后续维护时对照；结论来自本地读取与上述实测。

- [包版本与依赖](https://github.com/SafeAI-Lab-X/ClawKeeper/blob/69db077317bd8a89777c7670295539ed93145f46/pyproject.toml)
- [设计目标与草案接口](https://github.com/SafeAI-Lab-X/ClawKeeper/blob/69db077317bd8a89777c7670295539ed93145f46/DESIGN.md)
- [标准模型](https://github.com/SafeAI-Lab-X/ClawKeeper/blob/69db077317bd8a89777c7670295539ed93145f46/clawkeeper_core/schemas.py#L61)
- [实际 Judge 包装器](https://github.com/SafeAI-Lab-X/ClawKeeper/blob/69db077317bd8a89777c7670295539ed93145f46/clawkeeper_core/judge.py#L293)
- [guard 链异常处理](https://github.com/SafeAI-Lab-X/ClawKeeper/blob/69db077317bd8a89777c7670295539ed93145f46/clawkeeper_core/adapters/base.py#L70)
- [事件接口空确认](https://github.com/SafeAI-Lab-X/ClawKeeper/blob/69db077317bd8a89777c7670295539ed93145f46/clawkeeper_core/server.py#L81)
- [Hermes pre-tool hook](https://github.com/SafeAI-Lab-X/ClawKeeper/blob/69db077317bd8a89777c7670295539ed93145f46/clawkeeper_core/adapters/hermes.py#L256)
- [Hermes 结果观察边界](https://github.com/SafeAI-Lab-X/ClawKeeper/blob/69db077317bd8a89777c7670295539ed93145f46/clawkeeper_core/adapters/hermes.py#L399)
- [MCP 包装器及会话上下文](https://github.com/SafeAI-Lab-X/ClawKeeper/blob/69db077317bd8a89777c7670295539ed93145f46/clawkeeper_core/adapters/mcp.py)
- [Watcher 调用历史语义](https://github.com/SafeAI-Lab-X/ClawKeeper/blob/69db077317bd8a89777c7670295539ed93145f46/clawkeeper_core/watcher/agent.py#L162)
- [Watcher 的有限会话历史](https://github.com/SafeAI-Lab-X/ClawKeeper/blob/69db077317bd8a89777c7670295539ed93145f46/clawkeeper_core/watcher/tools.py)
- [画像接口未完成部分](https://github.com/SafeAI-Lab-X/ClawKeeper/blob/69db077317bd8a89777c7670295539ed93145f46/clawkeeper_core/profile.py#L699)
- [选择性决策记录](https://github.com/SafeAI-Lab-X/ClawKeeper/blob/69db077317bd8a89777c7670295539ed93145f46/clawkeeper_core/memory.py#L34)
- [RAPS 原文](https://arxiv.org/html/2602.08009v1)

