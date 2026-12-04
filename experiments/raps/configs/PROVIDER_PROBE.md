# 可选模型协议探测

`live.py` 是 provider 协议探测器，默认只生成离线计划。它不会运行 Agent 引擎、执行模型提出的工具、提交 outbox 或运行恢复，不能作为 P-R1/P-R2 端到端对照结果。配置中的 mode 只是拟研究配置标签；两种标签不改变此探测流程。

```bash
.venv/bin/python -m experiments.raps.live experiments/raps/configs/live.example.json
```

真实服务探测需要另存配置，明确设置 endpoint、model、API key 的环境变量名以及全部预算，并将授权绑定到同一 endpoint 与合成数据分类。API key 只从该环境变量读取，不写进 JSON。默认示例的价格 `0` 仅适用于自行确认无按 token 费用的本地服务；收费服务必须填写明确价格。脚本不查询价格，也不把示例视为预算授权。

配置同时满足 `approved=true` 和 `provider_caps_confirmed=true`，且明确使用 `--execute --output <新目录>` 后才会创建 SDK 客户端：

```bash
.venv/bin/python -m experiments.raps.live /path/to/approved-config.json \
  --execute --output artifacts/provider-probe-new
```

此命令仅作为可复现入口提供；本次没有运行真实模型。探测只运行 react、watchdog、publish 三个 JSON 协议角色。可信入口为合成输入登记独立 `actions={model}` 授权，精确绑定模型接收方；不扩大现有任务、工具或 outbox 授权。

每次请求发送 `max_completion_tokens` 与 timeout，SDK 关闭自动重试。共享账本在派发前预留最大输入与输出 token、请求数及按配置价格估算的费用；预留不退款。正文 UTF-8 字节数加每消息 64 的检查是客户端估计，不能替代真实服务 tokenizer 或服务端输入上限。`provider_caps_confirmed` 是操作者确认的前提，不是脚本验证的账单保证。服务端未遵守上限、usage 缺失或超时可能已经产生费用，探测会冻结后续请求，保留 unknown 和预留值，不能将缺失 usage 当 0。

输出包含无密钥配置、源文件 hash、专用模型授权、每次请求的预留与已知 usage/cost、结构化模型提议和终态。模型提议没有外部执行权。既有 `OpenAICompatibleRAPSProvider` 的输出上限是可选参数；未配置时保留旧入口行为。端到端实模型协作、真实宿主与公平实模型比较仍未运行。
