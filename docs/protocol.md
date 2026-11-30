# 协议核对与来源

下面的结论以固定源码版本为准，公共在线文档可能比这些版本更新。没有使用或安装 OpenClaw CLI、Gateway、插件包；没有导入或运行 Hermes 源码。本项目实现是独立的 Python 代码，参考协议字段和签名输入顺序，没有拷贝 MemoMind、OpenClaw 或 Hermes 源码文件。

## MemoMind

- 公共插件：[memo-mind/memomind-openclaw-plugin@31395fe](https://github.com/memo-mind/memomind-openclaw-plugin/tree/31395fe643bccadc36a76b0cc072eac9d182e18d)。该版本的 [package.json](https://github.com/memo-mind/memomind-openclaw-plugin/blob/31395fe643bccadc36a76b0cc072eac9d182e18d/package.json) 为 `2026.3.20`，声明 `openclaw >=2026.7.1-2` 和 `license: MIT`；所查提交未见独立 `LICENSE`，不能把该声明推广到手机 App、网页或固件，也不是本项目的许可声明。
- [README](https://github.com/memo-mind/memomind-openclaw-plugin/blob/31395fe643bccadc36a76b0cc072eac9d182e18d/README.md) 和 [index.ts](https://github.com/memo-mind/memomind-openclaw-plugin/blob/31395fe643bccadc36a76b0cc072eac9d182e18d/index.ts) 说明的是 **已配对** App node 的调用：选在线 node，检查它声明 `memomind.control`，传 `op: QV`。插件调用 `api.runtime.nodes.list/invoke`，并解包 `payload`/`payloadJSON`；没有定义手机端的注册流程、音量回包结构或桥接聊天协议。`/memomind` 是 OpenClaw 内的命令，不是眼镜聊天通道。
- [厂商 H5 指导](https://h5.memo-mind.com/policy?type=openclaw_guide&sceneCode=openclaw_guide&locale=zh-CN&isApp=true) 明确要求将 SSE 聊天地址设置为完整的 OpenAI Chat Completions URL，Gateway WS 单独用于节点配对和设备控制。两条连接使用同一 App Access Token。

## OpenClaw Gateway（公开协议，非 Hermes 协议）

核对 `v2026.7.1-2` 指向 [0790d9f](https://github.com/openclaw/openclaw/tree/0790d9f593ad30c940ed93b5872a8cf6d6f3cf8c)，该源码的 [LICENSE](https://github.com/openclaw/openclaw/blob/0790d9f593ad30c940ed93b5872a8cf6d6f3cf8c/LICENSE) 是 MIT，版权 `(c) 2026 OpenClaw Foundation`。

- [version.ts](https://github.com/openclaw/openclaw/blob/0790d9f593ad30c940ed93b5872a8cf6d6f3cf8c/packages/gateway-protocol/src/version.ts)、[frames.ts](https://github.com/openclaw/openclaw/blob/0790d9f593ad30c940ed93b5872a8cf6d6f3cf8c/packages/gateway-protocol/src/schema/frames.ts)、[Gateway WS 协议文档](https://docs.openclaw.ai/gateway/protocol)：请求 `req`、响应 `res`、推送 `event`；首事件 `connect.challenge` 包含 nonce/ts，客户端 `connect`，成功为 `res.payload.type=hello-ok`。`v4` 是当前引用的协议；官方的 v3/N−1 node 窗口有插件命令限制。本桥的设备 WSS 入口接受只支持 v3 的 MemoMind App node，并在 hello-ok 中返回协商版本。本机 WS 继续要求 v4。两版本使用相同的签名、配对、凭据和固定 QV 权限。
- 签名：[device-auth.ts](https://github.com/openclaw/openclaw/blob/0790d9f593ad30c940ed93b5872a8cf6d6f3cf8c/packages/gateway-client/src/device-auth.ts) 与服务端 [handshake-auth-helpers.ts](https://github.com/openclaw/openclaw/blob/0790d9f593ad30c940ed93b5872a8cf6d6f3cf8c/src/gateway/server/ws-connection/handshake-auth-helpers.ts) 确认 Ed25519 签名和签名原料，先核验 v3（绑定标准化 platform/family），再 v2；两者都绑定 `deviceId/clientId/mode/role/scopes/signedAt/token/nonce`。签名选择 `auth.token` 优先，再 `auth.deviceToken`，最后 `auth.bootstrapToken`，与 JSON 键顺序无关。桥要求原始公钥 SHA-256 指纹，校验本连接 nonce 和 ±120 秒时间窗口。v2 没有签客户端平台元数据；这些元数据不参与桥的权限决策。
- [client.ts](https://github.com/openclaw/openclaw/blob/0790d9f593ad30c940ed93b5872a8cf6d6f3cf8c/packages/gateway-client/src/client.ts) 的 `selectConnectAuth/assembleConnectParams` 区分输入的 Gateway token 和缓存的 device token；无前者时旧客户端可将后者也填进 `auth.token`。[auth-context.ts](https://github.com/openclaw/openclaw/blob/0790d9f593ad30c940ed93b5872a8cf6d6f3cf8c/src/gateway/server/ws-connection/auth-context.ts) 先验共享凭据，再以 `deviceToken` 或 `token` 回退候选验设备令牌；[message-handler.ts](https://github.com/openclaw/openclaw/blob/0790d9f593ad30c940ed93b5872a8cf6d6f3cf8c/src/gateway/server/ws-connection/message-handler.ts) 另行判定签名、`NOT_PAIRED` 与批准身份，然后签发 `hello-ok.auth.deviceToken`。本桥不接受通用共享 Gateway 密钥：Access Token 只用于一个短时待配对或已绑定身份。重连仅接受准确匹配的 `token`（Access 或 device token）、`deviceToken`，或两者都匹配；不接受冲突值、password 或可信代理身份。
- [setup-code.ts](https://github.com/openclaw/openclaw/blob/0790d9f593ad30c940ed93b5872a8cf6d6f3cf8c/src/pairing/setup-code.ts)、[设备与 node pairing 区别](https://docs.openclaw.ai/gateway/pairing)：官方兼有设备身份/角色批准与 node 命令面批准。参考 setup code 是无 padding 的 Base64URL JSON（含 `url`、`bootstrapToken`）；浏览器 UI/RPC、原生 App operator token handoff 和持久存储都是另一个层面。本桥只发 `role=node, scopes=[]` 的单设备令牌。必须由管理员核对公钥指纹与 request ID，先批准身份和**唯一固定只读路径**，再由同一身份重连消耗短时邀请；没有自动批准、其他角色、官方 pairing RPC/UI、复用旧凭据、额外 operator handoff 或云端绑定。
- [nodes.ts schema](https://github.com/openclaw/openclaw/blob/0790d9f593ad30c940ed93b5872a8cf6d6f3cf8c/packages/gateway-protocol/src/schema/nodes.ts)、[nodes.ts handlers](https://github.com/openclaw/openclaw/blob/0790d9f593ad30c940ed93b5872a8cf6d6f3cf8c/src/gateway/server-methods/nodes.ts)、[node-registry.ts](https://github.com/openclaw/openclaw/blob/0790d9f593ad30c940ed93b5872a8cf6d6f3cf8c/src/gateway/node-registry.ts)、[invoke-result handler](https://github.com/openclaw/openclaw/blob/0790d9f593ad30c940ed93b5872a8cf6d6f3cf8c/src/gateway/server-methods/nodes.handlers.invoke-result.ts)：上游 `node.invoke` 是操作方 RPC，真正发给 node 的是 `node.invoke.request` event（`id/nodeId/command/paramsJSON/timeoutMs/idempotencyKey`）；node 回传 `node.invoke.result` RPC，服务端看连接和 node ID，再以 invoke ID 匹配，忽略迟到结果。桥的外部入口是独立只读 HTTP/MCP，**不是**可调用 `node.invoke` 的 operator WS；从 node 只接受 result 方法，也只对当前配对、当前连接仍声明命令的 node 发 `QV`。不实现 command discovery、node list、offline work、mobile wake、官方重试/幂等或对话 RPC；`idempotencyKey` 是每个独立请求的随机标识，不承诺客户端去重。

## Hermes

核对本机源码 `bf0203a794a07aac3ff764972ab9087baa4e4f4e`（只读）和公开文档：

- [构建 Hermes Plugin](https://hermes-agent.nousresearch.com/docs/developer-guide/plugins)；`hermes_cli/plugins.py` 的 `PluginContext.register_tool` 是 Hermes Python 工具注册，不是 OpenClaw 的 `api.runtime.nodes`。
- [Hermes MCP](https://hermes-agent.nousresearch.com/docs/user-guide/features/mcp)：`tools/mcp_tool_transport.py` 支持配置 stdio `command/args/env/cwd`；`tools/mcp_tool_config.py` 管理环境注入，`tools/mcp_tool_registration.py` 支持 `tools.include`。选 MCP 是为了把一个无参数只读动作交给 Hermes，不在核心源码内实现新的 WS 网关。
- [Hermes API Server](https://hermes-agent.nousresearch.com/docs/user-guide/features/api-server)：`gateway/platforms/api_server.py` 定义本机 OpenAI-compatible HTTP 路由、bearer 校验、默认 `127.0.0.1:8642` 与 agent toolset 选择；不是 App 的 node WS，也不该把 node 文本或模型输入直接交给默认 profile。`chat` 是隔离的本地手工客户端，没有设备桥接逻辑。

## 状态机（桥的约定）

1. `POST /local/v1/pair/access`（管理员，JSON `{accessToken}`）设置一个短时邀请，响应仅含有效期。首个正确 `auth.token` 和签名绑定 pending；未批准以 `NOT_PAIRED/PAIRING_REQUIRED` 关闭 1008。旧 `pair/start` setup-code 仅供本机兼容，不是 App 输入，代理入口不接受 bootstrap 握手。
2. 管理员从 `GET /local/v1/pair/pending` 读请求、核验指纹，用 `POST /local/v1/pair/approve` 的 `deviceId/requestId` 明确批准，设备以同一把私钥、新 challenge 及尚未到期的同一 token 重连才签发 `hello-ok.auth.deviceToken`（只有 `role=node, scopes=[]`）。Access Token 在配对后变成该身份的备用重连凭据，支持 App 一直发送 `auth.token` 或首次 `hello-ok` 丢失。device token 以 Access Token 为 HMAC-SHA256 密钥，域标识、设备 ID 和该次绑定随机 salt 为消息，服务端只写凭据摘要和 salt。`GET /local/v1/pair/status` 只报告已绑定指纹、在线状态和允许的能力；`POST /local/v1/pair/revoke` 同时撤销两种凭据并断开。
3. `POST /local/v1/volume`（只读 bearer，无体/无查询串）只有在线、已声明能力、无在途读时才发固定事件。成功只输出 `{"volume":N}`；客户端节点错误 `502 DEVICE_ERROR`；回包形状未知或冲突 `502 INVALID_RESULT`；断线 `503 NODE_OFFLINE`；超时 `504 DEVICE_TIMEOUT`。外部不读取任何其他载荷或设备自报诊断文字。

所有入口均仅监听 IPv4 loopback、核对 Host、拒绝 Origin。默认本机管理/读入口拒绝转发头，切勿反代它；设备代理后端只有 `/memomind/ws`，同机 HTTPS 边缘必须强制 TLS，转发头不是身份或加密证明。最多 8 条 WS，每入口最多 2 条待认证握手；仅代理后端额外限制升级速率（突发 24，每秒补充 2），不信任转发 IP。消息最大 16 KiB、定时 tick、无压缩。只允许可信受控私网接入；来源 ACL、连接数、速率和超时必须由边缘独立执行，示例片段不提供这些策略，不保证抵御 DoS。TLS 实测见 [测试记录](testing.md)，不是用户网络或厂商 App 的实测。

持久授权使用 v2。加目录独占锁后创建排他的 `.active` 标记，按标记文件、状态目录、父目录顺序 `fsync`，全部成功才允许监听。操作先 `fsync` 同目录临时文件，再原子替换和 `fsync` 目录，确认后才更新内存授权。如果任一步失败，本次运行不再使用设备状态，标记也不会被清理。崩溃发生在任意运行阶段时，由事先持久化的标记挡住重启，而不依赖故障时还能写盘。只在全部监听器关闭和处理器退出后、持锁且无写入故障时清理标记并同步目录；如果仅清理同步失败，旧标记可能仍在，但此时状态本身已确认。无自动回放、无 v1 自动迁移，见 README 的离线重配步骤。不防备份或快照回滚。

首次 SIGINT/SIGTERM 请求有序停机，不取消排空；再次收到信号可打断排空，此时不会解除隔离。路由在全部监听器就绪前及开始排空后拒绝新业务请求（HTTP 503 `BRIDGE_NOT_READY`）。绑定/开始监听的 I/O 错误只在启动阶段识别：它们仍以启动失败退出，只有失败点和其他已启动监听器均已正常清理、请求归零且状态健康时才解锁前清除标记。运行或清理阶段的异常不会被当成可直接重试的启动错误。


## App 聊天

- App 向专用 HTTP 入口 POST /v1/chat/completions，使用已批准设备的 Access Token。撤销配对同时断开设备、终止当前聊天并使聊天凭据失效。聊天入口有独立的 loopback 监听器。设备和管理接口不会转发到 Hermes API。
- 只使用最近一条 user 文本。忽略客户端指定的模型、工具、会话标识和较早消息，由独立 Hermes profile 决定模型和保留会话。每个配对使用桥生成的会话 ID，在桥进程的有效期内保留连续性。
- 接受标准 Chat Completions JSON 请求。stream 为 true 时返回 OpenAI 格式的文字增量和 [DONE]，否则返回汇总 JSON。上游错误按固定错误码返回。忽略工具进度和模型推理事件。
- 临时接入用的反代只接收原生 App。发布配置示例使用可信私网。接入互联网还需要在入口实施来源限制、并发和新建速率限制，并关闭请求正文和凭据日志。
