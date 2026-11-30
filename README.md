# MemoMindOne for Hermes

让 MemoMind One 的手机 App 通过 OpenClaw 兼容接口接入 Hermes Agent。App 通过设备 WebSocket 注册和配对，通过独立的 HTTP SSE 地址发送聊天文字并接收流式回复。已验证 Android App 的实机语音对话。只读音量查询仍为实验功能，当前测试机的回包尚未解码。

## 安装

需要 Linux、Python 3.11 或更新版本、uv，以及已安装的 Hermes Agent。

在已审阅的本地仓库运行以下命令。固定提交安装和卸载见[安装说明](docs/install.md)。

~~~sh
./bin/install.sh --local
~~~

## 配置 Hermes

创建一个独立的 Hermes profile，初次在这个 profile 中选择并登录模型提供方。

~~~sh
profile="$(memo-hermes init-hermes)"
env -u API_SERVER_KEY -u API_SERVER_HOST -u API_SERVER_PORT HERMES_HOME="$profile" hermes setup
~~~

初始化命令生成独立的 Hermes HTTP 凭据，配置 127.0.0.1:8643 并禁用聊天工具。再次使用时，profile 路径为 XDG_STATE_HOME 下的 memomindone-for-hermes/profiles/memomindone，默认位于 ~/.local/state。启动这个 Gateway，再从另一个终端启动桥。

~~~sh
env -u API_SERVER_KEY -u API_SERVER_HOST -u API_SERVER_PORT HERMES_HOME="$profile" hermes gateway run
~~~

~~~sh
memo-hermes serve --persist --proxy-ws-port 18791 --proxy-chat-port 18794
~~~

仅使用音量查询时，运行 memo-hermes init，然后启动带 --persist --proxy-ws-port 18791 的桥即可。

## 配置 MemoMind App

先经可信受控私网接入。在同一台服务器上，用有手机可信证书的专用 HTTPS 站点分别转发两条路由。边缘应配置来源限制、连接和速率限制、请求头和握手超时。专用站点示例见 [examples/memomind-private.caddy](examples/memomind-private.caddy)。桥的管理和 MCP 读接口固定留在 127.0.0.1:18790。

| App 字段 | 值 |
| --- | --- |
| Gateway WS 地址 | wss://你的专用域名/memomind/ws |
| SSE 聊天地址 | https://你的专用域名/v1/chat/completions |
| Access Token | 通过 memo-hermes new-access 在私密终端生成并复制，两个接口共用 |

保存后，如果对话仍进入 Memo AI，关闭并重新打开 App 的 OpenClaw 功能，再试一次。测试连接按钮检查设备 WebSocket。发起对话才能验证 SSE 地址。

### 配对和验证

1. 在 App 建立眼镜的蓝牙连接。运行 memo-hermes new-access，复制 Token 到 App 后点连接。邀请有效期五分钟。
2. 在 App 的设备身份页读取公钥或 SHA‑256 deviceId。运行 memo-hermes pending，对照指纹。匹配后用 memo-hermes approve REQUEST_ID DEVICE_FINGERPRINT 批准，再让 App 重连。
3. 用 memo-hermes status 看节点是否在线。运行 memo-hermes volume 并与 App 的眼镜音量对照。
4. 用一句非私密语句开始语音对话，核对 Hermes 返回的文字与 App 实际显示或播放的回复。桥只接收和返回聊天文字。Hermes profile 和模型提供方可按其设置保留这些文字。
5. 停用前用 memo-hermes revoke DEVICE_FINGERPRINT 撤销节点和聊天凭据，再关掉反代路由和进程。停止前台桥按一次 Ctrl-C，等待退出。

官方配置和接口参考见 [MemoMind App 指南](https://h5.memo-mind.com/policy?type=openclaw_guide&sceneCode=openclaw_guide&locale=zh-CN&isApp=true) 和 [Hermes API Server](https://hermes-agent.nousresearch.com/docs/user-guide/features/api-server)。

## Hermes 音量 MCP

在选定 profile 中按需注册只读 MCP。该进程从私有配置读取读凭据。若主进程继承了 MEMOMIND_ADMIN_TOKEN，先从 MCP 启动环境清除它。

~~~yaml
mcp_servers:
  memomind:
    command: /path/to/memo-hermes
    args: ["mcp"]
    tools:
      include: [query_volume]
    sampling:
      enabled: false
~~~

设备协议见 [docs/protocol.md](docs/protocol.md)。本项目以 MIT 许可发布，与 MemoMind 和 Hermes 项目各自独立。
