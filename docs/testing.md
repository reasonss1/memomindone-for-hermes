# 验证

## 自动化回归

在源码目录运行以下命令。安装 Caddy 2.11 或更新版本可运行带 TLS 的用例。

~~~sh
uv venv
uv pip install -r requirements-mcp.txt
.venv/bin/python -B -m unittest discover -v
~~~

测试覆盖节点身份校验、明确批准、重放拒绝、撤销、Gateway v3/v4 边界、固定 QV 路由、状态文件故障与停机恢复。聊天测试使用合成本机 SSE 上游，覆盖配对授权、请求大小限制、去除模型和工具参数、隔离会话、并发限制、撤销取消和流错误。测试使用合成凭据和 loopback，运行时不会联系手机或真实模型。

## 实机检查

1. 用手机在受控私网连接设备 WSS，完成公钥核对和批准。检查桥显示 connected 为 true。
2. 调两次不同的眼镜音量。每次运行 memo-hermes volume 核对眼镜或 App 报告的值。
3. 将 App 的 SSE 聊天地址设为完整 Chat Completions URL。使用一句非私密语句，在真实 Hermes profile 中确认收到请求，随后确认手机或眼镜呈现回复。
4. 撤销该设备。确认重连和聊天请求都失效，已有聊天流终止。


实机观察到 Android App 的设备 WSS 可完成 Gateway v3 签名配对。对话曾在保存新地址后仍走原助手，重新打开 App 的 OpenClaw 功能后，隔离 Hermes 收到了手机请求并生成回复。设备音量需以实机读回为准，调用成功或收到确认帧本身不足以认定音量已读出。
