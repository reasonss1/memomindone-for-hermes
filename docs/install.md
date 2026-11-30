# 安装与卸载

支持 Linux、Python 3.11 或更高版本和 `uv`。发布后，把下面的 `RELEASE_COMMIT_SHA` 替换为发布页标明的完整 40 位提交哈希，即可从已审阅的版本安装。

```bash
UV_TOOL_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/memomindone-for-hermes/tools" \
UV_TOOL_BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}" \
uv tool install --no-python-downloads \
  'git+https://github.com/reasonss1/memomindone-for-hermes.git@RELEASE_COMMIT_SHA'
```

在已审阅的本地 checkout 中也可执行 `./bin/install.sh --local`。如果 `memo-hermes` 尚未进入 `PATH`，直接运行 `"${XDG_BIN_HOME:-$HOME/.local/bin}/memo-hermes"`。

安装只创建专用 Python 环境和 `memo-hermes` 命令。运行 `memo-hermes init` 创建私有凭据，按 [项目使用说明](../README.md) 启动桥、配置选定的 Hermes profile 和 MemoMind App。监听端口和反向代理由运行步骤配置。

卸载前先停止自己启动的桥。如果曾在 Hermes profile 内添加 MCP 条目，使用 `hermes -p PROFILE mcp remove memomind` 移除该条目，名称以自己安装时使用的为准。

```bash
UV_TOOL_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/memomindone-for-hermes/tools" \
UV_TOOL_BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}" \
uv tool uninstall memomindone-for-hermes
```

本地 checkout 中也可执行 `./bin/uninstall.sh`。凭据和配对状态保存在各自的 XDG 目录。若要退役已配对的手机，在停止桥之前按使用说明撤销配对，再按需清理自己的凭据和状态。
