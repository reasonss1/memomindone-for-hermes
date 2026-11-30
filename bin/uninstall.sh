#!/usr/bin/env bash
set -euo pipefail

export UV_TOOL_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/memomindone-for-hermes/tools"
export UV_TOOL_BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"

exec uv tool uninstall memomindone-for-hermes
