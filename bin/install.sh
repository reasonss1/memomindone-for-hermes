#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# != 1 ]]; then
    printf 'Usage: %s <40-character release commit SHA> | --local\n' "$0" >&2
    exit 2
fi

if [[ $1 == --local ]]; then
    package=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
elif [[ $1 =~ ^[a-fA-F0-9]{40}$ ]]; then
    package="git+https://github.com/reasonss1/memomindone-for-hermes.git@$1"
else
    printf 'Pass a full release commit SHA or --local from a reviewed checkout.\n' >&2
    exit 2
fi

if ! command -v uv >/dev/null; then
    printf 'Install uv and Python 3.11 or later before running this installer.\n' >&2
    exit 1
fi

export UV_TOOL_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/memomindone-for-hermes/tools"
export UV_TOOL_BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"

uv tool install --no-python-downloads -- "$package"
printf 'Next, run %q init to create private bridge credentials.\n' "$UV_TOOL_BIN_DIR/memo-hermes"
