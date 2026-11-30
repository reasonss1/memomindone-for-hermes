"""Create the bridge's standalone Hermes profile without starting Hermes."""

import json
import os
import stat
from contextlib import suppress
from pathlib import Path

from . import credentials, wire


def _require_private(path: Path, kind, mode: int) -> None:
    info = path.lstat()
    credentials.require_private(info, kind)
    if stat.S_IMODE(info.st_mode) != mode:
        raise PermissionError(f"Expected mode {mode:o} on {path}")


def initialize_profile(*, port: int = 8643) -> Path:
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Hermes API server port must be between 1 and 65535")

    namespace = credentials.user_dir("XDG_STATE_HOME", ".local/state")
    profiles = namespace / "profiles"
    profile = profiles / "memomindone"
    for directory in (namespace, profiles):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        _require_private(directory, stat.S_ISDIR, 0o700)

    key_directory = credentials.initialize(include_chat=True)
    key = credentials.read_token(key_directory, "hermes")
    if not wire.matches(wire.TOKEN, key):
        raise ValueError("Invalid Hermes API server credential")

    config = {
        "gateway": {
            "standalone": True,
            "api_server": {"enabled": True, "host": "127.0.0.1", "port": port, "max_concurrent_runs": 1},
        },
        "platform_toolsets": {"api_server": ["no_mcp"]},
        "mcp_servers": {},
        "display": {"show_reasoning": False, "tool_progress": "off"},
    }
    files = {"config.yaml": json.dumps(config, indent=2) + "\n", ".env": f"API_SERVER_KEY={key}\n"}
    try:
        profile.mkdir(mode=0o700)
    except FileExistsError:
        _require_private(profile, stat.S_ISDIR, 0o700)
        for name in files:
            with suppress(FileNotFoundError):
                _require_private(profile / name, stat.S_ISREG, 0o600)
        raise FileExistsError(f"Hermes profile already exists at {profile}") from None

    created = []
    try:
        _require_private(profile, stat.S_ISDIR, 0o700)
        for name, content in files.items():
            path = profile / name
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            created.append(path)
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                os.fchmod(file.fileno(), 0o600)
                file.write(content)
    except BaseException:
        for path in created:
            with suppress(OSError):
                path.unlink()
        with suppress(OSError):
            profile.rmdir()
        raise
    return profile
