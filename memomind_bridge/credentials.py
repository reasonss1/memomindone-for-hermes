import os
import secrets
import stat
import tempfile
from pathlib import Path


NAMESPACE = "memomindone-for-hermes"
KEYS = {"admin": "MEMOMIND_ADMIN_TOKEN", "read": "MEMOMIND_READ_TOKEN", "hermes": "MEMOMIND_HERMES_KEY"}


def user_dir(variable, fallback):
    path = Path(os.environ.get(variable) or Path.home() / fallback)
    return (path if path.is_absolute() else Path.home() / fallback) / NAMESPACE


def config_dir():
    return user_dir("XDG_CONFIG_HOME", ".config")


def state_dir():
    return user_dir("XDG_STATE_HOME", ".local/state") / "device"


def require_private(details, file_type):
    if not file_type(details.st_mode) or details.st_uid != os.getuid() or details.st_mode & 0o077:
        raise PermissionError("Expected a private, owned file or directory")


def get_token(role):
    override = os.environ.get(KEYS[role])
    if override is not None:
        return override
    return read_token(config_dir(), role)


def read_token(directory, role):
    try:
        require_private(directory.lstat(), stat.S_ISDIR)
        fd = os.open(directory / f"{role}.token", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return ""
    with os.fdopen(fd, encoding="ascii") as secret:
        require_private(os.fstat(secret.fileno()), stat.S_ISREG)
        value = secret.read(129).rstrip("\n")
    if not 43 <= len(value) <= 128:
        raise ValueError("Invalid local credential")
    return value


def initialize(*, include_chat=False):
    directory = config_dir()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    require_private(directory.lstat(), stat.S_ISDIR)
    roles = ("admin", "read", "hermes") if include_chat else ("admin", "read")
    for role in roles:
        fd, temporary = tempfile.mkstemp(dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="ascii") as secret:
                secret.write(f"{secrets.token_urlsafe(32)}\n")
            try:
                os.link(temporary, directory / f"{role}.token")
            except FileExistsError:
                pass
            if not read_token(directory, role):
                raise ValueError("Missing local credential")
        finally:
            os.unlink(temporary)
    return directory
