"""Single-writer, private Linux state; only device-bound credential verifiers at rest."""

import fcntl
import os
import re
import stat
from contextlib import contextmanager, suppress
from pathlib import Path
from uuid import uuid4

from . import wire
from .pairing import Grant

FILE = "device.json"
FENCE = ".active"
VERSION = 2  # A v1 grant may come from an unconfirmed write; never adopt it.
MAX_BYTES = 2048
SALT = re.compile(r"[a-f0-9]{32}")
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
CREATE_PRIVATE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


class StateError(ValueError):
    def __init__(self):
        super().__init__("STATE_UNAVAILABLE")


def _private_file(info):
    if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_size > MAX_BYTES):
        raise StateError()


def _deserialize(data: bytes):
    obj = wire.parse_json(data.decode("utf-8"))
    if (not isinstance(obj, dict) or set(obj) != {"version", "grant"}
            or type(obj["version"]) is not int or obj["version"] != VERSION):
        raise StateError()
    grant = obj["grant"]
    if grant is None:
        return None
    if (not isinstance(grant, dict) or set(grant) != {"deviceId", "deviceDigest", "issuedAtMs",
                                                      "accessDigest", "accessSalt"}
            or not wire.matches(wire.FINGERPRINT, grant["deviceId"])
            or not wire.matches(wire.FINGERPRINT, grant["deviceDigest"])
            or type(grant["issuedAtMs"]) is not int or not 0 < grant["issuedAtMs"] < 2**53):
        raise StateError()
    access, salt = grant["accessDigest"], grant["accessSalt"]
    if (access is not None or salt is not None) and not (
        wire.matches(wire.FINGERPRINT, access) and wire.matches(SALT, salt)
    ):
        raise StateError()
    return Grant(grant["deviceId"], bytes.fromhex(grant["deviceDigest"]), grant["issuedAtMs"],
                 bytes.fromhex(access) if access is not None else None, salt)


class GrantStore:
    def __init__(self, directory: int):
        self.directory = directory
        self.initial_grant = self._load()
        self.available = True

    @classmethod
    @contextmanager
    def open(cls, path: Path):
        fd = None
        store = None
        try:
            try:
                parent = os.open(path.parent, DIR_FLAGS)
                try:
                    with suppress(FileExistsError):
                        os.mkdir(path.name, 0o700, dir_fd=parent)
                    fd = os.open(path.name, DIR_FLAGS, dir_fd=parent)
                    info = os.fstat(fd)
                    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                        raise StateError()
                    # Keep this directory inode locked through both listeners' shutdown and fence removal.
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    store = cls(fd)
                    store._arm()
                    os.fsync(parent)
                finally:
                    os.close(parent)
            except OSError:
                raise StateError() from None
            yield store
            # Reached only after a clean drain. Never erase evidence of a failed save, even on normal exit.
            if store.available:
                try:
                    os.unlink(FENCE, dir_fd=fd)
                    os.fsync(fd)
                except OSError:
                    raise StateError() from None
        finally:
            if store is not None:
                store.available = False  # A late handler must never use a closed or reused descriptor.
            if fd is not None:
                os.close(fd)

    def _arm(self):
        # Pre-arm before serving: a failing disk may not let us record a later revoke attempt at all.
        # O_EXCL refuses any existing fence, including a link; there is no automatic recovery.
        marker = os.open(FENCE, CREATE_PRIVATE, 0o600, dir_fd=self.directory)
        try:
            os.fchmod(marker, 0o600)
            os.fsync(marker)
        finally:
            os.close(marker)
        os.fsync(self.directory)

    def _check_existing(self):
        try:
            _private_file(os.stat(FILE, dir_fd=self.directory, follow_symlinks=False))
        except FileNotFoundError:
            return False
        return True

    def _load(self):
        try:
            if not self._check_existing():
                return None
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            with os.fdopen(os.open(FILE, flags, dir_fd=self.directory), "rb") as file:
                _private_file(os.fstat(file.fileno()))
                data = file.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise StateError()
            return _deserialize(data)
        except (OSError, ValueError, RecursionError):
            raise StateError() from None

    def save(self, grant: Grant | None):
        if not self.available:
            raise StateError()
        # Latch failures before touching storage, and do not infer that an error left FILE unchanged.
        self.available = False
        entry = None if grant is None else {
            "deviceId": grant.device_id, "deviceDigest": grant.token_digest.hex(), "issuedAtMs": grant.issued_at,
            "accessDigest": grant.access_digest.hex() if grant.access_digest is not None else None,
            "accessSalt": grant.access_salt,
        }
        data = wire.compact({"version": VERSION, "grant": entry}).encode("ascii") + b"\n"
        temporary = f".device-{uuid4().hex}"
        created = False
        try:
            self._check_existing()
            fd = os.open(temporary, CREATE_PRIVATE, 0o600, dir_fd=self.directory)
            created = True
            with os.fdopen(fd, "wb") as file:
                os.fchmod(file.fileno(), 0o600)
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary, FILE, src_dir_fd=self.directory, dst_dir_fd=self.directory)
            created = False
            os.fsync(self.directory)
        except OSError:
            raise StateError() from None
        finally:
            if created:
                with suppress(OSError):
                    os.unlink(temporary, dir_fd=self.directory)
        self.available = True
