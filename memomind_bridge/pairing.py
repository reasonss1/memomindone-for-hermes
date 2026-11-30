"""One temporary invite and one approved, identity-bound node."""

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from time import monotonic
from uuid import uuid4

from . import wire


def digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("ascii")).digest()


def matches_digest(expected: bytes | None, value: str | None) -> bool:
    return expected is not None and value is not None and hmac.compare_digest(expected, digest(value))


def derive_device_token(access: str, device_id: str, salt: str) -> str:
    # Stable for token-only clients (including lost hello), without retaining plaintext at rest.
    purpose = f"memomind-bridge/node-token/v1/{device_id}/{salt}".encode("ascii")
    return wire.encode64(hmac.digest(access.encode("ascii"), purpose, "sha256"))


@dataclass
class Pending:
    request_id: str
    device_id: str
    approved: bool = False

    def public(self):
        return {"requestId": self.request_id, "deviceId": self.device_id,
                "command": wire.COMMAND, "approved": self.approved}


@dataclass
class Invite:
    token_digest: bytes = field(repr=False)
    expiry: float
    uses_access: bool
    pending: Pending | None = None


@dataclass(frozen=True)
class Grant:
    device_id: str
    token_digest: bytes = field(repr=False)
    issued_at: int
    access_digest: bytes | None = field(default=None, repr=False)
    access_salt: str | None = None


class Pairing:
    def __init__(self, ttl, grant=None, save=None):
        self.ttl = ttl
        self.invite: Invite | None = None
        self.grant: Grant | None = grant
        self._save = save

    def start(self, token: str, *, uses_access: bool):
        self.invite = Invite(digest(token), monotonic() + self.ttl, uses_access)

    def current_invite(self):
        if self.invite and self.invite.expiry <= monotonic():
            self.invite = None
        return self.invite

    def pending(self):
        invite = self.current_invite()
        return invite.pending if invite else None

    def admit(self, proof: wire.ConnectProof, *, allow_bootstrap: bool = True):
        if proof.bootstrap_token and not allow_bootstrap:
            raise wire.WireError("setup codes are local only", detail="AUTH_BOOTSTRAP_TOKEN_INVALID")
        if self.grant and not proof.bootstrap_token:
            return self.reconnect(self.grant, proof)

        invite = self.current_invite()
        presented = proof.bootstrap_token or (proof.token if proof.device_token is None else None)
        invalid = wire.WireError("invalid enrollment credential", detail=(
            "AUTH_BOOTSTRAP_TOKEN_INVALID" if proof.bootstrap_token else "AUTH_TOKEN_MISMATCH"
        ))
        if (not invite or self.grant or invite.uses_access == bool(proof.bootstrap_token)
                or not matches_digest(invite.token_digest, presented)
                or (invite.pending and invite.pending.device_id != proof.device_id)):
            raise invalid
        proof.verify()
        if not proof.declares_control:
            raise wire.WireError("node must declare memomind.control", detail="COMMAND_NOT_DECLARED")
        if not invite.pending:
            invite.pending = Pending(str(uuid4()), proof.device_id)
        if not invite.pending.approved:
            raise wire.WireError("pairing required: device pairing required", code="NOT_PAIRED", detail={
                "code": "PAIRING_REQUIRED", "reason": "not-paired", "deviceId": proof.device_id,
                "requestId": invite.pending.request_id, "requestedRole": "node", "requestedScopes": [],
                "recommendedNextStep": "wait_then_retry", "retryable": True, "pauseReconnect": False,
            })
        access = proof.token if invite.uses_access else None
        salt = secrets.token_hex(16) if access else None
        token = derive_device_token(access, proof.device_id, salt) if access and salt else secrets.token_urlsafe(32)
        grant = Grant(proof.device_id, digest(token), wire.now_ms(), invite.token_digest if access else None, salt)
        self.commit(grant)
        self.invite = None
        return token, grant.issued_at

    def commit(self, grant: Grant | None):
        if self._save:
            self._save(grant)
        self.grant = grant

    @staticmethod
    def reconnect(grant: Grant, proof: wire.ConnectProof):
        invalid = wire.WireError("invalid paired device credential", detail="AUTH_DEVICE_TOKEN_MISMATCH")
        if grant.device_id != proof.device_id:
            raise invalid
        uses_access = matches_digest(grant.access_digest, proof.token)
        if proof.device_token:
            # If both fields are present they must both be valid for this grant.
            if proof.token and not uses_access and not matches_digest(grant.token_digest, proof.token):
                raise invalid
            token = proof.device_token
        elif uses_access and proof.token and grant.access_salt:
            token = derive_device_token(proof.token, proof.device_id, grant.access_salt)
        else:
            token = proof.token
        if token is None or not matches_digest(grant.token_digest, token):
            raise invalid
        proof.verify()
        return token, grant.issued_at
