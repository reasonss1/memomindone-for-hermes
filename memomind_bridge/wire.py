"""Subset of the documented OpenClaw node wire format; see docs/protocol.md."""

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass, field
from time import time_ns
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROTOCOL = 4
WSS_NODE_MIN_PROTOCOL = 3
COMMAND = "memomind.control"
MAX_FRAME = 16 * 1024
TICK_MS = 15_000
ID = re.compile(r"[A-Za-z0-9_.:-]{1,100}")
FINGERPRINT = re.compile(r"[a-f0-9]{64}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43,128}")
BASE64URL = re.compile(r"[A-Za-z0-9_-]+")
ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


class WireError(Exception):
    """Only static descriptions and deliberately selected public metadata go on the wire."""

    def __init__(self, message, *, code="INVALID_REQUEST", detail=None):
        self.error = {"code": code, "message": message}
        if detail is not None:
            self.error["details"] = {"code": detail} if isinstance(detail, str) else detail
        super().__init__(message)


def now_ms():
    return time_ns() // 1_000_000


def encode64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode64(value, size):
    if not matches(BASE64URL, value) or len(value) != (size * 8 + 5) // 6:
        raise WireError("invalid device identity encoding")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except binascii.Error:
        raise WireError("invalid device identity encoding") from None
    if encode64(raw) != value:
        raise WireError("invalid device identity encoding")
    return raw


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def compact(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False)


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        obj[key] = value
    return obj


def _non_json(_):
    raise ValueError("invalid JSON constant")


def parse_json(data):
    return json.loads(data, object_pairs_hook=_unique_object, parse_constant=_non_json)


def event(name, payload):
    return {"type": "event", "event": name, "payload": payload}


def response(request_id, *, payload=None, error=None):
    frame = {"type": "res", "id": request_id, "ok": error is None}
    frame.update({"payload": payload} if error is None else {"error": error})
    return frame


def request_frame(data: str):
    try:
        frame = parse_json(data)
    except (ValueError, RecursionError):
        raise WireError("invalid JSON frame") from None
    if (not isinstance(frame, dict) or frame.keys() - {"type", "id", "method", "params"}
            or frame.get("type") != "req" or not matches(ID, frame.get("id"))
            or not matches(ID, frame.get("method"))):
        raise WireError("invalid request frame")
    return frame["id"], frame["method"], frame.get("params")


def _ascii_metadata(value):
    if (not isinstance(value, str) or len(value) > 64 or not value.isascii()
            or any(not char.isprintable() or char == "|" for char in value)):
        raise WireError("invalid client metadata")
    return value.strip().translate(ASCII_LOWER)


@dataclass(frozen=True)
class ConnectProof:
    protocol: int
    device_id: str
    token: str | None = field(repr=False)
    device_token: str | None = field(repr=False)
    bootstrap_token: str | None = field(repr=False)
    declares_control: bool
    public_key: bytes = field(repr=False)
    signature: bytes = field(repr=False)
    signed_messages: tuple[bytes, ...] = field(repr=False)

    def verify(self):
        key = Ed25519PublicKey.from_public_bytes(self.public_key)
        for message in self.signed_messages:
            try:
                key.verify(self.signature, message)
                return
            except InvalidSignature:
                continue
        raise WireError("invalid device signature", detail="DEVICE_AUTH_SIGNATURE_INVALID")


def connect_proof(params, nonce, *, allow_node_v3=False):
    if not isinstance(params, dict):
        raise WireError("invalid connect parameters")
    low, high = params.get("minProtocol"), params.get("maxProtocol")
    minimum = WSS_NODE_MIN_PROTOCOL if allow_node_v3 else PROTOCOL
    if type(low) is not int or type(high) is not int or high < minimum or not 1 <= low <= min(PROTOCOL, high):
        raise WireError("unsupported Gateway protocol range", detail="PROTOCOL_MISMATCH")
    protocol = min(PROTOCOL, high)
    client = params.get("client")
    if (not isinstance(client, dict) or params.get("role") != "node" or client.get("mode") != "node"
            or params.get("scopes", []) != []):
        raise WireError("only unscoped node connections are supported", detail="ROLE_NOT_ALLOWED")
    client_id = client.get("id")
    platform = _ascii_metadata(client.get("platform"))
    family = _ascii_metadata(client.get("deviceFamily", ""))
    if not matches(ID, client_id) or not platform or not _ascii_metadata(client.get("version")):
        raise WireError("invalid client metadata")
    commands = params.get("commands", [])
    if not isinstance(commands, list) or len(commands) > 64 or not all(matches(ID, c) for c in commands):
        raise WireError("invalid node commands")

    device = params.get("device")
    if not isinstance(device, dict) or set(device) != {"id", "publicKey", "signature", "signedAt", "nonce"}:
        raise WireError("signed device identity required", detail="DEVICE_IDENTITY_REQUIRED")
    if device["nonce"] != nonce:
        raise WireError("device nonce mismatch", detail="DEVICE_AUTH_NONCE_MISMATCH")
    stamp = device["signedAt"]
    if type(stamp) is not int or stamp < 0 or abs(now_ms() - stamp) > 120_000:
        raise WireError("stale device signature", detail="DEVICE_AUTH_SIGNATURE_EXPIRED")
    pub = decode64(device["publicKey"], 32)
    signature = decode64(device["signature"], 64)
    device_id = hashlib.sha256(pub).hexdigest()
    if device_id != device["id"]:
        raise WireError("device fingerprint mismatch", detail="DEVICE_AUTH_DEVICE_ID_MISMATCH")

    auth = params.get("auth")
    if not isinstance(auth, dict) or not auth or auth.keys() - {"bootstrapToken", "token", "deviceToken"}:
        raise WireError("device credential required", detail="AUTH_REQUIRED")
    if not all(matches(TOKEN, val) for val in auth.values()):
        raise WireError("invalid device credential", detail="AUTH_REQUIRED")
    token, device_token, bootstrap = auth.get("token"), auth.get("deviceToken"), auth.get("bootstrapToken")
    if bootstrap and len(auth) != 1:
        raise WireError("conflicting device credentials", detail="AUTH_REQUIRED")
    # Upstream signature precedence is independent of the JSON member order.
    # Signature formats v3/v2 are not Gateway protocol versions; both bind the nonce.
    binding = f"{device_id}|{client_id}|node|node||{stamp}|{token or device_token or bootstrap}|{nonce}"
    messages = (f"v3|{binding}|{platform}|{family}".encode("ascii"), f"v2|{binding}".encode("ascii"))
    return ConnectProof(protocol, device_id, token, device_token, bootstrap, COMMAND in commands, pub, signature, messages)


def hello(conn_id, token, issued_at, uptime_ms, *, protocol):
    return {
        "type": "hello-ok", "protocol": protocol,
        "server": {"version": "memomind-bridge/0.1", "connId": conn_id},
        "features": {"methods": ["node.invoke.result"], "events": ["tick", "node.invoke.request"]},
        "snapshot": {"presence": [], "health": {}, "stateVersion": {"presence": 0, "health": 0},
                     "uptimeMs": uptime_ms},
        "auth": {"deviceToken": token, "role": "node", "scopes": [], "issuedAtMs": issued_at},
        "policy": {"maxPayload": MAX_FRAME, "maxBufferedBytes": MAX_FRAME, "tickIntervalMs": TICK_MS},
    }


def invoke_event(request_id, device_id, timeout_ms):
    return event("node.invoke.request", {
        "id": request_id, "nodeId": device_id, "command": COMMAND,
        "paramsJSON": compact({"op": "QV"}), "timeoutMs": timeout_ms,
        "idempotencyKey": str(uuid4()),
    })


def validate_result(params, device_id):
    if (not isinstance(params, dict) or params.keys() - {"id", "nodeId", "ok", "payload", "payloadJSON", "error"}
            or not matches(ID, params.get("id")) or params.get("nodeId") != device_id
            or type(params.get("ok")) is not bool):
        raise WireError("invalid invocation result or mismatched node identity")


def volume_value(params):
    """A conservative local projection, not a claim about the real App response schema."""
    def one(obj):
        if not isinstance(obj, dict) or ("op" in obj and obj["op"] != "QV"):
            raise ValueError("invalid result")
        keys = set(obj) - {"op"}
        if keys == {"result"} and obj.get("op") == "QV":
            result = obj["result"]
            pattern = r"Query the volume successful, +current volume is: +([0-9]{1,3})\.?"
            if not isinstance(result, str) or not (match := re.fullmatch(pattern, result.strip(), re.IGNORECASE | re.ASCII)):
                raise ValueError("invalid QV result")
            value = int(match[1])
        elif keys in ({"volume"}, {"v"}):
            value = obj[next(iter(keys))]
        else:
            raise ValueError("invalid result")
        if type(value) is not int or not 0 <= value <= 100:
            raise ValueError("invalid result")
        return value

    values = []
    if "payload" in params:
        values.append(one(params["payload"]))
    if (encoded := params.get("payloadJSON")) is not None:
        if not isinstance(encoded, str):
            raise ValueError("invalid result")
        values.append(one(parse_json(encoded)))
    if not values or len(set(values)) != 1:
        raise ValueError("missing or conflicting result")
    return values[0]
