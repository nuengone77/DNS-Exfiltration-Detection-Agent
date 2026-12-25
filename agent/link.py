"""Signed messages to the server (contract sections 3 and 4). Used for batches and heartbeats.

Plain HTTP (decision D7 is open): the agent cannot tell a false server from the real one, and the names can be
read on the lab network. The token and the key never appear in a log.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NamedTuple

from agent.config import AgentConfig, ConfigError

TIMEOUT_S = 15
_MAX_REPLY = 2_000_000
HINTS = {
    401: "it does not accept this token or key. Were they replaced, or was the server not restarted after that?",
    403: "agent_id in configs/agent.yaml is not the name this token belongs to",
    409: "it already has other events under this number. Was this machine reset to a snapshot, or data/agent deleted? "
         "Then register a new agent name, or start the server with a new database",
    413: "the batch is too large: raise max_body_bytes on the server",
    429: "too many requests",
}
WRONG_CLOCK = "the server refuses the time of this machine. Compare the clocks of both machines"


def read_secrets(config: AgentConfig) -> tuple[str, bytes]:
    def read(path: Path, pattern: str) -> str:
        try:
            text = path.read_text(encoding="ascii").strip()
        except (OSError, UnicodeDecodeError):
            raise ConfigError(f"{path} is missing or unreadable. scripts/agents.py on the server makes it") from None
        if not re.fullmatch(pattern, text):
            raise ConfigError(f"{path} does not hold what scripts/agents.py wrote")
        return text
    return (read(config.secrets_dir / "agent.token", r"[A-Za-z0-9_-]{32,128}"),
            bytes.fromhex(read(config.secrets_dir / "agent.key", r"[0-9a-f]{64}")))


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="milliseconds") + "Z"


class Answer(NamedTuple):
    status: int
    code: str             # error code, or ""
    reply: dict[str, Any]
    wait: float | None    # seconds the server asks to wait


class Link:
    def __init__(self, config: AgentConfig, token: str, key: bytes) -> None:
        self._server, self._token, self._key = (config.server_ip, config.server_port), token, key

    def post(self, path: str, body: bytes) -> Answer:
        """OSError or HTTPException if there is no answer."""
        signature = hmac.new(self._key, body, hashlib.sha256).hexdigest()
        # An address, not a name: sending must not cause DNS lookups. http.client ignores proxies and redirects.
        connection = http.client.HTTPConnection(*self._server, timeout=TIMEOUT_S)
        try:
            connection.request("POST", path, body, {
                "Authorization": f"Bearer {self._token}", "X-Signature": f"sha256={signature}", "Content-Type": "application/json"})
            response = connection.getresponse()
            data = response.read(_MAX_REPLY)
        finally:
            connection.close()
        try:
            reply = json.loads(data)
        except (ValueError, RecursionError):
            reply = None
        reply = reply if isinstance(reply, dict) else {}
        error = reply.get("error")
        code = error.get("code") if isinstance(error, dict) else ""
        wait = response.getheader("Retry-After", "")
        return Answer(response.status, code if isinstance(code, str) and re.fullmatch(r"[a-z0-9_]{1,40}", code) else "", reply,
                      float(wait) if re.fullmatch(r"[0-9]{1,4}", wait) else None)
