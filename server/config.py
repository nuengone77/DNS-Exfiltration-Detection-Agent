"""Read configs/server.yaml and the agents' key files (contract section 9).

Any problem stops the server with a ConfigError that names the setting but never its value.
Tokens are stored only as SHA-256. The HMAC key has to be readable by the server, so each
one is in its own file, outside git.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

import jsonschema
import yaml

ROOT = Path(__file__).resolve().parents[1]

_POSITIVE = {"type": "number", "exclusiveMinimum": 0}
_TEXT = {"type": "string", "minLength": 1}


def _object(properties: dict[str, Any]) -> dict[str, Any]:
    return {"type": "object", "properties": properties, "required": list(properties),
            "additionalProperties": False}


_SCHEMA = _object({
    "bind_ip": _TEXT,
    "port": {"type": "integer", "minimum": 1024, "maximum": 65535},
    "db_path": _TEXT,
    "detection_config": _TEXT,
    "max_body_bytes": {"type": "integer", "minimum": 1024, "maximum": 16 * 1024 * 1024},
    "replay_window_s": {"type": "integer", "minimum": 1, "maximum": 3600},
    "rate_limit": _object({"requests_per_s": _POSITIVE, "burst": {"type": "integer", "minimum": 1}}),
    "agent_silent_after_s": {"type": "integer", "minimum": 1},
    "scoring_timeout_s": _POSITIVE,
    "agents": {"type": "array", "minItems": 1, "items": _object({
        "agent_id": _TEXT,
        "token_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "hmac_key_file": _TEXT,
    })},
})


class ConfigError(RuntimeError):
    """The server must not start with this configuration."""


@dataclass(frozen=True)
class AgentCredential:
    token_sha256: str
    hmac_key: bytes

    @property
    def fingerprint(self) -> str:
        """Changes with the token or the key, but reveals neither (both are long and random)."""
        return hashlib.sha256(b"fingerprint" + self.token_sha256.encode() + self.hmac_key).hexdigest()[:16]

    def __repr__(self) -> str:  # keep the key out of logs and tracebacks
        return "AgentCredential(...)"


@dataclass(frozen=True)
class ServerConfig:
    bind_ip: str
    port: int
    db_path: Path
    detection_config: Path
    max_body_bytes: int
    replay_window_s: int
    requests_per_s: float
    burst: int
    agent_silent_after_s: int
    scoring_timeout_s: float
    agents: dict[str, AgentCredential]

    def for_audit(self) -> dict[str, Any]:
        """Every setting except the agents, which create_app describes by fingerprint."""
        return {f.name: str(v) if isinstance(v := getattr(self, f.name), Path) else v
                for f in fields(self) if f.name != "agents"}


def check_bind_ip(text: str) -> None:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        raise ConfigError("bind_ip: must be an IP address") from None
    if ip.is_unspecified or ip.is_multicast or not ip.is_private:
        raise ConfigError("bind_ip: must be the lab interface address, not 'all interfaces' or a public one")


def _read_key(path: Path, name: str) -> bytes:
    try:
        text = path.read_text(encoding="ascii").strip()
        mode = path.stat().st_mode
    except (OSError, UnicodeDecodeError):
        raise ConfigError(f"{name}: key file is missing or unreadable") from None
    if os.name == "posix" and mode & 0o077:
        raise ConfigError(f"{name}: key file must be readable by its owner only (chmod 600)")
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        raise ConfigError(f"{name}: key file must hold 64 lowercase hex characters")
    return bytes.fromhex(text)


def load_config(path: Path, root: Path = ROOT) -> ServerConfig:
    """Relative paths inside the file are taken from `root`."""
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        raise ConfigError("server config is missing, unreadable or not valid YAML") from None
    problem = jsonschema.exceptions.best_match(jsonschema.Draft202012Validator(_SCHEMA).iter_errors(raw))
    if problem:
        where = ".".join(str(p) for p in problem.absolute_path) or "top level"
        raise ConfigError(f"{where}: fails the '{problem.validator}' check")
    check_bind_ip(raw["bind_ip"])

    agents: dict[str, AgentCredential] = {}
    for i, entry in enumerate(raw["agents"]):
        key = _read_key(root / entry["hmac_key_file"], f"agents.{i}.hmac_key_file")
        if entry["agent_id"] in agents:
            raise ConfigError(f"agents.{i}.agent_id: registered twice")
        if any(entry["token_sha256"] == a.token_sha256 or key == a.hmac_key for a in agents.values()):
            raise ConfigError(f"agents.{i}: every agent needs its own token and key")
        agents[entry["agent_id"]] = AgentCredential(entry["token_sha256"], key)
    limit = raw["rate_limit"]
    return ServerConfig(raw["bind_ip"], raw["port"], root / raw["db_path"], root / raw["detection_config"],
                        raw["max_body_bytes"], raw["replay_window_s"], limit["requests_per_s"],
                        limit["burst"], raw["agent_silent_after_s"], raw["scoring_timeout_s"], agents)
