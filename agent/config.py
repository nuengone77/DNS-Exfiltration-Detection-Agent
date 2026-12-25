"""Read configs/agent.yaml (contract section 9). Any problem stops the agent with a ConfigError."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, fields
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class AgentConfig:
    agent_id: str
    log_channel: str
    start_from: str
    poll_interval_s: float
    max_events_per_poll: int
    spool_dir: Path
    spool_file_max_bytes: int
    spool_max_bytes: int
    server_ip: str      # "" = collect only
    server_port: int
    secrets_dir: Path
    send_interval_s: float
    max_batch_events: int
    max_batch_bytes: int
    heartbeat_interval_s: float
    config_sha256: str  # of the file itself, not a setting


def load_config(path: Path, root: Path = ROOT) -> AgentConfig:
    try:
        data = path.read_bytes()
        raw = yaml.safe_load(data.decode("utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        raise ConfigError(f"{path} is missing, unreadable or not valid YAML") from None
    names = {f.name for f in fields(AgentConfig)} - {"config_sha256"}
    if not isinstance(raw, dict) or set(raw) != names:
        wrong = sorted(names ^ set(raw)) if isinstance(raw, dict) else sorted(names)
        raise ConfigError(f"{path}: missing or unknown settings: {', '.join(map(str, wrong))}")

    def number(name: str, low: float, high: float, kinds: tuple[type, ...] = (int,)) -> None:
        if isinstance(raw[name], bool) or not isinstance(raw[name], kinds) or not low <= raw[name] <= high:
            raise ConfigError(f"{name}: must be a number from {low} to {high}")

    if not isinstance(raw["agent_id"], str) or not re.fullmatch(r"[a-z0-9-]{3,32}", raw["agent_id"]):
        raise ConfigError("agent_id: 3 to 32 characters, a-z, 0-9 or -")
    # It becomes an argument and part of an XML file for wevtutil.
    if not isinstance(raw["log_channel"], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._/-]{0,254}", raw["log_channel"]):
        raise ConfigError("log_channel: not the name of a Windows event log")
    if raw["start_from"] not in ("now", "oldest"):
        raise ConfigError("start_from: must be now or oldest")
    number("poll_interval_s", 0.2, 60, (int, float))
    number("max_events_per_poll", 10, 100_000)
    number("spool_file_max_bytes", 1_000_000, 1_000_000_000)
    # Room for the file being written, a full one, and one round of unusually long events.
    number("spool_max_bytes", max(20_000_000, 3 * raw["spool_file_max_bytes"]), 1_000_000_000_000)
    number("server_port", 1, 65535)
    number("send_interval_s", 0.2, 3600, (int, float))
    number("max_batch_events", 1, 5000)
    number("max_batch_bytes", 20_000, 16_000_000)  # the longest possible event is about 10,000 bytes
    number("heartbeat_interval_s", 5, 60, (int, float))  # the server says "silent" after 120 s
    if raw["server_ip"] != "":
        try:
            ip = ipaddress.IPv4Address(raw["server_ip"] if isinstance(raw["server_ip"], str) else "")
        except ValueError:
            raise ConfigError("server_ip: must be an IPv4 address, not a name; empty to collect only") from None
        if not ip.is_private or ip.is_unspecified:
            raise ConfigError("server_ip: must be an address inside the lab")
    folders = {}
    for name in ("spool_dir", "secrets_dir"):
        if not isinstance(raw[name], str) or not raw[name]:
            raise ConfigError(f"{name}: must be the name of a folder")
        folders[name] = root / raw[name]
    return AgentConfig(**{**raw, **folders, "config_sha256": hashlib.sha256(data).hexdigest()})
