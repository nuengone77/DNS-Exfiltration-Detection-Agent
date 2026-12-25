"""Register agents: create, replace and revoke their token and HMAC key (O-4; AU1, AU2).

Run on the server machine, from the repository root:

    python -m scripts.agents add win-vm-01 --bind-ip 192.168.56.10    (--bind-ip: first time only)
    python -m scripts.agents delivered win-vm-01    after copying the two files to the agent's machine
    python -m scripts.agents rotate win-vm-01
    python -m scripts.agents revoke win-vm-01
    python -m scripts.agents list

The server reads its settings when it starts, so restart it after add, rotate and revoke.
UNTIL THAT RESTART a revoked or replaced token still works.

No secret is ever printed or taken from the command line. Where they are:
    configs/server.yaml                   SHA-256 of the token, and the name of the key file
    secrets/<agent>.<number>.key          the HMAC key, which the server needs
    secrets/to_agent/<agent>/agent.token  the only copy of the token ) for the agent's machine,
    secrets/to_agent/<agent>/agent.key    the same HMAC key          ) then delete with `delivered`
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml

from common.private_dir import make_private
from server.config import ROOT, ConfigError, check_bind_ip, load_config

_AGENT_ID = re.compile(r"[a-z0-9-]{3,32}")  # contract section 2
_AGENTS_BLOCK = re.compile(r"^agents:.*\n?(?:(?:[ \t#-].*)?\n|[ \t#-].*\Z)*", re.M)
_RESTART = "Restart the server now: until then the old state stays in force."


def _write_new(path: Path, text: str) -> None:
    """Never overwrites, and is never readable by others, not even for a moment."""
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


class Registry:
    def __init__(self, config: Path, root: Path = ROOT) -> None:
        self.config, self.root = config, root
        self.secrets = root / "secrets"

    def _to_agent(self, agent_id: str) -> Path:
        return self.secrets / "to_agent" / agent_id

    def _refuse_if_git_would_take(self, *paths: Path) -> None:
        for path in paths:
            try:
                found = subprocess.run(["git", "check-ignore", "-q", str(path)], cwd=self.root, capture_output=True)
            except OSError:
                return  # no git on this machine
            if found.returncode == 1:
                raise ConfigError(f"{path} is not ignored by git, so a secret could be published")

    def _read(self) -> tuple[str, dict[str, Any]]:
        try:
            text = self.config.read_text(encoding="utf-8")
            data = yaml.safe_load(text)
            agents = data["agents"]
            if not isinstance(agents, list) or not all(isinstance(a["agent_id"], str) for a in agents):
                raise TypeError
        except FileNotFoundError:
            raise ConfigError(f"{self.config} does not exist yet: `add` creates it") from None
        except (OSError, UnicodeDecodeError, yaml.YAMLError, KeyError, TypeError):
            raise ConfigError(f"{self.config} is unreadable, not valid YAML, or has no list `agents`") from None
        # The template's entry, if someone copied the template by hand.
        data["agents"] = [a for a in agents if not str(a.get("token_sha256")).startswith("REPLACE")]
        return text, data

    def _new_config(self, bind_ip: str | None) -> tuple[str, dict[str, Any]]:
        if bind_ip is None:
            raise ConfigError(f"{self.config} does not exist yet. Give the server's lab address: add <agent> --bind-ip <IP>")
        check_bind_ip(bind_ip)
        text = (ROOT / "configs" / "server.example.yaml").read_text(encoding="utf-8")
        text, lines = re.subn(r"^bind_ip:.*$", f"bind_ip: {json.dumps(bind_ip)}", text, flags=re.M)
        text, heads = re.subn(r"\A# Copy to .*\n", "# Made from server.example.yaml by scripts/agents.py. All settings are required.\n", text)
        if (lines, heads) != (1, 1):
            raise ConfigError("configs/server.example.yaml is not as expected")
        return text, {**yaml.safe_load(text), "agents": []}

    def _save(self, text: str, data: dict[str, Any]) -> None:
        """Replaces only the block `agents`, so the other settings and their comments stay. All or nothing."""
        block = "agents:   # written by scripts/agents.py\n" if data["agents"] else "agents: []\n"
        for agent in data["agents"]:
            # Quoted: an all-digit value would otherwise be read as a number.
            block += "".join(f"  {'-' if i == 0 else ' '} {k}: {json.dumps(v)}\n" for i, (k, v) in enumerate(agent.items()))
        new, count = _AGENTS_BLOCK.subn(lambda _: block, text)
        if count != 1 or yaml.safe_load(new) != data:
            raise ConfigError(f"cannot change {self.config} safely: put `agents:` last in the file, as in the example")
        temporary = self.config.with_name(self.config.name + ".new")
        try:
            _write_new(temporary, new)
        except FileExistsError:
            raise ConfigError(f"{temporary} exists: another run is going on, or one was cut off. If not, delete it") from None
        try:
            os.replace(temporary, self.config)
        except OSError:
            temporary.unlink()
            raise

    def _issue(self, agent_id: str, text: str, data: dict[str, Any]) -> None:
        """New token and key. The config changes last: a failure before that leaves the old ones working."""
        self._refuse_if_git_would_take(self.config, self.secrets / "x.key")
        make_private(self.secrets)
        folder, waiting = self._to_agent(agent_id), self._to_agent(agent_id + ".new")
        token, key = secrets.token_urlsafe(32), secrets.token_hex(32)
        key_file = self.secrets / f"{agent_id}.{secrets.token_hex(4)}.key"
        entry = {"agent_id": agent_id, "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
                 "hmac_key_file": key_file.relative_to(self.root).as_posix()}
        old = next((a for a in data["agents"] if a["agent_id"] == agent_id), None)
        if old:
            data["agents"][data["agents"].index(old)] = entry
        else:
            data["agents"].append(entry)
        shutil.rmtree(waiting, ignore_errors=True)  # left by a run that was cut off; never in use
        waiting.mkdir(parents=True)  # inside the private folder
        try:
            _write_new(key_file, key)
            _write_new(waiting / "agent.token", token)
            _write_new(waiting / "agent.key", key)
            self._save(text, data)
        except BaseException:
            key_file.unlink(missing_ok=True)
            shutil.rmtree(waiting, ignore_errors=True)
            raise
        if folder.exists():
            shutil.rmtree(folder)  # secrets that no longer work
        waiting.rename(folder)
        if old:
            self._delete_key(old)
        print(f"Copy the two files in {folder} to the agent's machine, then run: python -m scripts.agents delivered {agent_id}")

    def _delete_key(self, entry: dict[str, Any]) -> None:
        path = (self.root / str(entry.get("hmac_key_file"))).resolve()
        if path.parent == self.secrets.resolve() and path.suffix == ".key":
            path.unlink(missing_ok=True)
        else:
            print(f"The old key file was not made here, so it was left alone. Delete it yourself: {path}")

    def _check(self) -> None:
        try:
            load_config(self.config, self.root)
        except ConfigError as e:
            print(f"WARNING: the server will not start with this configuration: {e}")

    def add(self, agent_id: str, bind_ip: str | None = None) -> None:
        if not _AGENT_ID.fullmatch(agent_id):
            raise ConfigError("the agent id must have 3 to 32 characters: a-z, 0-9 or -")
        if self.config.exists():
            if bind_ip is not None:
                raise ConfigError(f"{self.config} exists: change bind_ip in the file")
            text, data = self._read()
        else:
            text, data = self._new_config(bind_ip)
        if any(a["agent_id"] == agent_id for a in data["agents"]):
            raise ConfigError(f"{agent_id} is already registered: use rotate for a new token and key")
        self._issue(agent_id, text, data)
        print(f"{agent_id} is registered. {_RESTART}")
        self._check()

    def _known(self, agent_id: str) -> tuple[str, dict[str, Any], dict[str, Any]]:
        text, data = self._read()
        for entry in data["agents"]:
            if entry["agent_id"] == agent_id:
                return text, data, entry
        raise ConfigError("there is no such agent: see `list`")

    def rotate(self, agent_id: str) -> None:
        text, data, _ = self._known(agent_id)
        self._issue(agent_id, text, data)
        print(f"{agent_id} has a new token and key. {_RESTART} The agent is refused until it has the new files.")
        self._check()

    def revoke(self, agent_id: str) -> None:
        text, data, entry = self._known(agent_id)
        data["agents"].remove(entry)
        self._save(text, data)
        self._delete_key(entry)
        shutil.rmtree(self._to_agent(agent_id), ignore_errors=True)
        print(f"{agent_id} is revoked. {_RESTART} Its stored events and alerts are kept.")
        self._check()

    def delivered(self, agent_id: str) -> None:
        folder = self._to_agent(agent_id)
        if not _AGENT_ID.fullmatch(agent_id) or not folder.is_dir():
            raise ConfigError("nothing is waiting to be copied for this agent")
        shutil.rmtree(folder)
        print(f"Deleted {folder}. The token now exists only on the agent's machine.")

    def list(self) -> None:
        for agent in self._read()[1]["agents"]:
            waiting = "  files still waiting in secrets/to_agent" if self._to_agent(agent["agent_id"]).is_dir() else ""
            print(f"{agent['agent_id']}{waiting}")
        self._check()


def main(arguments: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(prog="python -m scripts.agents", description="Tokens and keys of the agents")
    parser.add_argument("--config", type=Path, default=root / "configs" / "server.yaml")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("add", "rotate", "revoke", "delivered"):
        command = commands.add_parser(name)
        command.add_argument("agent_id")
        if name == "add":
            command.add_argument("--bind-ip", help="the server's address in the lab, only when configs/server.yaml does not exist yet")
    commands.add_parser("list")
    args = vars(parser.parse_args(arguments))
    os.umask(0o077)
    try:
        registry = Registry(args.pop("config").resolve(), root)
        getattr(registry, args.pop("command"))(**args)
    except (ConfigError, OSError) as e:
        print(f"Not done: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
