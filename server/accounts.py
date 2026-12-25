"""Dashboard accounts, passwords and login sessions (AU3).

There is no default account. Create one on the server machine; the password is asked for,
so it does not end up in the shell history:

    python -m server.accounts add alice --role analyst
    python -m server.accounts password alice
    python -m server.accounts remove alice
    python -m server.accounts list

Passwords are stored as salted scrypt hashes, session cookies as SHA-256. Changing a
password or removing an account ends its sessions at once, also while the server runs.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import os
import re
import secrets
import sys
import threading
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from common.schema import format_utc
from server.config import ROOT, ConfigError, load_config
from server.store import Store, StoreError

ROLES = ("analyst", "admin")
MIN_PASSWORD, MAX_PASSWORD = 12, 1024
IDLE = timedelta(minutes=30)
LIFETIME = timedelta(hours=8)
_USERNAME = re.compile(r"[a-z][a-z0-9_-]{2,31}")
_N, _R, _P = 2**15, 8, 1  # about 32 MB and 0.1 s per try


@dataclass(frozen=True)
class User:
    username: str
    role: str


def _scrypt(password: str, salt: bytes) -> bytes:
    data = unicodedata.normalize("NFC", password).encode("utf-8")
    return hashlib.scrypt(data, salt=salt, n=_N, r=_R, p=_P, maxmem=2**26, dklen=32)


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    return f"scrypt-{_N}-{_R}-{_P}${salt.hex()}${_scrypt(password, salt).hex()}"


def _matches(password: str, stored: str) -> bool:
    kind, salt, digest = stored.split("$")
    if kind != f"scrypt-{_N}-{_R}-{_P}":
        return False
    return hmac.compare_digest(_scrypt(password, bytes.fromhex(salt)), bytes.fromhex(digest))


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


class Accounts:
    def __init__(self, store: Store) -> None:
        self._store = store
        self._nobody = hash_password(secrets.token_hex(16))
        self._hashing = threading.Semaphore(2)  # bounds the memory a flood of logins can use

    def login(self, username: str, password: str, now: datetime) -> tuple[str, User] | None:
        """(session token, user), or None. Takes as long for an unknown name as for a wrong password."""
        account = self._store.account(username) if _USERNAME.fullmatch(username) else None
        stored = account[1] if account else self._nobody
        try:
            with self._hashing:
                ok = len(password) <= MAX_PASSWORD and _matches(password, stored)
        except UnicodeEncodeError:  # a lone surrogate
            ok = False
        token = secrets.token_urlsafe(32)
        if ok and account and self._store.open_session(
                _digest(token), username, stored, format_utc(now), format_utc(now - LIFETIME)):
            return token, User(username, account[0])
        # People sometimes type a password into the name field: record known names only.
        self._store.audit(format_utc(now), "login_failed", {"username": username if account else None})
        return None

    def user(self, token: str, now: datetime) -> User | None:
        row = self._store.session(_digest(token), format_utc(now), format_utc(now - IDLE), format_utc(now - LIFETIME))
        return User(*row) if row else None

    def logout(self, token: str, now: datetime) -> None:
        self._store.close_session(_digest(token), format_utc(now))


def _ask_password() -> str:
    password = getpass.getpass("New password: ")
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise ConfigError(f"the password must have {MIN_PASSWORD} to {MAX_PASSWORD} characters")
    if getpass.getpass("Repeat it: ") != password:
        raise ConfigError("the two passwords differ")
    return password


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m server.accounts", description="Dashboard accounts")
    parser.add_argument("--config", type=Path, default=ROOT / "configs" / "server.yaml")
    commands = parser.add_subparsers(dest="command", required=True)
    add = commands.add_parser("add")
    add.add_argument("username")
    add.add_argument("--role", choices=ROLES, default="analyst")
    for name in ("password", "remove"):
        commands.add_parser(name).add_argument("username")
    commands.add_parser("list")
    args = parser.parse_args(arguments)
    os.umask(0o077)
    try:
        config = load_config(args.config)
        config.db_path.parent.mkdir(parents=True, exist_ok=True)
        now = format_utc(datetime.now(timezone.utc))
        store = Store(config.db_path, config.agents, now)
        if args.command == "list":
            for username, role in store.accounts():
                print(username, role)
            return 0
        if not _USERNAME.fullmatch(args.username):
            raise ConfigError("the name must have 3 to 32 characters: a-z, 0-9, _ or -, starting with a letter")
        known = store.account(args.username) is not None
        if known == (args.command == "add"):
            raise ConfigError("this account already exists" if known else "there is no such account")
        if args.command == "add":
            store.add_account(args.username, args.role, hash_password(_ask_password()), now)
        elif args.command == "password":
            store.change_password(args.username, hash_password(_ask_password()), now)
        else:
            store.remove_account(args.username, now)
    except (ConfigError, StoreError) as e:
        print(f"Nothing changed: {e}", file=sys.stderr)
        return 2
    print("Done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
