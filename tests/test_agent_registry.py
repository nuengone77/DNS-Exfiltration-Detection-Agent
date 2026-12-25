"""O-4: scripts/agents.py creates, replaces and revokes agent credentials without showing them (S1, S12).

Run: .venv/Scripts/python -m unittest tests.test_agent_registry -v
"""
import contextlib
import hashlib
import io
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from scripts import agents
from server.config import ROOT, AgentCredential, ConfigError, load_config
from tests.e2e.harness import FakeAgent, ServerCase, fixture_event


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "configs").mkdir()
        self.config = self.root / "configs" / "server.yaml"
        self.output = ""

    def run_command(self, *arguments, code=0):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            result = agents.main(list(arguments), self.root)
        self.output += out.getvalue()
        self.assertEqual(result, code, out.getvalue())
        return out.getvalue()

    def add(self, agent_id="win-vm-01"):
        new = [] if self.config.exists() else ["--bind-ip", "192.168.56.10"]
        return self.run_command("add", agent_id, *new)

    def files(self, agent_id="win-vm-01"):
        folder = self.root / "secrets" / "to_agent" / agent_id
        return (folder / "agent.token").read_text(), (folder / "agent.key").read_text()

    def loaded(self):
        return load_config(self.config, self.root).agents

    def key_files(self):
        return sorted(p.name for p in (self.root / "secrets").glob("*.key"))


class TestRegistry(Case):
    def test_add_makes_a_config_the_server_accepts(self):
        self.assertNotIn("WARNING", self.add())
        self.add("win-vm-02")
        token, key = self.files()
        self.assertEqual(self.loaded()["win-vm-01"],
                         AgentCredential(hashlib.sha256(token.encode()).hexdigest(), bytes.fromhex(key)))
        self.assertGreaterEqual(len(token), 43)  # 256 bits
        self.assertEqual(len({*self.files(), *self.files("win-vm-02")}), 4)
        text = self.config.read_text(encoding="utf-8")
        self.assertIn("needs both VM clocks in step", text)  # comments stay
        self.assertNotIn("REPLACE", text)

    def test_secrets_are_never_printed_or_in_the_config(self):
        seen = []
        self.add()
        seen += self.files()
        self.run_command("rotate", "win-vm-01")
        seen += self.files()
        self.run_command("list")
        self.run_command("add", "win-vm-01", code=2)
        self.run_command("delivered", "win-vm-01")
        for secret in seen:
            self.assertNotIn(secret, self.output + self.config.read_text(encoding="utf-8"))
        # Once delivered, the token is nowhere on the server.
        everything = "".join(p.read_text(encoding="utf-8") for p in self.root.rglob("*") if p.is_file())
        self.assertNotIn(seen[2], everything)
        self.assertIn(seen[3], everything)

    def test_rotate_replaces_both_and_deletes_the_old(self):
        self.add()
        self.add("win-vm-02")
        old, other = self.files(), self.loaded()["win-vm-02"]
        before = self.loaded()["win-vm-01"]
        self.run_command("rotate", "win-vm-01")
        self.assertFalse(set(old) & set(self.files()))
        after = self.loaded()
        self.assertNotEqual((after["win-vm-01"].token_sha256, after["win-vm-01"].hmac_key), (before.token_sha256, before.hmac_key))
        self.assertNotEqual(after["win-vm-01"].hmac_key, before.hmac_key)
        self.assertEqual(after["win-vm-02"], other)
        self.assertEqual(len(self.key_files()), 2)

    def test_revoke(self):
        self.add()
        self.add("win-vm-02")
        self.run_command("revoke", "win-vm-01")
        self.assertEqual(list(self.loaded()), ["win-vm-02"])
        self.assertEqual([n.split(".")[0] for n in self.key_files()], ["win-vm-02"])
        self.assertFalse((self.root / "secrets" / "to_agent" / "win-vm-01").exists())
        self.assertIn("WARNING", self.run_command("revoke", "win-vm-02"))  # nobody left
        self.assertEqual(self.key_files(), [])
        self.assertNotIn("WARNING", self.add("win-vm-03"))

    def test_wrong_use_changes_nothing(self):
        self.run_command("add", "win-vm-01", code=2)  # no address
        for ip in ("0.0.0.0", "8.8.8.8", "x\nport: 1"):
            self.run_command("add", "win-vm-01", "--bind-ip", ip, code=2)
        self.assertEqual(list(self.root.rglob("*.*")), [])
        self.add()
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        for arguments in (("add", "win-vm-01"), ("add", "Win"), ("add", "../x"), ("add", "win-vm-02", "--bind-ip", "192.168.56.11"),
                          ("rotate", "win-vm-09"), ("revoke", "win-vm-09"), ("delivered", "../to_agent"), ("delivered", "win-vm-09")):
            with self.subTest(arguments):
                self.run_command(*arguments, code=2)
        self.assertEqual({p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}, before)

    def test_failure_leaves_the_old_credentials_working(self):
        self.add()
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        with mock.patch("scripts.agents.os.replace", side_effect=OSError("disk full")):
            self.run_command("rotate", "win-vm-01", code=2)
        self.assertEqual({p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}, before)
        (self.root / "configs" / "server.yaml.new").write_text("")  # another run
        self.run_command("rotate", "win-vm-01", code=2)
        self.assertEqual(self.loaded().keys(), {"win-vm-01"})
        self.assertEqual(len(self.key_files()), 1)

    def test_hand_written_configs(self):
        example = (ROOT / "configs" / "server.example.yaml").read_text(encoding="utf-8")
        self.config.write_text(example, encoding="utf-8")  # copied by hand, entry not filled in
        self.assertNotIn("WARNING", self.add())
        self.assertEqual(list(self.loaded()), ["win-vm-01"])
        # `agents` in the middle, digits only, and a comment after it.
        self.config.write_text(example.split("agents:")[0].replace("port: 8000\n", "") + "agents:\n# mine\n\n  - agent_id: '123'\n"
                               f"    token_sha256: '{'1' * 64}'\n    hmac_key_file: elsewhere.txt\nport: 8001\n", encoding="utf-8")
        self.add("win-vm-02")
        data = yaml.safe_load(self.config.read_text(encoding="utf-8"))
        self.assertEqual(([a["agent_id"] for a in data["agents"]], data["agents"][0]["token_sha256"], data["port"]),
                         (["123", "win-vm-02"], "1" * 64, 8001))
        (self.root / "elsewhere.txt").write_text("x")
        self.assertIn("Delete it yourself", self.run_command("revoke", "123"))
        self.assertTrue((self.root / "elsewhere.txt").exists())
        for text in ("agents: 1", "a: [", "port: 1", "agents: [1]"):
            self.config.write_text(text)
            self.run_command("add", "win-vm-04", code=2)
            self.assertEqual(self.config.read_text(), text)

    def test_other_accounts_cannot_read_the_files(self):
        self.add()
        paths = [self.root / "secrets", *(self.root / "secrets").rglob("*")]
        for path in paths:
            with self.subTest(path.name):
                if os.name == "posix":
                    self.assertEqual(path.stat().st_mode & 0o077, 0)
                else:
                    rights = subprocess.run(["icacls", str(path)], capture_output=True, text=True, check=True).stdout
                    self.assertEqual(rights.count(":("), 1, rights)  # one account, this one

    @unittest.skipUnless(shutil.which("git"), "needs git")
    def test_refuses_files_git_would_take(self):
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        self.assertIn("not ignored", self.run_command("add", "win-vm-01", "--bind-ip", "192.168.56.10", code=2))
        self.assertFalse((self.root / "secrets").exists())
        shutil.copy(ROOT / ".gitignore", self.root)
        self.add()
        subprocess.run(["git", "add", "-A"], cwd=self.root, check=True, capture_output=True)
        staged = subprocess.run(["git", "ls-files"], cwd=self.root, capture_output=True, text=True, check=True).stdout
        self.assertEqual(staged.split(), [".gitignore"])


class TestWithServer(ServerCase):
    def test_server_accepts_new_and_refuses_old_credentials(self):
        """S1: through restarts, with the credentials exactly as the files hold them."""
        root = self.root / "lab"
        (root / "configs").mkdir(parents=True)

        def command(*arguments):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(agents.main(list(arguments), root), 0)

        def issued(agent_id):
            agent, folder = FakeAgent(agent_id), root / "secrets" / "to_agent" / agent_id
            agent.token, agent.key = (folder / "agent.token").read_text(), bytes.fromhex((folder / "agent.key").read_text())
            return agent

        def restart():
            self.stop_all()
            with mock.patch("tests.e2e.harness.create_app", lambda _, *a, **k: create_app(load_config(root / "configs" / "server.yaml", root).agents, *a, **k)):
                self.start()

        def answer(agent, seq):
            return self.send(agent.body([{**fixture_event("normal"), "seq": seq, "event_id": f"00000000-0000-4000-8000-{seq:012d}"}], seq=seq), agent)[0]
        from server.app import create_app
        command("add", "win-vm-01", "--bind-ip", "192.168.56.10")
        command("add", "win-vm-02")
        first, second = issued("win-vm-01"), issued("win-vm-02")
        restart()
        self.assertEqual((answer(first, 1), answer(second, 1000)), (200, 200))
        command("rotate", "win-vm-01")
        self.assertEqual(answer(first, 2), 200)  # as the script warns: valid until the restart
        renewed = issued("win-vm-01")
        restart()
        self.assertEqual((answer(first, 3), answer(renewed, 3)), (401, 200))
        half = FakeAgent("win-vm-01")
        half.token, half.key = renewed.token, first.key
        self.assertEqual(answer(half, 4), 401)
        command("revoke", "win-vm-01")
        restart()
        self.assertEqual((answer(renewed, 4), answer(second, 1001)), (401, 200))
        self.assertEqual(self.rows("SELECT COUNT(*) FROM events WHERE agent_id = 'win-vm-01'"), [(3,)])
        self.assertGreaterEqual(self.rows("SELECT COUNT(*) FROM audit_log WHERE action = 'config_changed'")[0][0], 2)


if __name__ == "__main__":
    unittest.main()
