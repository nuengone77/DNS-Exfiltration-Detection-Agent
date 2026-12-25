"""Start the agent on the Windows machine, as administrator (the Sysmon log needs it):

    python -m agent                    collect and send until Ctrl+C
    python -m agent --show 20          the last 20 collected events (names and programs), then exit
    python -m agent --verify           were the collected events changed or removed? Exit code 1 if so

Events go to the spool folder first and from there to the server (agent/sender.py). If the server is away, they wait.
"""

from __future__ import annotations

import argparse
import json
import logging
import logging.handlers
import os
import signal
import sys
import threading
from pathlib import Path

from agent.collector import Collector
from agent.config import ROOT, AgentConfig, ConfigError, load_config
from agent.heartbeat import Heartbeat
from agent.link import Link, read_secrets
from agent.reader import ReadError, WevtutilReader
from agent.sender import Sender
from agent.spool import Spool, read_state, verify
from common.private_dir import make_private, make_private_files


def show(config: AgentConfig, count: int) -> None:
    lines: list[str] = []
    for path in reversed(sorted(config.spool_dir.glob("spool-*.jsonl"))):
        lines = path.read_text(encoding="ascii").splitlines()[-(count - len(lines)):] + lines
        if len(lines) >= count:
            break
    for line in lines:
        event = json.loads(line)["event"]
        name = (event["process"] or {}).get("name", "(unknown)")
        # ascii(): a name is attacker data and must not control the terminal.
        print(event["seq"], event["ts_utc"], ascii(event["dns"]["qname"])[1:-1], f"status={event['dns']['status']}", ascii(name)[1:-1], sep="  ")
    state = read_state(config.spool_dir)
    if state:
        print(f"{state.sent_seq} of {state.seq} events are at the server, {state.seq - state.sent_seq} wait")


def main(arguments: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(prog="python -m agent", description="Collects DNS lookups from the Sysmon log")
    parser.add_argument("--config", type=Path, default=root / "configs" / "agent.yaml")
    parser.add_argument("--show", type=int, metavar="N", help="print the last N collected events and exit")
    parser.add_argument("--verify", action="store_true", help="check the hash chain of the collected events and exit")
    args = parser.parse_args(arguments)
    os.umask(0o077)
    log = logging.getLogger("agent")
    handlers: list[logging.Handler] = []
    try:
        config = load_config(args.config, root)
        if args.show is not None:
            show(config, max(1, args.show))
            return 0
        if args.verify:
            if not (config.spool_dir / "state.json").exists():
                raise ConfigError(f"nothing has been collected in {config.spool_dir}")
            problems = verify(config.spool_dir)
            print(*(f"PROBLEM  {p}" for p in problems[:20]), sep="\n", end="\n" if problems else "")
            print(f"{len(problems)} problems" if problems else "OK: every event is as it was written")
            return 1 if problems else 0
        secrets = None
        if config.server_ip:
            secrets = read_secrets(config)
            make_private_files(config.secrets_dir, "agent.token", "agent.key")
        make_private(config.spool_dir)
        spool = Spool(config.spool_dir, config.spool_file_max_bytes, config.spool_max_bytes)
        try:
            handlers = [logging.StreamHandler(), logging.handlers.RotatingFileHandler(
                config.spool_dir / "agent.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8")]
            for h in handlers:
                h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
                log.addHandler(h)
            log.setLevel(logging.INFO)
            collector = Collector(config, WevtutilReader(config.log_channel, config.spool_dir), spool)
            for problem in spool.problems[:20]:
                log.error("the collected events were changed: %s", problem)
            collector.begin()
            log.info("collecting into %s. Ctrl+C to stop", config.spool_dir)
            stop = threading.Event()
            for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
                if hasattr(signal, name):
                    signal.signal(getattr(signal, name), lambda *_: stop.set())
            sender, threads = None, []
            if secrets:
                link = Link(config, *secrets)
                sender = Sender(config, spool, link)
                threads = [threading.Thread(target=sender.run, args=(stop,), name="sender"),
                           threading.Thread(target=Heartbeat(config, link, collector, sender).run, args=(stop,), name="heartbeat")]
                log.info("sending to %s:%d", config.server_ip, config.server_port)
            else:
                log.info("server_ip is empty: nothing is sent")
            try:
                for thread in threads:
                    thread.start()
                collector.run(stop)
            finally:
                stop.set()
                for thread in threads:
                    if thread.ident:
                        thread.join()  # two requests at most; the spool must stay open until then
            log.info("stopped: %d events in this run, last event number %d, %d not usable, %d log breaks, %d lost",
                     collector.collected, spool.state.seq, spool.state.unusable, spool.state.breaks, spool.state.gap_events)
            if sender:
                log.info("sent: %d events in this run, %d wait, %d changed before sending, %d not taken by the server",
                         sender.sent, spool.state.seq - spool.state.sent_seq, spool.state.damaged, spool.state.rejected)
        finally:
            spool.close()
            for h in handlers:
                log.removeHandler(h)
                h.close()
    except (ConfigError, ReadError, OSError) as e:
        print(f"Agent not started: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
