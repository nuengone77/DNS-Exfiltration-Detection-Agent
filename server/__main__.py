"""Start the server: python -m server --config configs/server.yaml"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

import uvicorn

from detection.engine import DetectionConfigError, load_detector
from server.app import create_app
from server.config import ROOT, ConfigError, load_config
from server.store import StoreError


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m server", description="DNS detection server (lab only)")
    parser.add_argument("--config", type=Path, default=ROOT / "configs" / "server.yaml")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    os.umask(0o077)  # database files are for this account only (C5; no effect on Windows ACLs)
    try:
        config = load_config(args.config)
        detector, not_started = None, ""
        try:
            detector = load_detector(config.detection_config, ROOT)
        except DetectionConfigError as e:
            # Losing events would be worse: save them now, score them after the files are fixed (M1, A6).
            not_started = f"detection is not started: {e}"
        config.db_path.parent.mkdir(parents=True, exist_ok=True)
        app = create_app(config.agents, detector, config.db_path, max_body_bytes=config.max_body_bytes,
                         replay_window_s=config.replay_window_s, requests_per_s=config.requests_per_s,
                         burst=config.burst, agent_silent_after_s=config.agent_silent_after_s,
                         scoring_timeout_s=config.scoring_timeout_s, not_started=not_started, settings=config.for_audit())
    except (ConfigError, StoreError) as e:
        print(f"Server not started: {e}", file=sys.stderr)
        return 2
    uvicorn.run(app, host=config.bind_ip, port=config.port, log_config=None, server_header=False,
                proxy_headers=False)  # there is no proxy, so nobody may choose their own client address
    return 0


if __name__ == "__main__":
    sys.exit(main())
