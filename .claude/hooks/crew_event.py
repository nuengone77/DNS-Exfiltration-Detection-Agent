"""Hook: append one small line per crew subagent event to .claude/crew-events.jsonl.

Feeds the crew office page (dns_exfil_crew_office.html). Field meanings come from
real payloads captured on 2026-12-07:
  PreToolUse  (tool Agent) -> "assign"   tool_input.subagent_type / description, tool_use_id
  PostToolUse (tool Agent) -> "launched" links tool_use_id to tool_response.agentId
                              (fires at LAUNCH for background agents, not at finish)
  SubagentStart            -> "start"    agent_type, agent_id
  SubagentStop             -> "stop"     agent_type, agent_id  (the real "finished" signal)

Only roles whose name starts with "dns-" are written. Prompts, transcripts and
tool output are never written. Never blocks Claude Code: errors are swallowed.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROLE_PREFIX = "dns-"
MAX_DESC = 120


def build_record(p: dict) -> dict | None:
    """Turn a raw hook payload into a small crew event, or None to skip it."""
    ev = p.get("hook_event_name")
    tool_input = p.get("tool_input") or {}
    if ev in ("PreToolUse", "PostToolUse"):
        if p.get("tool_name") not in ("Agent", "Task"):
            return None
        role = tool_input.get("subagent_type")
    elif ev in ("SubagentStart", "SubagentStop"):
        role = p.get("agent_type")
    else:
        return None
    if not isinstance(role, str) or not role.startswith(ROLE_PREFIX):
        return None

    rec: dict = {
        "t": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "session": str(p.get("session_id", ""))[:8],
        "role": role,
    }
    if ev == "PreToolUse":
        rec["ev"] = "assign"
        rec["tool_use_id"] = p.get("tool_use_id")
        rec["desc"] = str(tool_input.get("description", ""))[:MAX_DESC]
    elif ev == "PostToolUse":
        resp = p.get("tool_response") or {}
        rec["ev"] = "launched"
        rec["tool_use_id"] = p.get("tool_use_id")
        rec["agent_id"] = resp.get("agentId") if isinstance(resp, dict) else None
    elif ev == "SubagentStart":
        rec["ev"] = "start"
        rec["agent_id"] = p.get("agent_id")
    else:
        rec["ev"] = "stop"
        rec["agent_id"] = p.get("agent_id")
    return rec


def main() -> None:
    payload = json.loads(sys.stdin.buffer.read().decode("utf-8", errors="replace"))
    if not isinstance(payload, dict):
        return
    rec = build_record(payload)
    if rec is None:
        return
    project = Path(os.environ.get("CLAUDE_PROJECT_DIR") or Path(__file__).resolve().parents[2])
    out = project / ".claude" / "crew-events.jsonl"
    with out.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001 - a status hook must never break the session
        pass
    sys.exit(0)
