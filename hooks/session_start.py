#!/usr/bin/env python3
"""SessionStart hook for Adaptive Task Router."""

from __future__ import annotations

import json
import os
import sys


def _load_policy(cwd: str | None) -> str:
    plugin_root = os.environ.get("PLUGIN_ROOT") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    plugin_data = os.environ.get("PLUGIN_DATA")
    policy = "recommend"
    candidates = [os.path.join(plugin_root, "config.default.json")]
    if plugin_data:
        candidates.append(os.path.join(plugin_data, "config.json"))
    if cwd:
        candidates.append(os.path.join(cwd, ".agents", "router.json"))

    for path in candidates:
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                if isinstance(data, dict) and isinstance(data.get("policy"), str):
                    policy = data["policy"]
            except Exception:
                pass
    return policy


def main() -> None:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        payload = {}

    conv_id = str(payload.get("conversationId") or "unknown")
    dedup_dir = os.environ.get("PLUGIN_DATA") or "/tmp"
    os.makedirs(dedup_dir, exist_ok=True)
    dedup_file = os.path.join(dedup_dir, f"agy_adaptive_router_start_{conv_id}.done")
    if os.path.exists(dedup_file):
        print(json.dumps({"injectSteps": []}))
        return
    try:
        with open(dedup_file, "w", encoding="utf-8") as fh:
            fh.write("1")
    except OSError:
        pass

    policy = _load_policy(payload.get("cwd"))
    msg = (
        f"[Adaptive Task Router Active] policy={policy} | "
        "Topologies: single (<2m, 1x), swarm (5-10m, ~5x), hybrid (5-12m, fast build + adversarial gate), "
        "teamwork (20-80m, full spec + Gate 1/2). Explicit /swarm or /teamwork always overrides."
    )
    print(json.dumps({"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}))


if __name__ == "__main__":
    main()
