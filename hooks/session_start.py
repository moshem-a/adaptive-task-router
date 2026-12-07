#!/usr/bin/env python3
"""SessionStart hook for Adaptive Task Router (zero-trust hardened)."""

from __future__ import annotations

import json
import os
import sys

# Explicitly add resolved sibling hooks dir (compatible with python3 -I isolated mode)
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from security_utils import (  # noqa: E402
    VALID_POLICIES,
    hash_id,
    load_validated_config,
    prune_stale_state,
    read_bounded_stdin_json,
    resolve_private_state_dir,
    safe_read_private,
    safe_write_private,
)


def main() -> None:
    try:
        payload = read_bounded_stdin_json()
        conv_id = str(payload.get("conversationId") or "unknown")
        plugin_root = os.environ.get("PLUGIN_ROOT") or os.path.dirname(
            os.path.dirname(os.path.realpath(__file__))
        )
        plugin_data = os.environ.get("PLUGIN_DATA")
        state_dir = resolve_private_state_dir(plugin_data)

        if state_dir:
            dedup_file = os.path.join(state_dir, f"start_{hash_id(conv_id, 16)}.done")
            if safe_read_private(dedup_file, max_bytes=32) is not None:
                print(json.dumps({"injectSteps": []}))
                return
            safe_write_private(dedup_file, "1")
            prune_stale_state(state_dir)

        cfg = load_validated_config(plugin_root, plugin_data, payload.get("cwd"))
        policy = cfg["policy"] if cfg.get("policy") in VALID_POLICIES else "recommend"

        msg = (
            f"[Adaptive Task Router Active] policy={policy} | "
            "Topologies: single (<2m, 1x), swarm (5-10m, ~5x), hybrid (5-12m, fast build + adversarial gate), "
            "teamwork (20-80m, full spec + Gate 1/2). Explicit /swarm or /teamwork always overrides."
        )
        print(json.dumps({"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}))
    except Exception:
        print(json.dumps({"injectSteps": []}))


if __name__ == "__main__":
    main()
