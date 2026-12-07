#!/usr/bin/env python3
"""PreInvocation hook for Adaptive Task Router (zero-trust hardened).

Classifies new user engineering prompts in <5ms, deduplicates per
(conversationId, promptHash) using private 0700/0600 O_NOFOLLOW state files,
enforces trust-boundary config precedence, and emits only canonical signal IDs.
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any

# Explicitly add resolved sibling hooks dir (compatible with python3 -I isolated mode)
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from classifier import classify_task, gather_workspace_signals  # noqa: E402
from security_utils import (  # noqa: E402
    VALID_POLICIES,
    append_rotated_jsonl,
    hash_id,
    load_validated_config,
    prune_stale_state,
    read_bounded_stdin_json,
    resolve_private_state_dir,
    safe_read_private,
    safe_write_private,
)


def _already_classified(conv_id: str, prompt_hash: str, state_dir: str | None) -> bool:
    if not state_dir:
        return False
    state_file = os.path.join(state_dir, f"conv_{hash_id(conv_id, 16)}.json")
    raw_prev = safe_read_private(state_file, max_bytes=4096)
    if raw_prev:
        try:
            prev = json.loads(raw_prev)
            if isinstance(prev, dict) and prev.get("lastPromptHash") == prompt_hash:
                return True
        except Exception:
            pass
    safe_write_private(
        state_file,
        json.dumps({"lastPromptHash": prompt_hash, "updatedAt": time.time()}),
    )
    return False


def _is_subagent_session(payload: dict[str, Any]) -> bool:
    cwd = str(payload.get("cwd") or "")
    transcript = str(payload.get("transcriptPath") or "")
    return "/scratch/teamwork/" in cwd or "/scratch/teamwork/" in transcript


def main() -> None:
    t0 = time.perf_counter()
    try:
        payload = read_bounded_stdin_json()
        if not payload or _is_subagent_session(payload):
            print(json.dumps({"injectSteps": []}))
            return

        prompt = str(payload.get("lastUserInput") or "").strip()
        if not prompt:
            print(json.dumps({"injectSteps": []}))
            return

        conv_id = str(payload.get("conversationId") or "unknown")
        plugin_root = os.environ.get("PLUGIN_ROOT") or os.path.dirname(
            os.path.dirname(os.path.realpath(__file__))
        )
        plugin_data = os.environ.get("PLUGIN_DATA")
        state_dir = resolve_private_state_dir(plugin_data)

        prompt_hash = hash_id(prompt, 64)
        if _already_classified(conv_id, prompt_hash, state_dir):
            print(json.dumps({"injectSteps": []}))
            return

        cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
        cfg = load_validated_config(plugin_root, plugin_data, cwd)
        ws_signals = gather_workspace_signals(cwd, cfg.get("strictSecurityDirs"))
        decision = classify_task(prompt, ws_signals, cfg)
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

        if state_dir:
            prune_stale_state(state_dir)
            if cfg.get("telemetry", True) and not decision.skip:
                append_rotated_jsonl(
                    state_dir,
                    "routing-history.jsonl",
                    {
                        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "convHash": hash_id(conv_id, 12),
                        "mode": decision.mode,
                        "scores": decision.scores,
                        "signals": decision.matched_signals,
                        "shouldConfirm": decision.should_confirm,
                        "classifierMs": elapsed_ms,
                    },
                )

        policy = cfg["policy"] if cfg.get("policy") in VALID_POLICIES else "recommend"
        if decision.skip or (decision.mode == "single" and policy != "always-ask"):
            print(json.dumps({"injectSteps": []}))
            return

        scores_str = ", ".join(f"{k}={v}/3" for k, v in decision.scores.items())
        signals_str = ", ".join(decision.matched_signals) if decision.matched_signals else "general"
        action_hint = (
            "Load the `adaptive-task-router` skill, present a 1-line trade-off summary, "
            "and confirm the mode with `ask_question` before executing."
            if decision.should_confirm
            else "Load the `adaptive-task-router` skill and execute directly in the recommended mode."
        )
        sys_msg = (
            f"[Adaptive Router] recommended={decision.mode} | est={decision.estimated_time} | "
            f"cost={decision.relative_cost} | scores=({scores_str}) | signals=[{signals_str}] | "
            f"rationale={decision.reason} | next={action_hint}"
        )
        print(json.dumps({"injectSteps": [{"systemMessage": {"systemMessage": sys_msg}}]}))
    except Exception:
        # Never block the agent loop on hook failure
        print(json.dumps({"injectSteps": []}))


if __name__ == "__main__":
    main()
