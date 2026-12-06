#!/usr/bin/env python3
"""PreInvocation hook for Adaptive Task Router.

Classifies new user engineering prompts in <50ms, deduplicates per
(conversationId, promptHash) so tool loops never re-trigger, and injects a
concise [Adaptive Router] recommendation when multi-agent/hybrid routing applies.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from typing import Any

# Ensure sibling classifier.py is importable regardless of cwd
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from classifier import classify_task, gather_workspace_signals  # noqa: E402


def _load_config(cwd: str | None) -> dict[str, Any]:
    plugin_root = os.environ.get("PLUGIN_ROOT") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    plugin_data = os.environ.get("PLUGIN_DATA")
    cfg: dict[str, Any] = {}
    candidates = [os.path.join(plugin_root, "config.default.json")]
    if plugin_data:
        candidates.append(os.path.join(plugin_data, "config.json"))
    if cwd:
        candidates.append(os.path.join(cwd, ".agents", "router.json"))

    for path in candidates:
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    loaded = json.load(fh)
                if isinstance(loaded, dict):
                    cfg.update(loaded)
            except Exception:
                pass
    return cfg


def _state_dir() -> str:
    base = os.environ.get("PLUGIN_DATA") or "/tmp/agy_adaptive_router_state"
    os.makedirs(base, exist_ok=True)
    return base


def _already_classified(conv_id: str, prompt_hash: str, state_dir: str) -> bool:
    safe_conv = hashlib.sha256(conv_id.encode("utf-8")).hexdigest()[:16]
    state_file = os.path.join(state_dir, f"conv_{safe_conv}.json")
    if os.path.isfile(state_file):
        try:
            with open(state_file, "r", encoding="utf-8") as fh:
                prev = json.load(fh)
            if prev.get("lastPromptHash") == prompt_hash:
                return True
        except Exception:
            pass
    try:
        with open(state_file, "w", encoding="utf-8") as fh:
            json.dump({"lastPromptHash": prompt_hash, "updatedAt": time.time()}, fh)
    except OSError:
        pass
    return False


def _is_subagent_session(payload: dict[str, Any]) -> bool:
    cwd = str(payload.get("cwd") or "")
    transcript = str(payload.get("transcriptPath") or "")
    # Never interfere inside Teamwork scratch or nested worker subagent folders
    if "/scratch/teamwork/" in cwd or "/scratch/teamwork/" in transcript:
        return True
    return False


def _append_telemetry(state_dir: str, record: dict[str, Any]) -> None:
    try:
        log_path = os.path.join(state_dir, "routing-history.jsonl")
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
    except OSError:
        pass


def main() -> None:
    t0 = time.perf_counter()
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        print(json.dumps({"injectSteps": []}))
        return

    try:
        if _is_subagent_session(payload):
            print(json.dumps({"injectSteps": []}))
            return

        prompt = str(payload.get("lastUserInput") or "").strip()
        if not prompt:
            print(json.dumps({"injectSteps": []}))
            return

        conv_id = str(payload.get("conversationId") or "unknown")
        state_dir = _state_dir()
        prompt_hash = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
        if _already_classified(conv_id, prompt_hash, state_dir):
            print(json.dumps({"injectSteps": []}))
            return

        cwd = payload.get("cwd")
        cfg = _load_config(cwd)
        ws_signals = gather_workspace_signals(cwd, cfg.get("strictSecurityDirs"))
        decision = classify_task(prompt, ws_signals, cfg)
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

        if cfg.get("telemetry", True) and not decision.skip:
            _append_telemetry(
                state_dir,
                {
                    "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "conversationId": conv_id,
                    "mode": decision.mode,
                    "scores": decision.scores,
                    "signals": decision.matched_signals,
                    "shouldConfirm": decision.should_confirm,
                    "classifierMs": elapsed_ms,
                },
            )

        # Silent pass-through on skipped turns or default single-agent turns unless always-ask
        policy = str(cfg.get("policy", "recommend")).lower()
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
