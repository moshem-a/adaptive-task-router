#!/usr/bin/env python3
"""Comprehensive unit, contract, deduplication, and latency tests for adaptive-task-router."""

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

PLUGIN_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PLUGIN_ROOT, "hooks"))

from classifier import classify_task, gather_workspace_signals  # noqa: E402


class TestClassifierRouting(unittest.TestCase):
    def test_bypass_short_and_conversational_turns(self):
        for prompt in ["", "yes", "approved", "continue", "ready?", "looks good"]:
            res = classify_task(prompt)
            self.assertTrue(res.skip, f"Expected skip for {prompt!r}")
            self.assertEqual(res.mode, "skip")

    def test_bypass_explicit_slash_commands(self):
        for prompt in [
            "/swarm build me an API gateway with 4 parallel modules",
            "/teamwork build a zero-trust RBAC policy engine",
            "/plan design a new billing ledger system",
            "/goal migrate all microservices to v2",
        ]:
            res = classify_task(prompt)
            self.assertTrue(res.skip, f"Expected skip for explicit slash command {prompt!r}")

    def test_bypass_readonly_questions(self):
        for prompt in [
            "What is the difference between swarm and teamwork?",
            "Explain how token-bucket rate limiting works in Node.js",
            "How does W3C traceparent propagation work?",
        ]:
            res = classify_task(prompt)
            self.assertTrue(res.skip, f"Expected skip for read-only question {prompt!r}")

    def test_bypass_internal_subagent_messages(self):
        for prompt in [
            "You own src/middleware/auth.mjs. Build an HMAC verifier.",
            "[Message] timestamp=2026-12-06 content=done",
            "<SYSTEM_MESSAGE> status update",
        ]:
            res = classify_task(prompt)
            self.assertTrue(res.skip)

    def test_routes_single_agent_tasks(self):
        prompts = [
            "Write a quick script to parse CSV latencies and print p95/p99",
            "Build a single-file NDJSON log analyzer CLI to triage latency spikes",
            "Fix a typo in the Dockerfile healthcheck and rename the env var",
            "Create a small helper function to format ISO timestamps in UTC",
        ]
        for prompt in prompts:
            res = classify_task(prompt)
            self.assertFalse(res.skip, f"Unexpected skip for {prompt!r}")
            self.assertEqual(res.mode, "single", f"Expected single for {prompt!r}, got {res.mode} ({res.scores})")
            self.assertFalse(res.should_confirm)

    def test_routes_swarm_parallel_tasks(self):
        prompts = [
            "Build 3 independent HTML5 Canvas arcade games (Pong, Breakout, Flappy) with a launcher",
            "Build a 4-module API gateway suite with auth, rate-limit, telemetry, and a live dashboard",
            "Create a frontend and backend vertical slice with 4 separate modules for orders and inventory",
            "Migrate 5 microservices endpoints to structured logging in parallel across multiple services",
        ]
        for prompt in prompts:
            res = classify_task(prompt)
            self.assertFalse(res.skip)
            self.assertEqual(res.mode, "swarm", f"Expected swarm for {prompt!r}, got {res.mode} ({res.scores})")
            self.assertTrue(res.should_confirm)

    def test_routes_hybrid_security_bounded_tasks(self):
        prompts = [
            "Add an HMAC-SHA256 webhook verifier endpoint with replay protection",
            "Implement JWT session authentication with timing-safe signature validation",
            "Harden our HTML report renderer against XSS and add strict CSP headers",
            "Write a secure file upload endpoint with path sanitization and SQL injection checks",
        ]
        for prompt in prompts:
            res = classify_task(prompt)
            self.assertFalse(res.skip)
            self.assertEqual(res.mode, "hybrid", f"Expected hybrid for {prompt!r}, got {res.mode} ({res.scores})")
            self.assertTrue(res.should_confirm)

    def test_routes_teamwork_high_blast_radius_engines(self):
        prompts = [
            "Build a zero-dependency RBAC/ABAC policy evaluation engine with fail-closed semantics, cycle detection, and comprehensive tests",
            "Design and implement a production-grade double-entry billing ledger state machine with strict schema validation and audit trails",
            "Build a zero-trust authorization DSL parser and compiler with formal specification and edge-case tests",
            "Create a cryptographic OAuth and zero-trust compliance engine with deterministic audit traces",
        ]
        for prompt in prompts:
            res = classify_task(prompt)
            self.assertFalse(res.skip)
            self.assertEqual(res.mode, "teamwork", f"Expected teamwork for {prompt!r}, got {res.mode} ({res.scores})")
            self.assertTrue(res.should_confirm)

    def test_workspace_security_dirs_escalate_blast_radius(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "src", "authz"))
            os.makedirs(os.path.join(tmp, "tests"))
            ws = gather_workspace_signals(tmp, ["auth", "authz", "billing"])
            self.assertIn("authz", ws["securityDirsFound"])
            self.assertTrue(ws["hasTests"])

            # A medium auth edit inside an authz repo escalates to hybrid
            res = classify_task("Refactor the JWT token refresh handler to handle clock skew", ws)
            self.assertEqual(res.mode, "hybrid")

    def test_policies_always_ask_auto_disabled(self):
        prompt = "Write a quick script to parse CSV latencies"
        self.assertTrue(classify_task(prompt, config={"policy": "always-ask"}).should_confirm)
        self.assertTrue(classify_task(prompt, config={"policy": "disabled"}).skip)

        swarm_prompt = "Build 3 independent games in separate files with a shared launcher"
        self.assertFalse(classify_task(swarm_prompt, config={"policy": "auto"}).should_confirm)

        tw_prompt = "Build a zero-dependency RBAC/ABAC policy engine with fail-closed audit tests"
        self.assertTrue(classify_task(tw_prompt, config={"policy": "auto"}).should_confirm)


class TestHooksAndManifestContract(unittest.TestCase):
    def _run_hook(self, script_rel: str, payload: dict, env_extra: dict | None = None) -> tuple[dict, float]:
        env = os.environ.copy()
        env["PLUGIN_ROOT"] = PLUGIN_ROOT
        if env_extra:
            env.update(env_extra)
        t0 = time.perf_counter()
        proc = subprocess.run(
            ["python3", os.path.join(PLUGIN_ROOT, script_rel)],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            env=env,
            check=True,
            timeout=3,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000
        return json.loads(proc.stdout), elapsed_ms

    def test_manifests_are_valid_json(self):
        with open(os.path.join(PLUGIN_ROOT, "plugin.json"), encoding="utf-8") as fh:
            manifest = json.load(fh)
        self.assertEqual(manifest["name"], "adaptive-task-router")

        with open(os.path.join(PLUGIN_ROOT, "hooks.json"), encoding="utf-8") as fh:
            hooks = json.load(fh)
        self.assertIn("adaptive-router-session-start", hooks)
        self.assertIn("adaptive-router-pre-invocation", hooks)

    def test_pre_invocation_hook_dedup_and_latency(self):
        with tempfile.TemporaryDirectory() as tmp_data:
            payload = {
                "conversationId": "test-conv-123",
                "cwd": PLUGIN_ROOT,
                "lastUserInput": "Build a zero-dependency RBAC/ABAC policy engine with fail-closed tests",
                "hookEventName": "PreInvocation",
            }
            # First call injects [Adaptive Router] recommendation
            out1, ms1 = self._run_hook("hooks/pre_invocation_router.py", payload, {"PLUGIN_DATA": tmp_data})
            self.assertEqual(len(out1["injectSteps"]), 1)
            msg = out1["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("recommended=teamwork", msg)
            self.assertLess(ms1, 250.0, f"Hook too slow: {ms1:.1f}ms")

            # Second call with identical prompt deduplicates cleanly (returns empty injectSteps)
            out2, _ = self._run_hook("hooks/pre_invocation_router.py", payload, {"PLUGIN_DATA": tmp_data})
            self.assertEqual(out2["injectSteps"], [])

            # Telemetry JSONL was recorded
            log_file = os.path.join(tmp_data, "routing-history.jsonl")
            self.assertTrue(os.path.isfile(log_file))
            with open(log_file, encoding="utf-8") as fh:
                entry = json.loads(fh.readline())
            self.assertEqual(entry["mode"], "teamwork")

    def test_pre_invocation_skips_teamwork_subagent_scratch(self):
        with tempfile.TemporaryDirectory() as tmp_data:
            payload = {
                "conversationId": "sub-1",
                "cwd": "/tmp/scratch/teamwork/abc123",
                "lastUserInput": "Build a zero-dependency RBAC/ABAC policy engine",
            }
            out, _ = self._run_hook("hooks/pre_invocation_router.py", payload, {"PLUGIN_DATA": tmp_data})
            self.assertEqual(out["injectSteps"], [])

    def test_pre_invocation_handles_malformed_stdin_gracefully(self):
        proc = subprocess.run(
            ["python3", os.path.join(PLUGIN_ROOT, "hooks/pre_invocation_router.py")],
            input="{NOT VALID JSON",
            text=True,
            capture_output=True,
            check=True,
            timeout=3,
        )
        self.assertEqual(json.loads(proc.stdout), {"injectSteps": []})

    def test_session_start_hook_injects_once(self):
        with tempfile.TemporaryDirectory() as tmp_data:
            payload = {"conversationId": "sess-999", "cwd": PLUGIN_ROOT}
            out1, _ = self._run_hook("hooks/session_start.py", payload, {"PLUGIN_DATA": tmp_data})
            self.assertEqual(len(out1["injectSteps"]), 1)
            self.assertIn("[Adaptive Task Router Active]", out1["injectSteps"][0]["systemMessage"]["systemMessage"])
            out2, _ = self._run_hook("hooks/session_start.py", payload, {"PLUGIN_DATA": tmp_data})
            self.assertEqual(out2["injectSteps"], [])


if __name__ == "__main__":
    unittest.main()
