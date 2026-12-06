#!/usr/bin/env python3
"""Deterministic 4-axis task classifier for Adaptive Task Router.

Runs in <50ms using Python stdlib only (no external LLM calls) so it is safe
inside synchronous Antigravity PreInvocation hooks.
"""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass
from typing import Any

EXPLICIT_SLASH_RE = re.compile(
    r"^\s*/(swarm|teamwork|plan|goal|compact|artifact|learn|boost|grill-me|schedule|browser)\b",
    re.IGNORECASE,
)

INTERNAL_PREFIXES = (
    "[Message]",
    "[swarm]",
    "<SYSTEM_MESSAGE>",
    "You own ",
    "You are this swarm's",
    "You are the verifier",
    "Your Teamwork run",
)

ACTION_VERBS_RE = re.compile(
    r"\b(build|create|implement|add|write|refactor|migrate|design|fix|harden|upgrade|"
    r"rewrite|convert|scaffold|integrate|deploy|generate|develop|optimize|split|replace|audit)\b",
    re.IGNORECASE,
)

READONLY_START_RE = re.compile(
    r"^\s*(what|why|how|when|where|who|which|explain|describe|summarize|list|show|"
    r"can you explain|tell me|is it|is that|are there|status|check if)\b",
    re.IGNORECASE,
)

HIGH_BLAST_PATTERNS = (
    r"\brbac\b",
    r"\babac\b",
    r"\bpolicy[\s-]+engine\b",
    r"\bauthoriz(ation|e)\b",
    r"\bauthz\b",
    r"\bzero[\s-]+trust\b",
    r"\bbilling\b",
    r"\bledger\b",
    r"\bpayment(s)?\b",
    r"\bcrypto(graphy|graphic)?\b",
    r"\bencryption\b",
    r"\bcompiler\b",
    r"\bparser\b",
    r"\bdsl\b",
    r"\bstate[\s-]+machine\b",
    r"\bconsensus\b",
    r"\boauth\b",
    r"\bcompliance\b",
    r"\bhipaa\b",
    r"\bpci[\s-]?dss\b",
    r"\bsoc[\s-]?2\b",
    r"\bmini[\s-]?opa\b",
    r"\bcedar\b",
)

MED_BLAST_PATTERNS = (
    r"\bauth(entication)?\b",
    r"\bjwt\b",
    r"\bhmac\b",
    r"\bwebhook\b",
    r"\bapi[\s-]+gateway\b",
    r"\brate[\s-]?limit(er|ing)?\b",
    r"\bmiddleware\b",
    r"\bsecurity\b",
    r"\bhardening\b",
    r"\bsanitiz(e|ation)\b",
    r"\bxss\b",
    r"\bcsp\b",
    r"\bsql\b",
    r"\bmigration(s)?\b",
    r"\bsecret(s)?\b",
    r"\biam\b",
    r"\bsandbox\b",
    r"\bproduction\b",
    r"\bsession(s)?\b",
    r"\breplay[\s-]+protection\b",
    r"\bprototype[\s-]+pollution\b",
)

PARALLEL_PATTERNS = (
    r"\b[2-9](?:\s+[\w-]+){0,4}\s+(modules?|services?|games?|endpoints?|middleware|workers?|components?|microservices?|packages?|files?)\b",
    r"\bparallel\b",
    r"\bmulti[\s-]?(service|module|component|endpoint|file|game)\b",
    r"\bfrontend\s+(and|\+|&)\s+backend\b",
    r"\bui\s+(and|\+|&)\s+(api|backend|server)\b",
    r"\bmiddleware\s+suite\b",
    r"\bvertical\s+slice\b",
    r"\bacross\s+(all|multiple)\s+(services?|modules?|endpoints?|repos?|packages?)\b",
    r"\bseparate\s+(files?|modules?|services?)\b",
    r"\bdashboard\b",
)

SCOPE_LARGE_PATTERNS = (
    r"\bengine\b",
    r"\bplatform\b",
    r"\bsuite\b",
    r"\bgateway\b",
    r"\bsystem\b",
    r"\barchitecture\b",
    r"\bframework\b",
    r"\bsdk\b",
    r"\bpipeline\b",
    r"\bcli\s+(and|\+|&)\s+(html|report|dashboard|api|ui)\b",
    r"\bfull[\s-]?stack\b",
    r"\bend[\s-]?to[\s-]?end\b",
)

SCOPE_SMALL_PATTERNS = (
    r"\bquick\s+script\b",
    r"\bone[\s-]?off\b",
    r"\bsingle[\s-]?file\b",
    r"\btriage\s+script\b",
    r"\blog\s+analyzer\b",
    r"\bhotfix\b",
    r"\btweak\b",
    r"\btypo\b",
    r"\brename\b",
    r"\bsmall\s+(fix|script|cli|utility|helper)\b",
)

RIGOR_PATTERNS = (
    r"\bspec(ification)?\b",
    r"\bformal\b",
    r"\bcomprehensive\s+test(s|ing)?\b",
    r"\bedge[\s-]+case(s)?\b",
    r"\badversarial\b",
    r"\bzero[\s-]+regression\b",
    r"\bfail[\s-]+closed\b",
    r"\bdeterministic\b",
    r"\bproduction[\s-]+(grade|ready)\b",
    r"\bthreat[\s-]+model\b",
    r"\baudit\b",
    r"\bcycle\s+detection\b",
    r"\bstrict\s+(schema|validation|csp)\b",
    r"\bzero[\s-]+dependency\b",
)


@dataclass
class RoutingDecision:
    skip: bool
    mode: str  # "single" | "swarm" | "hybrid" | "teamwork" | "skip"
    reason: str
    estimated_time: str
    relative_cost: str
    scores: dict[str, int]
    matched_signals: list[str]
    should_confirm: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _count_matches(text: str, patterns: tuple[str, ...]) -> list[str]:
    found: list[str] = []
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            found.append(m.group(0).strip().lower())
    return found


def gather_workspace_signals(cwd: str | None, strict_dirs: list[str] | None = None) -> dict[str, Any]:
    """Inspect top-level workspace structure in <15ms (no recursive crawl)."""
    signals: dict[str, Any] = {
        "securityDirsFound": [],
        "multiPackageLayout": False,
        "hasTests": False,
    }
    if not cwd or not os.path.isdir(cwd):
        return signals

    strict_set = {d.lower() for d in (strict_dirs or [])}
    try:
        entries = set(os.listdir(cwd))
    except OSError:
        return signals

    lower_entries = {e.lower() for e in entries}
    signals["securityDirsFound"] = sorted(lower_entries & strict_set)
    signals["multiPackageLayout"] = bool(
        lower_entries & {"packages", "services", "apps", "microservices"}
    )
    signals["hasTests"] = bool(lower_entries & {"test", "tests", "__tests__", "spec"})

    src_dir = os.path.join(cwd, "src")
    if os.path.isdir(src_dir):
        try:
            src_lower = {e.lower() for e in os.listdir(src_dir)}
            sec_in_src = sorted((src_lower & strict_set) - set(signals["securityDirsFound"]))
            signals["securityDirsFound"].extend(sec_in_src)
        except OSError:
            pass

    return signals


def classify_task(
    prompt: str,
    workspace_signals: dict[str, Any] | None = None,
    config: dict[str, Any] | None = None,
) -> RoutingDecision:
    """Classify an incoming engineering task into one of 4 execution topologies."""
    cfg = config or {}
    ws = workspace_signals or {}
    policy = str(cfg.get("policy", "recommend")).lower()
    min_chars = int(cfg.get("minPromptChars", 18))

    if policy == "disabled":
        return RoutingDecision(True, "skip", "Router disabled by config", "-", "-", {}, [], False)

    text = (prompt or "").strip()
    if not text or len(text) < min_chars:
        return RoutingDecision(True, "skip", "Short/conversational turn", "-", "-", {}, [], False)

    if EXPLICIT_SLASH_RE.search(text):
        return RoutingDecision(True, "skip", "Explicit user slash command", "-", "-", {}, [], False)

    if any(text.startswith(prefix) for prefix in INTERNAL_PREFIXES):
        return RoutingDecision(True, "skip", "Internal or subagent message", "-", "-", {}, [], False)

    has_action = bool(ACTION_VERBS_RE.search(text))
    if READONLY_START_RE.search(text) and not has_action:
        return RoutingDecision(True, "skip", "Read-only question", "-", "-", {}, [], False)

    if not has_action and len(text) < 60:
        return RoutingDecision(True, "skip", "No engineering action verb detected", "-", "-", {}, [], False)

    high_blast_hits = _count_matches(text, HIGH_BLAST_PATTERNS)
    med_blast_hits = _count_matches(text, MED_BLAST_PATTERNS)
    parallel_hits = _count_matches(text, PARALLEL_PATTERNS)
    scope_large_hits = _count_matches(text, SCOPE_LARGE_PATTERNS)
    scope_small_hits = _count_matches(text, SCOPE_SMALL_PATTERNS)
    rigor_hits = _count_matches(text, RIGOR_PATTERNS)

    # Detect comma/plus-separated component lists (e.g., "auth, rate-limit, telemetry, and dashboard")
    list_separators = len(re.findall(r",|\band\b|\+", text, re.IGNORECASE))
    prompt_len = len(text)

    # 1. Blast Radius (0-3)
    blast_radius = 0
    if len(high_blast_hits) >= 2 or (len(high_blast_hits) >= 1 and len(med_blast_hits) >= 1):
        blast_radius = 3
    elif len(high_blast_hits) == 1 or len(med_blast_hits) >= 2:
        blast_radius = 2
    elif len(med_blast_hits) == 1:
        blast_radius = 1

    # Workspace security directory boost ONLY if modifying code in a security-sensitive repo
    if ws.get("securityDirsFound") and blast_radius >= 1 and blast_radius < 3:
        blast_radius = min(3, blast_radius + 1)

    # 2. Scope (0-3)
    scope = 1
    if scope_small_hits and not scope_large_hits and not parallel_hits:
        scope = 0
    else:
        if len(scope_large_hits) >= 2 or prompt_len > 380:
            scope = 3
        elif len(scope_large_hits) == 1 or len(parallel_hits) >= 1 or list_separators >= 3:
            scope = 2
        elif prompt_len > 140:
            scope = 2
    if ws.get("multiPackageLayout") and scope >= 1 and not scope_small_hits:
        scope = min(3, scope + 1)

    # 3. Parallelizability (0-3)
    parallelizability = 0
    if len(parallel_hits) >= 2 or (len(parallel_hits) >= 1 and list_separators >= 3):
        parallelizability = 3
    elif len(parallel_hits) == 1:
        parallelizability = 2
    elif list_separators >= 4 and scope >= 2:
        parallelizability = 2
    elif list_separators >= 2 and scope >= 2:
        parallelizability = 1

    # 4. Rigor (0-3)
    rigor = min(3, len(rigor_hits))

    scores = {
        "scope": scope,
        "parallelizability": parallelizability,
        "blast_radius": blast_radius,
        "rigor": rigor,
    }
    matched_signals = sorted(
        set(high_blast_hits + med_blast_hits + parallel_hits + scope_large_hits + rigor_hits)
    )[:8]

    # Mode Selection Matrix (grounded in 3x3 R&D benchmark)
    if (blast_radius >= 3 and (scope >= 2 or rigor >= 2)) or (
        blast_radius >= 2 and scope >= 3 and rigor >= 2
    ):
        mode = "teamwork"
        est_time = "20–80 min"
        cost = "$$$$ (~15–25×)"
        reason = (
            "High blast-radius / stateful security domain where upfront SPEC audit "
            "and Gate 1 + Gate 2 adversarial challenger prevent silent fail-open bugs."
        )
    elif (blast_radius >= 2 and scope <= 2 and parallelizability < 2) or (
        blast_radius >= 3 and scope <= 1
    ):
        mode = "hybrid"
        est_time = "5–12 min"
        cost = "$$ (~3–6×)"
        reason = (
            "Security-sensitive but bounded scope: fast Single-Agent/Swarm build "
            "followed by an isolated Adversarial Challenger probe pass gives near-Teamwork "
            "safety at a fraction of the latency."
        )
    elif parallelizability >= 2 and scope >= 2:
        mode = "swarm"
        est_time = "5–10 min"
        cost = "$$ (~4–6×)"
        reason = (
            "Cleanly splits into independent parallel modules behind a shared interface "
            "contract; parallel workers + peer verifier maximize feature velocity."
        )
    else:
        mode = "single"
        est_time = "<2 min"
        cost = "$ (1×)"
        reason = (
            "Fits cleanly in one context window with low blast radius; Regular Terminal "
            "avoids multi-agent coordination overhead and delivers fastest at lowest cost."
        )

    # Confirmation UX policy
    if policy == "always-ask":
        should_confirm = True
    elif policy == "auto":
        should_confirm = mode == "teamwork"
    else:  # "recommend" (default)
        should_confirm = mode in ("swarm", "hybrid", "teamwork")

    return RoutingDecision(
        skip=False,
        mode=mode,
        reason=reason,
        estimated_time=est_time,
        relative_cost=cost,
        scores=scores,
        matched_signals=matched_signals,
        should_confirm=should_confirm,
    )
