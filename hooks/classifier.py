#!/usr/bin/env python3
"""Deterministic 4-axis task classifier for Adaptive Task Router.

Runs in <5ms using Python stdlib only (no external LLM calls) with bounded
input length and fixed canonical signal IDs so zero untrusted user text can
ever be reflected into high-trust systemMessage injections.
"""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass
from typing import Any

MAX_CLASSIFY_CHARS = 4000
VALID_POLICIES = frozenset({"recommend", "always-ask", "auto", "disabled"})
SAFE_DIR_RE = re.compile(r"^[a-zA-Z0-9_-]{1,40}$")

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

# Each entry is (canonical_signal_id, regex) — NEVER reflect raw user substrings!
HIGH_BLAST_PATTERNS: tuple[tuple[str, str], ...] = (
    ("rbac", r"\brbac\b"),
    ("abac", r"\babac\b"),
    ("policy_engine", r"\bpolicy[\s-]+engine\b"),
    ("authorization", r"\bauthoriz(ation|e)\b"),
    ("authz", r"\bauthz\b"),
    ("zero_trust", r"\bzero[\s-]+trust\b"),
    ("billing", r"\bbilling\b"),
    ("ledger", r"\bledger\b"),
    ("payments", r"\bpayment(s)?\b"),
    ("cryptography", r"\bcrypto(graphy|graphic)?\b"),
    ("encryption", r"\bencryption\b"),
    ("compiler", r"\bcompiler\b"),
    ("parser", r"\bparser\b"),
    ("dsl", r"\bdsl\b"),
    ("state_machine", r"\bstate[\s-]+machine\b"),
    ("consensus", r"\bconsensus\b"),
    ("oauth", r"\boauth\b"),
    ("compliance", r"\bcompliance\b"),
    ("hipaa", r"\bhipaa\b"),
    ("pci_dss", r"\bpci[\s-]?dss\b"),
    ("soc2", r"\bsoc[\s-]?2\b"),
    ("mini_opa", r"\bmini[\s-]?opa\b"),
    ("cedar", r"\bcedar\b"),
)

MED_BLAST_PATTERNS: tuple[tuple[str, str], ...] = (
    ("auth", r"\bauth(entication)?\b"),
    ("jwt", r"\bjwt\b"),
    ("hmac", r"\bhmac\b"),
    ("webhook", r"\bwebhook\b"),
    ("api_gateway", r"\bapi[\s-]+gateway\b"),
    ("rate_limit", r"\brate[\s-]?limit(er|ing)?\b"),
    ("middleware", r"\bmiddleware\b"),
    ("security", r"\bsecurity\b"),
    ("hardening", r"\bhardening\b"),
    ("sanitization", r"\bsanitiz(e|ation)\b"),
    ("xss", r"\bxss\b"),
    ("csp", r"\bcsp\b"),
    ("sql", r"\bsql\b"),
    ("migrations", r"\bmigration(s)?\b"),
    ("secrets", r"\bsecret(s)?\b"),
    ("iam", r"\biam\b"),
    ("sandbox", r"\bsandbox\b"),
    ("production", r"\bproduction\b"),
    ("sessions", r"\bsession(s)?\b"),
    ("replay_protection", r"\breplay[\s-]+protection\b"),
    ("prototype_pollution", r"\bprototype[\s-]+pollution\b"),
)

PARALLEL_PATTERNS: tuple[tuple[str, str], ...] = (
    ("multi_module_count", r"\b[2-9](?:\s+[\w-]+){0,4}\s+(modules?|services?|games?|endpoints?|middleware|workers?|components?|microservices?|packages?|files?)\b"),
    ("parallel", r"\bparallel\b"),
    ("multi_component", r"\bmulti[\s-]?(service|module|component|endpoint|file|game)\b"),
    ("frontend_backend", r"\bfrontend\s+(and|\+|&)\s+backend\b"),
    ("ui_api", r"\bui\s+(and|\+|&)\s+(api|backend|server)\b"),
    ("middleware_suite", r"\bmiddleware\s+suite\b"),
    ("vertical_slice", r"\bvertical\s+slice\b"),
    ("cross_service", r"\bacross\s+(all|multiple)\s+(services?|modules?|endpoints?|repos?|packages?)\b"),
    ("separate_modules", r"\bseparate\s+(files?|modules?|services?)\b"),
    ("dashboard", r"\bdashboard\b"),
)

SCOPE_LARGE_PATTERNS: tuple[tuple[str, str], ...] = (
    ("engine", r"\bengine\b"),
    ("platform", r"\bplatform\b"),
    ("suite", r"\bsuite\b"),
    ("gateway", r"\bgateway\b"),
    ("system", r"\bsystem\b"),
    ("architecture", r"\barchitecture\b"),
    ("framework", r"\bframework\b"),
    ("sdk", r"\bsdk\b"),
    ("pipeline", r"\bpipeline\b"),
    ("cli_plus_ui", r"\bcli\s+(and|\+|&)\s+(html|report|dashboard|api|ui)\b"),
    ("full_stack", r"\bfull[\s-]?stack\b"),
    ("end_to_end", r"\bend[\s-]?to[\s-]?end\b"),
)

SCOPE_SMALL_PATTERNS: tuple[tuple[str, str], ...] = (
    ("quick_script", r"\bquick\s+script\b"),
    ("one_off", r"\bone[\s-]?off\b"),
    ("single_file", r"\bsingle[\s-]?file\b"),
    ("triage_script", r"\btriage\s+script\b"),
    ("log_analyzer", r"\blog\s+analyzer\b"),
    ("hotfix", r"\bhotfix\b"),
    ("tweak", r"\btweak\b"),
    ("typo", r"\btypo\b"),
    ("rename", r"\brename\b"),
    ("small_utility", r"\bsmall\s+(fix|script|cli|utility|helper)\b"),
)

RIGOR_PATTERNS: tuple[tuple[str, str], ...] = (
    ("spec", r"\bspec(ification)?\b"),
    ("formal", r"\bformal\b"),
    ("comprehensive_tests", r"\bcomprehensive\s+test(s|ing)?\b"),
    ("edge_cases", r"\bedge[\s-]+case(s)?\b"),
    ("adversarial", r"\badversarial\b"),
    ("zero_regression", r"\bzero[\s-]+regression\b"),
    ("fail_closed", r"\bfail[\s-]+closed\b"),
    ("deterministic", r"\bdeterministic\b"),
    ("production_grade", r"\bproduction[\s-]+(grade|ready)\b"),
    ("threat_model", r"\bthreat[\s-]+model\b"),
    ("audit", r"\baudit\b"),
    ("cycle_detection", r"\bcycle\s+detection\b"),
    ("strict_validation", r"\bstrict\s+(schema|validation|csp)\b"),
    ("zero_dependency", r"\bzero[\s-]+dependency\b"),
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


def _match_canonical_signals(text: str, patterns: tuple[tuple[str, str], ...]) -> list[str]:
    """Return fixed canonical signal IDs only (zero raw user text echoed)."""
    found: list[str] = []
    for signal_id, pat in patterns:
        if re.search(pat, text, re.IGNORECASE):
            found.append(signal_id)
    return found


def gather_workspace_signals(cwd: str | None, strict_dirs: list[str] | None = None) -> dict[str, Any]:
    """Inspect top-level workspace structure in <15ms (non-recursive, symlink-safe)."""
    signals: dict[str, Any] = {
        "securityDirsFound": [],
        "multiPackageLayout": False,
        "hasTests": False,
    }
    if not cwd or not isinstance(cwd, str) or os.path.islink(cwd) or not os.path.isdir(cwd):
        return signals

    strict_set = {
        d.lower()
        for d in (strict_dirs or [])
        if isinstance(d, str) and SAFE_DIR_RE.match(d)
    }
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
    if os.path.isdir(src_dir) and not os.path.islink(src_dir):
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

    raw_policy = str(cfg.get("policy", "recommend")).lower()
    policy = raw_policy if raw_policy in VALID_POLICIES else "recommend"
    raw_min = cfg.get("minPromptChars", 18)
    min_chars = max(1, min(500, raw_min)) if isinstance(raw_min, int) and not isinstance(raw_min, bool) else 18

    if policy == "disabled":
        return RoutingDecision(True, "skip", "Router disabled by config", "-", "-", {}, [], False)

    full_text = (prompt or "").strip()
    if not full_text or len(full_text) < min_chars:
        return RoutingDecision(True, "skip", "Short/conversational turn", "-", "-", {}, [], False)

    # Bound regex scan window to MAX_CLASSIFY_CHARS to prevent CPU DoS on huge pasted logs
    text = full_text[:MAX_CLASSIFY_CHARS]

    if EXPLICIT_SLASH_RE.search(text):
        return RoutingDecision(True, "skip", "Explicit user slash command", "-", "-", {}, [], False)

    if any(text.startswith(prefix) for prefix in INTERNAL_PREFIXES):
        return RoutingDecision(True, "skip", "Internal or subagent message", "-", "-", {}, [], False)

    has_action = bool(ACTION_VERBS_RE.search(text))
    if READONLY_START_RE.search(text) and not has_action:
        return RoutingDecision(True, "skip", "Read-only question", "-", "-", {}, [], False)

    if not has_action and len(text) < 60:
        return RoutingDecision(True, "skip", "No engineering action verb detected", "-", "-", {}, [], False)

    high_blast_hits = _match_canonical_signals(text, HIGH_BLAST_PATTERNS)
    med_blast_hits = _match_canonical_signals(text, MED_BLAST_PATTERNS)
    parallel_hits = _match_canonical_signals(text, PARALLEL_PATTERNS)
    scope_large_hits = _match_canonical_signals(text, SCOPE_LARGE_PATTERNS)
    scope_small_hits = _match_canonical_signals(text, SCOPE_SMALL_PATTERNS)
    rigor_hits = _match_canonical_signals(text, RIGOR_PATTERNS)

    # Detect comma/plus-separated component lists (bounded slice)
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
    if ws.get("securityDirsFound") and 1 <= blast_radius < 3:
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
