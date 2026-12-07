#!/usr/bin/env python3
"""Deterministic 4-axis task classifier for Adaptive Task Router.

Runs in <3ms (linear O(N) regexes, bounded 4,000-char scan window) using Python
stdlib only, with monotonic risk routing, zero raw user-string reflection,
leading/trailing slash-command bypass, strict doc-only detection, and
symlink-safe true-directory workspace inspection.
"""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass
from typing import Any

MAX_CLASSIFY_CHARS = 4000
VALID_POLICIES = frozenset({"recommend", "always-ask", "auto", "disabled"})
SAFE_DIR_RE = re.compile(r"\A[a-zA-Z0-9_-]{1,40}\Z")

_SLASH_NAMES = r"(?:swarm|teamwork|plan|goal|compact|artifact|learn|boost|grill-me|schedule|browser)"
_EDGE_STRIP_CHARS = " \t\r\n\v\f\ufeff\u200b\u200c\u200d\u2060\u00a0"
_TRAILING_PUNCT_STRIP = ".,;:!?" + _EDGE_STRIP_CHARS
# Match explicit slash commands ONLY at start or end of prompt (never mid-sentence HTTP paths like /plan or /schedule)
LEADING_SLASH_RE = re.compile(rf"\A/{_SLASH_NAMES}(?=\Z|\s|[,.;:!?])", re.IGNORECASE)
TRAILING_SLASH_FULL_RE = re.compile(rf"(?:\A|\s)/{_SLASH_NAMES}\Z", re.IGNORECASE)
TRAILING_SLASH_WS_RE = re.compile(rf"\s/{_SLASH_NAMES}\Z", re.IGNORECASE)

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
    r"rewrite|convert|scaffold|integrate|deploy|generate|develop|optimize|split|replace|audit|update)\b",
    re.IGNORECASE,
)

# Pure explanatory / informational questions always skip even if they contain words like "implement"
READONLY_EXPLAIN_RE = re.compile(
    r"\A\s*(?:what(?:\s+is|\s+are|'s)|why(?:\s+does|\s+did|\s+is|\s+are)?|"
    r"how\s+(?:does|do|did|to|is|are|can\s+i)|"
    r"(?:(?:can|could|would)\s+you\s+(?:please\s+)?)?(?:explain|describe|summarize|tell\s+me)|"
    r"list|show\s+me|is\s+it|is\s+that|are\s+there|status\b|check\s+if)\b",
    re.IGNORECASE,
)

# Verb-anchored doc-edit detector (strict O(N) — only matches prompts whose primary action is editing docs/slides/articles)
DOC_FIRST_EDIT_RE = re.compile(
    r"\A\s*(?:(?:can|could|would)\s+you\s+(?:please\s+)?)?(?:please\s+)?"
    r"(?:update|edit|revise|expand|polish|rewrite|draft|write|create|publish|"
    r"add\s+(?:a\s+(?:new\s+)?section\s+to|sections?\s+to|content\s+to|examples?\s+to|this\s+to|to))\s+"
    r"(?:the\s+|my\s+|our\s+|a\s+|an\s+)?(?:[\w.-]+\s+){0,3}"
    r"(?:readme(?:\.md)?|articles?(?!\s+(?:platform|cms|service|api|engine|app|backend|frontend|database|module|system)\b)|"
    r"articals?|blog\s+posts?|medium\s+(?:posts?|articles?|blog)|"
    r"slides?|presentation(?!\s+layer\b)|changelogs?|documentation|docs/index\.html)\b",
    re.IGNORECASE,
)

# Secondary engineering command clause detector (strict O(N) — distinguishes "Update README and fix/add/build X"
# and "Check if X is vulnerable and harden it" from pure prose like "document how we implement X")
SECONDARY_CODE_CLAUSE_RE = re.compile(
    r"(?:\r?\n[ \t]*|[.,;:]\s+|\b(?:and|then)\s+(?:also\s+)?|\balso\s+)"
    r"(?:(?:build|implement|refactor|migrate|design|harden|upgrade|scaffold|integrate|deploy|audit|"
    r"convert|generate|develop|optimize|split|replace)\b|"
    r"fix\b(?!\s+(?:(?:the|some|all|a|these)\s+)?typos?\b)|"
    r"(?:add|write|create|rewrite|update)\b(?!\s+(?:(?:a|an|the|some|new|more|this|our|my)\s+){0,2}"
    r"(?:sections?|paragraphs?|examples?|screenshots?|links?|tables?|diagrams?|charts?|notes?|"
    r"readmes?|articles?|slides?|changelogs?|docs?|documentation|summary|intro|badges?|headings?)\b))",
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

# Linear O(N) multi-module count matching "4-module", "3 independent HTML5 Canvas games", "10 microservices"
PARALLEL_PATTERNS: tuple[tuple[str, str], ...] = (
    ("multi_module_count", r"\b(?:[2-9]|[1-9]\d{1,3})(?:[\s-]+[a-zA-Z0-9_]+){0,4}[\s-]+(?:modules?|services?|games?|endpoints?|middleware|workers?|components?|microservices?|packages?|files?)\b"),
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


def _has_surrogates(s: str) -> bool:
    for ch in s:
        if 0xD800 <= ord(ch) <= 0xDFFF:
            return True
    return False


def _match_canonical_signals(text: str, patterns: tuple[tuple[str, str], ...]) -> list[str]:
    """Return fixed canonical signal IDs only (zero raw user text echoed)."""
    found: list[str] = []
    for signal_id, pat in patterns:
        if re.search(pat, text, re.IGNORECASE):
            found.append(signal_id)
    return found


def _scan_real_subdirs(directory: str) -> set[str]:
    """Return lowercase names of real (non-symlink) subdirectories inside directory."""
    dirs: set[str] = set()
    try:
        with os.scandir(directory) as it:
            for entry in it:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        dirs.add(entry.name.lower())
                except (OSError, ValueError, UnicodeError):
                    pass
    except (OSError, ValueError, UnicodeError):
        pass
    return dirs


def gather_workspace_signals(cwd: str | None, strict_dirs: list[str] | None = None) -> dict[str, Any]:
    """Inspect top-level workspace directories in <15ms (resolves symlinked cwd, skips symlinked subdirs & plain files)."""
    signals: dict[str, Any] = {
        "securityDirsFound": [],
        "multiPackageLayout": False,
        "hasTests": False,
    }
    if not cwd or not isinstance(cwd, str) or "\x00" in cwd or _has_surrogates(cwd):
        return signals

    try:
        real_cwd = os.path.realpath(cwd)
    except (OSError, ValueError, UnicodeError):
        return signals
    if not os.path.isdir(real_cwd):
        return signals

    strict_iter = strict_dirs if isinstance(strict_dirs, (list, tuple, set, frozenset)) else ()
    strict_set = {
        d.lower()
        for d in strict_iter
        if isinstance(d, str) and SAFE_DIR_RE.match(d)
    }

    top_dirs = _scan_real_subdirs(real_cwd)
    signals["securityDirsFound"] = sorted(top_dirs & strict_set)
    signals["multiPackageLayout"] = bool(
        top_dirs & {"packages", "services", "apps", "microservices"}
    )
    signals["hasTests"] = bool(top_dirs & {"test", "tests", "__tests__", "spec"})

    src_dir = os.path.join(real_cwd, "src")
    if "src" in top_dirs and os.path.isdir(src_dir) and not os.path.islink(src_dir):
        src_dirs = _scan_real_subdirs(src_dir)
        sec_in_src = sorted((src_dirs & strict_set) - set(signals["securityDirsFound"]))
        signals["securityDirsFound"].extend(sec_in_src)

    return signals


def _has_explicit_slash_command(full_text: str) -> bool:
    """Check leading or trailing explicit slash command in O(1) without slice-boundary false positives."""
    if LEADING_SLASH_RE.search(full_text[:64]):
        return True
    trimmed = full_text.rstrip(_TRAILING_PUNCT_STRIP)
    if not trimmed:
        return False
    if len(trimmed) <= 64:
        return bool(TRAILING_SLASH_FULL_RE.search(trimmed))
    return bool(TRAILING_SLASH_WS_RE.search(trimmed[-64:]))


def classify_task(
    prompt: Any,
    workspace_signals: dict[str, Any] | None = None,
    config: dict[str, Any] | None = None,
) -> RoutingDecision:
    """Classify an incoming engineering task into one of 4 execution topologies."""
    cfg = config if isinstance(config, dict) else {}
    ws = workspace_signals if isinstance(workspace_signals, dict) else {}

    raw_policy = str(cfg.get("policy", "recommend")).lower()
    policy = raw_policy if raw_policy in VALID_POLICIES else "recommend"
    raw_min = cfg.get("minPromptChars", 18)
    min_chars = max(1, min(500, raw_min)) if isinstance(raw_min, int) and not isinstance(raw_min, bool) else 18

    if policy == "disabled":
        return RoutingDecision(True, "skip", "Router disabled by config", "-", "-", {}, [], False)

    if not isinstance(prompt, str):
        return RoutingDecision(True, "skip", "Non-string prompt ignored", "-", "-", {}, [], False)

    full_text = prompt.strip(_EDGE_STRIP_CHARS)
    if not full_text or len(full_text) < min_chars:
        return RoutingDecision(True, "skip", "Short/conversational turn", "-", "-", {}, [], False)

    # Check explicit leading/trailing slash commands on full_text BEFORE slicing to 4,000 chars
    if _has_explicit_slash_command(full_text):
        return RoutingDecision(True, "skip", "Explicit user slash command", "-", "-", {}, [], False)

    # Bound regex scan window to MAX_CLASSIFY_CHARS to guarantee <3ms latency
    text = full_text[:MAX_CLASSIFY_CHARS]

    if any(text.startswith(prefix) for prefix in INTERNAL_PREFIXES):
        return RoutingDecision(True, "skip", "Internal or subagent message", "-", "-", {}, [], False)

    if READONLY_EXPLAIN_RE.search(text) and not SECONDARY_CODE_CLAUSE_RE.search(text):
        return RoutingDecision(True, "skip", "Read-only question", "-", "-", {}, [], False)

    if not ACTION_VERBS_RE.search(text):
        return RoutingDecision(True, "skip", "No engineering action verb detected", "-", "-", {}, [], False)

    # Pure documentation/article/slide edits route to single unless a secondary code-action clause is present
    if DOC_FIRST_EDIT_RE.search(text) and not SECONDARY_CODE_CLAUSE_RE.search(text):
        should_confirm = policy == "always-ask"
        return RoutingDecision(
            skip=False,
            mode="single",
            reason=(
                "Documentation/article edit detected; Regular Terminal handles content "
                "updates directly without multi-agent overhead."
            ),
            estimated_time="<2 min",
            relative_cost="$ (1×)",
            scores={"scope": 1, "parallelizability": 0, "blast_radius": 0, "rigor": 0},
            matched_signals=["doc_edit"],
            should_confirm=should_confirm,
        )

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
    if len(high_blast_hits) >= 3 and not scope_small_hits:
        scope = max(scope, 2)

    # 3. Parallelizability (0-3)
    parallelizability = 0
    if len(parallel_hits) >= 2 or (len(parallel_hits) >= 1 and list_separators >= 3):
        parallelizability = 3
    elif len(parallel_hits) == 1:
        parallelizability = 2
    elif list_separators >= 4 and scope >= 2 and scope_large_hits and blast_radius <= 1:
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

    # Monotonic Mode Selection Matrix (grounded in 3x3 R&D benchmark)
    # Increasing scope, rigor, or blast_radius NEVER downgrades a security task back to single!
    if (blast_radius >= 3 and (scope >= 2 or rigor >= 1)) or (
        blast_radius >= 2 and scope >= 3 and rigor >= 2
    ):
        mode = "teamwork"
        est_time = "20–80 min"
        cost = "$$$$ (~15–25×)"
        reason = (
            "High blast-radius / stateful security domain where upfront SPEC audit "
            "and Gate 1 + Gate 2 adversarial challenger prevent silent fail-open bugs."
        )
    elif parallelizability >= 2 and scope >= 2 and (
        blast_radius <= 1 or (blast_radius == 2 and rigor == 0)
    ):
        mode = "swarm"
        est_time = "5–10 min"
        cost = "$$ (~4–6×)"
        reason = (
            "Cleanly splits into independent parallel modules behind a shared interface "
            "contract; parallel workers + peer verifier maximize feature velocity."
        )
    elif blast_radius >= 2:
        mode = "hybrid"
        est_time = "5–12 min"
        cost = "$$ (~3–6×)"
        reason = (
            "Security-sensitive task: fast Single-Agent/Swarm build followed by an "
            "isolated Adversarial Challenger probe pass gives near-Teamwork safety "
            "at a fraction of the latency."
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
