# Adaptive Task Router — Antigravity Plugin

> **Automatically route every R&D task to the right AI execution topology—Regular Terminal (Single Agent), `/swarm`, Hybrid (Fast Build + Adversarial Challenger), or `/teamwork`—in `<2.1ms` with zero extra LLM calls.**

Works natively in both **Antigravity CLI (`agy`)** and **Antigravity IDE / App**. Pure Python 3 stdlib · Zero external dependencies · **Hardened v1.1.0 with dedicated security regression suite**.

---

## Why We Built This

Working with multiple R&D teams adopting Antigravity, the same friction surfaced everywhere: engineers now have three very different execution modes—**Regular Terminal**, **`/swarm`**, and **`/teamwork`**—and guessing wrong is expensive:
- Running simple triage scripts in `/teamwork` burns **15–25× the tokens** and turns a 1-minute task into a 60-minute wait.
- Running security-critical authz or gateway engines in a single terminal ships **subtle fail-open bugs** even when baseline unit tests are green.

To replace guesswork with hard numbers, we ran a **controlled 3×3 R&D benchmark** (3 real backend/platform workloads × all 3 modes = **9 independent builds**, tested against **16 identical adversarial security & DoS probes**), and turned the resulting decision framework into this open-source Antigravity plugin.

---

## How the 4 Execution Topologies Work

![How Single Agent, /swarm, Hybrid, and /teamwork work under the hood](docs/images/diagram-topologies.png)

| Topology | Active Time | Relative Cost | Adversarial Probes | Best For |
| :--- | :--- | :--- | :--- | :--- |
| **Regular Terminal (`single`)** | `50s – 1m 20s` | `$ (1×)` | `7/16 (44%)` | Incident scripts, hotfixes, single-file utilities (`<500 LOC`) |
| **`/swarm` (`swarm`)** | `7m 43s – 22m` | `$$ (~4–6×)` | `10/16 (63%)` | `2–6` disjoint files/modules behind a locked interface contract |
| **Hybrid (`hybrid`)** *(Plugin Tier)* | `5m – 12m` | `$$ (~3–6×)` | *Near-Teamwork* | Security-sensitive bounded endpoints: fast build + isolated Adversarial Challenger gate |
| **`/teamwork` (`teamwork`)** | `58m – 83m` | `$$$$ (~15–25×+)` | **`16/16 (100%)`** | High-blast-radius engines (RBAC/ABAC authz, edge gateways, ledgers, compilers) |

---

## Empirical 3×3 Benchmark Summary

![Speed vs. Adversarial Security Efficiency Frontier and 3x3 Per-Case Breakdown](docs/images/chart-benchmark-overview.png)

| R&D Use Case | Regular Terminal | `/swarm` | `/teamwork` | Winner |
| :--- | :--- | :--- | :--- | :--- |
| **Case 1: Incident NDJSON Log Analyzer CLI** | **~50s** · 404 LOC · 3/3 tests · `3/5` probes | **7m 46s** · 1,589 LOC · 15/15 tests · `4/5` probes | **~58m** · 4,816 LOC · 67/67 tests · `5/5` probes | **Regular Terminal** *(9× faster than Swarm; identical outage diagnosis)* |
| **Case 2: Enterprise API Gateway + Telemetry UI** | **1m 20s** · 583 LOC (91 UI) · 7/7 tests · `1/5` hardened | **7m 43s** · 2,478 LOC (1,063 UI) · 10/10 tests · `2/5` hardened | **~58m** · 5,513 LOC (1,315 UI) · 43/44 Gate 1 · `5/5` hardened | **`/swarm`** *(sprint velocity)* · **`/teamwork`** *(collapsed 80 random 404s to `/*`)* |
| **Case 3: RBAC/ABAC Policy Engine (Mini-OPA)** | **55s** · 408 LOC · 4/4 tests · `3/6` probes | **~22m** · 3,028 LOC · 32/32 tests · `4/6` probes | **~83m** · 5,794 LOC · 43/43 tests (×2) · **`6/6` probes** | **`/teamwork`** *(ONLY mode that caught ISO-8601 `Feb 31` rollover & fail-open typos)* |

> **The 10-Second Rule:** `<500 LOC / urgent triage?` → **Regular Terminal** · `2–6 disjoint files behind a contract?` → **`/swarm`** · `Security-sensitive bounded feature?` → **Hybrid** · `Critical authz/billing/parser engine?` → **`/teamwork`**.

---

## Plugin in Action

![Live walkthrough of adaptive-task-router plugin](docs/images/plugin-demo-walkthrough.png)

### How It Works Under the Hood
1. **`PreInvocation` Hook (`hooks/pre_invocation_router.py`, `<2.1ms` classifier):** Deterministic Python stdlib 4-axis scorer (`scope`, `parallelizability`, `blast_radius`, `rigor`) inspects the prompt + top-level repo signals (e.g., `src/authz/`, `billing/`), deduplicates via SHA-256 per prompt so tool loops never re-fire, and silently skips trivial Q&A or explicit slash commands (`/swarm`, `/teamwork`, `/plan`).
2. **Compact Policy Rule (`rules/AGENTS.md`, `<1 KB`):** Presents a 1-line speed/cost/rigor trade-off and asks the developer to confirm or override via `ask_question`.
3. **Progressive-Disclosure Skill (`skills/adaptive-task-router/SKILL.md`):** Orchestrates all 4 topologies—including **Hybrid Mode**, which dispatches an isolated read-only **Adversarial Challenger** armed with [adversarial-checklist.md](skills/adaptive-task-router/references/adversarial-checklist.md) (ISO-8601 rollovers, cardinality-poisoning DoS, 300-depth AST recursion, prototype pollution, XSS/CSP, UTF-8 chunk boundaries).
4. **FinOps Telemetry:** Appends each classification and latency (`classifierMs`) to `routing-history.jsonl`.

---

## Installation (30 Seconds)

### Global Install (All Antigravity CLI & App Sessions)
```bash
git clone https://github.com/moshem-a/adaptive-task-router.git ~/.gemini/config/plugins/adaptive-task-router
agy plugin list   # confirms: adaptive-task-router (enabled, 1.0.0) — 1 skill, 1 rule, 2 hooks
```

### Team-Wide Rollout (Share via Git)
```bash
git clone https://github.com/moshem-a/adaptive-task-router.git .agents/plugins/adaptive-task-router
```
Commit `.agents/plugins/adaptive-task-router/` into your repository so every engineer gets it automatically on `git pull`.

### Enable / Disable Anytime
```bash
agy plugin disable adaptive-task-router
agy plugin enable adaptive-task-router
```

---

## Try It Yourself: 5 Copy-Paste Examples

Start a new `agy` CLI (or Antigravity App) session and try:

| Developer Prompt | Classified Mode | Behavior (`policy=recommend`) |
| :--- | :--- | :--- |
| `"Write a quick script to parse CSV latencies and print p95/p99"` | **Single Agent** | Silent pass-through (`<2m`, `1×` cost) |
| `"Build a 4-module API gateway suite with auth, rate-limit, telemetry, and a live dashboard"` | **`/swarm`** | Confirms via `ask_question` → locks contract → parallel workers + verifier |
| `"Add an HMAC-SHA256 webhook verifier endpoint with replay protection"` | **Hybrid** | Confirms via `ask_question` → fast build → Adversarial Challenger probes |
| `"Build a zero-dependency RBAC/ABAC policy evaluation engine with fail-closed semantics"` | **`/teamwork`** | Confirms via `ask_question` → audited `SPEC.md` + Gate 1 & Gate 2 |
| `"What is the difference between swarm and teamwork?"` or `"/swarm ..."` | **Bypassed** | Zero overhead (`injectSteps: []`) |

### Instant Local Shell Dry-Run
```bash
echo '{"conversationId":"demo-1","cwd":".","lastUserInput":"Add an HMAC-SHA256 webhook verifier endpoint with replay protection"}' \
  | python3 ~/.gemini/config/plugins/adaptive-task-router/hooks/pre_invocation_router.py
```

---

## Configuration

Override defaults globally (`$PLUGIN_DATA/config.json`) or per repository (`.agents/router.json`):

```json
{
  "policy": "recommend",
  "telemetry": true,
  "strictSecurityDirs": ["auth", "authz", "policy", "security", "billing", "payments", "crypto", "migrations"],
  "minPromptChars": 18
}
```

- **`"recommend"`** *(default)* — silently executes obvious Single-Agent tasks; asks confirmation before `swarm`, `hybrid`, or `teamwork`.
- **`"always-ask"`** — shows the routing prompt on *every* coding task (ideal for live R&D demos).
- **`"auto"`** — auto-executes `single`, `swarm`, and `hybrid`; confirms only before `teamwork` *(user-level `$PLUGIN_DATA/config.json` only)*.
- **`"disabled"`** — turns off classification without uninstalling *(user-level `$PLUGIN_DATA/config.json` only)*.

---

## Security Architecture (v1.1.0 Hardened)

Designed under zero-trust assumptions for developers cloning untrusted repositories:
- **Indirect Prompt-Injection Defense (OWASP LLM01 / CWE-77):** Strict allowlist validation on `policy` (`recommend`, `always-ask`, `auto`, `disabled`), and fixed canonical signal enum IDs in `systemMessage`—zero untrusted user prompt words or repo strings are ever reflected into system prompts.
- **Config Trust-Boundary Precedence (OWASP LLM08):** Cloned repo `.agents/router.json` files can only *tighten* security (`always-ask` + sanitized `strictSecurityDirs`) and can **never** escalate to `policy: "auto"` or `"disabled"`, nor override the user's `$PLUGIN_DATA/config.json`.
- **Isolated Python Execution (CWE-427):** Hooks run under `python3 -I` (isolated mode), blocking `PYTHONPATH` and untrusted `cwd` module shadowing.
- **Path Traversal & Symlink Protection (CWE-22 / CWE-59 / CWE-377):** All `conversationId` values are SHA-256 hashed before touching disk or telemetry (`convHash`); state and telemetry files live in user-private `0700` directories with `0600` permissions opened via `O_NOFOLLOW`.
- **Bounded Resources (CWE-400):** `stdin` reads are capped at `256 KB`, regex classification scans at most `4,000` characters, `routing-history.jsonl` auto-rotates at `1 MB`, and stale state files auto-prune after 7 days.

---

## Development & Tests

```bash
python3 -I -m unittest discover -s tests -v
```
