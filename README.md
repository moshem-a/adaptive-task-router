# Adaptive Task Router — Antigravity Plugin

An automated execution-topology router for **Antigravity CLI (`agy`)** and **Antigravity IDE / App**.

Grounded in our **3×3 R&D Engineering Benchmark**, this plugin inspects every new engineering task in `<50ms` (deterministic Python stdlib, zero LLM calls) and recommends or executes the optimal agent topology:

| Topology | Latency | Cost | Best For |
| :--- | :--- | :--- | :--- |
| **Regular Terminal (`single`)** | `<2 min` | `$ (1×)` | Incident scripts, hotfixes, single-file utilities (`<500 LOC`) |
| **`/swarm` (`swarm`)** | `5–10 min` | `$$ (~4–6×)` | `2–6` disjoint files/modules behind a shared interface |
| **Hybrid (`hybrid`)** | `5–12 min` | `$$ (~3–6×)` | Security-sensitive bounded tasks: fast build + isolated Adversarial Challenger gate |
| **`/teamwork` (`teamwork`)** | `20–80 min` | `$$$$ (~15–25×)` | Critical blast-radius engines (RBAC/ABAC authz, ledgers, compilers, compliance SDKs) |

## Installation

### Global (All Antigravity CLI & App Sessions)
```bash
git clone https://github.com/moshem-a/adaptive-task-router.git ~/.gemini/config/plugins/adaptive-task-router
agy plugin list   # confirms: adaptive-task-router (enabled, 1.0.0)
```

### Project-Local (Share via Git with Your R&D Team)
```bash
git clone https://github.com/moshem-a/adaptive-task-router.git .agents/plugins/adaptive-task-router
```
Commit `.agents/plugins/adaptive-task-router/` into your repository so every engineer gets it automatically on `git pull`.

## Configuration

Override defaults per machine (`$PLUGIN_DATA/config.json`) or per repository (`.agents/router.json`):

```json
{
  "policy": "recommend",
  "telemetry": true,
  "strictSecurityDirs": ["auth", "authz", "policy", "security", "billing", "crypto"],
  "minPromptChars": 18
}
```

- **`recommend`** *(default)*: Silently allows obvious Single-Agent tasks; asks confirmation via `ask_question` before `swarm`, `hybrid`, or `teamwork`.
- **`always-ask`**: Shows the routing card on *every* coding task (ideal for live R&D demos!).
- **`auto`**: Auto-runs `single`, `swarm`, and `hybrid`; confirms only before `teamwork`.
- **`disabled`**: Turns off classification cleanly without uninstalling the plugin.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
