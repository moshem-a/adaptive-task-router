# Adaptive Task Router Policy

When an `[Adaptive Router]` system message appears (recommending `single`, `swarm`, `hybrid`, or `teamwork`):

1. Read and follow the `adaptive-task-router` skill (`skills/adaptive-task-router/SKILL.md`).
2. Never override an explicit user choice (`/swarm`, `/teamwork`, `/plan`, or a direct instruction like "just do it in single terminal").
3. If `next=` says to confirm first (`policy=recommend` or `always-ask`), show a concise 1–2 line summary of the recommended mode, rationale, and latency/cost trade-off, then call `ask_question` listing the recommended option first with `(Recommended)` alongside the alternative topologies (`Regular Terminal`, `/swarm`, `Hybrid: Fast Build + Adversarial Check`, `/teamwork`).
4. Execute strictly the mode the user selects (or the recommended mode directly when `policy=auto` allows it).
