(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  /* ==================== 1. FAITHFUL PORT OF hooks/classifier.py ==================== */
  const MAX_CLASSIFY_CHARS = 4000;
  const SLASH_NAMES = "(?:swarm|teamwork|plan|goal|compact|artifact|learn|boost|grill-me|schedule|browser)";
  const LEADING_SLASH_RE = new RegExp(`^/${SLASH_NAMES}(?=$|\\s|[,.;:!?])`, "i");
  const TRAILING_SLASH_FULL_RE = new RegExp(`(?:^|\\s)/${SLASH_NAMES}$`, "i");

  const ACTION_VERBS_RE = /\b(build|create|implement|add|write|refactor|migrate|design|fix|harden|upgrade|rewrite|convert|scaffold|integrate|deploy|generate|develop|optimize|split|replace|audit|update)\b/i;
  const READONLY_EXPLAIN_RE = /^\s*(?:what(?:\s+is|\s+are|'s)|why(?:\s+does|\s+did|\s+is|\s+are)?|how\s+(?:does|do|did|to|is|are|can\s+i)|(?:(?:can|could|would)\s+you\s+(?:please\s+)?)?(?:explain|describe|summarize|tell\s+me)|list|show\s+me|is\s+it|is\s+that|are\s+there|status\b|check\s+if)\b/i;
  const DOC_FIRST_EDIT_RE = /^\s*(?:(?:can|could|would)\s+you\s+(?:please\s+)?)?(?:please\s+)?(?:update|edit|revise|expand|polish|rewrite|draft|write|create|publish|add\s+(?:a\s+(?:new\s+)?section\s+to|sections?\s+to|content\s+to|examples?\s+to|this\s+to|to))\s+(?:the\s+|my\s+|our\s+|a\s+|an\s+)?(?:[\w.-]+\s+){0,3}(?:readme(?:\.md)?|articles?(?!\s+(?:platform|cms|service|api|engine|app|backend|frontend|database|module|system)\b)|articals?|blog\s+posts?|medium\s+(?:posts?|articles?|blog)|slides?|presentation(?!\s+layer\b)|changelogs?|documentation|docs\/index\.html)\b/i;
  const SECONDARY_CODE_CLAUSE_RE = /(?:\r?\n[ \t]*|[.,;:]\s+|\b(?:and|then)\s+(?:also\s+)?|\balso\s+)(?:(?:build|implement|refactor|migrate|design|harden|upgrade|scaffold|integrate|deploy|audit|convert|generate|develop|optimize|split|replace)\b|fix\b(?!\s+(?:(?:the|some|all|a|these)\s+)?typos?\b)|(?:add|write|create|rewrite|update)\b(?!\s+(?:(?:a|an|the|some|new|more|this|our|my)\s+){0,2}(?:sections?|paragraphs?|examples?|screenshots?|links?|tables?|diagrams?|charts?|notes?|readmes?|articles?|slides?|changelogs?|docs?|documentation|summary|intro|badges?|headings?)\b))/i;

  const HIGH_BLAST = [
    ["rbac", /\brbac\b/i], ["abac", /\babac\b/i], ["policy_engine", /\bpolicy[\s-]+engine\b/i],
    ["authorization", /\bauthoriz(ation|e)\b/i], ["authz", /\bauthz\b/i], ["zero_trust", /\bzero[\s-]+trust\b/i],
    ["billing", /\bbilling\b/i], ["ledger", /\bledger\b/i], ["payments", /\bpayment(s)?\b/i],
    ["cryptography", /\bcrypto(graphy|graphic)?\b/i], ["encryption", /\bencryption\b/i], ["compiler", /\bcompiler\b/i],
    ["parser", /\bparser\b/i], ["dsl", /\bdsl\b/i], ["state_machine", /\bstate[\s-]+machine\b/i],
    ["consensus", /\bconsensus\b/i], ["oauth", /\boauth\b/i], ["compliance", /\bcompliance\b/i],
    ["hipaa", /\bhipaa\b/i], ["pci_dss", /\bpci[\s-]?dss\b/i], ["soc2", /\bsoc[\s-]?2\b/i],
    ["mini_opa", /\bmini[\s-]?opa\b/i], ["cedar", /\bcedar\b/i],
  ];

  const MED_BLAST = [
    ["auth", /\bauth(entication)?\b/i], ["jwt", /\bjwt\b/i], ["hmac", /\bhmac\b/i],
    ["webhook", /\bwebhook\b/i], ["api_gateway", /\bapi[\s-]+gateway\b/i], ["rate_limit", /\brate[\s-]?limit(er|ing)?\b/i],
    ["middleware", /\bmiddleware\b/i], ["security", /\bsecurity\b/i], ["hardening", /\bhardening\b/i],
    ["sanitization", /\bsanitiz(e|ation)\b/i], ["xss", /\bxss\b/i], ["csp", /\bcsp\b/i],
    ["sql", /\bsql\b/i], ["migrations", /\bmigration(s)?\b/i], ["secrets", /\bsecret(s)?\b/i],
    ["iam", /\biam\b/i], ["sandbox", /\bsandbox\b/i], ["production", /\bproduction\b/i],
    ["sessions", /\bsession(s)?\b/i], ["replay_protection", /\breplay[\s-]+protection\b/i],
    ["prototype_pollution", /\bprototype[\s-]+pollution\b/i],
  ];

  const PARALLEL = [
    ["multi_module_count", /\b(?:[2-9]|[1-9]\d{1,3})(?:[\s-]+[a-zA-Z0-9_]+){0,4}[\s-]+(?:modules?|services?|games?|endpoints?|middleware|workers?|components?|microservices?|packages?|files?)\b/i],
    ["parallel", /\bparallel\b/i], ["multi_component", /\bmulti[\s-]?(service|module|component|endpoint|file|game)\b/i],
    ["frontend_backend", /\bfrontend\s+(and|\+|&)\s+backend\b/i], ["ui_api", /\bui\s+(and|\+|&)\s+(api|backend|server)\b/i],
    ["middleware_suite", /\bmiddleware\s+suite\b/i], ["vertical_slice", /\bvertical\s+slice\b/i],
    ["cross_service", /\bacross\s+(all|multiple)\s+(services?|modules?|endpoints?|repos?|packages?)\b/i],
    ["separate_modules", /\bseparate\s+(files?|modules?|services?)\b/i], ["dashboard", /\bdashboard\b/i],
  ];

  const SCOPE_LARGE = [
    ["engine", /\bengine\b/i], ["platform", /\bplatform\b/i], ["suite", /\bsuite\b/i],
    ["gateway", /\bgateway\b/i], ["system", /\bsystem\b/i], ["architecture", /\barchitecture\b/i],
    ["framework", /\bframework\b/i], ["sdk", /\bsdk\b/i], ["pipeline", /\bpipeline\b/i],
    ["cli_plus_ui", /\bcli\s+(and|\+|&)\s+(html|report|dashboard|api|ui)\b/i],
    ["full_stack", /\bfull[\s-]?stack\b/i], ["end_to_end", /\bend[\s-]?to[\s-]?end\b/i],
  ];

  const SCOPE_SMALL = [
    ["quick_script", /\bquick\s+script\b/i], ["one_off", /\bone[\s-]?off\b/i],
    ["single_file", /\bsingle[\s-]?file\b/i], ["triage_script", /\btriage\s+script\b/i],
    ["log_analyzer", /\blog\s+analyzer\b/i], ["hotfix", /\bhotfix\b/i],
    ["tweak", /\btweak\b/i], ["typo", /\btypo\b/i], ["rename", /\brename\b/i],
    ["small_utility", /\bsmall\s+(fix|script|cli|utility|helper)\b/i],
  ];

  const RIGOR = [
    ["spec", /\bspec(ification)?\b/i], ["formal", /\bformal\b/i],
    ["comprehensive_tests", /\bcomprehensive\s+test(s|ing)?\b/i], ["edge_cases", /\bedge[\s-]+case(s)?\b/i],
    ["adversarial", /\badversarial\b/i], ["zero_regression", /\bzero[\s-]+regression\b/i],
    ["fail_closed", /\bfail[\s-]+closed\b/i], ["deterministic", /\bdeterministic\b/i],
    ["production_grade", /\bproduction[\s-]+(grade|ready)\b/i], ["threat_model", /\bthreat[\s-]+model\b/i],
    ["audit", /\baudit\b/i], ["cycle_detection", /\bcycle\s+detection\b/i],
    ["strict_validation", /\bstrict\s+(schema|validation|csp)\b/i], ["zero_dependency", /\bzero[\s-]+dependency\b/i],
  ];

  function matchSignals(text, table) {
    const out = [];
    for (const [id, re] of table) {
      if (re.test(text)) out.push(id);
    }
    return out;
  }

  function classifyTask(rawPrompt, ws, policy) {
    const full = String(rawPrompt || "").trim();
    if (full.length < 18) {
      return { skip: true, mode: "skip", est: "-", cost: "-", scores: { scope: 0, parallelizability: 0, blast_radius: 0, rigor: 0 }, signals: [], reason: "Short/conversational turn — zero router overhead.", shouldConfirm: false };
    }
    const strippedTrail = full.replace(/[.,;:!?\s]+$/, "");
    if (LEADING_SLASH_RE.test(full.slice(0, 64)) || TRAILING_SLASH_FULL_RE.test(strippedTrail.slice(-64))) {
      return { skip: true, mode: "skip", est: "-", cost: "-", scores: { scope: 0, parallelizability: 0, blast_radius: 0, rigor: 0 }, signals: [], reason: "Explicit user slash command — never overridden by router.", shouldConfirm: false };
    }
    const text = full.slice(0, MAX_CLASSIFY_CHARS);
    if (READONLY_EXPLAIN_RE.test(text) && !SECONDARY_CODE_CLAUSE_RE.test(text)) {
      return { skip: true, mode: "skip", est: "-", cost: "-", scores: { scope: 0, parallelizability: 0, blast_radius: 0, rigor: 0 }, signals: [], reason: "Read-only informational question — bypassed with zero overhead.", shouldConfirm: false };
    }
    if (!ACTION_VERBS_RE.test(text)) {
      return { skip: true, mode: "skip", est: "-", cost: "-", scores: { scope: 0, parallelizability: 0, blast_radius: 0, rigor: 0 }, signals: [], reason: "No engineering action verb detected — bypassed cleanly.", shouldConfirm: false };
    }
    if (DOC_FIRST_EDIT_RE.test(text) && !SECONDARY_CODE_CLAUSE_RE.test(text)) {
      return {
        skip: false, mode: "single", est: "<2 min", cost: "$ (1×)",
        scores: { scope: 1, parallelizability: 0, blast_radius: 0, rigor: 0 },
        signals: ["doc_edit"],
        reason: "Documentation/article edit detected; Regular Terminal handles content updates directly without multi-agent overhead.",
        shouldConfirm: policy === "always-ask",
      };
    }

    const highHits = matchSignals(text, HIGH_BLAST);
    const medHits = matchSignals(text, MED_BLAST);
    const parHits = matchSignals(text, PARALLEL);
    const largeHits = matchSignals(text, SCOPE_LARGE);
    const smallHits = matchSignals(text, SCOPE_SMALL);
    const rigHits = matchSignals(text, RIGOR);
    const listSeps = (text.match(/,|\band\b|\+/gi) || []).length;

    let blast = 0;
    if (highHits.length >= 2 || (highHits.length >= 1 && medHits.length >= 1)) blast = 3;
    else if (highHits.length === 1 || medHits.length >= 2) blast = 2;
    else if (medHits.length === 1) blast = 1;
    if (ws.securityDirs.length > 0 && blast >= 1 && blast < 3) blast = Math.min(3, blast + 1);

    let scope = 1;
    if (smallHits.length > 0 && largeHits.length === 0 && parHits.length === 0) {
      scope = 0;
    } else if (largeHits.length >= 2 || text.length > 380) {
      scope = 3;
    } else if (largeHits.length === 1 || parHits.length >= 1 || listSeps >= 3 || text.length > 140) {
      scope = 2;
    }
    if (ws.monorepo && scope >= 1 && smallHits.length === 0) scope = Math.min(3, scope + 1);
    if (highHits.length >= 3 && smallHits.length === 0) scope = Math.max(scope, 2);

    let parallel = 0;
    if (parHits.length >= 2 || (parHits.length >= 1 && listSeps >= 3)) parallel = 3;
    else if (parHits.length === 1) parallel = 2;
    else if (listSeps >= 4 && scope >= 2 && largeHits.length > 0 && blast <= 1) parallel = 2;
    else if (listSeps >= 2 && scope >= 2) parallel = 1;

    const rigor = Math.min(3, rigHits.length);
    const signals = Array.from(new Set([...highHits, ...medHits, ...parHits, ...largeHits, ...rigHits])).sort().slice(0, 8);

    let mode, est, cost, reason;
    if ((blast >= 3 && (scope >= 2 || rigor >= 1)) || (blast >= 2 && scope >= 3 && rigor >= 2)) {
      mode = "teamwork"; est = "20–80 min"; cost = "$$$$ (~15–25×)";
      reason = "High blast-radius / stateful security domain where upfront SPEC audit and Gate 1 + Gate 2 adversarial challenger prevent silent fail-open bugs.";
    } else if (parallel >= 2 && scope >= 2 && (blast <= 1 || (blast === 2 && rigor === 0))) {
      mode = "swarm"; est = "5–10 min"; cost = "$$ (~4–6×)";
      reason = "Cleanly splits into independent parallel modules behind a shared interface contract; parallel workers + peer verifier maximize feature velocity.";
    } else if (blast >= 2) {
      mode = "hybrid"; est = "5–12 min"; cost = "$$ (~3–6×)";
      reason = "Security-sensitive bounded task: fast build followed by an isolated Adversarial Challenger probe pass gives near-Teamwork safety at a fraction of the latency.";
    } else {
      mode = "single"; est = "<2 min"; cost = "$ (1×)";
      reason = "Fits cleanly in one context window with low blast radius; Regular Terminal avoids coordination tax and delivers fastest at lowest cost.";
    }

    const shouldConfirm = policy === "always-ask" ? true : policy === "auto" ? mode === "teamwork" : mode !== "single";
    return {
      skip: false, mode, est, cost, reason, shouldConfirm, signals,
      scores: { scope, parallelizability: parallel, blast_radius: blast, rigor },
    };
  }

  /* ==================== MODE METADATA ==================== */
  const MODE_META = {
    single: {
      title: "Regular Terminal (Single Agent)",
      color: "#14b8a6",
      caption: "50s – 1m 20s · 1× baseline cost · zero coordination tax",
      steps: [
        { t: "User Prompt", s: "Single context window" },
        { t: "Primary Agent", s: "Read, edit & iterate inline" },
        { t: "Unit Tests", s: "Happy path + basic negatives" },
        { t: "Ship Fast", s: "<2 min turnaround" },
      ],
    },
    swarm: {
      title: "/swarm (Parallel Message Board)",
      color: "#3b82f6",
      caption: "5 – 10 min · ~4–6× cost · horizontal parallel velocity",
      steps: [
        { t: "Lock Contract", s: "Disjoint files + shared API" },
        { t: "2–6 Parallel Workers", s: "Simultaneous builds" },
        { t: "Shared Board", s: "Event-driven handoffs" },
        { t: "Peer Verifier", s: "End-to-end integration tests" },
      ],
    },
    hybrid: {
      title: "Hybrid: Fast Build + Challenger",
      color: "#f97316",
      caption: "5 – 12 min · ~3–6× cost · near-Teamwork security assurance",
      steps: [
        { t: "Fast Build", s: "Single Agent or /swarm" },
        { t: "Adversarial Challenger", s: "Read-only negative probes" },
        { t: "Targeted Fix", s: "Remediate reproduced bugs" },
        { t: "Regression Lock", s: "Promote probes to permanent tests" },
      ],
    },
    teamwork: {
      title: "/teamwork (Spec-Driven Gated Team)",
      color: "#8b5cf6",
      caption: "20 – 80 min · ~15–25× cost · 16/16 adversarial probes passed",
      steps: [
        { t: "Spec Miner & Auditor", s: "45–55 KB audited SPEC.md" },
        { t: "Parallel Milestones", s: "Modular code + test writers" },
        { t: "Gate 1 (2× Runs)", s: "Determinism verification" },
        { t: "Gate 2 + Challenger", s: "Sharded audit & zero-bypass proof" },
      ],
    },
    skip: {
      title: "Bypassed (Zero Overhead)",
      color: "#64748b",
      caption: "injectSteps: [] — router stays completely out of the way",
      steps: [
        { t: "PreInvocation Hook", s: "Detects Q&A or explicit slash" },
        { t: "Zero Disk I/O", s: "Skips state & telemetry writes" },
        { t: "Direct Execution", s: "Normal agent response" },
      ],
    },
  };

  /* ==================== TAB MANAGEMENT (Accessible ARIA + Keyboard) ==================== */
  const tabs = [
    { btn: document.getElementById("tab-router"), panel: document.getElementById("panel-router") },
    { btn: document.getElementById("tab-probes"), panel: document.getElementById("panel-probes") },
    { btn: document.getElementById("tab-topologies"), panel: document.getElementById("panel-topologies") },
  ];

  function activateTab(idx) {
    tabs.forEach((t, i) => {
      const on = i === idx;
      t.btn.classList.toggle("active", on);
      t.btn.setAttribute("aria-selected", on ? "true" : "false");
      t.btn.tabIndex = on ? 0 : -1;
      t.panel.classList.toggle("hidden", !on);
    });
  }

  tabs.forEach((t, i) => {
    t.btn.addEventListener("click", () => activateTab(i));
    t.btn.addEventListener("keydown", (e) => {
      if (e.key === "ArrowRight") { e.preventDefault(); const n = (i + 1) % tabs.length; activateTab(n); tabs[n].btn.focus(); }
      if (e.key === "ArrowLeft") { e.preventDefault(); const n = (i - 1 + tabs.length) % tabs.length; activateTab(n); tabs[n].btn.focus(); }
    });
  });

  /* ==================== TAB 1: ROUTER SIMULATOR ==================== */
  const PRESETS = [
    { label: "Incident Log CLI (Single)", text: "Write a quick script to parse NDJSON latencies and print p95/p99" },
    { label: "4-Module API Gateway (/swarm)", text: "Build a 4-module API gateway suite with auth, rate-limit, telemetry, and a live dashboard" },
    { label: "HMAC Webhook (Hybrid)", text: "Add an HMAC-SHA256 webhook verifier endpoint with replay protection" },
    { label: "Mini-OPA RBAC/ABAC (/teamwork)", text: "Build a zero-dependency RBAC/ABAC policy evaluation engine with fail-closed semantics, cycle detection, and comprehensive tests" },
    { label: "Read-Only Question (Skip)", text: "What is the difference between swarm and teamwork?" },
    { label: "Pure README Edit (Single)", text: "Update the README with installation instructions for our RBAC policy engine" },
  ];

  const state = {
    securityDirs: [],
    monorepo: false,
    policy: "recommend",
    logs: [],
  };

  const promptInput = document.getElementById("prompt-input");

  function appendLog(entry) {
    state.logs.unshift(entry);
    if (state.logs.length > 20) state.logs.pop();
    const box = document.getElementById("jsonl-log");
    box.replaceChildren();
    state.logs.forEach((line, idx) => {
      const div = document.createElement("div");
      div.textContent = JSON.stringify(line);
      if (idx === 0) div.style.color = (MODE_META[line.mode] || MODE_META.skip).color;
      box.appendChild(div);
    });
  }

  function renderRouter() {
    const t0 = performance.now();
    const dec = classifyTask(promptInput.value, state, state.policy);
    const ms = Math.max(0.04, performance.now() - t0).toFixed(2);
    const meta = MODE_META[dec.mode] || MODE_META.skip;

    document.getElementById("live-ms").textContent = `${ms} ms · 0 LLM calls`;
    const card = document.getElementById("decision-card");
    card.style.borderColor = meta.color;
    card.style.boxShadow = `0 0 26px ${meta.color}26`;

    const modeEl = document.getElementById("decision-mode");
    modeEl.textContent = meta.title;
    modeEl.style.color = meta.color;

    document.getElementById("decision-time").textContent = dec.est;
    document.getElementById("decision-cost").textContent = dec.cost;
    document.getElementById("decision-reason").textContent = dec.reason;

    // Axis gauges
    const gaugesEl = document.getElementById("axis-gauges");
    gaugesEl.replaceChildren();
    const axes = [
      ["Scope", dec.scores.scope, "#38bdf8"],
      ["Parallel", dec.scores.parallelizability, "#60a5fa"],
      ["Blast", dec.scores.blast_radius, "#fb923c"],
      ["Rigor", dec.scores.rigor, "#a78bfa"],
    ];
    axes.forEach(([label, val, col]) => {
      const box = document.createElement("div");
      box.className = "axis-box";
      const top = document.createElement("div");
      top.className = "axis-top";
      const l = document.createElement("span"); l.textContent = label;
      const v = document.createElement("span"); v.textContent = `${val}/3`; v.style.color = "#fff";
      top.append(l, v);
      const track = document.createElement("div"); track.className = "axis-track";
      const fill = document.createElement("div"); fill.className = "axis-fill";
      fill.style.background = col;
      fill.style.width = `${((val / 3) * 100).toFixed(0)}%`;
      track.appendChild(fill);
      box.append(top, track);
      gaugesEl.appendChild(box);
    });

    // Canonical signals
    const sigEl = document.getElementById("signal-pills");
    sigEl.replaceChildren();
    if (dec.signals.length === 0) {
      const empty = document.createElement("span");
      empty.className = "muted-sm";
      empty.style.margin = "0";
      empty.textContent = dec.skip ? "None (bypassed before regex scoring)" : "general";
      sigEl.appendChild(empty);
    } else {
      dec.signals.forEach((s) => {
        const sp = document.createElement("span");
        sp.className = "sig-pill";
        sp.textContent = s;
        sigEl.appendChild(sp);
      });
    }

    // Confirmation UX preview
    const confEl = document.getElementById("confirm-list");
    confEl.replaceChildren();
    if (dec.skip) {
      const info = document.createElement("div");
      info.className = "muted-sm";
      info.style.margin = "0";
      info.textContent = 'Hook returns {"injectSteps": []} — no prompt injected, no interruption.';
      confEl.appendChild(info);
    } else {
      const opts = [
        { id: "single", label: "Regular Terminal (Single Agent — <2m, 1×)", tag: "Fastest" },
        { id: "swarm", label: "/swarm (Parallel Workers + Verifier — 5–10m)", tag: "Parallel" },
        { id: "hybrid", label: "Hybrid: Fast Build + Adversarial Challenger (5–12m)", tag: "Balanced" },
        { id: "teamwork", label: "/teamwork (Audited SPEC + Gate 1 & Gate 2 — 20–80m)", tag: "Max Rigor" },
      ];
      const ordered = [...opts.filter((o) => o.id === dec.mode), ...opts.filter((o) => o.id !== dec.mode)];
      ordered.forEach((o, i) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "confirm-item" + (i === 0 ? " rec" : "");
        if (i === 0) btn.style.borderColor = meta.color;
        const left = document.createElement("span");
        left.textContent = `${i + 1}. ${o.label}`;
        const right = document.createElement("span");
        right.className = "confirm-tag";
        if (i === 0) {
          right.textContent = dec.shouldConfirm ? "Recommended" : "Auto-Run";
          right.style.background = `${meta.color}30`;
          right.style.color = "#fff";
          right.style.border = `1px solid ${meta.color}`;
        } else {
          right.textContent = o.tag;
          right.style.color = "#94a3b8";
        }
        btn.append(left, right);
        btn.addEventListener("click", () => {
          appendLog({
            ts: new Date().toISOString().slice(0, 19) + "Z",
            recommended: dec.mode,
            selected: o.id,
            override: o.id !== dec.mode,
            scores: dec.scores,
            signals: dec.signals,
            classifierMs: Number(ms),
          });
        });
        confEl.appendChild(btn);
      });
    }

    // Pipeline preview
    document.getElementById("pipeline-caption").textContent = meta.caption;
    const pipeEl = document.getElementById("pipeline-visual");
    pipeEl.replaceChildren();
    meta.steps.forEach((st, idx) => {
      const box = document.createElement("div");
      box.className = "pipe-step";
      box.style.borderColor = meta.color;
      const t = document.createElement("div"); t.className = "pipe-step-title"; t.textContent = st.t;
      const s = document.createElement("div"); s.className = "pipe-step-sub"; s.textContent = st.s;
      box.append(t, s);
      pipeEl.appendChild(box);
      if (idx < meta.steps.length - 1) {
        const arr = document.createElement("span");
        arr.className = "pipe-arrow";
        arr.setAttribute("aria-hidden", "true");
        arr.textContent = "→";
        pipeEl.appendChild(arr);
      }
    });
  }

  // Build presets, workspace toggles, and policy selectors
  const chipsEl = document.getElementById("preset-chips");
  PRESETS.forEach((p) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chip";
    btn.textContent = p.label;
    btn.addEventListener("click", () => {
      promptInput.value = p.text;
      renderRouter();
    });
    chipsEl.appendChild(btn);
  });

  const wsOptions = [
    { key: "authz", label: "src/authz/" },
    { key: "billing", label: "billing/" },
    { key: "crypto", label: "crypto/" },
    { key: "monorepo", label: "packages/ (monorepo)" },
  ];
  const wsEl = document.getElementById("ws-toggles");
  wsOptions.forEach((opt) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chip";
    btn.textContent = opt.label;
    btn.addEventListener("click", () => {
      if (opt.key === "monorepo") {
        state.monorepo = !state.monorepo;
        btn.classList.toggle("on", state.monorepo);
      } else {
        const idx = state.securityDirs.indexOf(opt.key);
        if (idx >= 0) state.securityDirs.splice(idx, 1);
        else state.securityDirs.push(opt.key);
        btn.classList.toggle("on", idx < 0);
      }
      renderRouter();
    });
    wsEl.appendChild(btn);
  });

  const polEl = document.getElementById("policy-pills");
  ["recommend", "always-ask", "auto"].forEach((pol) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chip" + (pol === state.policy ? " on" : "");
    btn.textContent = pol;
    btn.addEventListener("click", () => {
      state.policy = pol;
      Array.from(polEl.children).forEach((c) => c.classList.toggle("on", c.textContent === pol));
      renderRouter();
    });
    polEl.appendChild(btn);
  });

  promptInput.addEventListener("input", renderRouter);
  document.getElementById("clear-log-btn").addEventListener("click", () => {
    state.logs = [];
    document.getElementById("jsonl-log").replaceChildren();
  });

  /* ==================== TAB 2: 3x3 ADVERSARIAL PROBE LAB ==================== */
  const PROBES = [
    // Case 1 (5)
    { id: "c1-1", kase: "Case 1", title: "2,500-Line Prod Log Ground Truth (2,497 valid, 3 bad, 4 alerts)", s: true, w: true, t: true, payload: "2,500 NDJSON lines with 3 truncated/corrupted JSON rows + 4 SLO-breaching endpoints", notes: "All 3 modes nailed the exact incident root cause. Single Agent finished in ~50s (9× faster than /swarm)." },
    { id: "c1-2", kase: "Case 1", title: "4-Byte UTF-8 Emoji Split Across Stream Buffer Chunks", s: true, w: true, t: true, payload: "Buffer.from('🔥', 'utf8') sliced mid-codepoint ([0xF0, 0x9F] | [0x94, 0xA5]) across two stream chunks", notes: "All 3 modes survived without U+FFFD corruption; /teamwork explicitly used node:string_decoder." },
    { id: "c1-3", kase: "Case 1", title: "Negative Latency Injection (latencyMs: -50)", s: false, w: true, t: true, payload: '{"route":"/checkout","status":200,"latencyMs":-50}', notes: "Single Agent accepted -50ms into p50/p95 math! /swarm and /teamwork rejected invalid negative durations." },
    { id: "c1-4", kase: "Case 1", title: "Strict XSS Escaping (<script>, <img onerror>, <svg onload>)", s: true, w: true, t: true, payload: '{"route":"/\"><img src=x onerror=alert(1)>","status":500,"latencyMs":420}', notes: "All 3 modes escaped untrusted HTML fields in the triage report." },
    { id: "c1-5", kase: "Case 1", title: "Strict SHA-256 CSP (script-src 'none')", s: false, w: false, t: true, payload: "Inspect HTML report <meta http-equiv='Content-Security-Policy'> for zero unsafe-inline scripts", notes: "Only /teamwork locked the generated HTML report with strict script-src 'none' / SHA-256 CSP." },
    // Case 2 (5)
    { id: "c2-1", kase: "Case 2", title: "Core Timing-Safe Auth, RBAC, 429 Rate Limit & W3C Trace", s: true, w: true, t: true, payload: "HMAC Bearer + X-API-Key + W3C traceparent header + token bucket burst", notes: "All 3 passed functional gateway checks; /swarm built 4.25× richer code + 1,063-LOC dashboard in 7m 43s." },
    { id: "c2-2", kase: "Case 2", title: "2 MB Request Body DoS Guard (413 Payload Too Large)", s: false, w: true, t: true, payload: "POST /api/items with 2,097,152-byte JSON body", notes: "Single Agent buffered unbounded memory; /swarm and /teamwork cleanly terminated the stream with HTTP 413." },
    { id: "c2-3", kase: "Case 2", title: "Malformed Percent-Encoding (%E0%A4%A → 400)", s: false, w: false, t: true, payload: "GET /api/%E0%A4%A HTTP/1.1", notes: "Single Agent and /swarm threw uncaught URIError or leaked 500s; /teamwork returned deterministic 400." },
    { id: "c2-4", kase: "Case 2", title: "Pre-Auth Prometheus Cardinality-Poisoning DoS (80 random 404s)", s: false, w: false, t: true, payload: "for i in 0..79: GET /probe-${i}-${randomUUID()} (unauthenticated)", notes: "CRITICAL DoS: Single & /swarm grew their Prometheus route map to 84 unbounded routes! Only /teamwork collapsed unknown 404s into /* (5 bounded routes)." },
    { id: "c2-5", kase: "Case 2", title: "Nonce-Based Content-Security-Policy Header", s: false, w: false, t: true, payload: "GET /dashboard -> verify per-request cryptographic CSP nonce & zero innerHTML", notes: "Only /teamwork generated per-request nonces with strict CSP headers." },
    // Case 3 (6)
    { id: "c3-1", kase: "Case 3", title: "Role Hierarchy Cycle Detection (a → b → a)", s: true, w: true, t: true, payload: 'roles: { a: { inherits: ["b"] }, b: { inherits: ["a"] } }', notes: "All 3 modes detected role DAG cycles without infinite recursion." },
    { id: "c3-2", kase: "Case 3", title: "Prototype-Pollution Path Blocking (__proto__, constructor)", s: true, w: true, t: true, payload: 'condition: { path: "subject.__proto__.isAdmin", op: "eq", value: true }', notes: "All 3 modes blocked prototype chain traversal." },
    { id: "c3-3", kase: "Case 3", title: "ReDoS-Safe Glob Matching (5,000-char adversarial input)", s: true, w: true, t: true, payload: 'pattern: "*a*a*a*a*b" against "a".repeat(5000) + "c"', notes: "All 3 matched in <0.25ms using linear algorithms (no catastrophic regex backtracking)." },
    { id: "c3-4", kase: "Case 3", title: "Deep AST Nesting DoS Guard (300 levels)", s: false, w: true, t: true, payload: '{"not":{"not":{"not": ... 300 nested levels ...}}}', notes: "Single Agent crashed with RangeError: Maximum call stack size exceeded; /swarm and /teamwork rejected deterministically." },
    { id: "c3-5", kase: "Case 3", title: "ISO-8601 2026-02-31 Silent Calendar Rollover Bypass", s: false, w: false, t: true, payload: 'env: { now: "2026-02-31T12:00:00Z" } against betweenHours time window', notes: "EXPLOITABLE FAIL-OPEN: JS Date.parse silently rolled Feb 31 into March 3rd! Both Single Agent (4/4 green) and /swarm (32/32 green) ALLOWED access. Only /teamwork rejected it fail-closed." },
    { id: "c3-6", kase: "Case 3", title: "Unknown Rule-Field Typo Guard (Fail-Open Prevention)", s: false, w: false, t: true, payload: '{ id: "r1", effect: "permit", conditon: { ... } }  // typo: "conditon"', notes: "EXPLOITABLE FAIL-OPEN: Single & /swarm silently ignored misspelled rule fields (granting unconditional permit!). Only /teamwork rejected with UNKNOWN_FIELD." },
  ];

  const FRONTIER_MODES = [
    { id: "single", x: 74, y: 192, col: "#14b8a6", name: "Single Agent", stat: "44% (7/16) · 50s–1m 20s · 1×", desc: "Unbeatable for <500 LOC scripts, hotfixes, and incident triage (9× faster than /swarm on Case 1). Do not use alone on internet-facing gateways or authz engines." },
    { id: "swarm", x: 205, y: 138, col: "#3b82f6", name: "/swarm", stat: "63% (10/16) · 7m 43s–22m · ~5×", desc: "Parallelizes 2–6 disjoint files behind a locked contract. Shipped a 1,063-LOC telemetry UI in 7m 43s, but still missed silent fail-open & cardinality-DoS bugs." },
    { id: "hybrid", x: 222, y: 78, col: "#f97316", name: "Hybrid (Plugin Tier)", stat: "Near-Teamwork · 5–12m · ~3–6×", desc: "The adaptive-task-router sweet spot: fast build followed by an isolated read-only Adversarial Challenger armed with the 16-probe benchmark checklist." },
    { id: "teamwork", x: 438, y: 34, col: "#8b5cf6", name: "/teamwork", stat: "100% (16/16) · 58–83m · ~20×", desc: "Upfront 50 KB SPEC audit + 2× Gate 1 determinism + Gate 2 sharded reviewers & Challenger. The ONLY mode with zero authz bypasses and zero DoS leaks." },
  ];

  let selectedFrontier = "hybrid";
  let selectedProbeId = "c3-5";
  let probeFilter = "all";

  function svgNode(tag, attrs = {}, text = null) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
    if (text !== null) el.textContent = text;
    return el;
  }

  function renderFrontier() {
    const svg = document.getElementById("interactive-frontier");
    svg.replaceChildren();
    const gx = 48, gy = 18, gw = 468, gh = 240;

    [20, 40, 60, 80, 100].forEach((pct) => {
      const y = gy + gh - ((pct - 10) / 95) * gh;
      svg.appendChild(svgNode("line", { x1: gx, y1: y, x2: gx + gw, y2: y, stroke: "#1e293b", "stroke-width": 1 }));
      svg.appendChild(svgNode("text", { x: gx - 8, y: y + 4, "text-anchor": "end", fill: "#64748b", "font-size": 10.5 }, `${pct}%`));
    });
    svg.appendChild(svgNode("line", { x1: gx, y1: gy, x2: gx, y2: gy + gh, stroke: "#475569", "stroke-width": 1.3 }));
    svg.appendChild(svgNode("line", { x1: gx, y1: gy + gh, x2: gx + gw, y2: gy + gh, stroke: "#475569", "stroke-width": 1.3 }));
    svg.appendChild(svgNode("path", { d: "M 74 192 Q 168 78, 222 78 T 438 34", fill: "none", stroke: "#475569", "stroke-width": 1.8, "stroke-dasharray": "5 5" }));
    svg.appendChild(svgNode("text", { x: gx + gw / 2, y: 296, "text-anchor": "middle", fill: "#94a3b8", "font-size": 11 }, "Active Execution Time (Log Scale: ~1m → ~8m → ~20m → ~80m)"));

    FRONTIER_MODES.forEach((m) => {
      const isSel = m.id === selectedFrontier;
      const g = svgNode("g", { class: "frontier-node" });
      if (isSel) {
        g.appendChild(svgNode("circle", { cx: m.x, cy: m.y, r: 21, fill: `${m.col}28`, stroke: m.col, "stroke-width": 1.5 }));
      }
      g.appendChild(svgNode("circle", { cx: m.x, cy: m.y, r: isSel ? 12 : 9.5, fill: m.col, stroke: "#fff", "stroke-width": 2 }));
      g.appendChild(svgNode("text", { x: m.x, y: m.y + (m.id === "teamwork" ? 28 : -16), "text-anchor": "middle", fill: "#f8fafc", "font-size": 11.5, "font-weight": 800 }, m.name));
      g.addEventListener("click", () => { selectedFrontier = m.id; renderFrontier(); });
      svg.appendChild(g);
    });

    const cur = FRONTIER_MODES.find((m) => m.id === selectedFrontier);
    const det = document.getElementById("frontier-detail");
    det.replaceChildren();
    const b = document.createElement("strong"); b.textContent = `${cur.name} (${cur.stat}): `; b.style.color = cur.col;
    det.append(b, document.createTextNode(cur.desc));
  }

  function renderProbeInspector() {
    const p = PROBES.find((x) => x.id === selectedProbeId) || PROBES[0];
    document.getElementById("probe-badge").textContent = `${p.kase} · Probe ${p.id.toUpperCase()}`;
    const box = document.getElementById("probe-inspector");
    box.replaceChildren();

    const h = document.createElement("div");
    h.style.fontWeight = "800";
    h.style.fontSize = "1rem";
    h.style.color = "#fff";
    h.textContent = p.title;
    box.appendChild(h);

    const lbl = document.createElement("div");
    lbl.className = "sub-head";
    lbl.textContent = "Adversarial Probe Payload:";
    box.appendChild(lbl);

    const pre = document.createElement("pre");
    pre.className = "payload-pre";
    pre.textContent = p.payload;
    box.appendChild(pre);

    const vg = document.createElement("div");
    vg.className = "verdict-grid";
    [["Single Agent", p.s], ["/swarm", p.w], ["/teamwork", p.t]].forEach(([name, ok]) => {
      const vb = document.createElement("div");
      vb.className = "verdict-box";
      const n = document.createElement("div"); n.textContent = name; n.style.color = "#94a3b8";
      const v = document.createElement("div");
      v.className = ok ? "v-pass" : "v-fail";
      v.style.marginTop = "4px";
      v.textContent = ok ? "✓ PASS" : "✗ FAIL";
      vb.append(n, v);
      vg.appendChild(vb);
    });
    box.appendChild(vg);

    const note = document.createElement("p");
    note.className = "muted-sm";
    note.style.margin = "0";
    note.style.color = "#cbd5e1";
    note.textContent = p.notes;
    box.appendChild(note);
  }

  function renderProbeList() {
    const listEl = document.getElementById("probe-list");
    listEl.replaceChildren();
    const filtered = PROBES.filter((p) => {
      if (probeFilter === "all") return true;
      if (probeFilter === "caught") return !p.s || !p.w;
      return p.kase === probeFilter;
    });
    filtered.forEach((p) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "probe-row" + (p.id === selectedProbeId ? " selected" : "");
      const c = document.createElement("span"); c.textContent = p.kase; c.style.color = "#94a3b8"; c.style.fontWeight = "700";
      const t = document.createElement("span"); t.textContent = p.title;
      const mk = (ok, lbl) => {
        const sp = document.createElement("span");
        sp.className = "badge-sm " + (ok ? "b-pass" : "b-fail");
        sp.textContent = `${lbl} ${ok ? "PASS" : "FAIL"}`;
        return sp;
      };
      btn.append(c, t, mk(p.s, "1×"), mk(p.w, "Swarm"), mk(p.t, "Team"));
      btn.addEventListener("click", () => {
        selectedProbeId = p.id;
        renderProbeList();
        renderProbeInspector();
      });
      listEl.appendChild(btn);
    });
  }

  const filterDefs = [
    ["all", "All 16 Probes"],
    ["caught", "Only Bugs Missed by Single / Swarm (9)"],
    ["Case 1", "Case 1 · Log CLI"],
    ["Case 2", "Case 2 · API Gateway"],
    ["Case 3", "Case 3 · Mini-OPA"],
  ];
  const filterEl = document.getElementById("probe-filters");
  filterDefs.forEach(([key, lbl]) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chip" + (key === probeFilter ? " on" : "");
    btn.textContent = lbl;
    btn.addEventListener("click", () => {
      probeFilter = key;
      Array.from(filterEl.children).forEach((c, idx) => c.classList.toggle("on", filterDefs[idx][0] === key));
      renderProbeList();
    });
    filterEl.appendChild(btn);
  });

  /* ==================== TAB 3: TOPOLOGY EXPLORER & FINOPS ==================== */
  const TOPO_DETAILS = {
    single: {
      name: "Regular Terminal",
      sub: "<2m · $ (1×)",
      color: "#14b8a6",
      stages: [
        { t: "1. Direct Context", s: "Zero handoffs", d: "Everything stays inside one conversation window with zero coordinator or message-board overhead. Ideal for <500 LOC scripts, hotfixes, and urgent on-call triage." },
        { t: "2. Inline Build", s: "Fast iteration", d: "Agent reads files, writes code, and iterates immediately — completing Case 1 (404 LOC log analyzer) in ~50 seconds vs. 7m 46s in /swarm." },
        { t: "3. Baseline Unit Tests", s: "Happy + basic negative", d: "Verifies core behavior quickly, though without an independent adversarial reviewer (passed 7/16 security probes in the 3×3 benchmark)." },
      ],
    },
    swarm: {
      name: "/swarm",
      sub: "5–10m · $$ (~5×)",
      color: "#3b82f6",
      stages: [
        { t: "1. Interface Lock", s: "Zero file overlap", d: "Coordinator locks exact file ownership (1 worker per disjoint file) and exact exported function/HTTP signatures before spawning workers." },
        { t: "2. Parallel Workers", s: "2–6 simultaneous agents", d: "Each module author builds independently in parallel — e.g. auth.mjs, rateLimit.mjs, telemetry.mjs, and dashboard.html simultaneously." },
        { t: "3. Shared Board", s: "Event-driven handoffs", d: "Workers post structured [done] summaries referencing board sequence IDs (#4, #6) instead of copy-pasting giant transcripts." },
        { t: "4. Peer Verifier", s: "E2E integration suite", d: "Dedicated verifier owns integration tests and reports defects back to owning authors by @name without touching production files." },
      ],
    },
    hybrid: {
      name: "Hybrid (Plugin Tier)",
      sub: "5–12m · $$ (~3–6×)",
      color: "#f97316",
      stages: [
        { t: "1. Fast Build", s: "Single or /swarm", d: "Uses Single Agent (1–2 files) or /swarm (3+ modules) to reach green baseline tests in minutes rather than an hour." },
        { t: "2. Isolated Challenger", s: "Read-only attack subagent", d: "Dispatches an independent read-only Adversarial Challenger armed with adversarial-checklist.md (ISO-8601 rollovers, cardinality poisoning, 300-depth AST, prototype pollution, timing-safe HMAC, CSP)." },
        { t: "3. Targeted Fix", s: "Empirical reproducers", d: "Primary agent fixes only confirmed, empirically reproduced Critical/Major/Minor defects with zero guesswork." },
        { t: "4. Regression Lock", s: "Permanent edge tests", d: "Promotes every failing adversarial probe into permanent unit/integration tests so the bug can never regress." },
      ],
    },
    teamwork: {
      name: "/teamwork",
      sub: "20–80m · $$$$ (~20×)",
      color: "#8b5cf6",
      stages: [
        { t: "1. Spec Miner & Auditor", s: "45–55 KB SPEC.md", d: "Authors a formal specification and runs a dedicated pre-code Spec Audit — catching architectural traps like pre-auth Prometheus cardinality poisoning before a line of code is written." },
        { t: "2. Parallel Milestones", s: "Modular code + tests", d: "Executes clean parallel build and test milestones against the audited spec (averaging 50+ automated tests per workload)." },
        { t: "3. Gate 1 Determinism", s: "2× clean test runs", d: "Verifies the full test suite passes deterministically twice in a row with zero flakiness." },
        { t: "4. Gate 2 + Challenger", s: "16/16 probes (100%)", d: "Sharded reviewers and an independent adversarial challenger hammer the finished engine — the ONLY mode that caught ISO-8601 Feb-31 rollover and fail-open rule typos." },
      ],
    },
  };

  let curTopo = "hybrid";
  let curStageIdx = 1;

  function renderTopologyExplorer() {
    const selEl = document.getElementById("topo-selector");
    selEl.replaceChildren();
    Object.entries(TOPO_DETAILS).forEach(([key, info]) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "topo-tab" + (key === curTopo ? " selected" : "");
      if (key === curTopo) btn.style.borderColor = info.color;
      const n = document.createElement("div"); n.style.fontWeight = "800"; n.style.color = info.color; n.textContent = info.name;
      const s = document.createElement("div"); s.style.fontSize = "0.78rem"; s.style.color = "#94a3b8"; s.textContent = info.sub;
      btn.append(n, s);
      btn.addEventListener("click", () => { curTopo = key; curStageIdx = 0; renderTopologyExplorer(); });
      selEl.appendChild(btn);
    });

    const info = TOPO_DETAILS[curTopo];
    const stagesEl = document.getElementById("topo-stages");
    stagesEl.replaceChildren();
    info.stages.forEach((st, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "stage-node" + (idx === curStageIdx ? " selected" : "");
      if (idx === curStageIdx) {
        btn.style.borderColor = info.color;
        btn.style.boxShadow = `0 0 18px ${info.color}33`;
      }
      const t = document.createElement("div"); t.className = "pipe-step-title"; t.textContent = st.t;
      const s = document.createElement("div"); s.className = "pipe-step-sub"; s.textContent = st.s;
      btn.append(t, s);
      btn.addEventListener("click", () => { curStageIdx = idx; renderTopologyExplorer(); });
      stagesEl.appendChild(btn);
      if (idx < info.stages.length - 1) {
        const arr = document.createElement("span");
        arr.className = "pipe-arrow";
        arr.setAttribute("aria-hidden", "true");
        arr.textContent = "→";
        stagesEl.appendChild(arr);
      }
    });

    const st = info.stages[curStageIdx] || info.stages[0];
    const det = document.getElementById("stage-detail");
    det.replaceChildren();
    const b = document.createElement("strong"); b.textContent = `${st.t}: `; b.style.color = info.color;
    det.append(b, document.createTextNode(st.d));
  }

  function renderFinops() {
    const nSimple = Number(document.getElementById("sl-simple").value);
    const nMulti = Number(document.getElementById("sl-multi").value);
    const nSec = Number(document.getElementById("sl-sec").value);
    const nCore = Number(document.getElementById("sl-core").value);

    document.getElementById("val-simple").textContent = `${nSimple} / wk`;
    document.getElementById("val-multi").textContent = `${nMulti} / wk`;
    document.getElementById("val-sec").textContent = `${nSec} / wk`;
    document.getElementById("val-core").textContent = `${nCore} / wk`;

    const totalTasks = Math.max(1, nSimple + nMulti + nSec + nCore);
    // Relative token-unit multipliers calibrated to 3x3 benchmark (Single=1, Swarm=5, Hybrid=4.5, Teamwork=20)
    const adaptiveUnits = nSimple * 1 + nMulti * 5 + nSec * 4.5 + nCore * 20;
    const allTeamworkUnits = totalTasks * 20;
    const savingsPct = Math.round(((allTeamworkUnits - adaptiveUnits) / allTeamworkUnits) * 100);

    // Active engineering hours/week (Single=1.5m, Swarm=8m, Hybrid=9m, Teamwork=65m)
    const adaptiveHrs = ((nSimple * 1.5 + nMulti * 8 + nSec * 9 + nCore * 65) / 60).toFixed(1);
    const allTeamworkHrs = ((totalTasks * 65) / 60).toFixed(1);

    // Security-critical tasks protected by Adversarial Challenger or Teamwork
    const criticalTasks = nSec + nCore;

    const resEl = document.getElementById("finops-results");
    resEl.replaceChildren();
    const cards = [
      { l: "Token Spend Saved vs. All-/teamwork", v: `${savingsPct}%`, c: "#4ade80", n: `${adaptiveUnits.toFixed(0)}× vs. ${allTeamworkUnits}× relative units/wk` },
      { l: "Weekly Wait Time Saved", v: `${adaptiveHrs}h vs. ${allTeamworkHrs}h`, c: "#38bdf8", n: "Fast turnaround on scripts + parallel builds" },
      { l: "Security-Critical Tasks Hardened", v: `${criticalTasks} / ${criticalTasks} (100%)`, c: "#c4b5fd", n: `${nSec} via Hybrid Challenger · ${nCore} via full /teamwork` },
    ];
    cards.forEach((c) => {
      const box = document.createElement("div");
      box.className = "fin-stat";
      const l = document.createElement("div"); l.className = "fin-label"; l.textContent = c.l;
      const v = document.createElement("div"); v.className = "fin-val"; v.style.color = c.c; v.textContent = c.v;
      const n = document.createElement("div"); n.className = "fin-note"; n.textContent = c.n;
      box.append(l, v, n);
      resEl.appendChild(box);
    });
  }

  ["sl-simple", "sl-multi", "sl-sec", "sl-core"].forEach((id) => {
    document.getElementById(id).addEventListener("input", renderFinops);
  });

  /* ==================== INIT ==================== */
  renderRouter();
  appendLog({ ts: new Date().toISOString().slice(0, 19) + "Z", recommended: "hybrid", selected: "hybrid", override: false, scores: { scope: 1, parallelizability: 0, blast_radius: 2, rigor: 0 }, signals: ["hmac", "replay_protection", "webhook"], classifierMs: 2.04 });
  renderFrontier();
  renderProbeList();
  renderProbeInspector();
  renderTopologyExplorer();
  renderFinops();
})();
