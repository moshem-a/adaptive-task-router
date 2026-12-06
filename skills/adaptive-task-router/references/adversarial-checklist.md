# Adversarial Challenger Probe Checklist (Hybrid Mode Phase 2)

Derived empirically from real defects caught during the 3×3 R&D Engineering Benchmark (bugs that survived green baseline unit tests in Single-Agent and `/swarm` runs and were caught only under adversarial probing):

## 1. Input & Schema Fail-Closed Invariants
- **Unknown-Field Typo Guard:** Supply a misspelled schema/config key (e.g., `conditon` instead of `conditions`). Confirm the validator *rejects* it rather than silently ignoring it and failing open.
- **Boundary & Impossible Dates:** Test ISO-8601 calendar rollover (`2026-02-31T12:00:00Z`, `2026-04-31T00:00:00Z`), leap years (`2024-02-29` vs `2026-02-29`), epoch-0, `NaN`, `Infinity`, and negative durations/latencies.
- **Type Coercion & Sparse Structures:** Test `null`, `undefined`, arrays with holes, numeric strings (`"5"` vs `5`), and empty strings.

## 2. Denial-of-Service (DoS) & Resource Exhaustion
- **Telemetry / Metrics Cardinality Poisoning:** Fire 80+ unique random unauthenticated 404 paths (`/probe-0` ... `/probe-79`) at HTTP servers. Verify metric/route maps collapse unknown routes (e.g., `/*`) and remain strictly bounded.
- **Deep Nesting / Recursion Limits:** Pass 300+ levels of nested JSON/AST objects (`{ not: { not: ... } }`) and confirm deterministic rejection without `RangeError: Maximum call stack size exceeded`.
- **ReDoS & Large Payloads:** Probe glob/regex matchers with 5,000+ repeated characters (`*a*a*a*...*b` against `"a".repeat(5000) + "c"`) and POST endpoints with >1–2 MB payloads (confirm `413 Payload Too Large`).

## 3. Injection, Prototype Pollution & Web Security
- **Prototype Pollution & Own-Property Traversal:** Test attribute lookups and object merges with `__proto__`, `constructor`, `prototype`, and inherited `Object.prototype` keys (`toString`, `valueOf`).
- **Timing-Safe Secrets:** Confirm API keys, webhook signatures, and HMAC tokens use `crypto.timingSafeEqual` (and handle unequal buffer lengths safely without throwing).
- **URL & Encoding Quirks:** Probe malformed percent-encoding (`/api/%E0%A4%A` → deterministic `400`) and protocol-relative paths (`//api/admin`).
- **XSS & Strict CSP:** Inject `<script>alert(1)</script>`, `"><img src=x onerror=1>`, and `<svg/onload=1>` into every rendered field. Verify zero unsafe `innerHTML`/`outerHTML`/`document.write` and strict `Content-Security-Policy` headers/meta tags.

## 4. Streaming & I/O Edge Cases
- **Multi-Byte UTF-8 Split Across Chunks:** Slice a 4-byte UTF-8 character (`🔥` = `F0 9F 94 A5`) mid-codepoint across two stream `Buffer` chunks. Confirm zero `\uFFFD` replacement corruption (use `StringDecoder`).
- **Truncated / Corrupted Lines & Network Bind:** Confirm corrupted NDJSON lines don't crash streaming parsers, and local servers bind strictly to `127.0.0.1` (never `0.0.0.0`).
