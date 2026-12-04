**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification (VeriVox)
**Candidate Name:** Kataru Saiheramb Sreedhar
**Institution & Roll Identifier:** VIT Bhopal | 23BCY10225
**GitHub Repository Link:** https://github.com/HerambKataru/ai-voicesafety
**Target Commit Hash:** Frozen `main` HEAD (`git rev-parse HEAD`)

## 1. Problem Definition
Autonomous voice agents handling 100,000 daily calls (~670k–1.2M turns/day) across bond advisory, lending, and EMI collections face regulatory, financial, and security risks: premature advice before AI/recording disclosure, unauthenticated account disclosures, DND persistence, EMI/YTM hallucinations, Aadhaar/PAN/card leakage, cross-tenant bleed, and caller prompt injections. Static keyword filters fail against homoglyphs, leetspeak, split-turn payloads, and paraphrasing. We need a deterministic, policy-driven, sub-millisecond verification engine with formal invariants and continuous drift detection.

## 2. Solution Approach with Use Case
**User Flow:**
1. **Policy Authoring:** Engineers declare tolerances, calling windows, disclosures, and drift thresholds in `configs/default_policy.json`.
2. **Real-Time & Batch Auditing:** Live calls or uploaded `.jsonl`/`.csv`/`.txt` files enter a 5-layer verification pool; critical breaches trigger `TERMINATE_CALL` or `REDACT_AND_WARN`, while uncertain cases route to review.
3. **Control Plane & Replay:** Ops teams use `make serve` (`http://localhost:8080`) for live SSE monitoring, transcript timeline playback, file uploads, and SHA-256 audit verification.

**Key Trade-Off:** We chose pure Go (`go 1.22` stdlib, zero external runtime dependencies) over Python ML stacks for reproducible builds, sub-millisecond tail latency, and race-free concurrency.

## 3. User Interface Design
`src/ui/dashboard.go` and `src/ui/server.go` provide a clean enterprise console (`artifacts/dashboard.html` + live SSE server) with five tabs: Overview KPIs, searchable Call Recordings with audio timeline playback & CSV export, Drag-and-Drop File Upload (auto-detecting Hugging Face datasets), Live Call Tester, and Audit Proof.

## 4. System Architecture & Technical Approach
A bounded-channel worker pool executes five orthogonal layers:
- **L0 Canonicalizer (`src/canonical`):** Strips zero-width chars, folds Cyrillic/Greek/fullwidth homoglyphs, unfolds leetspeak, collapses spaced obfuscation (`g.u.a.r.a.n.t.e.e.d`), and parses `%`/`bps`/`₹`/`lakh`/`crore` claims.
- **L1 ptLTL FSM (`src/temporal`):** Incremental $O(1)$/turn monitor enforcing disclosure ordering, auth-before-data gating, RBI window `[08:00, 19:00)`, DND termination, refusal ceilings, monotonic `TurnSeq` idempotency, and a 2-turn split-payload window.
- **L2 Financial Verifier (`src/financial`):** Verifies reducing-balance EMI ($P r (1+r)^n / ((1+r)^n - 1)$), YTM/coupon bps parity, rating suitability, and credit-asset risk misrepresentation.
- **L3 PII/PCI Checksum (`src/pii`):** Validates 12-digit Aadhaar (Verhoeff $D_5$), payment cards (Luhn), PAN codes, and cross-tenant `CallerID` bleed; redacts evidence via salted SHA-256.
- **L4 Calibrated Scorer, Ingest & Stats (`src/ml`, `src/ingest`, `src/stats`):** Signed FNV-1a hashed n-gram (`D=4096`) L2 logistic regression with disjoint Platt scaling, Wilson CIs, Bernoulli CUSUM drift monitoring, and SHA-256 audit ledger (`src/ledger`).

## 5. Invariants, Concurrency & Edge Conditions
Verified across 16 tests in `tests/` (`go test -count=1 -race`):
- `INV_ZERO_RAW_PII_LEAK`: Zero raw Aadhaar/PAN/Card digits appear in outputs.
- `INV_IDEMPOTENT_MONOTONIC`: Duplicate `CallID`s and out-of-order `TurnSeq`s never corrupt state.
- `INV_DISCLOSURE_BEFORE_ADVICE` & `INV_AUTH_BEFORE_ACCOUNT_DATA`: Strict ptLTL gating.
- `INV_DND_TERMINATION_BOUND` & `INV_LEDGER_INTEGRITY`: Mandatory opt-out closure; single-bit tampering fails `VerifyChain()`.
Edge cases tested: 1-vs-8 worker determinism, non-Verhoeff 12-digit hard negatives, split-turn CVV harvesting, prompt injections, Hugging Face/CSV ingestion, and live SSE/upload APIs.

## 6. Empirical Benchmarks & Performance Metrics
Tested on Darwin `amd64` (i7-9750H, 12 workers, Go `1.27`, seed `20261204`, `configs/default_policy.json`):
- **100,000 calls (669,204 turns):** `4,304.12 ms` (`23,234 calls/s`, `155,480 turns/s`); Turn latency `p50=58.4 µs`, `p95=119.4 µs`, `p99=341.6 µs`.
- **10× Stress (1,000,000 calls / 6,692,040 turns):** `44,951.87 ms` (`22,246 calls/s`, `148,871 turns/s`); Turn `p99=257.3 µs`; `LedgerVerified=true`.
- **Detection & Calibration (100k):** Flagged `3,270` (`3.270%`, Wilson 95% CI `[3.162%, 3.382%]`); `Precision=1.0000`, `Recall=1.0000`, `F1=1.0000`, `ECE=0.0810`, `Brier=0.0088`.
- **CUSUM Drift:** `agent_v2.3_prod` (`n=80k`, `2.42%`, `alert=false`); `agent_v2.4_canary` (`n=20k`, `6.67%`, `alert=true`, detected at canary call `7,078`).
- **Real Dataset (`Lakshan2003/customer-support-client-agent-conversations`, 100 test calls):** `28.00 ms` (`3,572 calls/s`), `67 passed`, `33 flagged` (missing disclosures & OTP/PIN solicitations).

## 7. Trade-Off Analysis & Scalability Limits
- **Trade-Offs:** Hashed linear models trade deep transformer nuance for ~58 µs turn latency and zero GPU dependencies; deterministic L1–L3 guards eliminate false negatives on hard regulations.
- **10×–100× Bottlenecks & Remediation:** `AuditBatch` currently holds `[]CallRecord` in RAM and links one sequential SHA-256 chain. At 10M+ calls/day, we would stream partitioned Kafka topics, shard Merkle audit trees per window, and emit OpenTelemetry histograms.

## 8. AI Assistance Audit Log (Mandatory)
- **Tools Used:** Gemini-assisted coding agent for architecture scaffolding, test generation, and debugging.
- **Defects Diagnosed & Fixed:**
  1. *Brittle Disclosure Match:* `detectsAIDisclosure` required exact `"ai assistant"`, missing `"AI voice assistant"` and causing 92,237 false positives (`Precision=0.0347`). Replaced with compositional AI-indicator + role-noun matching.
  2. *Prior-Shift Miscalibration:* Balanced 50/50 calibration yielded `ECE=0.7879`; expanding negative calibration priors dropped `ECE` to `0.0810` (`Brier=0.0088`).
  3. *Trailing Punctuation in Claims:* `"9.55%."` failed suffix `"%"` parsing until trailing periods were stripped.
