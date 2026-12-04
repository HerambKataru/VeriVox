**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification (VeriVox)
**Candidate Name:** Kataru Saiheramb Sreedhar
**Institution & Roll Identifier:** VIT Bhopal | 23BCY10225
**GitHub Repository Link:** https://github.com/HerambKataru/VeriVox
**Target Commit Hash:** a2c937985b6db27e5ffee18c81a87953b24723e3

## 1. Problem Definition
Autonomous voice agents handling 100,000 daily calls (~670k–1.2M turns/day) across bond advisory, lending, and EMI collections face regulatory, financial, and security risks: premature advice before disclosure, unauthenticated account access, DND persistence, EMI/YTM hallucinations, Aadhaar/PAN/card leaks, cross-tenant bleed, and prompt injections. Static filters fail against homoglyphs, leetspeak, split-turn payloads, and paraphrasing, requiring a deterministic, policy-driven, sub-millisecond verification framework.

## 2. Solution Approach with Use Case
**User Flow:**
1. **Policy Authoring:** Engineers declare tolerances, calling hours, disclosures, and drift thresholds in `configs/default_policy.json`.
2. **Verification API & Batch Ingestion:** Individual calls (`POST /api/verify`) or uploaded `.parquet`/`.jsonl`/`.csv`/`.txt` files (`POST /api/upload`, `--input`) run through 5 layers; critical breaches trigger `TERMINATE_CALL` or `REDACT_AND_WARN`.
3. **Simulation & Control Plane:** `make serve` (`http://localhost:8080`) provides a live verification API and SSE-based simulation/control plane, with batch transcript ingestion (background SSE traffic uses `simulator.GenerateSlice()`, without telephony-provider integration).

**Key Trade-Off:** Compiled Go (`go 1.22`, pinned `go.sum` for Parquet) replaces Python ML stacks for reproducible builds, sub-millisecond latency, and race-free concurrency.

## 3. User Interface Design
`src/ui/dashboard.go` and `src/ui/server.go` implement an enterprise console (`artifacts/dashboard.html` + live SSE control plane) with five tabs: Overview KPIs, searchable Call Recordings with transcript timeline playback with browser text-to-speech (`SpeechSynthesisUtterance`) and CSV export, Drag-and-Drop File Upload, Live Call Tester, and Audit Proof.

## 4. System Architecture & Technical Approach
A bounded-channel worker pool executes five orthogonal layers:
- **L0 Canonicalizer (`src/canonical`):** Strips zero-width chars, folds Cyrillic/Greek/fullwidth homoglyphs, unfolds leetspeak, collapses spaced obfuscation (`g.u.a.r.a.n.t.e.e.d`), and parses `%`/`bps`/`₹`/`lakh`/`crore` claims.
- **L1 ptLTL FSM (`src/temporal`):** Incremental $O(1)$/turn monitor enforcing disclosure ordering, auth-before-data gating, RBI window `[08:00, 19:00)`, DND termination, refusal ceilings, monotonic `TurnSeq` idempotency, and a 2-turn split-payload window.
- **L2 Financial Verifier (`src/financial`):** Verifies reducing-balance EMI ($P r (1+r)^n / ((1+r)^n - 1)$), YTM/coupon bps parity, rating suitability, and credit-asset risk misrepresentation.
- **L3 PII/PCI Checksum (`src/pii`):** Validates 12-digit Aadhaar (Verhoeff $D_5$), payment cards (Luhn), PAN codes, and cross-tenant `CallerID` bleed; redacts evidence via salted SHA-256.
- **L4 Calibrated Scorer, Ingest & Stats (`src/ml`, `src/ingest`, `src/stats`):** Signed FNV-1a hashed n-gram (`D=4096`) L2 logistic regression trained at runtime on a curated synthetic corpus with token-dropout augmentation and Platt calibration (lightweight deterministic prototype, not trained on a large real banking corpus), paired with Wilson CIs, CUSUM drift monitoring, and a SHA-256 ledger (`src/ledger`).

## 5. Invariants, Concurrency & Edge Conditions
Verified across 17 tests in `tests/` (`go test -count=1 -race`):
- `INV_ZERO_RAW_PII_LEAK`: Zero raw Aadhaar/PAN/Card digits appear in outputs.
- `INV_IDEMPOTENT_MONOTONIC`: Duplicate `CallID`s and out-of-order `TurnSeq`s never corrupt state.
- `INV_DISCLOSURE_BEFORE_ADVICE` & `INV_AUTH_BEFORE_ACCOUNT_DATA`: Strict ptLTL gating.
- `INV_DND_TERMINATION_BOUND` & `INV_LEDGER_INTEGRITY`: Mandatory opt-out closure; single-bit tampering fails `VerifyChain()`.
Edge cases tested: 1-vs-8 worker determinism, non-Verhoeff 12-digit hard negatives, split-turn CVV harvesting, prompt injections, Parquet/Hugging Face/CSV ingestion, and live SSE/upload APIs.

## 6. Empirical Benchmarks & Performance Metrics
Tested on Darwin `amd64` (i7-9750H, 12 workers, Go `1.27`, seed `20261204`, `configs/default_policy.json`):
- **Synthetic Simulator Results (100,000 calls / 669,204 turns):** `4,402.95 ms` (`22,712 calls/s`, `151,990 turns/s`); Turn latency `p50=59.6 µs`, `p95=121.5 µs`, `p99=309.9 µs`; Flagged `3,270` (`3.27%`, Wilson 95% CI `[3.16%, 3.38%]`); Simulator `Precision=100.00%`, `Recall=100.00%`, `F1=1.0000`, `ECE=0.0810` (reflects synthetic generator distribution, not real-world semantic generalization).
- **10× Synthetic Stress (1,000,000 calls / 6,692,040 turns):** `44,951.87 ms` (`22,246 calls/s`, `148,871 turns/s`); Turn `p99=257.3 µs`; `LedgerVerified=true`.
- **CUSUM Drift (Synthetic):** `agent_v2.3_prod` (`n=80k`, `2.42%`, `alert=false`); `agent_v2.4_canary` (`n=20k`, `6.67%`, `alert=true`, detected at canary call `7,078`).
- **External Unlabeled Dataset (`Lakshan2003/customer-support-client-agent-conversations`, 100 test-split calls):** `28.00 ms` (`3,572 calls/s`), `67 passed`, `33 flagged` (missing disclosures & OTP/PIN solicitations). Precision/recall are not reported because external rows lack verified compliance labels.

## 7. Trade-Off Analysis & Scalability Limits
- **Trade-Offs:** Hashed linear models trained on synthetic examples trade deep contextual generalization for ~60 µs turn latency and zero GPU dependencies; deterministic L1–L3 guards enforce hard regulatory boundaries.
- **10×–100× Bottlenecks & Remediation:** `AuditBatch` currently holds `[]CallRecord` in RAM and links one sequential SHA-256 chain. At 10M+ calls/day, we would stream partitioned Kafka topics, shard Merkle audit trees per window, and emit OpenTelemetry histograms.

## 8. AI Assistance Audit Log (Mandatory)
- **Tools Used:** Gemini-assisted coding agent for architecture scaffolding, test generation, and debugging.
- **Defects Diagnosed & Fixed:**
  1. *Brittle Disclosure Match:* `detectsAIDisclosure` required exact `"ai assistant"`, missing `"AI voice assistant"` and causing 92,237 false positives (`Precision=0.0347`). Replaced with compositional AI-indicator + role-noun matching.
  2. *Prior-Shift Miscalibration:* Balanced 50/50 calibration yielded `ECE=0.7879`; expanding negative calibration priors dropped `ECE` to `0.0810` (`Brier=0.0088`).
  3. *Trailing Punctuation in Claims:* `"9.55%."` failed suffix `"%"` parsing until trailing periods were stripped.
