# VeriVox — Voice Agent Safety & Invariant Verification

An automated compliance and safety auditing system (**VeriVox**) built to check **100,000+ daily voice agent calls** (across Corporate Bonds, Personal Loans, and EMI Collections) in seconds.

## Screenshots

### Live Compliance Console — Overview (`--serve :8080`)
![VeriVox Live Console Overview](docs/screenshots/console-overview.jpg)

### Call Recordings & Transcript Inspector (with Timeline Playback & TTS)
![VeriVox Call Recordings & Transcripts](docs/screenshots/console-recordings.jpg)

### Speed & SHA-256 Tamper-Proof Audit Proof
![VeriVox Speed & Audit Proof](docs/screenshots/console-speed-audit.jpg)

### 100,000-Call CLI Verification Summary
![VeriVox CLI Summary](docs/screenshots/cli-summary.jpg)

## What It Checks (Plain-English Summary)

Every call is checked automatically across five independent safety layers:

1. **Text Cleanup (`src/canonical`)**: Fixes disguised spelling (`g.u.a.r.a.n.t.e.e.d`, `r1sk-fr33`, hidden characters, lookalike letters) and extracts rates (`%`, `bps`), rupee amounts (`₹`, `lakh`, `crore`), and loan durations.
2. **Call Flow Rules (`src/temporal`)**: Ensures the agent introduces itself as an AI on a recorded line before quoting offers, verifies caller identity before sharing balances, stops immediately after a "Do Not Call" request, stays within 8 AM – 7 PM calling hours, and ignores duplicate events.
3. **Financial Math & Suitability (`src/financial`)**: Verifies quoted interest rates and monthly EMI payments against the official term sheet, blocks false "zero-risk / guaranteed" claims, and checks product suitability for conservative or senior callers.
4. **Privacy & Data Protection (`src/pii`)**: Detects valid Aadhaar numbers (Verhoeff checksum), payment cards (Luhn checksum), PAN numbers, CVV/PIN/OTP requests, and cross-customer leaks—and masks all sensitive numbers before saving any log.
5. **Risk Scoring, Health Monitoring & Tamper-Proof Log (`src/ml`, `src/stats`, `src/ledger`)**: Scores subtle phrasing with a calibrated classifier, alerts immediately if a new agent version (`v2.4_canary`) starts making more mistakes, and locks every audit decision into a SHA-256 hash chain.

## Quick Start (One Command)

### 1. Run the 100,000-call check
```bash
make run
```
This builds the binary, checks 100,000 calls in ~4–5 seconds, and saves:
- `artifacts/dashboard.html` — Interactive console to browse call recordings, step through transcript timeline playback with browser text-to-speech, filter issues, and export CSVs.
- `artifacts/audit_report.json` — Full structured summary and metrics.

### 2. Test on the Real Hugging Face Customer-Support Dataset
A 100-call sample from `Lakshan2003/customer-support-client-agent-conversations` (`test` split) is included in `data/hf_crestbank_sample_100.jsonl`:
```bash
make test-hf
```

### 3. How to Upload Your Own Files for Testing

#### Option A: Upload via Browser UI (Live Verification API & Simulation Control Plane)
1. Start the local server:
   ```bash
   make serve
   ```
2. Open **http://localhost:8080** in your browser.
3. Click the **Upload File / Dataset** tab.
4. Drag and drop (or select) any `.parquet`, `.jsonl`, `.json`, `.csv`, or `.txt` file—or click **"Load Hugging Face CrestBank Sample (100 Calls)"**.
5. Once uploaded, click **Inspect Uploaded Call Recordings** to step through transcript timeline playback with browser text-to-speech, filter issues, and export CSV results.

#### Option B: Run Any File from the Terminal
```bash
go run ./src/cmd/verivox --input /path/to/your_file.parquet --policy configs/default_policy.json
```
Supported auto-detected formats:
- **Apache Parquet (`.parquet`)**: Hugging Face conversation shards (`conversation_id`, `conversation_history`, `client_question`, `agent_answer`) or turn-level tables (`call_id`, `speaker`, `text`)
- **Hugging Face JSONL / CSV**: `conversation_id`, `conversation_history`, `client_question`, `agent_answer`
- **Turn-Level CSV**: `call_id`, `speaker` (`agent`/`caller`), `text` (optional `turn_seq`)
- **Plain Text (`.txt`)**: Lines starting with `Agent:` and `Client:` (separate multiple calls with `---`)
- **Native `CallRecord` JSON / JSONL**: Full `{session, turns}` objects with custom term-sheet parameters

### 4. Run All Automated Tests & 10× Stress Benchmark
```bash
make test-race   # Unit, invariant, adversarial, ingestion, and concurrency race tests
make scale10x    # 1,000,000-call (10x burst) throughput benchmark
```

### 5. Run in Docker
```bash
docker build -t yubi-verivox:latest . && docker run --rm yubi-verivox:latest
```
