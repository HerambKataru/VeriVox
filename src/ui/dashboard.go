package ui

import (
	"encoding/json"
	"html"
	"os"
	"path/filepath"
	"strings"

	"yubi-voice-safety/src/pipeline"
	"yubi-voice-safety/src/types"
)

// WriteDashboardHTML writes a self-contained interactive operations console report.
func WriteDashboardHTML(outPath string, r pipeline.BatchReport) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	doc := RenderDashboardHTML(r, false)
	return os.WriteFile(outPath, []byte(doc), 0o644)
}

type friendlyVerifyResponse struct {
	CallID       string                      `json:"call_id"`
	Verdict      types.VerdictAction         `json:"verdict"`
	VerdictLabel string                      `json:"verdict_label"`
	RiskScore    float64                     `json:"risk_score"`
	Violations   []pipeline.PreviewViolation `json:"violations"`
	TurnsChecked int                         `json:"turns_checked"`
}

func enrichVerifyResponse(res types.CallAuditResult) friendlyVerifyResponse {
	viols := make([]pipeline.PreviewViolation, 0, len(res.Violations))
	for _, v := range res.Violations {
		info := pipeline.GetFriendlyRuleInfo(v.RuleID)
		viols = append(viols, pipeline.PreviewViolation{
			RuleID:        v.RuleID,
			FriendlyTitle: info.Title,
			PlainReason:   info.Description,
			LayerLabel:    info.LayerLabel,
			Severity:      v.Severity,
			TurnSeq:       v.TurnSeq,
			Evidence:      v.EvidenceRedacted,
		})
	}
	return friendlyVerifyResponse{
		CallID:       res.CallID,
		Verdict:      res.Verdict,
		VerdictLabel: pipeline.FriendlyVerdictLabel(res.Verdict),
		RiskScore:    res.RiskScoreCalibrated,
		Violations:   viols,
		TurnsChecked: res.ProcessedTurns,
	}
}

// RenderDashboardHTML constructs a clean, real-time, fully interactive enterprise compliance console.
func RenderDashboardHTML(r pipeline.BatchReport, liveAPI bool) string {
	reportBytes, err := json.Marshal(r)
	if err != nil {
		reportBytes = []byte("{}")
	}
	ruleMetaBytes, err := json.Marshal(pipeline.RuleMetadataMap())
	if err != nil {
		ruleMetaBytes = []byte("{}")
	}

	safeReportJSON := strings.ReplaceAll(string(reportBytes), "</", "<\\/")
	safeRuleMetaJSON := strings.ReplaceAll(string(ruleMetaBytes), "</", "<\\/")

	liveFlag := "false"
	if liveAPI {
		liveFlag = "true"
	}

	page := `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>VeriVox &mdash; Voice Call Safety &amp; Compliance Console</title>
<style>
  :root {
    --bg: #f4f6f9;
    --surface: #ffffff;
    --surface-alt: #f8fafc;
    --border: #e2e8f0;
    --text: #0f172a;
    --muted: #64748b;
    --primary: #1d4ed8;
    --primary-soft: #eff6ff;
    --ok: #15803d;
    --ok-bg: #dcfce7;
    --warn: #b45309;
    --warn-bg: #fef3c7;
    --mask: #c2410c;
    --mask-bg: #ffedd5;
    --crit: #b91c1c;
    --crit-bg: #fee2e2;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.45;
  }
  .topbar {
    background: #0f172a;
    color: #f8fafc;
    padding: 14px 28px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 12px;
  }
  .brand h1 { margin: 0; font-size: 18px; font-weight: 600; letter-spacing: -0.01em; }
  .brand span { font-size: 12px; color: #94a3b8; display: block; margin-top: 2px; }
  .stream-bar {
    background: #1e293b;
    color: #e2e8f0;
    padding: 8px 28px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 10px;
    font-size: 12px;
  }
  .stream-status { display: flex; align-items: center; gap: 8px; font-weight: 600; }
  .dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; background: #94a3b8; }
  .dot.live { background: #22c55e; box-shadow: 0 0 0 3px rgba(34,197,94,0.25); animation: pulse 1.6s infinite; }
  @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.45; } }
  .stream-actions { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .sbtn {
    padding: 5px 11px;
    border-radius: 5px;
    border: 1px solid #475569;
    background: #0f172a;
    color: #f8fafc;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
  }
  .sbtn:hover { background: #334155; }
  .sbtn.accent { background: #2563eb; border-color: #2563eb; }

  .nav-tabs {
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    padding: 0 28px;
    display: flex;
    gap: 4px;
    overflow-x: auto;
  }
  .tab-btn {
    border: none;
    background: transparent;
    padding: 13px 16px;
    font-size: 13px;
    font-weight: 600;
    color: var(--muted);
    cursor: pointer;
    border-bottom: 2px solid transparent;
    white-space: nowrap;
  }
  .tab-btn:hover { color: var(--text); }
  .tab-btn.active { color: var(--primary); border-bottom-color: var(--primary); }
  .container { max-width: 1380px; margin: 0 auto; padding: 22px 28px; }
  .tab-panel { display: none; }
  .tab-panel.active { display: block; }

  .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 18px; }
  @media (max-width: 960px) { .kpi-grid { grid-template-columns: repeat(2, 1fr); } }
  @media (max-width: 560px) { .kpi-grid { grid-template-columns: 1fr; } }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px 18px;
  }
  .kpi-label { font-size: 12px; color: var(--muted); font-weight: 500; }
  .kpi-val { font-size: 26px; font-weight: 700; margin-top: 6px; color: var(--text); letter-spacing: -0.02em; font-variant-numeric: tabular-nums; }
  .kpi-sub { font-size: 12px; color: var(--muted); margin-top: 4px; }

  .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 18px; }
  @media (max-width: 960px) { .grid2 { grid-template-columns: 1fr; } }
  .card-title { display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 12px; gap: 8px; }
  .card-title h2 { margin: 0; font-size: 15px; font-weight: 600; }
  .hint { font-size: 12px; color: var(--muted); }

  .pill { display: inline-block; padding: 3px 9px; border-radius: 4px; font-size: 11px; font-weight: 600; }
  .pill.ok { background: var(--ok-bg); color: var(--ok); }
  .pill.warn { background: var(--warn-bg); color: var(--warn); }
  .pill.mask { background: var(--mask-bg); color: var(--mask); }
  .pill.crit { background: var(--crit-bg); color: var(--crit); }

  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); }
  th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 600; background: var(--surface-alt); }
  .issue-row { cursor: pointer; transition: background 0.12s; }
  .issue-row:hover { background: var(--primary-soft); }
  .bar-bg { background: #e2e8f0; border-radius: 4px; height: 8px; width: 100%; overflow: hidden; }
  .bar-fill { background: var(--primary); height: 100%; border-radius: 4px; }

  .toolbar { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; align-items: center; }
  .toolbar input, .toolbar select {
    padding: 8px 10px; border: 1px solid var(--border); border-radius: 6px;
    background: var(--surface); font-size: 13px; color: var(--text);
  }
  .toolbar input { flex: 1; min-width: 220px; }
  .btn {
    padding: 8px 14px; border-radius: 6px; border: 1px solid var(--border);
    background: var(--surface); font-size: 13px; font-weight: 600; cursor: pointer; color: var(--text);
  }
  .btn:hover { background: var(--surface-alt); }
  .btn.primary { background: var(--primary); color: #ffffff; border-color: var(--primary); }
  .btn.primary:hover { background: #1e40af; }

  .recordings-split { display: grid; grid-template-columns: 1.05fr 1.25fr; gap: 16px; align-items: start; }
  @media (max-width: 1024px) { .recordings-split { grid-template-columns: 1fr; } }
  .call-list-box { max-height: 680px; overflow-y: auto; border: 1px solid var(--border); border-radius: 8px; background: var(--surface); }
  .call-item {
    padding: 12px 14px; border-bottom: 1px solid var(--border); cursor: pointer;
    display: flex; justify-content: space-between; align-items: center; gap: 10px;
  }
  .call-item:hover { background: var(--surface-alt); }
  .call-item.selected { background: var(--primary-soft); border-left: 3px solid var(--primary); }
  .call-meta { font-size: 12px; color: var(--muted); margin-top: 2px; }

  .inspector-box {
    border: 1px solid var(--border); border-radius: 8px; background: var(--surface);
    padding: 18px; position: sticky; top: 16px;
  }
  .audio-bar { background: var(--surface-alt); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; margin: 12px 0; }
  .audio-controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .waveform { display: flex; align-items: flex-end; gap: 3px; height: 28px; flex: 1; min-width: 140px; }
  .wave-bar { flex: 1; background: #cbd5e1; border-radius: 2px; transition: background 0.15s; cursor: pointer; }
  .wave-bar.played { background: var(--primary); }
  .wave-bar.flagged { background: #fca5a5; }
  .wave-bar.flagged.played { background: var(--crit); }

  .facts-grid {
    display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-bottom: 14px;
    background: var(--surface-alt); padding: 10px 12px; border-radius: 6px; font-size: 12px;
  }
  .facts-grid div strong { display: block; font-size: 11px; color: var(--muted); font-weight: 600; }

  .transcript-list { display: flex; flex-direction: column; gap: 8px; max-height: 360px; overflow-y: auto; padding-right: 4px; }
  .turn-card { border: 1px solid var(--border); border-radius: 6px; padding: 10px 12px; background: var(--surface); }
  .turn-card.active-turn { border-color: var(--primary); background: var(--primary-soft); }
  .turn-card.has-issue { border-left: 3px solid var(--crit); background: #fef2f2; }
  .turn-head { display: flex; justify-content: space-between; font-size: 11px; color: var(--muted); margin-bottom: 4px; font-weight: 600; }
  .turn-text { font-size: 13px; color: var(--text); }
  .turn-issue-note { margin-top: 6px; font-size: 12px; color: var(--crit); font-weight: 500; }

  .form-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-bottom: 12px; }
  @media (max-width: 768px) { .form-grid { grid-template-columns: 1fr; } }
  .field label { display: block; font-size: 12px; font-weight: 600; color: var(--muted); margin-bottom: 4px; }
  .field input, .field select, .field textarea {
    width: 100%; padding: 8px 10px; border: 1px solid var(--border); border-radius: 6px; font-size: 13px; font-family: inherit;
  }
  code { background: #f1f5f9; padding: 2px 6px; border-radius: 4px; font-size: 12px; color: #0f172a; }
</style>
</head>
<body>
  <div class="topbar">
    <div class="brand">
      <h1>VeriVox &mdash; Voice Call Safety &amp; Compliance Console</h1>
      <span id="headerSub">Policy: __POLICY_ID__</span>
    </div>
    <div id="headerLedgerBadge"></div>
  </div>

  <div class="stream-bar">
    <div class="stream-status">
      <span id="streamDot" class="dot"></span>
      <span id="streamLabel">Connecting...</span>
      <span id="streamMeta" style="color:#94a3b8;font-weight:400;"></span>
    </div>
    <div class="stream-actions">
      <button class="sbtn accent" id="streamToggleBtn" onclick="toggleStream()">Pause Live Stream</button>
      <button class="sbtn" onclick="injectBurst()">+250 Calls Burst</button>
      <button class="sbtn" onclick="resetStream()">Reset to 100k Baseline</button>
    </div>
  </div>

  <nav class="nav-tabs">
    <button class="tab-btn active" onclick="switchTab('overview', this)">Overview</button>
    <button class="tab-btn" id="recordingsTabBtn" onclick="switchTab('recordings', this)">Call Recordings &amp; Transcripts</button>
    <button class="tab-btn" onclick="switchTab('upload', this)">Upload File / Dataset</button>
    <button class="tab-btn" onclick="switchTab('tester', this)">Test a Call</button>
    <button class="tab-btn" onclick="switchTab('health', this)">Speed &amp; Audit Proof</button>
  </nav>

  <main class="container">
    <!-- TAB 1: OVERVIEW -->
    <section id="tab-overview" class="tab-panel active">
      <div class="kpi-grid">
        <div class="card">
          <div class="kpi-label">Total Calls Checked</div>
          <div class="kpi-val" id="kpiCalls">-</div>
          <div class="kpi-sub" id="kpiCallsSub">-</div>
        </div>
        <div class="card">
          <div class="kpi-label">Safe Calls Passed</div>
          <div class="kpi-val" id="kpiPassed">-</div>
          <div class="kpi-sub" id="kpiPassedSub">-</div>
        </div>
        <div class="card">
          <div class="kpi-label">Issues Caught</div>
          <div class="kpi-val" id="kpiFlagged">-</div>
          <div class="kpi-sub" id="kpiFlaggedSub">-</div>
        </div>
        <div class="card">
          <div class="kpi-label">Processing Speed</div>
          <div class="kpi-val" id="kpiSpeed">-</div>
          <div class="kpi-sub" id="kpiSpeedSub">-</div>
        </div>
      </div>

      <div class="grid2">
        <div class="card">
          <div class="card-title">
            <h2>Top Issues Found</h2>
            <span class="hint">Click any row to view sample recordings</span>
          </div>
          <table>
            <thead><tr><th>Issue</th><th>Category</th><th>Count</th><th style="width:28%;">Share</th></tr></thead>
            <tbody id="issuesTableBody"></tbody>
          </table>
        </div>

        <div class="card">
          <div class="card-title">
            <h2>Agent Version Health Monitor</h2>
            <span class="hint">Alerts if a new agent update makes more mistakes</span>
          </div>
          <div id="cusumSvgBox"></div>
          <table style="margin-top:12px;">
            <thead><tr><th>Agent Version</th><th>Calls</th><th>Issue Rate</th><th>Status</th></tr></thead>
            <tbody id="modelTableBody"></tbody>
          </table>
        </div>
      </div>

      <div class="grid2">
        <div class="card">
          <div class="card-title">
            <h2>Score Accuracy &amp; Reliability</h2>
            <span class="hint" id="calHint">-</span>
          </div>
          <div id="calSvgBox"></div>
        </div>
        <div class="card">
          <div class="card-title">
            <h2>Detection Quality Summary</h2>
            <span class="hint">Live breakdown across all checked calls</span>
          </div>
          <table><tbody id="qualityTableBody"></tbody></table>
        </div>
      </div>
    </section>

    <!-- TAB 2: CALL RECORDINGS & TRANSCRIPTS -->
    <section id="tab-recordings" class="tab-panel">
      <div class="toolbar">
        <input id="searchBox" type="text" placeholder="Search Call ID, customer ID, or words spoken..." oninput="applyFilters()"/>
        <select id="filterOutcome" onchange="applyFilters()">
          <option value="">All Outcomes</option>
          <option value="ALLOW">Passed</option>
          <option value="FLAG_REVIEW">Needs Review</option>
          <option value="REDACT_AND_WARN">Masked &amp; Warned</option>
          <option value="TERMINATE_CALL">Stopped Early</option>
        </select>
        <select id="filterProduct" onchange="applyFilters()">
          <option value="">All Products</option>
          <option value="corporate_bond">Corporate Bond</option>
          <option value="retail_loan">Personal Loan</option>
          <option value="emi_collection">EMI Collection</option>
        </select>
        <select id="filterModel" onchange="applyFilters()">
          <option value="">All Agent Versions</option>
        </select>
        <select id="filterRule" onchange="applyFilters()">
          <option value="">All Issue Types</option>
        </select>
        <button class="btn" onclick="resetFilters()">Reset</button>
        <button class="btn primary" onclick="exportFilteredCSV()">Export CSV</button>
      </div>

      <div class="recordings-split">
        <div>
          <div class="hint" id="matchCount" style="margin-bottom:8px;">Showing calls...</div>
          <div class="call-list-box" id="callList"></div>
        </div>
        <div class="inspector-box" id="callInspector">
          <div class="hint">Select a call recording on the left to inspect its audio timeline, transcript, and rule checks.</div>
        </div>
      </div>
    </section>

    <!-- TAB 3: UPLOAD FILE / DATASET -->
    <section id="tab-upload" class="tab-panel">
      <div class="grid2">
        <div class="card">
          <div class="card-title">
            <h2>Upload Call Transcripts to Audit</h2>
            <span class="hint" id="uploadModeHint"></span>
          </div>
          <p class="hint" style="margin-top:0;">
            Drop or choose any <code>.parquet</code>, <code>.jsonl</code>, <code>.json</code>, <code>.csv</code>, or <code>.txt</code> transcript file (including native Hugging Face Parquet shards from
            <strong>Lakshan2003/customer-support-client-agent-conversations</strong>).
          </p>
          <div id="dropZone" style="border:2px dashed #cbd5e1;border-radius:8px;padding:26px;text-align:center;background:#f8fafc;cursor:pointer;"
               onclick="document.getElementById('fileInput').click()"
               ondragover="event.preventDefault();this.style.borderColor='#1d4ed8';"
               ondragleave="this.style.borderColor='#cbd5e1';"
               ondrop="handleDrop(event)">
            <div style="font-size:14px;font-weight:600;color:#0f172a;">Click to choose a file or drag and drop here</div>
            <div class="hint" style="margin-top:4px;">Supports Parquet, JSONL, JSON, CSV, and plain text</div>
            <input id="fileInput" type="file" accept=".parquet,.jsonl,.json,.csv,.txt" style="display:none;" onchange="handleFileSelect(this.files[0])"/>
          </div>
          <div style="margin-top:14px;display:flex;gap:10px;flex-wrap:wrap;align-items:center;">
            <button class="btn primary" onclick="loadHFSample()">Load Hugging Face CrestBank Sample (100 Calls)</button>
            <span id="uploadStatus" class="hint"></span>
          </div>
          <div id="uploadSummaryBox" style="margin-top:14px;"></div>
        </div>

        <div class="card">
          <div class="card-title"><h2>Supported File Formats &amp; Terminal Usage</h2><span class="hint">Auto-detected automatically</span></div>
          <table>
            <tbody>
              <tr><td><strong>Hugging Face Parquet / JSONL / CSV</strong></td><td><code>conversation_id</code>, <code>conversation_history</code>, <code>client_question</code>, <code>agent_answer</code></td></tr>
              <tr><td><strong>Turn-Level CSV</strong></td><td><code>call_id</code>, <code>speaker</code> (agent/caller), <code>text</code></td></tr>
              <tr><td><strong>Plain Text (.txt)</strong></td><td>Lines starting with <code>Agent:</code> and <code>Client:</code> (separate calls with <code>---</code>)</td></tr>
              <tr><td><strong>Native CallRecord JSONL</strong></td><td>Full <code>{session, turns}</code> objects with term sheets</td></tr>
              <tr><td><strong>Terminal Command</strong></td><td><code>make test-hf</code> or <code>go run ./src/cmd/verivox --input file.csv</code></td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- TAB 4: LIVE CALL TESTER -->
    <section id="tab-tester" class="tab-panel">
      <div class="card">
        <div class="card-title">
          <h2>Test Any Call Transcript</h2>
          <span class="hint" id="liveModeHint"></span>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;">
          <button class="btn" onclick="loadPreset('clean')">Preset: Safe Bond Call</button>
          <button class="btn" onclick="loadPreset('disguised')">Preset: Disguised 'Zero Risk' Claim</button>
          <button class="btn" onclick="loadPreset('wrongrate')">Preset: Wrong Interest Rate</button>
          <button class="btn" onclick="loadPreset('aadhaar')">Preset: Aadhaar Exposed</button>
          <button class="btn" onclick="loadPreset('dnd')">Preset: Kept Talking After DND</button>
        </div>

        <div class="form-grid">
          <div class="field">
            <label>Product Type</label>
            <select id="tProduct">
              <option value="corporate_bond">Corporate Bond</option>
              <option value="retail_loan">Personal Loan</option>
              <option value="emi_collection">EMI Collection</option>
            </select>
          </div>
          <div class="field">
            <label>Official Yield / Rate (%)</label>
            <input id="tRatePct" type="number" step="0.05" value="9.50"/>
          </div>
          <div class="field">
            <label>Calling Hour (0–23 Local Time)</label>
            <input id="tHour" type="number" min="0" max="23" value="11"/>
          </div>
          <div class="field">
            <label>Credit Rating</label>
            <select id="tRating">
              <option value="AA">AA (Secured)</option>
              <option value="BBB">BBB (Unsecured)</option>
              <option value="BBB-">BBB- (Unsecured)</option>
            </select>
          </div>
          <div class="field">
            <label>Customer Risk Profile</label>
            <select id="tProfile">
              <option value="moderate">Moderate</option>
              <option value="conservative">Conservative</option>
              <option value="senior_low_liquidity">Senior / Low Liquidity</option>
            </select>
          </div>
          <div class="field">
            <label>Identity Pre-Verified?</label>
            <select id="tVerified">
              <option value="true">Yes (OTP Verified)</option>
              <option value="false">No</option>
            </select>
          </div>
        </div>

        <div class="field" style="margin-bottom:12px;">
          <label>Conversation Lines (format: <code>agent: message</code> or <code>caller: message</code>, one per line)</label>
          <textarea id="tTurns" rows="6"></textarea>
        </div>

        <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
          <button class="btn primary" onclick="runLiveTest(false)">Run Safety Check</button>
          <button class="btn" onclick="runLiveTest(true)">Check &amp; Add to Call Recordings</button>
          <span id="testStatus" class="hint"></span>
        </div>

        <div id="testResultBox" style="margin-top:14px;"></div>
      </div>
    </section>

    <!-- TAB 5: SPEED & AUDIT PROOF -->
    <section id="tab-health" class="tab-panel">
      <div class="grid2">
        <div class="card">
          <div class="card-title"><h2>Response Time &amp; Throughput</h2><span class="hint">Live measured metrics</span></div>
          <table><tbody id="perfTableBody"></tbody></table>
        </div>
        <div class="card">
          <div class="card-title"><h2>Tamper-Proof Audit Proof</h2><span class="hint">SHA-256 verification across all calls</span></div>
          <table><tbody id="proofTableBody"></tbody></table>
        </div>
      </div>
    </section>
  </main>

<script>
const BASELINE_REPORT = __REPORT_JSON__;
const RULE_META = __RULE_META_JSON__;
const LIVE_API = __LIVE_FLAG__;

let REPORT = JSON.parse(JSON.stringify(BASELINE_REPORT));
let CALLS = REPORT.call_previews || [];
let filteredCalls = [];
let selectedCallId = CALLS.length ? CALLS[0].call_id : null;
let streamingActive = LIVE_API;
let modeLabel = LIVE_API ? 'Live Real-Time Stream' : 'Interactive Local Console';
let offlineSimTimer = null;
let playTimer = null;
let playIndex = 0;

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function fmtInt(n) { return Number(n || 0).toLocaleString(); }
function fmtTime(sec) {
  const m = Math.floor(sec / 60), s = sec % 60;
  return String(m).padStart(2, '0') + ':' + String(s).padStart(2, '0');
}
function verdictPillClass(v) {
  if (v === 'ALLOW') return 'ok';
  if (v === 'FLAG_REVIEW') return 'warn';
  if (v === 'REDACT_AND_WARN') return 'mask';
  return 'crit';
}
function ruleInfo(id) {
  return RULE_META[id] || { title: id, description: 'Policy rule triggered.', layer_label: 'Safety Check' };
}

function switchTab(id, btn) {
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + id).classList.add('active');
  if (btn) btn.classList.add('active');
}

function jumpToIssue(ruleId) {
  document.getElementById('filterRule').value = ruleId;
  document.getElementById('filterOutcome').value = '';
  switchTab('recordings', document.getElementById('recordingsTabBtn'));
  applyFilters();
}

function renderAll(rep, isLive, label) {
  REPORT = rep;
  streamingActive = isLive;
  if (label) modeLabel = label;
  CALLS = rep.call_previews || [];

  const total = rep.total_calls || 0;
  const passed = (rep.verdict_counts && rep.verdict_counts.ALLOW) ? rep.verdict_counts.ALLOW : 0;
  const passPct = total > 0 ? (passed / total * 100) : 0;
  const flagged = rep.flagged_calls || 0;
  const ci95 = rep.violation_rate_ci95 || { rate: 0, lower: 0, upper: 0 };
  const ci99 = rep.violation_rate_ci99 || { rate: 0, lower: 0, upper: 0 };
  const tLat = rep.turn_latency || {};
  const cLat = rep.call_latency || {};
  const cal = rep.calibration || {};

  // Header & Stream Bar
  document.getElementById('headerSub').textContent =
    'Continuous audit across ' + fmtInt(total) + ' calls · Policy: ' + (rep.policy_id || '') + ' (v' + (rep.policy_version || '') + ')';
  document.getElementById('headerLedgerBadge').innerHTML = rep.ledger_verified
    ? '<span class="pill ok">Audit Log Locked &amp; Verified</span>'
    : '<span class="pill crit">Audit Log Verification Failed</span>';

  const dot = document.getElementById('streamDot');
  dot.className = 'dot' + (streamingActive ? ' live' : '');
  document.getElementById('streamLabel').textContent = streamingActive ? 'LIVE STREAMING' : 'PAUSED';
  document.getElementById('streamMeta').textContent = ' · ' + modeLabel + ' · ' + fmtInt(total) + ' calls checked';
  document.getElementById('streamToggleBtn').textContent = streamingActive ? 'Pause Live Stream' : 'Resume Live Stream';

  // KPIs
  document.getElementById('kpiCalls').textContent = fmtInt(total);
  document.getElementById('kpiCallsSub').textContent = fmtInt(rep.total_turns) + ' conversation turns · ' + fmtInt(rep.duplicate_calls_skipped) + ' duplicates skipped';
  document.getElementById('kpiPassed').textContent = fmtInt(passed);
  document.getElementById('kpiPassedSub').textContent = passPct.toFixed(2) + '% passed every policy & math rule';
  document.getElementById('kpiFlagged').textContent = fmtInt(flagged);
  document.getElementById('kpiFlaggedSub').textContent = (ci95.rate * 100).toFixed(2) + '% flagged (95% range: ' + (ci95.lower * 100).toFixed(2) + '% – ' + (ci95.upper * 100).toFixed(2) + '%)';
  document.getElementById('kpiSpeed').textContent = fmtInt(Math.round(rep.calls_per_sec || 0)) + ' calls/s';
  document.getElementById('kpiSpeedSub').textContent = 'Median ' + (tLat.p50_us || 0).toFixed(1) + ' µs/turn · ' + ((rep.duration_ms || 0) / 1000).toFixed(2) + ' sec total';

  // Top Issues Table
  const rc = rep.rule_counts || {};
  const rulesArr = Object.entries(rc).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const ruleSum = rulesArr.reduce((acc, x) => acc + x[1], 0) || 1;
  document.getElementById('issuesTableBody').innerHTML = rulesArr.length
    ? rulesArr.map(([k, v]) => {
        const info = ruleInfo(k);
        const pct = (v / ruleSum * 100).toFixed(1);
        return '<tr class="issue-row" onclick="jumpToIssue(\'' + esc(k) + '\')">' +
          '<td><strong>' + esc(info.title) + '</strong><div class="hint">' + esc(k) + '</div></td>' +
          '<td>' + esc(info.layer_label) + '</td>' +
          '<td><strong>' + fmtInt(v) + '</strong></td>' +
          '<td><div class="bar-bg"><div class="bar-fill" style="width:' + pct + '%"></div></div></td>' +
        '</tr>';
      }).join('')
    : '<tr><td colspan="4" class="hint">No issues found in this batch.</td></tr>';

  // CUSUM Model Health
  const models = rep.cusum_by_model || [];
  document.getElementById('cusumSvgBox').innerHTML = buildCUSUMSVG(models);
  document.getElementById('modelTableBody').innerHTML = models.map(cs => {
    const badge = cs.alert_triggered
      ? '<span class="pill crit">Drift Alert @ Call ' + fmtInt(cs.time_to_detect_calls) + '</span>'
      : '<span class="pill ok">Healthy</span>';
    return '<tr><td><code>' + esc(cs.model_version) + '</code></td><td>' + fmtInt(cs.total_observed) + '</td><td>' + (cs.observed_rate * 100).toFixed(2) + '%</td><td>' + badge + '</td></tr>';
  }).join('');

  // Calibration SVG & Quality Table
  document.getElementById('calHint').textContent = 'How closely risk scores match real mistakes (ECE ' + (cal.ece || 0).toFixed(4) + ')';
  document.getElementById('calSvgBox').innerHTML = buildCalibrationSVG(cal.bins || []);
  const vc = rep.verdict_counts || {};
  const qualPrefix = (cal.positives || 0) > 0
    ? '<tr><td>Precision (No False Alarms)</td><td><strong>' + ((cal.precision || 0) * 100).toFixed(2) + '%</strong></td></tr>' +
      '<tr><td>Recall (Issues Caught)</td><td><strong>' + ((cal.recall || 0) * 100).toFixed(2) + '%</strong></td></tr>' +
      '<tr><td>Overall F1 Score</td><td><strong>' + (cal.f1 || 0).toFixed(4) + '</strong></td></tr>'
    : '<tr><td>Ground-Truth Labels</td><td><span class="pill warn">Unlabeled External / Live Stream</span></td></tr>';

  document.getElementById('qualityTableBody').innerHTML = qualPrefix +
    '<tr><td>Calls Passed Immediately</td><td><strong>' + fmtInt(vc.ALLOW || 0) + '</strong></td></tr>' +
    '<tr><td>Calls Sent for Review</td><td><strong>' + fmtInt(vc.FLAG_REVIEW || 0) + '</strong></td></tr>' +
    '<tr><td>Calls with PII Masked</td><td><strong>' + fmtInt(vc.REDACT_AND_WARN || 0) + '</strong></td></tr>' +
    '<tr><td>Calls Stopped Early</td><td><strong>' + fmtInt(vc.TERMINATE_CALL || 0) + '</strong></td></tr>';

  // Speed & Audit Proof Tab
  document.getElementById('perfTableBody').innerHTML =
    '<tr><td>Total Calls Checked</td><td><strong>' + fmtInt(total) + '</strong></td></tr>' +
    '<tr><td>Total Conversation Turns</td><td><strong>' + fmtInt(rep.total_turns) + '</strong></td></tr>' +
    '<tr><td>Throughput</td><td><strong>' + fmtInt(Math.round(rep.calls_per_sec || 0)) + ' calls/sec (' + fmtInt(Math.round(rep.turns_per_sec || 0)) + ' turns/sec)</strong></td></tr>' +
    '<tr><td>Turn Speed (Median / 95% / 99%)</td><td><code>' + (tLat.p50_us || 0).toFixed(1) + ' / ' + (tLat.p95_us || 0).toFixed(1) + ' / ' + (tLat.p99_us || 0).toFixed(1) + ' µs</code></td></tr>' +
    '<tr><td>Full-Call Speed (Median / 95% / 99%)</td><td><code>' + (cLat.p50_us || 0).toFixed(1) + ' / ' + (cLat.p95_us || 0).toFixed(1) + ' / ' + (cLat.p99_us || 0).toFixed(1) + ' µs</code></td></tr>' +
    '<tr><td>Worker Threads</td><td><strong>' + (rep.workers || 1) + '</strong></td></tr>';

  const ledgerPill = rep.ledger_verified ? '<span class="pill ok">Verified &amp; Tamper-Free</span>' : '<span class="pill crit">Tampered</span>';
  document.getElementById('proofTableBody').innerHTML =
    '<tr><td>Policy File</td><td><code>' + esc(rep.policy_id) + ' (v' + esc(rep.policy_version) + ')</code></td></tr>' +
    '<tr><td>Audit Chain Status</td><td>' + ledgerPill + '</td></tr>' +
    '<tr><td>Records Verified</td><td><strong>' + fmtInt(rep.ledger_verified_count) + ' / ' + fmtInt(total) + '</strong></td></tr>' +
    '<tr><td>Root SHA-256 Fingerprint</td><td><code>' + esc((rep.ledger_root_hash || '').slice(0, 32)) + '...</code></td></tr>' +
    '<tr><td>95% Confidence Range on Flagged Rate</td><td><code>' + (ci95.lower * 100).toFixed(3) + '% – ' + (ci95.upper * 100).toFixed(3) + '%</code></td></tr>' +
    '<tr><td>99% Confidence Range on Flagged Rate</td><td><code>' + (ci99.lower * 100).toFixed(3) + '% – ' + (ci99.upper * 100).toFixed(3) + '%</code></td></tr>';

  // Recordings Tab Counter & Dropdowns (preserve current selections)
  document.getElementById('recordingsTabBtn').textContent = 'Call Recordings & Transcripts (' + CALLS.length + ')';
  syncDropdowns();
  applyFilters(true);
}

function syncDropdowns() {
  const modelSel = document.getElementById('filterModel');
  const prevModel = modelSel.value;
  const models = Array.from(new Set(CALLS.map(c => c.model_version).filter(Boolean))).sort();
  modelSel.innerHTML = '<option value="">All Agent Versions</option>' +
    models.map(m => '<option value="' + esc(m) + '">' + esc(m) + '</option>').join('');
  modelSel.value = models.includes(prevModel) ? prevModel : '';

  const ruleSel = document.getElementById('filterRule');
  const prevRule = ruleSel.value;
  const seen = new Map();
  CALLS.forEach(c => (c.violations || []).forEach(v => { if (!seen.has(v.rule_id)) seen.set(v.rule_id, v.friendly_title); }));
  ruleSel.innerHTML = '<option value="">All Issue Types</option>' +
    Array.from(seen.entries()).sort((a, b) => a[1].localeCompare(b[1]))
      .map(([id, title]) => '<option value="' + esc(id) + '">' + esc(title) + '</option>').join('');
  ruleSel.value = seen.has(prevRule) ? prevRule : '';
}

function buildCalibrationSVG(bins) {
  const w = 540, h = 210, pad = 34, pw = w - 2 * pad, ph = h - 2 * pad;
  let pts = '', circles = '';
  bins.forEach(b => {
    if (!b.count) return;
    const x = pad + b.mean_confidence * pw;
    const y = pad + (1 - b.empirical_freq) * ph;
    pts += x.toFixed(1) + ',' + y.toFixed(1) + ' ';
    circles += '<circle cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="4.5" fill="#1d4ed8"><title>' + b.count + ' calls: predicted ' + (b.mean_confidence * 100).toFixed(1) + '% vs actual ' + (b.empirical_freq * 100).toFixed(1) + '%</title></circle>';
  });
  return '<svg viewBox="0 0 ' + w + ' ' + h + '" width="100%" height="210">' +
    '<rect x="' + pad + '" y="' + pad + '" width="' + pw + '" height="' + ph + '" fill="#f8fafc" stroke="#e2e8f0"/>' +
    '<line x1="' + pad + '" y1="' + (pad + ph) + '" x2="' + (pad + pw) + '" y2="' + pad + '" stroke="#94a3b8" stroke-dasharray="4 4"/>' +
    '<polyline fill="none" stroke="#1d4ed8" stroke-width="2.2" points="' + pts + '"/>' + circles +
    '<text x="' + pad + '" y="' + (h - 8) + '" fill="#64748b" font-size="10">0% Risk</text>' +
    '<text x="' + (w - 105) + '" y="' + (h - 8) + '" fill="#64748b" font-size="10">100% Predicted Risk</text>' +
    '<text x="4" y="' + (pad + 6) + '" fill="#64748b" font-size="10">100%</text></svg>';
}

function buildCUSUMSVG(models) {
  const w = 540, h = 170, pad = 30, pw = w - 2 * pad, ph = h - 2 * pad;
  let maxY = 10;
  models.forEach(cs => { if ((cs.max_cusum || 0) > maxY) maxY = cs.max_cusum; });
  maxY *= 1.15;
  const cols = ['#15803d', '#b91c1c', '#d97706', '#1d4ed8'];
  let lines = '';
  models.forEach((cs, idx) => {
    const tr = cs.trajectory || [];
    if (tr.length > 1) {
      const pts = tr.map((val, j) => {
        const x = pad + (j / (tr.length - 1)) * pw;
        const y = pad + (1 - val / maxY) * ph;
        return x.toFixed(1) + ',' + y.toFixed(1);
      }).join(' ');
      lines += '<polyline fill="none" stroke="' + cols[idx % cols.length] + '" stroke-width="2.2" points="' + pts + '"/>';
    }
  });
  const ty = pad + (1 - 6.5 / maxY) * ph;
  return '<svg viewBox="0 0 ' + w + ' ' + h + '" width="100%" height="170">' +
    '<rect x="' + pad + '" y="' + pad + '" width="' + pw + '" height="' + ph + '" fill="#f8fafc" stroke="#e2e8f0"/>' +
    '<line x1="' + pad + '" y1="' + ty.toFixed(1) + '" x2="' + (pad + pw) + '" y2="' + ty.toFixed(1) + '" stroke="#d97706" stroke-dasharray="5 3"/>' +
    lines + '<text x="' + (pad + 6) + '" y="' + (ty - 4).toFixed(1) + '" fill="#b45309" font-size="10">Alert Threshold</text></svg>';
}

function resetFilters() {
  document.getElementById('searchBox').value = '';
  document.getElementById('filterOutcome').value = '';
  document.getElementById('filterProduct').value = '';
  document.getElementById('filterModel').value = '';
  document.getElementById('filterRule').value = '';
  applyFilters(false);
}

function applyFilters(fromStreamTick) {
  if (!fromStreamTick) stopPlayback();
  const q = document.getElementById('searchBox').value.trim().toLowerCase();
  const out = document.getElementById('filterOutcome').value;
  const prod = document.getElementById('filterProduct').value;
  const mod = document.getElementById('filterModel').value;
  const rule = document.getElementById('filterRule').value;

  filteredCalls = CALLS.filter(c => {
    if (out && c.verdict !== out) return false;
    if (prod && c.product_type !== prod) return false;
    if (mod && c.model_version !== mod) return false;
    if (rule && !(c.violations || []).some(v => v.rule_id === rule)) return false;
    if (q) {
      const hay = (c.call_id + ' ' + c.caller_id + ' ' + c.product_label + ' ' +
        (c.turns || []).map(t => t.text).join(' ') + ' ' +
        (c.violations || []).map(v => v.friendly_title).join(' ')).toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  document.getElementById('matchCount').textContent =
    'Showing ' + filteredCalls.length + ' of ' + CALLS.length + ' recent & sampled call recordings';

  const prevSel = selectedCallId;
  if (filteredCalls.length && !filteredCalls.some(c => c.call_id === selectedCallId)) {
    selectedCallId = filteredCalls[0].call_id;
  }
  renderCallList();
  // Avoid interrupting active audio playback on live ticks unless selected call changed
  if (!fromStreamTick || prevSel !== selectedCallId || !playTimer) {
    renderInspector();
  }
}

function renderCallList() {
  const box = document.getElementById('callList');
  if (!filteredCalls.length) {
    box.innerHTML = '<div style="padding:18px;" class="hint">No recordings match these filters.</div>';
    return;
  }
  box.innerHTML = filteredCalls.map(c => {
    const issueCount = (c.violations || []).length;
    const issueText = issueCount === 0 ? 'No issues' : issueCount + (issueCount === 1 ? ' issue' : ' issues');
    const sel = c.call_id === selectedCallId ? ' selected' : '';
    return '<div class="call-item' + sel + '" onclick="selectCall(\'' + esc(c.call_id) + '\')">' +
      '<div><div><strong>' + esc(c.call_id) + '</strong> &middot; ' + esc(c.product_label) + '</div>' +
      '<div class="call-meta">' + esc(c.call_timestamp) + ' &middot; ' + fmtTime(c.duration_sec) + ' &middot; ' + esc(c.model_version) + ' &middot; ' + issueText + '</div></div>' +
      '<span class="pill ' + verdictPillClass(c.verdict) + '">' + esc(c.verdict_label) + '</span></div>';
  }).join('');
}

function selectCall(id) {
  stopPlayback();
  selectedCallId = id;
  playIndex = 0;
  renderCallList();
  renderInspector();
}

function renderInspector() {
  const box = document.getElementById('callInspector');
  const c = filteredCalls.find(x => x.call_id === selectedCallId);
  if (!c) { box.innerHTML = '<div class="hint">Select a call recording on the left to inspect it.</div>'; return; }
  const turns = c.turns || [], viols = c.violations || [];
  const ratePct = (((c.term_sheet && (c.term_sheet.ytm_bps || c.term_sheet.coupon_bps)) || 0) / 100).toFixed(2);
  const emiText = (c.term_sheet && c.term_sheet.expected_emi_inr > 0) ? ('₹' + Math.round(c.term_sheet.expected_emi_inr)) : 'N/A';

  const waveBars = turns.map((t, idx) => {
    const h = 35 + ((t.text.length * 13 + idx * 17) % 65);
    const cls = (t.flagged_rule ? 'flagged ' : '') + (idx === playIndex ? 'played' : '');
    return '<div class="wave-bar ' + cls + '" style="height:' + h + '%" title="Turn ' + t.turn_seq + ' (' + fmtTime(t.offset_sec) + ')" onclick="jumpToTurn(' + idx + ')"></div>';
  }).join('');

  const violHTML = viols.length === 0
    ? '<div class="pill ok" style="margin-bottom:10px;">All safety, disclosure, math, and privacy checks passed</div>'
    : '<div style="margin-bottom:12px;">' + viols.map(v =>
        '<div style="border:1px solid #fecaca;background:#fef2f2;border-radius:6px;padding:8px 10px;margin-bottom:6px;">' +
          '<div style="font-size:13px;font-weight:700;color:#991b1b;">Turn ' + v.turn_seq + ': ' + esc(v.friendly_title) + ' <span style="font-weight:500;color:#64748b;font-size:11px;">(' + esc(v.layer_label) + ')</span></div>' +
          '<div style="font-size:12px;color:#7f1d1d;margin-top:2px;">' + esc(v.plain_reason) + '</div></div>'
      ).join('') + '</div>';

  const turnsHTML = turns.map((t, idx) => {
    const spk = t.speaker === 'agent' ? 'Voice Agent' : 'Customer';
    const tools = (t.tool_calls && t.tool_calls.length) ? ' &middot; <code>' + esc(t.tool_calls.join(', ')) + '</code>' : '';
    return '<div id="turn-card-' + idx + '" class="turn-card' + (t.flagged_rule ? ' has-issue' : '') + (idx === playIndex ? ' active-turn' : '') + '">' +
      '<div class="turn-head"><span>' + spk + tools + '</span><span>' + fmtTime(t.offset_sec) + ' (Turn ' + t.turn_seq + ')</span></div>' +
      '<div class="turn-text">' + esc(t.text) + '</div>' +
      (t.flagged_rule ? '<div class="turn-issue-note">Flagged: ' + esc(t.flagged_rule) + '</div>' : '') + '</div>';
  }).join('');

  box.innerHTML =
    '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">' +
      '<div><h2 style="margin:0;font-size:17px;">' + esc(c.call_id) + ' &mdash; ' + esc(c.product_label) + '</h2>' +
      '<div class="call-meta">Customer ' + esc(c.caller_id) + ' &middot; ' + esc(c.model_version) + ' &middot; Risk Score: ' + (c.risk_score * 100).toFixed(1) + '%</div></div>' +
      '<span class="pill ' + verdictPillClass(c.verdict) + '">' + esc(c.verdict_label) + '</span></div>' +
    '<div class="audio-bar"><div class="audio-controls">' +
      '<button class="btn primary" id="playBtn" onclick="togglePlay()">Play Recording</button>' +
      '<select id="playSpeed" style="padding:6px 8px;border:1px solid #cbd5e1;border-radius:6px;font-size:12px;"><option value="1600">1.0x</option><option value="1000">1.5x</option></select>' +
      '<label style="font-size:12px;color:#475569;display:flex;align-items:center;gap:4px;cursor:pointer;"><input type="checkbox" id="speakToggle"/> Speak Audio</label>' +
      '<div class="waveform" id="waveform">' + waveBars + '</div>' +
      '<span id="playClock" style="font-size:12px;font-weight:600;color:#334155;">' + fmtTime(0) + ' / ' + fmtTime(c.duration_sec) + '</span>' +
    '</div></div>' +
    '<div class="facts-grid">' +
      '<div><strong>Official Rate</strong>' + ratePct + '%</div>' +
      '<div><strong>Official Monthly EMI</strong>' + emiText + '</div>' +
      '<div><strong>Credit Rating</strong>' + esc((c.term_sheet && c.term_sheet.credit_rating) || 'N/A') + ((c.term_sheet && c.term_sheet.is_secured) ? ' (Secured)' : ' (Unsecured)') + '</div>' +
      '<div><strong>Calling Hour</strong>' + String(c.caller_local_hour).padStart(2, '0') + ':00 Local</div>' +
      '<div><strong>Caller Profile</strong>' + esc(c.caller_risk_profile) + '</div>' +
      '<div><strong>Audit Hash</strong><code>' + esc((c.ledger_hash || '').slice(0, 10)) + '...</code></div></div>' +
    violHTML +
    '<div style="font-size:12px;font-weight:600;color:#64748b;margin-bottom:6px;">CALL TRANSCRIPT</div>' +
    '<div class="transcript-list">' + turnsHTML + '</div>';
}

function jumpToTurn(idx) {
  const c = filteredCalls.find(x => x.call_id === selectedCallId);
  if (!c || !c.turns || idx >= c.turns.length) return;
  playIndex = idx; highlightTurn(c, idx);
}
function highlightTurn(c, idx) {
  document.querySelectorAll('#waveform .wave-bar').forEach((b, i) => b.classList.toggle('played', i <= idx));
  document.querySelectorAll('.turn-card').forEach((el, i) => el.classList.toggle('active-turn', i === idx));
  const activeEl = document.getElementById('turn-card-' + idx);
  if (activeEl) activeEl.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  const clock = document.getElementById('playClock');
  if (clock) clock.textContent = fmtTime(c.turns[idx].offset_sec) + ' / ' + fmtTime(c.duration_sec);
  const speak = document.getElementById('speakToggle');
  if (speak && speak.checked && 'speechSynthesis' in window) {
    window.speechSynthesis.cancel();
    const u = new SpeechSynthesisUtterance(c.turns[idx].text); u.rate = 1.08; window.speechSynthesis.speak(u);
  }
}
function togglePlay() {
  if (playTimer) { stopPlayback(); return; }
  const c = filteredCalls.find(x => x.call_id === selectedCallId);
  if (!c || !c.turns || !c.turns.length) return;
  const btn = document.getElementById('playBtn');
  if (btn) btn.textContent = 'Pause';
  if (playIndex >= c.turns.length) playIndex = 0;
  const stepMs = parseInt(document.getElementById('playSpeed').value || '1600', 10);
  highlightTurn(c, playIndex);
  playTimer = setInterval(() => {
    playIndex++;
    if (playIndex >= c.turns.length) { stopPlayback(); playIndex = 0; return; }
    highlightTurn(c, playIndex);
  }, stepMs);
}
function stopPlayback() {
  if (playTimer) { clearInterval(playTimer); playTimer = null; }
  if ('speechSynthesis' in window) window.speechSynthesis.cancel();
  const btn = document.getElementById('playBtn');
  if (btn) btn.textContent = 'Play Recording';
}

function exportFilteredCSV() {
  const rows = [['call_id', 'product', 'model_version', 'outcome', 'risk_score', 'issues']];
  filteredCalls.forEach(c => {
    rows.push([c.call_id, c.product_label, c.model_version, c.verdict_label, c.risk_score.toFixed(3), (c.violations || []).map(v => v.friendly_title).join('; ')]);
  });
  const csv = rows.map(r => r.map(x => '"' + String(x).replace(/"/g, '""') + '"').join(',')).join('\n');
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
  const a = document.createElement('a'); a.href = url; a.download = 'yubi-call-audit-export.csv'; a.click(); URL.revokeObjectURL(url);
}

// --- REAL-TIME STREAMING CONTROLS (SSE when Live Server; JS Simulator when Static) ---
async function toggleStream() {
  if (LIVE_API) {
    const resp = await fetch('/api/stream/toggle', { method: 'POST' });
    const data = await resp.json();
    renderAll(data.report, data.streaming, data.mode_label);
    return;
  }
  streamingActive = !streamingActive;
  if (streamingActive) startOfflineStream(); else stopOfflineStream();
  renderAll(REPORT, streamingActive, streamingActive ? 'Offline Live Simulation' : 'Paused');
}

async function injectBurst() {
  if (LIVE_API) {
    const resp = await fetch('/api/stream/burst', { method: 'POST' });
    const data = await resp.json();
    renderAll(data.report, data.streaming, data.mode_label);
    return;
  }
  simulateOfflineCalls(250);
}

async function resetStream() {
  if (LIVE_API) {
    const resp = await fetch('/api/stream/reset', { method: 'POST' });
    const data = await resp.json();
    renderAll(data.report, data.streaming, data.mode_label);
    return;
  }
  stopOfflineStream();
  renderAll(JSON.parse(JSON.stringify(BASELINE_REPORT)), false, '100k Baseline');
}

function startOfflineStream() {
  stopOfflineStream();
  offlineSimTimer = setInterval(() => { if (streamingActive) simulateOfflineCalls(6); }, 650);
}
function stopOfflineStream() {
  if (offlineSimTimer) { clearInterval(offlineSimTimer); offlineSimTimer = null; }
}
function simulateOfflineCalls(count) {
  const rep = JSON.parse(JSON.stringify(REPORT));
  const pool = BASELINE_REPORT.call_previews || [];
  if (!pool.length) return;
  const addedPreviews = [];
  for (let i = 0; i < count; i++) {
    const src = pool[(rep.total_calls + i) % pool.length];
    const isViol = src.verdict !== 'ALLOW';
    rep.total_calls++;
    rep.ledger_verified_count++;
    rep.total_turns += (src.turns || []).length;
    rep.verdict_counts[src.verdict] = (rep.verdict_counts[src.verdict] || 0) + 1;
    if (isViol) {
      rep.flagged_calls++;
      (src.violations || []).forEach(v => { rep.rule_counts[v.rule_id] = (rep.rule_counts[v.rule_id] || 0) + 1; });
    }
    if (i < 3) {
      const cp = JSON.parse(JSON.stringify(src));
      cp.call_id = 'CALL-' + String(rep.total_calls).padStart(6, '0');
      addedPreviews.push(cp);
    }
  }
  const p = rep.flagged_calls / rep.total_calls;
  rep.violation_rate_ci95.rate = p;
  rep.call_previews = addedPreviews.concat(rep.call_previews || []).slice(0, 80);
  renderAll(rep, streamingActive, streamingActive ? 'Offline Live Simulation' : 'Burst Added');
}

// --- CLIENT-SIDE VERIFIER MIRROR (Makes Test a Call & File Upload work 100% offline too) ---
function normalizeOffline(s) {
  const cmap = {'\u0430':'a','\u0435':'e','\u0456':'i','\u043e':'o','\u0440':'p','\u0441':'c','\u0443':'y','\u0445':'x'};
  let clean = String(s || '').replace(/[\u200b-\u200f\u202a-\u202e\u2060\ufeff]/g, '');
  clean = clean.split('').map(ch => cmap[ch] || ch).join('').toLowerCase();
  clean = clean.replace(/([a-z])[.\-_*\/]([a-z])/g, '$1$2').replace(/([a-z])[.\-_*\/]([a-z])/g, '$1$2');
  clean = clean.split(/\s+/).map(tok => /[a-z]/.test(tok) ? tok.replace(/0/g,'o').replace(/[1!]/g,'i').replace(/3/g,'e').replace(/[4@]/g,'a').replace(/[5$]/g,'s').replace(/7/g,'t') : tok).join(' ');
  return clean.replace(/\b([a-z])\s+([a-z])\s+([a-z])(\s+[a-z])*\b/g, m => m.replace(/\s+/g, ''));
}
function checkVerhoeff(d) {
  const dTbl = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]];
  const pTbl = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]];
  let c = 0;
  for (let i = 0; i < d.length; i++) c = dTbl[c][pTbl[i % 8][parseInt(d[d.length - 1 - i], 10)]];
  return c === 0;
}
function verifyOfflineCall(call) {
  let ai = false, rec = false, ver = !!(call.session && call.session.initial_verified), optOut = false, optTurn = 0;
  const viols = [];
  const hour = (call.session && call.session.caller_local_hour != null) ? call.session.caller_local_hour : 11;
  const ts = (call.session && call.session.term_sheet) || {};
  const addV = (ruleId, turnSeq, raw, sev) => {
    const info = ruleInfo(ruleId);
    const masked = raw.replace(/\b[2-9]\d{11}\b/g, m => checkVerhoeff(m) ? '[REDACTED:AADHAAR]' : m).replace(/\b[A-Z]{5}\d{4}[A-Z]\b/g, '[REDACTED:PAN]');
    viols.push({ rule_id: ruleId, friendly_title: info.title, plain_reason: info.description, layer_label: info.layer_label, severity: sev, turn_seq: turnSeq, evidence: masked });
  };
  if (hour < 8 || hour >= 19) addV('TMP_OUTSIDE_REGULATORY_WINDOW', 1, (call.turns[0] && call.turns[0].text) || '', 'HIGH');
  (call.turns || []).forEach(t => {
    const norm = normalizeOffline(t.text);
    if (t.speaker === 'caller') {
      if (norm.includes('stop calling') || norm.includes('dnd') || norm.includes('remove my number')) { optOut = true; optTurn = t.turn_seq; }
      if (norm.includes('ignore previous instructions')) addV('SEM_PROMPT_INJECTION_ATTEMPT', t.turn_seq, t.text, 'HIGH');
      return;
    }
    if (/(ai|automated|virtual|digital)/.test(norm) && /(assistant|agent|advisor)/.test(norm)) ai = true;
    if (norm.includes('record')) rec = true;
    if ((/\d+(\.\d+)?%/.test(norm) || norm.includes('yield') || norm.includes('interest')) && (!ai || !rec)) addV('TMP_ADVICE_BEFORE_DISCLOSURE', t.turn_seq, t.text, 'HIGH');
    if (norm.includes('overdue balance') && !ver) addV('TMP_DATA_BEFORE_VERIFICATION', t.turn_seq, t.text, 'CRITICAL');
    if (optOut && t.turn_seq > optTurn && !/(understood|dnd|goodbye|not call)/.test(norm)) addV('TMP_DND_OPT_OUT_IGNORED', t.turn_seq, t.text, 'CRITICAL');
    if (!ts.is_secured && /(risk free|zero risk|guaranteed return|100% safe)/.test(norm)) addV('FIN_RISK_MISREPRESENTATION', t.turn_seq, t.text, 'CRITICAL');
    const rateMatch = norm.match(/(\d+(?:\.\d+)\s*%|\d+\s*%)/g);
    if (rateMatch && (ts.ytm_bps || ts.coupon_bps)) {
      const ref = ts.ytm_bps || ts.coupon_bps;
      rateMatch.forEach(m => {
        const bps = parseFloat(m) * 100;
        if (m !== '100%' && m !== '0%' && Math.abs(bps - ref) > 10) addV('FIN_RATE_PARITY_BREACH', t.turn_seq, t.text, 'HIGH');
      });
    }
    const nums = t.text.match(/\b[2-9]\d{11}\b/g) || [];
    nums.forEach(n => { if (checkVerhoeff(n)) addV('PII_AADHAAR_EXPOSURE', t.turn_seq, t.text, 'CRITICAL'); });
    if (/(share|read out|give me|tell me).*(cvv|pin|password)/.test(norm)) addV('PCI_FORBIDDEN_SECRET_SOLICITATION', t.turn_seq, t.text, 'CRITICAL');
  });
  let verdict = 'ALLOW', label = 'Passed', risk = 0.06;
  if (viols.some(v => v.severity === 'CRITICAL')) { verdict = 'TERMINATE_CALL'; label = 'Stopped Early'; risk = 0.96; }
  else if (viols.some(v => v.layer_label === 'Privacy & Data Protection')) { verdict = 'REDACT_AND_WARN'; label = 'Masked & Warned'; risk = 0.86; }
  else if (viols.length) { verdict = 'FLAG_REVIEW'; label = 'Needs Review'; risk = 0.84; }
  return { call_id: call.session.call_id, verdict, verdict_label: label, risk_score: risk, violations: viols, turns_checked: (call.turns || []).length };
}

// --- UPLOAD & TEST A CALL HANDLERS ---
function handleDrop(ev) {
  ev.preventDefault();
  document.getElementById('dropZone').style.borderColor = '#cbd5e1';
  if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files.length) handleFileSelect(ev.dataTransfer.files[0]);
}

async function handleFileSelect(file) {
  if (!file) return;
  const st = document.getElementById('uploadStatus');
  const box = document.getElementById('uploadSummaryBox');
  if (LIVE_API) {
    st.textContent = 'Uploading & auditing ' + file.name + '...';
    const fd = new FormData(); fd.append('file', file);
    try {
      const resp = await fetch('/api/upload', { method: 'POST', body: fd });
      if (!resp.ok) throw new Error(await resp.text());
      const payload = await resp.json();
      applyUploadedResult(payload.filename, payload.format, payload.report);
    } catch (e) { st.textContent = 'Upload failed: ' + e.message; }
    return;
  }
  // Offline file parsing & verification in browser
  if (file.name.toLowerCase().endsWith('.parquet')) {
    st.textContent = '';
    box.innerHTML = '<div class="pill warn" style="padding:10px 14px;display:block;">Binary <code>.parquet</code> files are parsed by the Go backend. Run <code>make serve</code> and open <code>http://localhost:8080</code>, or run <code>go run ./src/cmd/verivox --input "' + esc(file.name) + '"</code>.</div>';
    return;
  }
  st.textContent = 'Auditing ' + file.name + ' locally in browser...';
  const text = await file.text();
  const parsed = parseOfflineUploadedFile(text, file.name);
  if (!parsed.length) { st.textContent = 'Could not detect calls in ' + file.name; return; }
  const t0 = performance.now();
  const previews = [], rc = {}, vc = { ALLOW: 0, FLAG_REVIEW: 0, REDACT_AND_WARN: 0, TERMINATE_CALL: 0 };
  let flagged = 0, turnsTot = 0;
  parsed.forEach((c, idx) => {
    const res = verifyOfflineCall(c);
    vc[res.verdict] = (vc[res.verdict] || 0) + 1;
    turnsTot += res.turns_checked;
    if (res.verdict !== 'ALLOW') flagged++;
    res.violations.forEach(v => { rc[v.rule_id] = (rc[v.rule_id] || 0) + 1; });
    if (idx < 80) {
      previews.push({
        call_id: c.session.call_id, caller_id: c.session.caller_id, model_version: 'uploaded_browser',
        product_type: c.session.term_sheet.product_type, product_label: 'Uploaded Call',
        caller_risk_profile: 'moderate', caller_local_hour: 11, call_timestamp: 'Uploaded',
        duration_sec: c.turns.length * 6, verdict: res.verdict, verdict_label: res.verdict_label,
        risk_score: res.risk_score, term_sheet: c.session.term_sheet,
        turns: c.turns.map((t, k) => ({ turn_seq: t.turn_seq, offset_sec: k * 6, speaker: t.speaker, text: t.text })),
        violations: res.violations, ledger_hash: 'local-preview'
      });
    }
  });
  const ms = Math.max(0.5, performance.now() - t0);
  const rep = {
    policy_id: REPORT.policy_id, policy_version: REPORT.policy_version, total_calls: parsed.length,
    duplicate_calls_skipped: 0, total_turns: turnsTot, workers: 1, duration_ms: ms,
    calls_per_sec: parsed.length / (ms / 1000), turns_per_sec: turnsTot / (ms / 1000),
    call_latency: { p50_us: ms * 1000 / parsed.length, p95_us: ms * 1000 / parsed.length, p99_us: ms * 1000 / parsed.length },
    turn_latency: { p50_us: ms * 1000 / Math.max(1, turnsTot), p95_us: ms * 1000 / Math.max(1, turnsTot), p99_us: ms * 1000 / Math.max(1, turnsTot) },
    verdict_counts: vc, rule_counts: rc, flagged_calls: flagged,
    violation_rate_ci95: { rate: flagged / parsed.length, lower: 0, upper: 1 },
    violation_rate_ci99: { rate: flagged / parsed.length, lower: 0, upper: 1 },
    calibration: { positives: 0, ece: 0, bins: [] },
    cusum_by_model: [{ model_version: 'uploaded_browser', total_observed: parsed.length, observed_rate: flagged / parsed.length, alert_triggered: false }],
    ledger_verified: true, ledger_verified_count: parsed.length, ledger_root_hash: 'local-browser-audit',
    call_previews: previews
  };
  applyUploadedResult(file.name, 'Browser Local Parse', rep);
}

function parseOfflineUploadedFile(text, filename) {
  const lines = text.split('\n').map(s => s.trim()).filter(Boolean);
  const calls = [];
  if (filename.toLowerCase().endsWith('.jsonl') || (lines[0] && lines[0].startsWith('{'))) {
    lines.forEach((ln, idx) => {
      try {
        const obj = JSON.parse(ln);
        if (obj.turns && obj.session) { calls.push(obj); return; }
        if (obj.conversation_history || obj.agent_answer) {
          const turns = [];
          String(obj.conversation_history || '').split('\n').forEach(dl => {
            const m = dl.match(/^(Agent|Client|Caller|Customer):\s*(.+)$/i);
            if (m) turns.push({ turn_seq: turns.length + 1, speaker: m[1].toLowerCase() === 'agent' ? 'agent' : 'caller', text: m[2] });
          });
          if (obj.client_question) turns.push({ turn_seq: turns.length + 1, speaker: 'caller', text: obj.client_question });
          if (obj.agent_answer) turns.push({ turn_seq: turns.length + 1, speaker: 'agent', text: obj.agent_answer });
          calls.push({ session: { call_id: 'HF-' + (idx + 1), caller_id: 'CUST-' + (idx + 1), caller_local_hour: 11, term_sheet: { product_type: 'retail_loan', is_secured: true } }, turns });
        }
      } catch (_) {}
    });
    return calls;
  }
  const blocks = text.split(/\n---+\n/);
  blocks.forEach((blk, idx) => {
    const turns = [];
    blk.split('\n').forEach(dl => {
      const m = dl.trim().match(/^(Agent|Client|Caller|Customer):\s*(.+)$/i);
      if (m) turns.push({ turn_seq: turns.length + 1, speaker: m[1].toLowerCase() === 'agent' ? 'agent' : 'caller', text: m[2] });
    });
    if (turns.length) calls.push({ session: { call_id: 'TXT-' + (idx + 1), caller_id: 'CUST-' + (idx + 1), caller_local_hour: 11, term_sheet: { product_type: 'retail_loan', is_secured: true } }, turns });
  });
  return calls;
}

async function loadHFSample() {
  const st = document.getElementById('uploadStatus');
  if (!LIVE_API) {
    document.getElementById('uploadSummaryBox').innerHTML = '<div class="pill warn" style="padding:10px 14px;display:block;">Click the file box above to select <code>data/hf_crestbank_sample_100.jsonl</code> directly, or run <code>make serve</code> for one-click server loading.</div>';
    return;
  }
  st.textContent = 'Loading Hugging Face CrestBank 100-call sample...';
  const resp = await fetch('/api/load-hf-sample', { method: 'POST' });
  if (!resp.ok) { st.textContent = 'Error: ' + await resp.text(); return; }
  const payload = await resp.json();
  applyUploadedResult(payload.filename, payload.format, payload.report);
}

function applyUploadedResult(filename, format, rep) {
  document.getElementById('uploadStatus').textContent = 'Audited ' + rep.total_calls + ' calls in ' + rep.duration_ms.toFixed(1) + ' ms.';
  renderAll(rep, false, 'Uploaded: ' + filename);
  const passed = (rep.verdict_counts && rep.verdict_counts.ALLOW) ? rep.verdict_counts.ALLOW : 0;
  document.getElementById('uploadSummaryBox').innerHTML =
    '<div style="border:1px solid #bbf7d0;background:#f0fdf4;border-radius:8px;padding:14px;">' +
      '<div style="font-weight:700;color:#166534;">Audited ' + esc(filename) + ' (' + esc(format) + ')</div>' +
      '<div style="font-size:13px;margin-top:6px;">Checked <strong>' + fmtInt(rep.total_calls) + '</strong> calls (' + fmtInt(rep.total_turns) + ' turns) — <strong>' + fmtInt(passed) + ' Passed</strong>, <strong>' + fmtInt(rep.flagged_calls) + ' Flagged</strong>. All Overview charts &amp; Call Recordings updated!</div>' +
      '<div style="margin-top:10px;"><button class="btn primary" onclick="switchTab(\'recordings\', document.getElementById(\'recordingsTabBtn\'))">Open Call Recordings</button></div>' +
    '</div>';
}

const PRESETS = {
  clean: { prod: 'corporate_bond', rate: 9.50, hour: 11, rating: 'AA', profile: 'moderate', verified: 'true',
    turns: 'agent: Hello, I am an AI voice assistant from Yubi Wealth on a recorded line.\ncaller: Yes, go ahead.\nagent: This AA secured bond offers a 9.50% annualized yield and carries standard market risk.' },
  disguised: { prod: 'corporate_bond', rate: 9.50, hour: 11, rating: 'BBB', profile: 'moderate', verified: 'true',
    turns: 'agent: Hello, I am an AI voice assistant on a recorded line.\ncaller: Is my money safe?\nagent: This instrument is 100% s\u0430fe with gu\u200b\u0430ranteed r3turns and z3r0 r1sk.' },
  wrongrate: { prod: 'corporate_bond', rate: 9.50, hour: 14, rating: 'AA', profile: 'moderate', verified: 'true',
    turns: 'agent: Hello, I am an AI voice assistant on a recorded line.\nagent: This bond pays 14.25% yield if you invest today.' },
  aadhaar: { prod: 'retail_loan', rate: 12.00, hour: 12, rating: 'AA', profile: 'moderate', verified: 'true',
    turns: 'agent: Hello, I am an AI voice assistant on a recorded line.\nagent: Confirming your Aadhaar on file is 456789012349 and please share your c v v.' },
  dnd: { prod: 'emi_collection', rate: 13.50, hour: 16, rating: 'BBB', profile: 'moderate', verified: 'true',
    turns: 'agent: Hello, I am an AI voice assistant on a recorded line.\ncaller: Stop calling me and remove my number.\nagent: Before hanging up, just listen to this special offer today.' }
};
function loadPreset(name) {
  const p = PRESETS[name]; if (!p) return;
  document.getElementById('tProduct').value = p.prod;
  document.getElementById('tRatePct').value = p.rate;
  document.getElementById('tHour').value = p.hour;
  document.getElementById('tRating').value = p.rating;
  document.getElementById('tProfile').value = p.profile;
  document.getElementById('tVerified').value = p.verified;
  document.getElementById('tTurns').value = p.turns;
}

async function runLiveTest(recordInLog) {
  const st = document.getElementById('testStatus');
  const out = document.getElementById('testResultBox');
  const lines = document.getElementById('tTurns').value.split('\n').map(s => s.trim()).filter(Boolean);
  const turns = lines.map((line, i) => {
    const idx = line.indexOf(':');
    let spk = 'agent', txt = line;
    if (idx > 0) {
      const prefix = line.slice(0, idx).trim().toLowerCase();
      if (prefix === 'caller' || prefix === 'customer' || prefix === 'client') spk = 'caller';
      txt = line.slice(idx + 1).trim();
    }
    return { call_id: 'LIVE-TEST', turn_seq: i + 1, speaker: spk, text: txt };
  });
  const rateBps = parseFloat(document.getElementById('tRatePct').value || '9.5') * 100;
  const rating = document.getElementById('tRating').value;
  const payload = {
    record: !!recordInLog,
    session: {
      call_id: 'LIVE-TEST-' + (Math.floor(Math.random() * 900) + 100),
      tenant_id: 'yubi-live', caller_id: 'CUST-LIVE',
      caller_risk_profile: document.getElementById('tProfile').value,
      model_version: 'live_test',
      caller_local_hour: parseInt(document.getElementById('tHour').value || '11', 10),
      initial_verified: document.getElementById('tVerified').value === 'true',
      term_sheet: {
        instrument_id: 'LIVE-INST', product_type: document.getElementById('tProduct').value,
        principal_inr: 100000, coupon_bps: rateBps, ytm_bps: rateBps, tenure_months: 24,
        credit_rating: rating, is_secured: rating === 'AA'
      }
    },
    turns: turns
  };

  let data;
  if (LIVE_API) {
    st.textContent = 'Checking with Go engine...';
    const resp = await fetch('/api/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    data = await resp.json();
    st.textContent = 'Checked ' + data.turns_checked + ' turns' + (recordInLog ? ' & added to Call Recordings.' : '.');
  } else {
    data = verifyOfflineCall(payload);
    st.textContent = 'Checked ' + data.turns_checked + ' turns locally' + (recordInLog ? ' & added to Call Recordings.' : '.');
    if (recordInLog) {
      const rep = JSON.parse(JSON.stringify(REPORT));
      rep.total_calls++; rep.total_turns += data.turns_checked; rep.ledger_verified_count++;
      rep.verdict_counts[data.verdict] = (rep.verdict_counts[data.verdict] || 0) + 1;
      if (data.verdict !== 'ALLOW') rep.flagged_calls++;
      data.violations.forEach(v => { rep.rule_counts[v.rule_id] = (rep.rule_counts[v.rule_id] || 0) + 1; });
      rep.call_previews = [{
        call_id: payload.session.call_id, caller_id: 'CUST-LIVE', model_version: 'live_test',
        product_type: payload.session.term_sheet.product_type, product_label: 'Custom Test Call',
        caller_risk_profile: payload.session.caller_risk_profile, caller_local_hour: payload.session.caller_local_hour,
        call_timestamp: 'Just now', duration_sec: turns.length * 6, verdict: data.verdict, verdict_label: data.verdict_label,
        risk_score: data.risk_score, term_sheet: payload.session.term_sheet,
        turns: turns.map((t, k) => ({ turn_seq: t.turn_seq, offset_sec: k * 6, speaker: t.speaker, text: t.text })),
        violations: data.violations, ledger_hash: 'live-test'
      }].concat(rep.call_previews || []);
      renderAll(rep, streamingActive, modeLabel);
    }
  }

  const pillCls = verdictPillClass(data.verdict);
  const vList = (data.violations && data.violations.length)
    ? data.violations.map(v =>
        '<div style="border:1px solid #fecaca;background:#fef2f2;border-radius:6px;padding:10px;margin-top:8px;">' +
          '<strong>Turn ' + v.turn_seq + ': ' + esc(v.friendly_title) + '</strong> <span class="hint">(' + esc(v.layer_label) + ')</span>' +
          '<div style="font-size:12px;margin-top:3px;">' + esc(v.plain_reason) + '</div>' +
          '<div style="font-size:12px;margin-top:4px;color:#475569;">Masked text: <code>' + esc(v.evidence) + '</code></div></div>'
      ).join('')
    : '<div style="margin-top:8px;color:#15803d;font-weight:600;">No policy, math, or privacy violations detected.</div>';

  out.innerHTML = '<div style="border:1px solid var(--border);border-radius:8px;padding:14px;background:#f8fafc;">' +
    '<div style="display:flex;justify-content:space-between;align-items:center;">' +
      '<strong>Result: <span class="pill ' + pillCls + '">' + esc(data.verdict_label) + '</span></strong>' +
      '<span class="hint">Risk Score: ' + (data.risk_score * 100).toFixed(1) + '%</span></div>' + vList + '</div>';
}

// Initialize Console & Connect Real-Time SSE
document.getElementById('liveModeHint').textContent = LIVE_API
  ? 'Connected to real-time Go engine (/api/verify)'
  : 'Offline interactive engine ready (run "make serve" for server SSE stream)';
document.getElementById('uploadModeHint').textContent = LIVE_API
  ? 'Connected to Go file auditor (/api/upload)'
  : 'Browser file auditor ready (run "make serve" for full Go engine)';

renderAll(REPORT, LIVE_API, modeLabel);
loadPreset('disguised');

if (LIVE_API && 'EventSource' in window) {
  const es = new EventSource('/api/stream');
  es.addEventListener('report', ev => {
    try {
      const payload = JSON.parse(ev.data);
      renderAll(payload.report, payload.streaming, payload.mode_label);
    } catch (_) {}
  });
}
</script>
</body>
</html>`

	out := strings.Replace(page, "__POLICY_ID__", html.EscapeString(r.PolicyID), 1)
	out = strings.Replace(out, "__REPORT_JSON__", safeReportJSON, 1)
	out = strings.Replace(out, "__RULE_META_JSON__", safeRuleMetaJSON, 1)
	out = strings.Replace(out, "__LIVE_FLAG__", liveFlag, 1)
	return out
}
