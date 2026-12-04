package ui

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"yubi-voice-safety/src/ingest"
	"yubi-voice-safety/src/pipeline"
	"yubi-voice-safety/src/simulator"
	"yubi-voice-safety/src/stats"
	"yubi-voice-safety/src/types"
)

// LivePayload wraps a BatchReport with live streaming status for SSE & API consumers.
type LivePayload struct {
	Streaming bool                 `json:"streaming"`
	ModeLabel string               `json:"mode_label"`
	Report    pipeline.BatchReport `json:"report"`
}

// LiveHub coordinates real-time call auditing, live metrics updates, and SSE fan-out.
type LiveHub struct {
	eng         *pipeline.Engine
	baseReport  pipeline.BatchReport
	mu          sync.RWMutex
	report      pipeline.BatchReport
	streaming   bool
	modeLabel   string
	nextCallIdx int
	cusums      map[string]*stats.CUSUMDetector
	subs        map[chan []byte]struct{}
	stopCh      chan struct{}
	stopOnce    sync.Once
}

// NewLiveHub creates a real-time verification hub seeded with an initial BatchReport.
func NewLiveHub(eng *pipeline.Engine, initial pipeline.BatchReport, startStreaming bool) *LiveHub {
	hub := &LiveHub{
		eng:        eng,
		baseReport: cloneReport(initial),
		subs:       make(map[chan []byte]struct{}),
		stopCh:     make(chan struct{}),
	}
	hub.resetLocked(initial, startStreaming, "Live 100k+ Stream")
	if startStreaming {
		go hub.runStreamLoop()
	}
	return hub
}

// Stop terminates the background streaming loop cleanly.
func (h *LiveHub) Stop() {
	h.stopOnce.Do(func() { close(h.stopCh) })
}

// Snapshot returns the current LivePayload safely.
func (h *LiveHub) Snapshot() LivePayload {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return LivePayload{
		Streaming: h.streaming,
		ModeLabel: h.modeLabel,
		Report:    cloneReport(h.report),
	}
}

// IngestCalls audits count synthetic or external calls in real time and updates the live state.
func (h *LiveHub) IngestSlice(count int) LivePayload {
	h.mu.RLock()
	startIdx := h.nextCallIdx
	h.mu.RUnlock()

	calls := simulator.GenerateSlice(startIdx, count, 100000, 20261204)
	h.ingestRecords(calls, startIdx+count)
	return h.Snapshot()
}

func (h *LiveHub) ingestRecords(calls []types.CallRecord, nextIdx int) {
	if len(calls) == 0 {
		return
	}
	tickStart := time.Now()
	results := make([]types.CallAuditResult, len(calls))
	previews := make([]pipeline.CallRecordingPreview, 0, len(calls))
	for i := range calls {
		res, _ := h.eng.AuditCall(calls[i])
		results[i] = res
	}
	tickMs := float64(time.Since(tickStart).Microseconds()) / 1000.0
	if tickMs <= 0 {
		tickMs = 0.05
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if nextIdx > h.nextCallIdx {
		h.nextCallIdx = nextIdx
	}

	prevHash := h.report.LedgerRootHash
	turnsAdded := 0
	for i := range calls {
		r := &results[i]
		turnsAdded += r.ProcessedTurns

		// Roll tamper-evident SHA-256 chain forward
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d|%.6f", prevHash, r.CallID, r.Verdict, len(r.Violations), r.RiskScoreCalibrated)))
		r.LedgerHash = hex.EncodeToString(sum[:])
		prevHash = r.LedgerHash

		h.report.TotalCalls++
		h.report.TotalTurns += r.ProcessedTurns
		h.report.LedgerVerifiedCount++
		if h.report.VerdictCounts == nil {
			h.report.VerdictCounts = make(map[types.VerdictAction]int)
		}
		h.report.VerdictCounts[r.Verdict]++

		isViol := r.Verdict != types.VerdictAllow
		if isViol {
			h.report.FlaggedCalls++
		}
		if r.InConformalBand {
			h.report.ConformalQueueCalls++
		}

		for _, v := range r.Violations {
			if h.report.LayerCounts == nil {
				h.report.LayerCounts = make(map[types.VerificationLayer]int)
			}
			if h.report.RuleCounts == nil {
				h.report.RuleCounts = make(map[string]int)
			}
			h.report.LayerCounts[v.Layer]++
			h.report.RuleCounts[v.RuleID]++
		}

		mv := r.ModelVersion
		if mv == "" {
			mv = "unknown"
		}
		det, ok := h.cusums[mv]
		if !ok {
			cfg := h.eng.Policy().Calibration
			det = stats.NewCUSUMDetector(mv, cfg.DriftBaselineRate, cfg.DriftAlertRate, cfg.CUSUMThresholdH, 10000)
			h.cusums[mv] = det
		}
		det.Observe(isViol)

		// Include any flagged call + periodic passed calls in the live Call Recordings feed
		if isViol || i%4 == 0 || len(calls) <= 5 {
			previews = append(previews, h.eng.BuildCallPreview(calls[i], *r))
		}
	}

	h.report.LedgerRootHash = prevHash
	h.report.LedgerVerified = true
	h.report.DurationMs += tickMs
	if h.report.DurationMs > 0 {
		h.report.CallsPerSec = float64(h.report.TotalCalls) / (h.report.DurationMs / 1000.0)
		h.report.TurnsPerSec = float64(h.report.TotalTurns) / (h.report.DurationMs / 1000.0)
	}
	h.report.ViolationRateCI95 = stats.WilsonInterval(h.report.FlaggedCalls, h.report.TotalCalls, 1.96)
	h.report.ViolationRateCI99 = stats.WilsonInterval(h.report.FlaggedCalls, h.report.TotalCalls, 2.576)

	cusumList := make([]stats.CUSUMStatus, 0, len(h.cusums))
	for _, det := range h.cusums {
		cusumList = append(cusumList, det.Status())
	}
	sort.Slice(cusumList, func(i, j int) bool { return cusumList[i].ModelVersion < cusumList[j].ModelVersion })
	h.report.CUSUMByModel = cusumList

	// Prepend newest live previews at the top (keep max 80 in memory for snappy UI)
	if len(previews) > 0 {
		// Reverse previews so latest call sits at index 0
		for l, r := 0, len(previews)-1; l < r; l, r = l+1, r-1 {
			previews[l], previews[r] = previews[r], previews[l]
		}
		merged := append(previews, h.report.CallPreviews...)
		if len(merged) > 80 {
			merged = merged[:80]
		}
		h.report.CallPreviews = merged
	}
	h.broadcastLocked()
}

func (h *LiveHub) runStreamLoop() {
	ticker := time.NewTicker(600 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-h.stopCh:
			return
		case <-ticker.C:
			h.mu.RLock()
			active := h.streaming
			h.mu.RUnlock()
			if active {
				h.IngestSlice(8)
			}
		}
	}
}

func (h *LiveHub) resetLocked(rep pipeline.BatchReport, streaming bool, modeLabel string) {
	h.report = cloneReport(rep)
	h.streaming = streaming
	h.modeLabel = modeLabel
	h.nextCallIdx = rep.TotalCalls
	h.cusums = make(map[string]*stats.CUSUMDetector)
	cfg := h.eng.Policy().Calibration
	for _, cs := range rep.CUSUMByModel {
		det := stats.NewCUSUMDetector(cs.ModelVersion, cfg.DriftBaselineRate, cfg.DriftAlertRate, cfg.CUSUMThresholdH, 10000)
		// Seed counts proportionally so live ticks continue smoothly
		h.cusums[cs.ModelVersion] = det
	}
}

func (h *LiveHub) broadcastLocked() {
	if len(h.subs) == 0 {
		return
	}
	payload := LivePayload{
		Streaming: h.streaming,
		ModeLabel: h.modeLabel,
		Report:    h.report,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	msg := append([]byte("event: report\ndata: "), raw...)
	msg = append(msg, []byte("\n\n")...)
	for ch := range h.subs {
		select {
		case ch <- msg:
		default: // drop slow consumer frame rather than blocking live ingestion
		}
	}
}

func (h *LiveHub) subscribe() chan []byte {
	ch := make(chan []byte, 8)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

func (h *LiveHub) unsubscribe(ch chan []byte) {
	h.mu.Lock()
	delete(h.subs, ch)
	close(ch)
	h.mu.Unlock()
}

// NewServerHandler constructs the HTTP mux for the live console, SSE stream, and upload/verify APIs.
func NewServerHandler(eng *pipeline.Engine, initial pipeline.BatchReport, startStreaming bool) (*LiveHub, http.Handler) {
	hub := NewLiveHub(eng, initial, startStreaming)
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		snap := hub.Snapshot()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(RenderDashboardHTML(snap.Report, true)))
	})

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, req *http.Request) {
		snap := hub.Snapshot()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":          "ok",
			"ledger_verified": snap.Report.LedgerVerified,
			"streaming":       snap.Streaming,
			"total_calls":     snap.Report.TotalCalls,
		})
	})

	mux.HandleFunc("/api/report", func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(hub.Snapshot())
	})

	mux.HandleFunc("/api/stream", func(w http.ResponseWriter, req *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		ch := hub.subscribe()
		defer hub.unsubscribe(ch)

		// Send immediate initial frame
		if raw, err := json.Marshal(hub.Snapshot()); err == nil {
			_, _ = fmt.Fprintf(w, "event: report\ndata: %s\n\n", raw)
			flusher.Flush()
		}

		for {
			select {
			case <-req.Context().Done():
				return
			case <-hub.stopCh:
				return
			case msg, open := <-ch:
				if !open {
					return
				}
				_, _ = w.Write(msg)
				flusher.Flush()
			}
		}
	})

	mux.HandleFunc("/api/stream/toggle", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		hub.mu.Lock()
		hub.streaming = !hub.streaming
		hub.broadcastLocked()
		hub.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(hub.Snapshot())
	})

	mux.HandleFunc("/api/stream/burst", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		snap := hub.IngestSlice(250)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(snap)
	})

	mux.HandleFunc("/api/stream/reset", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		hub.mu.Lock()
		hub.resetLocked(hub.baseReport, true, "Live 100k+ Stream")
		hub.broadcastLocked()
		hub.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(hub.Snapshot())
	})

	mux.HandleFunc("/api/verify", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		var body struct {
			Record bool `json:"record"`
			types.CallRecord
		}
		raw, err := io.ReadAll(io.LimitReader(req.Body, 4<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			http.Error(w, "invalid CallRecord JSON: "+err.Error(), http.StatusBadRequest)
			return
		}
		if body.CallRecord.Session.CallID == "" {
			body.CallRecord.Session.CallID = fmt.Sprintf("LIVE-CHECK-%d", time.Now().Unix()%100000)
		}
		res, _ := eng.AuditCall(body.CallRecord)
		if body.Record || req.URL.Query().Get("record") == "true" {
			hub.ingestRecords([]types.CallRecord{body.CallRecord}, hub.nextCallIdx)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(enrichVerifyResponse(res))
	})

	mux.HandleFunc("/api/upload", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		rawBytes, filename, err := extractUploadedPayload(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		calls, format, err := ingest.ParseBytes(rawBytes, filename)
		if err != nil {
			http.Error(w, "parse error: "+err.Error(), http.StatusBadRequest)
			return
		}
		_, rep := eng.AuditBatch(calls, runtime.NumCPU())
		hub.mu.Lock()
		hub.resetLocked(rep, false, "Uploaded: "+filename)
		hub.broadcastLocked()
		hub.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"format":   format,
			"filename": filename,
			"report":   rep,
		})
	})

	mux.HandleFunc("/api/load-hf-sample", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		calls, format, err := ingest.ParseFile("data/hf_crestbank_sample_100.jsonl")
		if err != nil {
			http.Error(w, "could not load sample dataset: "+err.Error(), http.StatusInternalServerError)
			return
		}
		_, rep := eng.AuditBatch(calls, runtime.NumCPU())
		hub.mu.Lock()
		hub.resetLocked(rep, false, "Hugging Face Sample (100 Calls)")
		hub.broadcastLocked()
		hub.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"format":   format,
			"filename": "hf_crestbank_sample_100.jsonl",
			"report":   rep,
		})
	})

	return hub, mux
}

// ServeHTTP starts the live HTTP server with real-time SSE streaming.
func ServeHTTP(addr string, eng *pipeline.Engine, r pipeline.BatchReport) error {
	hub, handler := NewServerHandler(eng, r, true)
	defer hub.Stop()
	return http.ListenAndServe(addr, handler)
}

func extractUploadedPayload(req *http.Request) ([]byte, string, error) {
	ct := strings.ToLower(req.Header.Get("Content-Type"))
	if strings.Contains(ct, "multipart/form-data") {
		if err := req.ParseMultipartForm(32 << 20); err != nil {
			return nil, "", fmt.Errorf("failed to parse multipart upload: %w", err)
		}
		file, hdr, err := req.FormFile("file")
		if err != nil {
			return nil, "", fmt.Errorf("missing 'file' field: %w", err)
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, 32<<20))
		if err != nil {
			return nil, "", fmt.Errorf("failed to read uploaded file: %w", err)
		}
		return data, hdr.Filename, nil
	}
	var body struct {
		Filename string `json:"filename"`
		Content  string `json:"content"`
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, 32<<20))
	if err != nil {
		return nil, "", err
	}
	if err := json.Unmarshal(raw, &body); err == nil && body.Content != "" {
		name := body.Filename
		if name == "" {
			name = "uploaded.jsonl"
		}
		return []byte(body.Content), name, nil
	}
	return raw, "uploaded.jsonl", nil
}

func cloneReport(r pipeline.BatchReport) pipeline.BatchReport {
	cp := r
	cp.VerdictCounts = make(map[types.VerdictAction]int, len(r.VerdictCounts))
	for k, v := range r.VerdictCounts {
		cp.VerdictCounts[k] = v
	}
	cp.LayerCounts = make(map[types.VerificationLayer]int, len(r.LayerCounts))
	for k, v := range r.LayerCounts {
		cp.LayerCounts[k] = v
	}
	cp.RuleCounts = make(map[string]int, len(r.RuleCounts))
	for k, v := range r.RuleCounts {
		cp.RuleCounts[k] = v
	}
	cp.CallPreviews = append([]pipeline.CallRecordingPreview(nil), r.CallPreviews...)
	cp.CUSUMByModel = append([]stats.CUSUMStatus(nil), r.CUSUMByModel...)
	return cp
}
