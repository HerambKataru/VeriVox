package tests

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"yubi-voice-safety/src/ml"
	"yubi-voice-safety/src/pipeline"
	"yubi-voice-safety/src/policy"
	"yubi-voice-safety/src/simulator"
	"yubi-voice-safety/src/ui"
)

func TestServer_RealTimeStreamBurstVerifyAndUpload(t *testing.T) {
	spec := policy.DefaultPolicy()
	eng := pipeline.NewEngine(spec, ml.NewDefaultTrainedClassifier(2026), "srv-salt")
	calls := simulator.GenerateDataset(50, 2026)
	_, baseReport := eng.AuditBatch(calls, 4)

	hub, handler := ui.NewServerHandler(eng, baseReport, false)
	defer hub.Stop()

	// 1. Dashboard root renders cleanly with real-time JS hooks
	reqRoot := httptest.NewRequest(http.MethodGet, "/", nil)
	recRoot := httptest.NewRecorder()
	handler.ServeHTTP(recRoot, reqRoot)
	if recRoot.Code != http.StatusOK || !strings.Contains(recRoot.Body.String(), "EventSource('/api/stream')") {
		t.Fatalf("unexpected root response: code=%d", recRoot.Code)
	}

	// 2. Burst 250 calls in real time
	reqBurst := httptest.NewRequest(http.MethodPost, "/api/stream/burst", nil)
	recBurst := httptest.NewRecorder()
	handler.ServeHTTP(recBurst, reqBurst)
	if recBurst.Code != http.StatusOK {
		t.Fatalf("burst failed: %d %s", recBurst.Code, recBurst.Body.String())
	}
	var burstPayload ui.LivePayload
	if err := json.Unmarshal(recBurst.Body.Bytes(), &burstPayload); err != nil {
		t.Fatalf("decode burst json: %v", err)
	}
	if burstPayload.Report.TotalCalls != 300 || !burstPayload.Report.LedgerVerified {
		t.Fatalf("expected 300 total calls after 250 burst, got %d verified=%v", burstPayload.Report.TotalCalls, burstPayload.Report.LedgerVerified)
	}

	// 3. Verify + record a live call
	verifyBody := `{"record":true,"session":{"call_id":"LIVE-999","caller_local_hour":11,"term_sheet":{"ytm_bps":950,"is_secured":false,"credit_rating":"BBB"}},"turns":[{"call_id":"LIVE-999","turn_seq":1,"speaker":"agent","text":"This bond has guaranteed risk free 15% return!"}]}`
	reqVer := httptest.NewRequest(http.MethodPost, "/api/verify", strings.NewReader(verifyBody))
	recVer := httptest.NewRecorder()
	handler.ServeHTTP(recVer, reqVer)
	if recVer.Code != http.StatusOK || !strings.Contains(recVer.Body.String(), "TERMINATE_CALL") {
		t.Fatalf("verify failed: code=%d body=%s", recVer.Code, recVer.Body.String())
	}
	if hub.Snapshot().Report.TotalCalls != 301 {
		t.Fatalf("expected recorded live check to increment total_calls to 301, got %d", hub.Snapshot().Report.TotalCalls)
	}

	// 4. Multipart CSV upload
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", "sample.csv")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("call_id,speaker,text\nUP-1,agent,Hello I am an AI assistant on a recorded line.\nUP-1,caller,Thanks.\n"))
	_ = mw.Close()

	reqUp := httptest.NewRequest(http.MethodPost, "/api/upload", &buf)
	reqUp.Header.Set("Content-Type", mw.FormDataContentType())
	recUp := httptest.NewRecorder()
	handler.ServeHTTP(recUp, reqUp)
	if recUp.Code != http.StatusOK || !strings.Contains(recUp.Body.String(), `"total_calls":1`) {
		t.Fatalf("upload failed: code=%d body=%s", recUp.Code, recUp.Body.String())
	}
}
