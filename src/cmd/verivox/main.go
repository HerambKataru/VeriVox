package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"yubi-voice-safety/src/ingest"
	"yubi-voice-safety/src/ml"
	"yubi-voice-safety/src/pipeline"
	"yubi-voice-safety/src/policy"
	"yubi-voice-safety/src/simulator"
	"yubi-voice-safety/src/types"
	"yubi-voice-safety/src/ui"
)

func main() {
	callsFlag := flag.Int("calls", 100000, "Number of synthetic voice calls to simulate & audit when --input is omitted")
	workersFlag := flag.Int("workers", runtime.NumCPU(), "Number of concurrent worker goroutines")
	policyPath := flag.String("policy", "configs/default_policy.json", "Path to declarative JSON policy specification")
	inputPath := flag.String("input", "", "Optional JSONL file of external CallRecord payloads")
	outDir := flag.String("out-dir", "artifacts", "Directory to write audit_report.json and dashboard.html")
	seedFlag := flag.Int64("seed", 20261204, "Deterministic RNG seed for simulation & ML training")
	scale10x := flag.Bool("scale10x", false, "Run an additional 10x burst stress benchmark (1,000,000 calls)")
	serveAddr := flag.String("serve", "", "Optional HTTP listen address (e.g. :8080) to serve live control plane")
	flag.Parse()

	spec, err := loadPolicyOrDefault(*policyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR loading policy: %v\n", err)
		os.Exit(1)
	}

	trainStart := time.Now()
	clf := ml.NewDefaultTrainedClassifier(*seedFlag)
	trainMs := float64(time.Since(trainStart).Microseconds()) / 1000.0
	eng := pipeline.NewEngine(spec, clf, "yubi-prod-salt-2026")

	var calls []types.CallRecord
	if *inputPath != "" {
		var format string
		calls, format, err = ingest.ParseFile(*inputPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR reading input file %q: %v\n", *inputPath, err)
			os.Exit(1)
		}
		fmt.Printf("[1/4] Loaded %d calls from %s (detected format: %s)\n", len(calls), *inputPath, format)
	} else {
		genStart := time.Now()
		calls = simulator.GenerateDataset(*callsFlag, *seedFlag)
		fmt.Printf("[1/4] Generated %d out-of-sample & adversarial calls in %.1f ms (ML train+Platt cal: %.1f ms)\n",
			len(calls), float64(time.Since(genStart).Microseconds())/1000.0, trainMs)
	}

	fmt.Printf("[2/4] Auditing %d calls across 5 orthogonal verification layers (%d workers)...\n", len(calls), *workersFlag)
	results, report := eng.AuditBatch(calls, *workersFlag)

	if !report.LedgerVerified || len(results) != report.TotalCalls {
		fmt.Fprintf(os.Stderr, "CRITICAL INVARIANT FAILURE: ledger_verified=%v results=%d total=%d\n",
			report.LedgerVerified, len(results), report.TotalCalls)
		os.Exit(2)
	}

	if err := writeOutputs(*outDir, report); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR writing artifacts: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("[3/4] Verification & Quantitative Telemetry Summary:")
	printPrettyReport(report, *outDir)

	if *scale10x {
		fmt.Println("[4/4] Running 10x burst stress benchmark (1,000,000 calls via 10x stream replay)...")
		burstCalls := make([]types.CallRecord, 0, len(calls)*10)
		for rep := 0; rep < 10; rep++ {
			for i := range calls {
				cp := calls[i]
				cp.Session.CallID = fmt.Sprintf("%s-R%d", cp.Session.CallID, rep)
				burstCalls = append(burstCalls, cp)
			}
		}
		_, burstReport := eng.AuditBatch(burstCalls, *workersFlag)
		fmt.Printf("      10x Scale: %d calls (%d turns) audited in %.2f ms -> %.0f calls/s (%.0f turns/s) | Turn p99=%.1fus | LedgerVerified=%v\n",
			burstReport.TotalCalls, burstReport.TotalTurns, burstReport.DurationMs,
			burstReport.CallsPerSec, burstReport.TurnsPerSec, burstReport.TurnLatency.P99Us, burstReport.LedgerVerified)
	} else {
		fmt.Println("[4/4] Completed cleanly. Pass --scale10x for 1M-call stress mode or --serve :8080 for live UI.")
	}

	if *serveAddr != "" {
		fmt.Printf("Serving live Voice Safety Control Plane on http://localhost%s\n", *serveAddr)
		if err := ui.ServeHTTP(*serveAddr, eng, report); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR serving HTTP: %v\n", err)
			os.Exit(1)
		}
	}
}

func loadPolicyOrDefault(path string) (policy.PolicySpec, error) {
	if _, err := os.Stat(path); err == nil {
		return policy.LoadFromFile(path)
	}
	return policy.DefaultPolicy(), nil
}

func writeOutputs(outDir string, report pipeline.BatchReport) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	jsonPath := filepath.Join(outDir, "audit_report.json")
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(jsonPath, raw, 0o644); err != nil {
		return err
	}
	return ui.WriteDashboardHTML(filepath.Join(outDir, "dashboard.html"), report)
}

func printPrettyReport(r pipeline.BatchReport, outDir string) {
	passed := r.VerdictCounts[types.VerdictAllow]
	fmt.Println("================================================================================")
	fmt.Printf("  VERIVOX — VOICE CALL SAFETY SUMMARY (%s v%s)\n", r.PolicyID, r.PolicyVersion)
	fmt.Println("================================================================================")
	fmt.Printf("  Calls Checked      : %d  (%d conversation turns | %d duplicates skipped)\n", r.TotalCalls, r.TotalTurns, r.DuplicateCallsSkipped)
	fmt.Printf("  Safe Calls Passed  : %d / %d (%.2f%%)\n", passed, r.TotalCalls, float64(passed)/float64(r.TotalCalls)*100)
	fmt.Printf("  Issues Caught      : %d / %d (%.2f%% | 95%% range: %.2f%%–%.2f%%)\n",
		r.FlaggedCalls, r.TotalCalls, r.ViolationRateCI95.Rate*100, r.ViolationRateCI95.Lower*100, r.ViolationRateCI95.Upper*100)
	fmt.Printf("  Processing Speed   : %.2f ms  (%.0f calls/s | %.0f turns/s)\n", r.DurationMs, r.CallsPerSec, r.TurnsPerSec)
	fmt.Printf("  Turn Check Time    : median=%.1f us  95th=%.1f us  99th=%.1f us\n",
		r.TurnLatency.P50Us, r.TurnLatency.P95Us, r.TurnLatency.P99Us)
	if r.Calibration.Positives > 0 {
		fmt.Printf("  Detection Quality  : Precision=%.2f%%  Recall=%.2f%%  F1=%.4f  CalError(ECE)=%.4f\n",
			r.Calibration.Precision*100, r.Calibration.Recall*100, r.Calibration.F1, r.Calibration.ECE)
	} else {
		fmt.Printf("  Detection Quality  : Unlabeled external dataset (accuracy metrics require ground-truth labels)\n")
	}
	for _, cs := range r.CUSUMByModel {
		status := "Healthy"
		if cs.AlertTriggered {
			status = fmt.Sprintf("DRIFT ALERT @ call %d", cs.TimeToDetectCalls)
		}
		fmt.Printf("  Agent Version      : %-18s | calls=%d | issue_rate=%.2f%% | %s\n",
			cs.ModelVersion, cs.TotalObserved, cs.ObservedRate*100, status)
	}
	fmt.Printf("  Tamper-Proof Log   : Verified=%v (%d calls) | Root=%s\n", r.LedgerVerified, r.LedgerVerifiedCount, r.LedgerRootHash)
	fmt.Printf("  Dashboard Saved    : %s/dashboard.html (interactive Call Recordings & Charts)\n", outDir)
	fmt.Printf("  Raw Report Saved   : %s/audit_report.json\n", outDir)
	fmt.Println("================================================================================")
}
