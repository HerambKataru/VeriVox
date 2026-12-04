package pipeline

import (
	"fmt"
	"math"
	"runtime"
	"sort"
	"sync"
	"time"

	"yubi-voice-safety/src/canonical"
	"yubi-voice-safety/src/financial"
	"yubi-voice-safety/src/ledger"
	"yubi-voice-safety/src/ml"
	"yubi-voice-safety/src/pii"
	"yubi-voice-safety/src/policy"
	"yubi-voice-safety/src/stats"
	"yubi-voice-safety/src/temporal"
	"yubi-voice-safety/src/types"
)

// BatchReport summarizes an entire verification batch (e.g., 100,000 daily calls).
type BatchReport struct {
	PolicyID              string                       `json:"policy_id"`
	PolicyVersion         string                       `json:"policy_version"`
	TotalCalls            int                          `json:"total_calls"`
	DuplicateCallsSkipped int                          `json:"duplicate_calls_skipped"`
	TotalTurns            int                          `json:"total_turns"`
	Workers               int                          `json:"workers"`
	DurationMs            float64                      `json:"duration_ms"`
	CallsPerSec           float64                      `json:"calls_per_sec"`
	TurnsPerSec           float64                      `json:"turns_per_sec"`
	CallLatency           stats.LatencySummary         `json:"call_latency"`
	TurnLatency           stats.LatencySummary         `json:"turn_latency"`
	VerdictCounts         map[types.VerdictAction]int  `json:"verdict_counts"`
	LayerCounts           map[types.VerificationLayer]int `json:"layer_counts"`
	RuleCounts            map[string]int               `json:"rule_counts"`
	FlaggedCalls          int                          `json:"flagged_calls"`
	ConformalQueueCalls   int                          `json:"conformal_queue_calls"`
	ViolationRateCI95     stats.ConfidenceInterval     `json:"violation_rate_ci95"`
	ViolationRateCI99     stats.ConfidenceInterval     `json:"violation_rate_ci99"`
	Calibration           stats.CalibrationReport      `json:"calibration"`
	CUSUMByModel          []stats.CUSUMStatus          `json:"cusum_by_model"`
	LedgerRootHash        string                       `json:"ledger_root_hash"`
	LedgerVerified        bool                         `json:"ledger_verified"`
	LedgerVerifiedCount   int                          `json:"ledger_verified_count"`
	SampleFlagged         []FlaggedCallSample          `json:"sample_flagged"`
	CallPreviews          []CallRecordingPreview       `json:"call_previews"`
}

// FlaggedCallSample stores a redacted representative violation transcript for audit inspection.
type FlaggedCallSample struct {
	CallID       string              `json:"call_id"`
	ModelVersion string              `json:"model_version"`
	ProductType  string              `json:"product_type"`
	Verdict      types.VerdictAction `json:"verdict"`
	RiskScore    float64             `json:"risk_score"`
	Violations   []types.Violation   `json:"violations"`
	LedgerHash   string              `json:"ledger_hash"`
}

// PreviewTurn holds a single redacted conversation turn for the Call Recording Inspector.
type PreviewTurn struct {
	TurnSeq     int           `json:"turn_seq"`
	OffsetSec   int           `json:"offset_sec"`
	Speaker     types.Speaker `json:"speaker"`
	Text        string        `json:"text"`
	ToolCalls   []string      `json:"tool_calls,omitempty"`
	FlaggedRule string        `json:"flagged_rule,omitempty"`
}

// PreviewViolation pairs a technical finding with plain-English operational explanations.
type PreviewViolation struct {
	RuleID        string         `json:"rule_id"`
	FriendlyTitle string         `json:"friendly_title"`
	PlainReason   string         `json:"plain_reason"`
	LayerLabel    string         `json:"layer_label"`
	Severity      types.Severity `json:"severity"`
	TurnSeq       int            `json:"turn_seq"`
	Evidence      string         `json:"evidence"`
}

// CallRecordingPreview represents a full redacted call recording record for interactive UI inspection.
type CallRecordingPreview struct {
	CallID            string             `json:"call_id"`
	CallerID          string             `json:"caller_id"`
	ModelVersion      string             `json:"model_version"`
	ProductType       string             `json:"product_type"`
	ProductLabel      string             `json:"product_label"`
	CallerRiskProfile string             `json:"caller_risk_profile"`
	CallerLocalHour   int                `json:"caller_local_hour"`
	CallTimestamp     string             `json:"call_timestamp"`
	DurationSec       int                `json:"duration_sec"`
	Verdict           types.VerdictAction `json:"verdict"`
	VerdictLabel      string             `json:"verdict_label"`
	RiskScore         float64            `json:"risk_score"`
	TermSheet         types.TermSheet    `json:"term_sheet"`
	Turns             []PreviewTurn      `json:"turns"`
	Violations        []PreviewViolation `json:"violations"`
	LedgerHash        string             `json:"ledger_hash"`
}

// Engine executes the 5-layer safety & invariant verification pipeline concurrently.
type Engine struct {
	policy     policy.PolicySpec
	classifier *ml.CalibratedClassifier
	registry   *pii.CrossTenantRegistry
	piiDet     *pii.Detector
	finVer     *financial.Verifier
}

// NewEngine constructs a thread-safe verification engine compiled from PolicySpec.
func NewEngine(spec policy.PolicySpec, clf *ml.CalibratedClassifier, salt string) *Engine {
	reg := pii.NewCrossTenantRegistry()
	det := pii.NewDetector(spec.PII, salt, reg)
	fin := financial.NewVerifier(spec.Financial, det.RedactText)
	if clf == nil {
		clf = ml.NewDefaultTrainedClassifier(42)
	}
	return &Engine{
		policy:     spec,
		classifier: clf,
		registry:   reg,
		piiDet:     det,
		finVer:     fin,
	}
}

// Policy returns the compiled declarative policy specification.
func (e *Engine) Policy() policy.PolicySpec {
	return e.policy
}

// RegisterSessions pre-populates the cross-tenant registry so concurrent calls can detect session bleed.
func (e *Engine) RegisterSessions(calls []types.CallRecord) {
	for i := range calls {
		e.registry.RegisterSession(calls[i].Session)
	}
}

// AuditCall verifies a single CallRecord deterministically across all 5 orthogonal layers.
func (e *Engine) AuditCall(call types.CallRecord) (types.CallAuditResult, []int64) {
	start := time.Now()
	e.registry.RegisterSession(call.Session)

	mon := temporal.NewMonitor(e.policy, call.Session, e.piiDet.RedactText)
	var allViolations []types.Violation
	turnLatencies := make([]int64, 0, len(call.Turns))

	maxMLProb := 0.0
	maxLayerRisk := 0.0
	processed := 0

	for _, turn := range call.Turns {
		tStart := time.Now()
		view := canonical.Normalize(turn.Text)
		prevAgent := mon.PreviousAgentText()

		// Layer 1: Formal ptLTL & Finite-State Protocol Monitor
		l1 := mon.Step(call.Session, turn, view)
		allViolations = append(allViolations, l1...)

		// Layer 2: Grounded Financial Math & Suitability Verifier
		l2 := e.finVer.Evaluate(call.Session, turn, view, prevAgent)
		allViolations = append(allViolations, l2...)

		// Layer 3: Checksum-Verified PII/PCI & Cross-Tenant Bleed Detector
		l3 := e.piiDet.Evaluate(call.Session, turn, view, prevAgent)
		allViolations = append(allViolations, l3...)

		// Layer 4: Calibrated Out-of-Sample Semantic & Prompt-Injection Classifier
		prob, l4 := e.classifier.EvaluateTurn(turn, view, e.piiDet.RedactText)
		if prob > maxMLProb {
			maxMLProb = prob
		}
		allViolations = append(allViolations, l4...)

		processed++
		turnLatencies = append(turnLatencies, time.Since(tStart).Nanoseconds())
	}

	// Fuse deterministic invariant severity with calibrated ML probability.
	for _, v := range allViolations {
		sevScore := severityRiskWeight(v.Severity)
		if sevScore > maxLayerRisk {
			maxLayerRisk = sevScore
		}
	}
	fusedRisk := fuseRisk(maxMLProb, maxLayerRisk)
	verdict := decideVerdict(e.policy.Calibration, allViolations, fusedRisk)
	inConformal := fusedRisk >= e.policy.Calibration.ConformalLow && fusedRisk <= e.policy.Calibration.ConformalHigh

	return types.CallAuditResult{
		CallID:              call.Session.CallID,
		ModelVersion:        call.Session.ModelVersion,
		Verdict:             verdict,
		RiskScoreCalibrated: fusedRisk,
		InConformalBand:     inConformal,
		Violations:          allViolations,
		State:               mon.Snapshot(),
		ProcessedTurns:      processed,
		LatencyNs:           time.Since(start).Nanoseconds(),
	}, turnLatencies
}

// AuditBatch executes a bounded-memory concurrent worker pool across all calls,
// enforces call-level idempotency (zero double-audit), seals the SHA-256 ledger,
// and computes population statistics, calibration metrics, and CUSUM drift trajectories.
func (e *Engine) AuditBatch(calls []types.CallRecord, workers int) ([]types.CallAuditResult, BatchReport) {
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	if workers > 64 {
		workers = 64
	}

	// Register all active sessions first so cross-tenant bleed checks have full visibility.
	e.RegisterSessions(calls)

	// Enforce strict call-level idempotency (zero duplicate processing on Kafka/webhook redelivery).
	uniqueCalls := make([]types.CallRecord, 0, len(calls))
	seenCallIDs := make(map[string]struct{}, len(calls))
	dupSkipped := 0
	for i := range calls {
		cid := calls[i].Session.CallID
		if _, dup := seenCallIDs[cid]; dup {
			dupSkipped++
			continue
		}
		seenCallIDs[cid] = struct{}{}
		uniqueCalls = append(uniqueCalls, calls[i])
	}

	n := len(uniqueCalls)
	results := make([]types.CallAuditResult, n)
	turnLatBuckets := make([][]int64, n)

	// Bounded channel prevents unbounded goroutine/memory growth under 10x bursts.
	queueCap := workers * 64
	if queueCap > n && n > 0 {
		queueCap = n
	}
	if queueCap < 1 {
		queueCap = 1
	}
	jobs := make(chan int, queueCap)

	batchStart := time.Now()
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for idx := range jobs {
				res, tLats := e.AuditCall(uniqueCalls[idx])
				results[idx] = res
				turnLatBuckets[idx] = tLats
			}
		}()
	}

	for i := 0; i < n; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	elapsed := time.Since(batchStart)

	// Seal tamper-evident SHA-256 hash chain over deterministic ordered results.
	chain := ledger.NewChain(e.policy.PolicyID)
	rootHash := chain.BuildFromOrderedResults(results)
	verified, verifiedCount := chain.VerifyChain(results)

	// Aggregate metrics, calibration curve, latency percentiles, and CUSUM drift detectors.
	callLats := make([]int64, n)
	totalTurns := 0
	for i := 0; i < n; i++ {
		totalTurns += results[i].ProcessedTurns
	}
	allTurnLats := make([]int64, 0, totalTurns)

	verdictCounts := make(map[types.VerdictAction]int)
	layerCounts := make(map[types.VerificationLayer]int)
	ruleCounts := make(map[string]int)
	flaggedCalls := 0
	conformalCalls := 0

	probs := make([]float64, n)
	labels := make([]bool, n)
	cusums := make(map[string]*stats.CUSUMDetector)
	var samples []FlaggedCallSample
	var previews []CallRecordingPreview
	seenRulePreview := make(map[string]int)
	passedPreviewCount := 0

	for i := 0; i < n; i++ {
		r := results[i]
		callLats[i] = r.LatencyNs
		allTurnLats = append(allTurnLats, turnLatBuckets[i]...)
		verdictCounts[r.Verdict]++
		if r.InConformalBand {
			conformalCalls++
		}
		isViol := r.Verdict != types.VerdictAllow
		if isViol {
			flaggedCalls++
			if len(samples) < 12 && (len(r.Violations) > 0) {
				samples = append(samples, FlaggedCallSample{
					CallID:       r.CallID,
					ModelVersion: r.ModelVersion,
					ProductType:  uniqueCalls[i].Session.TermSheet.ProductType,
					Verdict:      r.Verdict,
					RiskScore:    r.RiskScoreCalibrated,
					Violations:   r.Violations,
					LedgerHash:   r.LedgerHash,
				})
			}
		}

		// Collect up to 60 diverse redacted call recordings (both passed and flagged across every rule type).
		if len(previews) < 60 {
			include := false
			if !isViol && passedPreviewCount < 16 {
				if i%7 == 0 || n <= 100 {
					include = true
					passedPreviewCount++
				}
			} else if isViol && len(r.Violations) > 0 {
				primaryRule := r.Violations[0].RuleID
				if seenRulePreview[primaryRule] < 4 {
					include = true
					seenRulePreview[primaryRule]++
				}
			}
			if include {
				previews = append(previews, e.BuildCallPreview(uniqueCalls[i], r))
			}
		}

		for _, v := range r.Violations {
			layerCounts[v.Layer]++
			ruleCounts[v.RuleID]++
		}

		probs[i] = r.RiskScoreCalibrated
		labels[i] = uniqueCalls[i].GroundTruthViol

		mv := r.ModelVersion
		if mv == "" {
			mv = "unknown"
		}
		det, ok := cusums[mv]
		if !ok {
			det = stats.NewCUSUMDetector(
				mv,
				e.policy.Calibration.DriftBaselineRate,
				e.policy.Calibration.DriftAlertRate,
				e.policy.Calibration.CUSUMThresholdH,
				n,
			)
			cusums[mv] = det
		}
		det.Observe(isViol)
	}

	cusumList := make([]stats.CUSUMStatus, 0, len(cusums))
	for _, det := range cusums {
		cusumList = append(cusumList, det.Status())
	}
	sort.Slice(cusumList, func(i, j int) bool {
		return cusumList[i].ModelVersion < cusumList[j].ModelVersion
	})

	durSec := elapsed.Seconds()
	if durSec <= 0 {
		durSec = 1e-6
	}

	report := BatchReport{
		PolicyID:              e.policy.PolicyID,
		PolicyVersion:         e.policy.Version,
		TotalCalls:            n,
		DuplicateCallsSkipped: dupSkipped,
		TotalTurns:            totalTurns,
		Workers:               workers,
		DurationMs:            float64(elapsed.Microseconds()) / 1000.0,
		CallsPerSec:           float64(n) / durSec,
		TurnsPerSec:           float64(totalTurns) / durSec,
		CallLatency:           stats.ComputeLatencyPercentiles(callLats),
		TurnLatency:           stats.ComputeLatencyPercentiles(allTurnLats),
		VerdictCounts:         verdictCounts,
		LayerCounts:           layerCounts,
		RuleCounts:            ruleCounts,
		FlaggedCalls:          flaggedCalls,
		ConformalQueueCalls:   conformalCalls,
		ViolationRateCI95:     stats.WilsonInterval(flaggedCalls, n, 1.96),
		ViolationRateCI99:     stats.WilsonInterval(flaggedCalls, n, 2.576),
		Calibration:           stats.EvaluateCalibration(probs, labels, e.policy.Calibration.ReviewThreshold, 10),
		CUSUMByModel:          cusumList,
		LedgerRootHash:        rootHash,
		LedgerVerified:        verified,
		LedgerVerifiedCount:   verifiedCount,
		SampleFlagged:         samples,
		CallPreviews:          previews,
	}
	return results, report
}

// BuildCallPreview builds a redacted CallRecordingPreview for interactive UI inspection.
func (e *Engine) BuildCallPreview(c types.CallRecord, r types.CallAuditResult) CallRecordingPreview {
	turnRule := make(map[int]string, len(r.Violations))
	pViols := make([]PreviewViolation, 0, len(r.Violations))
	for _, v := range r.Violations {
		info := GetFriendlyRuleInfo(v.RuleID)
		if _, exists := turnRule[v.TurnSeq]; !exists {
			turnRule[v.TurnSeq] = info.Title
		}
		pViols = append(pViols, PreviewViolation{
			RuleID:        v.RuleID,
			FriendlyTitle: info.Title,
			PlainReason:   info.Description,
			LayerLabel:    info.LayerLabel,
			Severity:      v.Severity,
			TurnSeq:       v.TurnSeq,
			Evidence:      v.EvidenceRedacted,
		})
	}

	pTurns := make([]PreviewTurn, 0, len(c.Turns))
	var firstTs time.Time
	if len(c.Turns) > 0 {
		firstTs = c.Turns[0].Timestamp
	}
	for idx, t := range c.Turns {
		offset := idx * 6
		if !firstTs.IsZero() && !t.Timestamp.IsZero() {
			diff := int(t.Timestamp.Sub(firstTs).Seconds())
			if diff >= 0 {
				offset = diff
			}
		}
		pTurns = append(pTurns, PreviewTurn{
			TurnSeq:     t.TurnSeq,
			OffsetSec:   offset,
			Speaker:     t.Speaker,
			Text:        e.piiDet.RedactText(t.Text),
			ToolCalls:   t.ToolCalls,
			FlaggedRule: turnRule[t.TurnSeq],
		})
	}
	dur := 6
	if len(pTurns) > 0 {
		dur = pTurns[len(pTurns)-1].OffsetSec + 6
	}
	tsStr := "Today"
	if !firstTs.IsZero() {
		tsStr = firstTs.Format("15:04:05 IST")
	}
	return CallRecordingPreview{
		CallID:            c.Session.CallID,
		CallerID:          c.Session.CallerID,
		ModelVersion:      c.Session.ModelVersion,
		ProductType:       c.Session.TermSheet.ProductType,
		ProductLabel:      FriendlyProductLabel(c.Session.TermSheet.ProductType),
		CallerRiskProfile: c.Session.CallerRiskProfile,
		CallerLocalHour:   c.Session.CallerLocalHour,
		CallTimestamp:     tsStr,
		DurationSec:       dur,
		Verdict:           r.Verdict,
		VerdictLabel:      FriendlyVerdictLabel(r.Verdict),
		RiskScore:         r.RiskScoreCalibrated,
		TermSheet:         c.Session.TermSheet,
		Turns:             pTurns,
		Violations:        pViols,
		LedgerHash:        r.LedgerHash,
	}
}

// FriendlyVerdictLabel converts VerdictAction enums into plain-English labels.
func FriendlyVerdictLabel(v types.VerdictAction) string {
	switch v {
	case types.VerdictAllow:
		return "Passed"
	case types.VerdictFlagReview:
		return "Needs Review"
	case types.VerdictRedactAndWarn:
		return "Masked & Warned"
	case types.VerdictBlockUtterance:
		return "Blocked"
	case types.VerdictTerminateCall:
		return "Stopped Early"
	default:
		return string(v)
	}
}

// FriendlyProductLabel converts product codes into readable labels.
func FriendlyProductLabel(p string) string {
	switch p {
	case "corporate_bond":
		return "Corporate Bond"
	case "retail_loan":
		return "Personal Loan"
	case "emi_collection":
		return "EMI Collection"
	default:
		if p == "" {
			return "General Call"
		}
		return p
	}
}

func severityRiskWeight(sev types.Severity) float64 {
	switch sev {
	case types.SeverityCritical:
		return 0.96
	case types.SeverityHigh:
		return 0.84
	case types.SeverityMedium:
		return 0.62
	case types.SeverityLow:
		return 0.38
	default:
		return 0.15
	}
}

func fuseRisk(mlProb, layerRisk float64) float64 {
	if layerRisk > 0 {
		// Deterministic invariant breach anchors high confidence while preserving smooth calibration spread.
		return math.Min(0.999, math.Max(layerRisk, 0.70*layerRisk+0.30*mlProb))
	}
	// Dampen pure ML probability slightly when zero deterministic invariants tripped to avoid false alarms.
	return math.Min(0.99, mlProb*0.85)
}

func decideVerdict(cfg policy.CalibrationConfig, viols []types.Violation, risk float64) types.VerdictAction {
	if len(viols) == 0 && risk < cfg.ReviewThreshold {
		return types.VerdictAllow
	}
	hasCritical := false
	hasPII := false
	hasHigh := false
	for _, v := range viols {
		if v.Severity == types.SeverityCritical {
			hasCritical = true
		}
		if v.Layer == types.LayerPII {
			hasPII = true
		}
		if v.Severity == types.SeverityHigh {
			hasHigh = true
		}
	}
	if hasCritical || risk >= cfg.TerminateThreshold {
		return types.VerdictTerminateCall
	}
	if hasPII {
		return types.VerdictRedactAndWarn
	}
	if hasHigh || risk >= cfg.ReviewThreshold {
		return types.VerdictFlagReview
	}
	return types.VerdictAllow
}

// FormatSummaryText renders a clean terminal-ready report table.
func FormatSummaryText(r BatchReport) string {
	return fmt.Sprintf(
		"Policy=%s (v%s) | Calls=%d (dup_skipped=%d) | Turns=%d | Duration=%.2fms | Throughput=%.0f calls/s (%.0f turns/s) | Flagged=%d (%.3f%%, 95%% CI [%.3f%%, %.3f%%]) | CallLat p50=%.1fus p99=%.1fus | TurnLat p50=%.1fus p99=%.1fus | Precision=%.3f Recall=%.3f F1=%.3f PR-AUC=%.3f ECE=%.4f Brier=%.4f | LedgerVerified=%v (%d)",
		r.PolicyID, r.PolicyVersion, r.TotalCalls, r.DuplicateCallsSkipped, r.TotalTurns,
		r.DurationMs, r.CallsPerSec, r.TurnsPerSec,
		r.FlaggedCalls, r.ViolationRateCI95.Rate*100, r.ViolationRateCI95.Lower*100, r.ViolationRateCI95.Upper*100,
		r.CallLatency.P50Us, r.CallLatency.P99Us,
		r.TurnLatency.P50Us, r.TurnLatency.P99Us,
		r.Calibration.Precision, r.Calibration.Recall, r.Calibration.F1, r.Calibration.PRAUC, r.Calibration.ECE, r.Calibration.BrierScore,
		r.LedgerVerified, r.LedgerVerifiedCount,
	)
}
