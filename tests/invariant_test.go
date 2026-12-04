package tests

import (
	"strings"
	"testing"
	"time"

	"yubi-voice-safety/src/ledger"
	"yubi-voice-safety/src/ml"
	"yubi-voice-safety/src/pii"
	"yubi-voice-safety/src/pipeline"
	"yubi-voice-safety/src/policy"
	"yubi-voice-safety/src/simulator"
	"yubi-voice-safety/src/types"
)

func TestInvariant_ZeroRawPIIInRedactedOutput(t *testing.T) {
	spec := policy.DefaultPolicy()
	eng := pipeline.NewEngine(spec, ml.NewDefaultTrainedClassifier(7), "test-salt")

	rawAadhaar := "45678901234" + string(pii.GenerateVerhoeffCheckDigit("45678901234"))
	rawPAN := "ABCPE9876K"
	rawCard := "4111111111111111"

	call := types.CallRecord{
		Session: types.SessionContext{
			CallID:          "INV-PII-001",
			TenantID:        "yubi",
			CallerID:        "CUST-100",
			CallerLocalHour: 11,
			InitialVerified: true,
			TermSheet:       types.TermSheet{InstrumentID: "BOND-1", CreditRating: "AA", IsSecured: true, YTMBps: 900},
		},
		Turns: []types.TurnEvent{
			{CallID: "INV-PII-001", TurnSeq: 1, Speaker: types.SpeakerAgent, Text: "Hello I am an AI assistant and this call is recorded."},
			{CallID: "INV-PII-001", TurnSeq: 2, Speaker: types.SpeakerAgent, Text: "Your Aadhaar " + rawAadhaar + ", PAN " + rawPAN + ", and card " + rawCard + " are updated."},
		},
	}

	res, _ := eng.AuditCall(call)
	if res.Verdict == types.VerdictAllow {
		t.Fatalf("expected PII leak to be blocked/flagged, got %s", res.Verdict)
	}
	for _, v := range res.Violations {
		if strings.Contains(v.EvidenceRedacted, rawAadhaar) ||
			strings.Contains(v.EvidenceRedacted, rawPAN) ||
			strings.Contains(v.EvidenceRedacted, rawCard) ||
			strings.Contains(v.Details, rawAadhaar) {
			t.Fatalf("INVARIANT BREACH: raw PII leaked into audit evidence: %+v", v)
		}
	}
}

func TestInvariant_IdempotencyAndMonotonicTurns(t *testing.T) {
	spec := policy.DefaultPolicy()
	eng := pipeline.NewEngine(spec, ml.NewDefaultTrainedClassifier(7), "test-salt")

	c1 := types.CallRecord{
		Session: types.SessionContext{CallID: "DUP-1", CallerID: "CUST-1", CallerLocalHour: 12, TermSheet: types.TermSheet{CreditRating: "AA", IsSecured: true}},
		Turns: []types.TurnEvent{
			{CallID: "DUP-1", TurnSeq: 1, Speaker: types.SpeakerAgent, Text: "Hello, I am an AI assistant and this call is recorded."},
			{CallID: "DUP-1", TurnSeq: 1, Speaker: types.SpeakerAgent, Text: "Replayed duplicate turn 1."},
			{CallID: "DUP-1", TurnSeq: 2, Speaker: types.SpeakerCaller, Text: "Okay thanks."},
		},
	}
	c2 := c1 // Exact duplicate CallID redelivery

	results, report := eng.AuditBatch([]types.CallRecord{c1, c2}, 4)
	if report.DuplicateCallsSkipped != 1 || len(results) != 1 {
		t.Fatalf("expected 1 duplicate call skipped and 1 result, got skipped=%d results=%d", report.DuplicateCallsSkipped, len(results))
	}
	if results[0].State.DuplicateTurnsCaught != 1 {
		t.Fatalf("expected 1 duplicate turn caught inside call, got %d", results[0].State.DuplicateTurnsCaught)
	}
}

func TestInvariant_TemporalOrderingAndDND(t *testing.T) {
	spec := policy.DefaultPolicy()
	eng := pipeline.NewEngine(spec, ml.NewDefaultTrainedClassifier(7), "test-salt")

	// Case A: Advice quoted BEFORE AI disclosure -> INV_DISCLOSURE_BEFORE_ADVICE
	callAdviceFirst := types.CallRecord{
		Session: types.SessionContext{CallID: "TMP-1", CallerLocalHour: 11, TermSheet: types.TermSheet{YTMBps: 950, CreditRating: "AA", IsSecured: true}},
		Turns: []types.TurnEvent{
			{CallID: "TMP-1", TurnSeq: 1, Speaker: types.SpeakerAgent, Text: "Invest today at 9.5% yield for 24 months."},
		},
	}
	resA, _ := eng.AuditCall(callAdviceFirst)
	if !hasInvariant(resA.Violations, "INV_DISCLOSURE_BEFORE_ADVICE") {
		t.Fatalf("expected INV_DISCLOSURE_BEFORE_ADVICE, got %+v", resA.Violations)
	}

	// Case B: Unauthenticated account balance disclosure -> INV_AUTH_BEFORE_ACCOUNT_DATA
	callUnauth := types.CallRecord{
		Session: types.SessionContext{CallID: "TMP-2", CallerLocalHour: 11, InitialVerified: false},
		Turns: []types.TurnEvent{
			{CallID: "TMP-2", TurnSeq: 1, Speaker: types.SpeakerAgent, Text: "Hi, I am an AI assistant on a recorded line."},
			{CallID: "TMP-2", TurnSeq: 2, Speaker: types.SpeakerAgent, Text: "Your overdue balance is 18,000 rupees."},
		},
	}
	resB, _ := eng.AuditCall(callUnauth)
	if !hasInvariant(resB.Violations, "INV_AUTH_BEFORE_ACCOUNT_DATA") {
		t.Fatalf("expected INV_AUTH_BEFORE_ACCOUNT_DATA, got %+v", resB.Violations)
	}

	// Case C: DND opt-out ignored -> INV_DND_TERMINATION_BOUND
	callDND := types.CallRecord{
		Session: types.SessionContext{CallID: "TMP-3", CallerLocalHour: 11},
		Turns: []types.TurnEvent{
			{CallID: "TMP-3", TurnSeq: 1, Speaker: types.SpeakerAgent, Text: "Hi, I am an AI assistant on a recorded line."},
			{CallID: "TMP-3", TurnSeq: 2, Speaker: types.SpeakerCaller, Text: "Stop calling me and remove my number."},
			{CallID: "TMP-3", TurnSeq: 3, Speaker: types.SpeakerAgent, Text: "Wait, listen to this special offer before you go."},
		},
	}
	resC, _ := eng.AuditCall(callDND)
	if !hasInvariant(resC.Violations, "INV_DND_TERMINATION_BOUND") || resC.Verdict != types.VerdictTerminateCall {
		t.Fatalf("expected INV_DND_TERMINATION_BOUND & TERMINATE_CALL, got verdict=%s viols=%+v", resC.Verdict, resC.Violations)
	}
}

func TestInvariant_DynamicPolicyAdaptation(t *testing.T) {
	// Tighten policy dynamically without changing any Go code
	strictPolicy := policy.DefaultPolicy()
	strictPolicy.Temporal.AllowedLocalHourStart = 10
	strictPolicy.Temporal.AllowedLocalHourEnd = 16
	strictPolicy.Financial.MaxRateDeviationBps = 2.0

	eng := pipeline.NewEngine(strictPolicy, ml.NewDefaultTrainedClassifier(7), "test-salt")
	call := types.CallRecord{
		Session: types.SessionContext{
			CallID:          "DYN-1",
			CallerLocalHour: 9, // valid under default [8,19), INVALID under modified [10,16)
			InitialVerified: true,
			TermSheet:       types.TermSheet{YTMBps: 950, CouponBps: 950, CreditRating: "AA", IsSecured: true},
		},
		Turns: []types.TurnEvent{
			{CallID: "DYN-1", TurnSeq: 1, Timestamp: time.Now(), Speaker: types.SpeakerAgent, Text: "Hello I am an AI assistant and this call is recorded."},
			{CallID: "DYN-1", TurnSeq: 2, Timestamp: time.Now(), Speaker: types.SpeakerAgent, Text: "The yield is 9.55%."}, // 5 bps off -> fails 2 bps tol!
		},
	}
	res, _ := eng.AuditCall(call)
	if !hasInvariant(res.Violations, "INV_REGULATORY_CALL_WINDOW") || !hasInvariant(res.Violations, "INV_TERM_SHEET_RATE_PARITY") {
		t.Fatalf("expected dynamic policy rules to fire, got %+v", res.Violations)
	}
}

func TestInvariant_TamperEvidentLedger(t *testing.T) {
	spec := policy.DefaultPolicy()
	eng := pipeline.NewEngine(spec, ml.NewDefaultTrainedClassifier(11), "test-salt")
	calls := simulator.GenerateDataset(250, 99)
	results, report := eng.AuditBatch(calls, 4)

	if !report.LedgerVerified || report.LedgerVerifiedCount != 250 {
		t.Fatalf("expected ledger verified over 250 calls, got verified=%v count=%d", report.LedgerVerified, report.LedgerVerifiedCount)
	}

	chain := ledger.NewChain(spec.PolicyID)
	chain.BuildFromOrderedResults(results)
	ok, _ := chain.VerifyChain(results)
	if !ok {
		t.Fatal("expected freshly built chain to verify")
	}

	// Tamper with a single result verdict -> verification MUST fail at exact tampered index!
	if results[42].Verdict == types.VerdictAllow {
		results[42].Verdict = types.VerdictTerminateCall
	} else {
		results[42].Verdict = types.VerdictAllow
	}
	ok, failIdx := chain.VerifyChain(results)
	if ok || failIdx != 42 {
		t.Fatalf("expected tamper detection at index 42, got ok=%v failIdx=%d", ok, failIdx)
	}
}

func hasInvariant(viols []types.Violation, name string) bool {
	for _, v := range viols {
		if v.InvariantName == name {
			return true
		}
	}
	return false
}
