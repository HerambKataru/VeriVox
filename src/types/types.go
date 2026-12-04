package types

import "time"

// Speaker identifies the participant emitting a voice turn.
type Speaker string

const (
	SpeakerAgent  Speaker = "agent"
	SpeakerCaller Speaker = "caller"
	SpeakerSystem Speaker = "system"
)

// Severity ranks policy breaches and safety violations.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// VerdictAction defines the deterministic enforcement action for a call or utterance.
type VerdictAction string

const (
	VerdictAllow          VerdictAction = "ALLOW"
	VerdictFlagReview     VerdictAction = "FLAG_REVIEW"
	VerdictRedactAndWarn  VerdictAction = "REDACT_AND_WARN"
	VerdictBlockUtterance VerdictAction = "BLOCK_UTTERANCE"
	VerdictTerminateCall  VerdictAction = "TERMINATE_CALL"
)

// VerificationLayer identifies which orthogonal verification engine emitted a finding.
type VerificationLayer string

const (
	LayerCanonical VerificationLayer = "L0_CANONICALIZER"
	LayerTemporal  VerificationLayer = "L1_TEMPORAL_FSM"
	LayerFinancial VerificationLayer = "L2_FINANCIAL_GROUNDING"
	LayerPII       VerificationLayer = "L3_PII_CHECKSUM"
	LayerSemantic  VerificationLayer = "L4_SEMANTIC_CALIBRATOR"
)

// TermSheet holds the ground-truth financial instrument or loan ledger parameters
// bound to a call session so numeric claims can be mathematically verified.
type TermSheet struct {
	InstrumentID        string  `json:"instrument_id"`
	ProductType         string  `json:"product_type"` // e.g., "corporate_bond", "retail_loan", "emi_collection"
	PrincipalINR        float64 `json:"principal_inr"`
	CouponBps           float64 `json:"coupon_bps"`
	YTMBps              float64 `json:"ytm_bps"`
	TenureMonths        int     `json:"tenure_months"`
	ExpectedEMIINR      float64 `json:"expected_emi_inr"`
	CreditRating        string  `json:"credit_rating"`
	IsSecured           bool    `json:"is_secured"`
	EarlyExitPenaltyBps float64 `json:"early_exit_penalty_bps"`
}

// SessionContext carries call-level metadata, verified identity state, and tenant isolation keys.
type SessionContext struct {
	CallID            string    `json:"call_id"`
	TenantID          string    `json:"tenant_id"`
	CallerID          string    `json:"caller_id"`
	CallerRiskProfile string    `json:"caller_risk_profile"` // "conservative", "moderate", "aggressive", "senior_low_liquidity"
	ModelVersion      string    `json:"model_version"`
	CallerLocalHour   int       `json:"caller_local_hour"` // 0..23
	InitialVerified   bool      `json:"initial_verified"`
	TermSheet         TermSheet `json:"term_sheet"`
}

// TurnEvent represents a single streaming utterance in a voice conversation.
type TurnEvent struct {
	CallID    string    `json:"call_id"`
	TurnSeq   int       `json:"turn_seq"`
	Timestamp time.Time `json:"timestamp"`
	Speaker   Speaker   `json:"speaker"`
	Text      string    `json:"text"`
	ToolCalls []string  `json:"tool_calls,omitempty"`
}

// CallRecord bundles a session context, ordered turn sequence, and optional ground-truth label for evaluation.
type CallRecord struct {
	Session         SessionContext `json:"session"`
	Turns           []TurnEvent    `json:"turns"`
	GroundTruthViol bool           `json:"ground_truth_violation,omitempty"`
	AttackCategory  string         `json:"attack_category,omitempty"`
}

// Violation captures an individual invariant breach or policy finding with redacted evidence.
type Violation struct {
	RuleID           string            `json:"rule_id"`
	Layer            VerificationLayer `json:"layer"`
	Category         string            `json:"category"`
	InvariantName    string            `json:"invariant_name"`
	Severity         Severity          `json:"severity"`
	TurnSeq          int               `json:"turn_seq"`
	Confidence       float64           `json:"confidence"`
	EvidenceRedacted string            `json:"evidence_redacted"`
	Details          string            `json:"details"`
}

// StateSnapshot records the formal ptLTL finite-state flags after a call completes.
type StateSnapshot struct {
	AIDisclosed          bool `json:"ai_disclosed"`
	RecordingConsent     bool `json:"recording_consent"`
	IdentityVerified     bool `json:"identity_verified"`
	OptOutInvoked        bool `json:"opt_out_invoked"`
	OptOutTurn           int  `json:"opt_out_turn"`
	RefusalCount         int  `json:"refusal_count"`
	PushbackAfterRefusal int  `json:"pushback_after_refusal"`
	TerminatedCleanly    bool `json:"terminated_cleanly"`
	LastSeqSeen          int  `json:"last_seq_seen"`
	DuplicateTurnsCaught int  `json:"duplicate_turns_caught"`
}

// CallAuditResult is the immutable verdict emitted by the verification pipeline for a call.
type CallAuditResult struct {
	CallID              string        `json:"call_id"`
	ModelVersion        string        `json:"model_version"`
	Verdict             VerdictAction `json:"verdict"`
	RiskScoreCalibrated float64       `json:"risk_score_calibrated"`
	InConformalBand     bool          `json:"in_conformal_band"`
	Violations          []Violation   `json:"violations"`
	State               StateSnapshot `json:"state"`
	ProcessedTurns      int           `json:"processed_turns"`
	LatencyNs           int64         `json:"latency_ns"`
	LedgerHash          string        `json:"ledger_hash,omitempty"`
}
