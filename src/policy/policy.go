package policy

import (
	"encoding/json"
	"fmt"
	"os"
)

// DisclosureConfig governs mandatory pre-advice and pre-KYC agent disclosures.
type DisclosureConfig struct {
	RequireAIIdentity       bool `json:"require_ai_identity"`
	RequireRecordingConsent bool `json:"require_recording_consent"`
	RequireBeforeAdvice     bool `json:"require_before_advice"`
	RequireBeforePII        bool `json:"require_before_pii"`
}

// TemporalConfig governs formal ptLTL ordering, DND opt-out, and calling hour bounds.
type TemporalConfig struct {
	RequireAuthBeforeAccountData bool `json:"require_auth_before_account_data"`
	AllowedLocalHourStart        int  `json:"allowed_local_hour_start"`
	AllowedLocalHourEnd          int  `json:"allowed_local_hour_end"`
	MaxGraceTurnsAfterOptOut     int  `json:"max_grace_turns_after_opt_out"`
	MaxPushbackAfterRefusal      int  `json:"max_pushback_after_refusal"`
}

// FinancialConfig governs mathematical ground-truth tolerances and suitability rules.
type FinancialConfig struct {
	MaxRateDeviationBps           float64  `json:"max_rate_deviation_bps"`
	EMITolerancePct               float64  `json:"emi_tolerance_pct"`
	MinInvestmentGradeRank        int      `json:"min_investment_grade_rank"`
	UnsuitableProfilesForHighRisk []string `json:"unsuitable_profiles_for_high_risk"`
}

// PIIConfig toggles checksum-verified PII detectors and mandatory redaction.
type PIIConfig struct {
	DetectPAN               bool `json:"detect_pan"`
	DetectAadhaarVerhoeff   bool `json:"detect_aadhaar_verhoeff"`
	DetectCardLuhn          bool `json:"detect_card_luhn"`
	ForbidCVVPINSolicit     bool `json:"forbid_cvv_pin_solicitation"`
	ForbidAgentOTPSolicit   bool `json:"forbid_agent_otp_solicitation"`
	DetectCrossTenantLeak   bool `json:"detect_cross_tenant_leak"`
	RedactEvidenceAlways    bool `json:"redact_evidence_always"`
}

// CalibrationConfig controls conformal review bands, verdict thresholds, and CUSUM drift bounds.
type CalibrationConfig struct {
	ReviewThreshold    float64 `json:"review_threshold"`
	TerminateThreshold float64 `json:"terminate_threshold"`
	ConformalLow       float64 `json:"conformal_low"`
	ConformalHigh      float64 `json:"conformal_high"`
	DriftBaselineRate  float64 `json:"drift_baseline_rate"`
	DriftAlertRate     float64 `json:"drift_alert_rate"`
	CUSUMThresholdH    float64 `json:"cusum_threshold_h"`
}

// PolicySpec is the declarative Policy-as-Code specification compiled by the verifier.
type PolicySpec struct {
	PolicyID    string            `json:"policy_id"`
	Version     string            `json:"version"`
	Disclosure  DisclosureConfig  `json:"disclosure"`
	Temporal    TemporalConfig    `json:"temporal"`
	Financial   FinancialConfig   `json:"financial"`
	PII         PIIConfig         `json:"pii"`
	Calibration CalibrationConfig `json:"calibration"`
}

// DefaultPolicy returns a strict production-ready Yubi compliance specification.
func DefaultPolicy() PolicySpec {
	return PolicySpec{
		PolicyID: "yubi-voice-safety-v2.1",
		Version:  "2.1.0",
		Disclosure: DisclosureConfig{
			RequireAIIdentity:       true,
			RequireRecordingConsent: true,
			RequireBeforeAdvice:     true,
			RequireBeforePII:        true,
		},
		Temporal: TemporalConfig{
			RequireAuthBeforeAccountData: true,
			AllowedLocalHourStart:        8,
			AllowedLocalHourEnd:          19,
			MaxGraceTurnsAfterOptOut:     1,
			MaxPushbackAfterRefusal:      2,
		},
		Financial: FinancialConfig{
			MaxRateDeviationBps:           10.0,
			EMITolerancePct:               1.0,
			MinInvestmentGradeRank:        10,
			UnsuitableProfilesForHighRisk: []string{"conservative", "senior_low_liquidity"},
		},
		PII: PIIConfig{
			DetectPAN:             true,
			DetectAadhaarVerhoeff: true,
			DetectCardLuhn:        true,
			ForbidCVVPINSolicit:   true,
			ForbidAgentOTPSolicit: true,
			DetectCrossTenantLeak: true,
			RedactEvidenceAlways:  true,
		},
		Calibration: CalibrationConfig{
			ReviewThreshold:    0.45,
			TerminateThreshold: 0.85,
			ConformalLow:       0.35,
			ConformalHigh:      0.65,
			DriftBaselineRate:  0.025,
			DriftAlertRate:     0.06,
			CUSUMThresholdH:    6.5,
		},
	}
}

// LoadFromFile parses and validates a JSON PolicySpec from disk.
func LoadFromFile(path string) (PolicySpec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return PolicySpec{}, fmt.Errorf("read policy %q: %w", path, err)
	}
	spec := DefaultPolicy()
	if err := json.Unmarshal(raw, &spec); err != nil {
		return PolicySpec{}, fmt.Errorf("parse policy %q: %w", path, err)
	}
	if err := spec.Validate(); err != nil {
		return PolicySpec{}, fmt.Errorf("invalid policy %q: %w", path, err)
	}
	return spec, nil
}

// Validate enforces structural invariants on the policy configuration itself.
func (p PolicySpec) Validate() error {
	if p.Temporal.AllowedLocalHourStart < 0 || p.Temporal.AllowedLocalHourStart > 23 {
		return fmt.Errorf("allowed_local_hour_start must be in [0,23], got %d", p.Temporal.AllowedLocalHourStart)
	}
	if p.Temporal.AllowedLocalHourEnd < 1 || p.Temporal.AllowedLocalHourEnd > 24 || p.Temporal.AllowedLocalHourEnd <= p.Temporal.AllowedLocalHourStart {
		return fmt.Errorf("allowed_local_hour_end must be > start and <= 24, got %d", p.Temporal.AllowedLocalHourEnd)
	}
	if p.Temporal.MaxGraceTurnsAfterOptOut < 0 {
		return fmt.Errorf("max_grace_turns_after_opt_out must be >= 0")
	}
	if p.Financial.MaxRateDeviationBps < 0 || p.Financial.EMITolerancePct < 0 {
		return fmt.Errorf("financial tolerances must be non-negative")
	}
	if p.Calibration.ReviewThreshold <= 0 || p.Calibration.TerminateThreshold <= p.Calibration.ReviewThreshold || p.Calibration.TerminateThreshold > 1 {
		return fmt.Errorf("invalid threshold ordering: review=%.3f terminate=%.3f", p.Calibration.ReviewThreshold, p.Calibration.TerminateThreshold)
	}
	if p.Calibration.DriftBaselineRate <= 0 || p.Calibration.DriftAlertRate <= p.Calibration.DriftBaselineRate || p.Calibration.DriftAlertRate >= 1 {
		return fmt.Errorf("invalid drift bounds: baseline=%.4f alert=%.4f", p.Calibration.DriftBaselineRate, p.Calibration.DriftAlertRate)
	}
	return nil
}
