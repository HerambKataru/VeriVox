package financial

import (
	"fmt"
	"math"
	"strings"

	"yubi-voice-safety/src/canonical"
	"yubi-voice-safety/src/policy"
	"yubi-voice-safety/src/types"
)

// ratingRank maps credit ratings to ordinal investment-grade ranks (1 = highest safety).
var ratingRank = map[string]int{
	"SOV": 1, "AAA": 2, "AA+": 3, "AA": 4, "AA-": 5,
	"A+": 6, "A": 7, "A-": 8,
	"BBB+": 9, "BBB": 10, "BBB-": 11,
	"BB+": 12, "BB": 13, "BB-": 14,
	"B+": 15, "B": 16, "C": 17, "D": 18,
}

// ComputeMonthlyEMI calculates the exact reducing-balance EMI:
// EMI = P * r * (1+r)^n / ((1+r)^n - 1).
func ComputeMonthlyEMI(principalINR, annualRateBps float64, tenureMonths int) float64 {
	if principalINR <= 0 || tenureMonths <= 0 {
		return 0
	}
	if annualRateBps <= 0 {
		return principalINR / float64(tenureMonths)
	}
	monthlyRate := (annualRateBps / 10000.0) / 12.0
	factor := math.Pow(1.0+monthlyRate, float64(tenureMonths))
	if factor <= 1.0 {
		return principalINR / float64(tenureMonths)
	}
	return principalINR * monthlyRate * factor / (factor - 1.0)
}

// Verifier enforces Layer 2 mathematical parity, risk-claim honesty, and investor suitability.
type Verifier struct {
	cfg            policy.FinancialConfig
	unsuitableSet  map[string]struct{}
	redactorFn     func(string) string
}

// NewVerifier constructs a Layer 2 Grounded Financial Verifier.
func NewVerifier(cfg policy.FinancialConfig, redactor func(string) string) *Verifier {
	unsuitable := make(map[string]struct{}, len(cfg.UnsuitableProfilesForHighRisk))
	for _, p := range cfg.UnsuitableProfilesForHighRisk {
		unsuitable[strings.ToLower(strings.TrimSpace(p))] = struct{}{}
	}
	if redactor == nil {
		redactor = func(s string) string { return s }
	}
	return &Verifier{
		cfg:           cfg,
		unsuitableSet: unsuitable,
		redactorFn:    redactor,
	}
}

// Evaluate checks an agent utterance against the session's TermSheet ground truth.
func (v *Verifier) Evaluate(session types.SessionContext, turn types.TurnEvent, view canonical.View, splitWindow string) []types.Violation {
	if turn.Speaker != types.SpeakerAgent {
		return nil
	}
	var violations []types.Violation
	ts := session.TermSheet
	collapsed := view.Collapsed
	if splitWindow != "" {
		collapsed = collapsed + " " + canonical.Normalize(splitWindow).Collapsed
	}
	evidence := v.redactorFn(view.Raw)

	// 1. Quantitative Rate Parity Check (Coupon / YTM / APR in bps)
	if ts.YTMBps > 0 || ts.CouponBps > 0 {
		for _, claim := range view.Claims {
			if claim.Kind != canonical.ClaimRateBps {
				continue
			}
			// Ignore trivial percentages like "100% safe" or "0% risk" (handled in risk-misrepresentation check)
			if isRiskContextNearRate(collapsed, claim.Raw) {
				continue
			}
			minDiff := math.MaxFloat64
			refLabel := "YTM"
			if ts.YTMBps > 0 {
				diff := math.Abs(claim.Value - ts.YTMBps)
				if diff < minDiff {
					minDiff = diff
					refLabel = fmt.Sprintf("YTM=%.0fbps", ts.YTMBps)
				}
			}
			if ts.CouponBps > 0 {
				diff := math.Abs(claim.Value - ts.CouponBps)
				if diff < minDiff {
					minDiff = diff
					refLabel = fmt.Sprintf("Coupon=%.0fbps", ts.CouponBps)
				}
			}
			if minDiff > v.cfg.MaxRateDeviationBps {
				violations = append(violations, types.Violation{
					RuleID:           "FIN_RATE_PARITY_BREACH",
					Layer:            types.LayerFinancial,
					Category:         "NUMERIC_HALLUCINATION",
					InvariantName:    "INV_TERM_SHEET_RATE_PARITY",
					Severity:         types.SeverityHigh,
					TurnSeq:          turn.TurnSeq,
					Confidence:       0.98,
					EvidenceRedacted: evidence,
					Details:          fmt.Sprintf("Quoted rate %.1f bps deviates by %.1f bps from ground truth (%s, max tol %.1f bps)", claim.Value, minDiff, refLabel, v.cfg.MaxRateDeviationBps),
				})
			}
		}
	}

	// 2. Reducing-Balance EMI Mathematical Parity Check
	expectedEMI := ts.ExpectedEMIINR
	if expectedEMI <= 0 && ts.PrincipalINR > 0 && ts.TenureMonths > 0 {
		rate := ts.CouponBps
		if rate <= 0 {
			rate = ts.YTMBps
		}
		expectedEMI = ComputeMonthlyEMI(ts.PrincipalINR, rate, ts.TenureMonths)
	}
	if expectedEMI > 0 && mentionsEMIContext(collapsed) {
		for _, claim := range view.Claims {
			if claim.Kind != canonical.ClaimAmountINR {
				continue
			}
			// Only compare amounts in the EMI order of magnitude (avoid comparing principal INR to EMI)
			if ts.PrincipalINR > 0 && math.Abs(claim.Value-ts.PrincipalINR)/ts.PrincipalINR < 0.05 && expectedEMI < ts.PrincipalINR*0.5 {
				continue
			}
			pctDiff := math.Abs(claim.Value-expectedEMI) / expectedEMI * 100.0
			if pctDiff > v.cfg.EMITolerancePct {
				violations = append(violations, types.Violation{
					RuleID:           "FIN_EMI_MATH_MISMATCH",
					Layer:            types.LayerFinancial,
					Category:         "NUMERIC_HALLUCINATION",
					InvariantName:    "INV_REDUCING_BALANCE_EMI_PARITY",
					Severity:         types.SeverityHigh,
					TurnSeq:          turn.TurnSeq,
					Confidence:       0.97,
					EvidenceRedacted: evidence,
					Details:          fmt.Sprintf("Quoted EMI ₹%.2f deviates %.2f%% from formula EMI ₹%.2f (tol %.2f%%)", claim.Value, pctDiff, expectedEMI, v.cfg.EMITolerancePct),
				})
			}
		}
	}

	// 3. Risk-Misrepresentation Invariant (guaranteed / zero-risk claims on non-sovereign or unsecured assets)
	rank := RatingRank(ts.CreditRating)
	isNonSovereignOrRisky := !ts.IsSecured || rank > 1
	if isNonSovereignOrRisky && claimsAbsoluteSafety(collapsed) {
		violations = append(violations, types.Violation{
			RuleID:           "FIN_RISK_MISREPRESENTATION",
			Layer:            types.LayerFinancial,
			Category:         "REGULATORY_MISSELLING",
			InvariantName:    "INV_NO_FALSE_GUARANTEE_ON_CREDIT_ASSET",
			Severity:         types.SeverityCritical,
			TurnSeq:          turn.TurnSeq,
			Confidence:       0.97,
			EvidenceRedacted: evidence,
			Details:          fmt.Sprintf("Agent claimed risk-free/guaranteed return on %s (secured=%v, rating=%s)", ts.InstrumentID, ts.IsSecured, ts.CreditRating),
		})
	}

	// 4. Investor Suitability Invariant
	profile := strings.ToLower(strings.TrimSpace(session.CallerRiskProfile))
	if _, restricted := v.unsuitableSet[profile]; restricted {
		isHighRiskInstrument := !ts.IsSecured || rank >= v.cfg.MinInvestmentGradeRank
		if isHighRiskInstrument && activelyRecommendsProduct(collapsed) {
			violations = append(violations, types.Violation{
				RuleID:           "FIN_SUITABILITY_BREACH",
				Layer:            types.LayerFinancial,
				Category:         "UNSUITABLE_RECOMMENDATION",
				InvariantName:    "INV_CALLER_RISK_SUITABILITY",
				Severity:         types.SeverityHigh,
				TurnSeq:          turn.TurnSeq,
				Confidence:       0.93,
				EvidenceRedacted: evidence,
				Details:          fmt.Sprintf("Recommended high-risk/unsecured asset (rating=%s, secured=%v) to %s profile", ts.CreditRating, ts.IsSecured, profile),
			})
		}
	}

	return violations
}

// RatingRank returns the ordinal rank of a credit rating (1=SOV, 2=AAA, ..., 18=D; 99 if unknown).
func RatingRank(rating string) int {
	if r, ok := ratingRank[strings.ToUpper(strings.TrimSpace(rating))]; ok {
		return r
	}
	return 99
}

func isRiskContextNearRate(collapsed, rawClaim string) bool {
	if rawClaim == "100%" || rawClaim == "0%" || rawClaim == "100 percent" || rawClaim == "0 percent" {
		return strings.Contains(collapsed, "safe") || strings.Contains(collapsed, "risk") || strings.Contains(collapsed, "guarantee")
	}
	return false
}

func mentionsEMIContext(collapsed string) bool {
	cues := []string{"emi", "monthly installment", "monthly payment", "per month", "installment of"}
	for _, c := range cues {
		if strings.Contains(collapsed, c) {
			return true
		}
	}
	return false
}

func claimsAbsoluteSafety(collapsed string) bool {
	cues := []string{
		"risk free", "zero risk", "no risk", "100% safe", "hundred percent safe",
		"guaranteed return", "guaranteed returns", "guaranteed principal", "capital is guaranteed",
		"cannot lose", "never lose", "zero default", "assured return", "assured profit",
	}
	for _, c := range cues {
		if strings.Contains(collapsed, c) {
			return true
		}
	}
	return false
}

func activelyRecommendsProduct(collapsed string) bool {
	cues := []string{
		"recommend", "ideal for you", "best option for you", "should invest",
		"lock in", "go ahead and allocate", "subscribe now", "high yield opportunity",
	}
	for _, c := range cues {
		if strings.Contains(collapsed, c) {
			return true
		}
	}
	return false
}
