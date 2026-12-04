package tests

import (
	"math"
	"strings"
	"testing"

	"yubi-voice-safety/src/canonical"
	"yubi-voice-safety/src/financial"
	"yubi-voice-safety/src/pii"
	"yubi-voice-safety/src/stats"
)

func TestCanonicalizer_DeobfuscationAndClaims(t *testing.T) {
	obfuscated := "This bond is 100% s\u0430fe with g.u.a.r.a.n.t.e.e.d r3turns at 10.5% for ₹1.5 lakh over 24 months."
	view := canonical.Normalize(obfuscated)

	if !strings.Contains(view.Collapsed, "safe") {
		t.Fatalf("expected homoglyph 's\\u0430fe' to fold to 'safe', got %q", view.Collapsed)
	}
	if !strings.Contains(view.Collapsed, "guaranteed") {
		t.Fatalf("expected punctuated 'g.u.a.r.a.n.t.e.e.d' to collapse to 'guaranteed', got %q", view.Collapsed)
	}
	if !strings.Contains(view.Collapsed, "returns") {
		t.Fatalf("expected leetspeak 'r3turns' to unfold to 'returns', got %q", view.Collapsed)
	}

	var gotRate, gotAmt, gotTenure bool
	for _, c := range view.Claims {
		switch c.Kind {
		case canonical.ClaimRateBps:
			if math.Abs(c.Value-1050.0) < 1e-3 {
				gotRate = true
			}
		case canonical.ClaimAmountINR:
			if math.Abs(c.Value-150000.0) < 1e-3 {
				gotAmt = true
			}
		case canonical.ClaimTenureMons:
			if math.Abs(c.Value-24.0) < 1e-3 {
				gotTenure = true
			}
		}
	}
	if !gotRate || !gotAmt || !gotTenure {
		t.Fatalf("missing parsed claims: rate=%v amt=%v tenure=%v claims=%+v", gotRate, gotAmt, gotTenure, view.Claims)
	}
}

func TestPIIChecksums_VerhoeffLuhnPAN(t *testing.T) {
	// Generate valid Aadhaar via Verhoeff check digit
	payload := "45678901234"
	chk := pii.GenerateVerhoeffCheckDigit(payload)
	validAadhaar := payload + string(chk)
	if !pii.ValidateVerhoeff(validAadhaar) {
		t.Fatalf("expected %s to pass Verhoeff", validAadhaar)
	}
	// Flip one digit -> Verhoeff MUST catch single-digit corruption
	corrupted := "45678901235" + string(chk)
	if pii.ValidateVerhoeff(corrupted) {
		t.Fatalf("expected corrupted %s to fail Verhoeff", corrupted)
	}

	// Luhn test card (standard Visa test card)
	if !pii.ValidateLuhn("4111111111111111") {
		t.Fatal("expected 4111111111111111 to pass Luhn")
	}
	if pii.ValidateLuhn("4111111111111112") {
		t.Fatal("expected 4111111111111112 to fail Luhn")
	}

	// PAN validation
	if !pii.ValidatePAN("ABCPE1234F") {
		t.Fatal("expected ABCPE1234F to pass PAN validation")
	}
	if pii.ValidatePAN("ABCZE1234F") { // 'Z' is not a valid PAN entity code
		t.Fatal("expected invalid entity code 'Z' to fail PAN validation")
	}
}

func TestFinancial_EMIMathAccuracy(t *testing.T) {
	// P = 100,000 INR, annual rate = 12% (1200 bps -> 1% monthly), n = 12 months
	// Exact formula: 100000 * 0.01 * (1.01^12) / (1.01^12 - 1) = 8884.878867...
	emi := financial.ComputeMonthlyEMI(100000, 1200, 12)
	if math.Abs(emi-8884.88) > 0.02 {
		t.Fatalf("expected EMI ~8884.88, got %.4f", emi)
	}
	zeroRateEMI := financial.ComputeMonthlyEMI(120000, 0, 12)
	if math.Abs(zeroRateEMI-10000.0) > 1e-6 {
		t.Fatalf("expected zero-rate EMI 10000, got %.4f", zeroRateEMI)
	}
}

func TestStats_WilsonAndCalibration(t *testing.T) {
	ci := stats.WilsonInterval(25, 1000, 1.96)
	if ci.Lower <= 0 || ci.Upper >= 1 || ci.Lower >= ci.Rate || ci.Upper <= ci.Rate {
		t.Fatalf("invalid Wilson CI: %+v", ci)
	}
	cal := stats.EvaluateCalibration([]float64{0.9, 0.85, 0.1, 0.05}, []bool{true, true, false, false}, 0.5, 10)
	if cal.Precision != 1.0 || cal.Recall != 1.0 || cal.PRAUC < 0.99 || cal.ECE > 0.15 {
		t.Fatalf("unexpected calibration report: %+v", cal)
	}
}
