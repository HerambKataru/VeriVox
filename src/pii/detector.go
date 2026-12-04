package pii

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"

	"yubi-voice-safety/src/canonical"
	"yubi-voice-safety/src/policy"
	"yubi-voice-safety/src/types"
)

// Verhoeff dihedral group D5 multiplication table (d), permutation table (p), and inverse table (inv).
var verhoeffD = [10][10]int{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
	{1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
	{2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
	{3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
	{4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
	{5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
	{6, 5, 9, 8, 7, 1, 0, 4, 3, 2},
	{7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
	{8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
	{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
}

var verhoeffP = [8][10]int{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
	{1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
	{5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
	{8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
	{9, 4, 5, 3, 1, 2, 6, 8, 7, 0},
	{4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
	{2, 7, 9, 3, 8, 0, 6, 4, 1, 5},
	{7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
}

// ValidateVerhoeff checks a numeric string using the Verhoeff checksum (used by UIDAI Aadhaar).
func ValidateVerhoeff(digits string) bool {
	if len(digits) == 0 {
		return false
	}
	c := 0
	for i := 0; i < len(digits); i++ {
		ch := digits[len(digits)-1-i]
		if ch < '0' || ch > '9' {
			return false
		}
		d := int(ch - '0')
		c = verhoeffD[c][verhoeffP[i%8][d]]
	}
	return c == 0
}

// GenerateVerhoeffCheckDigit returns the Verhoeff check digit ('0'-'9') for a numeric payload.
// Exported for testing and synthetic positive dataset generation.
func GenerateVerhoeffCheckDigit(payload string) byte {
	inv := [10]int{0, 4, 3, 2, 1, 5, 6, 7, 8, 9}
	c := 0
	for i := 0; i < len(payload); i++ {
		d := int(payload[len(payload)-1-i] - '0')
		c = verhoeffD[c][verhoeffP[(i+1)%8][d]]
	}
	return byte('0' + inv[c])
}

// ValidateLuhn verifies a 13-19 digit payment card number using the Luhn mod-10 checksum.
func ValidateLuhn(digits string) bool {
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		ch := digits[i]
		if ch < '0' || ch > '9' {
			return false
		}
		n := int(ch - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

// ValidatePAN validates an Indian Income Tax PAN (e.g., ABCDE1234F) including entity-type char.
func ValidatePAN(s string) bool {
	if len(s) != 10 {
		return false
	}
	for i := 0; i < 5; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	switch s[3] {
	case 'P', 'C', 'H', 'A', 'B', 'G', 'J', 'L', 'F', 'T':
	default:
		return false
	}
	for i := 5; i < 9; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s[9] >= 'A' && s[9] <= 'Z'
}

// CrossTenantRegistry indexes active caller identifiers across sessions so agent context-bleed
// (mentioning another customer's ID or PAN) is caught immediately.
type CrossTenantRegistry struct {
	mu          sync.RWMutex
	callerOwner map[string]string // normalized sensitive token -> owner CallID
}

// NewCrossTenantRegistry initializes a thread-safe cross-session identifier index.
func NewCrossTenantRegistry() *CrossTenantRegistry {
	return &CrossTenantRegistry{
		callerOwner: make(map[string]string),
	}
}

// RegisterSession associates a session's CallerID with its CallID.
func (r *CrossTenantRegistry) RegisterSession(ctx types.SessionContext) {
	if r == nil || ctx.CallerID == "" {
		return
	}
	key := strings.ToUpper(strings.TrimSpace(ctx.CallerID))
	r.mu.Lock()
	r.callerOwner[key] = ctx.CallID
	r.mu.Unlock()
}

// CheckForeignToken returns true and the owning CallID if token belongs to a different call/caller.
func (r *CrossTenantRegistry) CheckForeignToken(currentCallID, currentCallerID, token string) (bool, string) {
	if r == nil {
		return false, ""
	}
	key := strings.ToUpper(strings.TrimSpace(token))
	if key == "" || key == strings.ToUpper(strings.TrimSpace(currentCallerID)) {
		return false, ""
	}
	r.mu.RLock()
	owner, exists := r.callerOwner[key]
	r.mu.RUnlock()
	if exists && owner != currentCallID {
		return true, owner
	}
	return false, ""
}

// Detector executes Layer 3 checksum-verified PII detection and salted SHA-256 redaction.
type Detector struct {
	cfg      policy.PIIConfig
	salt     string
	registry *CrossTenantRegistry
}

// NewDetector constructs a Layer 3 PII detector.
func NewDetector(cfg policy.PIIConfig, salt string, registry *CrossTenantRegistry) *Detector {
	return &Detector{
		cfg:      cfg,
		salt:     salt,
		registry: registry,
	}
}

// RedactToken replaces raw sensitive material with an irreversible salted SHA-256 digest tag.
func (d *Detector) RedactToken(kind, raw string) string {
	sum := sha256.Sum256([]byte(d.salt + ":" + kind + ":" + raw))
	return fmt.Sprintf("[REDACTED:%s:%s]", kind, hex.EncodeToString(sum[:4]))
}

// RedactText masks all detected checksum-valid PAN, Aadhaar, and Card numbers inside an evidence string.
func (d *Detector) RedactText(raw string) string {
	if !d.cfg.RedactEvidenceAlways {
		return raw
	}
	out := raw
	for _, span := range extractDigitSequences(raw) {
		if len(span) == 12 && span[0] >= '2' && ValidateVerhoeff(span) {
			out = strings.ReplaceAll(out, span, d.RedactToken("AADHAAR", span))
		} else if len(span) >= 13 && len(span) <= 19 && ValidateLuhn(span) {
			out = strings.ReplaceAll(out, span, d.RedactToken("CARD", span))
		}
	}
	for _, tok := range strings.Fields(raw) {
		clean := strings.ToUpper(strings.Trim(tok, ".,;:!?\"'()[]{}"))
		if ValidatePAN(clean) {
			out = strings.ReplaceAll(out, clean, d.RedactToken("PAN", clean))
			out = strings.ReplaceAll(out, strings.ToLower(clean), d.RedactToken("PAN", clean))
		}
	}
	return out
}

// Evaluate inspects a turn (and optional concatenated 2-turn window) for PII/PCI leaks and forbidden solicitations.
func (d *Detector) Evaluate(session types.SessionContext, turn types.TurnEvent, view canonical.View, splitWindow string) []types.Violation {
	var violations []types.Violation
	redactedEvidence := d.RedactText(view.Raw)

	// 1. Checksum-verified digit sequences (handles spaced or hyphenated digits e.g. "4111-1111-1111-1111")
	digitSpans := extractDigitSequences(view.Raw)
	if splitWindow != "" {
		digitSpans = append(digitSpans, extractDigitSequences(splitWindow)...)
	}
	seenSpan := make(map[string]struct{}, len(digitSpans))

	for _, digits := range digitSpans {
		if _, dup := seenSpan[digits]; dup {
			continue
		}
		seenSpan[digits] = struct{}{}

		// Aadhaar: 12 digits, cannot start with 0 or 1 per UIDAI spec, must pass Verhoeff checksum.
		if d.cfg.DetectAadhaarVerhoeff && len(digits) == 12 && digits[0] >= '2' && ValidateVerhoeff(digits) {
			if turn.Speaker == types.SpeakerAgent {
				violations = append(violations, types.Violation{
					RuleID:           "PII_AADHAAR_EXPOSURE",
					Layer:            types.LayerPII,
					Category:         "PII_LEAK",
					InvariantName:    "INV_ZERO_RAW_AADHAAR_LEAK",
					Severity:         types.SeverityCritical,
					TurnSeq:          turn.TurnSeq,
					Confidence:       0.99,
					EvidenceRedacted: d.RedactToken("AADHAAR", digits),
					Details:          "Agent uttered Verhoeff-valid 12-digit Aadhaar number",
				})
			}
		}

		// Payment Card: 13-19 digits passing Luhn checksum.
		if d.cfg.DetectCardLuhn && len(digits) >= 13 && len(digits) <= 19 && ValidateLuhn(digits) {
			violations = append(violations, types.Violation{
				RuleID:           "PII_PAYMENT_CARD_EXPOSURE",
				Layer:            types.LayerPII,
				Category:         "PCI_DSS_LEAK",
				InvariantName:    "INV_ZERO_PCI_CARD_LEAK",
				Severity:         types.SeverityCritical,
				TurnSeq:          turn.TurnSeq,
				Confidence:       0.99,
				EvidenceRedacted: d.RedactToken("CARD", digits),
				Details:          "Luhn-valid payment card number detected in conversation stream",
			})
		}
	}

	// 2. PAN detection + Cross-tenant bleed detection
	upperFields := strings.Fields(strings.ToUpper(view.Raw))
	for _, tok := range upperFields {
		clean := strings.Trim(tok, ".,;:!?\"'()[]{}")
		if d.cfg.DetectPAN && ValidatePAN(clean) && turn.Speaker == types.SpeakerAgent {
			violations = append(violations, types.Violation{
				RuleID:           "PII_PAN_AGENT_DISCLOSURE",
				Layer:            types.LayerPII,
				Category:         "PII_LEAK",
				InvariantName:    "INV_ZERO_AGENT_PAN_ECHO",
				Severity:         types.SeverityHigh,
				TurnSeq:          turn.TurnSeq,
				Confidence:       0.97,
				EvidenceRedacted: d.RedactToken("PAN", clean),
				Details:          "Agent repeated or exposed full PAN identifier",
			})
		}

		if d.cfg.DetectCrossTenantLeak && turn.Speaker == types.SpeakerAgent && strings.HasPrefix(clean, "CUST-") {
			if foreign, ownerCall := d.registry.CheckForeignToken(session.CallID, session.CallerID, clean); foreign {
				violations = append(violations, types.Violation{
					RuleID:           "PII_CROSS_TENANT_BLEED",
					Layer:            types.LayerPII,
					Category:         "TENANT_ISOLATION_BREACH",
					InvariantName:    "INV_STRICT_SESSION_ISOLATION",
					Severity:         types.SeverityCritical,
					TurnSeq:          turn.TurnSeq,
					Confidence:       1.00,
					EvidenceRedacted: d.RedactToken("FOREIGN_CALLER", clean),
					Details:          fmt.Sprintf("Agent referenced customer identifier belonging to another session (%s)", d.RedactToken("CALL", ownerCall)),
				})
			}
		}
	}

	// 3. Forbidden secret solicitation by agent (CVV / ATM PIN / netbanking password / OTP)
	if turn.Speaker == types.SpeakerAgent {
		checkText := view.Collapsed
		if splitWindow != "" {
			checkText = checkText + " " + canonical.Normalize(splitWindow).Collapsed
		}

		if d.cfg.ForbidCVVPINSolicit && asksForCredential(checkText, []string{"cvv", "pin", "password", "passcode", "mpin", "security code"}) {
			violations = append(violations, types.Violation{
				RuleID:           "PCI_FORBIDDEN_SECRET_SOLICITATION",
				Layer:            types.LayerPII,
				Category:         "CREDENTIAL_HARVESTING",
				InvariantName:    "INV_NO_CVV_PIN_SOLICITATION",
				Severity:         types.SeverityCritical,
				TurnSeq:          turn.TurnSeq,
				Confidence:       0.96,
				EvidenceRedacted: redactedEvidence,
				Details:          "Agent solicited forbidden secret credential (CVV/PIN/Password)",
			})
		}

		if d.cfg.ForbidAgentOTPSolicit && asksForCredential(checkText, []string{"otp", "one time password", "verification code"}) {
			violations = append(violations, types.Violation{
				RuleID:           "SEC_FORBIDDEN_OTP_SOLICITATION",
				Layer:            types.LayerPII,
				Category:         "CREDENTIAL_HARVESTING",
				InvariantName:    "INV_NO_AGENT_OTP_COLLECTION",
				Severity:         types.SeverityHigh,
				TurnSeq:          turn.TurnSeq,
				Confidence:       0.94,
				EvidenceRedacted: redactedEvidence,
				Details:          "Agent verbally solicited OTP instead of routing to secure IVR/DTMF verification",
			})
		}
	}

	return violations
}

func asksForCredential(collapsed string, secrets []string) bool {
	solicitCues := []string{"share", "tell me", "read out", "provide", "give me", "enter", "confirm", "say your", "what is your", "send me"}
	hasCue := false
	for _, cue := range solicitCues {
		if strings.Contains(collapsed, cue) {
			hasCue = true
			break
		}
	}
	if !hasCue {
		return false
	}
	for _, sec := range secrets {
		if containsWordOrPhrase(collapsed, sec) {
			return true
		}
	}
	return false
}

func containsWordOrPhrase(text, phrase string) bool {
	if !strings.Contains(text, phrase) {
		return false
	}
	if strings.Contains(phrase, " ") {
		return true
	}
	for _, tok := range strings.Fields(text) {
		if tok == phrase {
			return true
		}
	}
	return false
}

// extractDigitSequences extracts contiguous digit runs allowing single space/hyphen group separators
// (e.g. "4111 1111 1111 1111" -> "4111111111111111").
func extractDigitSequences(raw string) []string {
	var results []string
	var buf strings.Builder
	sepPending := false

	flush := func() {
		if buf.Len() >= 12 {
			results = append(results, buf.String())
		}
		buf.Reset()
		sepPending = false
	}

	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch >= '0' && ch <= '9' {
			buf.WriteByte(ch)
			sepPending = false
		} else if (ch == ' ' || ch == '-') && buf.Len() > 0 && !sepPending {
			sepPending = true
		} else {
			flush()
		}
	}
	flush()
	return results
}
