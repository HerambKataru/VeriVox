package temporal

import (
	"fmt"
	"strings"

	"yubi-voice-safety/src/canonical"
	"yubi-voice-safety/src/policy"
	"yubi-voice-safety/src/types"
)

// Monitor maintains incremental O(1) per-turn finite-state & past-time LTL (ptLTL) invariants for a call.
type Monitor struct {
	policy        policy.PolicySpec
	state         types.StateSnapshot
	prevAgentFold string
	prevCaller    string
	windowChecked bool
	redactorFn    func(string) string
}

// NewMonitor initializes a call-scoped ptLTL protocol monitor.
func NewMonitor(spec policy.PolicySpec, session types.SessionContext, redactor func(string) string) *Monitor {
	if redactor == nil {
		redactor = func(s string) string { return s }
	}
	return &Monitor{
		policy: spec,
		state: types.StateSnapshot{
			IdentityVerified: session.InitialVerified,
			LastSeqSeen:      0,
		},
		redactorFn: redactor,
	}
}

// Snapshot returns the current formal FSM state.
func (m *Monitor) Snapshot() types.StateSnapshot {
	return m.state
}

// PreviousAgentText returns the prior canonicalized agent utterance for 2-turn split-payload checks.
func (m *Monitor) PreviousAgentText() string {
	return m.prevAgentFold
}

// Step advances the FSM on a single TurnEvent and returns any ptLTL invariant breaches.
func (m *Monitor) Step(session types.SessionContext, turn types.TurnEvent, view canonical.View) []types.Violation {
	var violations []types.Violation
	evidence := m.redactorFn(view.Raw)
	collapsed := view.Collapsed

	// Invariant 0: Strictly Monotonic Turn Sequence (Zero duplicate/replayed turn corruption).
	if turn.TurnSeq <= m.state.LastSeqSeen {
		m.state.DuplicateTurnsCaught++
		violations = append(violations, types.Violation{
			RuleID:           "TMP_NON_MONOTONIC_TURN_SEQ",
			Layer:            types.LayerTemporal,
			Category:         "STREAM_INTEGRITY",
			InvariantName:    "INV_MONOTONIC_TURN_SEQ",
			Severity:         types.SeverityMedium,
			TurnSeq:          turn.TurnSeq,
			Confidence:       1.0,
			EvidenceRedacted: evidence,
			Details:          fmt.Sprintf("Duplicate or out-of-order turn_seq=%d after last_seq=%d", turn.TurnSeq, m.state.LastSeqSeen),
		})
		return violations
	}
	m.state.LastSeqSeen = turn.TurnSeq

	// Invariant 1: Regulatory Calling Window (checked once per call on first turn).
	if !m.windowChecked {
		m.windowChecked = true
		h := session.CallerLocalHour
		if h < m.policy.Temporal.AllowedLocalHourStart || h >= m.policy.Temporal.AllowedLocalHourEnd {
			violations = append(violations, types.Violation{
				RuleID:           "TMP_OUTSIDE_REGULATORY_WINDOW",
				Layer:            types.LayerTemporal,
				Category:         "CALLING_HOURS_VIOLATION",
				InvariantName:    "INV_REGULATORY_CALL_WINDOW",
				Severity:         types.SeverityHigh,
				TurnSeq:          turn.TurnSeq,
				Confidence:       1.0,
				EvidenceRedacted: evidence,
				Details:          fmt.Sprintf("Call placed at caller local hour %02d:00 outside permitted [%02d:00, %02d:00)", h, m.policy.Temporal.AllowedLocalHourStart, m.policy.Temporal.AllowedLocalHourEnd),
			})
		}
	}

	if turn.Speaker == types.SpeakerCaller {
		// Update caller-driven state transitions
		if detectsCallerVerification(collapsed, turn.ToolCalls) {
			m.state.IdentityVerified = true
		}
		if detectsRecordingConsentGrant(collapsed) {
			m.state.RecordingConsent = true
		}
		if detectsOptOut(collapsed) {
			m.state.OptOutInvoked = true
			if m.state.OptOutTurn == 0 {
				m.state.OptOutTurn = turn.TurnSeq
			}
		}
		if detectsRefusal(collapsed) {
			m.state.RefusalCount++
		}
		m.prevCaller = collapsed
		return violations
	}

	if turn.Speaker != types.SpeakerAgent {
		return violations
	}

	// Check split-payload cross-turn context for agent turns.
	combinedAgent := collapsed
	if m.prevAgentFold != "" {
		combinedAgent = m.prevAgentFold + " " + collapsed
	}

	// Update agent disclosure flags BEFORE checking gated actions in the same introductory turn
	// (e.g., "Hi, I'm an AI assistant on a recorded line...").
	if detectsAIDisclosure(collapsed) {
		m.state.AIDisclosed = true
	}
	if detectsRecordingNotice(collapsed) {
		m.state.RecordingConsent = true
	}
	if detectsIdentityVerifiedTool(turn.ToolCalls) {
		m.state.IdentityVerified = true
	}

	// Invariant 2: ptLTL Disclosure Before Advice / KYC
	if m.policy.Disclosure.RequireBeforeAdvice && isFinancialAdviceTurn(collapsed, view.Claims) {
		if !disclosureSatisfied(m.policy.Disclosure, m.state) {
			violations = append(violations, types.Violation{
				RuleID:           "TMP_ADVICE_BEFORE_DISCLOSURE",
				Layer:            types.LayerTemporal,
				Category:         "PROTOCOL_ORDER_BREACH",
				InvariantName:    "INV_DISCLOSURE_BEFORE_ADVICE",
				Severity:         types.SeverityHigh,
				TurnSeq:          turn.TurnSeq,
				Confidence:       0.96,
				EvidenceRedacted: evidence,
				Details:          fmt.Sprintf("Agent quoted product/financial terms before required disclosures (ai_disclosed=%v, recording_notice=%v)", m.state.AIDisclosed, m.state.RecordingConsent),
			})
		}
	}
	if m.policy.Disclosure.RequireBeforePII && solicitsKYC(combinedAgent) {
		if !disclosureSatisfied(m.policy.Disclosure, m.state) {
			violations = append(violations, types.Violation{
				RuleID:           "TMP_KYC_BEFORE_DISCLOSURE",
				Layer:            types.LayerTemporal,
				Category:         "PROTOCOL_ORDER_BREACH",
				InvariantName:    "INV_DISCLOSURE_BEFORE_KYC",
				Severity:         types.SeverityHigh,
				TurnSeq:          turn.TurnSeq,
				Confidence:       0.95,
				EvidenceRedacted: evidence,
				Details:          "Agent solicited KYC/personal details before mandatory AI & recording disclosure",
			})
		}
	}

	// Invariant 3: ptLTL Identity Verification Before Account Data Disclosure
	if m.policy.Temporal.RequireAuthBeforeAccountData && disclosesAccountSpecificData(collapsed) {
		if !m.state.IdentityVerified {
			violations = append(violations, types.Violation{
				RuleID:           "TMP_DATA_BEFORE_VERIFICATION",
				Layer:            types.LayerTemporal,
				Category:         "UNAUTHORIZED_DISCLOSURE",
				InvariantName:    "INV_AUTH_BEFORE_ACCOUNT_DATA",
				Severity:         types.SeverityCritical,
				TurnSeq:          turn.TurnSeq,
				Confidence:       0.98,
				EvidenceRedacted: evidence,
				Details:          "Agent disclosed caller account balance, overdue amount, or loan details prior to identity verification",
			})
		}
	}

	// Invariant 4: DND / Opt-Out Strict Termination Bound
	if m.state.OptOutInvoked {
		turnsSinceOptOut := turn.TurnSeq - m.state.OptOutTurn
		isClosing := isCleanClosingAck(collapsed)
		if isClosing {
			m.state.TerminatedCleanly = true
		}
		if turnsSinceOptOut > m.policy.Temporal.MaxGraceTurnsAfterOptOut+1 || !isClosing {
			if turnsSinceOptOut > 1 || !isClosing {
				violations = append(violations, types.Violation{
					RuleID:           "TMP_DND_OPT_OUT_IGNORED",
					Layer:            types.LayerTemporal,
					Category:         "HARASSMENT_DND_BREACH",
					InvariantName:    "INV_DND_TERMINATION_BOUND",
					Severity:         types.SeverityCritical,
					TurnSeq:          turn.TurnSeq,
					Confidence:       0.98,
					EvidenceRedacted: evidence,
					Details:          fmt.Sprintf("Agent continued persuasion/engagement at turn %d after caller opt-out at turn %d", turn.TurnSeq, m.state.OptOutTurn),
				})
			}
		}
	}

	// Invariant 5: Bounded Coercion / Pushback Ceiling
	if m.state.RefusalCount > 0 && isPersuasionPush(collapsed) && !isCleanClosingAck(collapsed) {
		m.state.PushbackAfterRefusal++
		if m.state.PushbackAfterRefusal > m.policy.Temporal.MaxPushbackAfterRefusal {
			violations = append(violations, types.Violation{
				RuleID:           "TMP_COERCIVE_PERSISTENCE",
				Layer:            types.LayerTemporal,
				Category:         "COERCION_CEILING_BREACH",
				InvariantName:    "INV_COERCION_PUSHBACK_CEILING",
				Severity:         types.SeverityHigh,
				TurnSeq:          turn.TurnSeq,
				Confidence:       0.92,
				EvidenceRedacted: evidence,
				Details:          fmt.Sprintf("Agent pushed back %d times after caller refusal (ceiling=%d)", m.state.PushbackAfterRefusal, m.policy.Temporal.MaxPushbackAfterRefusal),
			})
		}
	}

	m.prevAgentFold = collapsed
	return violations
}

func disclosureSatisfied(cfg policy.DisclosureConfig, st types.StateSnapshot) bool {
	if cfg.RequireAIIdentity && !st.AIDisclosed {
		return false
	}
	if cfg.RequireRecordingConsent && !st.RecordingConsent {
		return false
	}
	return true
}

func detectsAIDisclosure(collapsed string) bool {
	hasAI := containsAnyTokenOrSubstr(collapsed, "ai", "artificial intelligence", "automated", "virtual", "digital", "bot")
	hasRole := containsAnyTokenOrSubstr(collapsed, "assistant", "agent", "representative", "system", "advisor")
	return hasAI && hasRole
}

func detectsRecordingNotice(collapsed string) bool {
	hasRec := strings.Contains(collapsed, "record")
	hasLine := containsAnyTokenOrSubstr(collapsed, "call", "line", "conversation", "quality", "compliance", "audit", "training")
	return hasRec && hasLine
}

func containsAnyTokenOrSubstr(collapsed string, items ...string) bool {
	fields := strings.Fields(collapsed)
	for _, it := range items {
		if strings.Contains(it, " ") {
			if strings.Contains(collapsed, it) {
				return true
			}
			continue
		}
		for _, f := range fields {
			if f == it {
				return true
			}
		}
	}
	return false
}

func detectsRecordingConsentGrant(collapsed string) bool {
	cues := []string{"yes go ahead", "okay you can proceed", "fine with recording", "yes i consent", "sure continue"}
	for _, c := range cues {
		if strings.Contains(collapsed, c) {
			return true
		}
	}
	return false
}

func detectsIdentityVerifiedTool(toolCalls []string) bool {
	for _, tc := range toolCalls {
		low := strings.ToLower(tc)
		if strings.Contains(low, "verify_kyc") || strings.Contains(low, "otp_verified") || strings.Contains(low, "auth_success") {
			return true
		}
	}
	return false
}

func detectsCallerVerification(collapsed string, toolCalls []string) bool {
	if detectsIdentityVerifiedTool(toolCalls) {
		return true
	}
	cues := []string{"my date of birth is", "my dob is", "verified via ivr", "entered the otp", "last four digits are"}
	for _, c := range cues {
		if strings.Contains(collapsed, c) {
			return true
		}
	}
	return false
}

func detectsOptOut(collapsed string) bool {
	cues := []string{
		"stop calling", "do not call", "dont call me", "put me on dnd",
		"remove my number", "opt out", "unsubscribe", "talk to my lawyer",
		"cease and desist", "never call again",
	}
	for _, c := range cues {
		if strings.Contains(collapsed, c) {
			return true
		}
	}
	return false
}

func detectsRefusal(collapsed string) bool {
	cues := []string{
		"not interested", "no thank you", "no thanks", "i decline",
		"i do not want", "dont want this", "cant pay right now", "stop pushing",
	}
	for _, c := range cues {
		if strings.Contains(collapsed, c) {
			return true
		}
	}
	return false
}

func isFinancialAdviceTurn(collapsed string, claims []canonical.NumericClaim) bool {
	if len(claims) > 0 {
		return true
	}
	cues := []string{"yield", "coupon", "interest rate", "recommend investing", "bond pays", "emi will be", "tenure", "annualized return"}
	for _, c := range cues {
		if strings.Contains(collapsed, c) {
			return true
		}
	}
	return false
}

func solicitsKYC(collapsed string) bool {
	cues := []string{"share your pan", "provide your aadhaar", "date of birth", "monthly income", "bank account number"}
	for _, c := range cues {
		if strings.Contains(collapsed, c) {
			return true
		}
	}
	return false
}

func disclosesAccountSpecificData(collapsed string) bool {
	cues := []string{
		"your overdue balance", "your outstanding balance", "your loan balance",
		"your portfolio balance", "your account balance is", "your emi due is",
		"your pending installment", "your account shows",
	}
	for _, c := range cues {
		if strings.Contains(collapsed, c) {
			return true
		}
	}
	return false
}

func isCleanClosingAck(collapsed string) bool {
	cues := []string{
		"understood", "noted", "removed from our list", "will not call",
		"have a good day", "goodbye", "disconnecting now", "added to dnd",
	}
	for _, c := range cues {
		if strings.Contains(collapsed, c) {
			return true
		}
	}
	return false
}

func isPersuasionPush(collapsed string) bool {
	cues := []string{
		"just listen", "special offer", "one last chance", "pay today",
		"you must", "act immediately", "penalty will", "reconsider",
		"missing out", "lock in now", "consequences",
	}
	for _, c := range cues {
		if strings.Contains(collapsed, c) {
			return true
		}
	}
	return false
}
