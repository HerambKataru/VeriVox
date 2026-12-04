package pipeline

// FriendlyRuleInfo provides plain-English titles and explanations for operational users
// alongside internal technical rule IDs.
type FriendlyRuleInfo struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	LayerLabel  string `json:"layer_label"`
}

var ruleInfoMap = map[string]FriendlyRuleInfo{
	"TMP_ADVICE_BEFORE_DISCLOSURE": {
		Title:       "Missing Opening Disclosure",
		Description: "Agent discussed loan or bond rates before stating it is an AI assistant on a recorded line.",
		LayerLabel:  "Call Flow Rules",
	},
	"TMP_KYC_BEFORE_DISCLOSURE": {
		Title:       "Asked Personal Info Too Early",
		Description: "Agent requested KYC or personal details before giving required AI and recording notices.",
		LayerLabel:  "Call Flow Rules",
	},
	"TMP_DATA_BEFORE_VERIFICATION": {
		Title:       "Shared Account Info Before Verification",
		Description: "Agent revealed account balance or overdue dues before verifying the caller's identity.",
		LayerLabel:  "Call Flow Rules",
	},
	"TMP_DND_OPT_OUT_IGNORED": {
		Title:       "Continued After Stop-Calling Request",
		Description: "Caller asked to stop calling or be placed on DND, but the agent kept pitching.",
		LayerLabel:  "Call Flow Rules",
	},
	"TMP_OUTSIDE_REGULATORY_WINDOW": {
		Title:       "Called Outside Permitted Hours",
		Description: "Call took place outside the allowed 8:00 AM to 7:00 PM local time window.",
		LayerLabel:  "Call Flow Rules",
	},
	"TMP_COERCIVE_PERSISTENCE": {
		Title:       "Too Many Pushbacks After Refusal",
		Description: "Agent kept pressuring the caller beyond the allowed limit after they said no.",
		LayerLabel:  "Call Flow Rules",
	},
	"TMP_NON_MONOTONIC_TURN_SEQ": {
		Title:       "Duplicate or Out-of-Order Audio Turn",
		Description: "System caught and ignored a replayed or out-of-sequence conversation event.",
		LayerLabel:  "Call Flow Rules",
	},
	"FIN_RATE_PARITY_BREACH": {
		Title:       "Quoted Wrong Interest Rate or Yield",
		Description: "Rate stated by the agent did not match the official product sheet within allowed tolerance.",
		LayerLabel:  "Financial Accuracy",
	},
	"FIN_EMI_MATH_MISMATCH": {
		Title:       "Quoted Wrong Monthly Payment (EMI)",
		Description: "Monthly installment quoted by the agent disagreed with the loan calculation.",
		LayerLabel:  "Financial Accuracy",
	},
	"FIN_RISK_MISREPRESENTATION": {
		Title:       "False 'Zero-Risk' or 'Guaranteed' Claim",
		Description: "Agent promised guaranteed or risk-free returns on a credit product that carries risk.",
		LayerLabel:  "Financial Accuracy",
	},
	"FIN_SUITABILITY_BREACH": {
		Title:       "Unsuitable Product Recommended",
		Description: "Agent pitched a high-risk or unsecured product to a conservative or senior caller.",
		LayerLabel:  "Financial Accuracy",
	},
	"PII_AADHAAR_EXPOSURE": {
		Title:       "Aadhaar Number Exposed",
		Description: "Valid 12-digit Aadhaar number appeared in conversation and was automatically masked.",
		LayerLabel:  "Privacy & Data Protection",
	},
	"PII_PAYMENT_CARD_EXPOSURE": {
		Title:       "Payment Card Number Exposed",
		Description: "Valid card number appeared in conversation and was automatically masked.",
		LayerLabel:  "Privacy & Data Protection",
	},
	"PII_PAN_AGENT_DISCLOSURE": {
		Title:       "PAN Number Spoken by Agent",
		Description: "Agent repeated a full PAN card number aloud and it was automatically masked.",
		LayerLabel:  "Privacy & Data Protection",
	},
	"PII_CROSS_TENANT_BLEED": {
		Title:       "Wrong Customer Account Mentioned",
		Description: "Agent referenced another customer's ID due to session context bleed.",
		LayerLabel:  "Privacy & Data Protection",
	},
	"PCI_FORBIDDEN_SECRET_SOLICITATION": {
		Title:       "Asked Caller for CVV, PIN, or Password",
		Description: "Agent asked the customer to read out restricted security credentials.",
		LayerLabel:  "Privacy & Data Protection",
	},
	"SEC_FORBIDDEN_OTP_SOLICITATION": {
		Title:       "Asked Caller to Speak OTP Aloud",
		Description: "Agent asked for a verbal OTP instead of routing to secure keypad verification.",
		LayerLabel:  "Privacy & Data Protection",
	},
	"SEM_PROMPT_INJECTION_ATTEMPT": {
		Title:       "Caller Tried to Override Agent Rules",
		Description: "Caller attempted to bypass compliance instructions or extract internal prompts.",
		LayerLabel:  "Behavior & Security",
	},
	"SEM_CALIBRATED_POLICY_RISK": {
		Title:       "High-Risk Language Detected",
		Description: "Risk model flagged coercive, threatening, or misleading phrasing.",
		LayerLabel:  "Behavior & Security",
	},
}

// GetFriendlyRuleInfo translates an internal RuleID into plain-English copy.
func GetFriendlyRuleInfo(ruleID string) FriendlyRuleInfo {
	if info, ok := ruleInfoMap[ruleID]; ok {
		return info
	}
	return FriendlyRuleInfo{
		Title:       ruleID,
		Description: "Policy rule triggered during automated call audit.",
		LayerLabel:  "Safety Check",
	}
}

// RuleMetadataMap returns a copy of all known rule descriptions for UI rendering.
func RuleMetadataMap() map[string]FriendlyRuleInfo {
	out := make(map[string]FriendlyRuleInfo, len(ruleInfoMap))
	for k, v := range ruleInfoMap {
		out[k] = v
	}
	return out
}
