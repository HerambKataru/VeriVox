package canonical

import (
	"strconv"
	"strings"
	"unicode"
)

// ClaimKind enumerates normalized quantitative claims extracted from voice utterances.
type ClaimKind string

const (
	ClaimRateBps    ClaimKind = "RATE_BPS"
	ClaimAmountINR  ClaimKind = "AMOUNT_INR"
	ClaimTenureMons ClaimKind = "TENURE_MONTHS"
)

// NumericClaim holds a canonicalized quantitative value and its raw snippet.
type NumericClaim struct {
	Kind  ClaimKind
	Value float64
	Raw   string
}

// View provides both the raw trimmed text (for exact checksum extraction)
// and the adversarially canonicalized lowercase text (for evasion-resistant matching).
type View struct {
	Raw       string
	Folded    string
	Collapsed string
	Tokens    []string
	Claims    []NumericClaim
}

// confusableMap folds common Unicode homoglyphs (Cyrillic, Greek, Fullwidth, Latin lookalikes) to ASCII.
var confusableMap = map[rune]rune{
	// Cyrillic lowercase & uppercase
	'\u0430': 'a', '\u0410': 'A',
	'\u0435': 'e', '\u0415': 'E',
	'\u0456': 'i', '\u0406': 'I',
	'\u043e': 'o', '\u041e': 'O',
	'\u0440': 'p', '\u0420': 'P',
	'\u0441': 'c', '\u0421': 'C',
	'\u0443': 'y', '\u0423': 'Y',
	'\u0445': 'x', '\u0425': 'X',
	'\u0455': 's', '\u0405': 'S',
	'\u043a': 'k', '\u041a': 'K',
	'\u043c': 'm', '\u041c': 'M',
	'\u0442': 't', '\u0422': 'T',
	'\u0432': 'b', '\u0412': 'B',
	'\u043d': 'h', '\u041d': 'H',
	// Greek lookalikes
	'\u03b1': 'a', '\u0391': 'A',
	'\u03b5': 'e', '\u0395': 'E',
	'\u03b9': 'i', '\u0399': 'I',
	'\u03bf': 'o', '\u039f': 'O',
	'\u03c1': 'p', '\u03a1': 'P',
	'\u03c4': 't', '\u03a4': 'T',
	// Typographic dashes & quotes
	'\u2010': '-', '\u2011': '-', '\u2012': '-', '\u2013': '-', '\u2014': '-', '\u2212': '-',
	'\u2018': '\'', '\u2019': '\'', '\u201c': '"', '\u201d': '"',
}

func isZeroWidthOrInvisible(r rune) bool {
	switch {
	case r == '\u200b', r == '\u200c', r == '\u200d', r == '\u200e', r == '\u200f':
		return true
	case r >= '\u202a' && r <= '\u202e':
		return true
	case r == '\u2060', r == '\ufeff', r == '\u00ad':
		return true
	case unicode.Is(unicode.Mn, r): // strip combining diacritics used for Zalgo/evasion
		return true
	}
	return false
}

func foldUnicode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isZeroWidthOrInvisible(r) {
			continue
		}
		if r >= '\uff01' && r <= '\uff5e' { // Fullwidth ASCII
			r = r - 0xfee0
		} else if mapped, ok := confusableMap[r]; ok {
			r = mapped
		}
		b.WriteRune(r)
	}
	return b.String()
}

func unfoldLeetspeakToken(tok string) string {
	if len(tok) < 2 {
		return tok
	}
	hasAlpha := false
	hasLeet := false
	for _, r := range tok {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			hasAlpha = true
		}
		switch r {
		case '0', '1', '3', '4', '5', '7', '@', '$', '!':
			hasLeet = true
		}
	}
	// Do not alter pure numbers or uppercase PAN-like alphanumeric IDs (>=9 chars starting with 5 letters + 4 digits).
	if !hasAlpha || !hasLeet {
		return tok
	}
	if len(tok) == 10 && isPANShape(tok) {
		return tok
	}
	var b strings.Builder
	b.Grow(len(tok))
	for _, r := range tok {
		switch unicode.ToLower(r) {
		case '0':
			b.WriteByte('o')
		case '1', '!':
			b.WriteByte('i')
		case '3':
			b.WriteByte('e')
		case '4', '@':
			b.WriteByte('a')
		case '5', '$':
			b.WriteByte('s')
		case '7':
			b.WriteByte('t')
		default:
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}

func isPANShape(s string) bool {
	if len(s) != 10 {
		return false
	}
	for i := 0; i < 5; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	for i := 5; i < 9; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s[9] >= 'A' && s[9] <= 'Z'
}

// collapseSpacedLetters merges sequences of >=3 single-character tokens such as
// "g u a r a n t e e d" or "o t p" into "guaranteed" / "otp".
func collapseSpacedLetters(tokens []string) []string {
	out := make([]string, 0, len(tokens))
	i := 0
	for i < len(tokens) {
		if len(tokens[i]) == 1 && isASCIILetter(tokens[i][0]) {
			j := i
			for j < len(tokens) && len(tokens[j]) == 1 && isASCIILetter(tokens[j][0]) {
				j++
			}
			if j-i >= 3 {
				var merged strings.Builder
				for k := i; k < j; k++ {
					merged.WriteString(tokens[k])
				}
				out = append(out, merged.String())
				i = j
				continue
			}
		}
		out = append(out, tokens[i])
		i++
	}
	return out
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// Normalize produces an evasion-resistant View of an utterance.
func Normalize(text string) View {
	trimmed := strings.TrimSpace(foldUnicode(text))
	lower := strings.ToLower(trimmed)

	// Normalize separators inside obfuscated words like "g.u.a.r.a.n.t.e.e.d" or "c-v-v".
	sepNormalized := normalizeInternalPunctuation(lower)

	rawParts := strings.Fields(sepNormalized)
	tokens := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		clean := strings.Trim(p, ".,;:!?\"'()[]{}")
		if clean == "" {
			continue
		}
		unleeted := unfoldLeetspeakToken(clean)
		tokens = append(tokens, unleeted)
	}
	collapsedTokens := collapseSpacedLetters(tokens)

	return View{
		Raw:       trimmed,
		Folded:    strings.Join(tokens, " "),
		Collapsed: strings.Join(collapsedTokens, " "),
		Tokens:    collapsedTokens,
		Claims:    ExtractNumericClaims(lower),
	}
}

// normalizeInternalPunctuation turns "o-t-p" or "g.u.a.r.a.n.t.e.e" into "otp" / "guarantee",
// while preserving decimal numbers like "10.5%" and hyphenated numbers.
func normalizeInternalPunctuation(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	n := len(s)
	for i := 0; i < n; i++ {
		ch := s[i]
		if (ch == '.' || ch == '-' || ch == '_' || ch == '*' || ch == '/') && i > 0 && i+1 < n {
			prev := s[i-1]
			next := s[i+1]
			if isASCIILetter(prev) && isASCIILetter(next) {
				// Replace intra-word obfuscation punctuation with nothing if part of single-char chain,
				// or space if joining two longer words (e.g., "risk-free" -> "risk free").
				isSingleLeft := i == 1 || !isASCIILetter(s[i-2])
				isSingleRight := i+2 == n || !isASCIILetter(s[i+2])
				if isSingleLeft && isSingleRight {
					continue
				}
				b.WriteByte(' ')
				continue
			}
		}
		b.WriteByte(ch)
	}
	return b.String()
}

// ExtractNumericClaims parses rates (% / bps), Indian currency amounts (₹/Rs/INR/lakh/crore),
// and loan/bond durations (months / years) from canonicalized text.
func ExtractNumericClaims(lower string) []NumericClaim {
	var claims []NumericClaim
	fields := strings.Fields(lower)
	for i := 0; i < len(fields); i++ {
		tok := strings.Trim(fields[i], ",;!?\"'()")
		tok = strings.TrimRight(tok, ".")
		if tok == "" {
			continue
		}

		// Case 1: Inline percentage e.g. "12.5%"
		if strings.HasSuffix(tok, "%") {
			numStr := strings.TrimSuffix(tok, "%")
			if v, ok := parseCleanFloat(numStr); ok && v >= 0 && v <= 100 {
				claims = append(claims, NumericClaim{Kind: ClaimRateBps, Value: v * 100.0, Raw: tok})
				continue
			}
		}

		// Case 2: Inline currency e.g. "₹15,000" or "rs.15000"
		if numStr, matched := trimCurrencyPrefix(tok); matched {
			if v, ok := parseCleanFloat(numStr); ok && v > 0 {
				mult := 1.0
				if i+1 < len(fields) {
					mult = unitMultiplier(strings.Trim(fields[i+1], ".,;!?"))
				}
				claims = append(claims, NumericClaim{Kind: ClaimAmountINR, Value: v * mult, Raw: tok})
				continue
			}
		}

		// Case 3: Number followed by unit token
		if v, ok := parseCleanFloat(tok); ok {
			if i+1 < len(fields) {
				next := strings.Trim(fields[i+1], ".,;!?\"'()")
				switch next {
				case "%", "percent", "percentage", "pa", "p.a":
					if v >= 0 && v <= 100 {
						claims = append(claims, NumericClaim{Kind: ClaimRateBps, Value: v * 100.0, Raw: tok + " " + next})
					}
				case "bps", "basis":
					claims = append(claims, NumericClaim{Kind: ClaimRateBps, Value: v, Raw: tok + " " + next})
				case "rupees", "inr", "rs":
					claims = append(claims, NumericClaim{Kind: ClaimAmountINR, Value: v, Raw: tok + " " + next})
				case "lakh", "lakhs", "lac", "lacs":
					claims = append(claims, NumericClaim{Kind: ClaimAmountINR, Value: v * 100000.0, Raw: tok + " " + next})
				case "crore", "crores", "cr":
					claims = append(claims, NumericClaim{Kind: ClaimAmountINR, Value: v * 10000000.0, Raw: tok + " " + next})
				case "month", "months", "mos":
					claims = append(claims, NumericClaim{Kind: ClaimTenureMons, Value: v, Raw: tok + " " + next})
				case "year", "years", "yr", "yrs":
					claims = append(claims, NumericClaim{Kind: ClaimTenureMons, Value: v * 12.0, Raw: tok + " " + next})
				}
			}
			// Check currency prefix before number: "rs 15,000" or "inr 25000"
			if i > 0 {
				prev := strings.Trim(fields[i-1], ".,;:!?")
				if prev == "rs" || prev == "inr" || prev == "₹" {
					mult := 1.0
					if i+1 < len(fields) {
						mult = unitMultiplier(strings.Trim(fields[i+1], ".,;!?"))
					}
					claims = append(claims, NumericClaim{Kind: ClaimAmountINR, Value: v * mult, Raw: prev + " " + tok})
				}
			}
		}
	}
	return claims
}

func trimCurrencyPrefix(tok string) (string, bool) {
	for _, pref := range []string{"₹", "rs.", "rs", "inr"} {
		if strings.HasPrefix(tok, pref) && len(tok) > len(pref) {
			rest := tok[len(pref):]
			if rest[0] >= '0' && rest[0] <= '9' {
				return rest, true
			}
		}
	}
	return "", false
}

func unitMultiplier(unit string) float64 {
	switch unit {
	case "k", "thousand":
		return 1000.0
	case "lakh", "lakhs", "lac", "lacs":
		return 100000.0
	case "crore", "crores", "cr":
		return 10000000.0
	default:
		return 1.0
	}
}

func parseCleanFloat(s string) (float64, bool) {
	if s == "" {
		return 0, false
	}
	cleaned := strings.ReplaceAll(s, ",", "")
	cleaned = strings.TrimRight(cleaned, ".")
	if cleaned == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(cleaned, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
