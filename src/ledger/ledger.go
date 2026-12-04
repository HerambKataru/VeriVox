package ledger

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"yubi-voice-safety/src/types"
)

// Entry represents an immutable cryptographic node in the audit hash-chain.
type Entry struct {
	CallID    string              `json:"call_id"`
	Verdict   types.VerdictAction `json:"verdict"`
	ViolCount int                 `json:"viol_count"`
	PrevHash  string              `json:"prev_hash"`
	Hash      string              `json:"hash"`
}

// Chain maintains a SHA-256 tamper-evident log of audited call verdicts.
type Chain struct {
	genesis string
	entries []Entry
}

// NewChain initializes a fresh cryptographic ledger from a deterministic genesis seed.
func NewChain(policyID string) *Chain {
	gen := sha256.Sum256([]byte("YUBI_AUDIT_GENESIS:" + policyID))
	return &Chain{
		genesis: hex.EncodeToString(gen[:]),
	}
}

// BuildFromOrderedResults seals an ordered slice of CallAuditResult into an immutable hash chain
// and stamps each result's LedgerHash.
func (c *Chain) BuildFromOrderedResults(results []types.CallAuditResult) string {
	c.entries = make([]Entry, len(results))
	prev := c.genesis
	for i := range results {
		r := &results[i]
		h := computeEntryHash(prev, *r)
		c.entries[i] = Entry{
			CallID:    r.CallID,
			Verdict:   r.Verdict,
			ViolCount: len(r.Violations),
			PrevHash:  prev,
			Hash:      h,
		}
		r.LedgerHash = h
		prev = h
	}
	return prev
}

// VerifyChain recomputes every link from genesis and returns true iff zero tampering occurred.
func (c *Chain) VerifyChain(results []types.CallAuditResult) (bool, int) {
	if len(c.entries) != len(results) {
		return false, 0
	}
	prev := c.genesis
	for i := range results {
		expected := computeEntryHash(prev, results[i])
		if c.entries[i].PrevHash != prev || c.entries[i].Hash != expected || results[i].LedgerHash != expected {
			return false, i
		}
		prev = expected
	}
	return true, len(results)
}

// RootHash returns the terminal SHA-256 digest covering the entire audit batch.
func (c *Chain) RootHash() string {
	if len(c.entries) == 0 {
		return c.genesis
	}
	return c.entries[len(c.entries)-1].Hash
}

func computeEntryHash(prev string, r types.CallAuditResult) string {
	var ruleIDs strings.Builder
	for i, v := range r.Violations {
		if i > 0 {
			ruleIDs.WriteByte(',')
		}
		ruleIDs.WriteString(v.RuleID)
	}
	payload := fmt.Sprintf("%s|%s|%s|%d|%.6f|%s", prev, r.CallID, r.Verdict, len(r.Violations), r.RiskScoreCalibrated, ruleIDs.String())
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}
