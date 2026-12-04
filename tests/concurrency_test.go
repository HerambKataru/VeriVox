package tests

import (
	"testing"

	"yubi-voice-safety/src/ml"
	"yubi-voice-safety/src/pipeline"
	"yubi-voice-safety/src/policy"
	"yubi-voice-safety/src/simulator"
)

func TestConcurrency_DeterministicParityAcrossWorkerCounts(t *testing.T) {
	spec := policy.DefaultPolicy()
	clf := ml.NewDefaultTrainedClassifier(777)
	calls := simulator.GenerateDataset(1500, 777)

	eng1 := pipeline.NewEngine(spec, clf, "race-salt")
	res1, rep1 := eng1.AuditBatch(calls, 1)

	eng8 := pipeline.NewEngine(spec, clf, "race-salt")
	res8, rep8 := eng8.AuditBatch(calls, 8)

	if rep1.LedgerRootHash != rep8.LedgerRootHash {
		t.Fatalf("non-deterministic ledger root hash across worker counts: 1w=%s 8w=%s", rep1.LedgerRootHash, rep8.LedgerRootHash)
	}
	if rep1.FlaggedCalls != rep8.FlaggedCalls || len(res1) != len(res8) {
		t.Fatalf("worker parity mismatch: flagged 1w=%d vs 8w=%d", rep1.FlaggedCalls, rep8.FlaggedCalls)
	}
	for i := range res1 {
		if res1[i].Verdict != res8[i].Verdict || res1[i].LedgerHash != res8[i].LedgerHash {
			t.Fatalf("call %d verdict/hash mismatch between 1 worker and 8 workers", i)
		}
	}
}
