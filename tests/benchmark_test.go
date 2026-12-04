package tests

import (
	"testing"

	"yubi-voice-safety/src/ml"
	"yubi-voice-safety/src/pipeline"
	"yubi-voice-safety/src/policy"
	"yubi-voice-safety/src/simulator"
)

func BenchmarkAuditCall_Throughput(b *testing.B) {
	spec := policy.DefaultPolicy()
	clf := ml.NewDefaultTrainedClassifier(2026)
	eng := pipeline.NewEngine(spec, clf, "bench-salt")
	calls := simulator.GenerateDataset(1000, 2026)
	eng.RegisterSessions(calls)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		eng.AuditCall(calls[i%len(calls)])
	}
}
