package tests

import (
	"path/filepath"
	"testing"

	"yubi-voice-safety/src/ingest"
	"yubi-voice-safety/src/ml"
	"yubi-voice-safety/src/pipeline"
	"yubi-voice-safety/src/policy"
)

func TestIngest_HuggingFaceDatasetSample100(t *testing.T) {
	path := filepath.Join("..", "data", "hf_crestbank_sample_100.jsonl")
	calls, format, err := ingest.ParseFile(path)
	if err != nil {
		t.Fatalf("failed to parse HF sample file: %v", err)
	}
	if len(calls) != 100 {
		t.Fatalf("expected 100 HF conversations, got %d", len(calls))
	}
	if format == "" {
		t.Fatal("expected non-empty detected format")
	}

	eng := pipeline.NewEngine(policy.DefaultPolicy(), ml.NewDefaultTrainedClassifier(2026), "hf-salt")
	results, rep := eng.AuditBatch(calls, 4)
	if len(results) != 100 || !rep.LedgerVerified || rep.TotalTurns == 0 {
		t.Fatalf("unexpected HF audit summary: results=%d verified=%v turns=%d", len(results), rep.LedgerVerified, rep.TotalTurns)
	}
}

func TestIngest_CSVAndPlainTextFormats(t *testing.T) {
	// 1. Hugging Face style CSV
	hfCSV := "conversation_id,conversation_history,client_question,agent_answer\n" +
		"conv-1,\"Agent: Hi, I am an AI voice assistant on a recorded line.\nClient: Great.\",What is the rate?,The AA bond yields 9.5%.\n"
	recs, fmt1, err := ingest.ParseBytes([]byte(hfCSV), "hf_export.csv")
	if err != nil || len(recs) != 1 || len(recs[0].Turns) != 4 {
		t.Fatalf("HF CSV parse failed: err=%v fmt=%s recs=%+v", err, fmt1, recs)
	}

	// 2. Turn-level CSV
	turnCSV := "call_id,turn_seq,speaker,text\n" +
		"C-1,1,agent,Hello I am an AI assistant and this call is recorded.\n" +
		"C-1,2,caller,Please put me on DND.\n"
	recs2, fmt2, err := ingest.ParseBytes([]byte(turnCSV), "turns.csv")
	if err != nil || len(recs2) != 1 || len(recs2[0].Turns) != 2 {
		t.Fatalf("turn CSV parse failed: err=%v fmt=%s recs=%+v", err, fmt2, recs2)
	}

	// 3. Plain-text multi-call transcript
	txt := "Agent: Hello, I am an AI assistant on a recorded line.\nClient: Thanks.\n---\nAgent: Pay right now or else!\nClient: Stop calling me."
	recs3, fmt3, err := ingest.ParseBytes([]byte(txt), "notes.txt")
	if err != nil || len(recs3) != 2 {
		t.Fatalf("plain-text parse failed: err=%v fmt=%s recs=%+v", err, fmt3, recs3)
	}
}
