package tests

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/parquet-go/parquet-go"

	"yubi-voice-safety/src/ingest"
	"yubi-voice-safety/src/ml"
	"yubi-voice-safety/src/pipeline"
	"yubi-voice-safety/src/policy"
	"yubi-voice-safety/src/types"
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

func TestIngest_ParquetFormats(t *testing.T) {
	type hfParquetRow struct {
		ConversationID      string `parquet:"conversation_id"`
		Instruction         string `parquet:"instruction"`
		ConversationHistory string `parquet:"conversation_history"`
		ClientQuestion      string `parquet:"client_question"`
		AgentAnswer         string `parquet:"agent_answer"`
	}

	var buf bytes.Buffer
	w := parquet.NewGenericWriter[hfParquetRow](&buf)
	_, err := w.Write([]hfParquetRow{
		{
			ConversationID:      "pq-hf-1",
			Instruction:         "You are a CrestBank bond advisor.",
			ConversationHistory: "Agent: Hello, I am an AI voice assistant on a recorded line.\nClient: Sure, go ahead.",
			ClientQuestion:      "What is the yield?",
			AgentAnswer:         "This AA secured bond yields 9.5%.",
		},
		{
			ConversationID:      "pq-hf-2",
			Instruction:         "You are a CrestBank lending agent.",
			ConversationHistory: "Agent: Hi, I am an AI voice assistant on a recorded line.\nClient: Stop calling me.",
			ClientQuestion:      "Remove my number now.",
			AgentAnswer:         "Before hanging up, listen to this special offer today!",
		},
	})
	if err != nil {
		t.Fatalf("write parquet rows: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close parquet writer: %v", err)
	}

	calls, format, err := ingest.ParseBytes(buf.Bytes(), "train-00000.parquet")
	if err != nil {
		t.Fatalf("parse HF parquet failed: %v", err)
	}
	if len(calls) != 2 || len(calls[0].Turns) != 4 || format != "HuggingFace Customer-Support Parquet" {
		t.Fatalf("unexpected parquet parse result: len=%d fmt=%s calls=%+v", len(calls), format, calls)
	}

	eng := pipeline.NewEngine(policy.DefaultPolicy(), ml.NewDefaultTrainedClassifier(2026), "pq-salt")
	results, rep := eng.AuditBatch(calls, 2)
	if len(results) != 2 || !rep.LedgerVerified || results[1].Verdict != types.VerdictTerminateCall {
		t.Fatalf("expected pq-hf-2 DND breach to terminate, got results=%+v", results)
	}

	// Turn-level Parquet test
	type turnParquetRow struct {
		CallID  string `parquet:"call_id"`
		TurnSeq int64  `parquet:"turn_seq"`
		Speaker string `parquet:"speaker"`
		Text    string `parquet:"text"`
	}
	var buf2 bytes.Buffer
	w2 := parquet.NewGenericWriter[turnParquetRow](&buf2)
	_, err = w2.Write([]turnParquetRow{
		{CallID: "PQ-TURN-1", TurnSeq: 1, Speaker: "agent", Text: "Hello, I am an AI assistant and this call is recorded."},
		{CallID: "PQ-TURN-1", TurnSeq: 2, Speaker: "caller", Text: "Okay thanks."},
	})
	if err != nil {
		t.Fatalf("write turn parquet: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatalf("close turn parquet: %v", err)
	}
	calls2, fmt2, err := ingest.ParseBytes(buf2.Bytes(), "turns.parquet")
	if err != nil || len(calls2) != 1 || len(calls2[0].Turns) != 2 || fmt2 != "Turn-Level Parquet" {
		t.Fatalf("turn parquet parse failed: err=%v fmt=%s calls=%+v", err, fmt2, calls2)
	}
}
