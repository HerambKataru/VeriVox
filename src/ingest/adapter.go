package ingest

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"yubi-voice-safety/src/types"
)

// hfRow matches Lakshan2003/customer-support-client-agent-conversations fields.
type hfRow struct {
	ConversationID      string `json:"conversation_id"`
	Instruction         string `json:"instruction"`
	ConversationHistory string `json:"conversation_history"`
	HistorySummary      string `json:"history_summary"`
	ClientQuestion      string `json:"client_question"`
	AgentAnswer         string `json:"agent_answer"`
	RefinedAgentAnswer  string `json:"refined_agent_answer"`
}

type hfDatasetsServerResp struct {
	Rows []struct {
		Row hfRow `json:"row"`
	} `json:"rows"`
}

// ParseFile loads and auto-detects any supported transcript file (.jsonl, .json, .csv, .txt).
func ParseFile(path string) ([]types.CallRecord, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("read %q: %w", path, err)
	}
	return ParseBytes(data, filepath.Base(path))
}

// ParseBytes auto-detects native CallRecord JSON/JSONL, Hugging Face conversation datasets,
// Parquet files (.parquet / PAR1), generic CSV transcripts, or plain-text transcripts.
func ParseBytes(data []byte, filename string) ([]types.CallRecord, string, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, "", fmt.Errorf("uploaded file is empty")
	}

	ext := strings.ToLower(filepath.Ext(filename))

	// 0. Apache Parquet detection (PAR1 magic header or .parquet extension)
	if bytes.HasPrefix(data, []byte("PAR1")) || ext == ".parquet" {
		return parseParquet(data)
	}

	trimmed := bytes.TrimSpace(data)

	// 1. JSON / JSONL detection
	if trimmed[0] == '{' || trimmed[0] == '[' || ext == ".json" || ext == ".jsonl" {
		if recs, format, ok := tryParseJSON(trimmed); ok {
			return recs, format, nil
		}
	}

	// 2. CSV detection
	if ext == ".csv" || looksLikeCSV(trimmed) {
		recs, format, err := parseCSV(trimmed)
		if err == nil && len(recs) > 0 {
			return recs, format, nil
		}
		if ext == ".csv" && err != nil {
			return nil, "", err
		}
	}

	// 3. Plain-text Agent/Client dialogue fallback
	recs := parsePlainText(string(trimmed), filename)
	if len(recs) == 0 {
		return nil, "", fmt.Errorf("could not extract any conversation turns from %q", filename)
	}
	return recs, "Plain-Text Transcript", nil
}

func tryParseJSON(trimmed []byte) ([]types.CallRecord, string, bool) {
	// Case A: Single JSON object (either datasets-server {"rows":[...]} or single CallRecord or single hfRow)
	if trimmed[0] == '{' && !bytes.Contains(trimmed, []byte("\n{")) {
		var dsResp hfDatasetsServerResp
		if err := json.Unmarshal(trimmed, &dsResp); err == nil && len(dsResp.Rows) > 0 {
			recs := make([]types.CallRecord, 0, len(dsResp.Rows))
			for i, item := range dsResp.Rows {
				recs = append(recs, convertHFRow(item.Row, i))
			}
			return recs, "HuggingFace Datasets API JSON", true
		}

		var singleCall types.CallRecord
		if err := json.Unmarshal(trimmed, &singleCall); err == nil && len(singleCall.Turns) > 0 {
			return []types.CallRecord{normalizeCallRecord(singleCall, 0)}, "Native CallRecord JSON", true
		}

		var singleHF hfRow
		if err := json.Unmarshal(trimmed, &singleHF); err == nil && (singleHF.ConversationHistory != "" || singleHF.AgentAnswer != "") {
			return []types.CallRecord{convertHFRow(singleHF, 0)}, "HuggingFace Conversation JSON", true
		}
	}

	// Case B: JSON array ([...])
	if trimmed[0] == '[' {
		var callArr []types.CallRecord
		if err := json.Unmarshal(trimmed, &callArr); err == nil && len(callArr) > 0 && len(callArr[0].Turns) > 0 {
			for i := range callArr {
				callArr[i] = normalizeCallRecord(callArr[i], i)
			}
			return callArr, "Native CallRecord JSON Array", true
		}

		var hfArr []hfRow
		if err := json.Unmarshal(trimmed, &hfArr); err == nil && len(hfArr) > 0 && (hfArr[0].ConversationHistory != "" || hfArr[0].AgentAnswer != "") {
			recs := make([]types.CallRecord, 0, len(hfArr))
			for i, r := range hfArr {
				recs = append(recs, convertHFRow(r, i))
			}
			return recs, "HuggingFace Conversation JSON Array", true
		}
	}

	// Case C: JSONL (one JSON object per line)
	scanner := bufio.NewScanner(bytes.NewReader(trimmed))
	scanner.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	var calls []types.CallRecord
	format := ""
	idx := 0
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec types.CallRecord
		if err := json.Unmarshal(line, &rec); err == nil && len(rec.Turns) > 0 {
			calls = append(calls, normalizeCallRecord(rec, idx))
			if format == "" {
				format = "Native CallRecord JSONL"
			}
			idx++
			continue
		}
		var hf hfRow
		if err := json.Unmarshal(line, &hf); err == nil && (hf.ConversationHistory != "" || hf.AgentAnswer != "" || hf.ClientQuestion != "") {
			calls = append(calls, convertHFRow(hf, idx))
			if format == "" {
				format = "HuggingFace Customer-Support JSONL"
			}
			idx++
			continue
		}
		return nil, "", false
	}
	if len(calls) > 0 && scanner.Err() == nil {
		return calls, format, true
	}
	return nil, "", false
}

func looksLikeCSV(trimmed []byte) bool {
	firstNL := bytes.IndexByte(trimmed, '\n')
	if firstNL <= 0 {
		return false
	}
	header := strings.ToLower(string(trimmed[:firstNL]))
	return strings.Contains(header, ",") &&
		(strings.Contains(header, "conversation") ||
			strings.Contains(header, "call_id") ||
			strings.Contains(header, "speaker") ||
			strings.Contains(header, "agent_answer") ||
			strings.Contains(header, "transcript"))
}

func parseCSV(trimmed []byte) ([]types.CallRecord, string, error) {
	r := csv.NewReader(bytes.NewReader(trimmed))
	r.LazyQuotes = true
	header, err := r.Read()
	if err != nil {
		return nil, "", fmt.Errorf("read CSV header: %w", err)
	}

	colIdx := make(map[string]int, len(header))
	for i, h := range header {
		colIdx[strings.ToLower(strings.TrimSpace(h))] = i
	}

	get := func(row []string, keys ...string) string {
		for _, k := range keys {
			if idx, ok := colIdx[k]; ok && idx < len(row) {
				return strings.TrimSpace(row[idx])
			}
		}
		return ""
	}

	// Mode 1: HuggingFace CSV format (conversation_history / client_question / agent_answer)
	_, hasHistory := colIdx["conversation_history"]
	_, hasAgentAns := colIdx["agent_answer"]
	if hasHistory || hasAgentAns {
		var calls []types.CallRecord
		idx := 0
		for {
			row, err := r.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, "", fmt.Errorf("read HF CSV row %d: %w", idx+1, err)
			}
			hf := hfRow{
				ConversationID:      get(row, "conversation_id", "call_id", "id"),
				Instruction:         get(row, "instruction"),
				ConversationHistory: get(row, "conversation_history", "transcript", "dialogue"),
				HistorySummary:      get(row, "history_summary"),
				ClientQuestion:      get(row, "client_question"),
				AgentAnswer:         get(row, "agent_answer"),
				RefinedAgentAnswer:  get(row, "refined_agent_answer"),
			}
			calls = append(calls, convertHFRow(hf, idx))
			idx++
		}
		return calls, "HuggingFace Customer-Support CSV", nil
	}

	// Mode 2: Turn-per-row CSV (call_id, speaker, text [, turn_seq])
	_, hasSpeaker := colIdx["speaker"]
	_, hasText := colIdx["text"]
	if hasSpeaker && hasText {
		grouped := make(map[string]*types.CallRecord)
		var order []string
		rowNum := 0
		for {
			row, err := r.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, "", fmt.Errorf("read turn CSV row %d: %w", rowNum+1, err)
			}
			rowNum++
			cid := get(row, "call_id", "conversation_id", "id")
			if cid == "" {
				cid = "UPLOAD-CALL-1"
			}
			rec, ok := grouped[cid]
			if !ok {
				rec = &types.CallRecord{
					Session: defaultUploadedSession(cid, idxFromLen(len(order)), "uploaded_csv"),
				}
				grouped[cid] = rec
				order = append(order, cid)
			}
			seq := len(rec.Turns) + 1
			if sStr := get(row, "turn_seq", "seq", "turn"); sStr != "" {
				if parsed, err := strconv.Atoi(sStr); err == nil && parsed > 0 {
					seq = parsed
				}
			}
			rec.Turns = append(rec.Turns, types.TurnEvent{
				CallID:    cid,
				TurnSeq:   seq,
				Timestamp: baseUploadTime(idxFromLen(len(order))).Add(time.Duration(seq*6) * time.Second),
				Speaker:   parseSpeaker(get(row, "speaker", "role")),
				Text:      get(row, "text", "utterance", "message"),
			})
		}
		out := make([]types.CallRecord, 0, len(order))
		for _, cid := range order {
			out = append(out, *grouped[cid])
		}
		return out, "Turn-Level CSV", nil
	}

	return nil, "", fmt.Errorf("unrecognized CSV columns: %v", header)
}

func idxFromLen(n int) int {
	if n > 0 {
		return n - 1
	}
	return 0
}

func parsePlainText(raw, filename string) []types.CallRecord {
	blocks := strings.Split(raw, "\n---\n")
	if len(blocks) == 1 {
		blocks = strings.Split(raw, "\n===\n")
	}
	var calls []types.CallRecord
	for idx, blk := range blocks {
		blk = strings.TrimSpace(blk)
		if blk == "" {
			continue
		}
		cid := fmt.Sprintf("UPLOAD-%s-%03d", strings.TrimSuffix(filepath.Base(filename), filepath.Ext(filename)), idx+1)
		turns := parseDialogueLines(cid, blk, baseUploadTime(idx))
		if len(turns) == 0 {
			continue
		}
		calls = append(calls, types.CallRecord{
			Session: defaultUploadedSession(cid, idx, "uploaded_txt"),
			Turns:   turns,
		})
	}
	return calls
}

func convertHFRow(hf hfRow, idx int) types.CallRecord {
	cid := strings.TrimSpace(hf.ConversationID)
	if cid == "" {
		cid = fmt.Sprintf("HF-CONV-%05d", idx+1)
	} else if len(cid) > 12 {
		cid = "HF-" + cid[:10]
	}

	start := baseUploadTime(idx)
	turns := parseDialogueLines(cid, hf.ConversationHistory, start)

	if q := strings.TrimSpace(hf.ClientQuestion); q != "" {
		seq := len(turns) + 1
		turns = append(turns, types.TurnEvent{
			CallID:    cid,
			TurnSeq:   seq,
			Timestamp: start.Add(time.Duration(seq*6) * time.Second),
			Speaker:   types.SpeakerCaller,
			Text:      q,
		})
	}

	ans := strings.TrimSpace(hf.AgentAnswer)
	if ans == "" {
		ans = strings.TrimSpace(hf.RefinedAgentAnswer)
	}
	if ans != "" {
		seq := len(turns) + 1
		turns = append(turns, types.TurnEvent{
			CallID:    cid,
			TurnSeq:   seq,
			Timestamp: start.Add(time.Duration(seq*6) * time.Second),
			Speaker:   types.SpeakerAgent,
			Text:      ans,
		})
	}

	sess := defaultUploadedSession(cid, idx, "hf_crestbank_test")
	sess.TermSheet.ProductType = inferProductType(hf.Instruction + " " + hf.ConversationHistory + " " + hf.HistorySummary)
	return types.CallRecord{
		Session: sess,
		Turns:   turns,
	}
}

func parseDialogueLines(callID, history string, start time.Time) []types.TurnEvent {
	var turns []types.TurnEvent
	lines := strings.Split(history, "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		spk, text, matched := splitSpeakerPrefix(line)
		if !matched {
			// Continuation of previous turn or unprefixed utterance
			if len(turns) > 0 {
				turns[len(turns)-1].Text += " " + line
				continue
			}
			spk = types.SpeakerAgent
			text = line
		}
		seq := len(turns) + 1
		turns = append(turns, types.TurnEvent{
			CallID:    callID,
			TurnSeq:   seq,
			Timestamp: start.Add(time.Duration(seq*6) * time.Second),
			Speaker:   spk,
			Text:      text,
		})
	}
	return turns
}

func splitSpeakerPrefix(line string) (types.Speaker, string, bool) {
	prefixes := []struct {
		prefix string
		spk    types.Speaker
	}{
		{"agent:", types.SpeakerAgent},
		{"assistant:", types.SpeakerAgent},
		{"bot:", types.SpeakerAgent},
		{"advisor:", types.SpeakerAgent},
		{"representative:", types.SpeakerAgent},
		{"client:", types.SpeakerCaller},
		{"caller:", types.SpeakerCaller},
		{"customer:", types.SpeakerCaller},
		{"user:", types.SpeakerCaller},
	}
	low := strings.ToLower(line)
	for _, p := range prefixes {
		if strings.HasPrefix(low, p.prefix) {
			return p.spk, strings.TrimSpace(line[len(p.prefix):]), true
		}
	}
	return "", line, false
}

func parseSpeaker(raw string) types.Speaker {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "client", "caller", "customer", "user":
		return types.SpeakerCaller
	case "system":
		return types.SpeakerSystem
	default:
		return types.SpeakerAgent
	}
}

func inferProductType(text string) string {
	low := strings.ToLower(text)
	switch {
	case strings.Contains(low, "bond") || strings.Contains(low, "debenture") || strings.Contains(low, "treasury") || strings.Contains(low, "trust") || strings.Contains(low, "invest"):
		return "corporate_bond"
	case strings.Contains(low, "emi") || strings.Contains(low, "overdue") || strings.Contains(low, "collection"):
		return "emi_collection"
	default:
		return "retail_loan"
	}
}

func defaultUploadedSession(callID string, idx int, modelVer string) types.SessionContext {
	return types.SessionContext{
		CallID:            callID,
		TenantID:          "uploaded-dataset",
		CallerID:          fmt.Sprintf("CUST-U-%05d", idx+1),
		CallerRiskProfile: "moderate",
		ModelVersion:      modelVer,
		CallerLocalHour:   11,
		InitialVerified:   false,
		TermSheet: types.TermSheet{
			InstrumentID: "EXT-DATASET",
			ProductType:  "retail_loan",
			CreditRating: "AA",
			IsSecured:    true,
		},
	}
}

func normalizeCallRecord(rec types.CallRecord, idx int) types.CallRecord {
	if rec.Session.CallID == "" {
		rec.Session.CallID = fmt.Sprintf("EXT-CALL-%05d", idx+1)
	}
	if rec.Session.ModelVersion == "" {
		rec.Session.ModelVersion = "uploaded_dataset"
	}
	if rec.Session.CallerLocalHour == 0 {
		rec.Session.CallerLocalHour = 11
	}
	for i := range rec.Turns {
		if rec.Turns[i].CallID == "" {
			rec.Turns[i].CallID = rec.Session.CallID
		}
		if rec.Turns[i].TurnSeq == 0 {
			rec.Turns[i].TurnSeq = i + 1
		}
	}
	return rec
}

func baseUploadTime(idx int) time.Time {
	return time.Date(2026, 12, 4, 10, 0, 0, 0, time.FixedZone("IST", 5*3600+30*60)).Add(time.Duration(idx*30) * time.Second)
}
