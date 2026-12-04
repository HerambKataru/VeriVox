package ingest

import (
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/parquet-go/parquet-go"

	"yubi-voice-safety/src/types"
)

func parseParquet(data []byte) ([]types.CallRecord, string, error) {
	pf, err := parquet.OpenFile(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, "", fmt.Errorf("open parquet: %w", err)
	}

	cols := make(map[string]struct{})
	for _, f := range pf.Schema().Fields() {
		cols[strings.ToLower(strings.TrimSpace(f.Name()))] = struct{}{}
	}

	_, hasHistory := cols["conversation_history"]
	_, hasAgentAns := cols["agent_answer"]
	_, hasClientQ := cols["client_question"]
	_, hasTranscript := cols["transcript"]
	_, hasDialogue := cols["dialogue"]
	_, hasSpeaker := cols["speaker"]
	_, hasText := cols["text"]

	isHFSchema := hasHistory || hasAgentAns || hasClientQ || hasTranscript || hasDialogue
	isTurnSchema := hasSpeaker && hasText
	if !isHFSchema && !isTurnSchema {
		return nil, "", fmt.Errorf("parquet file missing recognized conversation columns (found: %v)", mapKeys(cols))
	}

	reader := parquet.NewGenericReader[any](bytes.NewReader(data))
	defer reader.Close()

	rows := make([]map[string]any, 0, int(pf.NumRows()))
	buf := make([]any, 256)
	for {
		n, readErr := reader.Read(buf)
		for i := 0; i < n; i++ {
			if m, ok := buf[i].(map[string]any); ok {
				rows = append(rows, m)
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, "", fmt.Errorf("read parquet rows: %w", readErr)
		}
	}

	if len(rows) == 0 {
		return nil, "", fmt.Errorf("parquet file contains zero rows")
	}

	if isHFSchema {
		calls := make([]types.CallRecord, 0, len(rows))
		for i, row := range rows {
			norm := lowerKeyMap(row)
			hf := hfRow{
				ConversationID:      rowValString(norm, "conversation_id", "call_id", "id"),
				Instruction:         rowValString(norm, "instruction"),
				ConversationHistory: rowValString(norm, "conversation_history", "transcript", "dialogue"),
				HistorySummary:      rowValString(norm, "history_summary"),
				ClientQuestion:      rowValString(norm, "client_question"),
				AgentAnswer:         rowValString(norm, "agent_answer"),
				RefinedAgentAnswer:  rowValString(norm, "refined_agent_answer"),
			}
			calls = append(calls, convertHFRow(hf, i))
		}
		return calls, "HuggingFace Customer-Support Parquet", nil
	}

	// Turn-level Parquet (call_id, speaker, text [, turn_seq])
	grouped := make(map[string]*types.CallRecord)
	var order []string
	for _, row := range rows {
		norm := lowerKeyMap(row)
		cid := rowValString(norm, "call_id", "conversation_id", "id")
		if cid == "" {
			cid = "PARQUET-CALL-1"
		}
		rec, ok := grouped[cid]
		if !ok {
			rec = &types.CallRecord{
				Session: defaultUploadedSession(cid, idxFromLen(len(order)), "uploaded_parquet"),
			}
			grouped[cid] = rec
			order = append(order, cid)
		}
		seq := len(rec.Turns) + 1
		if sStr := rowValString(norm, "turn_seq", "seq", "turn"); sStr != "" {
			if parsed, convErr := strconv.Atoi(sStr); convErr == nil && parsed > 0 {
				seq = parsed
			}
		}
		rec.Turns = append(rec.Turns, types.TurnEvent{
			CallID:    cid,
			TurnSeq:   seq,
			Timestamp: baseUploadTime(idxFromLen(len(order))).Add(time.Duration(seq*6) * time.Second),
			Speaker:   parseSpeaker(rowValString(norm, "speaker", "role")),
			Text:      rowValString(norm, "text", "utterance", "message"),
		})
	}
	out := make([]types.CallRecord, 0, len(order))
	for _, cid := range order {
		out = append(out, *grouped[cid])
	}
	return out, "Turn-Level Parquet", nil
}

func lowerKeyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[strings.ToLower(strings.TrimSpace(k))] = v
	}
	return out
}

func rowValString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch t := v.(type) {
		case string:
			return strings.TrimSpace(t)
		case []byte:
			return strings.TrimSpace(string(t))
		case int64:
			return strconv.FormatInt(t, 10)
		case int32:
			return strconv.FormatInt(int64(t), 10)
		case int:
			return strconv.Itoa(t)
		case float64:
			return strconv.FormatFloat(t, 'f', -1, 64)
		default:
			return strings.TrimSpace(fmt.Sprintf("%v", t))
		}
	}
	return ""
}

func mapKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
