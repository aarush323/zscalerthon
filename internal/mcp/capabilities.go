package mcp

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
)

// TasksExtension is the 2026 tasks extension key; its results would arrive outside tools/call inspection.
const TasksExtension = "io.modelcontextprotocol/tasks"

// StripCapabilities removes the capabilities the broker never lets through, in either direction (PROXY D5):
// the tasks extension (2026) and top-level tasks (2025), sampling, roots, and URL-mode elicitation.
// caps is a capabilities object; other members are kept unchanged. Returns the rewritten object.
func StripCapabilities(caps jsontext.Value) (jsontext.Value, error) {
	if caps == nil {
		return nil, nil
	}
	var m map[string]jsontext.Value
	if err := json.Unmarshal(caps, &m); err != nil {
		return nil, errors.New("capabilities must be an object")
	}
	delete(m, "tasks")
	delete(m, "sampling")
	delete(m, "roots")
	if ext, ok := m["extensions"]; ok {
		var e map[string]jsontext.Value
		if err := json.Unmarshal(ext, &e); err == nil {
			delete(e, TasksExtension)
			m["extensions"] = mustMarshal(e)
		}
	}
	if el, ok := m["elicitation"]; ok {
		var e map[string]jsontext.Value
		if err := json.Unmarshal(el, &e); err == nil {
			delete(e, "url")
			m["elicitation"] = mustMarshal(e)
		}
	}
	return mustMarshal(m), nil
}

// CheckResultType enforces the 2026 resultType allowlist (PROXY D5): "complete", plus "input_required" on the
// MRTR-capable methods. An absent resultType is treated as "complete". result is the result object.
func CheckResultType(method string, result jsontext.Value) error {
	var r struct {
		ResultType *string `json:"resultType"`
	}
	if err := json.Unmarshal(result, &r, json.RejectUnknownMembers(false)); err != nil {
		return errors.New("result must be an object")
	}
	if r.ResultType == nil || *r.ResultType == "complete" {
		return nil
	}
	if *r.ResultType == "input_required" && SupportsMRTR(method) {
		return nil
	}
	return errors.New("unexpected resultType " + *r.ResultType)
}

// mustMarshal re-encodes a map deterministically; values are already valid JSON, so it cannot fail.
func mustMarshal(v any) jsontext.Value {
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		return jsontext.Value(`{}`)
	}
	return jsontext.Value(b)
}
