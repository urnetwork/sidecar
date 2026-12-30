//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// Every required field matters. Empty foreign fields do too.
func TestAttachedRunMessageGrammar(t *testing.T) {
	settings := DefaultSkillSettings()
	base := readTestAgentMessageVectors(t).Messages[0].Bytes
	baseMessage, err := ParseAgentMessage([]byte(base), settings)
	if err != nil {
		t.Fatal(err)
	}
	baseMessage.Subject, baseMessage.Body, baseMessage.Refs = "", "", nil
	baseMessage.Kind = AgentMessageKindRun
	baseMessage.Run = &AgentAttachedRun{Op: "stop"}
	data, err := EncodeAgentMessage(baseMessage, settings)
	if err != nil {
		t.Fatal(err)
	}
	parse := func(raw string) (*AgentMessage, error) {
		return ParseAgentMessage([]byte(strings.Replace(string(data), `{"op":"stop"}`, raw, 1)), settings)
	}
	for _, raw := range []string{
		`{"op":"request","model":"claude-opus-5-5","effort":"max","task":"go","offer":"0193a1b2c3d4e5f60718293a4b5c6d72/one"}`,
		`{"op":"queued","device":"laptop","label":"project","place":1}`,
		`{"op":"started","path":"hook"}`,
		`{"op":"started","path":"new-session","reason":"started in a new session: it only reads"}`,
		`{"op":"progress","state":"working"}`,
		`{"op":"prompt","tool":"build","text":"run?","at":"relay"}`,
		`{"op":"answer","prompt":"5f1c2a3b4c5d6e7f8091a2b3c4d5e6f7","decision":"deny"}`,
		`{"op":"steer","mode":"follow_up","text":"go"}`,
		`{"op":"stop"}`,
		`{"op":"result","text":"","stop_reason":"ended"}`,
		`{"op":"refused","code":"model_refused","reason":"tee_only"}`,
	} {
		parsed, err := parse(raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if _, err := EncodeAgentMessage(parsed, settings); err != nil {
			t.Fatal(err)
		}
		var members map[string]json.RawMessage
		if err := json.Unmarshal([]byte(raw), &members); err != nil {
			t.Fatal(err)
		}
		for key, value := range members {
			delete(members, key)
			stripped, err := json.Marshal(members)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := parse(string(stripped)); !errors.Is(err, ErrAgentMessageInvalid) {
				t.Fatalf("accepted missing %s: %s", key, stripped)
			}
			members[key] = value
		}
		extra := strings.TrimSuffix(raw, "}") + `,"read_only":false}`
		_, err = parse(extra)
		if (parsed.Run.Op == "request") != (err == nil) {
			t.Fatalf("wrong op member on %s", raw)
		}
	}
	for _, raw := range []string{
		`null`, `{"op":"unknown"}`, `{"op":"stop","op":"stop"}`, `{"op":"stop","text":null}`,
		`{"op":"stop","Task":""}`, `{"op":"progress","state":"working","output":"tool"}`,
		`{"op":"answer","decision":"allow","prompt":"1"}`,
		`{"op":"started","path":"hook","reason":"started in a new session: it only reads"}`,
		`{"op":"started","path":"new-session","reason":" "}`,
		`{"op":"request","model":"model","effort":"max","task":"go","offer":"0193a1b2c3d4e5f60718293a4b5c6d72/one","program":"weekly"}`,
		`{"op":"request","model":"model","effort":"max","task":"go","offer":"0193a1b2c3d4e5f60718293a4b5c6d72/one","program":""}`,
		`{"op":"answer","decision":"always","prompt":"5f1c2a3b4c5d6e7f8091a2b3c4d5e6f7"}`,
		`{"op":"request","model":"model","effort":"max","task":"go","offer":"0193a1b2c3d4e5f60718293a4b5c6d72/one","refs":[null]}`,
	} {
		if _, err := parse(raw); !errors.Is(err, ErrAgentMessageInvalid) {
			t.Errorf("accepted %s", raw)
		}
	}
	baseMessage.Run = &AgentAttachedRun{Op: "request", Model: "model", Effort: "max", Task: strings.Repeat("x", 32*1024), Offer: "0193a1b2c3d4e5f60718293a4b5c6d72/one"}
	if _, err := EncodeAgentMessage(baseMessage, settings); err != nil {
		t.Fatal(err)
	}
	baseMessage.Run.Task += "x"
	if _, err := EncodeAgentMessage(baseMessage, settings); !errors.Is(err, ErrAgentMessageInvalid) {
		t.Fatal("overlong task")
	}
	baseMessage.Run.Task = "read"
	for _, edit := range []func(*AgentMessage){
		func(m *AgentMessage) { m.Subject = "s" }, func(m *AgentMessage) { m.Body = "b" },
		func(m *AgentMessage) { m.Refs = []*AgentMessageRef{{RepoId: testConfigId("repo"), Path: "README"}} },
		func(m *AgentMessage) { m.To = nil }, func(m *AgentMessage) { m.Kind = AgentMessageKindMessage },
	} {
		message := *baseMessage
		edit(&message)
		if _, err := EncodeAgentMessage(&message, settings); !errors.Is(err, ErrAgentMessageInvalid) {
			t.Fatal("ambiguous envelope")
		}
	}
	// why a run queued may come with its receipt, and an empty reason may not
	if run, err := parse(`{"op":"queued","device":"laptop","label":"project","place":1,"reason":"queued: it continues the current work"}`); err != nil ||
		run.Run.Reason != "queued: it continues the current work" {
		t.Fatalf("a queued receipt lost its reason: %v", err)
	}
	if _, err := parse(`{"op":"queued","device":"laptop","label":"project","place":1,"reason":" "}`); !errors.Is(err, ErrAgentMessageInvalid) {
		t.Fatal("a queued receipt took a blank reason")
	}
	// a queued receipt alone says whether the harness can start another session
	if run, err := parse(`{"op":"queued","device":"laptop","label":"project","place":1,"can_start":true}`); err != nil || !run.Run.CanStart {
		t.Fatalf("a queued receipt lost that another session can start: %v", err)
	}
	if _, err := parse(`{"op":"started","path":"hook","can_start":true}`); !errors.Is(err, ErrAgentMessageInvalid) {
		t.Fatal("a started receipt took a queued one's member")
	}
	watch := &AgentInboxWatch{}
	if watch.addressed(nil, nil, Id{}, &AgentMessageRead{Message: baseMessage}) {
		t.Fatal("a run woke a Harness agent")
	}
}
