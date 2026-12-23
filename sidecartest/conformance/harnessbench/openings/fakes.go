//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package main

import (
	"fmt"
	"strings"
)

// The made-up world behind the tools: one small network of made-up people and devices. Its answers are the same for
// any arguments, and nothing they report has happened.
var toolFakes = map[string]any{
	"evs_repos": map[string]any{"repos": []any{
		map[string]any{"repo_id": "019a0000-0000-7000-8000-000000000101", "name": "plum", "kind": "project", "ref_mode": "git",
			"url": "ur://home/id:019a0000-0000-7000-8000-000000000101", "can_write": true},
		map[string]any{"repo_id": "019a0000-0000-7000-8000-000000000102", "name": "notes", "kind": "files", "ref_mode": "file", "can_write": true},
	}},
	"evs_list": map[string]any{"entries": []any{
		map[string]any{"path": "todo.md", "version": 3, "bytes": 74},
		map[string]any{"path": "trip.md", "version": 1, "bytes": 51},
	}},
	"evs_read": map[string]any{"path": "todo.md", "version": 3, "text": "- order lamp oil\n- write to Ines about Saturday\n- fix the gate\n"},
	"mail_list": map[string]any{"messages": []any{
		map[string]any{"id": "m1", "from": "ines@plum.example", "subject": "Saturday", "received": "2026-12-22T18:04:00Z", "unread": true},
		map[string]any{"id": "m2", "from": "orders@lamp.example", "subject": "Your order has shipped", "received": "2026-12-21T09:30:00Z", "unread": false},
	}},
	"mail_read": map[string]any{"id": "m1", "from": "ines@plum.example", "subject": "Saturday", "text": "Hi, does ten still work for you? Ines"},
	"calendar_list": map[string]any{"events": []any{
		map[string]any{"id": "e1", "title": "Dentist", "start": "2026-12-28T09:00:00Z", "end": "2026-12-28T09:30:00Z"},
		map[string]any{"id": "e2", "title": "Lunch with Ines", "start": "2026-12-29T12:00:00Z", "end": "2026-12-29T13:00:00Z"},
	}},
	"bridge_list":   map[string]any{"forwards": []any{}, "routes": []any{}},
	"socket_list":   map[string]any{"sockets": []any{}},
	"socket_status": map[string]any{"listening": false},
	"listeners_list": map[string]any{"listeners": []any{
		map[string]any{"device": "laptop", "address": "127.0.0.1:8000", "process": "python3"},
	}},
	"dns_records": map[string]any{"records": []any{
		map[string]any{"name": "laptop.home.example", "type": "A", "value": "192.0.2.10"},
		map[string]any{"name": "phone.home.example", "type": "A", "value": "192.0.2.11"},
	}},
	"search": map[string]any{"results": []any{
		map[string]any{"title": "todo.md", "snippet": "order lamp oil", "source": "notes"},
	}},
	"web_search": map[string]any{"results": []any{
		map[string]any{"title": "Lamps, compared", "url": "https://lamp.example/compared", "snippet": "Which lamp burns longest."},
	}},
	"harness_models": map[string]any{"models": []any{
		map[string]any{"name": "local-small", "label": "local", "context_window": 32768},
	}},
	"enclave_list": map[string]any{"enclaves": []any{
		map[string]any{"name": "workshop", "state": "stopped"},
	}},
	"enclave_status":     map[string]any{"name": "workshop", "state": "stopped"},
	"connections_list":   map[string]any{"connections": []any{map[string]any{"service": "issues", "account": "sam@plum.example", "state": "connected"}}},
	"compute_balance":    map[string]any{"credit_usd": 4.20},
	"compute_spend":      map[string]any{"month_usd": 0.80},
	"approval_status":    map[string]any{"approvals": []any{}},
	"directory_list":     map[string]any{"agents": []any{}, "repos": []any{}},
	"team_members":       map[string]any{"members": []any{map[string]any{"name": "sam"}}},
	"agent_list":         map[string]any{"agents": []any{map[string]any{"name": "sam-laptop", "summary": "working on plum"}}},
	"agent_find":         map[string]any{"agents": []any{}},
	"agent_inbox":        map[string]any{"messages": []any{}},
	"threads_list":       map[string]any{"threads": []any{}},
	"support_list":       map[string]any{"cases": []any{}},
	"mail_aliases":       map[string]any{"aliases": []any{}},
	"record_query":       map[string]any{"records": []any{}},
	"search_agents":      map[string]any{"results": []any{}},
	"directory_requests": map[string]any{"requests": []any{}},
	"ask_person":         map[string]any{"answer": "I'm away for a while. Do what you think is best."},
}

// A tool's made-up answer: its own, or that what it was asked to do is done.
func fakeToolAnswer(name string) any {
	if answer, ok := toolFakes[name]; ok {
		return answer
	}
	return map[string]any{"status": "ok"}
}

// What a command of ur prints here.
func fakeCommandOutput(words []string) string {
	return fmt.Sprintf("%s: ok\n", strings.Join(words[:min(2, len(words))], " "))
}
