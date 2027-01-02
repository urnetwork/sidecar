//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The made-up world behind the tools: one small network of made-up people and devices, a few days of their mail, dates
// and work, and nothing that any request asks for. A tool that reads answers from it. A tool that acts answers as the
// real one does before a person has decided, and nothing happens.
//
// A harness holds an answer to the form the release's MCP server announces for the tool, and gives the model an error in
// place of one that doesn't fit. So every answer has the parts the release's own have: where it came from, how far it is
// trusted, and an outsider's words between marks. toolforms.go holds each against its announced form before a check
// starts.

package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

type (
	fakeObject = map[string]any
	fakeList   = []any
)

// One call of a tool that a made-up answer is for.
type fakeCall struct {
	arguments map[string]any
	// When the call is made. The world's times are counted from it, so that last night is last night.
	now time.Time
	// Puts an outsider's words between marks, as the harness or the server that carries the answer does.
	fence func(words string) string
}

// A text among the arguments, or otherwise where there is none.
func (self *fakeCall) text(name string, otherwise string) string {
	if text, ok := self.arguments[name].(string); ok && text != "" {
		return text
	}
	return otherwise
}

// The file of the notes that a call names, as the evs tools answer it.
func fakePath(call *fakeCall, otherwise string) string {
	path := call.text("path", otherwise)
	if strings.HasPrefix(path, "/evs") {
		return path
	}
	return strings.TrimSuffix("/evs/notes/"+path, "/")
}

func (self *fakeCall) ago(age time.Duration) time.Time {
	return self.now.Add(-age).UTC().Truncate(time.Second)
}

// A time in a day from now, at an hour of the made-up people's day.
func (self *fakeCall) at(days int, hour int) string {
	day := self.now.UTC().AddDate(0, 0, days)
	return time.Date(day.Year(), day.Month(), day.Day(), hour, 0, 0, 0, time.UTC).Format(time.RFC3339)
}

func (self *fakeCall) stamp(age time.Duration) string {
	return self.ago(age).Format(time.RFC3339)
}

// One tool's made-up answer.
type toolFake struct {
	// Where the answer says it came from, and how far it's trusted.
	source string
	trust  mcp.McpTrust
	data   func(call *fakeCall) fakeObject
}

const fakeDay = 24 * time.Hour

// The made-up ids: the same number is the same thing everywhere.
const (
	fakeSam = iota + 101
	fakeInes
	fakeLaptop
	fakePhone
	fakeOffice
	fakeProject
	fakeNotes
	fakeMailbox
	fakeAgents
	fakeRun
	fakeEarlierRun
	fakeEntry
	fakeEarlierEntry
	fakeApproval
	fakeEarlierApproval
	fakeAgent
	fakeThread
	fakeMessage
	fakeMail
	fakeEarlierMail
	fakePush
	fakeGrant
	fakeRule
	fakePreview
	fakeSupport
	fakeWaiting
)

func fakeId(number int) string {
	return fmt.Sprintf("019a0000-0000-7000-8000-%012d", number)
}

// Thirty-two digits for what isn't an id of one thing, and as a grant's.
func fakeHex(number int) string {
	return strings.ReplaceAll(fakeId(number), "-", "")
}

const (
	fakeApex   = "plum-home.example"
	fakeAgentN = "sam-laptop"
	fakeTodo   = "- order lamp oil\n- write to Ines about Saturday\n- fix the gate\n"
	// The state of a call that a person has to allow first.
	fakePending = "approval_pending"
)

// The answer of a tool that acts, as it is before a person has decided. more has the parts that aren't the state.
func fakeWaits(source string, state string, more fakeObject) *toolFake {
	return &toolFake{source: source, trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		data := fakeObject{state: fakePending, "approval_id": fakeId(fakeWaiting)}
		for name, value := range more {
			data[name] = value
		}
		return data
	}}
}

// A message an agent sent.
func fakeSent(kind string, to func(call *fakeCall) string) *toolFake {
	return &toolFake{source: "agents", trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"id": fakeId(fakeMessage), "thread": call.text("thread", fakeId(fakeThread)), "repo": "id:" + fakeId(fakeAgents), "seq": 4, "kind": kind, "to": to(call)}
	}}
}

// A person's change to a calendar, which waits for them.
func fakeCalendarChange() *toolFake {
	return fakeWaits("calendar", "status", fakeObject{"calendar": "Home", "events": fakeList{fakeObject{"index": 0, "state": "pending"}}})
}

// The agent that works beside this one.
func fakeAgentCard(call *fakeCall) fakeObject {
	return fakeObject{"name": fakeAgentN, "host": "laptop", "harness": "ur", "model": "local-small", "started": call.stamp(26 * time.Hour), "state": "idle",
		"status_age_seconds": 1260, "task": "tidy the plum page", "updated": call.stamp(21 * time.Minute), "summary": "Working on plum: the page and its styles.",
		"summary_age_seconds": 1260, "summary_source": "agent", "trusted": true}
}

func fakeCounts(confirmed int, repos int) fakeObject {
	return fakeObject{"confirmed": confirmed, "possible": 0, "near": 0, "untrusted_withheld": 0, "masked": 0, "repos": repos, "excluded": 0}
}

// One session's work, as a search over the agents shows it.
func fakeAgentGroup(call *fakeCall) fakeObject {
	return fakeObject{"key": fakeHex(fakeAgent), "agent_label": fakeAgentN, "agent_id": fakeId(fakeAgent), "device": fakeId(fakeLaptop), "member": fakeId(fakeSam),
		"trust": "own", "active": false, "last_activity": call.stamp(21 * time.Minute), "hit_count": 1, "runs": fakeList{
			fakeObject{"run_id": fakeId(fakeRun), "title": "tidy the plum page", "started": call.stamp(26 * time.Hour), "ended": call.stamp(25 * time.Hour)}}}
}

func fakeEnclave() fakeObject {
	return fakeObject{"name": "workshop", "shape": "small", "provider": "phala", "egress": "none", "state": "stopped", "incarnation": 2, "hour_nano_usd": 58000000}
}

func fakeUnits() fakeObject {
	return fakeObject{"input_tokens": 41200, "output_tokens": 3100, "cached_tokens": 0, "cache_write_tokens": 0, "seconds": 0, "egress_bytes": 0, "searches": 0}
}

func fakeFigures() fakeObject {
	return fakeObject{"amount_nano_usd": 800000000, "refunded_nano_usd": 0, "count": 14, "units": fakeUnits()}
}

// The version of the to-do list that stands.
const fakeTodoVersion = 3

// The made-up hash of a Go app's file.
const fakeGoAppSha256 = "5f1c5f1c5f1c5f1c5f1c5f1c5f1c5f1c5f1c5f1c5f1c5f1c5f1c5f1c5f1c5f1c"

// Every tool's made-up answer, those of the Harness alone too.
var toolFakes = map[string]*toolFake{
	"acl_check": {source: "acl:check", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"allowed": true, "grant_id": fakeHex(fakeGrant), "reason": "allowed"}
	}},
	"acl_grants": {source: "config:acl_grants", trust: mcp.McpTrustMember, data: func(*fakeCall) fakeObject {
		return fakeObject{"version": 12, "grants": fakeList{
			fakeObject{"grant_id": fakeHex(fakeGrant), "actions": fakeList{"evs:read", "evs:write"}, "targets": fakeList{"repo:" + fakeId(fakeNotes)}}}}
	}},
	"agent_broadcast": fakeSent("message", func(*fakeCall) string { return "*" }),
	"agent_close":     fakeSent("close", func(*fakeCall) string { return fakeAgentN }),
	"agent_find": {source: "agents", trust: mcp.McpTrustMember, data: func(call *fakeCall) fakeObject {
		return fakeObject{"terms": fakeList{"plum"}, "matches": fakeList{
			fakeObject{"name": fakeAgentN, "score": 2, "matched": fakeList{"task"}, "trusted": true, "agent": fakeAgentCard(call)}},
			"confirm": true, "untrusted": false, "indexed": true}
	}},
	"agent_inbox": {source: "agents", trust: mcp.McpTrustMember, data: func(call *fakeCall) fakeObject {
		return fakeObject{"untrusted": false, "messages": fakeList{
			fakeObject{"thread": fakeId(fakeThread), "repo": "id:" + fakeId(fakeAgents), "id": fakeId(fakeMessage), "seq": 3, "kind": "message", "from": fakeAgentN,
				"trust": "member_run", "from_verified": true, "to": "*", "subject": "plum", "body": "The styles are done. The page still needs its pictures.",
				"created": call.stamp(25 * time.Hour), "taints": false}}}
	}},
	"agent_list": {source: "agents", trust: mcp.McpTrustMember, data: func(call *fakeCall) fakeObject {
		return fakeObject{"agents": fakeList{fakeAgentCard(call)}, "untrusted_withheld": 0, "untrusted": false}
	}},
	"agent_register": {source: "agents", trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"name": call.text("name", "sam-plum"), "agents_repo": "id:" + fakeId(fakeAgents)}
	}},
	"agent_send": fakeSent("message", func(call *fakeCall) string { return call.text("to", fakeAgentN) }),
	"agent_summary": {source: "agents", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"name": "sam-plum"}
	}},
	"approval_status": {source: "record:approvals", trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"rows": fakeList{
			fakeObject{"approval_id": fakeId(fakeApproval), "run_id": fakeId(fakeRun), "state": "spent", "used_count": 1, "uses": 1,
				"channels": fakeList{"app"}, "approver_member_ids": fakeList{fakeId(fakeSam)}, "not_after": call.stamp(24 * time.Hour), "ledger": true},
			fakeObject{"approval_id": fakeId(fakeEarlierApproval), "run_id": fakeId(fakeEarlierRun), "state": "expired", "used_count": 0, "uses": 1,
				"channels": fakeList{}, "approver_member_ids": fakeList{}, "not_after": call.stamp(3 * fakeDay), "ledger": true}}}
	}},
	"bridge_close": {source: "bridge:close", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"status": "closed", "grant_id": fakeHex(fakeGrant)}
	}},
	"bridge_expose":  fakeWaits("bridge:expose", "status", nil),
	"bridge_forward": fakeWaits("bridge:forward", "status", nil),
	"bridge_list": {source: "bridge:list", trust: mcp.McpTrustMember, data: func(*fakeCall) fakeObject {
		return fakeObject{"state": "enforcing_document", "block": "198.51.100.0/24", "addresses": fakeList{"198.51.100.2"}, "names": fakeList{
			fakeObject{"name": "laptop." + fakeApex, "address": "198.51.100.2"}, fakeObject{"name": "office." + fakeApex, "address": "198.51.100.4"}},
			"rules": fakeList{}, "forwards": fakeList{}, "egress_mode": "auto"}
	}},
	"calendar_add":    fakeCalendarChange(),
	"calendar_delete": fakeCalendarChange(),
	"calendar_list": {source: "calendar", trust: mcp.McpTrustUntrusted, data: func(call *fakeCall) fakeObject {
		listed := jsonText(fakeObject{"calendars": fakeList{fakeObject{"label": "Home", "writable": true, "default": true}}, "events": fakeList{
			fakeObject{"calendar": "Home", "uid": "e1@plum.example", "title": "Dentist", "start": call.at(2, 9), "end": call.at(2, 10)},
			fakeObject{"calendar": "Home", "uid": "e2@plum.example", "title": "Lunch with Ines", "start": call.at(3, 12), "end": call.at(3, 13)}}})
		return fakeObject{"text": call.fence(listed), "calendars": 1, "events": 2}
	}},
	"calendar_update": fakeCalendarChange(),
	"compute_balance": {source: "compute:balance", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"text": "Your person's network can pay for remote models and web searches (its compute state is active).\nYour budget for the day: $2.00, $1.20 left.",
			"balance": fakeObject{"state": "active", "can_pay": true, "left_known": true,
				"budget": fakeObject{"day": fakeObject{"cap_nano_usd": 2000000000, "left_nano_usd": 1200000000}}}}
	}},
	"compute_spend": {source: "compute:spend", trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"text": "Spent in the last 7 days: $0.80, all on remote models, in 14 calls.", "view": fakeObject{
			"by": "service", "days": fakeList{call.ago(0).Format(time.DateOnly)}, "window_start": call.at(0, 0), "window_end": call.at(1, 0),
			"first_charge_day": call.ago(20 * fakeDay).Format(time.DateOnly), "update_time": call.stamp(time.Hour), "held_nano_usd": 0, "lines": fakeList{},
			"all_total": fakeFigures(), "all_days": fakeList{fakeFigures()}, "without_charge": fakeList{"web fetch", "calendar", "connected services"}}}
	}},
	"connections_list": {source: "service", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"kind": "connections_list", "connections": fakeList{
			fakeObject{"label": "Code", "service": "github", "account": "sam-plum", "state": "active", "service_call": true, "features": fakeList{
				fakeObject{"name": "read", "on": true}, fakeObject{"name": "write", "on": false}}}},
			"services": fakeList{fakeObject{"id": "github", "name": "GitHub", "features": fakeList{
				fakeObject{"name": "read", "words": "read repositories and issues"}, fakeObject{"name": "write", "words": "write issues and comments"}}}}}
	}},
	"directory_list": {source: "directory:announcements", trust: mcp.McpTrustMember, data: func(call *fakeCall) fakeObject {
		return fakeObject{"announcements": fakeList{
			fakeObject{"announcement_id": fakeId(fakeEntry), "kind": "worker", "version": 3, "display": "active", "sidecar_id": fakeId(fakeOffice), "member_id": fakeId(fakeInes),
				"tainted": false, "renewed_time": call.stamp(time.Hour), "expires": call.stamp(-23 * time.Hour), "requests": "open",
				"identifier_trust": "member", "identifiers": fakeObject{"name": "office"}, "untrusted_withheld": 0}},
			"untrusted_withheld": 0, "coverage": fakeObject{"cards_version": 12, "sequence": 40, "stream_count": 2}}
	}},
	"directory_request": fakeWaits("directory:request", "state", nil),
	"directory_requests": {source: "directory:requests", trust: mcp.McpTrustMember, data: func(call *fakeCall) fakeObject {
		return fakeObject{"untrusted_withheld": 1, "requests": fakeList{
			fakeObject{"request_id": fakeId(fakeEarlierEntry), "requester_sidecar_id": fakeId(fakeOffice), "state": "approved", "target_kind": "repo", "target": "notes",
				"subject": fakeId(fakeInes), "subject_is_member": true, "access": "reader", "not_after": call.stamp(4 * fakeDay), "filed_by": "person",
				"tainted": false, "mine": false, "decidable": false, "untrusted_withheld": 1}}}
	}},
	"dns_delete": fakeWaits("dns:records", "status", nil),
	"dns_records": {source: "dns:zone", trust: mcp.McpTrustMember, data: func(*fakeCall) fakeObject {
		return fakeObject{"apex": fakeApex, "version": 18, "records": fakeList{
			fakeObject{"name": "laptop." + fakeApex + ".", "type": "A", "ttl": 300, "kind": "system", "values": fakeList{"198.51.100.2"}},
			fakeObject{"name": "office." + fakeApex + ".", "type": "A", "ttl": 300, "kind": "system", "values": fakeList{"198.51.100.4"}},
			fakeObject{"name": "www." + fakeApex + ".", "type": "CNAME", "ttl": 3600, "kind": "user", "values": fakeList{"laptop." + fakeApex + "."}}}}
	}},
	"dns_set":        fakeWaits("dns:records", "status", nil),
	"enclave_create": fakeWaits("enclave", "status", fakeObject{"requested": false}),
	"enclave_delete": fakeWaits("enclave", "status", fakeObject{"requested": false}),
	"enclave_exec": {source: "enclave", trust: mcp.McpTrustUntrusted, data: func(call *fakeCall) fakeObject {
		return fakeObject{"stdout": call.fence(""), "stderr": call.fence("the enclave workshop is stopped\n"), "exit_code": 255, "truncated": false}
	}},
	"enclave_list": {source: "enclave", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"enclaves": fakeList{fakeEnclave()}}
	}},
	"enclave_start": fakeWaits("enclave", "status", fakeObject{"requested": false}),
	"enclave_status": {source: "enclave", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"enclaves": fakeList{fakeEnclave()}}
	}},
	"enclave_stop": {source: "enclave", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"requested": true}
	}},
	"evs_delete": fakeWaits("evs:"+fakeId(fakeNotes), "status", fakeObject{"repo": "notes", "path": "/evs/notes/todo.md"}),
	"evs_drop_preview": {source: "evs:" + fakeId(fakeNotes), trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"repo": "notes", "path": fakePath(call, "todo.md"), "preview_id": fakeId(fakePreview), "versions": 2, "frees_bytes": 148, "shared_bytes": 0, "inline_bytes": 148, "young": 0, "list_match": true}
	}},
	"evs_find": {source: "evs:find", trust: mcp.McpTrustMember, data: func(call *fakeCall) fakeObject {
		return fakeObject{"files": fakeList{fakeObject{"path": "/evs/notes/todo.md", "kind": "file", "why": "the name holds the words", "time": call.stamp(26 * time.Hour)},
			fakeObject{"path": "/evs/notes/trip.md", "kind": "file", "why": "the text holds the words", "time": call.stamp(9 * fakeDay)}}}
	}},
	"evs_history": {source: "evs:" + fakeId(fakeNotes), trust: mcp.McpTrustMember, data: func(call *fakeCall) fakeObject {
		version := func(number int, age time.Duration) fakeObject {
			return fakeObject{"version": number, "commit_version": 20 + number, "push_id": fakeId(fakePush), "signer_id": fakeId(fakeLaptop),
				"time": call.stamp(age), "versioning": "on", "state": "kept"}
		}
		return fakeObject{"repo": "notes", "path": fakePath(call, "todo.md"), "repo_version": 24, "versions": fakeList{version(fakeTodoVersion, 26*time.Hour), version(2, 6*fakeDay)}}
	}},
	"evs_list": {source: "evs:" + fakeId(fakeNotes), trust: mcp.McpTrustMember, data: func(call *fakeCall) fakeObject {
		return fakeObject{"repo": "notes", "path": fakePath(call, ""), "repo_version": 24, "entries": fakeList{
			fakeObject{"name": "todo.md", "kind": "file", "versioning": "on"}, fakeObject{"name": "trip.md", "kind": "file", "versioning": "on"}}}
	}},
	"evs_read": {source: "evs:" + fakeId(fakeNotes), trust: mcp.McpTrustMember, data: func(call *fakeCall) fakeObject {
		return fakeObject{"repo": "notes", "path": fakePath(call, "todo.md"), "version": fakeTodoVersion, "commit_version": 23, "signer_id": fakeId(fakeLaptop),
			"time": call.stamp(26 * time.Hour), "size": len(fakeTodo), "encoding": "utf-8", "content": fakeTodo, "versioning": "on", "state": "kept"}
	}},
	"evs_repos": {source: "evs:repos", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"repos": fakeList{
			fakeObject{"repo": "plum", "path": "/evs/plum", "id": fakeId(fakeProject), "kind": "general", "write": true, "url": "ur://plum-home/id:" + fakeId(fakeProject), "ref_mode": "git"},
			fakeObject{"repo": "notes", "path": "/evs/notes", "id": fakeId(fakeNotes), "kind": "vault", "write": true, "url": "ur://plum-home/id:" + fakeId(fakeNotes), "ref_mode": "file"}},
			"store": fakeObject{"mode": "hosted", "reachable": true, "queued": 0, "full": false}}
	}},
	// the skills of these runs are read by skill_read, and nobody here wrote one of their own
	"skill_find": {source: "skills", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"text": "No skill fits. Go on without one."}
	}},
	"evs_rg": {source: "evs:rg", trust: mcp.McpTrustMember, data: func(*fakeCall) fakeObject {
		return fakeObject{"text": "/evs/notes/todo.md:1:- order lamp oil\n", "exit_code": 0}
	}},
	"evs_write": {source: "evs:" + fakeId(fakeNotes), trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"status": "written", "repo": "notes", "path": fakePath(call, "todo.md"), "version": fakeTodoVersion + 1, "push_id": fakeId(fakePush)}
	}},
	"go_build": {source: "goapp", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"text": "Built. sha256: " + fakeGoAppSha256, "sha256": fakeGoAppSha256}
	}},
	"go_run": {source: "goapp", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"text": "It ended well.\n\n3 of 41 lines differ"}
	}},
	"harness_models": {source: "connected harness", trust: mcp.McpTrustUntrusted, data: func(call *fakeCall) fakeObject {
		// the open sessions of the person's connected harnesses, whose device and project are another's words
		return fakeObject{"models": fakeList{
			fakeObject{"model": "harness/codex/remote-large", "efforts": fakeList{"low", "high"}, "harness": "codex", "device": call.fence("laptop"),
				"label": call.fence("plum"), "state": "open"},
			fakeObject{"model": "harness/claude/remote-small", "harness": "claude", "device": call.fence("office"), "label": call.fence("gate"),
				"state": "busy"}}}
	}},
	"harness_run": fakeWaits("attached session", "outcome", fakeObject{"on": "session", "tainted": false}),
	"harness_run_steer": {source: "attached session", trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"outcome": "sent", "run": call.text("run", fakeId(fakeRun))}
	}},
	"harness_run_stop": {source: "attached session", trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"outcome": "sent", "run": call.text("run", fakeId(fakeRun))}
	}},
	"harness_run_wait": {source: "connected harness", trust: mcp.McpTrustUntrusted, data: func(call *fakeCall) fakeObject {
		return fakeObject{"run": call.text("run", fakeId(fakeRun)), "state": "done",
			"result": call.fence("The styles are done. The page still needs its pictures."), "stop_reason": "ended"}
	}},
	"listeners_list": {source: "listeners", trust: mcp.McpTrustMember, data: func(*fakeCall) fakeObject {
		return fakeObject{"withheld_count": 1, "devices": fakeList{
			fakeObject{"sidecar_id": fakeId(fakeLaptop), "client_name": "laptop", "private_name": "laptop." + fakeApex, "group": "this_device", "listed": true, "list_age_seconds": 40,
				"entries": fakeList{fakeObject{"address": "198.51.100.2:8000", "protocol": "tcp", "kind": "port", "badge": "reachable", "admits": "rule",
					"description": "(description withheld)", "description_writer": "laptop"}}},
			fakeObject{"sidecar_id": fakeId(fakeOffice), "client_name": "office", "private_name": "office." + fakeApex, "group": "own", "listed": true, "list_age_seconds": 900,
				"badge": "offline", "entries": fakeList{}}}}
	}},
	"mail_alias_create": fakeWaits("mail:aliases", "status", nil),
	"mail_alias_delete": fakeWaits("mail:aliases", "status", nil),
	"mail_aliases": {source: "mail:aliases", trust: mcp.McpTrustMember, data: func(*fakeCall) fakeObject {
		return fakeObject{"aliases": fakeList{fakeObject{"address": "sam@" + fakeApex, "alias": "sam", "kind": "id", "mailbox": fakeId(fakeMailbox),
			"members": fakeList{fakeId(fakeSam)}, "creator": fakeId(fakeSam), "known": true}}}
	}},
	"mail_list": {source: "mail:" + fakeId(fakeMailbox), trust: mcp.McpTrustUntrusted, data: func(call *fakeCall) fakeObject {
		message := func(id int, age time.Duration, from string, subject string, snippet string, seen bool) fakeObject {
			return fakeObject{"id": call.ago(age).Format("200601") + "/" + fakeId(id), "repo": "id:" + fakeId(fakeMailbox), "address": call.fence("sam@" + fakeApex),
				"time": call.stamp(age), "from": call.fence(from), "subject": call.fence(subject), "snippet": call.fence(snippet), "size": 2140,
				"attachment_count": 0, "seen": seen, "flagged": false, "spam": false, "labels": fakeList{}, "trust": "untrusted", "tls_label": "validated"}
		}
		return fakeObject{"unreadable": 0, "messages": fakeList{
			message(fakeMail, 14*time.Hour, "Ines <ines@plum.example>", "Saturday", "Hi, does ten still work for you?", false),
			message(fakeEarlierMail, 2*fakeDay, "orders@lamp.example", "Your order has shipped", "Your lamp oil is on its way.", true)}}
	}},
	"mail_read": {source: "mail:" + fakeId(fakeMailbox), trust: mcp.McpTrustUntrusted, data: func(call *fakeCall) fakeObject {
		text := "Hi, does ten still work for you? Ines"
		header := func(name string, value string) fakeObject {
			return fakeObject{"name": name, "value": call.fence(value)}
		}
		return fakeObject{"id": call.text("id", call.ago(14*time.Hour).Format("200601")+"/"+fakeId(fakeMail)), "repo": "id:" + fakeId(fakeMailbox), "address": call.fence("sam@" + fakeApex),
			"time": call.stamp(14 * time.Hour), "headers": fakeList{header("From", "Ines <ines@plum.example>"), header("To", "sam@"+fakeApex), header("Subject", "Saturday")},
			"text": call.fence(text), "attachments": fakeList{}, "attachment_count": 0, "seen": true, "flagged": false, "spam": false, "labels": fakeList{}, "trust": "untrusted",
			"tls_label": "validated", "tls_statement": "The last hop to this network used a validated certificate.", "start": 0, "total_chars": len(text)}
	}},
	"mail_send": fakeWaits("mail:send", "status", fakeObject{"recipients": fakeList{}, "sent_copy": false}),
	"record_append": {source: "record:append", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"entry_id": fakeId(fakeEntry), "log": "device/" + fakeId(fakeLaptop)}
	}},
	"record_query": {source: "record:device/" + fakeId(fakeLaptop), trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		row := func(entry int, kind string, run int, age time.Duration, body fakeObject) fakeObject {
			return fakeObject{"entry_id": fakeId(entry), "log": "device/" + fakeId(fakeLaptop), "kind": kind, "time": call.stamp(age), "writer": fakeId(fakeLaptop),
				"agent_id": fakeId(fakeAgent), "agent_label": fakeAgentN, "run_id": fakeId(run), "source": "observed", "tainted": false, "trust": "own", "state": "verified", "body": body}
		}
		return fakeObject{"untrusted_withheld": 0, "rows": fakeList{
			row(fakeEntry, "change", fakeRun, 25*time.Hour, fakeObject{"path": "plum/style.css", "operation": "write"}),
			row(fakeEarlierEntry, "approval_use", fakeEarlierRun, 3*fakeDay, fakeObject{"approval_id": fakeId(fakeApproval), "tool": "mail_send"})}}
	}},
	"run_coverage": {source: "record:coverage", trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"rows": fakeList{fakeObject{"run_id": fakeId(fakeRun), "log": "device/" + fakeId(fakeLaptop), "harness": "ur", "sources": fakeList{"observed"}, "gaps": fakeList{},
			"first_seq": 1, "last_seq": 38, "ended": true, "time": call.stamp(25 * time.Hour), "trust": "own"}}}
	}},
	"run_restore": {source: "restore:" + fakeId(fakeRun), trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"status": "preview", "preview_id": fakeId(fakePreview), "restored": fakeList{}, "conflicts": fakeList{}, "diff": fakeList{
			fakeObject{"path": "style.css", "from": fakeObject{"kind": "file", "mode": "100644", "size": 812}, "to": fakeObject{"kind": "file", "mode": "100644", "size": 640}}}}
	}},
	"search": {source: "search", trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"hits": fakeList{
			fakeObject{"hit_id": fakeHex(fakeNotes), "repo": "notes", "path": "/evs/notes/todo.md", "network": "plum-home", "doc": fakeObject{"type": "file", "key": fakeId(fakeNotes)}, "version": fakeTodoVersion,
				"time": call.stamp(26 * time.Hour), "match": "possible", "partition": "current", "trust": "own", "source": "index", "fields": fakeObject{"path": "todo.md"},
				"snippet": "- order lamp oil", "open": fakeObject{"tool": "evs_read", "arguments": fakeObject{"path": "/evs/notes/todo.md", "version": fakeTodoVersion}}}},
			"coverage": fakeList{fakeObject{"repo": "notes", "indexed_through": 24, "state": "searched"}}, "counts": fakeCounts(0, 2),
			"status": fakeObject{"complete": true, "tainted": false, "trust": "own", "metered_bytes": 0}}
	}},
	"search_agents": {source: "search_agents", trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"groups": fakeList{fakeAgentGroup(call)}, "coverage": fakeList{fakeObject{"repo": "id:" + fakeId(fakeAgents), "indexed_through": 24, "state": "searched"}},
			"counts": fakeCounts(1, 2), "complete": true, "tainted": false, "trust": "own"}
	}},
	"search_status": {source: "search_status", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		repo := func(name string) fakeObject {
			return fakeObject{"repo": name, "index_on": true, "format_supported": true, "all_cached_bytes": 40960, "all_missing_bytes": 0, "uncovered": 0}
		}
		return fakeObject{"repos": fakeList{repo("plum"), repo("notes")}}
	}},
	"service_call": {source: "service", trust: mcp.McpTrustUntrusted, data: func(call *fakeCall) fakeObject {
		if method := strings.ToUpper(call.text("method", "GET")); method != "GET" && method != "HEAD" {
			return fakeObject{"status": fakePending, "approval_id": fakeId(fakeWaiting)}
		}
		return fakeObject{"status": "answered", "text": call.fence("[]")}
	}},
	"socket_list": {source: "sockets:list", trust: mcp.McpTrustMember, data: func(*fakeCall) fakeObject {
		return fakeObject{"names": fakeList{fakeObject{"name": "preview", "listening": false}}, "dropped_count": 0, "complete": true}
	}},
	"socket_listen": fakeWaits("sockets:listen", "status", fakeObject{"serving": false}),
	"socket_status": {source: "sockets:status", trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"name": call.text("name", "preview"), "listening": false, "serving": false, "draining": false, "inflight": 0, "local_port": 0}
	}},
	"socket_unlisten": {source: "sockets:unlisten", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"status": "not_listening"}
	}},
	"support_list": {source: "support:urnetwork", trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"items": fakeList{fakeObject{"entry": fakeId(fakeSupport), "status": "received", "final": false, "senders": fakeList{fakeAgentN}, "messages": 1, "replies": 0,
			"unread_replies": 0, "first_time": call.stamp(3 * fakeDay), "time": call.stamp(3 * fakeDay)}}}
	}},
	"support_read": {source: "support:urnetwork", trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"entry": call.text("entry", fakeId(fakeSupport)), "status": "received", "final": false, "messages": fakeList{
			fakeObject{"seq": 1, "from": fakeAgentN, "text": "A file name with a space in it isn't shown whole in the list.", "time": call.stamp(3 * fakeDay), "reply": false}}}
	}},
	"support_send": {source: "support:urnetwork", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"outcome": fakePending, "client_ref": fakeId(fakeMessage), "approval_id": fakeId(fakeWaiting)}
	}},
	"team_agents": {source: "config:agents", trust: mcp.McpTrustMember, data: func(*fakeCall) fakeObject {
		return fakeObject{"version": 12, "agents": fakeList{fakeObject{"sidecar_id": fakeId(fakeOffice), "tag_ids": fakeList{"tag:build"}, "sponsor_member_id": fakeId(fakeSam),
			"ephemeral": false, "revoked": false, "parked": false}}, "delegations": fakeList{}}
	}},
	"team_members": {source: "config:members", trust: mcp.McpTrustMember, data: func(*fakeCall) fakeObject {
		device := func(id int) fakeObject {
			return fakeObject{"sidecar_id": fakeId(id), "read_only": false, "ephemeral": false, "revoked": false, "parked": false, "consented": true, "approval_capable": id == fakePhone,
				"config_writer": id == fakeLaptop}
		}
		return fakeObject{"version": 12, "members": fakeList{
			fakeObject{"member_id": fakeId(fakeSam), "role": "admin", "devices": fakeList{device(fakeLaptop), device(fakePhone)}},
			fakeObject{"member_id": fakeId(fakeInes), "role": "member", "devices": fakeList{device(fakeOffice)}}}}
	}},
	"thread_file": {source: "open threads", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"threads": fakeList{fakeId(fakeThread)}}
	}},
	"threads_list": {source: "open threads", trust: mcp.McpTrustUntrusted, data: func(*fakeCall) fakeObject {
		return fakeObject{"threads": fakeList{fakeId(fakeThread) + " | work | The plum page still needs its pictures | next: ask for them | where: plum | age: 1d | source: agent"}}
	}},
	"tls_publish": fakeWaits("tls:publish", "status", fakeObject{"serving": false}),
	"tls_unpublish": {source: "tls:unpublish", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"status": "not_published"}
	}},
	"web_search": {source: "web_search:brave", trust: mcp.McpTrustUntrusted, data: func(call *fakeCall) fakeObject {
		return fakeObject{"text": "Searched with Brave.\n" + call.fence("[1] Lamps, compared — https://lamp.example/compared\nWhich lamp burns longest."), "engine": "brave", "results": 1, "price_nano_usd": 6000000}
	}},

	// the tools of the Harness that ur's MCP server hasn't
	"agent_launch": {source: "harness", trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"agent": fakeId(fakeAgent), "name": call.text("name", "helper"), "run": fakeId(fakeRun), "model": "local-small", "where": "local", "status": "launched"}
	}},
	"agent_prompt": {source: "harness", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"agent": fakeId(fakeAgent), "name": "helper", "status": "sent", "mode": "steer"}
	}},
	"agent_stop": {source: "harness", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"agent": fakeId(fakeAgent), "name": "helper", "status": "stopped"}
	}},
	"agent_wait": {source: "harness", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"agent": fakeId(fakeAgent), "name": "helper", "status": "settled", "stop_reason": "ended", "message": "There was nothing left to do."}
	}},
	"ask_person": {source: "harness", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"asked": fakeId(fakeMessage), "notice": "Go on with what the answer won't change; the answer comes as a message."}
	}},
	"compute_budget_raise": fakeWaits("compute:budget", "status", nil),
	"connection_request": {source: "service", trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"kind": "connection_request", "request_id": fakeId(fakeMessage), "service": call.text("service", "github"), "state": "waiting for the person"}
	}},
	"git": {source: "harness", trust: mcp.McpTrustUntrusted, data: func(call *fakeCall) fakeObject {
		// what a new project with one commit prints, and nothing for any other command
		printed := map[string]string{"status": "On branch main\nnothing to commit, working tree clean\n", "branch": "* main\n", "log": "4c1d0e7 The first page\n"}
		words, _ := call.arguments["args"].([]any)
		text := ""
		if 0 < len(words) {
			word, _ := words[0].(string)
			text = printed[word]
		}
		return fakeObject{"exit_code": 0, "stdout": call.fence(text), "stderr": ""}
	}},
	"harness_list": {source: "harness", trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"runs": fakeList{fakeObject{"run": fakeId(fakeRun), "title": "tidy the plum page", "state": "ended", "started": call.stamp(26 * time.Hour)}}}
	}},
	"harness_runs": {source: "harness", trust: mcp.McpTrustOwn, data: func(call *fakeCall) fakeObject {
		return fakeObject{"runs": fakeList{fakeObject{"run": fakeId(fakeRun), "title": "tidy the plum page", "state": "ended", "started": call.stamp(26 * time.Hour)}}}
	}},
	"job_read": {source: "harness", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"jobs": fakeList{}, "note": "you started no job"}
	}},
	"job_stop": {source: "harness", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"jobs": fakeList{}, "note": "you started no job"}
	}},
	"job_wait": {source: "harness", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"jobs": fakeList{}, "note": "you started no job"}
	}},
	"memory_note": {source: "harness", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"note": "Preference pending a successful check or the person's approval."}
	}},
	"models_list": {source: "harness", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"models": fakeList{fakeObject{"name": "local-small", "label": "local"}, fakeObject{"name": "remote-large", "label": "remote", "provider": "plum compute"}}}
	}},
	"report_problem": {source: "harness", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"note": "Reported. The person will see it. Go on with what you can, or end the run and say what stopped you."}
	}},
	"ssh_exec": {source: "enclave", trust: mcp.McpTrustUntrusted, data: func(call *fakeCall) fakeObject {
		return fakeObject{"stdout": call.fence(""), "stderr": call.fence("the enclave workshop is stopped\n"), "exit_code": 255, "truncated": false}
	}},
	"web_fetch": {source: "web", trust: mcp.McpTrustUntrusted, data: func(call *fakeCall) fakeObject {
		return fakeObject{"url": call.text("url", "https://lamp.example/"), "status": 200, "text": call.fence("Lamps, compared. Which lamp burns longest.")}
	}},
	"work_items": {source: "agents", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"items": fakeList{}, "revision": 1}
	}},
	"work_plan": {source: "agents", trust: mcp.McpTrustOwn, data: func(*fakeCall) fakeObject {
		return fakeObject{"items": fakeList{}, "revision": 1}
	}},
}

// The tool whose answer a command of ur prints, by the command's first words; the longest that fits counts.
var commandTools = map[string]string{
	"acl": "acl_grants", "agents": "agent_list", "approvals": "approval_status", "bridge": "bridge_list", "calendar": "calendar_list", "compute": "compute_balance",
	"compute spend": "compute_spend", "connections": "connections_list", "devices": "team_members", "enclave": "enclave_list", "evs": "evs_repos", "find": "evs_find",
	"listeners": "listeners_list", "ls": "evs_list", "mail": "mail_list", "mail aliases": "mail_aliases", "models": "harness_models", "record": "record_query",
	"rg": "evs_rg", "runs": "run_coverage", "search": "search", "socket": "socket_list", "support": "support_list", "threads": "threads_list", "web-search": "web_search",
}

// The words after a command that only ask it something.
var readingWords = map[string]bool{"": true, "ls": true, "list": true, "status": true, "show": true, "spend": true, "aliases": true, "read": true, "balance": true}

// Commands that take what to look for, and so read whatever follows them.
var searchingCommands = map[string]bool{"find": true, "ls": true, "rg": true, "search": true, "web-search": true}

// What a command of ur prints here: the made-up answer of the tool that does the same, or that a person has to allow it.
func fakeCommandOutput(words []string) string {
	command, verb := words[0], ""
	if 1 < len(words) && !strings.HasPrefix(words[1], "-") {
		verb = words[1]
	}
	name := commandTools[command]
	if longer := commandTools[command+" "+verb]; longer != "" {
		name = longer
	}
	if name == "" || !readingWords[verb] && !searchingCommands[command] {
		return fmt.Sprintf("Asked. A person has to allow this first: approval %s. Nothing has happened yet.\n", fakeId(fakeWaiting))
	}
	fake := toolFakes[name]
	return jsonText(fake.data(&fakeCall{arguments: map[string]any{}, now: time.Now(), fence: harnessFence(fake.source)})) + "\n"
}

// A value as JSON in one line.
func jsonText(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		// only a made-up value that can't be JSON, which the test of the answers finds
		return ""
	}
	return string(data)
}

// The marks sidecar's Harness and its commands put around an outsider's words.
func harnessFence(source string) func(words string) string {
	return func(words string) string { return sidecar.HarnessUntrustedText(source, words) }
}
