//go:build !ios_extension && !sidecar_http

// Calls ordered by what they touch (DESIGN-COMPUTE §34.6, D-PAR-4, R-PAR-2, R-PAR-5): each call names, from its
// arguments, the keys it touches and whether it writes each, and a batch's calls are serialized only where those
// conflict, in the order the model gave them (AsyncFC). This replaces §7.5's Mode() and "a tool marked sequential
// makes its batch sequential" for every tool but those whose effect is the turn's own (harnessToolTurnWide).
//
//	file      file:<path>: read reads; write and edit write. ls, find, grep and rg read the directory they name as a
//	          workspace:<dir>, which holds every file beneath it, so a listing never overlaps a write under it
//	repo      repo:<root>: git status, log, diff, show and grep read; every other git command writes
//	evs       evs:<repo's id>/<path>, however a call names the repo: evs_read, evs_list and evs_history read, and read, ls,
//	          find, grep and rg on a path of /evs; evs_write and evs_delete write; a read by a search hit, which names no
//	          path, reads every evs: key
//	workspace workspace:<dir>: bash reads its workspace for a command on the read-only list and writes it otherwise;
//	          a read-only pipeline whose only writes are > or >> to plain names, or tee's, writes those names as file:
//	          keys and reads its workspace. A leading "cd <dir> &&" makes that directory the command's workspace, where
//	          the rest names nothing outside it (harness_host_command.go) and no git, which has its whole repository
//	launch    agent_launch reads every key, for the child may read all that was written before it. Among its own agent's
//	          calls it writes every key and so runs in call order, behind the reads whose taint its gate checks. Another
//	          agent's long read in the workspace they share holds up no launch (§35.13). A launch that waits for room on
//	          its host gives its keys up until there is some (copyLease)
//	wait      agent_wait reads agent:<id> among its own agent's calls alone: what it waits for may need any key of the
//	          workspace the two share
//	agent     agent_prompt and agent_stop write agent:<id>, the id also where the call gives the agent's name, so a
//	          wait after a prompt in one batch waits for that prompt's answer. A child the caller launched on another device
//	          or in an enclave has its id too, however it is named (callKeys). Any other agent elsewhere keeps the name it
//	          was called by
//	enclave   ssh_exec writes enclave:<host>. One that may run in several enclaves (§35.16) is a build or a shard of its
//	          own, so it only keeps the order of its own agent's calls
//	none      result_read, skill_read, skill_find, web_search, web_fetch, compute_balance: nothing the run shares
//	turn      ask_person, work_plan, work_items, tools_load, context_edit: the turn's own, which run in call order with
//	          their batch and touch nothing a job or another agent of the workspace does
//	ur        a weak harness's ur command that only reads touches what its tool does (commandKeys)
//	unknown   any other tool, unless it names its keys (HarnessToolKeyed), writes every key
//
// Keys nest: a workspace:<dir> or repo:<root> holds every file: and repo: key beneath it. Two keys conflict where one
// holds the other, or they are the same, and at least one writes. Paths are compared in the workspace's form
// (harnessWorkspacePath) and case-folded, so two spellings of one file on a case-insensitive disk are one key; a path
// the workspace refuses names its whole workspace, which the call's own refusal then answers.

package sidecar

import (
	"context"
	"encoding/json"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Where a key points (§34.6's kinds).
type harnessKeyKind string

const (
	harnessKeyFile      harnessKeyKind = "file"
	harnessKeyRepo      harnessKeyKind = "repo"
	harnessKeyEvs       harnessKeyKind = "evs"
	harnessKeyWorkspace harnessKeyKind = "workspace"
	// every key: what a call of a tool that names none writes
	harnessKeyEvery harnessKeyKind = "*"
)

// One key a call touches.
type HarnessToolKey struct {
	// file, repo, evs or workspace, or * for every key; §34.6's conn, enclave, agent and screen keys come with their
	// tools' own Keys
	Kind string
	// the path, id or name, "" for screen and *
	Name   string
	Writes bool
	// The key orders the call among its own agent's calls alone. Another agent of the same workspace never waits on it.
	ownCalls bool
}

// The key as the run shows it: kind:name.
func (self HarnessToolKey) String() string {
	if self.Name == "" {
		return self.Kind
	}
	return self.Kind + ":" + self.Name
}

// Beside HarnessTool: a tool that names the keys a call touches from its arguments (§34.6). An empty, non-nil answer
// touches nothing the run shares; nil writes every key, as a tool that names none.
type HarnessToolKeyed interface {
	Keys(args []byte) []HarnessToolKey
}

// Whether a tool's calls are the turn's own business, so a batch holding one runs in call order as Pi's sequential
// tools did: ask_person, whose question binds its turn (harness_question.go), work_plan and work_items, tools_load,
// which changes the turn's tool set, and context_edit, which edits the turn's context.
func harnessToolTurnWide(tool HarnessTool) bool {
	switch tool.(type) {
	case *harnessAskPersonTool, *harnessWorkTool, *harnessToolsLoadTool, *harnessContextEditTool:
		return true
	}
	return false
}

// The keys a call of this agent touches: harnessCallKeys's, with the id of a child on another host, which only the agent
// that launched it can tell, in place of <where>/<name>. So every spelling of one child is one key. An agent here may be
// named as such a child is spelled, so a name is looked up in the order the call itself will: agent_stop and a wait for
// one agent ask the caller's children elsewhere first, agent_prompt and a wait for several the agents here.
func (self *harnessAgent) callKeys(tool HarnessTool, args []byte) []HarnessToolKey {
	var places *EvsPlaces
	if network := self.harness.network; network != nil {
		places = harnessPlacesOf(context.Background(), network, self.harness.clock.Now())
	}
	return harnessCallKeysNamed(tool, args, places, func(name string, childrenFirst bool) string {
		childId, child, err := self.linkedChildById(name)
		linked := err == nil && child != nil
		if linked && childrenFirst {
			return childId.String()
		}
		if here := harnessAgentKeyName(tool, name); here != name || !linked {
			return here
		}
		return childId.String()
	})
}

// The keys one call touches whoever makes it, as the file header says.
func harnessCallKeys(tool HarnessTool, args []byte) []HarnessToolKey {
	return harnessCallKeysNamed(tool, args, nil, func(name string, _ bool) string { return harnessAgentKeyName(tool, name) })
}

// harnessCallKeys, an agent: key named by agentKey, told whether the call asks its caller's children elsewhere first, and
// every spelling of a place in the network made one by places, nil for a caller that has no network.
func harnessCallKeysNamed(tool HarnessTool, args []byte, places *EvsPlaces, agentKey func(name string, childrenFirst bool) string) []HarnessToolKey {
	if harnessToolTurnWide(tool) {
		return []HarnessToolKey{}
	}
	if keyed, ok := tool.(HarnessToolKeyed); ok {
		if keys := keyed.Keys(args); keys != nil {
			return keys
		}
		return []HarnessToolKey{{Kind: string(harnessKeyEvery), Writes: true}}
	}
	path := func() string {
		var named struct {
			Path string `json:"path"`
		}
		if json.Unmarshal(args, &named) != nil {
			return ""
		}
		return named.Path
	}
	switch tool.Name() {
	case "read", "write", "edit", "ls":
		if name := path(); isEvsPlaceText(name) {
			return []HarnessToolKey{harnessPlaceKey(places, "", name, tool.Name() == "write" || tool.Name() == "edit")}
		}
	}
	switch tool.Name() {
	case "read":
		return []HarnessToolKey{harnessFileKey(path(), false)}
	case "write", "edit":
		return []HarnessToolKey{harnessFileKey(path(), true)}
	case "ls":
		return []HarnessToolKey{harnessWorkspaceKey(path(), false)}
	case "find", "grep", "rg":
		var command struct {
			Args []string `json:"args"`
		}
		keys := []HarnessToolKey{}
		if !isEvsPlaceText(path()) {
			keys = append(keys, harnessWorkspaceKey(path(), false))
		}
		if json.Unmarshal(args, &command) == nil {
			for _, arg := range append(command.Args, path()) {
				if isEvsPlaceText(arg) {
					keys = append(keys, harnessPlaceKey(places, "", arg, false))
				}
			}
		}
		return keys
	case HarnessToolSearch:
		var scope struct {
			Repos []string `json:"repos"`
		}
		if json.Unmarshal(args, &scope) != nil || len(scope.Repos) == 0 {
			return []HarnessToolKey{{Kind: string(harnessKeyEvs)}}
		}
		keys := make([]HarnessToolKey, 0, len(scope.Repos))
		for _, repo := range scope.Repos {
			keys = append(keys, harnessPlaceKey(places, repo, "", false))
		}
		return keys
	case "calendar_list", "calendar_add", "calendar_update", "calendar_delete":
		var link struct {
			Calendar string `json:"calendar"`
		}
		if json.Unmarshal(args, &link) == nil {
			return []HarnessToolKey{{Kind: "conn", Name: strings.ToLower(link.Calendar), Writes: tool.Name() != "calendar_list"}}
		}
	case "connections_list":
		return []HarnessToolKey{{Kind: "conn"}}
	case "service_call":
		var request struct {
			Connection string `json:"connection"`
			Method     string `json:"method"`
		}
		if json.Unmarshal(args, &request) == nil {
			read := request.Method == "GET" || request.Method == "HEAD"
			return []HarnessToolKey{{Kind: "conn", Name: strings.ToLower(request.Connection), Writes: !read}}
		}
	case harnessToolBash:
		var named struct {
			Command *string `json:"command"`
		}
		if json.Unmarshal(args, &named) != nil || named.Command == nil {
			return []HarnessToolKey{harnessWorkspaceKey(".", true)}
		}
		return harnessBashKeys(*named.Command)
	case "git":
		var named struct {
			Args []string `json:"args"`
		}
		if json.Unmarshal(args, &named) != nil || len(named.Args) == 0 {
			return []HarnessToolKey{{Kind: string(harnessKeyRepo), Name: ".", Writes: true}}
		}
		root := "."
		if len(named.Args) >= 3 && named.Args[0] == "-C" {
			root = harnessWorkspaceKey(named.Args[1], false).Name
			named.Args = named.Args[2:]
		}
		key := HarnessToolKey{Kind: string(harnessKeyRepo), Name: root}
		switch named.Args[0] {
		case "status", "log", "diff", "show", "grep":
		default:
			key.Writes = true
		}
		return []HarnessToolKey{key}
	case HarnessToolJobRead, HarnessToolJobWait, HarnessToolJobStop:
		// The job owns the file keys. Its controller must be able to stop
		// it even while an otherwise exclusive job owns the entire workspace.
		return []HarnessToolKey{}
	case HarnessToolAgentLaunch:
		return []HarnessToolKey{{Kind: string(harnessKeyEvery)}, {Kind: string(harnessKeyEvery), Writes: true, ownCalls: true}}
	case "agent_wait", "agent_prompt", "agent_stop", "agent_send":
		var target struct {
			Agent  string   `json:"agent"`
			Agents []string `json:"agents"`
		}
		if json.Unmarshal(args, &target) == nil {
			if tool.Name() == HarnessToolAgentWait && len(target.Agents) > 0 {
				keys := make([]HarnessToolKey, 0, len(target.Agents))
				for _, name := range target.Agents {
					keys = append(keys, HarnessToolKey{Kind: "agent", Name: agentKey(name, false), ownCalls: true})
				}
				return keys
			}
			waits := tool.Name() == HarnessToolAgentWait
			childrenFirst := waits || tool.Name() == HarnessToolAgentStop
			return []HarnessToolKey{{Kind: "agent", Name: agentKey(target.Agent, childrenFirst), Writes: !waits, ownCalls: waits}}
		}
	case "ssh_exec", "enclave_list", "enclave_create", "enclave_delete", "enclave_start", "enclave_stop":
		var target struct {
			Name    string   `json:"name"`
			Host    string   `json:"host"`
			Enclave string   `json:"enclave"`
			OrHosts []string `json:"or_hosts"`
		}
		if json.Unmarshal(args, &target) == nil {
			if tool.Name() == "ssh_exec" && len(target.OrHosts) != 0 {
				return []HarnessToolKey{{Kind: string(harnessKeyEvery), Writes: true, ownCalls: true}}
			}
			if target.Name == "" {
				target.Name = target.Enclave
				if tool.Name() == "ssh_exec" {
					target.Name = target.Host
				}
			}
			return []HarnessToolKey{{Kind: "enclave", Name: target.Name, Writes: tool.Name() != "enclave_list"}}
		}
	case "ui_request":
		return []HarnessToolKey{{Kind: "screen", Writes: true}}
	case HarnessToolEvsRead, HarnessToolEvsList, HarnessToolEvsHistory:
		return []HarnessToolKey{harnessEvsKey(places, args, false)}
	case HarnessToolEvsWrite, HarnessToolEvsDelete:
		return []HarnessToolKey{harnessEvsKey(places, args, true)}
	case HarnessToolEvsRepos, HarnessToolResultRead, HarnessToolSkillRead, HarnessToolSkillFind, WebSearchToolName, "web_fetch",
		"compute_balance", "models_list", "listeners_list":
		return []HarnessToolKey{}
	}
	return []HarnessToolKey{{Kind: string(harnessKeyEvery), Writes: true}}
}

// The <id> of an agent: key for the agent a call names by its id or its name: its id where it is one of the tool's own
// Harness, so every spelling of it is one key, else the name as given. The tool is asked by what it can do and not by
// its type, for agent_prompt wraps the agent tool the others are (harness_tool_agent_prompt.go).
func harnessAgentKeyName(tool HarnessTool, name string) string {
	agentTool, ok := tool.(interface{ agentIdOf(name string) (Id, bool) })
	if !ok {
		return name
	}
	id, ok := agentTool.agentIdOf(name)
	if !ok {
		return name
	}
	return id.String()
}

// A file: key for a workspace path, or its whole workspace where the path does not read.
func harnessFileKey(name string, writes bool) HarnessToolKey {
	held, err := harnessWorkspacePath(name)
	if err != nil || name == "" {
		return harnessWorkspaceKey(".", writes)
	}
	if held == "." {
		return HarnessToolKey{Kind: string(harnessKeyWorkspace), Name: ".", Writes: writes}
	}
	return HarnessToolKey{Kind: string(harnessKeyFile), Name: strings.ToLower(held), Writes: writes}
}

// A workspace: key for a directory, "." where it names none or does not read.
func harnessWorkspaceKey(name string, writes bool) HarnessToolKey {
	held, err := harnessWorkspacePath(name)
	if err != nil || name == "" {
		held = "."
	}
	return HarnessToolKey{Kind: string(harnessKeyWorkspace), Name: strings.ToLower(held), Writes: writes}
}

// An evs: key for an evs tool's repo and path; every evs: key where it names no path.
func harnessEvsKey(places *EvsPlaces, args []byte, writes bool) HarnessToolKey {
	var named struct {
		Repo string `json:"repo"`
		Path string `json:"path"`
	}
	if json.Unmarshal(args, &named) != nil || named.Repo == "" && named.Path == "" {
		return HarnessToolKey{Kind: string(harnessKeyEvs), Name: "", Writes: writes}
	}
	return harnessPlaceKey(places, named.Repo, named.Path, writes)
}

// An evs: key for a place of the network, by the repo's id, so that a file has one key however a call names it. Every
// evs: key where the place doesn't read, and the text itself where there is no network to read it by.
func harnessPlaceKey(places *EvsPlaces, repo string, path string, writes bool) HarnessToolKey {
	key := HarnessToolKey{Kind: string(harnessKeyEvs), Writes: writes}
	path = strings.ReplaceAll(path, "\\", "/")
	if places == nil {
		text := strings.TrimPrefix(strings.TrimPrefix(repo+"/"+path, "/"), gitRemoteScheme)
		key.Name = strings.ToLower(strings.Trim(text, "/"))
		return key
	}
	place, err := places.Place(repo, path)
	if err != nil || place.RepoId == (Id{}) {
		return key
	}
	key.Name = strings.ToLower(strings.TrimSuffix(place.RepoId.String()+"/"+place.Path, "/"))
	return key
}

// The commands §34.6 reads as reading only, alone or piped into one another.
var harnessReadOnlyCommands = map[string]bool{
	"ls": true, "cat": true, "head": true, "tail": true, "wc": true, "stat": true, "rg": true, "grep": true,
	"find": true, "git": true,
}

// A bash command's keys (§34.6's read-only and writes rows): its directory read for a read-only pipeline, with the plain
// names it redirects to or tees written as file: keys; its directory written for anything else. The directory is
// workspace:. unless a leading cd names one, so test shards that each run in their own directory run at once. git reads
// and writes its whole repository from any directory of it, the index and the branch among it, and the repository may
// begin above the directory, so a command that names git keeps workspace:. wherever it runs.
func harnessBashKeys(command string) []HarnessToolKey {
	if directory, rest, ok := harnessCommandDirectory(command); ok {
		keys := harnessBashKeys(rest)
		wide := harnessNamesGit(rest)
		for i := range keys {
			if i == 0 && wide {
				// the directory's own key comes first, before the files the command writes there
				continue
			}
			keys[i].Name = strings.ToLower(path.Join(directory, keys[i].Name))
		}
		return keys
	}
	write := []HarnessToolKey{harnessWorkspaceKey(".", true)}
	if strings.ContainsAny(command, ";&`$(){}<\n\\'\"") {
		return write
	}
	keys := []HarnessToolKey{harnessWorkspaceKey(".", false)}
	for _, stage := range strings.Split(command, "|") {
		words := strings.Fields(stage)
		if len(words) == 0 {
			return write
		}
		// a redirect's target: "> name", ">name", ">> name"
		kept := []string{}
		for i := 0; i < len(words); i++ {
			word := words[i]
			if !strings.HasPrefix(word, ">") && strings.Contains(word, ">") {
				// a numbered descriptor's redirect, 2>name: its target is not read here
				return write
			}
			if strings.HasPrefix(word, ">") {
				target := strings.TrimLeft(word, ">")
				if target == "" {
					if i+1 == len(words) {
						return write
					}
					i += 1
					target = words[i]
				}
				if strings.HasPrefix(target, "&") || strings.ContainsAny(target, "*?[") {
					return write
				}
				keys = append(keys, harnessFileKey(target, true))
				continue
			}
			kept = append(kept, word)
		}
		if len(kept) == 0 {
			return write
		}
		name, arguments := kept[0], kept[1:]
		switch {
		case name == "tee":
			for _, target := range arguments {
				if strings.HasPrefix(target, "-") || strings.ContainsAny(target, "*?[") {
					return write
				}
				keys = append(keys, harnessFileKey(target, true))
			}
		case !harnessReadOnlyCommands[name]:
			return write
		case name == "find":
			for _, argument := range arguments {
				if argument == "-delete" || strings.HasPrefix(argument, "-exec") || strings.HasPrefix(argument, "-ok") ||
					strings.HasPrefix(argument, "-fprint") {
					return write
				}
			}
		case name == "git":
			if len(arguments) == 0 {
				return write
			}
			switch arguments[0] {
			case "status", "log", "diff", "show":
			default:
				return write
			}
			for _, argument := range arguments[1:] {
				if argument == "--output" || strings.HasPrefix(argument, "--output=") || argument == "--ext-diff" {
					return write
				}
			}
		}
	}
	return keys
}

// Whether one key holds the other: a workspace: or repo: key holds every file: and repo: key beneath it.
func harnessKeyHolds(outer HarnessToolKey, inner HarnessToolKey) bool {
	if outer.Kind != string(harnessKeyWorkspace) && outer.Kind != string(harnessKeyRepo) {
		return false
	}
	if inner.Kind != string(harnessKeyFile) && inner.Kind != string(harnessKeyRepo) && inner.Kind != string(harnessKeyWorkspace) {
		return false
	}
	return outer.Name == "." || inner.Name == outer.Name || strings.HasPrefix(inner.Name, outer.Name+"/")
}

// Whether two keys conflict: the same or one holding the other, and at least one writes. Every key conflicts with *,
// and an evs: key naming no path with every evs: key.
func harnessKeysConflict(a HarnessToolKey, b HarnessToolKey) bool {
	if !a.Writes && !b.Writes {
		return false
	}
	if a.Kind == string(harnessKeyEvery) || b.Kind == string(harnessKeyEvery) {
		return true
	}
	if a.Kind == string(harnessKeyEvs) && b.Kind == string(harnessKeyEvs) {
		left, right := strings.TrimSuffix(a.Name, "/"), strings.TrimSuffix(b.Name, "/")
		return left == "" || right == "" || left == right || strings.HasPrefix(left, right+"/") || strings.HasPrefix(right, left+"/")
	}
	if a.Kind == b.Kind && (a.Name == b.Name || a.Name == "" || b.Name == "") {
		return true
	}
	return harnessKeyHolds(a, b) || harnessKeyHolds(b, a)
}

// The first key of a that conflicts with one of b's, and whether any does.
func harnessCallsConflict(a []HarnessToolKey, b []HarnessToolKey) (HarnessToolKey, bool) {
	for _, left := range a {
		for _, right := range b {
			if harnessKeysConflict(left, right) {
				return left, true
			}
		}
	}
	return HarnessToolKey{}, false
}

// Reservations are made in call order before dispatch. A retry after approval joins the same queue anew.
type harnessKeyQueue struct {
	stateLock sync.Mutex
	active    []*harnessKeyClaim
}

// One call and the completions that must precede it.
type harnessKeyClaim struct {
	queue *harnessKeyQueue
	// whose call it is, zero where the queue is no workspace's
	agentId Id
	keys    []HarnessToolKey
	callId  string
	done    chan struct{}
	earlier []*harnessKeyClaim
	// The call gave its keys up, and holds none until it claims some again.
	yielded bool
	// What the call holds in place of the keys it gave up.
	later *harnessKeyClaim
}

// The keys of a call that another agent's calls see.
func harnessOutsideKeys(keys []HarnessToolKey) []HarnessToolKey {
	return slices.DeleteFunc(slices.Clone(keys), func(key HarnessToolKey) bool { return key.ownCalls })
}

// The first of this call's keys that conflicts with one of an earlier call's, and whether any does.
func (self *harnessKeyClaim) conflict(earlier *harnessKeyClaim) (HarnessToolKey, bool) {
	if self.agentId == earlier.agentId {
		return harnessCallsConflict(self.keys, earlier.keys)
	}
	return harnessCallsConflict(harnessOutsideKeys(self.keys), harnessOutsideKeys(earlier.keys))
}

// Reserve for a caller that is no agent.
func (self *harnessKeyQueue) reserve(keys []HarnessToolKey, callId string) *harnessKeyClaim {
	return self.reserveCall(Id{}, keys, callId)
}

// Capture the dependencies of an agent's call before any later call may enter.
func (self *harnessKeyQueue) reserveCall(agentId Id, keys []HarnessToolKey, callId string) *harnessKeyClaim {
	claim := &harnessKeyClaim{queue: self, agentId: agentId, keys: keys, callId: callId, done: make(chan struct{})}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, earlier := range self.active {
		if _, conflict := claim.conflict(earlier); conflict {
			claim.earlier = append(claim.earlier, earlier)
		}
	}
	self.active = append(self.active, claim)
	return claim
}

// Canceled calls cannot execute, even when the conflicting key is released simultaneously.
func (self *harnessKeyClaim) acquire(ctx context.Context, agent *harnessAgent) error {
	for _, earlier := range self.earlier {
		key, _ := self.conflict(earlier)
		wait := &HarnessWait{Row: "K-19", Cause: HarnessWaitKey, Holds: HarnessWaitHoldsCall, RunId: agent.run.Id(),
			AgentId: agent.id, CallId: self.callId, On: "call " + earlier.callId + " touching " + key.String()}
		stop := agent.helpWhileKeyWaits()
		err := agent.harness.Wait(ctx, wait, earlier.done, nil)
		stop()
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}

// A parked action may expire in the queue for its target or the screen.
// Recheck the clock after acquiring the key even when the timer fired late.
func (self *harnessKeyClaim) acquireUntil(ctx context.Context, agent *harnessAgent, expires time.Time) error {
	if !agent.harness.clock.Now().Before(expires) {
		return ErrHarnessWaitDeadline
	}
	bounded, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := ClockAfterFuncAt(agent.harness.clock, expires, cancel)
	defer stop()
	if err := self.acquire(bounded, agent); err != nil {
		return err
	}
	if !agent.harness.clock.Now().Before(expires) {
		return ErrHarnessWaitDeadline
	}
	return nil
}

// What a running call and whoever shows its end each call once: claim goes at the later of the two, so the run shows no
// call behind this one to end before it. A call that became a job is shown to end first, and holds its keys on.
func (self *harnessKeyQueue) releaseShown(claim *harnessKeyClaim) func() {
	left := atomic.Int32{}
	left.Store(2)
	return func() {
		if left.Add(-1) == 0 {
			self.release(claim)
		}
	}
}

// Wake all dependent calls only after the effect and its result have settled.
func (self *harnessKeyQueue) release(claim *harnessKeyClaim) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !claim.yielded {
		self.leaveWithLock(claim)
	}
}

// End what claim holds now.
func (self *harnessKeyQueue) leaveWithLock(claim *harnessKeyClaim) {
	if claim.later != nil {
		claim = claim.later
	}
	index := slices.Index(self.active, claim)
	self.active = slices.Delete(self.active, index, index+1)
	close(claim.done)
}

// Carries a running call's claim to what may give it up on the way.
type harnessKeyClaimKey struct{}

// ctx for the call that holds claim.
func harnessKeyClaimContext(ctx context.Context, claim *harnessKeyClaim) context.Context {
	return context.WithValue(ctx, harnessKeyClaimKey{}, claim)
}

// The claim of the call of agentId that ctx is for, nil where it is for none.
func harnessKeyClaimOf(ctx context.Context, agentId Id) *harnessKeyClaim {
	claim, _ := ctx.Value(harnessKeyClaimKey{}).(*harnessKeyClaim)
	if claim == nil || claim.agentId != agentId {
		return nil
	}
	return claim
}

// Give the call's keys up while it waits for room on its host, so the calls behind it go on (K-97). One of them may be
// what makes the room, as the merge of a finished writer's branch is for the next writer's copy.
func (self *harnessKeyClaim) yield() error {
	self.queue.stateLock.Lock()
	defer self.queue.stateLock.Unlock()
	if !self.yielded {
		self.queue.leaveWithLock(self)
		self.yielded = true
	}
	return nil
}

// Whether the call holds no key now.
func (self *harnessKeyClaim) isYielded() bool {
	if self == nil {
		return false
	}
	self.queue.stateLock.Lock()
	defer self.queue.stateLock.Unlock()
	return self.yielded
}

// Claim keys in place of those given up, behind every call that touches them by now.
func (self *harnessKeyClaim) claimAgain(ctx context.Context, agent *harnessAgent, keys []HarnessToolKey) error {
	later := self.queue.reserveCall(self.agentId, keys, self.callId)
	self.queue.stateLock.Lock()
	self.later, self.yielded = later, false
	self.queue.stateLock.Unlock()
	return later.acquire(ctx, agent)
}
