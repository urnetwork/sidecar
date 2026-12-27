//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
)

// Mail that the join marks spam or trash is found when a search asks for it by name, each alone or both, and by no
// search that does not; an unknown word is refused.
func TestSearchToolsIncludeSpamAndTrash(t *testing.T) {
	month := MailYearMonth(202611)
	spamId, trashId, plainId := evsTestId("spam message"), evsTestId("trash message"), evsTestId("plain message")
	documents := []*indexPendingDocument{}
	for index, id := range []Id{spamId, trashId, plainId} {
		document := testEngineDocument(t, "mail", index, 1, MailMessagePath(month, id), "harbor tickets")
		document.row.docKind = indexDocMail
		document.row.fields = [len(document.row.fields)]string{}
		document.row.fields[indexFieldSubject] = "harbor tickets"
		documents = append(documents, document)
	}
	world := newTestEngineWorld(t, nil, documents...)
	world.engine.args.Join = &testSearchJoin{flags: map[Id]*SearchMailFlags{spamId: {Spam: true}, trashId: {Trash: true}, plainId: {}}}
	tools := testSearchTools(t, world)
	for _, c := range []struct {
		include []string
		want    []Id
	}{
		{want: []Id{plainId}},
		{include: []string{"spam"}, want: []Id{spamId, plainId}},
		{include: []string{"trash"}, want: []Id{trashId, plainId}},
		{include: []string{"spam", "trash"}, want: []Id{spamId, trashId, plainId}},
	} {
		env := &SearchToolEnv{Session: NewId()}
		result, err := tools.Search(t.Context(), env, &SearchToolArgs{Query: "harbor", Include: c.include})
		if err != nil {
			t.Fatal(err)
		}
		found := []string{}
		for _, hit := range result.Hits {
			ref, err := tools.OpenHit(env.Session, hit.HitId)
			if err != nil {
				t.Fatal(err)
			}
			found = append(found, ref.Path)
		}
		want := []string{}
		for _, id := range c.want {
			want = append(want, MailMessagePath(month, id))
		}
		slices.Sort(found)
		slices.Sort(want)
		if !slices.Equal(found, want) {
			t.Errorf("include %v found %v, want %v", c.include, found, want)
		}
	}
	if _, err := tools.Search(t.Context(), &SearchToolEnv{Session: NewId()}, &SearchToolArgs{Query: "harbor", Include: []string{"sent"}}); !errors.Is(err, ErrSearchToolArguments) {
		t.Fatalf("an unknown folder: %v", err)
	}
}

// search_agents over every network: each group names its network, the active ones first whichever network has them, cut
// to the limit together; an agent's shell is refused, and so is a network or a repo beside it.
func TestDaemonSearchAgentsAllNetworks(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	hosted := map[*Sidecar]*SearchTools{}
	networkIds := map[string]bool{}
	for _, label := range []string{"east", "west"} {
		world := newTestAgentsWorld(t)
		networkId := evsTestId(label + " network")
		networkIds[networkId.String()] = true
		shell := newSidecarBase(nil, cheapKeychainSettings())
		if err := daemon.AddSidecar(networkId, shell); err != nil {
			t.Fatal(err)
		}
		tools, err := NewSearchTools(world.engine, networkId, testTrustReader, nil)
		if err != nil {
			t.Fatal(err)
		}
		hosted[shell] = tools
	}
	agent := false
	for _, method := range DaemonSearchMethods(&DaemonSearchBackends{
		Tools:        func(shell *Sidecar) (*SearchTools, error) { return hosted[shell], nil },
		Secret:       func(*Sidecar) (func([]byte) bool, error) { return testSearchSecret, nil },
		UnderHarness: func(context.Context, *DaemonCall) bool { return agent },
	}) {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	session := &daemonSession{hello: &DaemonHello{Mode: DaemonModeControl}, done: done}
	call := func(params map[string]any) (*SearchAgentsToolResult, *DaemonRpcError) {
		line, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": DaemonMethodSearchAgents, "params": params})
		if err != nil {
			t.Fatal(err)
		}
		reply := daemon.dispatch(line, session, runUnbounded)
		if reply.Error != nil {
			return nil, reply.Error
		}
		result := &SearchAgentsToolResult{}
		if err := json.Unmarshal(reply.Result, result); err != nil {
			t.Fatal(err)
		}
		return result, nil
	}
	params := map[string]any{"task": "limiter", "scope": "all", "since": "2000-01-01T00:00:00Z"}
	result, failure := call(params)
	if failure != nil || len(result.Groups) != 6 || !result.Complete || result.Counts.UntrustedWithheld != 4 {
		t.Fatalf("every network's agents: %+v, %+v", result, failure)
	}
	seen := map[string]int{}
	for index, group := range result.Groups {
		if !networkIds[group.Network] {
			t.Fatalf("a group of no hosted network: %+v", group)
		}
		seen[group.Network] += 1
		if group.Active != (index < 4) {
			t.Fatalf("group %d is active: %t", index, group.Active)
		}
	}
	if len(seen) != 2 {
		t.Fatalf("groups of %v", seen)
	}
	params["limit"] = 3
	if result, failure = call(params); failure != nil || len(result.Groups) != 3 {
		t.Fatalf("limit 3: %+v, %+v", result, failure)
	}
	for name, value := range map[string]any{"network": evsTestId("east network").String(), "repos": []string{evsTestId("repo").String()}} {
		narrowed := map[string]any{"task": "limiter", "scope": "all", name: value}
		if _, failure := call(narrowed); failure == nil {
			t.Errorf("every network beside %s", name)
		}
	}
	agent = true
	if _, failure := call(params); failure == nil || failure.Message != errDaemonSearchAllPerson.Error() {
		t.Fatalf("an agent's shell asked every network: %+v", failure)
	}
}

// With more, search_agents reads the older index too and has no start of its own; without, it starts AgentsSince back.
func TestSearchAgentsMoreReadsTheOlderIndex(t *testing.T) {
	world := newTestAgentsWorld(t)
	for _, more := range []bool{false, true} {
		var asked *SearchRequest
		world.engine.stateLock.Lock()
		before := len(world.engine.streams)
		world.engine.stateLock.Unlock()
		if before != 0 {
			t.Fatalf("%d searches still run", before)
		}
		_, err := world.engine.Agents(t.Context(), NewId(), evsTestId("network"), &SearchAgentsRequest{
			Task: "limiter", Reader: testTrustReader(), More: more,
			Fold: func(hits []SearchHit) []SearchHit {
				for _, stream := range world.engine.openStreams() {
					asked = stream.request
				}
				return hits
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if asked == nil || (asked.Scope == SearchAll) != more || asked.Since.IsZero() != more {
			t.Fatalf("more %t asked %+v", more, asked)
		}
	}
}
