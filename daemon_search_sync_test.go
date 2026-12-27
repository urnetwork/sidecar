//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecar

// search.sync (SEARCH-M10-30's control method): a round now on every followed ref, all's too with more, a repo it names
// alone; evict drops the cache and keeps the search state; a policy is one of §18.4's, "default" the host's, and an
// unknown one or a repo that is no id is refused with constant text; and --explain's terms read the query as normalizer
// 1 does.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSearchSyncRunsRoundsEvictsAndSetsThePolicy(t *testing.T) {
	world := newTestEngineWorld(t, nil, testLive("doc", 0, 1, testHeadKeys(0, 0)))
	states := newSearchStateTestWorld(t)
	state := func() (*SidecarSearchState, error) { return states.state, nil }
	reply, err := searchSyncNow(context.Background(), world.engine, state, nil, "", &DaemonSearchSyncParams{More: true})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Synced != 1 || len(reply.Failed) != 0 || reply.Evicted || reply.Policy != "" {
		t.Fatalf("a sync of every followed ref: %+v", reply)
	}
	repoId := world.sync.repoId
	reply, err = searchSyncNow(context.Background(), world.engine, state, &repoId, SearchPolicyNever, &DaemonSearchSyncParams{Evict: true, Policy: SearchPolicyNever})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Synced != 1 || !reply.Evicted || reply.Policy != SearchPolicyNever {
		t.Fatalf("a sync that evicts and sets the policy: %+v", reply)
	}
	if mode, err := states.state.Policy(repoId); err != nil || mode != SearchPolicyNever {
		t.Fatalf("the repo's policy %q, %v", mode, err)
	}
	other := NewId()
	reply, err = searchSyncNow(context.Background(), world.engine, state, &other, "", &DaemonSearchSyncParams{})
	if err != nil || reply.Synced != 0 {
		t.Fatalf("a repo nothing follows: %+v, %v", reply, err)
	}
	for _, params := range []*DaemonSearchSyncParams{{Policy: "sometimes"}, {Repo: "not an id"}} {
		if _, err := daemonSearchSync(context.Background(), nil, params); !errors.Is(err, ErrSearchSyncArguments) {
			t.Errorf("%+v: %v", params, err)
		}
	}
}

// search.policy sets the policy SetSearchPolicy sets, runs no round and answers what is now in force; search.status
// with device answers GetSearchStatus' one summary. Regression: the sdk sent both and the daemon served neither.
func TestDaemonSearchPolicyAndDeviceStatus(t *testing.T) {
	world := newSearchTestSidecar(t, nil)
	engine := newSearchTestEngine()
	engine.status = SearchStatus{IndexOn: true, FormatSupported: true, LatestFrom: time.UnixMilli(1766000000000), AllCachedByteCount: 4096, Uncovered: 2}
	installSearchTestEngine(t, world.sidecar, engine)
	methods := map[string]*DaemonMethod{}
	for _, method := range append(DaemonSearchMethods(nil), DaemonSearchSyncMethods()...) {
		methods[method.Name] = method
	}
	for _, name := range []string{DaemonMethodSearchPolicy, DaemonMethodSearchStatus} {
		if methods[name] == nil || !methods[name].Network || methods[name].Confirm {
			t.Fatalf("%s: %+v", name, methods[name])
		}
	}
	call := func(name string, params string, adjust func(call *DaemonCall)) (any, error) {
		call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: json.RawMessage(params), Sidecar: world.sidecar}
		if adjust != nil {
			adjust(call)
		}
		return methods[name].Handler(t.Context(), call)
	}
	repoId := NewId()
	standing := world.sidecar.searchPolicy(nil)
	named := fmt.Sprintf(`{"repo_id":%q,"policy":"never"}`, repoId.String())
	if reply, err := call(DaemonMethodSearchPolicy, named, nil); err != nil || reply.(*DaemonSearchPolicyReply).Policy != SearchPolicyNever {
		t.Fatalf("a repo's policy: %+v, %v", reply, err)
	}
	if of, every := world.sidecar.searchPolicy(&repoId), world.sidecar.searchPolicy(nil); of != SearchPolicyNever || every != standing {
		t.Fatalf("the policies in force: %q for the repo, %q for every repo", of, every)
	}
	reply, err := call(DaemonMethodSearchStatus, fmt.Sprintf(`{"device":true,"repo_id":%q}`, repoId.String()), nil)
	status, ok := reply.(*DaemonSearchDeviceStatus)
	if err != nil || !ok || !status.IndexOn || status.Policy != SearchPolicyNever || status.LatestFromMillis != 1766000000000 ||
		status.AllCachedThroughMillis != 0 || status.AllCachedByteCount != 4096 || status.Uncovered != 2 {
		t.Fatalf("the device's status: %+v, %v", reply, err)
	}
	for _, clear := range []string{`{"policy":""}`, `{"policy":"default"}`} {
		if _, err := call(DaemonMethodSearchPolicy, named, nil); err != nil {
			t.Fatal(err)
		}
		if reply, err := call(DaemonMethodSearchPolicy, clear, nil); err != nil || reply.(*DaemonSearchPolicyReply).Policy != standing {
			t.Fatalf("%s: %+v, %v", clear, reply, err)
		}
		if of := world.sidecar.searchPolicy(&repoId); of != standing {
			t.Fatalf("%s left the repo's %q", clear, of)
		}
	}

	// an agent's session, a session of no declared mode, an unknown policy or argument, and a call with no network
	other := NewId()
	for name, refused := range map[string]struct {
		method, params string
		adjust         func(call *DaemonCall)
		err            error
	}{
		"an agent's hello":     {method: DaemonMethodSearchPolicy, params: named, adjust: func(call *DaemonCall) { call.Hello.Agent = "planner" }, err: ErrSearchPolicyRefused},
		"an agent's session":   {method: DaemonMethodSearchPolicy, params: named, adjust: func(call *DaemonCall) { call.Hello.Mode = DaemonModeMcp }, err: ErrSearchPolicyRefused},
		"no hello":             {method: DaemonMethodSearchPolicy, params: named, adjust: func(call *DaemonCall) { call.Hello = nil }, err: ErrSearchPolicyRefused},
		"an unknown policy":    {method: DaemonMethodSearchPolicy, params: `{"policy":"sometimes"}`, err: ErrSearchSyncArguments},
		"an unknown argument":  {method: DaemonMethodSearchPolicy, params: `{"policy":"never","agent":"planner"}`, err: ErrSearchSyncArguments},
		"no arguments":         {method: DaemonMethodSearchPolicy, params: ``, err: ErrSearchSyncArguments},
		"no network":           {method: DaemonMethodSearchPolicy, params: named, adjust: func(call *DaemonCall) { call.Sidecar = nil }, err: ErrSidecarSearchUnavailable},
		"a list and a summary": {method: DaemonMethodSearchStatus, params: `{"device":true,"scope":"all"}`, err: ErrSearchToolArguments},
		"a repo of no summary": {method: DaemonMethodSearchStatus, params: fmt.Sprintf(`{"repo_id":%q}`, other.String()), err: ErrSearchToolArguments},
	} {
		if reply, err := call(refused.method, refused.params, refused.adjust); reply != nil || !errors.Is(err, refused.err) {
			t.Errorf("%s: %+v, %v", name, reply, err)
		}
	}
	if of := world.sidecar.searchPolicy(&repoId); of != standing {
		t.Fatalf("a refused call set %q", of)
	}
}

func TestExplainSearchQuery(t *testing.T) {
	terms, err := ExplainSearchQuery(`rotate "the keys" subject:invoice -draft`)
	if err != nil {
		t.Fatal(err)
	}
	if len(terms) != 4 {
		t.Fatalf("%d terms", len(terms))
	}
	byText := map[string]*SearchTermExplain{}
	for _, term := range terms {
		byText[term.Text] = term
	}
	rotate, phrase, subject, draft := byText["rotate"], byText["the keys"], byText["invoice"], byText["draft"]
	if rotate == nil || phrase == nil || subject == nil || draft == nil {
		t.Fatalf("the terms %+v", terms)
	}
	if !slices.Equal(rotate.Trigrams, []string{"ate", "ota", "rot", "tat"}) || rotate.Field != "" || rotate.Excluded {
		t.Fatalf("rotate as %+v", rotate)
	}
	if !phrase.Phrase || !strings.Contains(strings.Join(phrase.Trigrams, ","), "e k") {
		t.Fatalf("the phrase as %+v", phrase)
	}
	if subject.Field != "subject" || !draft.Excluded || draft.Group != 0 {
		t.Fatalf("subject as %+v, draft as %+v", subject, draft)
	}
}
