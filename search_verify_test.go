//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The documents a check opens, by path, and what it was asked to open.
type testVerifyOpener struct {
	pathTexts     map[string]string
	pathUntrusted map[string]bool
	pathErrs      map[string]error
	opened        []string
}

func (self *testVerifyOpener) open(ctx context.Context, ref *SearchHitRef) (*searchOpenedText, error) {
	self.opened = append(self.opened, ref.Path)
	if err := self.pathErrs[ref.Path]; err != nil {
		return nil, err
	}
	documents, ok := indexExtractFile([]byte(ref.Path), []byte(self.pathTexts[ref.Path]), DefaultIndexFormatSettings())
	if !ok {
		return nil, &searchUnopenedError{reason: SearchUnopenedText}
	}
	return &searchOpenedText{documents: documents, untrusted: self.pathUntrusted[ref.Path], read: true}, nil
}

// Possible hits opened: the one that holds the query is confirmed with its text, the false one is dropped and its id
// opens nothing any more, one that can't be opened stays possible with the reason, and another session's ids, or ones
// nobody gave, open nothing.
func TestSearchVerifyOpensPossibleHits(t *testing.T) {
	world := newTestEngineWorld(t, nil,
		testEngineDocument(t, "yes", 1, 1, "notes/yes.md", "plan\nthe harbor opens at dawn"),
		testEngineDocument(t, "no", 2, 1, "notes/no.md", "plan\nthe harbor opens at dawn"),
		testEngineDocument(t, "away", 3, 1, "notes/away.md", "plan\nthe harbor opens at dawn"),
		testEngineDocument(t, "held", 4, 1, "notes/held.md", "plan\nthe harbor opens at dawn"),
	)
	tools := testSearchTools(t, world)
	env := &SearchToolEnv{Session: NewId(), Secret: func(text []byte) bool { return strings.Contains(string(text), "ur_test_secret_canary") }}
	found, err := tools.Search(t.Context(), env, &SearchToolArgs{Query: "harbor"})
	if err != nil || len(found.Hits) != 4 {
		t.Fatalf("the search: %+v, %v", found, err)
	}
	pathHits := map[string]string{}
	hitIds := []string{}
	for _, hit := range found.Hits {
		if hit.Match != "possible" {
			t.Fatalf("a hit nobody read is %s", hit.Match)
		}
		pathHits[hit.Open.Arguments["path"].(string)] = hit.HitId
		hitIds = append(hitIds, hit.HitId)
	}
	opener := &testVerifyOpener{
		pathTexts: map[string]string{
			"notes/yes.md": "plan\nthe harbor opens at dawn", "notes/no.md": "plan\nthe h-a-r-b-o-r is closed",
			"notes/held.md": "harbor ur_test_secret_canary",
		},
		pathErrs: map[string]error{"notes/away.md": ErrEvsCollected},
	}
	if _, err := tools.Verify(t.Context(), env, &SearchVerifyArgs{}, opener.open); !errors.Is(err, ErrSearchToolArguments) {
		t.Fatalf("no hits: %v", err)
	}
	other, err := tools.Verify(t.Context(), &SearchToolEnv{Session: NewId()}, &SearchVerifyArgs{Hits: hitIds[:1]}, opener.open)
	if err != nil || len(other.Hits) != 1 || other.Hits[0].State != SearchVerifyUnopened || len(opener.opened) != 0 {
		t.Fatalf("another session's hit: %+v, %v", other, err)
	}
	result, err := tools.Verify(t.Context(), env, &SearchVerifyArgs{Hits: append(slices.Clone(hitIds), "forged")}, opener.open)
	if err != nil || len(result.Hits) != 5 || result.Opened != 3 || result.Tainted {
		t.Fatalf("the check: %+v, %v", result, err)
	}
	idAnswers := map[string]*SearchVerifyHit{}
	for _, hit := range result.Hits {
		idAnswers[hit.HitId] = hit
	}
	if hit := idAnswers[pathHits["notes/yes.md"]]; hit.State != SearchVerifyConfirmed || !strings.Contains(hit.Snippet, "harbor") {
		t.Fatalf("the hit that holds the query: %+v", hit)
	}
	if hit := idAnswers[pathHits["notes/no.md"]]; hit.State != SearchVerifyDropped || hit.Snippet != "" {
		t.Fatalf("the false hit: %+v", hit)
	}
	if hit := idAnswers[pathHits["notes/away.md"]]; hit.State != SearchVerifyUnopened || hit.Reason != SearchUnopenedAbsent {
		t.Fatalf("the hit that is gone: %+v", hit)
	}
	if hit := idAnswers[pathHits["notes/held.md"]]; hit.State != SearchVerifyConfirmed || hit.Snippet != "" || !hit.Withheld {
		t.Fatalf("a credential's line: %+v", hit)
	}
	if hit := idAnswers["forged"]; hit.State != SearchVerifyUnopened || hit.Reason != SearchUnopenedGone {
		t.Fatalf("a forged id: %+v", hit)
	}
	if _, err := tools.OpenHit(env.Session, pathHits["notes/no.md"]); !errors.Is(err, ErrSearchHitUnknown) {
		t.Fatalf("a dropped hit opens: %v", err)
	}
	if _, err := tools.OpenHit(env.Session, pathHits["notes/away.md"]); err != nil {
		t.Fatalf("a hit that nobody could check: %v", err)
	}
}

// An untrusted hit is not opened unless the caller asks for untrusted text, and then its runs are tainted before the
// text is read; a failed taint opens nothing. A text that proves untrusted only as it is read is not shown without
// include.
func TestSearchVerifyTaintsBeforeItOpens(t *testing.T) {
	outside := testEngineDocument(t, "outside", 1, 1, "inbox/letter.md", "plan\nthe harbor opens at dawn")
	outside.row.flags |= indexRowOutside
	world := newTestEngineWorld(t, nil, outside, testEngineDocument(t, "own", 2, 1, "notes/own.md", "plan\nthe harbor opens at dawn"))
	tools := testSearchTools(t, world)
	opener := &testVerifyOpener{
		pathTexts:     map[string]string{"inbox/letter.md": "the harbor", "notes/own.md": "the harbor"},
		pathUntrusted: map[string]bool{"notes/own.md": true},
	}
	taints, taintErr := 0, error(nil)
	env := &SearchToolEnv{Session: NewId(), Taint: func(context.Context) error {
		if len(opener.opened) != 0 {
			t.Error("the text was read before the taint")
		}
		taints += 1
		return taintErr
	}}
	found, err := tools.Search(t.Context(), env, &SearchToolArgs{Query: "harbor"})
	if err != nil || len(found.Hits) != 2 {
		t.Fatalf("the search: %+v, %v", found, err)
	}
	outsideId, ownId := found.Hits[0].HitId, found.Hits[1].HitId
	if !found.Hits[0].Stub {
		outsideId, ownId = ownId, outsideId
	}
	result, err := tools.Verify(t.Context(), env, &SearchVerifyArgs{Hits: []string{outsideId, ownId}}, opener.open)
	if err != nil || taints != 0 || !slices.Equal(opener.opened, []string{"notes/own.md"}) || result.Tainted {
		t.Fatalf("withheld: %+v, %v, opened %v, %d taints", result, err, opener.opened, taints)
	}
	if hit := result.Hits[0]; hit.State != SearchVerifyUnopened || hit.Reason != SearchUnopenedUntrusted {
		t.Fatalf("the untrusted hit: %+v", hit)
	}
	if hit := result.Hits[1]; hit.State != SearchVerifyConfirmed || hit.Snippet != "" || !hit.Withheld {
		t.Fatalf("the text that proved untrusted: %+v", hit)
	}
	opener.opened = nil
	taintErr = errors.New("the taint did not land")
	if _, err := tools.Verify(t.Context(), env, &SearchVerifyArgs{Hits: []string{outsideId}, Untrusted: "include"}, opener.open); !errors.Is(err, taintErr) || len(opener.opened) != 0 {
		t.Fatalf("a failed taint: %v, opened %v", err, opener.opened)
	}
	taintErr = nil
	result, err = tools.Verify(t.Context(), env, &SearchVerifyArgs{Hits: []string{outsideId}, Untrusted: "include"}, opener.open)
	if err != nil || !result.Tainted || taints != 2 || result.Hits[0].State != SearchVerifyConfirmed || !strings.Contains(result.Hits[0].Snippet, "harbor") {
		t.Fatalf("include: %+v, %v, %d taints", result, err, taints)
	}
}

// The control method checks hits of its own control session's searches, and its row puts the content guard over it.
func TestDaemonSearchVerifyOnItsSession(t *testing.T) {
	world := newTestEngineWorld(t, nil, testEngineDocument(t, "yes", 1, 1, "notes/yes.md", "plan\nthe harbor opens at dawn"))
	tools := testSearchTools(t, world)
	opener := &testVerifyOpener{pathTexts: map[string]string{"notes/yes.md": "the harbor"}}
	guarded := false
	daemon := newDispatchTestDaemon(t)
	if err := daemon.AddSidecar(evsTestId("network"), newSidecarBase(nil, cheapKeychainSettings())); err != nil {
		t.Fatal(err)
	}
	for _, method := range DaemonSearchMethods(&DaemonSearchBackends{
		Tools:  func(*Sidecar) (*SearchTools, error) { return tools, nil },
		Secret: func(*Sidecar) (func([]byte) bool, error) { return func([]byte) bool { return false }, nil },
		openDocument: func(ctx context.Context, _ *Sidecar, _ *SearchTools, ref *SearchHitRef) (*searchOpenedText, error) {
			guarded = evsContentGuardOf(ctx) != nil
			return opener.open(ctx, ref)
		},
	}) {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	session := func() *daemonSession {
		done := make(chan struct{})
		t.Cleanup(func() { close(done) })
		return &daemonSession{hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 4242}, done: done}
	}
	call := func(s *daemonSession, method string, params any, out any) *DaemonRpcError {
		line, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		if err != nil {
			t.Fatal(err)
		}
		reply := daemon.dispatch(line, s, runUnbounded)
		if reply.Error == nil {
			if err := json.Unmarshal(reply.Result, out); err != nil {
				t.Fatal(err)
			}
		}
		return reply.Error
	}
	mine := session()
	found := &SearchToolResult{}
	if failure := call(mine, DaemonMethodSearch, &SearchToolArgs{Query: "harbor"}, found); failure != nil || len(found.Hits) != 1 {
		t.Fatalf("the search: %+v, %+v", found, failure)
	}
	params := &DaemonSearchVerifyParams{SearchVerifyArgs: SearchVerifyArgs{Hits: []string{found.Hits[0].HitId}}}
	result := &SearchVerifyResult{}
	if failure := call(session(), DaemonMethodSearchVerify, params, result); failure != nil || len(result.Hits) != 1 || result.Hits[0].Reason != SearchUnopenedGone {
		t.Fatalf("another control session: %+v, %+v", result, failure)
	}
	result = &SearchVerifyResult{}
	if failure := call(mine, DaemonMethodSearchVerify, params, result); failure != nil || len(result.Hits) != 1 || result.Hits[0].State != SearchVerifyConfirmed {
		t.Fatalf("the check: %+v, %+v", result, failure)
	}
	if !guarded {
		t.Fatal("the read ran without the content guard")
	}
}
