//go:build !ios_extension && !sidecar_http

// Kind 26's effect and Lookup (oauth_action.go; CONN-M13-08): one request under one effect key, noted before it leaves and
// never sent a second time, by a retry of the use or a restarted process; what never left is not_done, and what may have
// applied uncertain; the approved call sent only while it is still the call that was approved.

package sidecar_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A tainted write, approved at once, under the effect key key.
func (self *testServiceCalls) approved(key string) (*sidecar.HarnessToolResult, error) {
	self.t.Helper()
	self.world.Taint()
	self.world.Gate.ApproveAll()
	self.world.Gate.SetEffectKey([]byte(key))
	return self.call(`{"connection":"work","method":"POST","path":"/v1.0/me/notes","body":{"title":"x"}}`)
}

// What kind 26's Lookup answers for key on a component over what the device keeps.
func (self *testServiceCalls) lookup(component *sidecar.ServiceComponent, key string) *sidecar.SidecarOutcome {
	self.t.Helper()
	outcome, err := component.Lookup(context.Background(), nil, []byte(key))
	if err != nil {
		self.t.Fatal(err)
	}
	return outcome
}

// A use whose request may have left and was not answered is uncertain: the model is told it may have applied, its Lookup
// answers uncertain, and neither a retry of the use nor a restarted process sends it again.
func TestServiceComponentLookupUncertainNeverResent(t *testing.T) {
	calls := newTestServiceCalls(t, nil)
	calls.api.handle(func(w http.ResponseWriter, r *http.Request) {
		connection, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			connection.Close()
		}
	})
	_, err := calls.approved("key-1")
	if sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeUnreachable || !strings.Contains(err.Error(), "may have reached") {
		t.Fatalf("a request with no answer: %v", err)
	}
	if outcomes := calls.world.Gate.Outcomes(); len(outcomes) != 1 || outcomes[0].State != sidecar.ApprovalOutcomeUncertain {
		t.Fatalf("the outcome: %+v", outcomes)
	}
	calls.api.handle(nil)
	restarted := calls.world.NewComponent(sidecar.ServiceEffectEntries(calls.world.Entries))
	for _, component := range []*sidecar.ServiceComponent{calls.world.Component, restarted} {
		if outcome := calls.lookup(component, "key-1"); outcome.State != sidecar.ApprovalOutcomeUncertain || len(outcome.EffectRef) != 0 {
			t.Errorf("the Lookup: %+v", outcome)
		}
	}
	for range 2 {
		if outcome := calls.world.Gate.RunAgain(testConnectContext(t), []byte("key-1")); outcome.State != sidecar.ApprovalOutcomeUncertain {
			t.Errorf("a retry: %+v", outcome)
		}
	}
	if taken := calls.api.taken(); len(taken) != 1 {
		t.Fatalf("%d requests under one key", len(taken))
	}
	// a key this device kept nothing of proves nothing either, and the Lookup never sends
	for _, key := range []string{"", "key-unknown"} {
		if outcome := calls.lookup(calls.world.Component, key); outcome.State != sidecar.ApprovalOutcomeUncertain {
			t.Errorf("the Lookup of %q: %+v", key, outcome)
		}
	}
	if taken := calls.api.taken(); len(taken) != 1 {
		t.Fatal("a Lookup sent")
	}
	// a process that stopped between the note and the answer: the note alone stands
	if err := calls.world.Entries.Begin([]byte("key-2")); err != nil {
		t.Fatal(err)
	}
	if outcome := calls.world.Gate.RunAgain(testConnectContext(t), []byte("key-2")); outcome.State != sidecar.ApprovalOutcomeUncertain {
		t.Errorf("a noted use: %+v", outcome)
	}
	// and a use with no key at all never runs
	if outcome := calls.world.Gate.RunAgain(testConnectContext(t), nil); outcome.State != sidecar.ApprovalOutcomeNotDone {
		t.Errorf("a use with no key: %+v", outcome)
	}
	if taken := calls.api.taken(); len(taken) != 1 {
		t.Fatalf("%d requests", len(taken))
	}
}

// An answered use is done with its status alone as its reference, its sending noted before its request left, its Lookup
// done from what the device kept; a retry answers it again and sends nothing, and a call whose use another call spent
// reads the kept result.
func TestServiceWriteEffectDoneOnce(t *testing.T) {
	calls := newTestServiceCalls(t, nil)
	noted := make(chan int, 1)
	calls.api.handle(func(w http.ResponseWriter, r *http.Request) {
		noted <- calls.world.FileCount("service-effect-")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"id":"note-1","title":"never-kept"}`)
	})
	result, err := calls.approved("key-1")
	if err != nil || result.Text != `{"status":201,"id":"note-1"}` {
		t.Fatalf("the approved call: %+v %v", result, err)
	}
	if count := <-noted; count != 1 {
		t.Errorf("the request left with %d uses noted", count)
	}
	outcome := calls.lookup(calls.world.NewComponent(calls.world.Entries), "key-1")
	if outcome.State != sidecar.ApprovalOutcomeDone || string(outcome.EffectRef) != `{"status":201}` {
		t.Fatalf("the Lookup: %+v", outcome)
	}
	if again := calls.world.Gate.RunAgain(testConnectContext(t), []byte("key-1")); again.State != sidecar.ApprovalOutcomeDone || string(again.EffectRef) != `{"status":201}` {
		t.Fatalf("a retry: %+v", again)
	}
	// the same call again finds its use's outcome recorded, its effect not run
	env := calls.world.Env()
	env.Authorize = func(ctx context.Context, request *sidecar.HarnessAuthorizeRequest) (*sidecar.SidecarOutcome, error) {
		recorded := *calls.world.Gate.Outcomes()[0]
		recorded.RecordedTime = time.Date(2026, 12, 26, 15, 4, 5, 0, time.UTC)
		return &recorded, nil
	}
	kept, err := calls.world.Component.Call(testConnectContext(t), env, []byte(`{"connection":"work","method":"POST","path":"/v1.0/me/notes","body":{"title":"x"}}`))
	if err != nil || kept.Text != `{"status":201,"id":"note-1","sent_before":true,"sent_time":"2026-12-26T15:04:05Z"}` {
		t.Fatalf("a spent use's call: %+v %v", kept, err)
	}
	if taken := calls.api.taken(); len(taken) != 1 {
		t.Fatalf("%d requests under one key", len(taken))
	}
	for _, note := range calls.desktop.Notes.Everything() {
		if strings.Contains(string(note), "never-kept") {
			t.Errorf("a kept use holds the answer: %s", note)
		}
	}
}

// A use whose request never left is not_done with nothing kept, so the same key may still send it; one answered 401 applied
// nothing, and is not_done with nothing sent a second time.
func TestServiceWriteEffectNotDone(t *testing.T) {
	calls := newTestServiceCalls(t, nil)
	calls.api.setDown(true)
	_, err := calls.approved("key-1")
	if sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeUnreachable || strings.Contains(err.Error(), "may have reached") {
		t.Fatalf("a request that never left: %v", err)
	}
	if outcomes := calls.world.Gate.Outcomes(); len(outcomes) != 1 || outcomes[0].State != sidecar.ApprovalOutcomeNotDone || calls.world.FileCount("service-effect-") != 0 {
		t.Fatalf("the outcome: %+v", outcomes)
	}
	calls.api.setDown(false)
	calls.testConnect.world.Advance(time.Second)
	if outcome := calls.world.Gate.RunAgain(testConnectContext(t), []byte("key-1")); outcome.State != sidecar.ApprovalOutcomeDone {
		t.Fatalf("the first sending under the key: %+v", outcome)
	}
	if taken := calls.api.taken(); len(taken) != 1 {
		t.Fatalf("%d requests", len(taken))
	}

	calls.api.answer(401, "", "")
	_, err = calls.approved("key-2")
	if sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeUnreachable || strings.Contains(err.Error(), "may have reached") {
		t.Fatalf("a 401: %v", err)
	}
	if outcomes := calls.world.Gate.Outcomes(); outcomes[len(outcomes)-1].State != sidecar.ApprovalOutcomeNotDone || calls.world.FileCount("service-effect-") != 1 {
		t.Fatalf("a 401's outcome: %+v", outcomes[len(outcomes)-1])
	}
	if taken := calls.api.taken(); len(taken) != 2 {
		t.Fatalf("%d requests after a 401", len(taken))
	}
}

// The approved call is sent only while it is the call approved: one whose connection, definition, policy or disclosure
// changed since, or whose rate is spent, is not_done with nothing sent; and a device that cannot keep the use sends
// nothing.
func TestServiceWriteEffectJudgedAgain(t *testing.T) {
	disclosures := &testServiceDisclosures{version: 1, acknowledged: 1}
	settings := sidecar.DefaultOauthSettings()
	settings.RunCallMaxCount = 1
	calls := newTestServiceCalls(t, &testServiceCallsArgs{world: &sidecar.ServiceWorldArgsForTest{Disclosures: disclosures, Settings: settings}})
	if _, err := calls.approved("key-0"); err != nil {
		t.Fatal(err)
	}
	again := func(what string) {
		t.Helper()
		calls.testConnect.world.Advance(time.Second)
		outcome := calls.world.Gate.RunAgain(testConnectContext(t), []byte("key-1"))
		if outcome.State != sidecar.ApprovalOutcomeNotDone {
			t.Errorf("%s: %+v", what, outcome)
		}
	}
	again("past the run's calls")
	off := false
	calls.setPolicy(&sidecar.AclComputeBlock{Connect: &sidecar.AclComputeConnect{Generic: &off}})
	again("service_call off")
	calls.setPolicy(nil)
	disclosures.set(2, false)
	again("a disclosure's grace ended")
	disclosures.set(1, false)
	changed := calls.microsoftRules()
	changed["rules"] = []map[string]any{{"class": "send", "methods": []string{"POST"}, "path": "/v1.0/me/notes", "feature": "notes"}}
	calls.definitions.set(t, changed)
	again("a write its definition now calls a send")
	calls.definitions.set(t, calls.microsoftRules())
	entries, err := calls.desktop.Store.List(testConnectContext(t))
	if err != nil || len(entries) != 1 {
		t.Fatalf("%d connections, %v", len(entries), err)
	}
	calls.desktop.SetGeneric(entries[0].RepoId, false)
	again("the connection's switch off")
	calls.desktop.SetGeneric(entries[0].RepoId, true)
	if taken := calls.api.taken(); len(taken) != 1 {
		t.Fatalf("%d requests", len(taken))
	}

	// the keys kept are at their bound, none of them past its life
	full := sidecar.DefaultOauthSettings()
	full.EffectEntryMaxCount = 1
	calls = newTestServiceCalls(t, &testServiceCallsArgs{world: &sidecar.ServiceWorldArgsForTest{Settings: full}})
	if _, err := calls.approved("key-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := calls.approved("key-2"); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeRefused || len(calls.api.taken()) != 1 {
		t.Fatalf("past the kept uses: %v", err)
	}
	calls.testConnect.world.Advance(full.EffectEntryKeepTimeout)
	calls.desktop.NewReaderKey()
	if _, err := calls.approved("key-3"); err != nil || len(calls.api.taken()) != 2 {
		t.Fatalf("once the kept use's life ended: %v", err)
	}
	// a note that does not commit sends nothing
	calls.testConnect.world.Advance(full.EffectEntryKeepTimeout)
	calls.desktop.NewReaderKey()
	calls.desktop.Notes.FailNoteWrites(1)
	if _, err := calls.approved("key-4"); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeRefused || len(calls.api.taken()) != 2 {
		t.Fatalf("a note that did not commit: %v", err)
	}
}

// The kept uses, in the device's own state: a Begin is found by any process over the same state, a Finish keeps its
// answer, a Drop forgets it, and one that does not read is an error rather than nothing.
func TestServiceEffectEntriesKept(t *testing.T) {
	calls := newTestServiceCalls(t, nil)
	entries := calls.world.Entries
	key, other := []byte("key-1"), []byte("key-10")
	if kept, err := entries.Find(key); err != nil || kept != nil {
		t.Fatalf("nothing kept: %+v %v", kept, err)
	}
	for _, begun := range [][]byte{key, other} {
		if err := entries.Begin(begun); err != nil {
			t.Fatal(err)
		}
	}
	if kept, err := entries.Find(key); err != nil || kept == nil || kept.Result != nil {
		t.Fatalf("a begun use: %+v %v", kept, err)
	}
	if err := entries.Finish(key, &sidecar.ServiceWriteResult{Status: 201, Id: "note-1"}); err != nil {
		t.Fatal(err)
	}
	if kept, err := entries.Find(key); err != nil || kept == nil || kept.Result == nil || kept.Result.Status != 201 || kept.Result.Id != "note-1" {
		t.Fatalf("a finished use: %+v %v", kept, err)
	}
	if err := entries.Drop(key); err != nil {
		t.Fatal(err)
	}
	if kept, err := entries.Find(key); err != nil || kept != nil {
		t.Fatalf("a dropped use: %+v %v", kept, err)
	}
	if kept, err := entries.Find(other); err != nil || kept == nil || kept.Result != nil {
		t.Fatalf("another key's: %+v %v", kept, err)
	}
	listed, err := calls.desktop.Notes.List("service-effect-")
	if err != nil || len(listed) != 1 {
		t.Fatalf("%d kept, %v", len(listed), err)
	}
	writer, err := calls.desktop.Notes.Create(listed[0].Name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte(`{"format":2}`)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	if kept, err := entries.Find(other); err == nil {
		t.Fatalf("a use that does not read: %+v", kept)
	}
	// nothing is sent over it, and its Lookup proves nothing
	calls.world.Taint()
	calls.world.Gate.ApproveAll()
	calls.world.Gate.SetEffectKey(other)
	if _, err := calls.call(`{"connection":"work","method":"POST","path":"/v1.0/me/notes","body":{}}`); err == nil || errors.Is(err, sidecar.ErrSidecarEffectNotDone) {
		t.Errorf("a use that does not read: %v", err)
	}
	if outcome := calls.lookup(calls.world.Component, string(other)); outcome.State != sidecar.ApprovalOutcomeUncertain {
		t.Errorf("its Lookup: %+v", outcome)
	}
	if taken := calls.api.taken(); len(taken) != 0 {
		t.Fatalf("%d requests", len(taken))
	}
}
