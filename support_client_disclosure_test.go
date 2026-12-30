//go:build !ios_extension && !sidecar_http && !js

// An already approved support draft keeps its recipient scope when the signed disclosure changes.

package sidecar

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"
)

// Publishes the feedback host with a synthetic provider named in the current disclosure.
type testSupportPolicyProvider struct {
	*testSupportSources
	provider string
}

// The feedback host stays the same when the provider changes.
func (self *testSupportPolicyProvider) SupportLine() (*SupportPolicyLine, error) {
	line, err := self.testSupportSources.SupportLine()
	if err != nil {
		return nil, err
	}
	line.Subprocessors = []*SupportSubprocessor{{Name: self.provider, Purpose: "Synthetic ticket triage", Retention: "0 days", Hosts: []string{"model.example.com"}}}
	return line, nil
}

// An offline draft survives a provider change without spending another attempt or sending under broadened consent.
func TestSupportQueuedApprovalWaitsForItsDisclosure(t *testing.T) {
	world := newTestSupportWorld(t)
	world.client.settings.OutboxAgentMaxCount = 1
	setProvider := func(provider string, version uint32) {
		world.sources.current = version
		sources := world.sources.all()
		sources.Policy = &testSupportPolicyProvider{testSupportSources: world.sources, provider: provider}
		world.client.SetSources(sources)
	}
	setProvider("Fixture model A", 2)
	const text = "The synthetic rehearsal build stopped while checking a fixture."
	draft := func(callId string) *SupportSendArgs {
		args := world.harnessArgs(text, testSupportCleanRun(callId))
		args.Files = []*SupportFile{{Name: "rehearsal.txt", Data: []byte("Fixture step 3 failed.\n")}}
		return args
	}
	original, err := world.send(draft("original"))
	if err != nil || original.Outcome != SupportOutcomeApprovalPending || original.ApprovalId == nil {
		t.Fatalf("request the original file's approval: %+v, %v", original, err)
	}
	world.host.approved = true
	world.pass()
	world.service.failNext = 1
	world.pass()
	offline, err := world.client.outboxItem(original.ClientRef)
	if err != nil || offline.State != supportOutboxPending || offline.Disclosure != 2 || offline.Attempts != 1 || len(offline.Canonical) == 0 {
		t.Fatalf("the approved draft was not waiting for an offline retry: %+v, %v", offline, err)
	}
	// the list names another reader and the device shows no text for it: the draft waits for no answer that can be given
	setProvider("Fixture model B", 0)
	world.sources.acknowledged = 0
	if _, err := world.client.postScope(offline); err == nil || err.Error() != string(SupportHoldNewDraft) {
		t.Fatalf("a draft for other readers, with no text beside the list: %v", err)
	}
	world.sources.acknowledged = 2
	setProvider("Fixture model B", 3)
	world.clock.advance(time.Minute)
	world.pass()
	if posts := world.service.snapshot(); len(posts) != 0 {
		t.Fatal("the old draft reached the replacement provider before its disclosure was acknowledged")
	}
	world.sources.acknowledged = 3
	world.pass()
	if posts := world.service.snapshot(); len(posts) != 0 {
		t.Fatal("a general disclosure acknowledgment released an older file approval")
	}
	held, err := world.client.outboxItem(original.ClientRef)
	if err != nil || held.State != offline.State || held.NextMillis != offline.NextMillis || held.Attempts != offline.Attempts ||
		held.Hold != SupportHoldNewDraft || held.Scope != offline.Scope ||
		!bytes.Equal(held.Body, offline.Body) || !bytes.Equal(held.Canonical, offline.Canonical) {
		t.Fatalf("the hold changed the original approval or retry: %+v, %v", held, err)
	}
	items, err := world.client.List(nil)
	if err != nil || len(items) != 1 || items[0].Hold != SupportHoldNewDraft || !slices.Equal(items[0].Waiting, []string{original.ClientRef}) {
		t.Fatalf("the person could not see why the original draft needs a new decision: %+v, %v", items, err)
	}
	world.host.approved = false
	replacement, err := world.send(draft("replacement"))
	if err != nil || replacement.Outcome != SupportOutcomeApprovalPending || replacement.ApprovalId == nil || replacement.ClientRef == original.ClientRef {
		t.Fatalf("the new disclosure did not ask for a scope-specific file approval: %+v, %v", replacement, err)
	}
	world.pass()
	if posts := world.service.snapshot(); len(posts) != 0 {
		t.Fatal("the replacement file posted before the person's new decision")
	}
	world.host.approved = true
	world.pass()
	world.pass()
	world.pass()
	posts := world.service.snapshot()
	if len(posts) != 1 || posts[0].idempotencyKey != replacement.ClientRef || posts[0].body.Disclosure != 3 ||
		posts[0].approved != SupportApprovedPerson || posts[0].body.Text != text || len(world.service.attachments) != 1 {
		t.Fatalf("expected one approved replacement body and one attachment, got %d posts and %d attachments", len(posts), len(world.service.attachments))
	}
}

// A verified policy renewal and a list of companies that shrank preserve queued work; another host, a further company or
// a longer retention does not.
func TestSupportQueuedScopeUsesVerifiedRecipients(t *testing.T) {
	for _, change := range []string{"renewal", "gone", "shorter", "own", "host", "reader", "retention", "legacy"} {
		func(t *testing.T) {
			world := newTestSupportWorld(t)
			attest := newTestAttestStoreWorld(t)
			store := attest.open(t, 0)
			providers := []*SupportSubprocessor{
				{Name: "Fixture model A", Purpose: "Synthetic ticket triage", Retention: "0 days", Hosts: []string{"model.example.com"}},
				{Name: "Fixture model B", Purpose: "Synthetic classification", Retention: "1 day", Hosts: []string{"model.example.com"}},
			}
			when := func(version int, host string, readers []*SupportSubprocessor) {
				t.Helper()
				policy := testAttestPolicyVersion(t, version)
				line, err := json.Marshal(&SupportPolicyLine{Host: host, Subprocessors: readers})
				if err != nil {
					t.Fatal(err)
				}
				policy = bytes.Replace(policy, []byte(`"custody": [`), []byte(`"support": `+string(line)+",\n  "+`"custody": [`), 1)
				signature := testAttestSign(t, attest.keys.release, ComputePolicyNamespace, policy)
				if _, err := store.Offer(policy, signature); err != nil {
					t.Fatal(err)
				}
			}
			when(1, testSupportServiceHost, providers)
			sources := world.sources.all()
			sources.Policy = store
			world.client.SetSources(sources)
			draft, err := world.send(world.harnessArgs("Synthetic draft for the named support service", testSupportCleanRun("original-scope")))
			if err != nil {
				t.Fatal(err)
			}
			host, readers := testSupportServiceHost, []*SupportSubprocessor{providers[1], providers[0]}
			switch change {
			case "gone":
				readers = readers[1:]
			case "shorter":
				readers[0] = &SupportSubprocessor{Name: "Fixture model B", Purpose: "Synthetic classification", Retention: "0 days", Hosts: []string{"other.example.com"}}
			case "own":
				readers = []*SupportSubprocessor{}
			case "host":
				host = "changed.example.com"
			case "reader":
				readers[0] = &SupportSubprocessor{Name: "Fixture model C", Purpose: "Synthetic classification", Retention: "1 day", Hosts: []string{"model.example.com"}}
			case "retention":
				readers[0] = &SupportSubprocessor{Name: "Fixture model B", Purpose: "Synthetic classification", Retention: "2 days", Hosts: []string{"model.example.com"}}
			case "legacy":
				if err := world.client.changeOutboxItem(draft.ClientRef, func(item *supportOutboxItem) { item.Scope = "" }); err != nil {
					t.Fatal(err)
				}
			}
			when(2, host, readers)
			world.pass()
			if slices.Contains([]string{"renewal", "gone", "shorter", "own"}, change) {
				posts := world.service.snapshot()
				if len(posts) != 1 || posts[0].idempotencyKey != draft.ClientRef {
					t.Fatalf("%s: nobody more reads, and delivery stopped", change)
				}
				return
			}
			// Reversing the recipient change cannot silently reactivate the now obsolete approval.
			when(3, testSupportServiceHost, providers)
			world.pass()
			pending, err := world.client.outboxItem(draft.ClientRef)
			if err != nil || pending.Attempts != 0 || pending.State != supportOutboxPending || pending.Recorded ||
				pending.Hold != SupportHoldNewDraft || len(world.service.snapshot()) != 0 {
				t.Fatalf("an obsolete or unverifiable draft escaped the hold: %+v, %v", pending, err)
			}
			state, err := world.client.loadState()
			if err != nil || len(state.Waiting) != 0 {
				t.Fatalf("the terminal hold still occupied delivery capacity: %+v, %v", state, err)
			}
		}(t)
	}
}

// A list that gained a company needs a new draft even while no notice can be shown for it, and the message stays when the
// earlier list and its notice are back (DESIGN-COMPUTE §28.13).
func TestSupportQueuedApprovalStaysAfterAListItsNoticeLeavesOut(t *testing.T) {
	world := newTestSupportWorld(t)
	world.host.approved = true
	queued, err := world.send(world.harnessArgs("The synthetic rehearsal build stopped.", testSupportCleanRun("grown-list")))
	if err != nil {
		t.Fatal(err)
	}
	set := func(readers []*SupportSubprocessor, current uint32) {
		world.sources.stateLock.Lock()
		defer world.sources.stateLock.Unlock()
		world.sources.readers, world.sources.current = readers, current
	}
	version := world.sources.current
	// the device takes no notice that leaves out a company, so none is current
	set([]*SupportSubprocessor{{Name: "Fixture company", Purpose: "synthetic triage", Retention: "0 days", Hosts: []string{"model.example.com"}}}, 0)
	world.pass()
	held, err := world.client.outboxItem(queued.ClientRef)
	if err != nil || held.Hold != SupportHoldNewDraft || held.Attempts != 0 {
		t.Fatalf("the message under a list that grew: %+v, %v", held, err)
	}
	set(nil, version)
	world.pass()
	world.pass()
	held, err = world.client.outboxItem(queued.ClientRef)
	if err != nil || held.Hold != SupportHoldNewDraft || len(world.service.snapshot()) != 0 {
		t.Fatalf("the message after the earlier list came back: %+v, %d posts, %v", held, len(world.service.snapshot()), err)
	}
}

// Observes a private feedback request after it returned to the production transport.
type testSupportObserveTransport struct {
	http.RoundTripper
	after func(*http.Request)
}

// Keeps the original transport and observes only successful requests.
func (self *testSupportObserveTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	reply, err := self.RoundTripper.RoundTrip(req)
	if err == nil && reply.StatusCode < 300 {
		self.after(req)
	}
	return reply, err
}

// Losing consent between attachments holds the remainder and preserves its original idempotency keys on resume.
func TestSupportAttachmentRetryWaitsForCurrentAcknowledgment(t *testing.T) {
	world := newTestSupportWorld(t)
	world.host.approved = true
	args := world.harnessArgs("Two files from the synthetic rehearsal", testSupportCleanRun("two-files"))
	args.Files = []*SupportFile{{Name: "first.txt", Data: []byte("first fixture")}, {Name: "second.txt", Data: []byte("second fixture")}}
	queued, err := world.send(args)
	if err != nil {
		t.Fatal(err)
	}
	firstKey, secondKey := queued.ClientRef+"-1", queued.ClientRef+"-2"
	transport := world.client.service.client.Transport
	world.client.service.client.Transport = &testSupportObserveTransport{RoundTripper: transport, after: func(req *http.Request) {
		if req.Header.Get("Idempotency-Key") == firstKey {
			world.sources.acknowledged = 0
		}
	}}
	world.pass()
	if !slices.Equal(world.service.attachments, []string{firstKey}) || len(world.service.entries) != 1 {
		t.Fatalf("an attachment escaped the acknowledgment hold: %v", world.service.attachments)
	}
	held, err := world.client.outboxItem(queued.ClientRef)
	if err != nil || held.Hold != SupportHoldReviewDisclosure || held.Attempts != 0 || held.NextMillis != 0 {
		t.Fatalf("the intermediate acknowledgment hold spent a delivery retry: %+v, %v", held, err)
	}
	world.pass()
	if len(world.service.snapshot()) != 1 || len(world.service.attachments) != 1 {
		t.Fatal("a paused upload resumed before acknowledgment")
	}
	world.client.service.client.Transport = transport
	world.sources.acknowledged = world.sources.current
	world.pass()
	posted, err := world.client.outboxItem(queued.ClientRef)
	if err != nil || posted.State != supportOutboxPosted || posted.Hold != "" || len(world.service.entries) != 1 ||
		!slices.Equal(world.service.attachments, []string{firstKey, firstKey, secondKey}) {
		t.Fatalf("same-scope retry did not keep the original message and attachment ids: %+v, %v, %v", posted, err, world.service.attachments)
	}
}
