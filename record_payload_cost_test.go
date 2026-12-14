//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"testing"
)

type testPayloadCostAuth struct {
	RecordAuthView
	beforeMember func()
	calls        int
}

func (self *testPayloadCostAuth) Member(writer Id) (Id, bool) {
	self.calls++
	if self.beforeMember != nil {
		self.beforeMember()
	}
	return self.RecordAuthView.Member(writer)
}

func TestRecordPayloadGenerationCosts(t *testing.T) {
	args, streams := testPayloadChanges(t)
	g, err := newRecordPayloadGeneration(t.Context(), args, streams.world.auth.logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.close() })
	streams.version = 2
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	auth := &testPayloadCostAuth{RecordAuthView: streams.world.auth}
	streams.onErasures = func() error { return errors.New("cost projection synced again") }
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if costs, err := g.costEntries(canceled, auth); err != context.Canceled || costs != nil || auth.calls != 0 {
		t.Fatalf("canceled read returned %d costs, %d lookups, error %v", len(costs), auth.calls, err)
	}
	fault := errors.New("unavailable payload")
	for _, ref := range g.rows {
		blob := ref.committed
		original := blob.store
		blob.store = &testInlineStore{SidecarStore: original, fault: fault}
		costs, err := g.costEntries(t.Context(), auth)
		blob.store = original
		if err != fault || costs != nil || auth.calls != 0 {
			t.Fatalf("failed read returned %d costs, %d lookups, error %v", len(costs), auth.calls, err)
		}
	}
	// Cost reads only the inner bodies. Signed envelope scratch can be unavailable.
	for _, ref := range g.rows {
		chunk := ref.headers
		original := chunk.store
		chunk.store = &testInlineStore{SidecarStore: original, fault: fault}
		defer func() { chunk.store = original }()
	}
	check := func(project string) {
		t.Helper()
		costs, err := g.costEntries(t.Context(), auth)
		if err != nil || len(costs) != 1 {
			t.Fatalf("read %d costs, error %v", len(costs), err)
		}
		cost := costs[0]
		if cost.Project != project || cost.WriterSidecarId != streams.world.writerId || cost.Body.GetMeteredBytes() != 7 ||
			cost.MemberId == nil || *cost.MemberId != streams.world.auth.memberId {
			t.Fatalf("incorrect cost snapshot: %+v", cost)
		}
		cost.Body.MeteredBytes = 0
	}
	check("first")
	// Reenter after the second snapshot was staged. Only a third projection
	// should observe the erasure of this run's context.
	auth.beforeMember = func() {
		streams.onErasures = nil
		streams.erase = true
		if err := g.sync(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	check("first")
	auth.beforeMember = nil
	check("")
	if auth.calls != 3 {
		t.Fatalf("resolved %d members", auth.calls)
	}
}
