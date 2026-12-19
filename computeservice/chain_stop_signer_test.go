// Retry the same decision after an unavailable isolated signer. An independent incident on the signer stops
// the primary even if the two were running when the poll started.
package computeservice

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// The current primary decision and an independent signer. Delivery can lose a reply after acceptance.
type testChainControl struct {
	state    model.ComputeChainStopState
	attempts []int64
	drop     bool
	incident bool
}

// Read a copy, as the primary does outside the delivery transaction.
func (self *testChainControl) Status(ctx context.Context) (*model.ComputeChainStopState, error) {
	state := self.state
	return &state, nil
}

// Stop once, keeping the active incident.
func (self *testChainControl) Set(ctx context.Context, by string, reason string) (*model.ComputeChainStopState, error) {
	if self.state.Revision%2 == 0 {
		self.state.Revision++
		self.state.RecordedBy = by
		self.state.Reason = reason
	}
	return self.Status(ctx)
}

// Record an answer.
func (self *testChainControl) Acknowledge(ctx context.Context, revision int64) error {
	self.state.SignerRevision = revision
	return nil
}

// Simulate the authenticated signer link without networking.
func (self *testChainControl) OperatorStop(ctx context.Context, revision int64) (*protocol.SearchSignerOperatorAnswer, error) {
	self.attempts = append(self.attempts, revision)
	if self.drop {
		return nil, errors.New("reply lost")
	}
	return &protocol.SearchSignerOperatorAnswer{Revision: &revision, AutomaticStop: self.incident}, nil
}

// Never persist an acknowledgment until the exact revision has been confirmed.
func TestBrokerRepeatsUntilSignerAnswers(t *testing.T) {
	host := &testChainControl{drop: true, state: model.ComputeChainStopState{Revision: 1}}
	if err := computeSyncSignerStop(t.Context(), host, host); err == nil || host.state.SignerRevision != 0 {
		t.Fatal("accepted a missing answer")
	}
	host.drop = false
	if err := computeSyncSignerStop(t.Context(), host, host); err != nil || host.state.SignerRevision != 1 {
		t.Fatal("did not retry the stop")
	}
	host.state.Revision = 2
	if err := computeSyncSignerStop(t.Context(), host, host); err != nil || host.state.SignerRevision != 2 || !slices.Equal(host.attempts, []int64{1, 1, 2}) {
		t.Fatal("clear did not follow the same path")
	}
}

// The broker receives no identity or payment details. A signer alarm alone is enough to stop all admissions.
func TestSearchForeignTransferSetsTheWholeStop(t *testing.T) {
	host := &testChainControl{incident: true}
	if err := computeSyncSignerStop(t.Context(), host, host); err != nil || host.state.Revision != 1 || host.state.SignerRevision != 1 || host.state.RecordedBy != "searchsigner" || !slices.Equal(host.attempts, []int64{0, 1}) {
		t.Fatalf("watcher incident %+v %v", host, err)
	}
}
