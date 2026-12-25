//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

// Two choices of the approval mode that cross: the last one stands, in the network it was made in.

import (
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A person turns automatic approval on and, while that waits out a config that moves on, off again. The second choice
// asks for what the file still holds, yet it is the last one, so it is what stands.
func TestSafetyApprovalModeLastChoiceStands(t *testing.T) {
	world, _ := newTestSafetyApprovalWriter(t, `{"version":1,"approvals":{"mode":"ask"}}`)
	waits, ended := make(chan struct{}, 2), make(chan error, 1)
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == "approvals.mode.turn" {
			waits <- struct{}{}
		}
	}})
	defer SetTestHooks(nil)
	choose := func(mode string) error {
		return world.core.SetSafetyApprovalSettings(world.core.ctx, testMemberConfigConfirmed, `{"mode":"`+mode+`"}`)
	}
	client := world.core.MemberReplica().evs
	sign, moved := client.args.Sign, 0
	client.args.Sign = func(purpose string, kind bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
		signed, err := sign(purpose, kind, body, agentId)
		moved += 1
		if moved == 1 {
			world.config.admitMemberDevice("a device admitted while the mode was saved")
			// the first choice's own turn, which nothing of the old kind takes
			select {
			case <-waits:
			default:
			}
			go func() { ended <- choose("ask") }()
			select {
			case <-waits:
			case err := <-ended:
				ended <- err
			}
		}
		return signed, err
	}
	if err := choose("auto"); err != nil {
		t.Fatal(err)
	}
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	if text, _ := testHarnessConfigText(t, world); !strings.Contains(text, `"mode":"ask"`) {
		t.Errorf("the choice taken back stands: %s", text)
	}
}

// The app is another network's by the time a choice has its turn: it was made in the network it began in, so nothing is
// written in the other.
func TestSafetyApprovalModeTurnInAnotherNetwork(t *testing.T) {
	world, server := newTestSafetyApprovalWriter(t, testHarnessConfigStart)
	waits, ended := make(chan struct{}, 1), make(chan error, 1)
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == "approvals.mode.turn" {
			waits <- struct{}{}
		}
	}})
	defer SetTestHooks(nil)
	core := world.core
	core.approvalsModeLock.Lock()
	go func() {
		ended <- core.SetSafetyApprovalSettings(core.ctx, testMemberConfigConfirmed, `{"mode":"ask"}`)
	}()
	select {
	case <-waits:
	case err := <-ended:
		t.Fatalf("the choice ended before its turn: %v", err)
	}
	func() {
		core.stateLock.Lock()
		defer core.stateLock.Unlock()
		other, networkId := core.identity.clone(), testConfigId("another network")
		other.NetworkId = networkId
		core.identity, core.networkId = other, &networkId
	}()
	core.approvalsModeLock.Unlock()
	if err := <-ended; !errors.Is(err, ErrHarnessConfigRefused) || len(server.postedStatements) != 0 {
		t.Errorf("a choice whose turn came in another network: %v, %d pushes", err, len(server.postedStatements))
	}
}

// A person confirms a review of asking while their earlier choice of automatic approval is still being written. The file
// holds what they reviewed, so out of turn the review would find nothing to write and end well, and automatic approval
// would land after it. In its turn it finds the earlier choice in the file, and the person looks again.
func TestSafetyApprovalReviewWaitsForTheChoiceBefore(t *testing.T) {
	world, server := newTestSafetyApprovalWriter(t, `{"version":1,"approvals":{"mode":"ask"}}`)
	review := testSafetyApprovalReview(t, world, "ask")
	waits, ended := make(chan struct{}, 1), make(chan error, 1)
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == "approvals.mode.turn" {
			waits <- struct{}{}
		}
	}})
	defer SetTestHooks(nil)
	core := world.core
	core.approvalsModeLock.Lock()
	go func() {
		_, err := core.SetSafetyApprovalSettingsIfCurrent(core.ctx, testMemberConfigConfirmed, review, nil)
		ended <- err
	}()
	select {
	case <-waits:
	case err := <-ended:
		t.Fatalf("the review ended before the choice before it: %v", err)
	}
	world.vault.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(`{"version":1,"approvals":{"mode":"auto"}}`)})
	core.approvalsModeLock.Unlock()
	if err := <-ended; !errors.Is(err, ErrSafetyApprovalSettingsChanged) || len(server.postedStatements) != 0 {
		t.Errorf("a review of what the choice before it changed: %v, %d pushes", err, len(server.postedStatements))
	}
}
