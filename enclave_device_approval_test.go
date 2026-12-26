//go:build !ios_extension && !sidecar_http && !js

// The approval of a person's act on an enclave where the screen that shows the act asks for it itself (WithEnclaveAsk):
// closed or refused there, or left, the request is withdrawn, and no later approval of it, here or on another device,
// makes anything. Where the screen can't answer, another device's approval still does.

package sidecar

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device whose gate is world's.
func newTestEnclaveApprovalDevice(world *testApprovalWorld) *Sidecar {
	world.t.Helper()
	device := newSidecarBase(nil, cheapKeychainSettings())
	device.clock = world.clock
	world.t.Cleanup(device.InstallGate(world.gate))
	return device
}

// The request approvalId as it was filed.
func (self *testApprovalWorld) filedRequest(approvalId Id) *StoredApprovalRequest {
	self.t.Helper()
	request, err := ParseStoredApprovalRequest(self.state(approvalId).Request)
	if err != nil {
		self.t.Fatal(err)
	}
	return request
}

func TestEnclaveStartWithoutThePasskeyLeavesNothingToApprove(t *testing.T) {
	refused := errors.New("the person closed the passkey's sheet")
	for _, left := range []struct {
		name string
		want error
		ask  func(leave func()) error
	}{
		{name: "closed or refused", want: refused, ask: func(leave func()) error { return refused }},
		{name: "the page is left", want: context.Canceled, ask: func(leave func()) error {
			leave()
			return nil
		}},
	} {
		for _, here := range []bool{true, false} {
			world := newTestApprovalWorld(t)
			device := newTestEnclaveApprovalDevice(world)
			stored := testComputeStored(t, SidecarActionEnclaveCreate)
			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			asked := []Id{}
			ctx = WithEnclaveAsk(ctx, func(ctx context.Context, approvalId Id, requestSha256 string) error {
				if request := world.filedRequest(approvalId); requestSha256 != request.Sha256Hex() || world.status(approvalId) != ApprovalStatusPending {
					t.Errorf("%s: asked for %s, %s", left.name, approvalId, world.status(approvalId))
				}
				asked = append(asked, approvalId)
				return left.ask(leave)
			})
			if decision, err := device.enclaveDeviceDecision(ctx, stored.Bytes, nil, nil); decision != nil || !errors.Is(err, left.want) {
				t.Fatalf("%s: %v, %v", left.name, decision, err)
			}
			if len(asked) != 1 {
				t.Fatalf("%s: asked %d times", left.name, len(asked))
			}
			if got := world.status(asked[0]); got != ApprovalStatusCancelled {
				t.Fatalf("%s: the request is %s", left.name, got)
			}
			// a yes that comes afterwards, from this device or another, makes nothing
			decision := world.approveOn(world.filedRequest(asked[0]), here, 1)
			if _, err := world.inbox.Receive(t.Context(), decision); err != nil {
				t.Fatal(err)
			}
			signed := &bridge.Signed{}
			if err := proto.Unmarshal(decision, signed); err != nil {
				t.Fatal(err)
			}
			action, err := NewSidecarAction(stored, SidecarRiskHigh, SidecarRiskNormal, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			action.Effect = world.effect
			if err := device.Authorize(t.Context(), action, signed); !errors.Is(err, ErrApprovalCancelled) {
				t.Errorf("%s, here %t: a later approval: %v", left.name, here, err)
			}
			if _, effects := world.effect.counts(); effects != 0 || len(world.state(asked[0]).Reserves) != 0 {
				t.Errorf("%s, here %t: %d enclaves made", left.name, here, effects)
			}
		}
	}
}

func TestEnclaveStartGoesOnWithTheApproval(t *testing.T) {
	for _, here := range []bool{true, false} {
		world := newTestApprovalWorld(t)
		device := newTestEnclaveApprovalDevice(world)
		stored := testComputeStored(t, SidecarActionEnclaveCreate)
		approve := func(approvalId Id) {
			if _, err := world.inbox.Receive(t.Context(), world.approveOn(world.filedRequest(approvalId), here, 1)); err != nil {
				t.Error(err)
			}
		}
		approvals := []Id{}
		answered := make(chan struct{})
		ctx := WithEnclaveAsk(t.Context(), func(ctx context.Context, approvalId Id, requestSha256 string) error {
			approvals = append(approvals, approvalId)
			if here {
				approve(approvalId)
			} else {
				// this device holds no key to answer with: another one of the person's does
				go func() {
					defer close(answered)
					approve(approvalId)
				}()
			}
			return nil
		})
		decision, err := device.enclaveDeviceDecision(ctx, stored.Bytes, nil, nil)
		if err != nil || decision == nil || len(approvals) != 1 {
			t.Fatalf("here %t: %v, %v, asked %d times", here, decision, err, len(approvals))
		}
		if !here {
			<-answered
		}
		if got := world.status(approvals[0]); got != ApprovalStatusApproved {
			t.Errorf("here %t: the request is %s", here, got)
		}
	}
}

// With no screen that asks, the request stays for the approvals' own list, as it was filed.
func TestEnclaveStartWithNoAskKeepsItsRequest(t *testing.T) {
	world := newTestApprovalWorld(t)
	device := newTestEnclaveApprovalDevice(world)
	stored := testComputeStored(t, SidecarActionEnclaveCreate)
	ctx, leave := context.WithCancel(t.Context())
	filed := []Id{}
	ctx = context.WithValue(ctx, enclaveFiledContextKey{}, func(approvalId Id, requestSha256 [32]byte) {
		filed = append(filed, approvalId)
		leave()
	})
	if _, err := device.enclaveDeviceDecision(ctx, stored.Bytes, nil, nil); !errors.Is(err, context.Canceled) || len(filed) != 1 {
		t.Fatal(err, filed)
	}
	if got := world.status(filed[0]); got != ApprovalStatusPending {
		t.Errorf("the request is %s", got)
	}
}
