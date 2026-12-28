//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The deletion of an enclave that was never let into the network, which takes the same signed decision as any other: it
// names the enclave, and without the person's yes nothing is deleted. And what a browser's own request is said to do beside
// the key that approves it.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whatever else the person or another device does, nothing is deleted without the signed decision on this very enclave.
func TestEnclaveNeverLetInIsDeletedOnlyByTheApprovedRequest(t *testing.T) {
	closed := errors.New("the person closed the passkey's window")
	for _, test := range []struct {
		name string
		// how the person answers, on the world whose enclave it is
		answers func(world *testKeeperWorld) (*bridge.Signed, error)
		err     error
	}{
		{name: "yes"},
		{name: "closed", err: closed, answers: func(world *testKeeperWorld) (*bridge.Signed, error) { return nil, closed }},
		{name: "no answer", err: ErrSidecarGateDenied, answers: func(world *testKeeperWorld) (*bridge.Signed, error) { return nil, nil }},
		{name: "named otherwise meanwhile", err: ErrEnclaveSettingsConflict, answers: func(world *testKeeperWorld) (*bridge.Signed, error) {
			world.changeFile(t, func(file *EnclaveSettingsFile) { file.Name = "another-name" })
			return &bridge.Signed{}, nil
		}},
		{name: "let in meanwhile", err: ErrEnclaveSettingsConflict, answers: func(world *testKeeperWorld) (*bridge.Signed, error) {
			world.changeFile(t, func(file *EnclaveSettingsFile) {
				// the world's own, which its provider knows
				guestId := testConfigId("admitted guest")
				file.Incarnations[0].SidecarId, file.Incarnations[0].Step = &guestId, EnclaveStepRunning
			})
			return &bridge.Signed{}, nil
		}},
	} {
		world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
		world.changeFile(t, func(file *EnclaveSettingsFile) {
			file.Incarnations[0].SidecarId, file.Incarnations[0].Step = nil, EnclaveStepCreate
		})
		before := world.file(t)
		device := newSidecarBase(nil, cheapKeychainSettings())
		key := sha256.Sum256([]byte("the deletion's use"))
		gate := &testEnclaveRemovalGate{effectKey: key[:]}
		t.Cleanup(device.InstallGate(gate))
		status, asked, ended := EnclaveRemovalStatus{Known: true, Revoked: true, CardsRetired: true}, 0, []uint64{}
		lifecycle := &EnclaveLifecycle{Store: world.keeper.Store, Keeper: world.keeper, Sidecar: device,
			DecideRemoval: func(ctx context.Context, canonical []byte) (*bridge.Signed, error) {
				asked++
				stored, err := ParseStoredCanonicalAction(canonical)
				if err != nil {
					t.Fatal(err)
				}
				if fields := stored.Action.GetEnclave(); fields.GetName() != before.Name || !slices.Equal(stored.Action.GetSubject(), world.enclaveId.Bytes()) {
					t.Errorf("%s: asked for %v", test.name, stored.Action)
				}
				gate.canonical = slices.Clone(canonical)
				if test.answers == nil {
					return &bridge.Signed{}, nil
				}
				return test.answers(world)
			},
			Status: func(context.Context, EnclaveLifecycleTarget) (EnclaveRemovalStatus, error) { return status, nil },
			Revoke: func(context.Context, EnclaveLifecycleTarget, []byte) error {
				t.Errorf("%s: revoked an enclave that nothing was admitted to", test.name)
				return nil
			},
			Destroy: func(ctx context.Context, target EnclaveLifecycleTarget, effectKey []byte) error {
				ended, status.VmGone = append(ended, target.Incarnation), true
				return nil
			},
			Retire: func(context.Context, EnclaveLifecycleTarget, []byte) error { return nil },
		}
		unregister, err := lifecycle.RegisterRemoval()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(unregister)
		review, err := lifecycle.ReviewChange(t.Context(), world.enclaveId, true)
		if err != nil {
			t.Fatal(test.name, err)
		}
		err = lifecycle.ConfirmChange(t.Context(), *review, SidecarActConfirmed)
		if !errors.Is(err, test.err) || asked != 1 {
			t.Fatalf("%s: %v, asked %d times", test.name, err, asked)
		}
		if deleted := world.file(t) == nil; deleted != (test.err == nil) || len(ended) != 0 != deleted {
			t.Errorf("%s: deleted %t, and %d machines ended", test.name, deleted, len(ended))
		}
	}
}

// The settings of world's enclave now, nil once they are deleted.
func (self *testKeeperWorld) file(t *testing.T) *EnclaveSettingsFile {
	t.Helper()
	read, err := self.keeper.Store.Read(t.Context(), self.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	return read.File
}

// Another device of the person's changes them.
func (self *testKeeperWorld) changeFile(t *testing.T, change func(file *EnclaveSettingsFile)) {
	t.Helper()
	read, err := self.keeper.Store.Read(t.Context(), self.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	change(read.File)
	if _, err := self.keeper.Store.Write(t.Context(), read, read.File); err != nil {
		t.Fatal(err)
	}
}

// The page approves what it filed itself with no approval page before it, so the lines beside the key say what it is and
// what it costs. An app has its own page for that, and gets none.
func TestABrowsersOwnRequestSaysWhatItDoes(t *testing.T) {
	browser, _, _ := newTestHarnessSaver(t, `{"version":1}`)
	approver := &ApprovalApprover{sidecar: browser.core, details5: testComputeDetailOpener{}}
	for _, test := range []struct {
		kind SidecarActionKind
		says []string
	}{
		{kind: SidecarActionEnclaveDelete, says: []string{"act: kind_enclave_delete", "work_lost: work_lost"}},
		{kind: SidecarActionEnclaveCreate, says: []string{"act: kind_enclave_create", "size: cpu-2", "provider: hippius", "price_per_hour: 120000000"}},
	} {
		request := testComputeApprovalRequest(t, testComputeStored(t, test.kind))
		facts := approver.ownRequestFacts(t.Context(), request)
		got := testFactTexts(facts)
		for _, line := range test.says {
			if !slices.Contains(got, line) {
				t.Errorf("%d: %q isn't in %q", test.kind, line, got)
			}
		}
		if !slices.ContainsFunc(facts, func(line *ApprovalLine) bool {
			return line.Id == ApprovalLineEnclave && line.Values[0].Text == "builder"
		}) {
			t.Errorf("%d: no line names the enclave: %q", test.kind, got)
		}
		if says := slices.ContainsFunc(facts, func(line *ApprovalLine) bool { return line.Id == HarnessSaveFactWorkLost }); says != (test.kind == SidecarActionEnclaveDelete) {
			t.Errorf("%d: that work is lost is said %v: %q", test.kind, says, got)
		}
		if slices.ContainsFunc(facts, func(line *ApprovalLine) bool { return line.Support || line.Id == ApprovalLineAnswerBy }) {
			t.Errorf("%d: an id or a deadline is among %q", test.kind, got)
		}
	}
	// a request whose sealed part this browser can't open says so, and isn't passed over
	approver.details5 = nil
	request := testComputeApprovalRequest(t, testComputeStored(t, SidecarActionEnclaveCreate))
	if got := testFactTexts(approver.ownRequestFacts(t.Context(), request)); !slices.Equal(got, []string{"act: kind_enclave_create", "details: not_read"}) {
		t.Errorf("a sealed request says %q", got)
	}
	browser.core.SetHarnessSavePresence(nil)
	if facts := approver.ownRequestFacts(t.Context(), request); facts != nil {
		t.Errorf("an app's request has the lines %q", testFactTexts(facts))
	}
}
