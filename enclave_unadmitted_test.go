//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The deletion of an enclave that was never let into the network, for which no request is filed: in a browser the person's
// key confirms it by the enclave's name, and without their yes nothing is deleted. And what a browser's own request is said
// to do beside the key that approves it.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestEnclaveNeverLetInIsDeletedInABrowserOnlyWithTheKey(t *testing.T) {
	closed := errors.New("the person closed the passkey's window")
	for _, test := range []struct {
		name string
		// how the person answers, on the world whose enclave it is
		answers func(world *testKeeperWorld, saver *testHarnessSaver)
		app     bool
		err     error
		asked   int
	}{
		{name: "yes", asked: 1},
		{name: "an app asked them itself", app: true},
		{name: "closed", err: ErrSidecarActPresence, asked: 1, answers: func(world *testKeeperWorld, saver *testHarnessSaver) {
			saver.answer = func(message []byte) (*bridge.WebAuthnEvidence, error) { return nil, closed }
		}},
		{name: "a browser without a key", err: ErrSidecarActPresence, answers: func(world *testKeeperWorld, saver *testHarnessSaver) { saver.key = nil }},
		{name: "named otherwise meanwhile", err: ErrEnclaveSettingsConflict, asked: 1, answers: func(world *testKeeperWorld, saver *testHarnessSaver) {
			saver.open = func(ctx context.Context) {
				world.changeFile(t, func(file *EnclaveSettingsFile) { file.Name = "another-name" })
			}
		}},
		{name: "let in meanwhile", err: ErrEnclaveSettingsConflict, asked: 1, answers: func(world *testKeeperWorld, saver *testHarnessSaver) {
			saver.open = func(ctx context.Context) {
				world.changeFile(t, func(file *EnclaveSettingsFile) {
					guestId := testConfigId("a guest that got in")
					file.Incarnations[0].SidecarId, file.Incarnations[0].Step = &guestId, EnclaveStepRunning
				})
			}
		}},
	} {
		world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
		world.changeFile(t, func(file *EnclaveSettingsFile) {
			file.Incarnations[0].SidecarId, file.Incarnations[0].Step = nil, EnclaveStepCreate
		})
		browser, _, saver := newTestHarnessSaver(t, `{"version":1}`)
		if test.app {
			browser.core.SetHarnessSavePresence(nil)
		}
		if test.answers != nil {
			test.answers(world, saver)
		}
		ended := []uint64{}
		lifecycle := &EnclaveLifecycle{Store: world.keeper.Store, Keeper: world.keeper, Sidecar: browser.core,
			unplacedEnd: func(ctx context.Context, enclaveId Id, state *EnclaveProvisionState) error {
				ended = append(ended, state.Incarnation)
				return nil
			}}
		before := world.file(t)
		err := lifecycle.dropUnplaced(t.Context(), EnclaveLifecycleReview{
			Target: EnclaveLifecycleTarget{EnclaveId: world.enclaveId, Incarnation: before.Incarnations[0].Incarnation}, Name: before.Name, Remove: true})
		if !errors.Is(err, test.err) || errors.Is(err, ErrSidecarActPresence) != errors.Is(err, ErrSidecarGateDenied) || len(saver.asked) != test.asked {
			t.Fatalf("%s: %v, asked for %v", test.name, err, saver.asked)
		}
		if deleted := world.file(t) == nil; deleted != (test.err == nil) || len(ended) != 0 != deleted {
			t.Errorf("%s: deleted %t, and %d machines ended", test.name, deleted, len(ended))
		}
		if test.asked != 0 && (saver.asked[0] != HarnessSaveEnclaveDelete ||
			!slices.Equal(testFactTexts(saver.facts[0]), []string{"act: kind_enclave_delete", "enclave: " + before.Name})) {
			t.Errorf("%s: asked for %v, saying %q", test.name, saver.asked, testFactTexts(saver.facts[0]))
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
