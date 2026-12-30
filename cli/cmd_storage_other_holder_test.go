package cli

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The page with a device that our servers have as the storage's, until the person's word about it, and the words that came.
type testUrOtherHolder struct {
	stateLock sync.Mutex
	page      sidecar.StorageCopies
	lost      []sidecar.Id
	// our servers don't let this computer sign it out
	stands bool
}

func newTestUrOtherHolder(name string) *testUrOtherHolder {
	holderId, otherId := sidecar.NewId(), sidecar.NewId()
	return &testUrOtherHolder{page: sidecar.StorageCopies{Offered: true, HolderId: &holderId, HolderName: "nas",
		OtherHolderId: &otherId, OtherHolderName: name, OtherHolderSinceMs: 1_800_000_000_000}}
}

func (self *testUrOtherHolder) methods(t *testing.T) []*sidecar.DaemonMethod {
	return []*sidecar.DaemonMethod{
		{Name: sidecar.DaemonMethodStorageCopiesPage, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			page := self.page
			return &page, nil
		}},
		{Name: sidecar.DaemonMethodStorageCopiesAct, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonStorageCopiesActParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if params.Act != sidecar.StorageCopiesActHolderLost || self.page.OtherHolderId == nil || *params.SidecarId != *self.page.OtherHolderId || !call.Confirmed {
				t.Errorf("the act %+v", params)
			}
			self.lost = append(self.lost, *params.SidecarId)
			if self.stands {
				return &sidecar.DaemonStoragePageReply{Refusal: &sidecar.DaemonStorageRefusal{Code: sidecar.StorageRefusalOtherHolderStands, Message: "synthetic"}}, nil
			}
			self.page.OtherHolderId, self.page.OtherHolderName, self.page.OtherHolderSinceMs = nil, "", 0
			return &sidecar.DaemonStoragePageReply{}, nil
		}},
	}
}

func (self *testUrOtherHolder) words() []sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.lost)
}

// A copy that our servers refuse by a device that this one never heard of asks whether that one is lost too, by its name or the
// beginning of its id. A yes signs it out, and the same yes to the copy goes again. A no changes nothing.
func TestUrStorageCopiesAsksAboutAnUnknownHolder(t *testing.T) {
	holderId, copyId, otherId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	row := &sidecar.StorageCopy{SidecarId: copyId, Name: "desk", State: sidecar.StorageCopyCurrent, CurrentAtMs: 1_800_000_000_000, CanTakeOver: true, MissingKnown: true, MissingMark: "nothing"}
	page := func(change func(page *sidecar.StorageCopies)) *sidecar.StorageCopies {
		copies := &sidecar.StorageCopies{Offered: true, HolderId: &holderId, HolderName: "nas", AwaySinceMs: 1_800_000_100_000, Copies: []*sidecar.StorageCopy{row}}
		change(copies)
		return copies
	}
	for _, one := range []struct {
		name, shown string
		answers     []string
		acts        []string
	}{
		{name: "studio", shown: "studio", answers: []string{"y", "y"}, acts: []string{sidecar.StorageCopiesActTakeOver, sidecar.StorageCopiesActHolderLost, sidecar.StorageCopiesActTakeOver}},
		{shown: "a device without a name (" + otherId.String()[:8] + ")", answers: []string{"y", "n"}, acts: []string{sidecar.StorageCopiesActTakeOver}},
	} {
		pages := &testUrStoragePages{refusals: []*sidecar.DaemonStorageRefusal{{Code: sidecar.StorageRefusalOtherHolder, Message: "synthetic"}}, pages: []any{
			page(func(page *sidecar.StorageCopies) {}),
			page(func(page *sidecar.StorageCopies) {
				page.OtherHolderId, page.OtherHolderName, page.OtherHolderSinceMs = &otherId, one.name, 1_800_000_000_000
			}),
			page(func(page *sidecar.StorageCopies) {}),
			page(func(page *sidecar.StorageCopies) {
				page.HolderId, page.HolderName, page.TakeOver = &copyId, "desk", sidecar.StorageTakeOverDone
			}),
		}}
		started := pages.start(t, sidecar.DaemonMethodStorageCopiesPage, sidecar.DaemonMethodStorageCopiesAct)
		cli, stdout, tty, stderr := newTestMigrateUrCli(started.socketPath, one.answers...)
		if code := cli.main(t.Context(), []string{"ur", "storage", "copies", "use"}); code != urExitOk {
			t.Fatalf("%s: exit %d: %q %q", one.shown, code, stdout.String(), stderr.String())
		}
		acts := []string{}
		for _, act := range testUrStorageActs[sidecar.DaemonStorageCopiesActParams](t, pages) {
			acts = append(acts, act.Act)
			if act.Act == sidecar.StorageCopiesActHolderLost && *act.SidecarId != otherId {
				t.Errorf("%s: the word is about %s", one.shown, act.SidecarId)
			}
		}
		if !slices.Equal(acts, one.acts) {
			t.Fatalf("%s: acts %v, not %v", one.shown, acts, one.acts)
		}
		if shown := tty.written.String(); !strings.Contains(shown, "Sign out "+one.shown+" for good, and go on here?") {
			t.Errorf("%s: asked %q", one.shown, shown)
		}
		if said := stdout.String(); !strings.Contains(said, one.shown+", which joined your network on ") || !strings.Contains(said, "What was saved only there stays on it.") ||
			strings.Contains(said, "nothing changed") != (one.answers[1] == "n") {
			t.Errorf("%s: said %q", one.shown, said)
		}
	}
}

// A restore's end that our servers refuse for such a device asks the same, and goes on with the words that were entered once.
func TestStorageRestoreAsksAboutAnUnknownHolder(t *testing.T) {
	for _, answer := range []string{"y", "n"} {
		other := newTestUrOtherHolder("studio")
		restore := newTestUrRestoreWith(t, true, []*sidecar.DaemonStorageRestoreStatus{
			testUrRestoreAt(urStorageRestoreAdmitted), testUrRestoreAt(urStorageRestoreAdmitted), testUrRestoreAt(urStorageRestoreUnknown), testUrRestoreAt(urStorageRestoreNone),
		}, other.methods(t), testUrRecoveryWords(t), answer)
		restore.restores.goOnRefusals = []string{sidecar.StorageRestoreAloneReasonOtherHolder}
		if code := restore.run(t); code != urExitOk {
			t.Fatalf("%s: exit %d: %q", answer, code, restore.stderr)
		}
		acts, isYes := restore.restores.acts(), answer == "y"
		if isYes && (len(acts) != 2 || string(acts[0].params) != string(acts[1].params)) || !isYes && len(acts) != 1 || isYes != (len(other.words()) == 1) {
			t.Fatalf("%s: %d acts, signed out %v", answer, len(acts), other.words())
		}
		if said := restore.stdout.String(); strings.Contains(said, "Your storage is back, on this computer alone.") != isYes || strings.Contains(said, "nothing changed") == isYes {
			t.Errorf("%s: said %q", answer, said)
		}
	}
}

// A computer that came by ur login can't sign that device out. The yes ends the command with where the person does it, and names
// the device, and nothing goes on.
func TestStorageRestoreSaysWhereTheUnknownHolderIsRemoved(t *testing.T) {
	other := newTestUrOtherHolder("studio")
	other.stands = true
	restore := newTestUrRestoreWith(t, true, []*sidecar.DaemonStorageRestoreStatus{testUrRestoreAt(urStorageRestoreAdmitted), testUrRestoreAt(urStorageRestoreAdmitted)},
		other.methods(t), testUrRecoveryWords(t), "y")
	restore.restores.goOnRefusals = []string{sidecar.StorageRestoreAloneReasonOtherHolder}
	if code := restore.run(t); code == urExitOk {
		t.Fatalf("exit %d: %q", code, restore.stdout.String())
	}
	if len(restore.restores.acts()) != 1 || len(other.words()) != 1 {
		t.Fatalf("%d acts, signed out %v", len(restore.restores.acts()), other.words())
	}
	if said := restore.stderr.String(); !strings.Contains(said, "sign out studio, which has your newer storage") ||
		!strings.Contains(said, "Remove it from your devices at ur.io, then run the same command again") {
		t.Errorf("said %q", said)
	}
}

// The cloud computer's start that ends for such a device asks the same, and the storage opens after the word.
func TestUrStorageUnlockAsksAboutAnUnknownHolder(t *testing.T) {
	stackId := sidecar.NewId()
	locked := sidecar.EnclaveStoreStatus{Held: true, Locked: true, Opens: true, StackId: &stackId, Cloud: sidecar.CloudGcp}
	refused, open := locked, sidecar.EnclaveStoreStatus{Held: true, Opens: true, StackId: &stackId, Cloud: sidecar.CloudGcp}
	refused.Code, refused.Message = sidecar.CloudCodeOtherHolder, "synthetic"
	for _, answer := range []string{"y", "n"} {
		other := newTestUrOtherHolder("")
		stand := &testUrStorageEnclave{statuses: []sidecar.EnclaveStoreStatus{locked, refused, open}, more: other.methods(t)}
		cli, output, tty := stand.cli(t, "y", answer)
		if code := cli.main(t.Context(), []string{"ur", "storage", "unlock"}); code != urExitOk {
			t.Fatalf("%s: %d %s", answer, code, output.stderr)
		}
		isYes := answer == "y"
		if isYes != (len(other.words()) == 1) || isYes != (len(stand.unlocked) == 2) || isYes != strings.HasSuffix(output.stdout.String(), "Your storage is open.\n") {
			t.Fatalf("%s: signed out %v, pressed %d times, said %q", answer, other.words(), len(stand.unlocked), output.stdout)
		}
		if shown := tty.written.String(); strings.Count(shown, "for good, and go on here?") != 1 {
			t.Errorf("%s: asked %q", answer, shown)
		}
	}
}

// A device that is signed out by the time of the question is asked about no more, and the call goes again.
func TestUrStorageAsksNothingOnceTheHolderIsGone(t *testing.T) {
	other := newTestUrOtherHolder("studio")
	other.page.OtherHolderId = nil
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range other.methods(t) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	cli.settings.StorageExportPollInterval = time.Millisecond
	tries := 0
	if err := cli.withUrStorageOtherHolder(t.Context(), "", func() error {
		if tries += 1; tries == 1 {
			return errUrStorageOtherHolder
		}
		return nil
	}); err != nil || tries != 2 || len(other.words()) != 0 {
		t.Fatalf("tried %d times, signed out %v: %v", tries, other.words(), err)
	}
}
