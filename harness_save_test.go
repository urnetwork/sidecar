//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// What a browser saves that every agent follows takes the person's presence key once (owner decision 1179). The saves run
// here through the public setters with a step handed over, which is all that sets a browser apart but the refusal of a save
// without one; that is the platform's constant, and its rule is tested by itself.

package sidecar

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The person at the passkey window of a page that saves.
type testHarnessSaver struct {
	t *testing.T
	// the browser's key, nil for none
	key *testPresenceKey
	// what happens while the window is open, before the answer
	open func(ctx context.Context)
	// what the key signs in place of what it was asked, nil for that
	message []byte
	// the saves asked for, by name
	asked []HarnessSave
	seen  [][]byte
}

func (self *testHarnessSaver) args() *MemberHarnessConfigUpdateArgs {
	return &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed, Presence: func(ctx context.Context, save HarnessSave) SidecarPresenceCheck {
		if self.key == nil {
			return nil
		}
		return func(message []byte) (*bridge.WebAuthnEvidence, error) {
			self.asked = append(self.asked, save)
			self.seen = append(self.seen, message)
			if self.open != nil {
				self.open(ctx)
			}
			if self.message != nil {
				message = self.message
			}
			digest := sha256.Sum256(message)
			return &bridge.WebAuthnEvidence{KeyId: self.key.keyId, Signature: self.key.signDigest(self.t, digest[:])}, nil
		}
	}}
}

// A member device that writes its vault, and whose member holds a live presence key of it.
func newTestHarnessSaver(t *testing.T, config string) (*testSafetyApprovalWorld, *evsTestPushServer, *testHarnessSaver) {
	t.Helper()
	world, server := newTestSafetyApprovalWriter(t, config)
	key := newTestPresenceKey(t, "harness saves", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	world.config.registerPresenceKey(world.config.owner, key)
	server.know(harnessMemoryPath)
	return world, server, &testHarnessSaver{t: t, key: key}
}

// The stored preferences as another reader of the vault has them.
func (self *testSafetyApprovalWorld) harnessPreferences(t *testing.T) *HarnessInstructions {
	t.Helper()
	read, err := self.core.HarnessInstructions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return read
}

func TestHarnessSaveTakesPresenceOnceWhereAgentsGetMore(t *testing.T) {
	const config = `{"version":1,"instructions":"old","parallel_defaults":{"hedge":"auto","when_busy":"auto"},` +
		`"deadline_defaults":{"default_minutes":60,"proposal_cap_minutes":240,"notify_first_pass":true}}`
	parallel := HarnessParallelDefaults{Hedge: HarnessHedgeAuto, WhenBusy: HarnessWhenBusyAuto}
	deadline := HarnessDeadlineDefaults{DefaultMinutes: 60, ProposalCapMinutes: 240, NotifyFirstPass: true}
	instructions := func(text string) func(*Sidecar, *MemberHarnessConfigUpdateArgs, Id) error {
		return func(core *Sidecar, args *MemberHarnessConfigUpdateArgs, vaultId Id) error {
			return core.SetHarnessInstructions(t.Context(), args, vaultId, "old", text)
		}
	}
	parallels := func(next HarnessParallelDefaults) func(*Sidecar, *MemberHarnessConfigUpdateArgs, Id) error {
		return func(core *Sidecar, args *MemberHarnessConfigUpdateArgs, vaultId Id) error {
			return core.SetHarnessParallelDefaults(t.Context(), args, vaultId, parallel, next)
		}
	}
	deadlines := func(next HarnessDeadlineDefaults) func(*Sidecar, *MemberHarnessConfigUpdateArgs, Id) error {
		return func(core *Sidecar, args *MemberHarnessConfigUpdateArgs, vaultId Id) error {
			return core.SetHarnessDeadlineDefaults(t.Context(), args, vaultId, deadline, next)
		}
	}
	for name, current := range map[string]struct {
		save   func(*Sidecar, *MemberHarnessConfigUpdateArgs, Id) error
		asked  []HarnessSave
		pushes int
	}{
		"another text":             {save: instructions("new"), asked: []HarnessSave{HarnessSaveInstructions}, pushes: 1},
		"no text any more":         {save: instructions(""), asked: []HarnessSave{HarnessSaveInstructions}, pushes: 1},
		"the same text":            {save: instructions("old")},
		"attempts side by side":    {save: parallels(HarnessParallelDefaults{Hedge: HarnessHedgeOn, WhenBusy: HarnessWhenBusyQueue}), asked: []HarnessSave{HarnessSaveParallel}, pushes: 1},
		"a new run when busy":      {save: parallels(HarnessParallelDefaults{Hedge: HarnessHedgeAuto, WhenBusy: HarnessWhenBusyNew}), asked: []HarnessSave{HarnessSaveParallel}, pushes: 1},
		"fewer runs":               {save: parallels(HarnessParallelDefaults{Hedge: HarnessHedgeOff, WhenBusy: HarnessWhenBusyQueue}), pushes: 1},
		"the same runs":            {save: parallels(parallel)},
		"longer runs":              {save: deadlines(HarnessDeadlineDefaults{DefaultMinutes: 61, ProposalCapMinutes: 240}), asked: []HarnessSave{HarnessSaveDeadline}, pushes: 1},
		"more time to ask for":     {save: deadlines(HarnessDeadlineDefaults{DefaultMinutes: 30, ProposalCapMinutes: 241, NotifyFirstPass: true}), asked: []HarnessSave{HarnessSaveDeadline}, pushes: 1},
		"shorter runs and no note": {save: deadlines(HarnessDeadlineDefaults{DefaultMinutes: 30, ProposalCapMinutes: 240}), pushes: 1},
	} {
		t.Run(name, func(t *testing.T) {
			world, server, saver := newTestHarnessSaver(t, config)
			if err := current.save(world.core, saver.args(), world.vault.repoId); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(saver.asked, current.asked) || len(server.postedStatements) != current.pushes {
				t.Fatalf("asked %v and pushed %d times", saver.asked, len(server.postedStatements))
			}
			// an app's own confirmation stands before the save, so none is asked there
			world, server, _ = newTestHarnessSaver(t, config)
			if err := current.save(world.core, testMemberConfigConfirmed, world.vault.repoId); err != nil || len(server.postedStatements) != current.pushes {
				t.Fatalf("an app's save: %v, %d pushes", err, len(server.postedStatements))
			}
		})
	}
}

// What a save is confirmed for is itself: its vault, its name and its content.
func TestHarnessSavePresenceNamesItsContent(t *testing.T) {
	networkId, memberId, vaultId := NewId(), NewId(), NewId()
	saving := &harnessSaving{save: HarnessSaveInstructions, content: []byte("text")}
	body := string(harnessSaveBody(networkId, memberId, vaultId, saving))
	for name, other := range map[string][]byte{
		"network": harnessSaveBody(NewId(), memberId, vaultId, saving),
		"member":  harnessSaveBody(networkId, NewId(), vaultId, saving),
		"vault":   harnessSaveBody(networkId, memberId, NewId(), saving),
		"save":    harnessSaveBody(networkId, memberId, vaultId, &harnessSaving{save: HarnessSaveMemoryText, content: saving.content}),
		"content": harnessSaveBody(networkId, memberId, vaultId, &harnessSaving{save: saving.save, content: []byte("texT")}),
		"split":   harnessSaveBody(networkId, memberId, vaultId, &harnessSaving{save: saving.save + "t", content: []byte("ext")}),
	} {
		if string(other) == body {
			t.Errorf("another %s has the same bytes", name)
		}
	}

	world, server, saver := newTestHarnessSaver(t, `{"version":1}`)
	if err := world.core.SetHarnessInstructions(t.Context(), saver.args(), world.vault.repoId, "", "first"); err != nil {
		t.Fatal(err)
	}
	// the approval of the save before does not confirm this one
	saver.message = saver.seen[0]
	err := world.core.SetHarnessInstructions(t.Context(), saver.args(), world.vault.repoId, "first", "second")
	if !errors.Is(err, ErrSidecarActPresence) || len(server.postedStatements) != 1 || world.harnessPreferences(t).Text != "first" {
		t.Fatalf("an earlier approval saved another text: %v", err)
	}
	if reflect.DeepEqual(saver.seen[0], saver.seen[1]) {
		t.Fatal("two texts were confirmed by the same bytes")
	}
}

// Nothing is written, and no window opens, for a device that may not save.
func TestHarnessSaveRefusedToADeviceThatMayNotApprove(t *testing.T) {
	key := newTestPresenceKey(t, "harness saves", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	for name, capabilities := range map[string]uint32{
		"read-only":            uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY),
		"not approval-capable": 0,
	} {
		t.Run(name, func(t *testing.T) {
			world, core, _ := newTestHarnessInstructionsUnconsented(t, capabilities)
			head, _ := world.vault.head()
			saver := &testHarnessSaver{t: t, key: key}
			for save, err := range map[HarnessSave]error{
				HarnessSaveInstructions: core.SetHarnessInstructions(t.Context(), saver.args(), world.vault.repoId, "Owner's standing instructions.", "mine"),
				HarnessSaveParallel: core.SetHarnessParallelDefaults(t.Context(), saver.args(), world.vault.repoId,
					HarnessParallelDefaults{Hedge: HarnessHedgeAuto, WhenBusy: HarnessWhenBusyAuto}, HarnessParallelDefaults{Hedge: HarnessHedgeOn, WhenBusy: HarnessWhenBusyAuto}),
				HarnessSaveMemoryOn: func() error {
					on := false
					_, err := core.EditHarnessMemory(t.Context(), saver.args(), &HarnessMemoryEdit{Vault: world.vault.repoId, Disable: &on})
					return err
				}(),
			} {
				if !errors.Is(err, ErrHarnessConfigRefused) {
					t.Errorf("%s: %v", save, err)
				}
			}
			if now, _ := world.vault.head(); now != head || len(saver.asked) != 0 {
				t.Fatalf("version %d after %d, asked %v", now, head, saver.asked)
			}
		})
	}
}

// A browser without the key, a key that is not this device's, and a person who says no.
func TestHarnessSaveWithoutItsPresence(t *testing.T) {
	stranger := newTestPresenceKey(t, "somebody else's", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	refused := errors.New("the person closed the window")
	for name, spoil := range map[string]func(*testHarnessSaver) *MemberHarnessConfigUpdateArgs{
		"no key in this browser": func(saver *testHarnessSaver) *MemberHarnessConfigUpdateArgs {
			saver.key = nil
			return saver.args()
		},
		"another key": func(saver *testHarnessSaver) *MemberHarnessConfigUpdateArgs {
			saver.key = stranger
			return saver.args()
		},
		"refused": func(saver *testHarnessSaver) *MemberHarnessConfigUpdateArgs {
			return &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed, Presence: func(context.Context, HarnessSave) SidecarPresenceCheck {
				return func([]byte) (*bridge.WebAuthnEvidence, error) { return nil, refused }
			}}
		},
		"no answer": func(saver *testHarnessSaver) *MemberHarnessConfigUpdateArgs {
			return &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed, Presence: func(context.Context, HarnessSave) SidecarPresenceCheck {
				return func([]byte) (*bridge.WebAuthnEvidence, error) { return nil, nil }
			}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			world, server, saver := newTestHarnessSaver(t, `{"version":1,"instructions":"old"}`)
			err := world.core.SetHarnessInstructions(t.Context(), spoil(saver), world.vault.repoId, "old", "new")
			if !errors.Is(err, ErrSidecarActPresence) || len(server.postedStatements) != 0 || world.harnessPreferences(t).Text != "old" {
				t.Fatalf("%v, %d pushes", err, len(server.postedStatements))
			}
		})
	}
}

// Whatever ends the owner of the save while the window is open ends the window too, and an answer that still comes writes
// nothing.
func TestHarnessSaveWritesNothingOnceItsOwnerChanged(t *testing.T) {
	for name, change := range map[string]struct {
		change func(t *testing.T, world *testSafetyApprovalWorld)
		// the window hears of it at once
		ends bool
	}{
		"the device locks": {ends: true, change: func(t *testing.T, world *testSafetyApprovalWorld) { world.core.instance.Lock() }},
		"the follower stops": {ends: true, change: func(t *testing.T, world *testSafetyApprovalWorld) {
			world.core.MemberReplica().follower.state.Set(SidecarConfigFollowerCatchingUp)
		}},
		"another identity": {change: func(t *testing.T, world *testSafetyApprovalWorld) {
			world.core.stateLock.Lock()
			defer world.core.stateLock.Unlock()
			world.core.identity = world.core.identity.clone()
		}},
		"another member was let in": {change: func(t *testing.T, world *testSafetyApprovalWorld) {
			world.config.admitMemberDevice("new member while the window is open")
		}},
		"the authority was replaced": {change: func(t *testing.T, world *testSafetyApprovalWorld) { world.core.InstallAuthority(nil) }},
	} {
		t.Run(name, func(t *testing.T) {
			world, server, saver := newTestHarnessSaver(t, `{"version":1,"instructions":"old"}`)
			head, _ := world.vault.head()
			saver.open = func(ctx context.Context) {
				change.change(t, world)
				if change.ends {
					<-ctx.Done()
				}
			}
			err := world.core.SetHarnessInstructions(t.Context(), saver.args(), world.vault.repoId, "old", "new")
			if err == nil || len(saver.asked) != 1 {
				t.Fatalf("asked %v: %v", saver.asked, err)
			}
			if now, _ := world.vault.head(); now != head || len(server.postedStatements) != 0 {
				t.Fatalf("version %d after %d, %d pushes", now, head, len(server.postedStatements))
			}
		})
	}
}

// The page that asked is left while its window is open.
func TestHarnessSaveEndsWithItsCaller(t *testing.T) {
	world, server, saver := newTestHarnessSaver(t, `{"version":1,"instructions":"old"}`)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	saver.open = func(window context.Context) {
		cancel()
		<-window.Done()
	}
	err := world.core.SetHarnessInstructions(ctx, saver.args(), world.vault.repoId, "old", "new")
	if !errors.Is(err, context.Canceled) || len(server.postedStatements) != 0 {
		t.Fatalf("%v, %d pushes", err, len(server.postedStatements))
	}
}

// Another device writes first. An unrelated write is kept, and the person is asked no second time for the same save; a
// write of the same text wins, and what was confirmed over the older one is not laid over it.
func TestHarnessSaveThatLostItsRace(t *testing.T) {
	const old = `{"version":1,"instructions":"old"}`
	world, server, saver := newTestHarnessSaver(t, old)
	write := func(config string) {
		world.vault.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(config)})
	}
	saver.open = func(context.Context) { write(`{"version":1,"instructions":"old","other":true}`) }
	if err := world.core.SetHarnessInstructions(t.Context(), saver.args(), world.vault.repoId, "old", "new"); err != nil {
		t.Fatal(err)
	}
	stored, err := world.core.MemberHarnessConfig()
	if err != nil {
		t.Fatal(err)
	}
	read, err := stored.Read(t.Context())
	if err != nil || !strings.Contains(string(read.Bytes()), `"other":true`) || world.harnessPreferences(t).Text != "new" || len(saver.asked) != 1 || len(server.postedStatements) != 2 {
		t.Fatalf("asked %v, %d pushes: %v", saver.asked, len(server.postedStatements), err)
	}

	world, server, saver = newTestHarnessSaver(t, old)
	saver.open = func(context.Context) { write(`{"version":1,"instructions":"another device's"}`) }
	err = world.core.SetHarnessInstructions(t.Context(), saver.args(), world.vault.repoId, "old", "new")
	if !errors.Is(err, ErrHarnessInstructionsChanged) || world.harnessPreferences(t).Text != "another device's" || len(saver.asked) != 1 {
		t.Fatalf("asked %v, %d pushes: %v", saver.asked, len(server.postedStatements), err)
	}
}

// A changed note and memory switched on again take the person; switching it off, erasing and saving the same text don't.
func TestHarnessSaveOfMemory(t *testing.T) {
	note := HarnessMemoryEntry{Id: NewId(), Run: NewId(), Source: "human", Kind: harnessMemoryPreference, Text: "Use tabs."}
	for name, current := range map[string]struct {
		disabled bool
		edit     func(*HarnessMemoryEdit)
		asked    []HarnessSave
	}{
		"another text":      {edit: func(edit *HarnessMemoryEdit) { text := "Use spaces."; edit.Entry, edit.Text = note.Id, &text }, asked: []HarnessSave{HarnessSaveMemoryText}},
		"the same text":     {edit: func(edit *HarnessMemoryEdit) { edit.Entry, edit.Text = note.Id, &note.Text }},
		"erase one":         {edit: func(edit *HarnessMemoryEdit) { edit.Entry = note.Id }},
		"erase all":         {edit: func(edit *HarnessMemoryEdit) { edit.RemoveAll = true }},
		"switch off":        {edit: func(edit *HarnessMemoryEdit) { off := true; edit.Disable = &off }},
		"switch on":         {disabled: true, edit: func(edit *HarnessMemoryEdit) { off := false; edit.Disable = &off }, asked: []HarnessSave{HarnessSaveMemoryOn}},
		"leave switched on": {edit: func(edit *HarnessMemoryEdit) { off := false; edit.Disable = &off }},
	} {
		t.Run(name, func(t *testing.T) {
			world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
			storage := newTestHarnessSaveMemory(t, world)
			if err := storage.append(t.Context(), storage.place.vaultId, []HarnessMemoryEntry{note}, DefaultHarnessSettings()); err != nil {
				t.Fatal(err)
			}
			read := func() *HarnessMemory {
				raw, err := storage.store.readFileAt(t.Context(), storage.place, harnessMemoryPath)
				if err != nil {
					t.Fatal(err)
				}
				memory, err := storage.read(raw)
				if err != nil {
					t.Fatal(err)
				}
				return memory
			}
			edit := func(change func(*HarnessMemoryEdit), args *MemberHarnessConfigUpdateArgs) (*HarnessMemory, error) {
				edit := &HarnessMemoryEdit{Vault: storage.place.vaultId, Version: read().Version}
				change(edit)
				var err error
				if storage.saving, err = storage.savingOf(args, edit); err != nil {
					t.Fatal(err)
				}
				return storage.edit(t.Context(), edit, DefaultHarnessSettings())
			}
			if current.disabled {
				if _, err := edit(func(edit *HarnessMemoryEdit) { off := true; edit.Disable = &off }, testMemberConfigConfirmed); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := edit(current.edit, saver.args()); err != nil || !reflect.DeepEqual(saver.asked, current.asked) {
				t.Fatalf("asked %v: %v", saver.asked, err)
			}
			if len(current.asked) == 0 {
				return
			}
			// refused, it leaves the memory as it was
			before := read()
			saver.key = nil
			other := "Use neither."
			if _, err := edit(func(edit *HarnessMemoryEdit) { edit.Entry, edit.Text = note.Id, &other }, saver.args()); !errors.Is(err, ErrSidecarActPresence) || !reflect.DeepEqual(read(), before) {
				t.Fatalf("a refused edit: %v", err)
			}
		})
	}
}

// The memory of the world's vault, written as the device writes it.
func newTestHarnessSaveMemory(t *testing.T, world *testSafetyApprovalWorld) *harnessMemoryStore {
	t.Helper()
	store, err := world.core.MemberHarnessConfig()
	if err != nil {
		t.Fatal(err)
	}
	place, err := harnessMemoryPlace(store)
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &harnessMemoryStore{write: world.core.writeHarnessMemory, store: store, place: place, redactor: redactor,
		project: func(text []byte) ([]byte, int, error) { return text, 0, nil }}
}

// In a browser a save needs its step whether or not anybody handed one over, and what no person confirmed writes nothing.
func TestHarnessSaveInABrowserNeedsItsStep(t *testing.T) {
	world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	read := &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceFile, VaultId: world.vault.repoId}
	change := func(*MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		return []*MemberHarnessConfigEdit{{Path: []string{"memory"}}}, nil
	}
	saving := &harnessSaving{args: testMemberConfigConfirmed, save: HarnessSaveInstructions, content: []byte("text"), needed: harnessSaveAlways}
	for name, current := range map[string]struct {
		browser bool
		saving  *harnessSaving
		want    error
	}{
		"an app's run":         {},
		"a browser's run":      {browser: true, want: ErrHarnessConfigRefused},
		"an app's save":        {saving: saving},
		"a save without step":  {browser: true, saving: saving, want: ErrSidecarActPresence},
		"a save with its step": {browser: true, saving: &harnessSaving{args: saver.args(), save: saving.save, content: saving.content, needed: saving.needed}},
	} {
		edits, err := world.core.confirmHarnessSave(t.Context(), current.browser, current.saving, change)(read)
		if !errors.Is(err, current.want) || (current.want == nil) != (len(edits) == 1) {
			t.Errorf("%s: %d edits, %v", name, len(edits), err)
		}
	}
	if len(saver.asked) != 1 {
		t.Errorf("asked %v", saver.asked)
	}
}
