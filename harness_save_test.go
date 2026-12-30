//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// What a browser saves that agents follow takes the person's presence key once (owner decisions 1179, 1183, 1185, 1186).
// The saves run here through the public setters on a device that has somebody ask the person, which it treats as a browser:
// what nobody declared is refused there.

package sidecar

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A member device that writes its vault, and whose member holds a live presence key of it.
func newTestHarnessSaver(t *testing.T, config string) (*testSafetyApprovalWorld, *evsTestPushServer, *testHarnessSaver) {
	t.Helper()
	world, server := newTestSafetyApprovalWriter(t, config)
	server.know(harnessMemoryPath)
	return world, server, world.saver(t)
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
		t.Log(name)
		world, server, saver := newTestHarnessSaver(t, config)
		if err := current.save(world.core, testMemberConfigConfirmed, world.vault.repoId); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(saver.asked, current.asked) || len(server.postedStatements) != current.pushes {
			t.Fatalf("asked %v and pushed %d times", saver.asked, len(server.postedStatements))
		}
		// an app's own confirmation stands before the save, so none is asked there
		world, server, _ = newTestHarnessSaver(t, config)
		world.core.SetHarnessSavePresence(nil)
		if err := current.save(world.core, testMemberConfigConfirmed, world.vault.repoId); err != nil || len(server.postedStatements) != current.pushes {
			t.Fatalf("an app's save: %v, %d pushes", err, len(server.postedStatements))
		}
	}
}

// What a save is confirmed for is itself: its vault, its name and its content.
func TestHarnessSavePresenceNamesItsContent(t *testing.T) {
	nonce, networkId, memberId, vaultId := harnessSaveNonce{1}, NewId(), NewId(), NewId()
	saving := &harnessSaving{save: HarnessSaveInstructions, content: []byte("text")}
	body := string(harnessSaveBody(nonce, networkId, memberId, vaultId, saving))
	for name, other := range map[string][]byte{
		"question": harnessSaveBody(harnessSaveNonce{2}, networkId, memberId, vaultId, saving),
		"network":  harnessSaveBody(nonce, NewId(), memberId, vaultId, saving),
		"member":   harnessSaveBody(nonce, networkId, NewId(), vaultId, saving),
		"vault":    harnessSaveBody(nonce, networkId, memberId, NewId(), saving),
		"save":     harnessSaveBody(nonce, networkId, memberId, vaultId, &harnessSaving{save: HarnessSaveMemoryText, content: saving.content}),
		"content":  harnessSaveBody(nonce, networkId, memberId, vaultId, &harnessSaving{save: saving.save, content: []byte("texT")}),
		"split":    harnessSaveBody(nonce, networkId, memberId, vaultId, &harnessSaving{save: saving.save + "t", content: []byte("ext")}),
	} {
		if string(other) == body {
			t.Errorf("another %s has the same bytes", name)
		}
	}

	world, server, saver := newTestHarnessSaver(t, `{"version":1}`)
	if err := world.core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, world.vault.repoId, "", "first"); err != nil {
		t.Fatal(err)
	}
	// the approval of the save before does not confirm this one
	saver.message = saver.seen[0]
	err := world.core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, world.vault.repoId, "first", "second")
	if !errors.Is(err, ErrSidecarActPresence) || len(server.postedStatements) != 1 || world.harnessPreferences(t).Text != "first" {
		t.Fatalf("an earlier approval saved another text: %v", err)
	}
	if reflect.DeepEqual(saver.seen[0], saver.seen[1]) {
		t.Fatal("two texts were confirmed by the same bytes")
	}
}

// Whoever runs the page can keep an answer, and give it again. It confirms nothing the second time, though the save is the
// same to its last byte.
func TestHarnessSaveTakesAnAnswerOnce(t *testing.T) {
	answers := []*bridge.WebAuthnEvidence{}
	keep := func(saver *testHarnessSaver) SidecarPresenceCheck {
		return func(message []byte) (*bridge.WebAuthnEvidence, error) {
			digest := sha256.Sum256(message)
			answers = append(answers, &bridge.WebAuthnEvidence{KeyId: saver.key.keyId, Signature: saver.key.signDigest(t, digest[:])})
			return answers[len(answers)-1], nil
		}
	}
	again := func([]byte) (*bridge.WebAuthnEvidence, error) { return answers[0], nil }

	world, server, saver := newTestHarnessSaver(t, `{"version":1}`)
	instructions := func(before, text string) error {
		return world.core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, world.vault.repoId, before, text)
	}
	saver.answer = keep(saver)
	if err := errors.Join(instructions("", "older"), instructions("older", "newer")); err != nil {
		t.Fatal(err)
	}
	saver.answer = again
	if err := instructions("newer", "older"); !errors.Is(err, ErrSidecarActPresence) || len(server.postedStatements) != 2 || world.harnessPreferences(t).Text != "newer" {
		t.Fatalf("an answer brought the older instructions back: %v, %d pushes", err, len(server.postedStatements))
	}

	// a provider that was accepted once, and isn't any more
	answers = nil
	world, server, saver = newTestHarnessSaver(t, `{"version":1}`)
	acks := &ComputeDisclosureAcks{store: world.core.MemberHarnessConfig, changed: make(chan struct{})}
	accept := func() error {
		return acks.record(t.Context(), &ComputeDisclosureAckArgs{Id: "inference:example", Version: 1, Origin: SidecarActConfirmed}, computeDisclosureAckChange("inference:example", 1))
	}
	saver.answer = keep(saver)
	if err := accept(); err != nil {
		t.Fatal(err)
	}
	world.vault.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(`{"version":1}`)})
	saver.answer = again
	if err := accept(); !errors.Is(err, ErrSidecarActPresence) || len(server.postedStatements) != 1 {
		t.Fatalf("an answer accepted the provider again: %v, %d pushes", err, len(server.postedStatements))
	}
	saver.answer = keep(saver)
	if err := accept(); err != nil || len(saver.asked) != 3 || len(server.postedStatements) != 2 {
		t.Fatalf("the provider accepted again: %v, asked %v, %d pushes", err, saver.asked, len(server.postedStatements))
	}
}

// Two questions that are open at once are over other bytes, also for one and the same save, so neither takes the
// other's answer.
func TestHarnessSaveQuestionsOpenAtOnceAreApart(t *testing.T) {
	world, server, saver := newTestHarnessSaver(t, `{"version":1}`)
	saving := &harnessSaving{save: HarnessSaveInstructions, content: []byte("text"), facts: testHarnessSaveFacts("text")}
	other := make(chan *bridge.WebAuthnEvidence, 1)
	first := true
	saver.answer = func(message []byte) (*bridge.WebAuthnEvidence, error) {
		digest := sha256.Sum256(message)
		answer := &bridge.WebAuthnEvidence{KeyId: saver.key.keyId, Signature: saver.key.signDigest(t, digest[:])}
		if !first {
			// this one's answer goes to the first question, and is refused there
			other <- answer
			return answer, nil
		}
		first = false
		if err := world.core.checkHarnessSavePresence(t.Context(), world.vault.repoId, saving); err != nil {
			t.Errorf("the second question's own answer: %v", err)
		}
		return <-other, nil
	}
	if err := world.core.checkHarnessSavePresence(t.Context(), world.vault.repoId, saving); !errors.Is(err, ErrSidecarActPresence) || len(saver.asked) != 2 || len(server.postedStatements) != 0 {
		t.Fatalf("the first question took the second's answer: %v, asked %v", err, saver.asked)
	}
}

// A question is over two minutes after it was asked, whatever its answer.
func TestHarnessSaveAnsweredTooLateIsRefused(t *testing.T) {
	world, server, saver := newTestHarnessSaver(t, `{"version":1}`)
	clock := &presenceActTestClock{now: world.core.clock.Now()}
	world.core.clock = clock
	saver.open = func(ctx context.Context) {
		clock.advance(harnessSaveWait)
		<-ctx.Done()
	}
	err := world.core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, world.vault.repoId, "", "text")
	if !errors.Is(err, ErrSidecarActPresence) || len(saver.asked) != 1 || len(server.postedStatements) != 0 {
		t.Fatalf("a late answer: %v, asked %v, %d pushes", err, saver.asked, len(server.postedStatements))
	}
}

// Nothing is written, and no window opens, for a device that may not save. One that only waits for its person's consent
// hears that, and not that it may never save (DESIGN 8.5).
func TestHarnessSaveRefusedToADeviceThatMayNotApprove(t *testing.T) {
	key := newTestPresenceKey(t, "harness saves", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	for name, c := range map[string]struct {
		capabilities uint32
		// a device that its person has not confirmed hears what it waits for, and one that may never save that it may not
		refusals []error
		other    error
	}{
		"read-only": {capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY),
			refusals: []error{ErrHarnessConfigRefused}, other: ErrDeviceUnconsented},
		"not confirmed yet": {refusals: []error{ErrHarnessConfigUnavailable, ErrDeviceUnconsented}, other: ErrHarnessConfigRefused},
	} {
		t.Log(name)
		world, core, _ := newTestHarnessInstructionsUnconsented(t, c.capabilities)
		head, _ := world.vault.head()
		saver := &testHarnessSaver{t: t, key: key}
		saver.on(core)
		for save, err := range map[HarnessSave]error{
			HarnessSaveInstructions: core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, world.vault.repoId, "Owner's standing instructions.", "mine"),
			HarnessSaveParallel: core.SetHarnessParallelDefaults(t.Context(), testMemberConfigConfirmed, world.vault.repoId,
				HarnessParallelDefaults{Hedge: HarnessHedgeAuto, WhenBusy: HarnessWhenBusyAuto}, HarnessParallelDefaults{Hedge: HarnessHedgeOn, WhenBusy: HarnessWhenBusyAuto}),
			HarnessSaveMemoryOn: func() error {
				on := false
				_, err := core.EditHarnessMemory(t.Context(), testMemberConfigConfirmed, &HarnessMemoryEdit{Vault: world.vault.repoId, Disable: &on})
				return err
			}(),
		} {
			if errors.Is(err, c.other) {
				t.Errorf("%s: %v", save, err)
			}
			for _, refusal := range c.refusals {
				if !errors.Is(err, refusal) {
					t.Errorf("%s: %v, want %v", save, err, refusal)
				}
			}
		}
		if now, _ := world.vault.head(); now != head || len(saver.asked) != 0 {
			t.Fatalf("version %d after %d, asked %v", now, head, saver.asked)
		}
	}
}

// A browser without the key, a key that is not this device's, and a person who says no.
func TestHarnessSaveWithoutItsPresence(t *testing.T) {
	stranger := newTestPresenceKey(t, "somebody else's", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	refused := errors.New("the person closed the window")
	for name, spoil := range map[string]func(*testHarnessSaver){
		"no key in this browser": func(saver *testHarnessSaver) { saver.key = nil },
		"another key":            func(saver *testHarnessSaver) { saver.key = stranger },
		"refused": func(saver *testHarnessSaver) {
			saver.answer = func([]byte) (*bridge.WebAuthnEvidence, error) { return nil, refused }
		},
		"no answer": func(saver *testHarnessSaver) {
			saver.answer = func([]byte) (*bridge.WebAuthnEvidence, error) { return nil, nil }
		},
	} {
		t.Log(name)
		world, server, saver := newTestHarnessSaver(t, `{"version":1,"instructions":"old"}`)
		spoil(saver)
		err := world.core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, world.vault.repoId, "old", "new")
		if !errors.Is(err, ErrSidecarActPresence) || len(server.postedStatements) != 0 || world.harnessPreferences(t).Text != "old" {
			t.Fatalf("%v, %d pushes", err, len(server.postedStatements))
		}
	}
}

// Whatever ends the owner of the save while the window is open ends the window too, and an answer that still comes writes
// nothing under that owner. Where a config stands again on this device, the save starts over under it (DESIGN-COMPUTE
// 16.4), with the one answer that the person gave (owner decision 1179).
func TestHarnessSaveWritesNothingOnceItsOwnerChanged(t *testing.T) {
	for name, change := range map[string]struct {
		change func(t *testing.T, world *testSafetyApprovalWorld)
		// the window hears of it at once
		ends bool
		// no config stands again, and the save waits for one to its bound
		waits bool
		// another config stands already, and the save is written under it
		lands bool
	}{
		"the device locks": {ends: true, change: func(t *testing.T, world *testSafetyApprovalWorld) { world.core.instance.Lock() }},
		"the follower stops": {ends: true, waits: true, change: func(t *testing.T, world *testSafetyApprovalWorld) {
			world.core.MemberReplica().follower.state.Set(SidecarConfigFollowerCatchingUp)
		}},
		"the same identity read again": {lands: true, change: func(t *testing.T, world *testSafetyApprovalWorld) {
			world.core.stateLock.Lock()
			defer world.core.stateLock.Unlock()
			world.core.identity = world.core.identity.clone()
		}},
		"another network's identity": {change: func(t *testing.T, world *testSafetyApprovalWorld) {
			world.core.stateLock.Lock()
			defer world.core.stateLock.Unlock()
			world.core.identity = world.core.identity.clone()
			world.core.identity.NetworkId = testConfigId("another network while the window is open")
		}},
		"another member was let in": {lands: true, change: func(t *testing.T, world *testSafetyApprovalWorld) {
			world.config.admitMember(world.config.owner, testConfigId("new member while the window is open"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
		}},
		"the authority was replaced": {waits: true, change: func(t *testing.T, world *testSafetyApprovalWorld) { world.core.InstallAuthority(nil) }},
	} {
		t.Log(name)
		world, server, saver := newTestHarnessSaver(t, `{"version":1,"instructions":"old"}`)
		settings := *world.core.settings.ModelsKey
		settings.ConfigWriteMovedTimeout, settings.ConfigWriteMovedInterval = 20*time.Millisecond, time.Millisecond
		world.core.settings.ModelsKey = &settings
		head, _ := world.vault.head()
		saver.open = func(ctx context.Context) {
			if len(server.postedStatements) != 0 {
				t.Error("something was written before the person answered")
			}
			if len(saver.asked) == 1 {
				change.change(t, world)
			}
			if change.ends {
				<-ctx.Done()
			}
		}
		err := world.core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, world.vault.repoId, "old", "new")
		if change.lands != (err == nil) || change.waits != errors.Is(err, ErrHarnessConfigMoving) || len(saver.asked) != 1 {
			t.Fatalf("asked %v: %v", saver.asked, err)
		}
		now, _ := world.vault.head()
		if change.lands {
			if now != head+1 || len(server.postedStatements) != 1 || world.harnessPreferences(t).Text != "new" {
				t.Fatalf("started over: version %d after %d, %d pushes", now, head, len(server.postedStatements))
			}
			continue
		}
		if now != head || len(server.postedStatements) != 0 {
			t.Fatalf("version %d after %d, %d pushes", now, head, len(server.postedStatements))
		}
	}
}

// The answer stands for the attempt that starts over only while its key counts. One that is revoked as the config moves
// on is asked for again, and confirms nothing any more.
func TestHarnessSaveAnswerEndsWithItsKey(t *testing.T) {
	world, server, saver := newTestHarnessSaver(t, `{"version":1,"instructions":"old"}`)
	net, client := world.config, world.core.MemberReplica().evs
	sign, revoked := client.args.Sign, false
	client.args.Sign = func(purpose string, kind bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
		signed, err := sign(purpose, kind, body, agentId)
		if !revoked && err == nil {
			revoked = true
			revoke := net.sign(net.owner, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{Header: net.header(), KeyId: saver.key.keyId})
			if verdict := net.pushSigned(testConfigAct(t, saver.key, net.owner, revoke)[0].signed); !verdict.Accepted() {
				t.Errorf("the key's revocation: %v", verdict.Refusal)
			}
		}
		return signed, err
	}
	err := world.core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, world.vault.repoId, "old", "new")
	if !errors.Is(err, ErrSidecarActPresence) || !revoked || len(saver.asked) != 2 || len(server.postedStatements) != 0 || world.harnessPreferences(t).Text != "old" {
		t.Fatalf("asked %v, %d pushes: %v", saver.asked, len(server.postedStatements), err)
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
	err := world.core.SetHarnessInstructions(ctx, testMemberConfigConfirmed, world.vault.repoId, "old", "new")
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
	// and once more as the save arrives, so its first push is refused
	var once sync.Once
	server.onPush = func(*EvsStatement) {
		once.Do(func() { write(`{"version":1,"instructions":"old","other":true,"later":true}`) })
	}
	if err := world.core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, world.vault.repoId, "old", "new"); err != nil {
		t.Fatal(err)
	}
	stored, err := world.core.MemberHarnessConfig()
	if err != nil {
		t.Fatal(err)
	}
	read, err := stored.Read(t.Context())
	if err != nil || !strings.Contains(string(read.Bytes()), `"other":true,"later":true`) || world.harnessPreferences(t).Text != "new" || len(saver.asked) != 1 || len(server.postedStatements) != 2 {
		t.Fatalf("asked %v, %d pushes: %v", saver.asked, len(server.postedStatements), err)
	}

	world, server, saver = newTestHarnessSaver(t, old)
	saver.open = func(context.Context) { write(`{"version":1,"instructions":"another device's"}`) }
	err = world.core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, world.vault.repoId, "old", "new")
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
		t.Log(name)
		func() {
			world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
			world.core.SetHarnessSavePresence(nil)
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
			edit := func(change func(*HarnessMemoryEdit)) (*HarnessMemory, error) {
				edit := &HarnessMemoryEdit{Vault: storage.place.vaultId, Version: read().Version}
				change(edit)
				var err error
				if storage.saving, err = storage.savingOf(edit); err != nil {
					t.Fatal(err)
				}
				return storage.edit(t.Context(), edit, DefaultHarnessSettings())
			}
			if current.disabled {
				if _, err := edit(func(edit *HarnessMemoryEdit) { off := true; edit.Disable = &off }); err != nil {
					t.Fatal(err)
				}
			}
			saver.on(world.core)
			if _, err := edit(current.edit); err != nil || !reflect.DeepEqual(saver.asked, current.asked) {
				t.Fatalf("asked %v: %v", saver.asked, err)
			}
			if len(current.asked) == 0 {
				return
			}
			// refused, it leaves the memory as it was
			before := read()
			saver.key = nil
			other := "Use neither."
			if _, err := edit(func(edit *HarnessMemoryEdit) { edit.Entry, edit.Text = note.Id, &other }); !errors.Is(err, ErrSidecarActPresence) || !reflect.DeepEqual(read(), before) {
				t.Fatalf("a refused edit: %v", err)
			}
		}()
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

// A browser refuses what nobody declared, what no line says (owner decision 1463) and what nobody can be asked for. An app
// saves all of it.
func TestHarnessSaveUndeclaredIsRefusedInABrowser(t *testing.T) {
	change := func(*MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		return []*MemberHarnessConfigEdit{{Path: []string{"later"}, Value: []byte(`"a screen added later"`)}}, nil
	}
	declared := testMemberConfigConfirmed.of(&harnessSaving{save: "later", content: []byte("later"), facts: testHarnessSaveFacts("later")})
	unsaid := testMemberConfigConfirmed.of(&harnessSaving{save: "later", content: []byte("later")})
	for name, current := range map[string]struct {
		app    bool
		args   *MemberHarnessConfigUpdateArgs
		silent bool
		want   error
	}{
		"an app's":                      {app: true, args: testMemberConfigConfirmed},
		"an app's, declared":            {app: true, args: declared},
		"an app's that no line says":    {app: true, args: unsaid},
		"a browser's":                   {args: testMemberConfigConfirmed, want: ErrHarnessConfigRefused},
		"a browser's, declared":         {args: declared},
		"a browser's that no line says": {args: unsaid, want: ErrHarnessConfigRefused},
		"a browser's with nobody there": {args: declared, silent: true, want: ErrSidecarActPresence},
	} {
		t.Log(name)
		world, server, saver := newTestHarnessSaver(t, `{"version":1}`)
		if current.app {
			world.core.SetHarnessSavePresence(nil)
		}
		if current.silent {
			saver.key = nil
		}
		store, err := world.core.MemberHarnessConfig()
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.Update(t.Context(), current.args, change)
		pushes, asked := 1, 0
		if current.want != nil {
			pushes = 0
		} else if !current.app {
			asked = 1
		}
		if !errors.Is(err, current.want) || len(server.postedStatements) != pushes || len(saver.asked) != asked {
			t.Fatalf("%v, %d pushes, asked %v", err, len(server.postedStatements), saver.asked)
		}
	}
	// a store of its own has nobody to ask, and is a browser's only where the platform is one
	if gate, err := (*Sidecar)(nil).openHarnessSave(nil); (err != nil) != harnessSavesInBrowser || err == nil && gate.waits(nil) {
		t.Fatalf("a store without its device: %v", err)
	}
}

// A mentor, a reviewer, the models, what a provider sees and the approvals setting, each through its own setter.
func TestHarnessSaveOfChoicesTakesPresence(t *testing.T) {
	const config = `{"version":1,"agent_mentors":{"writer":{"model":"local:test"}},"compute":{"disclosures":{"inference:example":1}},` +
		`"models":{"default":"glm-5.2"},"tuned":{"local-test":{}},"support_auto":{"grants":[{"granted":10,"expires":20}]}}`
	mentor := func(agent, model string) func(*Sidecar) error {
		return func(core *Sidecar) error {
			return core.saveHarnessMentor(t.Context(), &Harness{}, &HarnessMentorParams{Agent: agent, Model: model})
		}
	}
	reviewer := func(model string) func(*Sidecar) error {
		return func(core *Sidecar) error {
			params := &HarnessReviewerParams{Agent: "writer", Model: model}
			preview, err := core.HarnessReviewerPreview(t.Context(), params)
			if err != nil {
				return err
			}
			params.Quote = preview.Quote
			return core.SetHarnessReviewer(t.Context(), params, true)
		}
	}
	models := func(change *InferModelsChange) func(*Sidecar) error {
		return func(core *Sidecar) error {
			saving := &harnessSaving{save: HarnessSaveModels, content: []byte("change"), facts: inferModelsFacts(change)}
			_, err := core.SetModelsKey(t.Context(), testMemberConfigConfirmed.of(saving), change.Apply)
			return err
		}
	}
	accept := func(version uint32) func(*Sidecar) error {
		return func(core *Sidecar) error {
			acks := &ComputeDisclosureAcks{store: core.MemberHarnessConfig, changed: make(chan struct{})}
			return acks.record(t.Context(), &ComputeDisclosureAckArgs{Id: "inference:example", Version: version, Origin: SidecarActConfirmed},
				computeDisclosureAckChange("inference:example", version))
		}
	}
	approvals := func(core *Sidecar) error {
		return core.SetSafetyApprovalSettings(t.Context(), testMemberConfigConfirmed, `{"mode":"ask"}`)
	}
	answered := func(core *Sidecar) error {
		_, err := core.ConfirmMemberSettings(t.Context(), testMemberConfigConfirmed, []MemberSettingAnswer{{Name: "models.tee_only", Value: json.RawMessage(`true`)}})
		return err
	}
	tuned := func(row *HarnessTunedRow) func(*Sidecar) error {
		return func(core *Sidecar) error {
			store, err := core.MemberHarnessConfig()
			if err != nil {
				return err
			}
			return setHarnessTuned(t.Context(), store, "local-test", row, testMemberConfigConfirmed)
		}
	}
	agents := func(mayWrite, mayAttach bool) func(*Sidecar) error {
		return func(core *Sidecar) error {
			_, err := (&memberSupportPersonSource{sidecar: core}).SetSupportPerson(t.Context(), &SupportPersonChange{Agents: &mayWrite, AgentLogs: &mayAttach})
			return err
		}
	}
	reports := func(grants ...*SupportAutoGrant) func(*Sidecar) error {
		return func(core *Sidecar) error {
			source := &memberSupportAutoSource{sidecar: core}
			return source.ChangeSupportAutoGrants(t.Context(), func([]*SupportAutoGrant) []*SupportAutoGrant { return grants })
		}
	}
	held := &SupportAutoGrant{GrantedSeconds: 10, ExpiresSeconds: 20}
	same, other, longer := "glm-5.2", "deepseek-r2", HarnessCacheLongerOff
	for name, current := range map[string]struct {
		save    func(*Sidecar) error
		asked   []HarnessSave
		accepts string
		still   bool
	}{
		"no mentor for an agent": {save: mentor("writer", "none")},
		"no mentor by default":   {save: mentor("", "none"), still: true},
		"a reviewer":             {save: reviewer("auto"), asked: []HarnessSave{HarnessSaveReviewer}},
		"no reviewer":            {save: reviewer("none"), asked: []HarnessSave{HarnessSaveReviewer}},
		"another model":          {save: models(&InferModelsChange{Default: &other}), asked: []HarnessSave{HarnessSaveModels}},
		"the same model":         {save: models(&InferModelsChange{Default: &same}), still: true},
		"no longer cache": {save: func(core *Sidecar) error {
			return core.SetHarnessCacheLonger(t.Context(), longer, testMemberConfigConfirmed)
		}, asked: []HarnessSave{HarnessSaveModels}},
		"a provider's new text":        {save: accept(2), asked: []HarnessSave{HarnessSaveDisclosure}, accepts: "example"},
		"a provider's accepted text":   {save: accept(1), still: true},
		"every approval asked for":     {save: approvals},
		"a setting that was left open": {save: answered, asked: []HarnessSave{HarnessSaveSettings}},
		"a tuning's settings": {save: tuned(testTunedRow(&InferCatalogEntry{Provider: "local", Model: "test"}, HarnessTunedSettings{Guards: HarnessSwitchOn})),
			asked: []HarnessSave{HarnessSaveModels}},
		"the release's settings again":     {save: tuned(nil)},
		"agents that may write to support": {save: agents(true, false), asked: []HarnessSave{HarnessSaveSupport}},
		"agents that may write nothing":    {save: agents(false, false)},
		"failure reports by themselves":    {save: reports(held, &SupportAutoGrant{GrantedSeconds: 30, ExpiresSeconds: 40}), asked: []HarnessSave{HarnessSaveSupport}},
		"no failure reports":               {save: reports()},
	} {
		t.Log(name)
		func() {
			world, server, saver := newTestHarnessSaver(t, config)
			if err := current.save(world.core); err != nil {
				t.Fatal(err)
			}
			pushes := 1
			if current.still {
				pushes = 0
			}
			if !reflect.DeepEqual(saver.asked, current.asked) || len(server.postedStatements) != pushes || current.asked != nil && saver.accepts[0] != current.accepts {
				t.Fatalf("asked %v accepting %v, %d pushes", saver.asked, saver.accepts, len(server.postedStatements))
			}
			if current.asked == nil {
				return
			}
			// refused, nothing is written
			world, server, saver = newTestHarnessSaver(t, config)
			saver.answer = func([]byte) (*bridge.WebAuthnEvidence, error) { return nil, errors.New("the person closed the window") }
			if err := current.save(world.core); !errors.Is(err, ErrSidecarActPresence) || len(server.postedStatements) != 0 || len(saver.asked) != 1 {
				t.Fatalf("refused: %v, asked %v, %d pushes", err, saver.asked, len(server.postedStatements))
			}
		}()
	}
}

// Everything in this package that writes the member's config or a version of a program, with what it declares. A new
// writer is refused in a browser until it names its save, and is to be entered here with it.
func TestHarnessSaveNamesEveryWriter(t *testing.T) {
	writer := regexp.MustCompile(`(?:\.(?:Update|updateAt|updateFileAt|writeHarnessMemberFile)\([^\n]*func\((?:read|config) \*MemberHarnessConfigRead\)|\.(?:Update|updateAt|updateFileAt|writeHarnessMemberFile)\([^\n]*, change[,)]|ProgramPutArgs\{|Kind: RecordKindProgram,)`)
	declared := regexp.MustCompile(`, (?:storage\.|args\.)?saving, |\.of\(saving\), |save: +([A-Za-z]+)`)
	callEnd, literalEnd := regexp.MustCompile(`func\(|\n`), regexp.MustCompile(`\}[)\n]`)
	want := map[string][]string{
		// each hands on what its callers declare
		"harness_instructions_member.go": {"saving", "saving", "saving"},
		"models_member_config.go":        {"saving", "saving"},
		"models_key.go":                  {""},
		"disclosure_ack.go":              {"saving"},
		"harness_mentor_config.go":       {"saving", "HarnessSaveMentor"},
		"harness_reviewer_config.go":     {"HarnessSaveReviewer", "saving"},
		"harness_tuned_settings.go":      {"saving"},
		"program_refine_owner.go":        {"saving"},
		"infer_cache_longer.go":          {"saving"},
		"safety_modes.go":                {"saving"},
		"support_sources_auto.go":        {"saving"},
		"support_sources_person.go":      {"saving"},
		// the answers to the settings that a removed device left open
		"models_member_unconfirmed.go": {"HarnessSaveSettings"},
		// no browser has these
		"directory_runs_config.go":      {""},
		"disclosure_personal_review.go": {""},
		"enclave_indexer_grant.go":      {"", ""},
		"harness_hosts_member.go":       {""},
		// the versions of programs
		"program_editor_review.go":         {"HarnessSaveProgram"},
		"program_import.go":                {"HarnessSaveProgram"},
		"program_import_publication.go":    {"HarnessSaveProgram"},
		"program_import_record.go":         {"HarnessSaveProgram"},
		"program_import_versions.go":       {"HarnessSaveProgram"},
		"program_instructions.go":          {"HarnessSaveProgram"},
		"program_kept_work.go":             {"HarnessSaveProgram"},
		"program_list.go":                  {"HarnessSaveProgram", "HarnessSaveProgram"},
		"program_pick.go":                  {"HarnessSaveProgram"},
		"program_session.go":               {"harnessSaveRunPrompt"},
		"program_single_attempt.go":        {"HarnessSaveProgram"},
		"program_template_draft_change.go": {"HarnessSaveProgram"},
		"program_template_install.go":      {"HarnessSaveProgram"},
		"program_trust.go":                 {"HarnessSaveProgram"},
		// the two records of one, after what was declared was asked
		"program_store.go":                  {""},
		"program_template_health_append.go": {""},
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		saves := []string(nil)
		for _, at := range writer.FindAllIndex(source, -1) {
			// what it declares stands in the call, up to its function or its closing brace
			call, ends := source[at[0]:min(at[0]+320, len(source))], literalEnd
			if call[0] == '.' {
				ends = callEnd
			}
			if end := ends.FindIndex(call); end != nil {
				call = call[:end[0]]
			}
			save := ""
			if found := declared.FindSubmatch(call); found != nil {
				save = "saving"
				if len(found[1]) != 0 {
					save = string(found[1])
				}
			}
			saves = append(saves, save)
		}
		if !slices.Equal(saves, want[file]) {
			t.Errorf("%s writes with %q, not %q", file, saves, want[file])
		}
		delete(want, file)
	}
	if len(want) != 0 {
		t.Errorf("no longer there: %v", want)
	}
}

// A browser asks for the person's passkey as each run of a program is refined, naming the program, the model and what its
// provider could see, and again as that ends: plain runs no longer ask before each act outside. An app and ur ask first themselves.
func TestProgramRefineTakesPresenceInABrowser(t *testing.T) {
	const disclosure = "Example Cloud can read what this model is sent."
	entry := NewId()
	choice := &programRefinement{Model: "example/coder", Label: ComputeLabelNone}
	view := &ProgramRefineView{Program: NewId(), Model: choice.Model, Label: choice.Label, Disclosure: disclosure}
	view.describeRefinement()
	off := &ProgramRefineView{Program: view.Program}
	write := func(world *testSafetyApprovalWorld, view *ProgramRefineView, choice *programRefinement) error {
		t.Helper()
		owner, err := world.core.harnessInstructionsOwner()
		if err != nil {
			t.Fatal(err)
		}
		config, err := world.core.MemberHarnessConfig()
		if err != nil {
			t.Fatal(err)
		}
		place, _, err := config.place()
		if err != nil {
			t.Fatal(err)
		}
		read, err := config.readAt(t.Context(), place)
		if err != nil {
			t.Fatal(err)
		}
		review, err := view.review(read, entry, choice)
		if err != nil {
			t.Fatal(err)
		}
		return world.core.writeProgramRefinement(t.Context(), owner, config, place, view, "Weekly report", entry, choice, review)
	}
	held := func(world *testSafetyApprovalWorld) *programRefinement {
		t.Helper()
		setting, err := world.core.programRefineSetting(t.Context(), view.Program)
		if err != nil {
			t.Fatal(err)
		}
		return setting
	}

	world, server, saver := newTestHarnessSaver(t, `{"version":1,"instructions":"kept"}`)
	saver.answer = func([]byte) (*bridge.WebAuthnEvidence, error) { return nil, errors.New("the person closed the window") }
	if err := write(world, view, choice); !errors.Is(err, ErrSidecarActPresence) || len(server.postedStatements) != 0 || held(world) != nil {
		t.Fatalf("refined without the person: %v, %d pushes", err, len(server.postedStatements))
	}
	saver.answer, saver.asked, saver.facts = nil, nil, nil
	if err := write(world, view, choice); err != nil {
		t.Fatal(err)
	}
	if setting := held(world); setting == nil || *setting != *choice || world.harnessPreferences(t).Text != "kept" {
		t.Fatalf("saved %+v", setting)
	}
	if err := write(world, off, nil); err != nil {
		t.Fatal(err)
	}
	if setting := held(world); setting != nil || len(server.postedStatements) != 2 {
		t.Fatalf("still refined by %+v, %d pushes", setting, len(server.postedStatements))
	}
	if !slices.Equal(saver.asked, []HarnessSave{HarnessSaveProgramRefine, HarnessSaveProgramRefine}) {
		t.Fatalf("asked %v", saver.asked)
	}
	for i, want := range [][]string{
		{"act: refine_on", "program: Weekly report", "model: example/coder", "disclosure: " + disclosure},
		{"act: refine_off", "program: Weekly report"},
	} {
		if texts := testFactTexts(saver.facts[i]); !slices.Equal(texts, want) {
			t.Errorf("the person was asked %q, not %q", texts, want)
		}
	}

	world, server, saver = newTestHarnessSaver(t, `{"version":1}`)
	world.core.SetHarnessSavePresence(nil)
	if err := write(world, view, choice); err != nil || len(saver.asked) != 0 || len(server.postedStatements) != 1 {
		t.Fatalf("an app's own confirmation stands before this: %v, asked %v", err, saver.asked)
	}
}
