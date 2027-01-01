//go:build !js && !ios_extension && !sidecar_http

// What a removal still has to save (identity_revoke_answer.go): kept before anything is signed, so that a crash after
// the signing still writes it, as the person was shown it; dropped with a removal that was refused; and good for that
// removal alone.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The removal of the member's laptop by its phone, whose plan showed the laptop's settings.
type testRevokeAnswerWorld struct {
	*revokeTestWorld
	member *testMemberConfigWorld
	place  *memberHarnessConfigPlace
	planId Id
}

func newTestRevokeAnswerWorld(t *testing.T, before string, shown string) *testRevokeAnswerWorld {
	t.Helper()
	world := &testRevokeAnswerWorld{revokeTestWorld: newRevokeTestWorld(t), member: newTestMemberConfigWorld(t)}
	world.openStores()
	world.member.vault.put(world.member.phone, []byte(before))
	world.member.vault.put(world.member.laptop, []byte(shown))
	var err error
	if world.place, _, err = world.member.store.place(); err != nil {
		t.Fatal(err)
	}
	carry, err := world.member.store.readCarry(t.Context(), world.place, MemberHarnessConfigPath, world.member.laptop)
	if err != nil || carry == nil {
		t.Fatalf("nothing to ask the person: %v", err)
	}
	world.admit(world.member.laptop, world.memberId, 7)
	world.planId = world.preview(t)
	world.sidecar.showRevokeFiles(world.sidecar.revokePreview(world.planId), &deviceRevokeFiles{config: carry})
	return world
}

func (self *testRevokeAnswerWorld) preview(t *testing.T) Id {
	t.Helper()
	plan, err := self.sidecar.PreviewDeviceRevoke(t.Context(), self.member.laptop, DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return plan.PlanId
}

// The answers as a process that started anew finds them, writing through the phone's store.
func (self *testRevokeAnswerWorld) restarted() *deviceRevokeAnswers {
	answers := self.sidecar.revokeAnswers()
	answers.write = func(ctx context.Context, files *deviceRevokeFiles) *DeviceRevokeKept {
		kept := &DeviceRevokeKept{Memory: files.memory == nil}
		_, err := self.member.store.updateFileAt(ctx, self.place, MemberHarnessConfigPath, nil, files.config.change(&kept.SetAgain), nil)
		kept.Config = err == nil
		return kept
	}
	return answers
}

// The log's next entry is the statement that the phone's answer belongs to, or another where statementId is one: it
// removes the laptop, and the phone's state holds it.
func (self *testRevokeAnswerWorld) land(t *testing.T, statementId []byte) {
	t.Helper()
	if statementId == nil {
		answer, err := self.sidecar.revokeAnswers().read(self.member.laptop)
		if err != nil || answer == nil || len(answer.StatementId) == 0 {
			t.Fatalf("the answer: %+v, %v", answer, err)
		}
		statementId = answer.StatementId
	}
	entry := self.apply(nil)
	self.authority.edit(func() { self.authority.statements[entry.Pin.GetVersion()] = statementId })
	self.editRow(self.member.laptop, func(row *bridge.SidecarRow) { row.RevokedAt = entry.Pin.GetVersion() })
	self.member.authority.consented[self.member.laptop] = false
}

func (self *testRevokeAnswerWorld) saving(t *testing.T) []Id {
	t.Helper()
	deviceIds, err := self.sidecar.DeviceRevokesSaving()
	if err != nil {
		t.Fatal(err)
	}
	return deviceIds
}

// The phone stops between signing and writing, and the laptop wrote once more between the page and the signing. What was
// shown is written after the start, once.
func TestRevokeKeepsWhatWasShownOverACrash(t *testing.T) {
	world := newTestRevokeAnswerWorld(t, `{"version":1,"approvals":{"mode":"ask"}}`, `{"version":1,"approvals":{"mode":"ask"},"models":{"tee_only":true}}`)
	world.member.vault.put(world.member.laptop, []byte(`{"version":1,"approvals":{"mode":"auto"},"models":{"mcp_mail":false}}`))
	revocation, err := world.sidecar.RevokeDeviceKeeping(t.Context(), world.planId, nil, SidecarActConfirmed, nil)
	if err != nil || revocation.Entry == nil {
		t.Fatalf("the removal: %+v, %v", revocation, err)
	}
	if kept := revocation.Kept; kept == nil || !kept.Saving || kept.Config {
		t.Fatalf("before the state holds the removal: %+v", kept)
	}
	if saving := world.saving(t); !slices.Equal(saving, []Id{world.member.laptop}) {
		t.Fatalf("still being saved: %v", saving)
	}

	answers := world.restarted()
	if kept, isOpen, err := answers.settle(t.Context(), world.member.laptop); err != nil || !isOpen || !kept.Saving {
		t.Fatalf("the removal isn't in the state yet: %+v, %t, %v", kept, isOpen, err)
	}
	world.land(t, nil)
	kept, isOpen, err := answers.settle(t.Context(), world.member.laptop)
	if err != nil || isOpen || !kept.Config || kept.Saving {
		t.Fatalf("after the start: %+v, %t, %v", kept, isOpen, err)
	}
	read, err := world.member.store.readFileAt(t.Context(), world.place, MemberHarnessConfigPath)
	if err != nil || read.WriterSidecarId != world.member.phone {
		t.Fatalf("written by %s, %v", read.WriterSidecarId, err)
	}
	if value, _ := read.Key("models", "tee_only"); string(value) != "true" {
		t.Errorf("tee_only is %s", value)
	}
	if value, _ := read.file().Key("models", "mcp_mail"); value != nil {
		t.Errorf("mcp_mail, which the person was not shown, is %s", value)
	}
	if saving := world.saving(t); len(saving) != 0 {
		t.Errorf("still being saved: %v", saving)
	}
	if kept, isOpen, err := answers.settle(t.Context(), world.member.laptop); kept != nil || isOpen || err != nil {
		t.Errorf("a second time: %+v, %t, %v", kept, isOpen, err)
	}
}

// The phone was away while the network's log folded, twice, so the entry of the removal is kept no more. The person's
// "Keep" is still carried out: the log knows the statement's position.
func TestRevokeKeepsWhatWasShownOverAFoldedLog(t *testing.T) {
	world := newTestRevokeAnswerWorld(t, `{"version":1}`, `{"version":1,"models":{"tee_only":true}}`)
	shown := world.sidecar.shownRevokeFiles(world.sidecar.revokePreview(world.planId))
	net := newTestConfigNet(t)
	laptop := testConfigDevice{sidecarId: world.member.laptop, memberId: net.ownerMemberId, key: testConfigDeviceKey("owner laptop")}
	net.admitDevice(net.owner, laptop, 0)
	after := net.n
	removal := net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(laptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	world.member.authority.consented[world.member.laptop] = false
	answers := world.restarted()
	if err := answers.keep(&deviceRevokeAnswer{SidecarId: world.member.laptop, After: after, UntilMillis: world.clock.Now().Add(time.Hour).UnixMilli(),
		StatementId: removal.StatementId[:], Config: newDeviceRevokeAnswerFile(shown.config)}); err != nil {
		t.Fatal(err)
	}
	net.fold(net.owner, net.n, 2)
	net.fold(net.owner, net.n, 3)
	if net.log.keptEntry(removal.Pin.GetVersion()) != nil {
		t.Fatal("the entry of the removal is still kept")
	}
	client := &ConfigClient{}
	client.configLog.Store(net.log)
	answers.authority = func() SidecarAuthority { return &ConfigAuthority{client: client} }
	if kept, isOpen, err := answers.settle(t.Context(), world.member.laptop); err != nil || isOpen || kept == nil || !kept.Config || kept.Saving {
		t.Fatalf("after the log folded: %+v, %t, %v", kept, isOpen, err)
	}
	read, err := world.member.store.readFileAt(t.Context(), world.place, MemberHarnessConfigPath)
	if err != nil || read.WriterSidecarId != world.member.phone {
		t.Fatalf("written by %s, %v", read.WriterSidecarId, err)
	}
	if value, _ := read.Key("models", "tee_only"); string(value) != "true" {
		t.Errorf("tee_only is %s", value)
	}
	if saving := world.saving(t); len(saving) != 0 {
		t.Errorf("still being saved: %v", saving)
	}
}

// A write that fails is tried again, and says so until then.
func TestRevokeKeepsTheAnswerUntilItIsWritten(t *testing.T) {
	world := newTestRevokeAnswerWorld(t, `{"version":1}`, `{"version":1,"models":{"tee_only":true}}`)
	if _, err := world.sidecar.RevokeDeviceKeeping(t.Context(), world.planId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	world.land(t, nil)
	answers := world.restarted()
	write := answers.write
	answers.write = func(ctx context.Context, files *deviceRevokeFiles) *DeviceRevokeKept {
		return &DeviceRevokeKept{Memory: true}
	}
	if kept, isOpen, err := answers.settle(t.Context(), world.member.laptop); err != nil || !isOpen || !kept.Saving {
		t.Fatalf("a write that failed: %+v, %t, %v", kept, isOpen, err)
	}
	answers.write = write
	if kept, isOpen, err := answers.settle(t.Context(), world.member.laptop); err != nil || isOpen || !kept.Config {
		t.Fatalf("the next one: %+v, %t, %v", kept, isOpen, err)
	}
}

// This device's word on what the laptop wrote is still being saved until the record holds it, and the settings are
// written once meanwhile.
func TestRevokeSaysUntilTheWordIsGiven(t *testing.T) {
	world := newTestRevokeAnswerWorld(t, `{"version":1}`, `{"version":1,"models":{"tee_only":true}}`)
	answers := world.restarted()
	writes, isGiven := 0, false
	write := answers.write
	answers.write = func(ctx context.Context, files *deviceRevokeFiles) *DeviceRevokeKept {
		writes += 1
		return write(ctx, files)
	}
	answers.wordGiven = func(deviceId Id) bool { return isGiven && deviceId == world.member.laptop }
	shown := world.sidecar.shownRevokeFiles(world.sidecar.revokePreview(world.planId))
	if err := answers.keep(&deviceRevokeAnswer{SidecarId: world.member.laptop, After: world.n, UntilMillis: world.clock.Now().Add(time.Hour).UnixMilli(),
		StatementId: []byte("the statement"),
		Word:        true, Config: newDeviceRevokeAnswerFile(shown.config)}); err != nil {
		t.Fatal(err)
	}
	world.land(t, nil)
	if kept, isOpen, err := answers.settle(t.Context(), world.member.laptop); err != nil || !isOpen || kept.Saving || !kept.Config {
		t.Fatalf("before the word: %+v, %t, %v", kept, isOpen, err)
	}
	if kept, isOpen, err := answers.settle(t.Context(), world.member.laptop); err != nil || !isOpen || kept != nil {
		t.Fatalf("still before the word: %+v, %t, %v", kept, isOpen, err)
	}
	isGiven = true
	if _, isOpen, err := answers.settle(t.Context(), world.member.laptop); err != nil || isOpen || writes != 1 || len(world.saving(t)) != 0 {
		t.Fatalf("after the word: open %t, written %d times, %v", isOpen, writes, err)
	}
}

// A removal the log refuses leaves no answer behind, and a removal without one drops the answer of the one before.
func TestRevokeDropsTheAnswerWithItsRemoval(t *testing.T) {
	world := newTestRevokeAnswerWorld(t, `{"version":1}`, `{"version":1,"models":{"tee_only":true}}`)
	world.deltaApi.answers = []string{"refused"}
	revocation, err := world.sidecar.RevokeDeviceKeeping(t.Context(), world.planId, nil, SidecarActConfirmed, nil)
	if refused := (*DeviceRevokeError)(nil); !errors.As(err, &refused) || refused.Code != DeviceRevokeCodeRefused || revocation == nil || revocation.Kept.Saving {
		t.Fatalf("a refused removal: %+v, %v", revocation, err)
	}
	if saving := world.saving(t); len(saving) != 0 {
		t.Errorf("after a refused removal: %v", saving)
	}

	world = newTestRevokeAnswerWorld(t, `{"version":1}`, `{"version":1,"models":{"tee_only":true}}`)
	world.deltaApi.answers = []string{"lost"}
	if _, err := world.sidecar.RevokeDeviceKeeping(t.Context(), world.planId, nil, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("a removal whose answer was lost: %v", err)
	}
	if saving := world.saving(t); len(saving) != 1 {
		t.Fatalf("beside a removal that may still land: %v", saving)
	}
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), world.preview(t), nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if saving := world.saving(t); len(saving) != 0 {
		t.Errorf("after a removal that keeps nothing: %v", saving)
	}
}

// The authority with one proposal pending, or none.
type testRevokePendingAuthority struct {
	*revokeTestAuthority
	pending []byte
}

func (self *testRevokePendingAuthority) PendingProposal(proposalId []byte) *bridge.ProposalRow {
	if self.pending == nil || !bytes.Equal(self.pending, proposalId) {
		return nil
	}
	return &bridge.ProposalRow{ProposalId: bytes.Clone(proposalId)}
}

func (self *testRevokePendingAuthority) Settings() *bridge.ProjectionSettings {
	return &bridge.ProjectionSettings{}
}

// The answer is good for the removal it was given with, by its statement: not for another one of the same device, however
// alike the two are.
func TestRevokeAnswerIsGoodForItsRemovalAlone(t *testing.T) {
	own, another := []byte("the statement the person confirmed"), []byte("the same device removed by another one")
	for _, c := range []struct {
		label    string
		wait     time.Duration
		proposed []byte
		removed  bool
		// what the entry that removed the device carries
		carries []byte
		after   uint64
		want    deviceRevokeStanding
	}{
		{label: "not removed yet", want: deviceRevokeWaits},
		{label: "never removed", wait: time.Hour, want: deviceRevokeOver},
		{label: "its proposal pends", wait: time.Hour, proposed: own, want: deviceRevokeWaits},
		{label: "another proposal pends", wait: time.Hour, proposed: another, want: deviceRevokeOver},
		{label: "by its statement", removed: true, carries: own, want: deviceRevokeLanded},
		{label: "by its statement, seen long after", wait: time.Hour, removed: true, carries: own, want: deviceRevokeLanded},
		{label: "by another one", removed: true, carries: another, want: deviceRevokeOther},
		{label: "by another one while its proposal pends", proposed: own, removed: true, carries: another, want: deviceRevokeOther},
		{label: "by one this device can't name", removed: true, want: deviceRevokeOther},
		{label: "before it was signed", removed: true, carries: own, after: 1, want: deviceRevokeOther},
	} {
		world := newRevokeTestWorld(t)
		answer := &deviceRevokeAnswer{SidecarId: world.otherId, After: world.n + c.after, UntilMillis: world.clock.Now().Add(10 * time.Minute).UnixMilli(), StatementId: own}
		world.clock.advance(c.wait)
		entry := world.apply(nil)
		world.authority.edit(func() { world.authority.statements[entry.Pin.GetVersion()] = c.carries })
		if c.removed {
			world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = entry.Pin.GetVersion() })
		}
		if standing := answer.standing(&testRevokePendingAuthority{revokeTestAuthority: world.authority, pending: c.proposed}, world.sidecar.landedRevoke); standing != c.want {
			t.Errorf("%s: %d", c.label, standing)
		}
	}
}

// The phone's proposal lapses while it is away and another device removes the laptop meanwhile: nothing is written, the
// phone says so for 30 days, over a restart too, and a later answer of the person's takes the note's place.
func TestRevokeAnswerIsNotWrittenForAnotherRemoval(t *testing.T) {
	world := newTestRevokeAnswerWorld(t, `{"version":1}`, `{"version":1,"models":{"tee_only":true}}`)
	if _, err := world.sidecar.RevokeDeviceKeeping(t.Context(), world.planId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	world.land(t, []byte("the removal another device signed"))
	answers := world.restarted()
	write := answers.write
	answers.write = func(ctx context.Context, files *deviceRevokeFiles) *DeviceRevokeKept {
		t.Error("an answer about another removal was written")
		return write(ctx, files)
	}
	kept, isOpen, err := answers.settle(t.Context(), world.member.laptop)
	if err != nil || isOpen || kept == nil || kept.Config || kept.Saving || !kept.Memory {
		t.Fatalf("another removal: %+v, %t, %v", kept, isOpen, err)
	}
	notKept := func() []Id {
		deviceIds, err := world.sidecar.DeviceRevokesNotKept()
		if err != nil {
			t.Fatal(err)
		}
		return deviceIds
	}
	if saving := world.saving(t); len(saving) != 0 || !slices.Equal(notKept(), []Id{world.member.laptop}) {
		t.Fatalf("saving %v, not kept %v", saving, notKept())
	}
	if note, err := answers.read(world.member.laptop); err != nil || note.Config != nil || note.Memory != nil {
		t.Errorf("the note keeps the text: %+v, %v", note, err)
	}
	world.clock.advance(deviceRevokeNotKeptAge - time.Minute)
	if world.sidecar.settleRevokeAnswers(t.Context()) || len(notKept()) != 1 {
		t.Errorf("before its 30 days: %v", notKept())
	}
	world.clock.advance(time.Minute)
	if world.sidecar.settleRevokeAnswers(t.Context()) || len(notKept()) != 0 {
		t.Errorf("after its 30 days: %v", notKept())
	}
}

// An answer that can't be read, or whose step fails, is looked at again: the page says that it is being saved until then.
func TestRevokeLooksAgainAtAnAnswerThatFailed(t *testing.T) {
	world := newTestRevokeAnswerWorld(t, `{"version":1}`, `{"version":1,"models":{"tee_only":true}}`)
	store, err := world.sidecar.revokeAnswers().store()
	if err != nil {
		t.Fatal(err)
	}
	writeStoreFile(t, store, world.member.laptop.String(), []byte("cut short"))
	if saving := world.saving(t); !slices.Equal(saving, []Id{world.member.laptop}) {
		t.Fatalf("still being saved: %v", saving)
	}
	if !world.sidecar.settleRevokeAnswers(t.Context()) {
		t.Error("nothing looks at it again")
	}
	if err := world.sidecar.revokeAnswers().drop(world.member.laptop); err != nil {
		t.Fatal(err)
	}
	if world.sidecar.settleRevokeAnswers(t.Context()) {
		t.Error("something is left to do")
	}
}

// The world's clock, which keeps the wait set last and runs it by hand.
type testRevokeWaits struct {
	*identityTestClock
	waitLock sync.Mutex
	function func()
	set      chan time.Duration
	// Where set, hold registration of the first retry until the test fires it.
	firstRetryFired <-chan struct{}
}

func (self *testRevokeWaits) AfterFunc(timeout time.Duration, function func()) func() bool {
	func() {
		self.waitLock.Lock()
		defer self.waitLock.Unlock()
		self.function = function
	}()
	self.set <- timeout
	if timeout == deviceRevokeAnswerRetry && self.firstRetryFired != nil {
		<-self.firstRetryFired
	}
	return func() bool { return true }
}

// Runs what waits.
func (self *testRevokeWaits) fire() {
	function := func() func() {
		self.waitLock.Lock()
		defer self.waitLock.Unlock()
		return self.function
	}()
	function()
}

// Moves the world to a clock whose waits a test runs, with its record built.
func (self *testRevokeAnswerWorld) waits(t *testing.T) (*testRevokeWaits, *SidecarRecord) {
	t.Helper()
	record, err := self.sidecar.Record()
	if err != nil {
		t.Fatal(err)
	}
	waits := &testRevokeWaits{identityTestClock: self.clock, set: make(chan time.Duration, 64)}
	self.sidecar.clock, self.sidecar.ctx = waits, t.Context()
	return waits, record
}

// With nothing to send, nothing but the answers themselves wakes the record's loop for their next look.
func TestRevokeWakesTheRecordForItsNextLook(t *testing.T) {
	world := newTestRevokeAnswerWorld(t, `{"version":1}`, `{"version":1,"models":{"tee_only":true}}`)
	waits, record := world.waits(t)
	if err := world.sidecar.revokeAnswers().keep(&deviceRevokeAnswer{SidecarId: world.member.laptop, After: world.n,
		UntilMillis: world.clock.Now().Add(time.Hour).UnixMilli(), StatementId: []byte("the statement"), Word: true}); err != nil {
		t.Fatal(err)
	}
	isWoken := func() bool {
		select {
		case <-record.writer.wake:
			return true
		default:
			return false
		}
	}
	isWoken()
	// The first retry expires before AfterFunc returns. Its callback must
	// wake the writer asynchronously. Leave the later registration free.
	fired := make(chan struct{})
	waits.firstRetryFired = fired
	release := sync.OnceFunc(func() { close(fired) })
	defer release()
	world.sidecar.noteRevokeAnswer(0)
	for _, want := range []time.Duration{0, deviceRevokeAnswerRetry, 2 * deviceRevokeAnswerRetry} {
		if wait := testAwait(t, waits.set, "scheduled retry"); wait != want {
			t.Fatalf("the next look comes after %s, not %s", wait, want)
		}
		if isWoken() {
			t.Errorf("woken before its %s", want)
		}
		world.clock.advance(want)
		waits.fire()
		if want == deviceRevokeAnswerRetry {
			release()
		}
		testAwait(t, record.writer.wake, "record wake after "+want.String())
		// the removal hasn't landed, so another look is due
		world.sidecar.stepRevokeAnswers(t.Context())
	}
	testAwait(t, waits.set, "next retry")
}

// The passes leave an answer alone while the removal it belongs to is being signed, which says itself what came of it.
func TestRevokeLeavesTheAnswerToTheRemovalThatIsSigned(t *testing.T) {
	world := newTestRevokeAnswerWorld(t, `{"version":1}`, `{"version":1,"models":{"tee_only":true}}`)
	if err := world.sidecar.revokeAnswers().keep(&deviceRevokeAnswer{SidecarId: world.member.laptop, After: world.n,
		UntilMillis: world.clock.Now().Add(-time.Minute).UnixMilli(), StatementId: []byte("a removal that never came"), Word: true}); err != nil {
		t.Fatal(err)
	}
	world.apply(nil)
	release := world.sidecar.holdRevokeAnswer(world.member.laptop)
	if !world.sidecar.settleRevokeAnswers(t.Context()) || len(world.saving(t)) != 1 {
		t.Fatalf("while it is signed: %v", world.saving(t))
	}
	release()
	if world.sidecar.settleRevokeAnswers(t.Context()) || len(world.saving(t)) != 0 {
		t.Errorf("after it: %v", world.saving(t))
	}
}

// Has the phone ask for the laptop's removal, which two have to sign, keeping what it showed.
func (self *testRevokeAnswerWorld) propose(t *testing.T) *DeviceRevocation {
	t.Helper()
	shown := self.sidecar.shownRevokeFiles(self.sidecar.revokePreview(self.planId))
	self.authority.edit(func() { self.authority.signatures[self.member.laptop] = 2 })
	self.planId = self.preview(t)
	self.sidecar.showRevokeFiles(self.sidecar.revokePreview(self.planId), shown)
	revocation, err := self.sidecar.RevokeDeviceKeeping(t.Context(), self.planId, nil, SidecarActConfirmed, nil)
	if err != nil || len(revocation.ProposalId) == 0 || !revocation.Kept.Saving {
		t.Fatalf("a removal that two sign: %+v, %v", revocation, err)
	}
	return revocation
}

// Another person's signature completes proposalId, and the laptop is gone.
func (self *testRevokeAnswerWorld) complete(t *testing.T, proposalId []byte) {
	t.Helper()
	cosign, err := proto.Marshal(&protocol.AuthorityCosign{ProposalId: proposalId})
	if err != nil {
		t.Fatal(err)
	}
	revoke, err := proto.Marshal(&bridge.SidecarRevoke{SidecarId: self.member.laptop.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST})
	if err != nil {
		t.Fatal(err)
	}
	entry := self.apply(func(entry *SidecarAuthorityEntry) {
		entry.Signed = &bridge.Signed{Type: uint32(bridge.SignedType_SIGNED_AUTHORITY_COSIGN), Body: cosign}
		entry.Effects = []*SidecarAuthorityEffect{{Type: bridge.SignedType_SIGNED_SIDECAR_REVOKE, Body: revoke}}
	})
	self.editRow(self.member.laptop, func(row *bridge.SidecarRow) { row.RevokedAt = entry.Pin.GetVersion() })
	self.member.authority.consented[self.member.laptop] = false
}

// Another person's signature completes the removal long after the phone last looked: it looks again at once.
func TestRevokeLooksAtOnceWhenAnotherSignatureCompletesIt(t *testing.T) {
	world := newTestRevokeAnswerWorld(t, `{"version":1}`, `{"version":1,"models":{"tee_only":true}}`)
	effects := newRevokeTestEffects()
	t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
	revocation := world.propose(t)
	waits, _ := world.waits(t)
	world.sidecar.noteRevokeAnswer(deviceRevokeAnswerRetryMax)
	if wait := <-waits.set; wait != deviceRevokeAnswerRetryMax {
		t.Fatalf("the next look comes after %s", wait)
	}
	world.complete(t, revocation.ProposalId)
	<-effects.done
	select {
	case wait := <-waits.set:
		if wait != 0 {
			t.Errorf("the next look comes after %s", wait)
		}
	default:
		t.Error("the next look was not brought forward")
	}
}

// The log folded the entry away before the phone looked, and what is left of it doesn't name the proposal that another
// person's signature completed. The phone saw it land, so what the person kept is written. Where it was another removal's
// proposal, it isn't.
func TestRevokeKnowsTheRemovalItSawLand(t *testing.T) {
	for _, isOwn := range []bool{true, false} {
		world := newTestRevokeAnswerWorld(t, `{"version":1}`, `{"version":1,"models":{"tee_only":true}}`)
		effects := newRevokeTestEffects()
		t.Cleanup(world.sidecar.InstallRevokeEffects(effects))
		if _, err := world.sidecar.Record(); err != nil {
			t.Fatal(err)
		}
		revocation := world.propose(t)
		proposalId := revocation.ProposalId
		if !isOwn {
			proposalId = bytes.Repeat([]byte{7}, len(proposalId))
		}
		world.complete(t, proposalId)
		<-effects.done
		kept, isOpen, err := world.restarted().settle(t.Context(), world.member.laptop)
		if err != nil || isOpen || kept == nil || kept.Config != isOwn || kept.Saving {
			t.Errorf("its own %t: %+v, %t, %v", isOwn, kept, isOpen, err)
		}
		notKept, err := world.sidecar.DeviceRevokesNotKept()
		if err != nil || (len(notKept) == 0) != isOwn {
			t.Errorf("its own %t: not kept %v, %v", isOwn, notKept, err)
		}
	}
}
