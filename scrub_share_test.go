//go:build !ios_extension && !sidecar_http

// The redaction list on every device of its person (DESIGN-COMPUTE §37.6; INTEGRATION.md SCRUB-5 and SCRUB-12): two
// devices of one member over one vault, each with its own list, sharing the key the lists match under. Every value is
// made up.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	mathrand "math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One device's list and the pass that shares it.
type testShareDevice struct {
	*testRecordDevice
	record *sidecar.SidecarRecord
	list   *sidecar.RedactionList
	share  *sidecar.ScrubShareForTest
}

// A consented device of the world's member. Its first key is drawn from seed; keys is asked for the shared key.
func (self *testRecordWorld) shareDevice(seed byte, keys func() error) *testShareDevice {
	self.t.Helper()
	list, err := sidecar.NewRedactionList(&sidecar.RedactionListArgs{Clock: self.clock, Random: mathrand.NewChaCha8([32]byte{seed, 0x51})})
	if err != nil {
		self.t.Fatal(err)
	}
	if keys == nil {
		keys = func() error { return nil }
	}
	device := &testShareDevice{testRecordDevice: self.device(true), list: list}
	device.record = device.open()
	device.share = sidecar.NewScrubShareForTest(device.record, list, keys)
	return device
}

// A pass, then the push of what it wrote. The clock moves on, so no two devices' versions share a time.
func (self *testShareDevice) step() {
	self.t.Helper()
	if _, err := self.share.Step(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	if err := self.record.Flush(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	self.world.clock.Advance(time.Second)
}

// text as this device seals it in run.
func (self *testShareDevice) seal(text string, runId sidecar.Id) string {
	self.t.Helper()
	out, err := self.list.SealTextForTest(text, &sidecar.RedactWhere{RunId: &runId, Place: "tool_result"})
	if err != nil {
		self.t.Fatal(err)
	}
	return out
}

// The person gives device the value to redact, as `ur redact` does.
func (self *testShareDevice) redact(value string) {
	self.t.Helper()
	if _, err := self.list.Redact([]byte(value)); err != nil {
		self.t.Fatal(err)
	}
}

// The list as the person reads it.
func (self *testShareDevice) view() *sidecar.RedactionListView {
	self.t.Helper()
	view, err := self.list.List()
	if err != nil {
		self.t.Fatal(err)
	}
	return view
}

// The one entry of the list, in state.
func (self *testShareDevice) entry(state sidecar.RedactionState) *sidecar.RedactionEntry {
	self.t.Helper()
	view := self.view()
	if len(view.Entries) != 1 || view.Entries[0].State != state {
		self.t.Fatalf("the list holds %d entries, want one %s: %+v", len(view.Entries), state, view.Entries)
	}
	return view.Entries[0]
}

// The person's answer about the list's one value on this device.
func (self *testShareDevice) decide(answer string) {
	self.t.Helper()
	if _, err := self.list.Decide([]*sidecar.RedactionDecision{{EntryId: self.view().Entries[0].Id, Answer: answer}}); err != nil {
		self.t.Fatal(err)
	}
}

// How many questions stand open.
func (self *testShareDevice) openAsks() int {
	self.t.Helper()
	open := 0
	for _, ask := range self.view().Asks {
		if ask.Open() {
			open += 1
		}
	}
	return open
}

// The kind-62 entries writer's stream holds.
func (self *testRecordWorld) decisions(writerId sidecar.Id) []*testRecordStored {
	entries := []*testRecordStored{}
	for _, entry := range self.storedEntries(writerId) {
		if sidecar.RecordKind(entry.header.GetKind()) == sidecar.RecordKindRedaction {
			entries = append(entries, entry)
		}
	}
	return entries
}

// A made-up token of a vendor's form, the same for one seed.
func testShareToken(seed byte) string {
	random := mathrand.New(mathrand.NewChaCha8([32]byte{seed, 0x9d}))
	letters := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	token := strings.Builder{}
	token.WriteString("ghp_")
	for range 36 {
		token.WriteByte(letters[random.IntN(len(letters))])
	}
	return token.String()
}

// A made-up block of a private key's form, which holds no key, the same for one seed.
func testSharePrivateKey(seed byte) string {
	body := make([]byte, 240)
	mathrand.NewChaCha8([32]byte{seed, 0x3c}).Read(body)
	kind := "OPENSSH PRIVATE" + " KEY"
	return "-----BEGIN " + kind + "-----\n" + base64.StdEncoding.EncodeToString(body) + "\n-----END " + kind + "-----\n"
}

// SCRUB-5: a value the person kept on one device is asked about on no other, and nothing of it reaches the vault but its
// keyed hash and the rule's own words, sealed.
func TestRedactionShareKeptIsAskedOnce(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop, desktop := world.shareDevice(1, nil), world.shareDevice(2, nil)
	token := testShareToken(1)
	laptop.seal("the deploy key is "+token+" for now", sidecar.NewId())
	laptop.decide(sidecar.RedactionAnswerKeep)
	if wait, err := laptop.share.Step(t.Context()); !errors.Is(err, sidecar.ErrRedactionKeyUnavailable) || wait != laptop.list.Settings().ShareRetryTimeout {
		t.Fatalf("with a key no other device has the next pass waits %s, %v", wait, err)
	}
	if err := laptop.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if written := len(world.decisions(laptop.sidecarId)); written != 0 {
		t.Fatalf("%d decisions left before another device could match one", written)
	}
	if err := desktop.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	laptop.step()
	desktop.step()
	entry := desktop.entry(sidecar.RedactionStateKept)
	if entry.DecidedBy != sidecar.RedactionDeciderYou || entry.DecidedHow != sidecar.RedactionDecidedCard || entry.LastCharacters != "" || entry.Surroundings != "" {
		t.Fatalf("the desktop took %+v", entry)
	}
	if sealed := desktop.seal("again: "+token, sidecar.NewId()); !strings.Contains(sealed, token) || desktop.openAsks() != 0 {
		t.Fatalf("a kept value was asked about again, or masked: %d open", desktop.openAsks())
	}
	decisions := world.decisions(laptop.sidecarId)
	if len(decisions) != 1 || len(world.decisions(desktop.sidecarId)) != 0 {
		t.Fatalf("%d and %d decisions for one value", len(decisions), len(world.decisions(desktop.sidecarId)))
	}
	stored, err := proto.Marshal(decisions[0].entry)
	if err != nil {
		t.Fatal(err)
	}
	row := &protocol.RedactionBody{}
	if err := proto.Unmarshal(decisions[0].body, row); err != nil || row.GetState() != 3 || row.GetEpoch() != uint64(entry.Epoch) ||
		row.GetLength() != 0 || len(row.GetFingerprint()) != 0 || row.GetReplaces() != nil {
		t.Fatalf("the decision reads %+v, %v", row, err)
	}
	for _, hidden := range [][]byte{[]byte(token), []byte(token[:12]), row.GetValueHmac(), []byte(row.GetRule())} {
		if bytes.Contains(stored, hidden) {
			t.Fatal("the stored entry says something of the value in the clear")
		}
	}
	if bytes.Contains(decisions[0].body, []byte(token[len(token)-4:])) || bytes.Contains(decisions[0].body, []byte("deploy key")) {
		t.Fatal("the decision carries the value's last characters or its surroundings")
	}
	// nothing changed, so nothing more is written
	laptop.step()
	desktop.step()
	if again := len(world.decisions(laptop.sidecarId)) + len(world.decisions(desktop.sidecarId)); again != 1 {
		t.Fatalf("%d decisions after two passes with nothing new", again)
	}
}

// A question one device opened is answered on another: the answer closes it on both, its thread stays the opening
// device's, and what the first device shows redraws once.
func TestRedactionShareQuestionAnsweredElsewhere(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop, phone := world.shareDevice(1, nil), world.shareDevice(2, nil)
	redrawn := 0
	laptop.list.OnRedactedForTest(func() { redrawn += 1 })
	token := testShareToken(2)
	runId := sidecar.NewId()
	laptop.seal("export GH="+token, runId)
	if err := phone.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	laptop.step()
	phone.step()
	asks := phone.view().Asks
	if len(asks) != 1 || !asks[0].Open() || !asks[0].Remote || asks[0].RunId == nil || *asks[0].RunId != runId {
		t.Fatalf("the phone's questions: %+v", asks)
	}
	for device, want := range map[*testShareDevice]int{laptop: 1, phone: 0} {
		if threads, err := device.list.ThreadQuestionCountForTest(); err != nil || threads != want {
			t.Fatalf("%d threads for the question, want %d: %v", threads, want, err)
		}
	}
	phone.decide(sidecar.RedactionAnswerRedact)
	phone.step()
	laptop.step()
	entry := laptop.entry(sidecar.RedactionStateRedact)
	if entry.LastCharacters != "" || strings.Contains(entry.Surroundings, token) || laptop.openAsks() != 0 || phone.openAsks() != 0 || redrawn != 1 {
		t.Fatalf("after the phone's answer: %+v, %d and %d open, redrawn %d times", entry, laptop.openAsks(), phone.openAsks(), redrawn)
	}
	if threads, err := laptop.list.ThreadQuestionCountForTest(); err != nil || threads != 0 {
		t.Fatalf("%d threads stay open: %v", threads, err)
	}
	if sealed := laptop.seal("then "+token, sidecar.NewId()); strings.Contains(sealed, token) {
		t.Fatal("the laptop still writes the value")
	}
	laptop.step()
	if redrawn != 1 {
		t.Fatalf("one decision redrew %d times", redrawn)
	}
	// the answer names the question it answers
	question, answer := world.decisions(laptop.sidecarId)[0], world.decisions(phone.sidecarId)[0]
	row := &protocol.RedactionBody{}
	if err := proto.Unmarshal(answer.body, row); err != nil || !bytes.Equal(row.GetReplaces().GetObjectId(), question.header.GetEntryId()) ||
		!bytes.Equal(row.GetReplaces().GetCommitment(), question.header.GetBodyCommitment()) ||
		sidecar.RecordSource(answer.header.GetSource()) != sidecar.RecordSourceApprover {
		t.Fatalf("the answer reads %+v, %v", row, err)
	}
}

// Two devices that decide at once end the same: the redaction holds, whichever is read first, and the passes settle.
func TestRedactionShareStrongestDecisionHolds(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop, desktop := world.shareDevice(1, nil), world.shareDevice(2, nil)
	laptop.seal("password="+testShareToken(3), sidecar.NewId())
	if err := desktop.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	laptop.step()
	desktop.step()
	laptop.decide(sidecar.RedactionAnswerRedact)
	desktop.decide(sidecar.RedactionAnswerKeep)
	desktop.step()
	laptop.step()
	desktop.step()
	laptop.step()
	desktop.entry(sidecar.RedactionStateRedact)
	laptop.entry(sidecar.RedactionStateRedact)
	settled := len(world.decisions(laptop.sidecarId)) + len(world.decisions(desktop.sidecarId))
	desktop.step()
	laptop.step()
	if again := len(world.decisions(laptop.sidecarId)) + len(world.decisions(desktop.sidecarId)); again != settled || settled != 3 {
		t.Fatalf("%d decisions, then %d, want the question and two answers", settled, again)
	}
}

// A decision under a key this device cannot open yet waits, the key is looked for, and the decision holds once it is
// there. The wait is a retry's, not the ordinary interval.
func TestRedactionShareWaitsForItsKey(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop := world.shareDevice(1, nil)
	joined := false
	var desktop *testShareDevice
	desktop = world.shareDevice(2, func() error {
		if !joined {
			return nil
		}
		return desktop.list.JoinKeysForTest(laptop.list)
	})
	if _, err := laptop.list.Redact([]byte("violet-lantern")); err != nil {
		t.Fatal(err)
	}
	if err := laptop.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	laptop.step()
	settings := sidecar.DefaultScrubSettings()
	wait, err := desktop.share.Step(t.Context())
	if !errors.Is(err, sidecar.ErrRedactionKeyUnavailable) || wait != settings.ShareRetryTimeout || desktop.share.KeyLooks != 1 || len(desktop.view().Entries) != 0 {
		t.Fatalf("with no key: %v, waiting %v after %d looks", err, wait, desktop.share.KeyLooks)
	}
	if _, err := desktop.share.StepLocal(t.Context()); !errors.Is(err, sidecar.ErrRedactionKeyUnavailable) || desktop.share.KeyLooks != 1 {
		t.Fatalf("a pass before the retry looked for the key again: %d, %v", desktop.share.KeyLooks, err)
	}
	joined = true
	world.clock.Advance(settings.ShareRetryTimeout)
	if wait, err := desktop.share.StepLocal(t.Context()); err != nil || wait != settings.ShareInterval {
		t.Fatalf("with the key: %v, waiting %v", err, wait)
	}
	desktop.entry(sidecar.RedactionStateRedact)
	// `redact` names a value no rule finds, so its length and keyed fingerprint came with it
	if sealed := desktop.seal("a violet-lantern hangs", sidecar.NewId()); strings.Contains(sealed, "violet-lantern") {
		t.Fatalf("the desktop writes a value the person redacted: %q", sealed)
	}
}

// What a device takes is a decision in this build's own words from one of the person's devices: a label that could carry
// text is refused, and another reader of the vault holds the header alone. An agent's word is refused by every reader,
// header and all.
func TestRedactionShareRefusesOtherWords(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop, desktop := world.shareDevice(1, nil), world.shareDevice(2, nil)
	if err := desktop.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	epoch := uint64(0)
	if _, err := laptop.list.Redact([]byte("violet-lantern")); err != nil {
		t.Fatal(err)
	}
	epoch = uint64(laptop.view().Entries[0].Epoch)
	nowMs := world.clock.Now().UnixMilli()
	draft := func(change func(row *protocol.RedactionBody)) *sidecar.RecordDraft {
		row := &protocol.RedactionBody{
			ValueHmac: bytes.Repeat([]byte{7}, 32), Epoch: epoch, Rule: "redact", Class: "redact", Length: 6, Fingerprint: bytes.Repeat([]byte{3}, 8),
			FirstSeenMs: nowMs, State: 2, DecidedBy: "you", DecidedHow: "redact", DecidedMs: nowMs,
		}
		change(row)
		return &sidecar.RecordDraft{Kind: sidecar.RecordKindRedaction, Source: sidecar.RecordSourceApprover, Body: row, LogId: &world.vaultId, NoSession: true}
	}
	refused := map[sidecar.Id]string{}
	for what, change := range map[string]func(row *protocol.RedactionBody){
		"another rule":    func(row *protocol.RedactionBody) { row.Rule = "violet-lantern" },
		"another place":   func(row *protocol.RedactionBody) { row.FirstSeenPlace = "in the violet room" },
		"another decider": func(row *protocol.RedactionBody) { row.DecidedBy = "claude" },
	} {
		refused[testRecordAppend(t, laptop.record, draft(change)).EntryId] = what
	}
	if _, err := laptop.record.Writer().Append(draft(func(row *protocol.RedactionBody) { row.Epoch = 0 })); !errors.Is(err, sidecar.ErrRecordDraftInvalid) {
		t.Fatalf("a decision of no epoch: %v", err)
	}
	agents := draft(func(row *protocol.RedactionBody) {})
	agents.Source = sidecar.RecordSourceAgent
	agentsId := testRecordAppend(t, laptop.record, agents).EntryId
	if err := laptop.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	desktop.step()
	if held := desktop.view().Entries; len(held) != 0 {
		t.Fatalf("the desktop took %+v", held[0])
	}
	laptop.step()
	desktop.step()
	desktop.entry(sidecar.RedactionStateRedact)
	decisions := 0
	for _, entry := range world.newReader(nil, nil).sync(t, world) {
		if entry.EntryId == agentsId {
			t.Error("an auditor takes the header of an agent's word")
		}
		if entry.Kind() == sidecar.RecordKindRedaction {
			if refused[entry.EntryId] == "" {
				decisions += 1
			}
			delete(refused, entry.EntryId)
			if !entry.BodyGeneric || entry.Body != nil || entry.Sealed != nil || entry.Salt != nil || entry.CommittedBlob != nil {
				t.Fatalf("an auditor holds %+v", entry)
			}
		}
	}
	if len(refused) != 0 || decisions != 1 {
		t.Fatalf("an auditor reads %d decisions, and no header of %v", decisions, refused)
	}
}

// A device that no push was told of reads the vault again after an interval, and not before.
func TestRedactionShareReadsTheVaultAgain(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop, desktop := world.shareDevice(1, nil), world.shareDevice(2, nil)
	desktop.step()
	laptop.seal("the deploy key is "+testShareToken(6)+" for now", sidecar.NewId())
	laptop.decide(sidecar.RedactionAnswerKeep)
	if err := desktop.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	laptop.step()
	for _, look := range []struct {
		wait  time.Duration
		count int
	}{{wait: 0, count: 0}, {wait: desktop.list.Settings().ShareInterval, count: 1}} {
		world.clock.Advance(look.wait)
		if _, err := desktop.share.StepLocal(t.Context()); err != nil {
			t.Fatal(err)
		}
		if entries := desktop.view().Entries; len(entries) != look.count {
			t.Errorf("%s after the last read the desktop lists %d values, want %d", look.wait, len(entries), look.count)
		}
	}
}

// SCRUB-14: a device that may read the Team's record reads it by itself once its person redacted something, and again after
// each interval, since it flags there what its reader holds, and a flag ends once the reader saw the entry erased. Before
// the first redaction it reads nothing there, and a device that may only deposit there never does.
func TestRedactionShareReadsTheTeamsRecord(t *testing.T) {
	world := newTestTeamWorld(t)
	laptop, depositor := world.shareDevice(1, nil), world.shareDevice(2, nil)
	member, admin := world.memberDevice(true), world.adminDevice()
	repo := world.fixture.Repos[world.teamRecordId]
	repo.Readers = append(repo.Readers, laptop.sidecarId)
	if err := world.streams.Grant(world.teamRecordId, laptop.sidecarId, sidecartest.RecordStreamsScope{Read: true}); err != nil {
		t.Fatal(err)
	}
	world.publish()
	record, adminRecord := member.open(), admin.open()
	runId := sidecar.NewId()
	world.runs.StartRun(runId)
	leaves := [][sha256.Size]byte{}
	deposit := func() {
		t.Helper()
		refs := testRecordAppendAll(t, record, testTeamRunDrafts(&runId)[0])
		at := slices.IndexFunc(refs, func(ref *sidecar.RecordEntryRef) bool { return ref.LogId == world.teamRecordId })
		if at < 0 {
			t.Fatalf("nothing of the run went to the Team's record: %+v", refs)
		}
		leaves = append(leaves, refs[at].Leaf)
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := adminRecord.Ingester().Ingest(t.Context(), world.teamRecordId); err != nil {
				t.Fatal(err)
			}
			if err := adminRecord.Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
	reads := func(when string, want int) {
		t.Helper()
		if _, err := laptop.share.StepLocal(t.Context()); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if err := laptop.record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		depositor.step()
		count := 0
		for _, leaf := range leaves {
			if _, ok := laptop.record.Reader().EntryOfLeaf(world.teamRecordId, leaf); ok {
				count += 1
			}
		}
		if count != want {
			t.Errorf("%s the laptop holds %d of the %d entries of the Team's record, want %d", when, count, len(leaves), want)
		}
		if held := depositor.record.Reader().Entries(world.teamRecordId); len(held) != 0 {
			t.Errorf("%s a device that may only deposit holds %d entries of the Team's record", when, len(held))
		}
	}
	deposit()
	reads("with nothing redacted", 0)
	laptop.redact("violet key")
	if err := depositor.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	reads("after the first redaction", 1)
	depositor.entry(sidecar.RedactionStateRedact)
	deposit()
	reads("before the interval is over", 1)
	world.clock.Advance(laptop.list.Settings().ShareInterval)
	reads("an interval later", 2)
}

// A first read of the Team's record that takes long holds up no decision: what the person redacts meanwhile reaches the
// vault, where their other devices take it.
func TestRedactionShareGoesOnWhileTheTeamsRecordIsRead(t *testing.T) {
	world := newTestTeamWorld(t)
	laptop := world.shareDevice(1, nil)
	repo := world.fixture.Repos[world.teamRecordId]
	repo.Readers = append(repo.Readers, laptop.sidecarId)
	if err := world.streams.Grant(world.teamRecordId, laptop.sidecarId, sidecartest.RecordStreamsScope{Read: true}); err != nil {
		t.Fatal(err)
	}
	world.publish()
	if err := laptop.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	reading, release := make(chan struct{}, 1), make(chan struct{})
	laptop.tap.setListing(func(repoId sidecar.Id) {
		if repoId != world.teamRecordId {
			return
		}
		select {
		case reading <- struct{}{}:
		default:
		}
		<-release
	})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	ended := make(chan struct{})
	defer func() {
		cancel()
		close(release)
		<-ended
	}()
	laptop.redact("violet key")
	go func() {
		defer close(ended)
		laptop.share.Run(ctx)
	}()
	select {
	case <-reading:
	case <-ctx.Done():
		t.Fatal("the Team's record is not read")
	}
	laptop.redact("amber key")
	passed := make(chan error, 1)
	go func() { passed <- laptop.share.StepVault(ctx) }()
	select {
	case err := <-passed:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("a decision waits until the Team's record is read")
	}
	if err := laptop.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if count := len(world.decisions(laptop.sidecarId)); count != 2 {
		t.Fatalf("the vault holds %d of the two decisions", count)
	}
}

// Who waits for what the person decided on another device has the vault read before its interval ends. A read of a moment
// ago is enough, and with no pass to read it nothing is waited for.
func TestRedactionShareIsAwaited(t *testing.T) {
	world := newTestRecordWorld(t)
	phone, laptop := world.shareDevice(1, nil), world.shareDevice(2, nil)
	laptop.step()
	phone.seal("the deploy key is "+testShareToken(6)+" for now", sidecar.NewId())
	phone.decide(sidecar.RedactionAnswerRedact)
	if err := laptop.list.JoinKeysForTest(phone.list); err != nil {
		t.Fatal(err)
	}
	phone.step()
	pass := func() {
		t.Helper()
		if _, err := laptop.share.StepLocal(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	const age = time.Minute
	laptop.share.AwaitTaken(t.Context(), age, true)
	world.clock.Advance(age)
	laptop.share.AwaitTaken(t.Context(), age, false)
	pass()
	if entries := laptop.view().Entries; len(entries) != 0 {
		t.Fatalf("with nobody waiting the laptop took %d values before its interval ended", len(entries))
	}
	taken := make(chan struct{})
	go func() {
		defer close(taken)
		laptop.share.AwaitTaken(ctx, age, true)
	}()
	for waiting := true; waiting; {
		pass()
		select {
		case <-taken:
			waiting = false
		case <-ctx.Done():
			t.Fatal("the read that was waited for never came")
		default:
		}
	}
	laptop.entry(sidecar.RedactionStateRedact)
}

// Who waits for the decisions goes on only once each of them is in the list: not while one is sealed under a key that this
// device has yet to get, nor in the pass that gets the key before it took the decision under it.
func TestRedactionShareIsTakenWithItsKey(t *testing.T) {
	world := newTestRecordWorld(t)
	phone := world.shareDevice(1, nil)
	phone.seal("the deploy key is "+testShareToken(7)+" for now", sidecar.NewId())
	phone.decide(sidecar.RedactionAnswerRedact)
	// its key is shared, which the laptop has yet to read
	if err := phone.list.JoinKeysForTest(phone.list); err != nil {
		t.Fatal(err)
	}
	phone.step()

	const age = time.Hour
	// ended already, so a wait answers at once what it finds
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	var laptop *testShareDevice
	stands, looks := false, 0
	laptop = world.shareDevice(2, func() error {
		looks += 1
		if laptop.share.AwaitTaken(ended, age, true) {
			t.Errorf("look %d at the key: the decisions count as taken before it", looks)
		}
		if !stands {
			return nil
		}
		return laptop.list.JoinKeysForTest(phone.list)
	})
	if _, err := laptop.share.StepLocal(t.Context()); err == nil {
		t.Fatal("a pass that lacks the key of a decision is content")
	}
	if laptop.share.AwaitTaken(ended, age, true) || looks != 1 {
		t.Fatalf("after %d looks at a key that is not there the decisions count as taken", looks)
	}
	stands = true
	world.clock.Advance(laptop.list.Settings().ShareRetryTimeout)
	if _, err := laptop.share.StepLocal(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !laptop.share.AwaitTaken(ended, age, true) || looks != 2 {
		t.Fatalf("after %d looks the decisions do not count as taken", looks)
	}
	laptop.entry(sidecar.RedactionStateRedact)
}

// A device that cannot read the vault yet, admitted a moment ago, looks again soon and not after a whole interval.
func TestRedactionShareLooksForItsVault(t *testing.T) {
	world := newTestRecordWorld(t)
	phone := world.shareDevice(1, nil)
	repo := world.fixture.Repos[world.vaultId]
	readers := repo.Readers
	repo.Readers = nil
	world.publish()
	settings := phone.list.Settings()
	if wait, err := phone.share.Step(t.Context()); err != nil || wait != settings.ShareRetryTimeout {
		t.Fatalf("with no vault to read the next look waits %s, %v", wait, err)
	}
	repo.Readers = readers
	world.publish()
	if wait, err := phone.share.Step(t.Context()); err != nil || wait != settings.ShareInterval {
		t.Fatalf("with its vault the next look waits %s, %v", wait, err)
	}
}
