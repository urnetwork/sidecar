//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A record's index files end to end (record_index.go; DESIGN.md §11.14's companion row; DESIGN-DETAILS 15.2.9;
// FILE-11): a device's own record on evs's real engine, whose pushes bring its vault's ur/index, the run's card and its
// turn in it, sealed; nothing pushed while the person's choices or the format2 gate hold it back; and what a process
// left found and pushed by the next.

package sidecar_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The device's authority, whose rights never change: every pin of the world's reads as now.
type recordIndexAuth struct {
	testRecordEvsPinnedAuth
}

// The same rights at every pin.
func (self recordIndexAuth) At(pin *bridge.AuthPin) (sidecar.RecordAuthView, error) {
	return self, nil
}

// One device's record of its vault on the real engine, with the host of its index files.
type recordIndexWorld struct {
	t           *testing.T
	world       *recordEvsWorld
	logId       sidecar.Id
	view        sidecar.RecordAuthView
	evsStore    sidecar.SidecarStore
	recordStore sidecar.SidecarStore
	// The person's choices let this device push the vault's index.
	admitted bool
	// The person redacted some of the vault on another device, which this one knows once it has read the vault.
	redactedElsewhere bool

	client *sidecar.EvsClient
	record *sidecar.SidecarRecord
	host   *sidecar.RecordIndexTestHost
}

// That authority over a record with one log, its index on a store of its own.
func newRecordIndexWorld(t *testing.T) *recordIndexWorld {
	t.Helper()
	world := newRecordEvsWorld(t)
	logId, err := world.NewRepo(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	writerId := world.ownerId
	self := &recordIndexWorld{
		t: t, world: world, logId: logId, evsStore: sidecartest.NewFakeStore().Root(), recordStore: sidecartest.NewFakeStore().Root(), admitted: true,
		view: sidecartest.NewFakeRecordAuth().Append(&sidecartest.FakeRecordAuthFixture{
			IdentityKeys: map[sidecar.Id][]byte{writerId: world.signer(writerId).PublicKey()},
			Members:      map[sidecar.Id]sidecar.Id{writerId: world.memberId},
			Vaults:       map[sidecar.Id]sidecar.Id{world.memberId: logId},
			Repos: map[sidecar.Id]*sidecartest.FakeRecordRepoAuth{
				logId: {Readers: []sidecar.Id{writerId}, Writers: []sidecar.Id{writerId}, Admins: []sidecar.Id{writerId}, Consented: []sidecar.Id{writerId}},
			},
		}),
	}
	self.gate(true)
	self.open()
	return self
}

// Opens or closes evs's format2 gate for the network.
func (self *recordIndexWorld) gate(open bool) {
	self.t.Helper()
	network := connect.Id(self.world.networkId).String()
	if err := self.world.host.Gates.Set(fmt.Sprintf("sidecar:\n  evs: {enabled: true, networks: [%q]}\n  format2: {enabled: %t, networks: [%q]}\n", network, open, network)); err != nil {
		self.t.Fatal(err)
	}
}

// Starts the device's next process on what the last one stored.
func (self *recordIndexWorld) open() {
	self.t.Helper()
	writerId, signer := self.world.ownerId, self.world.signer(self.world.ownerId)
	self.client = self.world.newClient(writerId, self.evsStore)
	self.client.EnableFormat2Reader()
	self.client.SetFormat2Source(func() bool { return true })
	record, err := sidecar.NewSidecarRecord(&sidecar.SidecarRecordArgs{
		SidecarId: writerId, IdentityPublicKey: signer.PublicKey(), Sign: signer.Sign,
		Store: self.recordStore, Spool: newTestRecordSpool(), Clock: self.world.clock,
		Streams: self.world.streamsOn(writerId, self.client, self.recordStore),
		Auth: func() sidecar.RecordAuthView {
			return recordIndexAuth{testRecordEvsPinnedAuth{RecordAuthView: self.view, world: self.world}}
		},
		Settings: sidecar.DefaultSidecarSettings().Record,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	if err := record.PrepareDirectWrites(self.world.ctx); err != nil {
		self.t.Fatal(err)
	}
	self.record = record
	if self.host, err = sidecar.NewRecordIndexTestHost(record, self.client, self.world.clock, func() bool {
		return self.admitted && !(self.redactedElsewhere && 0 < len(record.Reader().Entries(self.logId)))
	}); err != nil {
		self.t.Fatal(err)
	}
}

// Builds what is due, and answers when the next is.
func (self *recordIndexWorld) step() time.Time {
	self.t.Helper()
	next, err := self.host.Step(self.world.ctx)
	if err != nil {
		self.t.Fatalf("build the vault's index: %v", err)
	}
	return next
}

// Files drafts and pushes them to the vault.
func (self *recordIndexWorld) file(drafts ...*sidecar.RecordDraft) {
	self.t.Helper()
	for _, draft := range drafts {
		testRecordAppend(self.t, self.record, draft)
	}
	if err := self.record.Flush(self.world.ctx); err != nil {
		self.t.Fatal(err)
	}
}

// What the vault's index covers of the device's stream, and which of names it holds.
func (self *recordIndexWorld) index(names ...[]byte) (uint64, []string) {
	self.t.Helper()
	version, held, err := sidecar.ReadRecordIndexTest(self.world.ctx, self.client, self.logId, self.world.streamRefId(self.logId, self.world.ownerId), self.world.ownerId, names...)
	if err != nil {
		self.t.Fatal(err)
	}
	return version, held
}

// The stream's newest version.
func (self *recordIndexWorld) streamVersion() uint64 {
	self.t.Helper()
	if err := self.record.Reader().Sync(self.world.ctx, self.logId); err != nil {
		self.t.Fatal(err)
	}
	streams, complete := self.record.Reader().Streams(self.logId)
	if !complete {
		self.t.Fatal("the device does not read its own vault whole")
	}
	for _, stream := range streams {
		if stream.StreamSidecarId == self.world.ownerId && 0 < len(stream.Pushes) {
			return stream.Pushes[len(stream.Pushes)-1].Version
		}
	}
	self.t.Fatal("the vault holds no stream of the device")
	return 0
}

// A session entry of nodeId in runId, in which the person says text.
func recordIndexWorldSay(t *testing.T, runId *sidecar.Id, nodeId sidecar.Id, text string) *sidecar.RecordDraft {
	t.Helper()
	item, err := json.Marshal(map[string]any{"role": "user", "content": text})
	if err != nil {
		t.Fatal(err)
	}
	itemSha256 := sha256.Sum256(item)
	// the session's first entry: its chain is this test's own, which the index does not read
	chainSha256 := sha256.Sum256(itemSha256[:])
	return &sidecar.RecordDraft{Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceHook, RunId: runId, Body: &protocol.SessionEntryBody{
		NodeId: nodeId.Bytes(), Type: uint32(sidecar.SessionNodeMessage), Item: item, ItemSha256: itemSha256[:], ChainSha256: chainSha256[:],
	}}
}

// A run's first push brings the vault's index with its card, what it says next follows within the interval, and the
// store holds none of the words.
func TestRecordIndexRidesTheRunsPushes(t *testing.T) {
	world := newRecordIndexWorld(t)
	runId, nodeId := sidecar.NewId(), sidecar.NewId()
	card, turn := sidecar.RecordIndexTestNames(runId, nodeId)
	world.file(&sidecar.RecordDraft{Kind: sidecar.RecordKindContext, Source: sidecar.RecordSourceHook, RunId: &runId, Body: &protocol.ContextBody{Stage: 1, Harness: "claude", Title: "orchard-canary title"}})
	if next := world.step(); !next.IsZero() {
		t.Fatalf("after the run's first push the index is due again at %s", next)
	}
	if version, held := world.index(card, turn); version != world.streamVersion() || !slices.Equal(held, []string{string(card)}) {
		t.Fatalf("the index covers %d of %d and holds %q", version, world.streamVersion(), held)
	}

	world.world.clock.Advance(time.Minute)
	world.file(recordIndexWorldSay(t, &runId, nodeId, "the harbour-canary file is in the orchard"))
	covered, _ := world.index()
	if next := world.step(); next.Sub(world.world.clock.Now()) != 4*time.Minute || covered == world.streamVersion() {
		t.Fatalf("the next entry waits until %s, the index at %d of %d", next, covered, world.streamVersion())
	}
	world.world.clock.Advance(4 * time.Minute)
	world.step()
	if version, held := world.index(card, turn); version != world.streamVersion() || len(held) != 2 {
		t.Fatalf("after the interval the index covers %d of %d and holds %q", version, world.streamVersion(), held)
	}
	if holding := world.world.storedHolding([]byte("orchard-canary"), []byte("harbour-canary")); len(holding) != 0 {
		t.Fatalf("the store holds a run's words in %q", holding)
	}
}

// Nothing is pushed while the person's redactions keep the vault's search on the device, nor outside the format2 gate;
// a process that starts later owes what they held back, and pushes it once it has run for an interval.
func TestRecordIndexWaitsForWhatHoldsItBack(t *testing.T) {
	world := newRecordIndexWorld(t)
	runId := sidecar.NewId()
	card, _ := sidecar.RecordIndexTestNames(runId, runId)
	world.admitted = false
	world.file(&sidecar.RecordDraft{Kind: sidecar.RecordKindContext, Source: sidecar.RecordSourceHook, RunId: &runId, Body: &protocol.ContextBody{Stage: 1, Harness: "claude", Title: "held back"}})
	if next := world.step(); next.Sub(world.world.clock.Now()) != 5*time.Minute {
		t.Fatalf("a vault whose index is held back is due at %s", next)
	}
	if version, held := world.index(card); version != 0 || len(held) != 0 {
		t.Fatalf("the held-back index covers %d and holds %q", version, held)
	}

	world.admitted = true
	world.open()
	world.host.Begin()
	if next := world.step(); next.Sub(world.world.clock.Now()) != 5*time.Minute {
		t.Fatalf("a start owes the vault a look at %s", next)
	}
	world.world.clock.Advance(5 * time.Minute)
	world.client.SetFormat2Source(func() bool { return false })
	world.step()
	if version, _ := world.index(); version != 0 {
		t.Fatalf("outside the gate the index was pushed at %d", version)
	}
	world.client.SetFormat2Source(func() bool { return true })
	world.world.clock.Advance(5 * time.Minute)
	if next := world.step(); !next.IsZero() {
		t.Fatalf("the vault's index is due again at %s", next)
	}
	if version, held := world.index(card); version != world.streamVersion() || !slices.Equal(held, []string{string(card)}) {
		t.Fatalf("the index covers %d of %d and holds %q", version, world.streamVersion(), held)
	}
}

// A redaction the person made on another device reaches this one with the build's own read of the vault, and holds that
// very build back.
func TestRecordIndexHeedsARedactionItsOwnReadBrings(t *testing.T) {
	world := newRecordIndexWorld(t)
	runId := sidecar.NewId()
	card, _ := sidecar.RecordIndexTestNames(runId, runId)
	world.admitted = false
	world.file(&sidecar.RecordDraft{Kind: sidecar.RecordKindContext, Source: sidecar.RecordSourceHook, RunId: &runId, Body: &protocol.ContextBody{Stage: 1, Harness: "claude", Title: "redacted later"}})
	world.step()

	world.admitted, world.redactedElsewhere = true, true
	world.open()
	if held := world.record.Reader().Entries(world.logId); len(held) != 0 {
		t.Fatalf("the start already holds %d entries, so the build's read brings nothing", len(held))
	}
	world.host.Begin()
	world.world.clock.Advance(5 * time.Minute)
	world.step()
	if held := world.record.Reader().Entries(world.logId); len(held) == 0 {
		t.Fatal("the build read nothing")
	}
	if version, held := world.index(card); version != 0 || len(held) != 0 {
		t.Fatalf("over the redaction the index covers %d and holds %q", version, held)
	}
}

// A log's index side whose eraser enters nothing again: a phone past what it may fetch, or one that stopped there.
type recordIndexUnentered struct {
	sidecar.RecordEraseIndex
	cardCount int
}

func (self *recordIndexUnentered) Reenter(ctx context.Context, args *sidecar.IndexReenterArgs) (*sidecar.IndexReenterResult, error) {
	self.cardCount += len(args.Cards)
	return &sidecar.IndexReenterResult{SkippedCount: len(args.Cards)}, nil
}

// An erasure of one prompt lists the run's card and both its turns, and its eraser enters none again. The run moves no
// more, yet its device enters the card and the other turn AgainAge after the CUT, never the erased one, and once
// (15.2.9's again row).
func TestRecordIndexEntersAgainWhatAnEraserLeftOut(t *testing.T) {
	world := newRecordIndexWorld(t)
	runId, erasedId, keptId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	card, erasedTurn := sidecar.RecordIndexTestNames(runId, erasedId)
	_, keptTurn := sidecar.RecordIndexTestNames(runId, keptId)
	testRecordAppend(t, world.record, &sidecar.RecordDraft{Kind: sidecar.RecordKindContext, Source: sidecar.RecordSourceHook, RunId: &runId, Body: &protocol.ContextBody{Stage: 1, Harness: "claude", Title: "the harbour plan"}})
	erased := testRecordAppend(t, world.record, recordIndexWorldSay(t, &runId, erasedId, "the gate code is violet"))
	world.file(recordIndexWorldSay(t, &runId, keptId, "the ferry leaves at noon"))
	world.step()
	if _, held := world.index(card, erasedTurn, keptTurn); len(held) != 3 {
		t.Fatalf("before the erasure the index holds %q", held)
	}

	open, err := sidecar.NewRecordEvsEraseIndex(&sidecar.RecordEvsEraseIndexArgs{Client: world.client, Auth: func() sidecar.RecordAuthView {
		return recordIndexAuth{testRecordEvsPinnedAuth{RecordAuthView: world.view, world: world.world}}
	}})
	if err != nil {
		t.Fatal(err)
	}
	left := &recordIndexUnentered{}
	world.record.SetEraseIndex(func(ctx context.Context, logId sidecar.Id) (sidecar.RecordEraseIndex, error) {
		index, err := open(ctx, logId)
		if err != nil || index == nil {
			return nil, err
		}
		left.RecordEraseIndex = index
		return left, nil
	})
	if _, err := world.record.Eraser().Erase(world.world.ctx, &sidecar.RecordEraseArgs{
		LogId: world.logId, EntryIds: []sidecar.Id{erased.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); err != nil {
		t.Fatal(err)
	}
	if left.cardCount != 3 {
		t.Fatalf("the eraser was to enter %d documents again", left.cardCount)
	}
	cutAt := world.world.clock.Now()
	if err := world.record.Flush(world.world.ctx); err != nil {
		t.Fatal(err)
	}
	againAge := sidecar.DefaultRecordIndexSettings().AgainAge
	for world.world.clock.Now().Before(cutAt.Add(againAge)) {
		world.step()
		if _, held := world.index(card, erasedTurn, keptTurn); len(held) != 0 {
			t.Fatalf("%s after the CUT the index holds %q", world.world.clock.Now().Sub(cutAt), held)
		}
		world.world.clock.Advance(againAge / 2)
	}
	if next := world.step(); !next.IsZero() {
		t.Fatalf("after the look the index is due again at %s", next)
	}
	if _, held := world.index(card, erasedTurn, keptTurn); !slices.Equal(held, []string{string(card), string(keptTurn)}) {
		t.Fatalf("the index holds %q", held)
	}

	// the next process looks once and finds both standing
	world.open()
	world.host.Begin()
	world.world.clock.Advance(againAge)
	world.step()
	world.world.clock.Advance(againAge)
	if next := world.step(); !next.IsZero() {
		t.Fatalf("a later process still looks, at %s", next)
	}
	if _, held := world.index(card, erasedTurn, keptTurn); len(held) != 2 {
		t.Fatalf("after a restart the index holds %q", held)
	}
}
