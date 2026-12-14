//go:build !ios_extension && !sidecar_http && !js

// One consented Pi export meets a pre-commit admission refusal at the in-memory Record stream.
// Its signed disclosure retries through the ordinary writer without retrying the export.
package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"google.golang.org/protobuf/proto"
)

// A snapshot of the plan at the Record stream boundary. It keeps no slot key or plaintext.
type prog1PiDisclosurePlan struct {
	pushId     sidecar.Id
	slotId     sidecar.Id
	entryId    sidecar.Id
	path       string
	keyIndex   uint32
	authPinSha [sha256.Size]byte
	entrySha   [sha256.Size]byte
	headerSha  [sha256.Size]byte
}

// Records one exact signed write, refusing the first append before it reaches the private store.
type prog1PiDisclosureTap struct {
	sidecar.RecordStreams
	repoId          sidecar.Id
	writerSidecarId sidecar.Id
	auth            sidecar.RecordAuthView
	clock           sidecar.Clock
	retryAt         time.Time
	resent          chan prog1PiDisclosureResend

	stateLock    sync.Mutex
	attemptCount int
	first        prog1PiDisclosurePlan
}

// The background append's outcome for the verifier, not a reply to the export.
type prog1PiDisclosureResend struct {
	version uint64
	err     error
}

// Checks that the attempt really carries a signed approved disclosure in its writer's own stream.
func (self *prog1PiDisclosureTap) plan(repoId sidecar.Id, push *sidecar.RecordStreamPush) (prog1PiDisclosurePlan, error) {
	if repoId != self.repoId || push == nil || push.WriterSidecarId != self.writerSidecarId ||
		push.PushId == (sidecar.Id{}) || push.SlotId == (sidecar.Id{}) || push.AuthPin == nil ||
		len(push.Entries) != 1 || push.Entries[0] == nil || push.Entries[0].Entry == nil || len(push.Bodies) != 0 {
		return prog1PiDisclosurePlan{}, errors.New("expected one disclosure in the fixture writer's own stream")
	}
	entryBytes, err := sidecar.RecordStreamBytes(push.Entries[0].Entry)
	if err != nil {
		return prog1PiDisclosurePlan{}, err
	}
	entry := &protocol.RecordEntry{}
	if err := proto.Unmarshal(entryBytes, entry); err != nil {
		return prog1PiDisclosurePlan{}, err
	}
	if entry.GetHeader() == nil || !bytes.Equal(entry.GetKeySlotId(), push.SlotId.Bytes()) ||
		entry.GetBodyApart() || len(entry.GetSealedBody()) == 0 || len(push.SlotRows) != 1 ||
		push.SlotRows[0] == nil || push.SlotRows[0].KeyIndex != entry.GetKeyIndex() {
		return prog1PiDisclosurePlan{}, errors.New("expected one sealed disclosure and its original slot")
	}
	encoder := proto.MarshalOptions{Deterministic: true}
	signed, err := encoder.Marshal(entry.GetHeader())
	if err != nil {
		return prog1PiDisclosurePlan{}, err
	}
	verified, err := sidecar.VerifyRecordEntry(self.auth, repoId, signed, &sidecar.RecordEntryArrival{
		StreamSidecarId: push.WriterSidecarId, PushPin: push.AuthPin,
	})
	if err != nil {
		return prog1PiDisclosurePlan{}, err
	}
	if verified.Header.Kind() != sidecar.RecordKindDisclosure ||
		sidecar.RecordSource(verified.Header.Header.GetSource()) != sidecar.RecordSourceApprover {
		return prog1PiDisclosurePlan{}, errors.New("expected a verified disclosure with approver provenance")
	}
	entryId, err := sidecar.IdFromBytes(verified.Header.Header.GetEntryId())
	if err != nil {
		return prog1PiDisclosurePlan{}, err
	}
	pinBytes, err := encoder.Marshal(push.AuthPin)
	if err != nil {
		return prog1PiDisclosurePlan{}, err
	}
	return prog1PiDisclosurePlan{
		pushId: push.PushId, slotId: push.SlotId, entryId: entryId,
		path: push.Entries[0].Path, keyIndex: entry.GetKeyIndex(),
		authPinSha: sha256.Sum256(pinBytes), entrySha: sha256.Sum256(entryBytes), headerSha: sha256.Sum256(signed),
	}, nil
}

// Allows only the test's one refusal and one unchanged retry, without modifying the wrapped store.
func (self *prog1PiDisclosureTap) Append(ctx context.Context, repoId sidecar.Id, push *sidecar.RecordStreamPush) (commit *sidecar.RecordStreamCommit, err error) {
	self.stateLock.Lock()
	self.attemptCount++
	attempt := self.attemptCount
	self.stateLock.Unlock()
	if attempt == 2 {
		defer func() {
			outcome := prog1PiDisclosureResend{err: err}
			if commit != nil {
				outcome.version = commit.Version
			}
			self.resent <- outcome
		}()
	}
	plan, err := self.plan(repoId, push)
	if err != nil {
		return nil, err
	}
	switch attempt {
	case 1:
		self.stateLock.Lock()
		self.first = plan
		self.stateLock.Unlock()
		return nil, &sidecar.RecordStreamRefusal{
			Code: protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED,
		}
	case 2:
		_, first := self.snapshot()
		if plan != first || !self.clock.Now().Equal(self.retryAt) {
			return nil, errors.New("the background retry changed the plan or ran outside its fake-clock step")
		}
		return self.RecordStreams.Append(ctx, repoId, push)
	default:
		return nil, errors.New("unexpected disclosure append after the retry")
	}
}

// The observed number of requests and the original signed plan.
func (self *prog1PiDisclosureTap) snapshot() (int, prog1PiDisclosurePlan) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.attemptCount, self.first
}

// Ensures a 429 is a genuine export denial and that the writer, not a second export, later lands the same approval.
func TestHarnessPiDisclosureResendsSignedPlanAfterAdmissionRefusal(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	run := testSessionAddressRun(t, world)
	reader := world.world.newReader(nil, nil)
	clock := world.world.clock
	repoId := world.world.vaultId
	// The Record stream error no longer carries EVS's retry hint. This steps the existing writer backoff only.
	retryAt := time.UnixMilli(clock.Now().UnixMilli() + world.device.settings.PushCoalesce.Milliseconds())
	tap := &prog1PiDisclosureTap{
		RecordStreams: world.device.tap.RecordStreams, repoId: repoId, writerSidecarId: world.device.sidecarId,
		auth: world.world.auth.Tip(), clock: clock, retryAt: retryAt, resent: make(chan prog1PiDisclosureResend, 1),
	}
	world.device.tap.RecordStreams = tap
	disclosures := func() []*sidecar.RecordReadEntry {
		t.Helper()
		if err := reader.reader.Sync(t.Context(), repoId); err != nil {
			t.Fatal(err)
		}
		entries, _ := reader.reader.EntriesOfKinds(repoId, 0, sidecar.RecordKindDisclosure)
		return entries
	}
	if len(disclosures()) != 0 {
		t.Fatal("the signed run already has a disclosure")
	}
	exported, err := world.record.SessionPiExport().Export(t.Context(), &sidecar.SessionPiExportArgs{
		RunId: run.run.RunId, Confirmed: true, Redactor: testSessionExportRedactor(t),
	})
	code := protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED
	if exported != nil || !errors.Is(err, sidecar.ErrRecordNotLanded) || !strings.Contains(err.Error(), (&sidecar.RecordStreamRefusal{Code: code}).Error()) {
		t.Fatalf("expected an explicit write-ahead admission denial with no export, err=%v", err)
	}
	count, first := tap.snapshot()
	if count != 1 || first.entryId == (sidecar.Id{}) || len(disclosures()) != 0 {
		t.Fatal("the first call did not make exactly one signed and uncommitted attempt")
	}

	runCtx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		world.record.Run(runCtx)
	}()
	t.Cleanup(func() {
		stop()
		<-stopped
	})
	for {
		pending, added := clock.WatchTimers()
		if slices.ContainsFunc(pending, retryAt.Equal) {
			break
		}
		select {
		case <-added:
		case <-runCtx.Done():
			t.Fatal("the writer did not arm its existing retry timer")
		}
	}
	clock.AdvanceTo(retryAt.Add(-time.Millisecond))
	if count, _ := tap.snapshot(); count != 1 {
		t.Fatal("the writer attempted a retry before the scheduled step")
	}
	clock.AdvanceTo(retryAt)
	var resend prog1PiDisclosureResend
	select {
	case resend = <-tap.resent:
	case <-runCtx.Done():
		t.Fatal("the writer did not retry its journaled disclosure")
	}
	if resend.err != nil || resend.version == 0 {
		t.Fatalf("the original disclosure did not commit, err=%v", resend.err)
	}
	stop()
	<-stopped

	entries := disclosures()
	if count, _ := tap.snapshot(); count != 2 || len(entries) != 1 || len(reader.reasons()) != 0 {
		t.Fatal("expected one verified disclosure after two append attempts")
	}
	one := entries[0]
	if one.State != sidecar.RecordEntryLive || one.BodyInvalid || len(one.Body) == 0 ||
		one.EntryId != first.entryId || sha256.Sum256(one.SignedBytes) != first.headerSha || len(one.Copies) != 1 {
		t.Fatal("the reader did not verify the original live signed disclosure")
	}
	entryCopy := one.Copies[0]
	if entryCopy.StreamSidecarId != world.device.sidecarId || entryCopy.Version != resend.version ||
		entryCopy.Path != first.path || entryCopy.SlotId != first.slotId || entryCopy.KeyIndex != first.keyIndex {
		t.Fatal("the reader's version and slot did not match the retried append")
	}
	body := &protocol.DisclosureBody{}
	if err := proto.Unmarshal(one.Body, body); err != nil {
		t.Fatal(err)
	}
	if body.GetAct() != sidecar.RecordDisclosureActExport ||
		body.GetFormat() != uint32(sidecar.RecordExportFormatPi) ||
		!body.GetBodies() || !bytes.Equal(body.GetRunId(), run.run.RunId.Bytes()) {
		t.Fatal("the retried disclosure did not cover the original confirmed Pi export")
	}
	t.Logf("one typed admission denial withheld all Pi data, the same approved plan committed at version %d", resend.version)
}
