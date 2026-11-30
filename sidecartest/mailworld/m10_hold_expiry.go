//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

package mailworld

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The mailbox's engine and sweeper share the actual hold cache as evshost
// does. The sink observes the real committed candidates before the test moves
// the clock, and forwards them unchanged to the real Purger.
type mailboxPurge struct {
	host      *sidecar.ServiceHost
	holds     *evsservice.HoldCache
	purger    *evsservice.Purger
	sweep     *evsservice.SweepDeps
	settings  *evsservice.PurgerSettings
	stateLock sync.Mutex
	commits   []*evsservice.PurgeCommit
	changed   chan struct{}
}

func (self *mailboxPurge) wire(host *sidecar.ServiceHost, deps *evsservice.EvsEngineDeps) {
	self.host = host
	self.holds = evsservice.NewHoldCache(host.Blobs, host.Clock, nil)
	deps.Holds = self.holds
	deps.Purge = self
}

func (self *mailboxPurge) start(ctx context.Context, engine *evsservice.EvsEngine, settings *evsservice.EvsSettings, usage *evsservice.UsageBatcher) error {
	gate := evsservice.NewFormat2Gate(self.host)
	newest := engine.PurgeNewest()
	self.sweep = &evsservice.SweepDeps{Format2: gate, Newest: newest, Holds: self.holds, EvsSettings: settings}
	self.settings = evsservice.DefaultPurgerSettings()
	purger, err := evsservice.NewPurger(ctx, self.host, &evsservice.PurgerDeps{
		Format2: gate, Newest: newest, Holds: self.holds, Settings: self.settings, Usage: usage,
	})
	self.purger = purger
	return err
}

func (self *mailboxPurge) Certain(commit *evsservice.PurgeCommit) {
	self.purger.Certain(commit)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.commits = append(self.commits, commit)
	close(self.changed)
	self.changed = make(chan struct{})
}

func replacesIndexSlot(candidate *protocol.EvsPurgeCandidate, indexedSlots map[sidecar.Id]uint64) bool {
	return slices.ContainsFunc(candidate.GetSlotIds(), func(raw []byte) bool {
		slotId, err := sidecar.IdFromBytes(raw)
		version, ok := indexedSlots[slotId]
		return err == nil && ok && version == candidate.GetReplacedVersion()
	})
}

// The slot format stages small index records. A varied document fills a
// large entry, whose own versionless record is independently stored.
func mailboxPurgeMessage(recipient string) []byte {
	random := rand.New(rand.NewPCG(78, 0x5eed))
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	var body strings.Builder
	for range 4096 {
		for range 8 {
			for range 8 {
				body.WriteByte(alphabet[random.IntN(len(alphabet))])
			}
			body.WriteByte(' ')
		}
		body.WriteString("\r\n")
	}
	return M8Message(recipient, "The archive ledger", body.String())
}

func (self *mailboxPurge) awaitSegment(ctx context.Context, repoId sidecar.Id, closures map[sidecar.Id]bool, indexedSlots map[sidecar.Id]uint64, originals map[string]*sidecar.BlobInfo) (string, error) {
	for {
		key, changed := func() (string, <-chan struct{}) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			for _, commit := range self.commits {
				if commit.RepoId != repoId || !closures[commit.PushId] {
					continue
				}
				for _, candidate := range commit.List.GetCandidates() {
					if !replacesIndexSlot(candidate, indexedSlots) {
						continue
					}
					for _, id := range candidate.GetSegmentIds() {
						if len(id) != sha256.Size {
							continue
						}
						key := evsservice.SegmentKey(repoId, [sha256.Size]byte(id))
						if originals[key] != nil {
							return key, nil
						}
					}
				}
			}
			return "", self.changed
		}()
		if key != "" {
			return key, nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			committed, candidates, segments := 0, 0, 0
			for _, commit := range self.commits {
				if commit.RepoId != repoId || !closures[commit.PushId] {
					continue
				}
				committed++
				for _, candidate := range commit.List.GetCandidates() {
					if replacesIndexSlot(candidate, indexedSlots) {
						candidates++
						segments += len(candidate.GetSegmentIds())
					}
				}
			}
			return "", fmt.Errorf("wait for the original index CLOSURE segment: %d closure pushes, %d committed purge lists, %d matching index versions, %d segments, %d original objects: %w", len(closures), committed, candidates, segments, len(originals), ctx.Err())
		}
	}
}

// Purge uses real pacing on the fake clock. Only advance timers within one
// pacing interval so a not-yet-started drain cannot run itself out of time.
func (self *mailboxPurge) drain(ctx context.Context, clock *sidecartest.FakeClock) error {
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		self.purger.Drain()
	}()
	pacing := time.Second / time.Duration(self.settings.DeleteRate)
	for {
		timers, added := clock.WatchTimers()
		now := clock.Now()
		if len(timers) > 0 && !timers[0].After(now.Add(pacing)) {
			clock.AdvanceTo(timers[0])
			continue
		}
		select {
		case <-drained:
			return nil
		case <-added:
		case <-ctx.Done():
			self.purger.Close()
			<-drained
			return fmt.Errorf("drain the mailbox's immediate purge: %w", ctx.Err())
		}
	}
}

func mailboxSegments(ctx context.Context, segmentCluster sidecar.BlobCluster, repoId sidecar.Id) (map[string]*sidecar.BlobInfo, error) {
	zeroId := [sha256.Size]byte{}
	prefix := strings.TrimSuffix(evsservice.SegmentKey(repoId, zeroId), strings.Repeat("0", 2*len(zeroId)))
	const pageSize = 128
	stored := map[string]*sidecar.BlobInfo{}
	for after := ""; ; {
		page, more, err := segmentCluster.List(ctx, prefix, after, pageSize)
		if err != nil {
			return nil, err
		}
		for _, info := range page {
			stored[info.Key] = info
			after = info.Key
		}
		if !more {
			return stored, nil
		}
		if len(page) == 0 {
			return nil, errors.New("mailbox segment listing did not advance")
		}
	}
}

func mailboxCiphertext(ctx context.Context, segmentCluster sidecar.BlobCluster, key string, original *sidecar.BlobInfo) ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	obj, err := segmentCluster.Get(ctx, key)
	if err != nil {
		return digest, err
	}
	defer obj.Body.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, obj.Body)
	if err != nil {
		return digest, err
	}
	if size != original.ByteCount || size <= 0 || original.Etag == "" || obj.Etag != original.Etag {
		return digest, fmt.Errorf("ciphertext has %d bytes or a different generation, want %d bytes of the original generation", size, original.ByteCount)
	}
	copy(digest[:], hash.Sum(nil))
	return digest, nil
}

// The exact current slots of index files that hold the target's live posting.
func mailboxIndexSlots(ctx context.Context, repo *sidecar.EvsRepo, message *M10Message) (map[sidecar.Id]uint64, error) {
	files, err := sidecar.SearchTestEvsFilesHolding(ctx, repo, sidecar.EvsMainRefName, message.Path)
	if err != nil {
		return nil, err
	}
	slots := map[sidecar.Id]uint64{}
	for _, file := range files {
		if !file.Live || file.Version != message.Version {
			continue
		}
		history, err := repo.History(ctx, &sidecar.EvsReadArgs{Path: file.Path, Fresh: true})
		if err != nil {
			return nil, err
		}
		if len(history.Versions) == 0 || history.Versions[0].Removed || len(history.Versions[0].SlotIds) == 0 {
			return nil, errors.New("the live index file has no current slot")
		}
		version := history.Versions[0]
		for _, id := range version.SlotIds {
			slots[id] = version.Version
		}
	}
	if len(slots) == 0 {
		return nil, errors.New("the target had no live index slots before its erasure")
	}
	return slots, nil
}

// RunM10Fs78MailboxHoldExpiry checks one ordinary-quota mailbox in the held or
// no-hold arm. Both run the same erasure and purge. Only the held arm waits for
// its synthetic hold's expiry to release the original ciphertext.
func RunM10Fs78MailboxHoldExpiry(t testing.TB, world *M10World, held bool) {
	t.Helper()
	purge := world.Mail.settings.purge
	if purge == nil || purge.purger == nil {
		t.Fatal("the mailbox must run with its fixture purge wired and enabled")
	}
	// Diverse text in one document gives the index a replacement with an
	// ordinary segment object, separate from its staged index records.
	erased := world.DeliverAndIngest(world.Owner, "archive@"+M8SenderDomain, mailboxPurgeMessage(world.Address))
	standing := world.DeliverAndIngest(world.Reader, "signup@"+M8SenderDomain, M8Message(world.Address, "pilot notice", "This notice stays on the mailbox."))
	if err := world.HoldIndex(world.Owner, "before the hold scenario"); err != nil {
		t.Fatal(err)
	}
	if !world.BodyOpens(world.Reader, erased) || !world.BodyOpens(world.Reader, standing) {
		t.Fatal("both fixture messages must open before erasure")
	}
	ctx := world.Context()
	indexedSlots, err := mailboxIndexSlots(ctx, world.Owner.Repo, erased)
	if err != nil {
		t.Fatal(err)
	}
	inspect := sidecartest.InspectContext(ctx)
	segmentCluster, err := purge.host.Blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	before, err := mailboxSegments(inspect, segmentCluster, world.Mail.RepoId)
	if err != nil || len(before) == 0 {
		t.Fatalf("list original mailbox segments: %d (%v)", len(before), err)
	}

	clock := world.Net.Clock()
	world.Advance(time.Second)
	holdSettings := sidecartest.DefaultFixtureHoldApiSettings()
	holdSettings.PreserveDayCount = 1
	holds := sidecartest.NewFixtureHoldApi(purge.host.Blobs, clock, evsservice.EvsSweepHoldEndTaskRequest, holdSettings)
	expiry := clock.Now().AddDate(0, 0, holdSettings.PreserveDayCount)
	var record *sidecar.HoldRecord
	if held {
		record, err = holds.PlaceHold(ctx, &sidecartest.HoldPlacement{
			NetworkId: world.Mail.NetworkId, Kind: sidecar.HoldKindPreserve2703f,
			Scope: sidecar.HoldScopeRepos(world.Mail.RepoId),
		})
		if err != nil || record == nil || !record.ExpireTime.Equal(expiry) {
			t.Fatalf("place the matching mailbox hold: %v (%v)", record, err)
		}
	}
	erasure, err := world.eraseHeld("erase the held-scenario email", erased)
	if err != nil {
		t.Fatal(err)
	}
	erasures, err := world.Owner.Repo.ReadErasures(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	erasedSlots := map[sidecar.Id]bool{}
	for _, committed := range erasures {
		if committed.ErasureId == erasure.erasure.ErasureId {
			for _, key := range committed.Keys {
				erasedSlots[key.SlotId] = true
			}
		}
	}
	for id := range indexedSlots {
		if !erasedSlots[id] {
			t.Fatal("the erasure did not destroy an original slot of an index file holding the target")
		}
	}
	closures, err := world.Owner.Repo.ReadClosures(ctx, sidecar.EvsMainRefName, 0)
	if err != nil {
		t.Fatal(err)
	}
	matching := map[sidecar.Id]bool{}
	for _, closure := range closures {
		if closure.ErasureId == erasure.erasure.ErasureId {
			matching[closure.PushId] = true
		}
	}
	probe, stop := context.WithTimeout(ctx, world.Mail.settings.StepTimeout)
	key, err := purge.awaitSegment(probe, world.Mail.RepoId, matching, indexedSlots, before)
	stop()
	if err != nil {
		t.Fatal(err)
	}
	if held && !before[key].LastModified.Before(record.PlaceTime) {
		t.Fatalf("the measured segment's creation %s did not precede hold placement %s", before[key].LastModified, record.PlaceTime)
	}
	baseline, err := mailboxCiphertext(inspect, segmentCluster, key, before[key])
	if err != nil {
		t.Fatalf("the original closure segment must still be present before the reader allowance: %v", err)
	}
	checkSegment := func(label string, wantStored bool) {
		t.Helper()
		got, err := mailboxCiphertext(inspect, segmentCluster, key, before[key])
		if wantStored && (err != nil || got != baseline) {
			t.Fatalf("%s: the original ciphertext did not remain byte-for-byte (%v)", label, err)
		}
		if !wantStored && !errors.Is(err, sidecar.ErrBlobNotFound) {
			t.Fatalf("%s: the original ciphertext did not leave storage (%v)", label, err)
		}
	}
	world.Advance(purge.settings.Allowance - time.Millisecond)
	checkSegment("before the reader allowance ends", true)
	world.Advance(time.Millisecond)
	// Stop the immediate processor once its due work is handled, so a later
	// absence must come from the hold-end sweep, not a delayed immediate purge.
	drainCtx, stopDrain := context.WithTimeout(ctx, world.Mail.settings.StepTimeout)
	err = purge.drain(drainCtx, clock)
	stopDrain()
	if err != nil {
		t.Fatal(err)
	}
	if stats := purge.purger.Stats(); purge.purger.QueuedIdCount() != 0 ||
		(held && stats.HeldCount == 0) || (!held && stats.DeletedCount == 0) {
		t.Fatalf("the mailbox's immediate purge did not finish the expected work: %+v", stats)
	}
	checkSegment("after the reader allowance", held)
	if err := world.holdFresh("after the immediate purge", []*M10Message{erased}, standing); err != nil {
		t.Fatal(err)
	}

	// Use the actual hold-end job on a private queue, matching FixtureHoldApi's
	// lifetime while keeping unrelated tasks outside this deterministic test.
	tasks := sidecartest.NewFakeTasks(clock, world.Net.Faults(), nil)
	sweepHost := *purge.host
	sweepHost.Tasks = tasks
	var sweepResult *evsservice.SweepResult
	var sweepErr error
	tasks.Register(evsservice.EvsSweepTaskName, func(ctx context.Context, args []byte) error {
		result, err := evsservice.RunSweepTask(ctx, &sweepHost, purge.sweep, args)
		if err != nil {
			sweepErr = err
		}
		if result != nil && result.Swept != nil {
			sweepResult = result.Swept
		}
		return err
	})
	world.Advance(expiry.Add(-time.Millisecond).Sub(clock.Now()))
	if ended, err := holds.RunHoldPass(ctx, tasks); err != nil || len(ended) != 0 || len(tasks.Pending()) != 0 {
		t.Fatalf("the fixture hold ended or queued work before expiry: %v (%v)", ended, err)
	}
	checkSegment("immediately before expiry", held)
	world.Advance(time.Millisecond)
	ended, err := holds.RunHoldPass(ctx, tasks)
	if err != nil {
		t.Fatal(err)
	}
	if held {
		if len(ended) != 1 || ended[0].CaseId != record.CaseId || len(tasks.Pending()) != 1 {
			t.Fatalf("expiry did not end and queue exactly the fixture hold: %v, queued=%d", ended, len(tasks.Pending()))
		}
	} else if len(ended) != 0 || len(tasks.Pending()) != 0 {
		t.Fatalf("no-hold control unexpectedly ended a hold or queued a sweep")
	}
	checkSegment("after expiry and before the sweep", held)
	if ran, err := tasks.RunDue(ctx); err != nil || sweepErr != nil || len(tasks.Pending()) != 0 ||
		(held && (ran != 2 || sweepResult == nil || sweepResult.DeletedCount == 0)) || (!held && ran != 0) {
		t.Fatalf("hold-end jobs ran %d times, sweep=%+v, run error=%v, task error=%v", ran, sweepResult, err, sweepErr)
	}
	checkSegment("after the hold-end jobs", false)
	if err := world.holdFresh("after the hold-end jobs", []*M10Message{erased}, standing); err != nil {
		t.Fatal(err)
	}
}
