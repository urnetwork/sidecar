//go:build !sidecar_http && !ios_extension

// RECORD-M6-16's run announcements on a fake writer and a fake clock: start within 10 s under auto and nothing under
// prompt or off; renewal keeping the version, its jitter inside ±5 min, and no renewal for an idle run; a private
// repo's run; a repo's marker read mid-run rewritten once; the end and a withdrawal; Resume ending a run that ended
// meanwhile at a version above the kept one; SetRuns' off withdrawing a project's runs; and FS-88's canaries absent
// from every entry. The claims are directory_claim_test.go's. QD-1144's moderated run, on format 2's carrier through a
// device's own client: once an erasure took it, its writer announces it no more, across a restart too.

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	mathrand "math/rand/v2"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A writer that keeps every announce draft it is handed.
type testRunsWriter struct {
	stateLock sync.Mutex
	drafts    []*sidecar.RecordDraft
	appendErr error
	refused   *protocol.Announcement
}

func (self *testRunsWriter) Append(draft *sidecar.RecordDraft) ([]*sidecar.RecordEntryRef, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.appendErr != nil {
		self.refused = proto.Clone(draft.Body).(*protocol.Announcement)
		return nil, self.appendErr
	}
	self.drafts = append(self.drafts, draft)
	return []*sidecar.RecordEntryRef{{EntryId: sidecar.NewId()}}, nil
}

// The items written so far, in order, each a draft's body.
func (self *testRunsWriter) items(t *testing.T) []*protocol.Announcement {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	items := []*protocol.Announcement{}
	for _, draft := range self.drafts {
		item, ok := draft.Body.(*protocol.Announcement)
		if draft.Kind != sidecar.RecordKindAnnounce || !ok {
			t.Fatalf("a draft of kind %s, body %T", draft.Kind, draft.Body)
		}
		if err := sidecar.DirectoryCheckItem(item); err != nil {
			t.Fatalf("an item the readers would refuse: %v", err)
		}
		items = append(items, item)
	}
	return items
}

// Each draft's source, in order.
func (self *testRunsWriter) sources() []sidecar.RecordSource {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	sources := []sidecar.RecordSource{}
	for _, draft := range self.drafts {
		sources = append(sources, draft.Source)
	}
	return sources
}

// A reader of fixed bytes, for the runs' ids and the renewal's offset.
type testRunsRandom struct {
	stateLock sync.Mutex
	next      byte
}

func (self *testRunsRandom) Read(p []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for i := range p {
		self.next += 1
		p[i] = self.next
	}
	return len(p), nil
}

// Runs over a fake writer, clock, run view and store, a member's device in a team network whose repos' items a test
// sets.
type testRunsEnv struct {
	t         *testing.T
	clock     *sidecartest.FakeClock
	writer    *testRunsWriter
	runView   *sidecartest.FakeRunView
	files     *sidecartest.FakeStore
	sidecarId sidecar.Id
	memberId  sidecar.Id
	auth      *sidecartest.FakeDirectoryAuth
	repoItems map[sidecar.Id]*sidecar.DirectoryItem
	// DirectoryRunsArgs.Held, for the next open
	held bool
	runs *sidecar.DirectoryRuns
}

func newTestRunsEnv(t *testing.T) *testRunsEnv {
	t.Helper()
	env := &testRunsEnv{
		t:         t,
		clock:     sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
		writer:    &testRunsWriter{},
		runView:   sidecartest.NewFakeRunView(),
		files:     sidecartest.NewFakeStore(),
		sidecarId: sidecar.NewId(),
		memberId:  sidecar.NewId(),
		auth:      sidecartest.NewFakeDirectoryAuth(),
		repoItems: map[sidecar.Id]*sidecar.DirectoryItem{},
	}
	directoryId := sidecar.NewId()
	memberId := env.memberId
	env.auth.Append(&sidecartest.FakeDirectoryAuthFixture{
		Sidecars:    map[sidecar.Id]*sidecartest.FakeDirectorySidecar{env.sidecarId: {MemberId: &memberId}},
		DirectoryId: &directoryId,
	})
	env.runs = env.open()
	return env
}

// A process's life of the runs, over what the store holds now.
func (self *testRunsEnv) open() *sidecar.DirectoryRuns {
	self.t.Helper()
	runs, err := sidecar.NewDirectoryRuns(&sidecar.DirectoryRunsArgs{
		SidecarId: self.sidecarId,
		Writer:    self.writer,
		Runs:      self.runView,
		Auth:      func() sidecar.DirectoryAuthView { return self.auth.Tip() },
		RepoItem: func(repoId sidecar.Id) (*sidecar.DirectoryItem, bool) {
			item, ok := self.repoItems[repoId]
			return item, ok
		},
		Store:  self.files.Root(),
		Held:   self.held,
		Clock:  self.clock,
		Random: &testRunsRandom{},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return runs
}

// A run's start, auto, in no evs repo.
func (self *testRunsEnv) start(claims sidecar.DirectoryRunClaims) *sidecar.DirectoryRunStart {
	self.t.Helper()
	runId := sidecar.NewId()
	self.runView.StartRun(runId)
	agentId := sidecar.NewId()
	start := &sidecar.DirectoryRunStart{
		RunId:      runId,
		Claims:     claims,
		ProjectKey: "example.com/team/app",
		AgentId:    &agentId,
		AgentLabel: "builder",
		Harness:    "claude",
		Model:      "a-model",
		Title:      "fix the retry path",
		Project:    "example.com/team/app",
		Branch:     "main",
	}
	if err := self.runs.Started(start); err != nil {
		self.t.Fatal(err)
	}
	return start
}

// An active item of a repo, or its private marker.
func testRunsRepoItem(repoId sidecar.Id, private bool) *sidecar.DirectoryItem {
	return &sidecar.DirectoryItem{
		Display:      sidecar.DirectoryItemActive,
		Announcement: &protocol.Announcement{Where: &protocol.AnnounceWhere{RepoId: repoId.Bytes(), Private: private}},
	}
}

// Under claims auto a run is announced within 10 s of its start, at version 1, with its who, what and where, source
// hook and the run's id in the header; prompt and off announce nothing at its start.
func TestDirectoryRunStartWithinTenSeconds(t *testing.T) {
	env := newTestRunsEnv(t)
	start := env.start(sidecar.DirectoryRunClaimsAuto)
	env.start(sidecar.DirectoryRunClaimsPrompt)
	env.start(sidecar.DirectoryRunClaimsOff)
	env.clock.Advance(9 * time.Second)
	if items := env.writer.items(t); len(items) != 0 {
		t.Fatalf("%d items before 10 s", len(items))
	}
	env.clock.Advance(time.Second)
	items := env.writer.items(t)
	if len(items) != 1 {
		t.Fatalf("%d items at 10 s", len(items))
	}
	item := items[0]
	if item.GetVersion() != 1 || item.GetState() != uint32(sidecar.DirectoryAnnouncementStateActive) || item.GetKind() != uint32(sidecar.DirectoryAnnouncementKindRun) ||
		!bytes.Equal(item.GetWho().GetMemberId(), env.memberId.Bytes()) || !bytes.Equal(item.GetWho().GetSidecarId(), env.sidecarId.Bytes()) ||
		item.GetWho().GetAgentLabel() != "builder" || item.GetWho().GetHarness() != "claude" || item.GetWhat().GetTitle() != "fix the retry path" ||
		!bytes.Equal(item.GetWhat().GetRunId(), start.RunId.Bytes()) || item.GetWhere().GetProject() != "example.com/team/app" ||
		item.GetWhere().GetBranch() != "main" || item.GetWhere().GetPrivate() || item.GetTainted() {
		t.Fatalf("item %v", item)
	}
	if sources := env.writer.sources(); sources[0] != sidecar.RecordSourceHook {
		t.Fatalf("source %v", sources)
	}
}

// Over many seeded draws each run's first renewal falls hourly at ±5 min, never outside.
func TestDirectoryRunRenewalJitterInsideFiveMinutes(t *testing.T) {
	for seed := byte(0); seed < 64; seed += 1 {
		env := newTestRunsEnv(t)
		runs, err := sidecar.NewDirectoryRuns(&sidecar.DirectoryRunsArgs{
			SidecarId: env.sidecarId,
			Writer:    env.writer,
			Auth:      func() sidecar.DirectoryAuthView { return env.auth.Tip() },
			Clock:     env.clock,
			Random:    mathrand.NewChaCha8([32]byte{seed}),
		})
		if err != nil {
			t.Fatal(err)
		}
		env.runs = runs
		env.start(sidecar.DirectoryRunClaimsAuto)
		env.clock.Advance(10 * time.Second)
		pending := env.clock.PendingTimers()
		if len(pending) != 1 {
			t.Fatalf("seed %d: timers %v", seed, pending)
		}
		if offset := pending[0].Sub(env.clock.Now()); offset < 55*time.Minute || 65*time.Minute < offset {
			t.Fatalf("seed %d: the renewal in %s", seed, offset)
		}
	}
}

// A renewal hourly at ±5 min keeps the version and raises renewed and expires, while the run moved in the past hour;
// an idle run renews nothing, so its item expires.
func TestDirectoryRunRenewalKeepsTheVersion(t *testing.T) {
	env := newTestRunsEnv(t)
	start := env.start(sidecar.DirectoryRunClaimsAuto)
	env.clock.Advance(10 * time.Second)
	first := env.writer.items(t)[0]
	pending := env.clock.PendingTimers()
	if len(pending) != 1 {
		t.Fatalf("timers %v", pending)
	}
	if offset := pending[0].Sub(env.clock.Now()); offset < 55*time.Minute || 65*time.Minute < offset {
		t.Fatalf("the renewal in %s", offset)
	}
	env.clock.Advance(30 * time.Minute)
	env.runs.Moved(start.RunId)
	// the run read untrusted data since: tainted is the writing run's taint at each write
	env.runView.Taint(start.RunId)
	env.clock.AdvanceTo(pending[0])
	items := env.writer.items(t)
	if len(items) != 2 {
		t.Fatalf("%d items after the renewal", len(items))
	}
	renewal := items[1]
	if renewal.GetVersion() != first.GetVersion() || renewal.GetRenewedMillis() <= first.GetRenewedMillis() ||
		renewal.GetExpiresMillis() != renewal.GetRenewedMillis()+sidecar.DirectoryRunExpiry.Milliseconds() || first.GetTainted() || !renewal.GetTainted() {
		t.Fatalf("renewal %v after %v", renewal, first)
	}
	// no move in the next hour: no renewal
	next := env.clock.PendingTimers()
	if len(next) != 1 {
		t.Fatalf("timers %v", next)
	}
	env.clock.AdvanceTo(next[0])
	if items := env.writer.items(t); len(items) != 2 {
		t.Fatalf("an idle run renewed: %d items", len(items))
	}
}

// A run in an evs repo with no live item, or a private marker, announces the repo's id with private true and no
// project or branch; one whose repo is announced names them; and once the repo's marker is read mid-run the item is
// rewritten private, once.
func TestDirectoryRunWhereFollowsTheRepo(t *testing.T) {
	env := newTestRunsEnv(t)
	privateRepo := sidecar.NewId()
	start := env.start(sidecar.DirectoryRunClaimsOff)
	start.RunId = sidecar.NewId()
	start.Claims = sidecar.DirectoryRunClaimsAuto
	start.RepoId = &privateRepo
	if err := env.runs.Started(start); err != nil {
		t.Fatal(err)
	}
	announcedRepo := sidecar.NewId()
	env.repoItems[announcedRepo] = testRunsRepoItem(announcedRepo, false)
	named := *start
	named.RunId = sidecar.NewId()
	named.RepoId = &announcedRepo
	if err := env.runs.Started(&named); err != nil {
		t.Fatal(err)
	}
	env.clock.Advance(10 * time.Second)
	items := env.writer.items(t)
	if len(items) != 2 {
		t.Fatalf("%d items", len(items))
	}
	byRun := map[string]*protocol.Announcement{}
	for _, item := range items {
		byRun[string(item.GetWhat().GetRunId())] = item
	}
	private := byRun[string(start.RunId.Bytes())]
	if !private.GetWhere().GetPrivate() || private.GetWhere().GetProject() != "" || private.GetWhere().GetBranch() != "" ||
		!bytes.Equal(private.GetWhere().GetRepoId(), privateRepo.Bytes()) {
		t.Fatalf("the private repo's run: %v", private.GetWhere())
	}
	shown := byRun[string(named.RunId.Bytes())]
	if shown.GetWhere().GetPrivate() || shown.GetWhere().GetProject() != "example.com/team/app" || shown.GetWhere().GetBranch() != "main" {
		t.Fatalf("the announced repo's run: %v", shown.GetWhere())
	}

	env.repoItems[announcedRepo] = testRunsRepoItem(announcedRepo, true)
	env.runs.Moved(named.RunId)
	env.runs.Moved(named.RunId)
	items = env.writer.items(t)
	if len(items) != 3 {
		t.Fatalf("%d items after the marker", len(items))
	}
	rewritten := items[2]
	if !rewritten.GetWhere().GetPrivate() || rewritten.GetWhere().GetProject() != "" || rewritten.GetVersion() != shown.GetVersion()+1 {
		t.Fatalf("rewritten %v", rewritten)
	}
}

// The end writes the item ended at a raised version and renews nothing after; a withdrawal is a newer entry holding
// only its own fields, after which the run's claims are refused.
func TestDirectoryRunEndAndWithdraw(t *testing.T) {
	env := newTestRunsEnv(t)
	ended := env.start(sidecar.DirectoryRunClaimsAuto)
	withdrawn := env.start(sidecar.DirectoryRunClaimsAuto)
	env.clock.Advance(10 * time.Second)
	if err := env.runs.Ended(ended.RunId); err != nil {
		t.Fatal(err)
	}
	if err := env.runs.Withdraw(withdrawn.RunId); err != nil {
		t.Fatal(err)
	}
	items := env.writer.items(t)
	if len(items) != 4 {
		t.Fatalf("%d items", len(items))
	}
	if items[2].GetState() != uint32(sidecar.DirectoryAnnouncementStateEnded) || items[2].GetVersion() != 2 {
		t.Fatalf("ended %v", items[2])
	}
	withdrawal := items[3]
	if withdrawal.GetState() != uint32(sidecar.DirectoryAnnouncementStateWithdrawn) || withdrawal.GetVersion() != 2 ||
		withdrawal.GetWhat() != nil || withdrawal.GetWhere() != nil || withdrawal.GetWho().GetAgentLabel() != "" {
		t.Fatalf("withdrawal %v", withdrawal)
	}
	runId := withdrawn.RunId
	_, err := env.runs.Coordinate(t.Context(), &sidecar.RecordAppendArgs{Kind: sidecar.RecordKindClaim, RunId: &runId},
		&sidecar.RecordTargets{}, &protocol.CoordinationBody{})
	if !errors.Is(err, sidecar.ErrDirectoryRunsClaimsOff) {
		t.Fatalf("a claim after the withdrawal: %v", err)
	}
	env.clock.Advance(2 * time.Hour)
	if items := env.writer.items(t); len(items) != 4 {
		t.Fatalf("%d items after the end", len(items))
	}
}

// A restart keeps each open run's item: Resume ends the runs that ended meanwhile at a version above the kept one,
// and keeps the rest, which a move renews at their kept version.
func TestDirectoryRunResumeEndsRunsThatEndedMeanwhile(t *testing.T) {
	env := newTestRunsEnv(t)
	gone := env.start(sidecar.DirectoryRunClaimsAuto)
	kept := env.start(sidecar.DirectoryRunClaimsAuto)
	env.clock.Advance(10 * time.Second)
	runId := gone.RunId
	if _, err := env.runs.Coordinate(t.Context(), &sidecar.RecordAppendArgs{Kind: sidecar.RecordKindClaim, RunId: &runId},
		&sidecar.RecordTargets{Paths: []string{"src/"}}, &protocol.CoordinationBody{Text: "the retry path", Targets: []string{"src/"}}); err != nil {
		t.Fatal(err)
	}
	// a restart: the process's timers stop with it, and nothing is in memory
	env.runs.Close()
	env.runs = env.open()
	if err := env.runs.Resume(func(runId sidecar.Id) bool { return runId == gone.RunId }); err != nil {
		t.Fatal(err)
	}
	items := env.writer.items(t)
	last := items[len(items)-1]
	if last.GetState() != uint32(sidecar.DirectoryAnnouncementStateEnded) || last.GetVersion() != 3 || !bytes.Equal(last.GetWhat().GetRunId(), gone.RunId.Bytes()) ||
		len(last.GetClaims()) != 1 {
		t.Fatalf("the resumed end %v", last)
	}
	pending := env.clock.PendingTimers()
	if len(pending) != 1 {
		t.Fatalf("timers %v", pending)
	}
	env.clock.AdvanceTo(pending[0].Add(-time.Minute))
	env.runs.Moved(kept.RunId)
	env.clock.AdvanceTo(pending[0])
	items = env.writer.items(t)
	renewal := items[len(items)-1]
	if !bytes.Equal(renewal.GetWhat().GetRunId(), kept.RunId.Bytes()) || renewal.GetVersion() != 1 {
		t.Fatalf("the kept run's renewal %v", renewal)
	}
}

// A run of projectKey, started on runs under claims auto; its item goes out as its start delay passes.
func testRunsStartIn(t *testing.T, runs *sidecar.DirectoryRuns, projectKey string) *sidecar.DirectoryRunStart {
	t.Helper()
	start := &sidecar.DirectoryRunStart{
		RunId: sidecar.NewId(), Claims: sidecar.DirectoryRunClaimsAuto, ProjectKey: projectKey, AgentLabel: "builder", Harness: "claude",
		Model: "a-model", Title: "fix the retry path", Project: projectKey, Branch: "main",
	}
	if err := runs.Started(start); err != nil {
		t.Fatal(err)
	}
	return start
}

// SetRuns' off withdraws each running item of its project at once, its device's next card leaving it out (§16.11's
// withdraw row), leaves another project's, and, with no harness config writer bound, answers that the value is not kept.
func TestDirectoryClientSetRunsOffWithdraws(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	device := world.format2Device(sidecar.NewId())
	writerId := device.writer.sidecarId
	runs := device.client.Runs()
	defer runs.Close()
	app := testRunsStartIn(t, runs, "example.com/team/app")
	other := testRunsStartIn(t, runs, "example.com/team/other")
	world.clock.Advance(10 * time.Second)
	shown := world.shownRuns(writerId)
	if len(shown) != 2 || shown[app.RunId].GetVersion() != 1 || shown[other.RunId].GetVersion() != 1 {
		t.Fatalf("the runs announced: %v", shown)
	}
	if err := device.client.SetRuns(t.Context(), "example.com/team/app", sidecar.DirectoryRunClaimsOff); !errors.Is(err, sidecar.ErrDirectoryRunsConfigUnavailable) {
		t.Fatalf("SetRuns: %v", err)
	}
	withdrawn := shown[app.RunId]
	shown = world.shownRuns(writerId)
	otherItem := shown[other.RunId]
	if len(shown) != 1 || otherItem == nil || otherItem.GetVersion() != 1 || otherItem.GetState() != uint32(sidecar.DirectoryAnnouncementStateActive) {
		t.Fatalf("the runs once one project's are off: %v", shown)
	}
	// the withdrawn run is no open run of this device's
	if err := device.client.Withdraw(sidecar.Id(withdrawn.GetAnnouncementId())); !errors.Is(err, sidecar.ErrDirectoryItemNone) {
		t.Fatalf("the withdrawn run withdrawn by its id: %v", err)
	}
	// ur directory withdraw <id>: the other project's item by its id; an id no open run holds refused
	if err := device.client.Withdraw(sidecar.Id(otherItem.GetAnnouncementId())); err != nil {
		t.Fatal(err)
	}
	if err := device.client.Withdraw(sidecar.NewId()); !errors.Is(err, sidecar.ErrDirectoryItemNone) {
		t.Fatalf("an unknown id: %v", err)
	}
	if shown := world.shownRuns(writerId); len(shown) != 0 {
		t.Fatalf("after the withdrawal by id: %v", shown)
	}
	device.flush(t)
	if entries := device.entriesAtEvs(t, sidecar.RecordKindAnnounce); len(entries) != 0 {
		t.Fatalf("%d announce entries of runs that ride the device's card", len(entries))
	}
}

// FS-88's I-20 clause: canaries in a prompt past the title's first line, and in what the session did, never appear in
// an entry; only who, what and where do.
func TestDirectoryRunFs88CanariesNeverAnnounced(t *testing.T) {
	env := newTestRunsEnv(t)
	start := env.start(sidecar.DirectoryRunClaimsOff)
	start.RunId = sidecar.NewId()
	start.Claims = sidecar.DirectoryRunClaimsAuto
	start.Title = "fix the retry path\nCANARY-PROMPT-PAST-THE-FIRST-LINE"
	if err := env.runs.Started(start); err != nil {
		t.Fatal(err)
	}
	env.clock.Advance(10 * time.Second)
	env.runs.Moved(start.RunId)
	runId := start.RunId
	if _, err := env.runs.Coordinate(t.Context(), &sidecar.RecordAppendArgs{Kind: sidecar.RecordKindClaim, RunId: &runId},
		&sidecar.RecordTargets{Paths: []string{"src/retry/"}}, &protocol.CoordinationBody{Text: "taking the retry path", Targets: []string{"src/retry/"}}); err != nil {
		t.Fatal(err)
	}
	env.clock.Advance(65 * time.Minute)
	if err := env.runs.Ended(start.RunId); err != nil {
		t.Fatal(err)
	}
	items := env.writer.items(t)
	if len(items) < 3 {
		t.Fatalf("%d items", len(items))
	}
	for _, item := range items {
		encoded, err := proto.Marshal(item)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(encoded, []byte("CANARY")) {
			t.Fatal("a canary reached an entry")
		}
		if title := item.GetWhat().GetTitle(); title != "" && title != "fix the retry path" {
			t.Fatalf("title %q", title)
		}
	}
	if strings.Contains(items[0].GetWhat().GetTitle(), "\n") {
		t.Fatal("a title holds a line break")
	}
	// nothing else of a session can reach the runs: a start carries its who, what and where and nothing more, so a
	// field that could carry a tool's input or output, a touched path or a diff fails here first
	fields := []string{}
	startType := reflect.TypeOf(sidecar.DirectoryRunStart{})
	for i := 0; i < startType.NumField(); i += 1 {
		fields = append(fields, startType.Field(i).Name)
	}
	want := "RunId,Claims,ProjectKey,AgentId,AgentLabel,Harness,Model,Title,RepoId,Project,Branch"
	if strings.Join(fields, ",") != want {
		t.Fatalf("DirectoryRunStart's fields %v, want %s", fields, want)
	}
}

// A run a directory admin erased while it still runs (QD-1144), on format 2's carrier through the device's own client:
// the next card, its return, written as another run starts, leaves it out though the carrier hands it, and carries the
// run it kept two above. The run writer then meets the card writer's journal before it writes: a claim on the erased run
// is refused, the renewal after both runs moved renews the kept one at its version and writes nothing of the erased
// one, and the erased run's end writes nothing and forgets it.
func TestDirectoryRunModeratedIsAnnouncedNoMore(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	device := world.format2Device(sidecar.NewId())
	writerId := device.writer.sidecarId
	runs := device.client.Runs()
	erasedRunId := world.startRun(device.client, "ship the launch plan")
	keptRunId := world.startRun(device.client, "tidy the changelog")
	shown := world.shownRuns(writerId)
	erased, kept := shown[erasedRunId], shown[keptRunId]
	if erased == nil || kept == nil || erased.GetVersion() != 1 || kept.GetVersion() != 1 {
		t.Fatalf("the runs before the erasure: %v", shown)
	}
	world.eraseFromCard(writerId, sidecar.Id(erased.GetAnnouncementId()), 1)
	device.mustSync(t)

	startedRunId := world.startRun(device.client, "review the loader")
	shown = world.shownRuns(writerId)
	if len(shown) != 2 || shown[erasedRunId] != nil || shown[keptRunId].GetVersion() != 3 || shown[startedRunId].GetVersion() != 3 {
		t.Fatalf("the runs after the return: %v", shown)
	}

	writes := world.counts().CardWrites
	if _, err := testRunsClaim(t, runs, erasedRunId, []string{"src/launch"}, 0); !errors.Is(err, sidecar.ErrDirectoryRunModerated) || !errors.Is(err, sidecar.ErrDirectoryRunUnknown) {
		t.Fatalf("a claim on the erased run: %v", err)
	}
	if world.counts().CardWrites != writes {
		t.Fatal("a refused claim wrote a card")
	}
	// the renewal is due an hour after the first announcement, within the jitter: every run moves inside the hour
	// before it
	jitter := sidecar.DefaultSidecarSettings().Directory.RenewJitter
	world.clock.Advance(sidecar.DefaultDirectoryRunsSettings().RenewInterval - 2*jitter)
	for _, runId := range []sidecar.Id{erasedRunId, keptRunId, startedRunId} {
		runs.Moved(runId)
	}
	world.clock.Advance(4 * jitter)
	if world.counts().CardWrites == writes {
		t.Fatal("no renewal was written")
	}
	shown = world.shownRuns(writerId)
	if len(shown) != 2 || shown[erasedRunId] != nil || shown[keptRunId].GetVersion() != 3 || shown[keptRunId].GetRenewedMillis() <= kept.GetRenewedMillis() {
		t.Fatalf("the runs after the renewal: %v", shown)
	}

	writes = world.counts().CardWrites
	if err := runs.Ended(erasedRunId); err != nil {
		t.Fatalf("the erased run's end: %v", err)
	}
	if world.counts().CardWrites != writes {
		t.Fatal("the erased run's end wrote a card")
	}
	if _, err := testRunsClaim(t, runs, erasedRunId, []string{"src/launch"}, 0); !errors.Is(err, sidecar.ErrDirectoryRunUnknown) || errors.Is(err, sidecar.ErrDirectoryRunModerated) {
		t.Fatalf("a claim on the erased run once it ended: %v", err)
	}
	runs.Close()
}

// A restart of the daemon after the return brings the erased run back by no path: the restarted client's carrier seeds
// from the card put last, its run writer meets the journal and keeps the run as erased, so a claim on it is refused and
// its withdrawal has nothing left to do, and the next run's card carries the kept and the started runs at their raised
// versions beside it, reading the erasure set no more.
func TestDirectoryRunModeratedStaysOutAcrossARestart(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	device := world.format2Device(sidecar.NewId())
	writerId := device.writer.sidecarId
	erasedRunId := world.startRun(device.client, "ship the launch plan")
	keptRunId := world.startRun(device.client, "tidy the changelog")
	world.eraseFromCard(writerId, sidecar.Id(world.shownRuns(writerId)[erasedRunId].GetAnnouncementId()), 1)
	device.mustSync(t)
	startedRunId := world.startRun(device.client, "review the loader")
	reads := world.counts().ErasedReads

	restarted := world.restartClient(device)
	runs := restarted.Runs()
	if err := runs.Resume(func(runId sidecar.Id) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if _, err := testRunsClaim(t, runs, erasedRunId, []string{"src/launch"}, 0); !errors.Is(err, sidecar.ErrDirectoryRunModerated) {
		t.Fatalf("a claim on the erased run after the restart: %v", err)
	}
	if err := restarted.Withdraw(sidecar.Id(world.shownRuns(writerId)[keptRunId].GetAnnouncementId())); err != nil {
		t.Fatalf("a withdrawal of the kept run: %v", err)
	}
	if err := runs.Withdraw(erasedRunId); err != nil {
		t.Fatalf("a withdrawal of the erased run: %v", err)
	}
	nextRunId := world.startRun(restarted, "write the release notes")
	shown := world.shownRuns(writerId)
	if len(shown) != 2 || shown[erasedRunId] != nil || shown[keptRunId] != nil || shown[startedRunId].GetVersion() != 3 || shown[nextRunId].GetVersion() != 3 {
		t.Fatalf("the runs after the restart: %v", shown)
	}
	if world.counts().ErasedReads != reads {
		t.Fatal("a card after the restart read the erasure set again")
	}
	runs.Close()
}

// A claim made while the directory cannot be reached is kept as it was written, through a restart, and the first sync
// that reaches the directory writes it once. Any other failure is the caller's.
func TestDirectoryRunClaimOutlastsAnOutage(t *testing.T) {
	for _, away := range []error{
		&sidecar.RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE},
		&net.OpError{Op: "dial", Net: "tcp", Err: errors.New("the device has no network")},
	} {
		env := newTestRunsEnv(t)
		start := env.start(sidecar.DirectoryRunClaimsAuto)
		env.clock.Advance(10 * time.Second)
		refused := &sidecar.RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE}
		env.writer.appendErr = refused
		if _, err := testRunsClaim(t, env.runs, start.RunId, []string{"src/billing"}, 0); !errors.Is(err, refused) {
			t.Fatalf("a claim the directory refuses: %v", err)
		}
		env.writer.appendErr = away
		claim, err := testRunsClaim(t, env.runs, start.RunId, []string{"src/launch"}, 0)
		if err != nil || !claim.Spooled || claim.AnnouncementId == nil {
			t.Fatalf("a claim while the directory is away (%v): %+v %v", away, claim, err)
		}
		owed := env.writer.refused
		if err := env.runs.Reconcile(); !errors.Is(err, away) {
			t.Fatalf("a sync while the directory is away: %v", err)
		}
		env.runs.Close()
		env.runs = env.open()
		env.clock.Advance(time.Minute)
		env.writer.appendErr = nil
		for range 2 {
			if err := env.runs.Reconcile(); err != nil {
				t.Fatal(err)
			}
		}
		if items := env.writer.items(t); len(items) != 2 || owed.GetVersion() != claim.Version || !proto.Equal(owed, items[1]) {
			t.Fatalf("the directory took %d items after the outage, want the start and the claim as it was written", len(items))
		}
	}
}

// A failed withdrawal survives a process restart with its original bytes and is delivered once.
func TestDirectoryRunResumesFailedWithdrawal(t *testing.T) {
	env := newTestRunsEnv(t)
	start := env.start(sidecar.DirectoryRunClaimsAuto)
	env.clock.Advance(10 * time.Second)
	env.writer.appendErr = errors.New("writer unavailable")
	if err := env.runs.Withdraw(start.RunId); !errors.Is(err, env.writer.appendErr) {
		t.Fatalf("withdraw: %v", err)
	}
	owed := env.writer.refused
	env.runs.Close()
	env.runs = env.open()
	env.clock.Advance(time.Minute)
	env.writer.appendErr = nil
	if err := env.runs.Resume(nil); err != nil {
		t.Fatal(err)
	}
	if err := env.runs.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if items := env.writer.items(t); len(items) != 2 || owed == nil || !proto.Equal(owed, items[1]) {
		t.Fatalf("recovered %d items, wanted the original withdrawal", len(items))
	}
}

// Held runs are never announced, whatever their session's claims value, and one that an earlier process announced is
// renewed no more.
func TestDirectoryRunsHeldAnnounceNothing(t *testing.T) {
	env := newTestRunsEnv(t)
	env.start(sidecar.DirectoryRunClaimsAuto)
	env.clock.Advance(10 * time.Second)
	if items := env.writer.items(t); len(items) != 1 {
		t.Fatalf("%d items before runs are held", len(items))
	}
	env.runs.Close()
	env.held = true
	env.runs = env.open()
	env.start(sidecar.DirectoryRunClaimsAuto)
	env.start(sidecar.DirectoryRunClaimsPrompt)
	for range 4 {
		env.clock.Advance(time.Hour)
		if err := env.runs.Reconcile(); err != nil {
			t.Fatal(err)
		}
	}
	if items := env.writer.items(t); len(items) != 1 {
		t.Fatalf("%d items once runs are held", len(items))
	}
}

// A session is shown by its person alone: also while runs are held, with its name, its harness and its agent and nothing
// of its work. It is announced again only by showing it again, and hidden it is gone.
func TestDirectoryRunShownByItsPerson(t *testing.T) {
	env := newTestRunsEnv(t)
	env.runs.Close()
	env.held = true
	env.runs = env.open()
	agentId, repoId := sidecar.NewId(), sidecar.NewId()
	start := &sidecar.DirectoryRunStart{RunId: sidecar.NewId(), AgentId: &agentId, Title: "notes", Harness: "ur",
		AgentLabel: "a private label", Model: "a-private-model", ProjectKey: "example.com/private", Project: "example.com/private", Branch: "private", RepoId: &repoId}
	env.runView.StartRun(start.RunId)
	if err := env.runs.Started(start); err != nil {
		t.Fatal(err)
	}
	env.clock.Advance(time.Hour)
	if items := env.writer.items(t); len(items) != 0 {
		t.Fatalf("%d items of a run nobody showed", len(items))
	}
	if err := env.runs.Show(start); err != nil {
		t.Fatal(err)
	}
	items := env.writer.items(t)
	if len(items) != 1 {
		t.Fatalf("%d items once it is shown", len(items))
	}
	text := items[0].String()
	if items[0].GetWhat().GetTitle() != "notes" || items[0].GetWho().GetHarness() != "ur" || !bytes.Equal(items[0].GetWho().GetAgentId(), agentId.Bytes()) ||
		strings.Contains(text, "private") || len(items[0].GetWhere().GetRepoId()) != 0 {
		t.Fatalf("it is shown as %s", text)
	}
	if shown, err := env.runs.ShownRuns(); err != nil || len(shown) != 1 || shown[0].AgentId != agentId || shown[0].RunId != start.RunId {
		t.Fatalf("the shown runs are %+v, %v", shown, err)
	}
	// the session goes on working, which says nothing new of it, and nothing renews it by itself
	if err := env.runs.Started(start); err != nil {
		t.Fatal(err)
	}
	env.clock.Advance(3 * time.Hour)
	if err := env.runs.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if items = env.writer.items(t); len(items) != 1 {
		t.Fatalf("%d items though nobody showed it again", len(items))
	}
	renamed := *start
	renamed.Title = "drafts"
	if err := env.runs.Show(&renamed); err != nil {
		t.Fatal(err)
	}
	if items = env.writer.items(t); len(items) != 2 || items[1].GetWhat().GetTitle() != "drafts" || items[1].GetVersion() <= items[0].GetVersion() {
		t.Fatalf("under its new name it is %+v", items)
	}
	if err := env.runs.Hide(agentId); err != nil {
		t.Fatal(err)
	}
	items = env.writer.items(t)
	if len(items) != 3 || items[2].GetState() != uint32(sidecar.DirectoryAnnouncementStateWithdrawn) {
		t.Fatalf("hidden it is %+v", items)
	}
	if shown, err := env.runs.ShownRuns(); err != nil || len(shown) != 0 {
		t.Errorf("%d runs are shown after it was hidden: %v", len(shown), err)
	}
	if err := env.runs.Hide(agentId); err != nil || len(env.writer.items(t)) != 3 {
		t.Errorf("hidden twice: %v", err)
	}
	// shown again it is a new item
	if err := env.runs.Show(start); err != nil {
		t.Fatal(err)
	}
	if items = env.writer.items(t); len(items) != 4 || bytes.Equal(items[3].GetAnnouncementId(), items[0].GetAnnouncementId()) {
		t.Errorf("shown again it is %+v", items[len(items)-1])
	}
}

// A runs config that takes no value.
type testRunsConfigRefusing struct {
	err error
}

// The test's refusal of the value.
func (self *testRunsConfigRefusing) SetMemberClaims(ctx context.Context, projectKey string, claims sidecar.DirectoryRunClaims) error {
	return self.err
}

// SetRuns at off withdraws the project's run before its value is kept, and says why the value was not.
func TestDirectoryClientSetRunsSaysWhyNoValueIsKept(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	writer := world.memberWriter(sidecar.NewId())
	world.publish()
	refused := errors.New("a synthetic device that writes no harness config")
	device := world.deviceWith(writer, &testDirectoryClientOptions{runsConfig: &testRunsConfigRefusing{err: refused}})
	world.cards.RaiseFormat(world.directoryId)
	device.mustSync(t)
	runs := device.client.Runs()
	defer runs.Close()
	start := testRunsStartIn(t, runs, "example.com/team/app")
	world.clock.Advance(10 * time.Second)
	if shown := world.shownRuns(writer.sidecarId); len(shown) != 1 || shown[start.RunId] == nil {
		t.Fatalf("the run announced: %v", shown)
	}
	err := device.client.SetRuns(t.Context(), "", sidecar.DirectoryRunClaimsOff)
	if !errors.Is(err, sidecar.ErrDirectoryRunsConfigUnavailable) || !errors.Is(err, refused) {
		t.Fatalf("SetRuns: %v", err)
	}
	if shown := world.shownRuns(writer.sidecarId); len(shown) != 0 {
		t.Fatalf("the run once every project's are off: %v", shown)
	}
}

// A run withdrawn, by its id or by its project's off, before its start delay passed is never announced, and what the
// lifecycle tells of it later, a title under the value its session started with, announces it no more either.
func TestDirectoryRunWithdrawnBeforeItsStartIsNeverAnnounced(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	device := world.format2Device(sidecar.NewId())
	writerId := device.writer.sidecarId
	runs := device.client.Runs()
	defer runs.Close()
	withdrawn := testRunsStartIn(t, runs, "example.com/team/app")
	if err := runs.Withdraw(withdrawn.RunId); err != nil {
		t.Fatal(err)
	}
	opted := testRunsStartIn(t, runs, "example.com/team/app")
	if err := device.client.WithdrawRuns(opted.ProjectKey); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(10 * time.Second)
	for _, start := range []*sidecar.DirectoryRunStart{withdrawn, opted} {
		titled := *start
		titled.Title = "review the launch plan"
		if err := runs.Started(&titled); err != nil {
			t.Fatal(err)
		}
		runs.Moved(start.RunId)
	}
	world.clock.Advance(10 * time.Second)
	if _, err := testRunsClaim(t, runs, withdrawn.RunId, []string{"src/billing"}, 0); err == nil {
		t.Fatal("a claim announced a withdrawn run")
	}
	if shown := world.shownRuns(writerId); len(shown) != 0 {
		t.Fatalf("a withdrawn run was announced: %v", shown)
	}
	// the device announces another run of the project
	again := testRunsStartIn(t, runs, "example.com/team/app")
	world.clock.Advance(10 * time.Second)
	if shown := world.shownRuns(writerId); len(shown) != 1 || shown[again.RunId] == nil {
		t.Fatalf("a run started after them: %v", shown)
	}
}

// The person's withdrawal of a run outlasts the run's idle end and the daemon: a session that moves again, or starts
// again after a restart, does not announce the run anew. Another run of the project is announced as before.
func TestDirectoryRunWithdrawalOutlastsTheRunsEnd(t *testing.T) {
	env := newTestRunsEnv(t)
	start := env.start(sidecar.DirectoryRunClaimsAuto)
	env.clock.Advance(10 * time.Second)
	if err := env.runs.Withdraw(start.RunId); err != nil {
		t.Fatal(err)
	}
	early := env.start(sidecar.DirectoryRunClaimsAuto)
	if err := env.runs.Withdraw(early.RunId); err != nil {
		t.Fatal(err)
	}
	again := func(when string) {
		t.Helper()
		for _, run := range []*sidecar.DirectoryRunStart{start, early} {
			restated := *run
			if err := env.runs.Started(&restated); err != nil {
				t.Fatalf("%s: %v", when, err)
			}
			env.runs.Moved(run.RunId)
		}
		env.clock.Advance(10 * time.Second)
		items := env.writer.items(t)
		if len(items) != 2 || items[1].GetState() != uint32(sidecar.DirectoryAnnouncementStateWithdrawn) {
			t.Fatalf("%s: the items %v", when, items)
		}
	}
	again("while the run is held")
	env.runs.Close()
	env.runs = env.open()
	again("after a restart")
	for range 2 {
		for _, run := range []*sidecar.DirectoryRunStart{start, early} {
			if err := env.runs.Ended(run.RunId); err != nil {
				t.Fatal(err)
			}
		}
		again("after the run's idle end")
	}
	for _, run := range []*sidecar.DirectoryRunStart{start, early} {
		if err := env.runs.Ended(run.RunId); err != nil {
			t.Fatal(err)
		}
	}
	env.runs.Close()
	env.runs = env.open()
	again("after its end and a restart")

	other := env.start(sidecar.DirectoryRunClaimsAuto)
	env.clock.Advance(10 * time.Second)
	if items := env.writer.items(t); len(items) != 3 || !bytes.Equal(items[2].GetWhat().GetRunId(), other.RunId.Bytes()) {
		t.Fatalf("another run of the project: %v", items)
	}
}

// An open run whose session starts again under off is withdrawn at once rather than kept with its old title, and once
// that session ended the run is announced afresh when one starts under auto.
func TestDirectoryRunStartedAgainUnderOffIsWithdrawn(t *testing.T) {
	env := newTestRunsEnv(t)
	start := env.start(sidecar.DirectoryRunClaimsAuto)
	env.clock.Advance(10 * time.Second)
	env.runs.Close()
	env.runs = env.open()
	off := &sidecar.DirectoryRunStart{RunId: start.RunId, Claims: sidecar.DirectoryRunClaimsOff, ProjectKey: start.ProjectKey}
	for range 2 {
		if err := env.runs.Started(off); err != nil {
			t.Fatal(err)
		}
	}
	items := env.writer.items(t)
	if len(items) != 2 || items[1].GetState() != uint32(sidecar.DirectoryAnnouncementStateWithdrawn) || items[1].GetVersion() != 2 ||
		!bytes.Equal(items[1].GetAnnouncementId(), items[0].GetAnnouncementId()) || items[1].GetWhat().GetTitle() != "" {
		t.Fatalf("the items under off: %v", items)
	}
	if err := env.runs.Ended(start.RunId); err != nil {
		t.Fatal(err)
	}
	resumed := *start
	if err := env.runs.Started(&resumed); err != nil {
		t.Fatal(err)
	}
	env.clock.Advance(10 * time.Second)
	if items := env.writer.items(t); len(items) != 3 || items[2].GetState() != uint32(sidecar.DirectoryAnnouncementStateActive) ||
		bytes.Equal(items[2].GetAnnouncementId(), items[0].GetAnnouncementId()) {
		t.Fatalf("the items under auto again: %v", items)
	}
}

// A run open across a restart of the daemon keeps renewing once it moves, with no start of its own: it is not left to
// expire while its session works on.
func TestDirectoryRunRenewsAfterARestart(t *testing.T) {
	env := newTestRunsEnv(t)
	start := env.start(sidecar.DirectoryRunClaimsAuto)
	env.clock.Advance(10 * time.Second)
	env.runs.Close()
	env.runs = env.open()
	if pending := env.clock.PendingTimers(); len(pending) != 0 {
		t.Fatalf("timers before the run moves: %v", pending)
	}
	env.runs.Moved(start.RunId)
	pending := env.clock.PendingTimers()
	if len(pending) != 1 {
		t.Fatalf("timers once the run moved: %v", pending)
	}
	env.clock.Advance(30 * time.Minute)
	env.runs.Moved(start.RunId)
	env.clock.AdvanceTo(pending[0])
	items := env.writer.items(t)
	if len(items) != 2 || items[1].GetVersion() != items[0].GetVersion() || items[1].GetRenewedMillis() <= items[0].GetRenewedMillis() {
		t.Fatalf("the renewal: %v", items)
	}
}

// A run whose session went under off and starts again under auto with no end of its session between, as when the daemon
// restarts twice in one, is announced afresh under another id, not left out for as long as the session goes on; its first
// item stays withdrawn, and only the new one is kept.
func TestDirectoryRunWithdrawnByAStartIsAnnouncedAgainWithNoEndBetween(t *testing.T) {
	env := newTestRunsEnv(t)
	start := env.start(sidecar.DirectoryRunClaimsAuto)
	env.clock.Advance(10 * time.Second)
	restart := func() {
		env.runs.Close()
		env.runs = env.open()
	}
	restart()
	off := &sidecar.DirectoryRunStart{RunId: start.RunId, Claims: sidecar.DirectoryRunClaimsOff, ProjectKey: start.ProjectKey}
	if err := env.runs.Started(off); err != nil {
		t.Fatal(err)
	}
	if items := env.writer.items(t); len(items) != 2 || items[1].GetState() != uint32(sidecar.DirectoryAnnouncementStateWithdrawn) {
		t.Fatalf("the items under off: %v", items)
	}
	restart()
	// another session first: the env's random ids begin anew with each open, and no two items share one
	env.start(sidecar.DirectoryRunClaimsPrompt)
	again := *start
	if err := env.runs.Started(&again); err != nil {
		t.Fatal(err)
	}
	env.clock.Advance(10 * time.Second)
	items := env.writer.items(t)
	if len(items) != 3 {
		t.Fatalf("the items under auto again: %v", items)
	}
	if fresh := items[2]; fresh.GetState() != uint32(sidecar.DirectoryAnnouncementStateActive) || fresh.GetVersion() != 1 ||
		bytes.Equal(fresh.GetAnnouncementId(), items[0].GetAnnouncementId()) || fresh.GetWhat().GetTitle() != start.Title {
		t.Fatalf("the run's new item: %v", fresh)
	}
	if kept, err := env.files.Root().List("runs/"); err != nil || len(kept) != 1 {
		t.Fatalf("the kept items: %v, %v", kept, err)
	}
	restart()
	if err := env.runs.Ended(start.RunId); err != nil {
		t.Fatal(err)
	}
	if items := env.writer.items(t); len(items) != 4 || items[3].GetState() != uint32(sidecar.DirectoryAnnouncementStateEnded) ||
		!bytes.Equal(items[3].GetAnnouncementId(), items[2].GetAnnouncementId()) {
		t.Fatalf("the run's end: %v", items)
	}
}

// A run that ended, or went under off, while the directory was away, and whose session started again before that was
// written, is announced afresh once the directory is back: after the end of its first item, under another id and once. One
// that ended again meanwhile is not.
func TestDirectoryRunStartedAgainWhileItsEndIsOwed(t *testing.T) {
	away := &sidecar.RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE}
	for name, leave := range map[string]func(env *testRunsEnv, start *sidecar.DirectoryRunStart) error{
		"ended": func(env *testRunsEnv, start *sidecar.DirectoryRunStart) error { return env.runs.Ended(start.RunId) },
		"under off": func(env *testRunsEnv, start *sidecar.DirectoryRunStart) error {
			return env.runs.Started(&sidecar.DirectoryRunStart{RunId: start.RunId, Claims: sidecar.DirectoryRunClaimsOff, ProjectKey: start.ProjectKey})
		},
	} {
		for _, endsAgain := range []bool{false, true} {
			env := newTestRunsEnv(t)
			start := env.start(sidecar.DirectoryRunClaimsAuto)
			env.clock.Advance(10 * time.Second)
			env.writer.appendErr = away
			if err := leave(env, start); !errors.Is(err, away) {
				t.Fatalf("%s while the directory is away: %v", name, err)
			}
			again := *start
			if err := env.runs.Started(&again); err != nil {
				t.Fatal(err)
			}
			if endsAgain {
				if err := env.runs.Ended(start.RunId); !errors.Is(err, away) {
					t.Fatalf("%s, and ended again while the directory is away: %v", name, err)
				}
			}
			env.runs.Moved(start.RunId)
			env.clock.Advance(time.Minute)
			if items := env.writer.items(t); len(items) != 1 {
				t.Fatalf("%s: %d items while the directory is away", name, len(items))
			}
			env.writer.appendErr = nil
			for range 2 {
				if err := env.runs.Reconcile(); err != nil {
					t.Fatal(err)
				}
				env.clock.Advance(10 * time.Second)
			}
			items := env.writer.items(t)
			want := 3
			if endsAgain {
				want = 2
			}
			if len(items) != want {
				t.Fatalf("%s, ended again %t: %d items once the directory is back, want %d", name, endsAgain, len(items), want)
			}
			if last := items[1]; last.GetState() == uint32(sidecar.DirectoryAnnouncementStateActive) || !bytes.Equal(last.GetAnnouncementId(), items[0].GetAnnouncementId()) {
				t.Errorf("%s: the first item's end: %v", name, last)
			}
			if endsAgain {
				continue
			}
			if fresh := items[2]; fresh.GetState() != uint32(sidecar.DirectoryAnnouncementStateActive) || fresh.GetVersion() != 1 ||
				bytes.Equal(fresh.GetAnnouncementId(), items[0].GetAnnouncementId()) || fresh.GetWhat().GetTitle() != start.Title {
				t.Errorf("%s: the run's new item: %v", name, fresh)
			}
		}
	}
}

// A withdrawn item that a release before kept, which did not say whose withdrawal it was, holds its run back as the
// person's own does: an update of ur announces nothing that its person took away.
func TestDirectoryRunWithdrawalOfAnEarlierReleaseHoldsTheRunBack(t *testing.T) {
	env := newTestRunsEnv(t)
	start := env.start(sidecar.DirectoryRunClaimsAuto)
	env.clock.Advance(10 * time.Second)
	if err := env.runs.Withdraw(start.RunId); err != nil {
		t.Fatal(err)
	}
	env.runs.Close()
	store := env.files.Root()
	kept, err := store.List("runs/")
	if err != nil || len(kept) != 1 {
		t.Fatalf("the kept items: %v, %v", kept, err)
	}
	reader, err := store.Open(kept[0].Name)
	if err != nil {
		t.Fatal(err)
	}
	content, err := io.ReadAll(reader)
	reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	document, run := map[string]json.RawMessage{}, map[string]json.RawMessage{}
	if err := errors.Join(json.Unmarshal(content, &document), json.Unmarshal(document["run"], &run)); err != nil {
		t.Fatal(err)
	}
	if _, told := run["withdrawn"]; !told {
		t.Fatalf("the kept item says nothing of whose withdrawal it is: %s", content)
	}
	delete(run, "withdrawn")
	if document["run"], err = json.Marshal(run); err != nil {
		t.Fatal(err)
	}
	if content, err = json.Marshal(document); err != nil {
		t.Fatal(err)
	}
	writer, err := store.Create(kept[0].Name)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}

	env.runs = env.open()
	for _, when := range []string{"after the update", "after the run's idle end", "after another"} {
		again := *start
		if err := env.runs.Started(&again); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		env.runs.Moved(start.RunId)
		env.clock.Advance(10 * time.Second)
		if items := env.writer.items(t); len(items) != 2 || items[1].GetState() != uint32(sidecar.DirectoryAnnouncementStateWithdrawn) {
			t.Fatalf("%s: the items %v", when, items)
		}
		if err := env.runs.Ended(start.RunId); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
	}
}
