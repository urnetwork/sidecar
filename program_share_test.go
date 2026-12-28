//go:build !js && !ios_extension && !sidecar_http

package sidecar_test

// Program shares (program_share.go, program_share_link.go, program_share_daemon.go) over a member's vault in the test
// record world, a gate that is pending until approved and then runs the effect under the use's spend, as §16.6's spend
// runs it, and a source whose frozen file is the real unsigned .agentx writer's.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var errTestShareAnswerLost = errors.New("the gate's answer was lost")

// A gate as a share test sees it: pending until approved, then the effect run under the use's spend and effect key;
// with lose, the effect runs and its answer is lost on the way back.
type testShareGate struct {
	approved   bool
	lose       bool
	approvalId sidecar.Id
	presented  []*sidecar.SidecarAction
	effectKey  []byte
}

// The gate's answer to one presentation of action, the person's own act, with no run or agent.
func (self *testShareGate) authorize(ctx context.Context, action *sidecar.SidecarAction, decision *bridge.Signed) error {
	self.presented = append(self.presented, action)
	if action.Kind != sidecar.SidecarActionProgramShare || action.RunId != nil || action.AgentId != nil || decision != nil {
		return sidecar.ErrSidecarActionInvalid
	}
	if !self.approved {
		return &sidecar.ApprovalPendingError{ApprovalId: self.approvalId}
	}
	actionId := sidecar.ApprovalActionId(self.approvalId, action.Canonical)
	effectKey := sidecar.ApprovalEffectKey(self.approvalId, actionId)
	self.effectKey = effectKey[:]
	ref, err := action.Effect.Run(self.spend(ctx, action.Canonical), bytes.Clone(self.effectKey))
	if self.lose {
		return errTestShareAnswerLost
	}
	switch {
	case err == nil:
		action.Outcome = &sidecar.SidecarOutcome{State: sidecar.ApprovalOutcomeDone, EffectRef: ref}
	case errors.Is(err, sidecar.ErrSidecarEffectNotDone):
		action.Outcome = &sidecar.SidecarOutcome{State: sidecar.ApprovalOutcomeNotDone, Err: err}
	default:
		action.Outcome = &sidecar.SidecarOutcome{State: sidecar.ApprovalOutcomeUncertain, Err: err}
	}
	return nil
}

// ctx under the spend of the approval's use of canonical.
func (self *testShareGate) spend(ctx context.Context, canonical []byte) context.Context {
	return sidecar.WithApprovalSpendForTest(ctx, &sidecar.ApprovalSpend{ApprovalId: self.approvalId, Action: bytes.Clone(canonical)})
}

// A member's vault holding the program a share test shares, the sharing device's record, and its shares.
type testShareWorld struct {
	t       *testing.T
	records *testRecordWorld
	device  *testRecordDevice
	gate    *testShareGate
	record  *sidecar.SidecarRecord
	store   *sidecar.ProgramStore
	program *sidecar.Program
	// what the source reports
	removed   map[string]int
	host      string
	genesis   []byte
	serving   *sidecar.ProgramCommunityServing
	policy    protocol.ProgramsShareMode
	policyErr error
	// the frozen file's created time
	created time.Time
	body    *sidecar.RecordBodySettings
	shares  *sidecar.ProgramShares
	// how often the shares said that one was made
	madeCount int
}

// A world whose program has two agents and an edge, observed as a Prompt's first version, under anyone.
func newTestShareWorld(t *testing.T) *testShareWorld {
	t.Helper()
	records := newTestRecordWorld(t)
	device, _ := records.eraserDevice() // its person may erase from the vault
	world := newTestShareDevice(t, records, device)
	program := testVaultProgram()
	program.Agents = append(program.Agents, sidecar.ProgramAgent{Spec: sidecar.HarnessAgentSpec{
		Name: "helper", Model: "example-model", Profile: sidecar.HarnessProfileLocal, Instructions: "Help with the example.\n",
	}, Role: "Helper"})
	program.Edges = []sidecar.ProgramEdge{{From: "entry", To: "helper", Kind: sidecar.ProgramEdgeLaunches}}
	program.Description = "Reviews an example each week."
	world.program = program
	records.clock.Advance(time.Second)
	ref := testPutVaultProgram(t, world.store, program, nil, sidecar.RecordSourceObserved)
	if err := world.record.Land(t.Context(), []*sidecar.RecordEntryRef{ref}); err != nil {
		t.Fatal(err)
	}
	return world
}

// The shares of device, one of records' member's, with no program yet.
func newTestShareDevice(t *testing.T, records *testRecordWorld, device *testRecordDevice) *testShareWorld {
	t.Helper()
	world := &testShareWorld{
		t: t, records: records, device: device, gate: &testShareGate{approvalId: sidecar.NewId()},
		removed: map[string]int{}, host: "programs-xzc4wjqf",
		serving: &sidecar.ProgramCommunityServing{Readers: []*sidecar.ProgramCommunityReader{}, Warning: sidecar.ProgramCommunityServingNone},
		policy:  protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE,
		created: time.Date(2026, time.December, 2, 0, 0, 0, 0, time.UTC),
		body:    sidecar.DefaultRecordBodySettings(),
	}
	world.record = world.device.open()
	world.store = testOpenProgramStore(t, world.record)
	world.open()
	return world
}

// A new life of the device's shares over its record, with the world's settings as they are now.
func (self *testShareWorld) open() {
	self.t.Helper()
	shares, err := sidecar.NewProgramShares(&sidecar.ProgramSharesArgs{
		Record:    func() (*sidecar.SidecarRecord, error) { return self.record, nil },
		Authorize: self.gate.authorize,
		Source:    self.source,
		Policy: func() (protocol.ProgramsShareMode, error) {
			return self.policy, self.policyErr
		},
		Made:  func() { self.madeCount += 1 },
		Clock: self.records.clock,
		Body:  self.body,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.shares = shares
}

// The share's source: the world's program as the scans left it, and its real frozen file.
func (self *testShareWorld) source(ctx context.Context, programId sidecar.Id, daemon bool) (*sidecar.ProgramShareSource, error) {
	if programId != self.program.Id {
		return nil, sidecar.ErrProgramNotFound
	}
	program := *self.program
	created := self.created
	return &sidecar.ProgramShareSource{
		Program: &program, Removed: maps.Clone(self.removed), Host: self.host, StoreGenesis: self.genesis, Zone: "net.example", Serving: self.serving,
		Write: func(ctx context.Context, output io.Writer) error {
			return sidecar.ProgramShareArchiveForTest(ctx, &program, created, output)
		},
	}, nil
}

// The frozen file the world's program renders to.
func (self *testShareWorld) archive() []byte {
	self.t.Helper()
	var archive bytes.Buffer
	if err := sidecar.ProgramShareArchiveForTest(self.t.Context(), self.program, self.created, &archive); err != nil {
		self.t.Fatal(err)
	}
	return archive.Bytes()
}

// The review of the world's program, which must build.
func (self *testShareWorld) review() *sidecar.ProgramShareReview {
	self.t.Helper()
	sheet, err := self.shares.Review(self.t.Context(), &sidecar.ProgramShareArgs{ProgramId: self.program.Id}, true)
	if err != nil {
		self.t.Fatal(err)
	}
	return sheet
}

// sheet filed and approved, the share written.
func (self *testShareWorld) approve(sheet *sidecar.ProgramShareReview) *sidecar.ProgramShareResult {
	self.t.Helper()
	self.gate.approved = true
	result, err := self.shares.Share(self.t.Context(), sheet.ReviewId, true)
	if err != nil || result.State != sidecar.ProgramShareStateShared {
		self.t.Fatalf("the approved share: %+v, %v", result, err)
	}
	return result
}

// Every kind-60 version the vault holds once everything journaled is pushed, with its read entry.
func (self *testShareWorld) versions() ([]*sidecar.RecordReadEntry, []*protocol.ProgramShareBody) {
	self.t.Helper()
	ctx := self.t.Context()
	if err := self.record.Flush(ctx); err != nil {
		self.t.Fatal(err)
	}
	reader := self.record.Reader()
	if err := reader.Sync(ctx, self.records.vaultId); err != nil {
		self.t.Fatal(err)
	}
	entries, _ := reader.EntriesOfKinds(self.records.vaultId, 0, sidecar.RecordKindProgramShare)
	bodies := []*protocol.ProgramShareBody{}
	for _, entry := range entries {
		body := &protocol.ProgramShareBody{}
		if err := proto.Unmarshal(entry.Body, body); err != nil {
			self.t.Fatal(err)
		}
		bodies = append(bodies, body)
	}
	return entries, bodies
}

// The file the pieces body names hold, joined in their order, each piece checked against the body.
func (self *testShareWorld) file(body *protocol.ProgramShareBody) []byte {
	self.t.Helper()
	// a piece's body is filed apart and fetched on demand, as a serving device fetches it
	reader := self.record.Reader()
	if _, err := reader.FetchBodies(self.t.Context(), self.records.vaultId, func(entry *sidecar.RecordReadEntry) bool {
		return entry.Kind() == sidecar.RecordKindSessionBlob
	}); err != nil {
		self.t.Fatal(err)
	}
	entries, _ := reader.EntriesOfKinds(self.records.vaultId, 0, sidecar.RecordKindSessionBlob)
	byId := map[sidecar.Id]*sidecar.RecordReadEntry{}
	for _, entry := range entries {
		byId[entry.EntryId] = entry
	}
	var file bytes.Buffer
	for index, id := range body.GetBlobEntryIds() {
		entry := byId[sidecar.Id(id)]
		if entry == nil {
			self.t.Fatalf("piece %d is not in the vault", index)
		}
		if len(entry.Header.Header.GetRunId()) != 0 {
			self.t.Errorf("piece %d names a run", index)
		}
		piece := &protocol.SessionBlobBody{}
		if err := proto.Unmarshal(entry.BodyBytes(), piece); err != nil {
			self.t.Fatal(err)
		}
		if !bytes.Equal(piece.GetPartSha256(), body.GetAgentxSha256()) || piece.GetIndex() != uint32(index) ||
			piece.GetCount() != uint32(len(body.GetBlobEntryIds())) {
			self.t.Errorf("piece %d: index %d of %d, part %x", index, piece.GetIndex(), piece.GetCount(), piece.GetPartSha256())
		}
		file.Write(piece.GetContent())
	}
	return file.Bytes()
}

// The share methods over the world, as ur daemon serves them.
func (self *testShareWorld) methods() map[string]*sidecar.DaemonMethod {
	methods := map[string]*sidecar.DaemonMethod{}
	for _, method := range sidecar.NewDaemonProgramShareMethods(&sidecar.DaemonProgramShareArgs{
		Shares: func(ctx context.Context, call *sidecar.DaemonCall, network string) (*sidecar.ProgramShares, error) {
			return self.shares, nil
		},
	}) {
		methods[method.Name] = method
	}
	return methods
}

// The direct path: ur daemon's program.share.review answers the sheet, program.share files kind 28 and answers
// pending until the member's phone approves it, and then the effect writes the frozen .agentx the card named into the
// member's vault as session_blob pieces, at most eight, and the kind-60 version naming them; the pieces join to exactly
// the file whose SHA-256 the card showed, and the answer is the link. A file past the pieces' total is refused at
// review.
func TestShareApprovedWritesFrozenAgentx(t *testing.T) {
	world := newTestShareWorld(t)
	archive := world.archive()
	// pieces small enough that the file takes three
	world.body.BlobByteCount = len(archive)/3 + 1
	world.open()
	methods := world.methods()
	call := func(method string, params any, confirmed bool) (any, error) {
		t.Helper()
		data, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		return methods[method].Handler(t.Context(), &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl},
			Params: json.RawMessage(data), Confirmed: confirmed})
	}
	if _, err := call(sidecar.DaemonMethodProgramShareReview, &sidecar.DaemonProgramShareReviewParams{Program: world.program.Id.String()}, false); !errors.Is(err, sidecar.ErrProgramPersonAct) {
		t.Fatalf("an unconfirmed review under a harness: %v", err)
	}
	answer, err := call(sidecar.DaemonMethodProgramShareReview, &sidecar.DaemonProgramShareReviewParams{Program: world.program.Id.String()}, true)
	if err != nil {
		t.Fatal(err)
	}
	sheet := answer.(*sidecar.ProgramShareReview)
	digest := sha256.Sum256(archive)
	if sheet.AgentxSha256 != hex.EncodeToString(digest[:]) || sheet.AgentxByteCount != int64(len(archive)) ||
		sheet.Link != "https://programs-xzc4wjqf.net.example/"+sheet.ShareId {
		t.Fatalf("the sheet: %+v", sheet)
	}
	answer, err = call(sidecar.DaemonMethodProgramShare, &sidecar.DaemonProgramShareParams{Review: sheet.ReviewId}, true)
	if err != nil {
		t.Fatal(err)
	}
	pending := answer.(*sidecar.ProgramShareResult)
	if pending.State != sidecar.ProgramShareStatePending || pending.ApprovalId == nil || *pending.ApprovalId != world.gate.approvalId ||
		pending.EntryId != nil {
		t.Fatalf("before the approval: %+v", pending)
	}
	if _, bodies := world.versions(); len(bodies) != 0 {
		t.Fatalf("%d versions before the approval", len(bodies))
	}

	world.gate.approved = true
	answer, err = call(sidecar.DaemonMethodProgramShare, &sidecar.DaemonProgramShareParams{Review: sheet.ReviewId}, true)
	if err != nil {
		t.Fatal(err)
	}
	shared := answer.(*sidecar.ProgramShareResult)
	if shared.State != sidecar.ProgramShareStateShared || shared.Link != sheet.Link || shared.ShareId != sheet.ShareId || shared.EntryId == nil {
		t.Fatalf("after the approval: %+v", shared)
	}
	entries, bodies := world.versions()
	if len(bodies) != 1 || entries[0].EntryId != *shared.EntryId {
		t.Fatalf("%d versions", len(bodies))
	}
	body := bodies[0]
	shareId, err := sidecar.ParseProgramShareId(sheet.ShareId, nil)
	if err != nil {
		t.Fatal(err)
	}
	actionId := sidecar.ApprovalActionId(world.gate.approvalId, world.gate.presented[len(world.gate.presented)-1].Canonical)
	if !bytes.Equal(body.GetShareId(), shareId) || !bytes.Equal(body.GetProgramId(), world.program.Id[:]) ||
		body.GetHost() != "programs-xzc4wjqf" || body.GetPiece() != sidecar.ProgramSharePieceWhole || body.GetHistory() ||
		!bytes.Equal(body.GetAgentxSha256(), digest[:]) || body.GetAgentxSize() != uint64(len(archive)) ||
		body.GetDescription() != world.program.Description || body.GetCreatedMillis() == 0 || body.GetRevokedMillis() != 0 ||
		body.GetAudience() != sidecar.ProgramShareAudienceAnyone || len(body.GetReplaces()) != 0 || !bytes.Equal(entries[0].Header.Header.GetActionId(), actionId[:]) {
		t.Fatalf("the kind-60 version: %v", body)
	}
	if count := len(body.GetBlobEntryIds()); count != 3 {
		t.Fatalf("the file in %d pieces", count)
	}
	if file := world.file(body); !bytes.Equal(file, archive) {
		t.Fatalf("the pieces hold %d bytes, not the frozen file's %d", len(file), len(archive))
	}
	if _, err := call(sidecar.DaemonMethodProgramShare, &sidecar.DaemonProgramShareParams{Review: sheet.ReviewId}, true); !errors.Is(err, sidecar.ErrProgramShareReviewExpired) {
		t.Fatalf("the spent review again: %v", err)
	}
	views, err := world.shares.Shares(t.Context(), world.program.Id)
	if err != nil || len(views) != 1 || views[0].ShareId != sheet.ShareId || views[0].EntryId != *shared.EntryId {
		t.Fatalf("the active shares: %+v, %v", views, err)
	}

	// pieces too small for the file in eight: refused at review, nothing filed
	world.body.BlobByteCount = len(archive) / 10
	world.body.SessionBlobPieceCount = 8
	world.open()
	presented := len(world.gate.presented)
	if _, err := world.shares.Review(t.Context(), &sidecar.ProgramShareArgs{ProgramId: world.program.Id}, true); !errors.Is(err, sidecar.ErrProgramShareInvalid) {
		t.Fatalf("a file past eight pieces: %v", err)
	}
	if len(world.gate.presented) != presented {
		t.Fatal("a refused review reached the gate")
	}
}

// A share whose frozen file lost a piece says so in the member's list, since its page and its download answer 404 then
// (RECORD.md, section 7), and one with every piece does not (MERGE-13).
func TestProgramShareListsALostPiece(t *testing.T) {
	world := newTestShareWorld(t)
	kept := world.approve(world.review())
	world.created = world.created.Add(time.Minute)
	world.gate.approvalId = sidecar.NewId()
	pruned := world.approve(world.review())
	_, bodies := world.versions()
	if len(bodies) != 2 {
		t.Fatalf("%d versions", len(bodies))
	}
	unavailable := func() map[string]bool {
		t.Helper()
		views, err := world.shares.Shares(t.Context(), world.program.Id)
		if err != nil || len(views) != 2 {
			t.Fatalf("the active shares: %+v, %v", views, err)
		}
		return map[string]bool{views[0].ShareId: views[0].Unavailable, views[1].ShareId: views[1].Unavailable}
	}
	if listed := unavailable(); listed[kept.ShareId] || listed[pruned.ShareId] {
		t.Fatalf("a whole file reads unavailable: %v", listed)
	}
	for _, body := range bodies {
		if sidecar.ProgramShareIdText(body.GetShareId()) != pruned.ShareId {
			continue
		}
		piece, err := sidecar.IdFromBytes(body.GetBlobEntryIds()[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := world.record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
			LogId: world.records.vaultId, EntryIds: []sidecar.Id{piece}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if listed := unavailable(); listed[kept.ShareId] || !listed[pruned.ShareId] {
		t.Fatalf("after one share's piece was erased: %v", listed)
	}
}

// The review's kind 28 is the generic device action of tool program.share, whose body reads back as the sheet showed
// it: the program, the counts of what it holds, the matches the scans removed, who sees what and the link, and the
// card's lines say each; the filing is the person's own act with the daemon's title, and pending leaves nothing written.
func TestShareFilesKind28WithCountsAndRemoved(t *testing.T) {
	world := newTestShareWorld(t)
	world.removed = map[string]int{sidecar.SecretMatchCredential: 2, "aws-access-token": 1}
	sheet := world.review()
	if sheet.RemovedCount != 3 || len(sheet.Removed) != 2 || sheet.Removed[0].Rule != sidecar.SecretMatchCredential ||
		sheet.Removed[0].Count != 2 || len(sheet.Agents) != 2 || sheet.Audience != "team" {
		t.Fatalf("the sheet: %+v", sheet)
	}
	wantCounts := []sidecar.ProgramShareCount{{Category: "agents", Count: 2}, {Category: "edges", Count: 1}, {Category: "inputs", Count: 0}}
	if len(sheet.Counts) != len(wantCounts) {
		t.Fatalf("the counts: %+v", sheet.Counts)
	}
	for i, count := range sheet.Counts {
		if *count != wantCounts[i] {
			t.Errorf("count %d: %+v", i, count)
		}
	}
	result, err := world.shares.Share(t.Context(), sheet.ReviewId, true)
	if err != nil || result.State != sidecar.ProgramShareStatePending {
		t.Fatalf("the filing: %+v, %v", result, err)
	}
	action := world.gate.presented[0]
	if action.Summary != "Share program Example" || action.Risk != sidecar.SidecarRiskNormal {
		t.Errorf("the filed request: %q, risk %v", action.Summary, action.Risk)
	}
	share, err := sidecar.ParseProgramShareAction(action.Canonical, nil)
	if err != nil {
		t.Fatal(err)
	}
	manifest := testStandingManifest(t, world.program)
	if share.ProgramId != world.program.Id || share.ManifestSha256 != manifest || share.Removed != 3 || len(share.Counts) != 3 ||
		share.Counts[0].Count != 2 || share.Audience != sidecar.ProgramShareAudienceTeam || share.History ||
		share.Piece != sidecar.ProgramSharePieceWhole || share.Link != sheet.Link || share.ShareId != sheet.ShareId ||
		share.AgentxSha256.String() != sheet.AgentxSha256 || share.Description != world.program.Description {
		t.Fatalf("kind 28's body: %+v", share)
	}
	lines := strings.Join(sheet.Lines, "\n")
	for _, want := range []string{"Holds: agents 2, edges 1, inputs 0", "Shown as [removed]: 3", "Link: " + sheet.Link,
		"Anyone with the link sees the name, the description, the number of agents, when it was shared and the network's name",
		"Only the network's members, signed in, see the graph and the file", "Without the program's history"} {
		if !strings.Contains(lines, want) {
			t.Errorf("the card lacks %q: %s", want, lines)
		}
	}
	if !slices.Equal(sheet.Lines, share.Lines()) {
		t.Error("the sheet's lines are not the card's")
	}
	if _, bodies := world.versions(); len(bodies) != 0 {
		t.Fatalf("%d versions while pending", len(bodies))
	}
	// the page serves members under either setting, so the card says so under either
	world.policy = protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM
	team := world.review()
	if team.Audience != "team" || !strings.Contains(strings.Join(team.Lines, "\n"), "Only the network's members, signed in") {
		t.Fatalf("under team: %+v", team)
	}
}

// The link's host is programs- and the first 8 characters of the lowercase unpadded base32 SHA-256 of the member's id
// (QD-1514), computed here apart from the code, under the network's alias where it has one, else its label, under the
// root; a network with no label has no link.
func TestShareHostHashGolden(t *testing.T) {
	memberId := testCommunityMemberId(t)
	digest := sha256.Sum256(memberId[:])
	want := "programs-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:]))[:8]
	host, err := sidecar.ProgramCommunityShareHost(memberId, sidecar.StorageStoreRef{Mode: sidecar.StorageModeHosted}, nil)
	if err != nil || host != want || host != "programs-xzc4wjqf" {
		t.Fatalf("the host %q, %v, want %q", host, err, want)
	}
	for _, row := range []struct {
		row  sidecar.NetworkLabelRow
		zone string
	}{
		{row: sidecar.NetworkLabelRow{Root: "ur.example", Label: "k3x9a"}, zone: "k3x9a.ur.example"},
		{row: sidecar.NetworkLabelRow{Root: "ur.example", Label: "k3x9a", Alias: "acme"}, zone: "acme.ur.example"},
	} {
		zone, err := sidecar.ProgramShareZone(row.row)
		if err != nil || zone != row.zone {
			t.Errorf("%+v: %q, %v", row.row, zone, err)
		}
	}
	if _, err := sidecar.ProgramShareZone(sidecar.NetworkLabelRow{Root: "ur.example"}); !errors.Is(err, sidecar.ErrProgramShareNoLabel) {
		t.Errorf("no label: %v", err)
	}
	link := sidecar.ProgramShareLink{Host: host, Zone: "acme.ur.example", ShareId: "abcdefghijklmnopqrstuvwxyz"}
	if link.String() != "https://programs-xzc4wjqf.acme.ur.example/abcdefghijklmnopqrstuvwxyz" {
		t.Errorf("the link %q", link.String())
	}
}

// A share id is 16 random bytes, 128 bits, as 26 lowercase unpadded base32 characters, derived from nothing, so two
// are never alike; only that exact form reads back.
func TestShareIdIs128RandomBits(t *testing.T) {
	seen := map[string]bool{}
	for range 64 {
		text, raw, err := sidecar.NewProgramShareId(nil)
		if err != nil || len(raw) != 16 || len(text) != 26 || strings.ToLower(text) != text || strings.Contains(text, "=") {
			t.Fatalf("a share id %q (%d bytes), %v", text, len(raw), err)
		}
		back, err := sidecar.ParseProgramShareId(text, nil)
		if err != nil || !bytes.Equal(back, raw) {
			t.Fatalf("%q read back %x, %v", text, back, err)
		}
		if seen[text] {
			t.Fatalf("%q twice", text)
		}
		seen[text] = true
	}
	text, _, err := sidecar.NewProgramShareId(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", strings.ToUpper(text), text + "=", text[:25], text + "a", text[:25] + "1"} {
		if _, err := sidecar.ParseProgramShareId(bad, nil); !errors.Is(err, sidecar.ErrProgramShareInvalid) {
			t.Errorf("%q read: %v", bad, err)
		}
	}
	// two reviews of one program take different ids
	world := newTestShareWorld(t)
	if first, second := world.review(), world.review(); first.ShareId == second.ShareId || first.Link == second.Link {
		t.Fatalf("two reviews took %q", first.ShareId)
	}
}

// A member who holds a member scope shares at programs-<h>.<scope> (QD-1517); a device with no scope at programs-<h>;
// a binding that is not this member's scope alone, a tag's or another member's or an ambiguous one, makes no host.
func TestShareScopedMemberHost(t *testing.T) {
	memberId := sidecar.NewId()
	label := "programs-xzc4wjqf"
	for _, c := range []struct {
		name  string
		scope sidecar.AclScope
		found bool
		host  string
	}{
		{name: "no scope", host: label},
		{name: "a member scope", scope: sidecar.AclScope{Label: "design", MemberId: memberId}, found: true, host: label + ".design"},
		{name: "another member's", scope: sidecar.AclScope{Label: "design", MemberId: sidecar.NewId()}, found: true},
		{name: "a tag's", scope: sidecar.AclScope{Label: "ci", TagId: sidecar.NewId()}, found: true},
		{name: "two at once", found: true},
	} {
		host, err := sidecar.ProgramShareScopedHost(label, c.scope, c.found, memberId)
		if c.host == "" {
			if !errors.Is(err, sidecar.ErrProgramShareScope) || host != "" {
				t.Errorf("%s: %q, %v", c.name, host, err)
			}
		} else if err != nil || host != c.host {
			t.Errorf("%s: %q, %v, want %q", c.name, host, err, c.host)
		}
	}
	if _, err := sidecar.ProgramShareScopedHost("mta-sts", sidecar.AclScope{}, false, memberId); !errors.Is(err, sidecar.ErrProgramShareInvalid) {
		t.Errorf("a label outside programs-: %v", err)
	}
	// the scoped host is the one the sheet's link and the share's record name
	world := newTestShareWorld(t)
	world.host = label + ".design"
	sheet := world.review()
	if !strings.HasPrefix(sheet.Link, "https://programs-xzc4wjqf.design.net.example/") {
		t.Fatalf("the scoped link %q", sheet.Link)
	}
	world.approve(sheet)
	if _, bodies := world.versions(); len(bodies) != 1 || bodies[0].GetHost() != label+".design" {
		t.Fatalf("the scoped share's host: %v", bodies)
	}
}

// A share made on an island keeps in its record what its host was made from, through every later version, so that a device
// can still prove the link once the network's storage has moved (QD-1984).
func TestShareKeepsTheIslandOfItsHost(t *testing.T) {
	world := newTestShareWorld(t)
	genesis := sha256.Sum256([]byte("synthetic island"))
	host, err := sidecar.ProgramCommunityShareHost(world.records.memberId, sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, GenesisSha256: genesis[:]}, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.host, world.genesis = host, genesis[:]
	shared := world.approve(world.reviewWide())
	if _, err := world.shares.Narrow(t.Context(), shared.ShareId, true); err != nil {
		t.Fatal(err)
	}
	_, bodies := world.versions()
	if len(bodies) != 2 {
		t.Fatalf("%d versions", len(bodies))
	}
	for _, body := range bodies {
		if body.GetHost() != host || !bytes.Equal(body.GetStoreGenesis(), genesis[:]) {
			t.Errorf("a version of the island's link: %v", body)
		}
	}
}

// Under the team's off, kind 28 is refused before any review, a review made before off is refused at Share, and an
// effect that runs after off writes nothing; a policy this device has not read refuses as unread, never as anyone.
func TestShareRefusedUnderOff(t *testing.T) {
	world := newTestShareWorld(t)
	world.policy = protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF
	if _, err := world.shares.Review(t.Context(), &sidecar.ProgramShareArgs{ProgramId: world.program.Id}, true); !errors.Is(err, sidecar.ErrProgramsShareOff) {
		t.Fatalf("a review under off: %v", err)
	}
	world.policy, world.policyErr = protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_UNSPECIFIED, sidecar.ErrComputePolicyUnread
	if _, err := world.shares.Review(t.Context(), &sidecar.ProgramShareArgs{ProgramId: world.program.Id}, true); !errors.Is(err, sidecar.ErrComputePolicyUnread) {
		t.Fatalf("a review on an unread policy: %v", err)
	}
	world.policy, world.policyErr = protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE, nil
	sheet := world.review()
	world.policy = protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF
	if _, err := world.shares.Share(t.Context(), sheet.ReviewId, true); !errors.Is(err, sidecar.ErrProgramsShareOff) || len(world.gate.presented) != 0 {
		t.Fatalf("a share under off: %v, %d presented", err, len(world.gate.presented))
	}
	// approved, and the policy turns off between the gate's door and the effect: the effect writes nothing
	world.policy = protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE
	turnOff := &testSharePolicyGate{world: world, policy: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF, next: &testShareGate{approvalId: world.gate.approvalId, approved: true}}
	offShares, err := sidecar.NewProgramShares(&sidecar.ProgramSharesArgs{
		Record: func() (*sidecar.SidecarRecord, error) { return world.record, nil }, Authorize: turnOff.authorize, Source: world.source,
		Policy: func() (protocol.ProgramsShareMode, error) { return world.policy, world.policyErr }, Clock: world.records.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	offSheet, err := offShares.Review(t.Context(), &sidecar.ProgramShareArgs{ProgramId: world.program.Id}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := offShares.Share(t.Context(), offSheet.ReviewId, true); !errors.Is(err, sidecar.ErrSidecarEffectNotDone) || !errors.Is(err, sidecar.ErrProgramsShareOff) {
		t.Fatalf("an effect after off: %v", err)
	}
	if _, bodies := world.versions(); len(bodies) != 0 {
		t.Fatalf("%d versions under off", len(bodies))
	}
}

// A gate whose door passes kind 28 and then the policy turns to policy before its effect runs.
type testSharePolicyGate struct {
	world  *testShareWorld
	policy protocol.ProgramsShareMode
	next   *testShareGate
}

// Turns the world's policy, then answers as next.
func (self *testSharePolicyGate) authorize(ctx context.Context, action *sidecar.SidecarAction, decision *bridge.Signed) error {
	self.world.policy = self.policy
	return self.next.authorize(ctx, action, decision)
}

// The review of the world's program for any URnetwork account, which must build.
func (self *testShareWorld) reviewWide() *sidecar.ProgramShareReview {
	self.t.Helper()
	sheet, err := self.shares.Review(self.t.Context(), &sidecar.ProgramShareArgs{ProgramId: self.program.Id, Audience: sidecar.ProgramShareAudienceNameAnyone}, true)
	if err != nil {
		self.t.Fatal(err)
	}
	return sheet
}

// The world's one share as this device lists it and as a serving device reads it: whom it is for, whom its page signs in
// now, and its version.
func (self *testShareWorld) requireShare(label string, audience string, audienceNow string) sidecar.Id {
	self.t.Helper()
	views, err := self.shares.Shares(self.t.Context(), self.program.Id)
	if err != nil || len(views) != 1 || views[0].Audience != audience || views[0].AudienceNow != audienceNow {
		self.t.Fatalf("%s, the shares listed: %+v, %v", label, views, err)
	}
	served, err := self.store.CommunityShares(self.t.Context())
	want := sidecar.ProgramShareAudienceTeam
	if audience == sidecar.ProgramShareAudienceNameAnyone {
		want = sidecar.ProgramShareAudienceAnyone
	}
	if err != nil || len(served.Shares) != 1 || served.Shares[0].Audience != want || served.Shares[0].EntryId != views[0].EntryId {
		self.t.Fatalf("%s, the shares served: %+v, %v", label, served, err)
	}
	return views[0].EntryId
}

// A device of the same member beside this one, over the same vault, with the world's program and policy.
func (self *testShareWorld) peer() *testShareWorld {
	self.t.Helper()
	peer := *self
	peer.device = self.records.device(true)
	peer.record = peer.device.open()
	peer.store = testOpenProgramStore(self.t, peer.record)
	peer.open()
	return &peer
}

// The person picks whom a share is for, the network's members unless they pick any URnetwork account: the card names it
// in full words with what a stranger reads, and the version holds what the card named. programs.share is the upper limit
// at the review, at Share and at the effect, and what the page signs in follows it both ways while the share stays.
func TestShareTakesTheAudienceThePersonPicked(t *testing.T) {
	const anyone, team = sidecar.ProgramShareAudienceNameAnyone, sidecar.ProgramShareAudienceNameTeam
	world := newTestShareWorld(t)
	members := world.review()
	if members.Audience != team || !slices.Equal(members.Audiences, []string{team, anyone}) || len(members.StrangerLines) != 0 {
		t.Fatalf("a review that names no audience: %+v", members)
	}
	sheet := world.reviewWide()
	if sheet.Audience != anyone || !slices.Equal(sheet.Audiences, []string{team, anyone}) || len(sheet.StrangerLines) == 0 {
		t.Fatalf("the review for any account: %+v", sheet)
	}
	for _, line := range append([]string{"Anyone signed in with a URnetwork account, in any network, sees the graph and the file"}, sheet.StrangerLines...) {
		if !slices.Contains(sheet.Lines, line) {
			t.Errorf("the card lacks %q: %q", line, sheet.Lines)
		}
	}
	if _, err := world.shares.Review(t.Context(), &sidecar.ProgramShareArgs{ProgramId: world.program.Id, Audience: "everyone"}, true); !errors.Is(err, sidecar.ErrProgramShareAudienceUnknown) {
		t.Errorf("an audience that is none: %v", err)
	}

	result := world.approve(sheet)
	action, err := sidecar.ParseProgramShareAction(world.gate.presented[0].Canonical, nil)
	if err != nil || action.Audience != sidecar.ProgramShareAudienceAnyone {
		t.Fatalf("the approval's audience: %+v, %v", action, err)
	}
	entries, bodies := world.versions()
	if len(bodies) != 1 || bodies[0].GetAudience() != sidecar.ProgramShareAudienceAnyone || len(entries[0].Header.Header.GetActionId()) == 0 {
		t.Fatalf("the version: %v", bodies)
	}
	if entryId := world.requireShare("under anyone", anyone, anyone); entryId != *result.EntryId {
		t.Errorf("listed by version %s, not %s", entryId, result.EntryId)
	}
	world.policy = protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM
	world.requireShare("under team", anyone, team)
	world.policy = protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF
	world.requireShare("under off", anyone, "")
	world.policy, world.policyErr = protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE, sidecar.ErrComputePolicyUnread
	world.requireShare("with the setting unread", anyone, "")
	world.policyErr = nil
	world.requireShare("under anyone again", anyone, anyone)

	// under team only the members are offered, and nothing wider gets through at any step
	held := world.reviewWide()
	presented := len(world.gate.presented)
	world.policy = protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM
	if _, err := world.shares.Review(t.Context(), &sidecar.ProgramShareArgs{ProgramId: world.program.Id, Audience: anyone}, true); !errors.Is(err, sidecar.ErrProgramShareMembersOnly) {
		t.Errorf("a review for any account under team: %v", err)
	}
	if sheet := world.review(); !slices.Equal(sheet.Audiences, []string{team}) {
		t.Errorf("under team a share may take %v", sheet.Audiences)
	}
	if _, err := world.shares.Share(t.Context(), held.ReviewId, true); !errors.Is(err, sidecar.ErrProgramShareMembersOnly) || len(world.gate.presented) != presented {
		t.Errorf("a share for any account under team: %v, %d presented", err, len(world.gate.presented)-presented)
	}
	world.policy = protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE
	turned := &testSharePolicyGate{world: world, policy: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM,
		next: &testShareGate{approvalId: sidecar.NewId(), approved: true}}
	shares, err := sidecar.NewProgramShares(&sidecar.ProgramSharesArgs{
		Record: func() (*sidecar.SidecarRecord, error) { return world.record, nil }, Authorize: turned.authorize, Source: world.source,
		Policy: func() (protocol.ProgramsShareMode, error) { return world.policy, world.policyErr }, Clock: world.records.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	late, err := shares.Review(t.Context(), &sidecar.ProgramShareArgs{ProgramId: world.program.Id, Audience: anyone}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := shares.Share(t.Context(), late.ReviewId, true); !errors.Is(err, sidecar.ErrSidecarEffectNotDone) || !errors.Is(err, sidecar.ErrProgramShareMembersOnly) {
		t.Errorf("an effect after the setting turned to team: %v", err)
	}
	if _, bodies := world.versions(); len(bodies) != 1 {
		t.Errorf("%d versions after the refusals", len(bodies))
	}
}

// Narrow gives a share to the network's members by the same link: a version over the share's own, the person's act with
// no approval, that says all the share said but its audience. It is for good: narrowing again writes nothing, and only a
// new review makes a wider share, with a link of its own.
func TestShareNarrowsForGood(t *testing.T) {
	const anyone, team = sidecar.ProgramShareAudienceNameAnyone, sidecar.ProgramShareAudienceNameTeam
	world := newTestShareWorld(t)
	shared := world.approve(world.reviewWide())
	presented := len(world.gate.presented)
	narrow := world.methods()[sidecar.DaemonMethodProgramShareNarrow]
	call := func(share string, confirmed bool) (*sidecar.ProgramShareNarrowResult, error) {
		data, err := json.Marshal(&sidecar.DaemonProgramShareNarrowParams{Share: share})
		if err != nil {
			t.Fatal(err)
		}
		answer, err := narrow.Handler(t.Context(), &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}, Params: data, Confirmed: confirmed})
		if err != nil {
			return nil, err
		}
		return answer.(*sidecar.ProgramShareNarrowResult), nil
	}
	if _, err := call(shared.ShareId, false); !errors.Is(err, sidecar.ErrProgramPersonAct) {
		t.Errorf("an unconfirmed call under a harness: %v", err)
	}
	if _, err := call("", true); !errors.Is(err, sidecar.ErrProgramInvalid) {
		t.Errorf("a call that names no share: %v", err)
	}
	if _, err := world.shares.Narrow(t.Context(), shared.ShareId, false); !errors.Is(err, sidecar.ErrProgramConfirmationRequired) {
		t.Errorf("unconfirmed: %v", err)
	}
	unknown, _, _ := sidecar.NewProgramShareId(nil)
	if _, err := call(unknown, true); !errors.Is(err, sidecar.ErrProgramShareNotFound) {
		t.Errorf("an unknown share: %v", err)
	}
	world.requireShare("before", anyone, anyone)

	if result, err := call(shared.ShareId, true); err != nil || !result.Narrowed || result.ShareId != shared.ShareId {
		t.Fatalf("the narrowing: %+v, %v", result, err)
	}
	entryId := world.requireShare("after", team, team)
	entries, bodies := world.versions()
	if len(bodies) != 2 || len(world.gate.presented) != presented {
		t.Fatalf("%d versions, %d more approvals", len(bodies), len(world.gate.presented)-presented)
	}
	for index, body := range bodies {
		if entries[index].EntryId != entryId {
			continue
		}
		want := proto.Clone(bodies[1-index]).(*protocol.ProgramShareBody)
		want.Audience, want.Replaces = sidecar.ProgramShareAudienceTeam, shared.EntryId[:]
		if !proto.Equal(body, want) || len(entries[index].Header.Header.GetActionId()) != 0 {
			t.Errorf("the narrowing's version: %v", body)
		}
	}
	if result, err := call(shared.ShareId, true); err != nil || result.Narrowed {
		t.Errorf("narrowed again: %+v, %v", result, err)
	}
	if _, bodies := world.versions(); len(bodies) != 2 {
		t.Errorf("%d versions after a narrowing of nothing", len(bodies))
	}
	// wider is another share, by another link
	wider := world.approve(world.reviewWide())
	if wider.ShareId == shared.ShareId || wider.Link == shared.Link {
		t.Error("a wider share took the narrowed one's link")
	}
	if _, err := world.shares.Unshare(t.Context(), shared.ShareId, true); err != nil {
		t.Fatal(err)
	}
	if _, err := call(shared.ShareId, true); !errors.Is(err, sidecar.ErrProgramShareNotFound) {
		t.Errorf("a revoked share: %v", err)
	}
	// a share the members alone were given has nothing to narrow
	if _, err := world.shares.Unshare(t.Context(), wider.ShareId, true); err != nil {
		t.Fatal(err)
	}
	members := world.approve(world.review())
	if result, err := call(members.ShareId, true); err != nil || result.Narrowed {
		t.Errorf("the members' share: %+v, %v", result, err)
	}
	world.requireShare("the members' share", team, team)
}

// Runs before once, ahead of the next append.
type testShareAppendInterleave struct {
	sidecar.RecordStreams
	once   sync.Once
	before func()
}

// See sidecar.RecordStreams.
func (self *testShareAppendInterleave) Append(ctx context.Context, repoId sidecar.Id, push *sidecar.RecordStreamPush) (*sidecar.RecordStreamCommit, error) {
	self.once.Do(self.before)
	return self.RecordStreams.Append(ctx, repoId, push)
}

// Two of a member's devices each narrow a share before either sees the other's version, which forks its line: both read
// the same share, still served and for the members, and either ends it.
func TestShareNarrowedOnTwoDevicesApart(t *testing.T) {
	const anyone, team = sidecar.ProgramShareAudienceNameAnyone, sidecar.ProgramShareAudienceNameTeam
	world := newTestShareWorld(t)
	peer := world.peer()
	shared := world.approve(world.reviewWide())
	world.versions()
	peer.requireShare("on the other device", anyone, anyone)

	var there *sidecar.ProgramShareNarrowResult
	var thereErr error
	world.device.tap.RecordStreams = &testShareAppendInterleave{RecordStreams: world.device.tap.RecordStreams, before: func() {
		there, thereErr = peer.shares.Narrow(t.Context(), shared.ShareId, true)
	}}
	here, err := world.shares.Narrow(t.Context(), shared.ShareId, true)
	if err != nil || !here.Narrowed {
		t.Fatalf("the narrowing here: %+v, %v", here, err)
	}
	_, bodies := world.versions()
	if thereErr != nil || there == nil || !there.Narrowed {
		t.Fatalf("the narrowing there: %+v, %v", there, thereErr)
	}
	over := 0
	for _, body := range bodies {
		if bytes.Equal(body.GetReplaces(), shared.EntryId[:]) && body.GetAudience() == sidecar.ProgramShareAudienceTeam {
			over++
		}
	}
	if len(bodies) != 3 || over != 2 {
		t.Fatalf("%d versions, %d of them over the first", len(bodies), over)
	}
	if world.requireShare("here", team, team) != peer.requireShare("there", team, team) {
		t.Error("the two devices read different versions")
	}
	if revoked, err := peer.shares.Unshare(t.Context(), shared.ShareId, true); err != nil || !slices.Equal(revoked.Revoked, []string{shared.ShareId}) {
		t.Fatalf("the revocation: %+v, %v", revoked, err)
	}
	peer.versions()
	for label, device := range map[string]*testShareWorld{"here": world, "there": peer} {
		if served, err := device.store.CommunityShares(t.Context()); err != nil || len(served.Shares) != 0 {
			t.Errorf("%s after the revocation: %+v, %v", label, served, err)
		}
		if views, err := device.shares.Shares(t.Context(), world.program.Id); err != nil || len(views) != 0 {
			t.Errorf("%s after the revocation, listed: %+v, %v", label, views, err)
		}
	}
}

// History is off by default and the share carries the manifest alone; asking for it, or for an accepted piece, where
// nothing reads the program's runs is refused and files nothing.
func TestShareHistoryOffByDefault(t *testing.T) {
	world := newTestShareWorld(t)
	for _, c := range []struct {
		args *sidecar.ProgramShareArgs
		want error
	}{
		{args: &sidecar.ProgramShareArgs{ProgramId: world.program.Id, History: true}, want: sidecar.ErrProgramExportHistoryUnavailable},
		{args: &sidecar.ProgramShareArgs{ProgramId: world.program.Id, Proposal: "synthetic-proposal"}, want: sidecar.ErrProgramExportHistoryUnavailable},
		{args: &sidecar.ProgramShareArgs{}, want: sidecar.ErrProgramInvalid},
		{args: &sidecar.ProgramShareArgs{ProgramId: sidecar.NewId()}, want: sidecar.ErrProgramNotFound},
	} {
		if _, err := world.shares.Review(t.Context(), c.args, true); !errors.Is(err, c.want) {
			t.Errorf("%+v: %v", c.args, err)
		}
	}
	if _, err := world.shares.Review(t.Context(), &sidecar.ProgramShareArgs{ProgramId: world.program.Id}, false); !errors.Is(err, sidecar.ErrProgramConfirmationRequired) {
		t.Errorf("an unconfirmed review: %v", err)
	}
	sheet := world.review()
	if sheet.History || !strings.Contains(strings.Join(sheet.Lines, "\n"), "Without the program's history") {
		t.Fatalf("the default sheet: %+v", sheet)
	}
	world.approve(sheet)
	if _, bodies := world.versions(); len(bodies) != 1 || bodies[0].GetHistory() {
		t.Fatalf("the share's history: %v", bodies)
	}
}

// Unshare revokes one share with a version naming the one it replaces, the person's act with no approval; UnshareAll
// revokes every active share of one program and leaves another program's; revoking again revokes nothing, and an
// unknown share is not found.
func TestShareRevokeOneAndAll(t *testing.T) {
	world := newTestShareWorld(t)
	first := world.approve(world.review())
	second := world.approve(world.review())
	other := testVaultProgram()
	other.Name = "Other"
	world.program = other
	third := world.approve(world.review())
	presented := len(world.gate.presented)

	revoked, err := world.shares.Unshare(t.Context(), first.ShareId, true)
	if err != nil || !slices.Equal(revoked.Revoked, []string{first.ShareId}) || len(world.gate.presented) != presented {
		t.Fatalf("one share: %+v, %v", revoked, err)
	}
	entries, bodies := world.versions()
	shareId, _ := sidecar.ParseProgramShareId(first.ShareId, nil)
	revocations := 0
	for i, body := range bodies {
		if bytes.Equal(body.GetShareId(), shareId) && body.GetRevokedMillis() != 0 {
			revocations++
			if !bytes.Equal(body.GetReplaces(), first.EntryId[:]) || len(entries[i].Header.Header.GetActionId()) != 0 ||
				body.GetAudience() != sidecar.ProgramShareAudienceAnyone {
				t.Errorf("the revocation: %v", body)
			}
		}
	}
	if revocations != 1 {
		t.Fatalf("%d revocations of the first share", revocations)
	}
	active := func(programId sidecar.Id) []string {
		views, err := world.shares.Shares(t.Context(), programId)
		if err != nil {
			t.Fatal(err)
		}
		ids := []string{}
		for _, view := range views {
			ids = append(ids, view.ShareId)
		}
		slices.Sort(ids)
		return ids
	}
	if got := active(sidecar.Id{}); !slices.Equal(got, testShareSorted(second.ShareId, third.ShareId)) {
		t.Fatalf("active after one: %v", got)
	}
	again, err := world.shares.Unshare(t.Context(), first.ShareId, true)
	if err != nil || len(again.Revoked) != 0 {
		t.Fatalf("revoking a revoked share: %+v, %v", again, err)
	}
	unknown, _, _ := sidecar.NewProgramShareId(nil)
	if _, err := world.shares.Unshare(t.Context(), unknown, true); !errors.Is(err, sidecar.ErrProgramShareNotFound) {
		t.Fatalf("an unknown share: %v", err)
	}
	if _, err := world.shares.Unshare(t.Context(), second.ShareId, false); !errors.Is(err, sidecar.ErrProgramConfirmationRequired) {
		t.Fatalf("an unconfirmed unshare: %v", err)
	}
	firstProgram := recordIdOfShare(t, bodies, shareId)
	all, err := world.shares.UnshareAll(t.Context(), firstProgram, true)
	if err != nil || !slices.Equal(all.Revoked, []string{second.ShareId}) {
		t.Fatalf("all of the first program: %+v, %v", all, err)
	}
	if got := active(sidecar.Id{}); !slices.Equal(got, []string{third.ShareId}) {
		t.Fatalf("active after all: %v", got)
	}
	if got := active(other.Id); !slices.Equal(got, []string{third.ShareId}) {
		t.Fatalf("the other program's: %v", got)
	}
}

// Each share made tells the device's share server once, so the link opens without waiting for its interval. A retry that
// writes nothing tells it nothing, and neither does a revocation, whose link answers 404 from the listener first.
func TestShareTellsTheServerOfEachShareMade(t *testing.T) {
	world := newTestShareWorld(t)
	told := func(step string, count int) {
		t.Helper()
		if world.madeCount != count {
			t.Fatalf("%s: told %d times, not %d", step, world.madeCount, count)
		}
	}
	sheet := world.review()
	told("a review", 0)
	world.gate.approved, world.gate.lose = true, true
	if _, err := world.shares.Share(t.Context(), sheet.ReviewId, true); !errors.Is(err, errTestShareAnswerLost) {
		t.Fatalf("the lost answer: %v", err)
	}
	told("a share whose answer was lost", 1)
	world.gate.lose = false
	first, err := world.shares.Share(t.Context(), sheet.ReviewId, true)
	if err != nil {
		t.Fatal(err)
	}
	told("its retry, which wrote nothing", 1)
	second := world.approve(world.review())
	told("a second share", 2)
	if _, err := world.shares.Unshare(t.Context(), first.ShareId, true); err != nil {
		t.Fatal(err)
	}
	told("one revoked", 2)
	all, err := world.shares.UnshareAll(t.Context(), world.program.Id, true)
	if err != nil || !slices.Equal(all.Revoked, []string{second.ShareId}) {
		t.Fatalf("all: %+v, %v", all, err)
	}
	told("the rest revoked", 2)
}

// The program a share's versions name.
func recordIdOfShare(t *testing.T, bodies []*protocol.ProgramShareBody, shareId []byte) sidecar.Id {
	t.Helper()
	for _, body := range bodies {
		if bytes.Equal(body.GetShareId(), shareId) {
			id, err := sidecar.IdFromBytes(body.GetProgramId())
			if err != nil {
				t.Fatal(err)
			}
			return id
		}
	}
	t.Fatal("no such share")
	return sidecar.Id{}
}

// ids sorted.
func testShareSorted(ids ...string) []string {
	slices.Sort(ids)
	return ids
}

// The effect's answer lost after the write: Share again finds the version by its header's action_id and writes no
// second share; a new life of the daemon, holding no review, finds it through Lookup alone; Lookup answers uncertain
// with no spend and not_done for a key that is not the use's.
func TestShareEffectLookupFindsEntry(t *testing.T) {
	world := newTestShareWorld(t)
	sheet := world.review()
	world.gate.approved, world.gate.lose = true, true
	if _, err := world.shares.Share(t.Context(), sheet.ReviewId, true); !errors.Is(err, errTestShareAnswerLost) {
		t.Fatalf("the lost answer: %v", err)
	}
	world.gate.lose = false
	result, err := world.shares.Share(t.Context(), sheet.ReviewId, true)
	if err != nil || result.State != sidecar.ProgramShareStateShared {
		t.Fatalf("the retry: %+v, %v", result, err)
	}
	entries, bodies := world.versions()
	if len(bodies) != 1 || entries[0].EntryId != *result.EntryId {
		t.Fatalf("%d versions after the retry", len(bodies))
	}
	pieces, _ := world.record.Reader().EntriesOfKinds(world.records.vaultId, 0, sidecar.RecordKindSessionBlob)
	if len(pieces) != len(bodies[0].GetBlobEntryIds()) {
		t.Fatalf("%d pieces for %d named", len(pieces), len(bodies[0].GetBlobEntryIds()))
	}
	canonical := world.gate.presented[0].Canonical
	ctx := world.gate.spend(t.Context(), canonical)

	// a new life holds no review: its Lookup still finds the version
	world.open()
	outcome, err := world.shares.Lookup(ctx, canonical, world.gate.effectKey)
	if err != nil || outcome.State != sidecar.ApprovalOutcomeDone || !bytes.Equal(outcome.EffectRef, result.EntryId[:]) {
		t.Fatalf("the lookup: %+v, %v", outcome, err)
	}
	if outcome, err := world.shares.Lookup(t.Context(), canonical, world.gate.effectKey); err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain {
		t.Fatalf("a lookup with no spend: %+v, %v", outcome, err)
	}
	if outcome, err := world.shares.Lookup(ctx, canonical, []byte("another key")); err != nil || outcome.State != sidecar.ApprovalOutcomeNotDone {
		t.Fatalf("a lookup of another key: %+v, %v", outcome, err)
	}
}

// The sheet names the devices that will serve the share, enclaves first, and warns where none of them is always on,
// or where nothing serves it at all, until a store indexer gathers it on an island.
func TestShareWarnsWithoutAlwaysOnDevice(t *testing.T) {
	network := newTestCommunityNetwork()
	world := newTestShareWorld(t)
	for _, c := range []struct {
		name         string
		devices      *sidecar.ProgramCommunityDevices
		warning      sidecar.ProgramCommunityServingWarning
		first        sidecar.Id
		enclave      bool
		untilIndexer bool
	}{
		{name: "desktops alone", devices: network.devices(sidecar.StorageModeNetwork, network.holder, network.desktop, network.phone),
			warning: sidecar.ProgramCommunityServingNoneAlwaysOn},
		{name: "with an enclave", devices: network.devices(sidecar.StorageModeNetwork, network.holder, network.enclave),
			first: network.enclave.id, enclave: true},
		{name: "a phone alone on an island", devices: network.devices(sidecar.StorageModeIsland, network.holder, network.phone),
			warning: sidecar.ProgramCommunityServingNone, untilIndexer: true},
	} {
		if c.name == "a phone alone on an island" {
			c.devices.Daemon = func(sidecarId sidecar.Id) bool { return false }
		}
		world.serving = sidecar.ProgramCommunityServingDevices(c.devices)
		sheet := world.review()
		if sheet.Warning != c.warning || sheet.UntilIndexer != c.untilIndexer {
			t.Errorf("%s: warning %q, until an indexer %t", c.name, sheet.Warning, sheet.UntilIndexer)
		}
		if c.first != (sidecar.Id{}) && (len(sheet.Serving) == 0 || sheet.Serving[0].SidecarId != c.first || sheet.Serving[0].Enclave != c.enclave) {
			t.Errorf("%s: serving %+v", c.name, sheet.Serving)
		}
	}
}
