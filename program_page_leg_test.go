//go:build !js && !ios_extension && !sidecar_http

// ur.io's programs page host (PROG-M13-19; DESIGN-COMPUTE §29.6, §29.9, §29.10, §29.11): its leg's refusals, a runner
// that is ur.io's page and a share served from it, natively, and a dropped file read in memory through PROG-M13-07's
// reader under the same limits, imported and trusted through the page's requests; and the page's live status
// (program-progress-page-leg; DESIGN-UI.md "Program progress and activity"): the native list's v1 object byte for byte,
// subscriptions coalesced at most twice a second, the page's authorization online and offline, and no live progress on
// a share host. The binding's route under Node, the list and a run in the page's Harness, the export's Blob and the
// status posts through the Worker's event function, is the sdk's (js/cmd/sidecarwasm/programs_js_test.go).

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/build/constraint"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A page reply, its programs member left raw.
type testProgramPageReply struct {
	Id       string          `json:"id"`
	Ok       bool            `json:"ok"`
	Code     string          `json:"code"`
	Reason   string          `json:"reason"`
	Rule     string          `json:"rule"`
	Programs json.RawMessage `json:"programs"`
}

// reply's JSON decoded, failing t where it does not decode.
func testProgramPageDecode(t *testing.T, encoded []byte) *testProgramPageReply {
	t.Helper()
	reply := &testProgramPageReply{}
	if err := json.Unmarshal(encoded, reply); err != nil {
		t.Fatalf("the reply %s: %v", encoded, err)
	}
	return reply
}

// A config row of the member's, or of another member where memberId differs.
func testProgramPageRow(sidecarId Id, memberId Id, capabilities bridge.SidecarCapability) *bridge.SidecarRow {
	row := &bridge.SidecarRow{SidecarId: sidecarId.Bytes(), MemberId: memberId.Bytes(), Capabilities: uint32(capabilities)}
	if capabilities == bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE {
		row.TagIds = [][]byte{EnclaveTagAtom().Bytes(), EnclaveIdTagAtom(sidecarId).Bytes()}
		row.Sponsor = memberId.Bytes()
	}
	return row
}

// The page's devices: this page Worker, another browser's read-only page, the member's enclave and desktop, a revoked
// laptop of the member, and another member's desktop.
type testProgramPageDevices struct {
	member  Id
	page    Id
	browser Id
	enclave Id
	desktop Id
	revoked Id
	other   Id
	devices *ProgramPageDevices
}

// The fixture's devices on the hosted store.
func newTestProgramPageDevices() *testProgramPageDevices {
	fixture := &testProgramPageDevices{member: Id{3}, page: Id{10}, browser: Id{11}, enclave: Id{12}, desktop: Id{13},
		revoked: Id{14}, other: Id{15}}
	revoked := testProgramPageRow(fixture.revoked, fixture.member, bridge.SidecarCapability_SIDECAR_CAPABILITY_NONE)
	revoked.RevokedAt = 7
	rows := []*bridge.SidecarRow{
		testProgramPageRow(fixture.page, fixture.member, bridge.SidecarCapability_SIDECAR_CAPABILITY_NONE),
		testProgramPageRow(fixture.browser, fixture.member, bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY),
		testProgramPageRow(fixture.enclave, fixture.member, bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE),
		testProgramPageRow(fixture.desktop, fixture.member, bridge.SidecarCapability_SIDECAR_CAPABILITY_NONE),
		revoked,
		testProgramPageRow(fixture.other, Id{4}, bridge.SidecarCapability_SIDECAR_CAPABILITY_NONE),
	}
	fixture.devices = &ProgramPageDevices{
		Devices: &ProgramCommunityDevices{Ref: StorageStoreRef{Mode: StorageModeHosted}, MemberId: fixture.member, Rows: rows, EnclaveVault: func(id Id, member Id) bool {
			return id == fixture.enclave && member == fixture.member
		}},
		SidecarId: fixture.page,
	}
	return fixture
}

// A schedule review request naming runner.
func testProgramPageScheduleRequest(id string, programId Id, runner Id) string {
	return `{"id":"` + id + `","op":"program_schedule_review","program":"` + programId.String() +
		`","schedule":{"trigger":"daily 07:00","zone":"America/Chicago","runner":"` + runner.String() + `"}}`
}

// ur.io runs no schedule (§29.10): a schedule naming this page Worker, or another browser's read-only page, is refused
// before the standing review is asked, as is one naming a device that may not read the member's programs; one naming
// the member's enclave is reviewed and held, its sheet naming the enclave as its runner and the desktop as a candidate,
// never the page. Filing it answers pending with the approval's id and keeps the review for the retry, which files it
// and spends it.
func TestProgramsPageRefusesUrioAsRunner(t *testing.T) {
	fixture := newTestProgramPageDevices()
	programId := NewId()
	approvalId := NewId()
	scheduleId := NewId()
	entryId := NewId()
	reviewed := []*ProgramStandingRequest{}
	files := 0
	now := time.Date(2026, time.December, 16, 9, 0, 0, 0, time.UTC)
	host, err := NewProgramPageHost(&ProgramPageHostArgs{
		ScheduleReview: func(ctx context.Context, request *ProgramStandingRequest) (*ProgramStandingReview, error) {
			reviewed = append(reviewed, request)
			return &ProgramStandingReview{Approval: &ProgramStandingApproval{Schedule: ProgramStandingSchedule{
				ProgramId: request.ProgramId, Trigger: request.Trigger, Zone: request.Zone, RunnerSidecarId: request.RunnerSidecarId,
				ScheduleId: scheduleId,
			}}}, nil
		},
		ScheduleFile: func(ctx context.Context, review *ProgramStandingReview) (*ProgramStandingFiled, error) {
			files += 1
			if files == 1 {
				return nil, &ApprovalPendingError{ApprovalId: approvalId}
			}
			return &ProgramStandingFiled{ScheduleId: review.Approval.Schedule.ScheduleId, ScheduleEntryId: entryId}, nil
		},
		Devices: func() (*ProgramPageDevices, error) { return fixture.devices, nil },
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, refused := range []struct {
		runner Id
		reason string
	}{
		{runner: fixture.page, reason: ProgramPageReasonPageRunsNoSchedule},
		{runner: fixture.browser, reason: ProgramPageReasonPageRunsNoSchedule},
		{runner: fixture.revoked, reason: ProgramPageReasonRunnerNotReader},
		{runner: fixture.other, reason: ProgramPageReasonRunnerNotReader},
		{runner: Id{99}, reason: ProgramPageReasonRunnerNotReader},
	} {
		reply := testProgramPageDecode(t, host.HandleJson(context.Background(), []byte(testProgramPageScheduleRequest("r1", programId, refused.runner))))
		if reply.Ok || reply.Code != "refused" || reply.Reason != refused.reason || reply.Id != "r1" {
			t.Errorf("a schedule run by %s: %+v", refused.runner, reply)
		}
	}
	if len(reviewed) != 0 {
		t.Fatalf("a refused runner reached the standing review: %+v", reviewed)
	}
	reply := testProgramPageDecode(t, host.HandleJson(context.Background(), []byte(testProgramPageScheduleRequest("r2", programId, fixture.enclave))))
	sheet := &ProgramPageScheduleReview{}
	if !reply.Ok || json.Unmarshal(reply.Programs, sheet) != nil || sheet.ReviewId == "" || len(reviewed) != 1 ||
		reviewed[0].RunnerSidecarId != fixture.enclave || reviewed[0].ProgramId != programId || !sheet.Expires.After(now) {
		t.Fatalf("the enclave's schedule review: %+v %s", reply, reply.Programs)
	}
	if len(sheet.Runners) != 1 || sheet.Runners[0].SidecarId != fixture.enclave || !sheet.Runners[0].Enclave ||
		len(sheet.Candidates) != 1 || sheet.Candidates[0].SidecarId != fixture.desktop {
		t.Fatalf("the sheet's runners %+v and candidates %+v", sheet.Runners, sheet.Candidates)
	}
	// a desktop is a candidate: the runner confirms it runs ur daemon when it arms the schedule
	if reply := testProgramPageDecode(t, host.HandleJson(context.Background(), []byte(testProgramPageScheduleRequest("r3", programId, fixture.desktop)))); !reply.Ok {
		t.Fatalf("the desktop's schedule review: %+v", reply)
	}
	filing := `{"id":"f1","op":"program_schedule","review":"` + sheet.ReviewId + `"}`
	reply = testProgramPageDecode(t, host.HandleJson(context.Background(), []byte(filing)))
	pending := &ProgramPageScheduleFiled{}
	if !reply.Ok || json.Unmarshal(reply.Programs, pending) != nil || pending.State != ProgramPageStatePending ||
		pending.ApprovalId == nil || *pending.ApprovalId != approvalId {
		t.Fatalf("the first filing: %+v %s", reply, reply.Programs)
	}
	reply = testProgramPageDecode(t, host.HandleJson(context.Background(), []byte(filing)))
	filed := &ProgramPageScheduleFiled{}
	if !reply.Ok || json.Unmarshal(reply.Programs, filed) != nil || filed.State != ProgramPageStateFiled ||
		filed.ScheduleId == nil || *filed.ScheduleId != scheduleId || filed.ScheduleEntryId == nil || *filed.ScheduleEntryId != entryId {
		t.Fatalf("the retry: %+v %s", reply, reply.Programs)
	}
	if reply := testProgramPageDecode(t, host.HandleJson(context.Background(), []byte(filing))); reply.Ok || reply.Code != "not_found" ||
		reply.Reason != "schedule_review_expired" || files != 2 {
		t.Fatalf("a spent review: %+v after %d filings", reply, files)
	}
}

// The sharer the page host files kind 28 with, here recording what it was asked.
type testProgramPageSharer struct {
	reviewed  []*ProgramShareArgs
	shared    []string
	unshared  []string
	unshareOf []Id
	narrowed  []string
}

// A sheet naming the args' program.
func (self *testProgramPageSharer) Review(ctx context.Context, args *ProgramShareArgs, confirmed bool) (*ProgramShareReview, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	copied := *args
	self.reviewed = append(self.reviewed, &copied)
	return &ProgramShareReview{ReviewId: "share-review-1", ProgramId: args.ProgramId, ShareId: "share1"}, nil
}

// Pending, as kind 28 is until a person approves it.
func (self *testProgramPageSharer) Share(ctx context.Context, reviewId string, confirmed bool) (*ProgramShareResult, error) {
	self.shared = append(self.shared, reviewId)
	approvalId := Id{21}
	return &ProgramShareResult{State: ProgramShareStatePending, ApprovalId: &approvalId, ShareId: "share1"}, nil
}

// The share revoked.
func (self *testProgramPageSharer) Unshare(ctx context.Context, shareId string, confirmed bool) (*ProgramUnshareResult, error) {
	self.unshared = append(self.unshared, shareId)
	return &ProgramUnshareResult{Revoked: []string{shareId}}, nil
}

// Every share of the program revoked.
func (self *testProgramPageSharer) UnshareAll(ctx context.Context, programId Id, confirmed bool) (*ProgramUnshareResult, error) {
	self.unshareOf = append(self.unshareOf, programId)
	return &ProgramUnshareResult{Revoked: []string{}}, nil
}

// The share narrowed.
func (self *testProgramPageSharer) Narrow(ctx context.Context, shareId string, confirmed bool) (*ProgramShareNarrowResult, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	self.narrowed = append(self.narrowed, shareId)
	return &ProgramShareNarrowResult{ShareId: shareId, Narrowed: true}, nil
}

// ur.io serves no share (§29.11). Kind 28 is filed from the page as from any device: the review, its filing (pending
// until a person approves it), and revoking one share or all reach the member's shares. But no operation of the page
// host serves one, the files that serve shares (the share server, its page and its graph) are built on no browser leg,
// the page Worker's sidecar_page leg among them, and the sheet's servers from the page are the devices known to run
// one: the review the page asks is never ur daemon's, so ProgramShares names the member's enclaves alone, never the
// page, as ProgramCommunityServingDevices does over the page's devices with no daemon among them.
func TestProgramsPageServesNoShare(t *testing.T) {
	sharer := &testProgramPageSharer{}
	host, err := NewProgramPageHost(&ProgramPageHostArgs{Shares: func() (ProgramPageSharer, error) { return sharer, nil }})
	if err != nil {
		t.Fatal(err)
	}
	programId := NewId()
	reply := testProgramPageDecode(t, host.HandleJson(context.Background(),
		[]byte(`{"id":"h1","op":"program_share_review","program":"`+programId.String()+`"}`)))
	sheet := &ProgramShareReview{}
	if !reply.Ok || json.Unmarshal(reply.Programs, sheet) != nil || sheet.ReviewId != "share-review-1" || len(sharer.reviewed) != 1 ||
		sharer.reviewed[0].ProgramId != programId || sharer.reviewed[0].daemon {
		t.Fatalf("the share review: %+v %s %+v", reply, reply.Programs, sharer.reviewed)
	}
	reply = testProgramPageDecode(t, host.HandleJson(context.Background(), []byte(`{"id":"h2","op":"program_share","review":"share-review-1"}`)))
	result := &ProgramShareResult{}
	if !reply.Ok || json.Unmarshal(reply.Programs, result) != nil || result.State != ProgramShareStatePending || result.ApprovalId == nil {
		t.Fatalf("the share: %+v %s", reply, reply.Programs)
	}
	if reply := testProgramPageDecode(t, host.HandleJson(context.Background(), []byte(`{"id":"h3","op":"program_unshare","share":"share1"}`))); !reply.Ok ||
		len(sharer.unshared) != 1 || sharer.unshared[0] != "share1" {
		t.Fatalf("unshare: %+v", reply)
	}
	if reply := testProgramPageDecode(t, host.HandleJson(context.Background(),
		[]byte(`{"id":"h4","op":"program_unshare_all","program":"`+programId.String()+`"}`))); !reply.Ok || len(sharer.unshareOf) != 1 ||
		sharer.unshareOf[0] != programId {
		t.Fatalf("unshare all: %+v", reply)
	}
	if reply := testProgramPageDecode(t, host.HandleJson(context.Background(), []byte(`{"id":"h5","op":"program_share_narrow","share":"share1"}`))); !reply.Ok ||
		!slices.Equal(sharer.narrowed, []string{"share1"}) {
		t.Fatalf("narrow: %+v", reply)
	}
	// the audience the person picks reaches the review as it is, and none stays none
	testProgramPageDecode(t, host.HandleJson(context.Background(),
		[]byte(`{"id":"h6","op":"program_share_review","program":"`+programId.String()+`","audience":"anyone"}`)))
	if len(sharer.reviewed) != 2 || sharer.reviewed[0].Audience != "" || sharer.reviewed[1].Audience != ProgramShareAudienceNameAnyone {
		t.Fatalf("the reviews' audiences: %+v", sharer.reviewed)
	}

	for _, op := range []string{"program_share_serve", "program_serve", "program_share_page", "program_share_graph", "share_serve"} {
		if ProgramPageOperation(op) {
			t.Errorf("the page host answers %s", op)
		}
		reply := testProgramPageDecode(t, host.HandleJson(context.Background(), []byte(`{"id":"s1","op":"`+op+`"}`)))
		if reply.Ok || reply.Code != "unknown_operation" {
			t.Errorf("%s: %+v", op, reply)
		}
	}
	pageLeg := func(tag string) bool {
		return tag == "js" || tag == "wasm" || tag == "sidecar_page"
	}
	for _, file := range []string{"program_share_serve.go", "program_share_page.go", "program_share_graph.go"} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		line, _, _ := strings.Cut(string(data), "\n")
		expression, err := constraint.Parse(line)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if expression.Eval(pageLeg) {
			t.Errorf("%s builds on the page Worker's leg: %s", file, line)
		}
	}
	fixture := newTestProgramPageDevices()
	view := *fixture.devices.Devices
	// ProgramShares' own reading for a review that is not ur daemon's: no device is known to run one
	view.Daemon = func(sidecarId Id) bool { return false }
	serving := ProgramCommunityServingDevices(&view)
	if len(serving.Readers) != 1 || serving.Readers[0].SidecarId != fixture.enclave || serving.Warning != "" {
		t.Fatalf("the page's share sheet's servers: %+v", serving)
	}
}

// A reader that counts the bytes it hands on.
type testProgramPageCountingReader struct {
	reader *bytes.Reader
	count  int
}

// Hands on the next bytes, counted.
func (self *testProgramPageCountingReader) Read(p []byte) (int, error) {
	n, err := self.reader.Read(p)
	self.count += n
	return n, err
}

// The importer the page Worker gets, over the import test world's Harness, ceilings and store, its reader staging in
// memory alone as on a leg with no disk backend (newAgentxStaging over no store).
func testProgramPageImporter(world *testProgramImportWorld, settings *ProgramSettings) *ProgramImport {
	return newProgramImportOver(&programImportSources{
		read: func(ctx context.Context, input io.Reader) (*agentxArchive, error) {
			stage, err := newAgentxStaging(nil, settings)
			if err != nil {
				return nil, err
			}
			defer stage.Close()
			return stage.read(ctx, input, settings)
		},
		harness:  func() (*Harness, error) { return world.harness, nil },
		ceilings: func(ctx context.Context) (*ProgramRunCeilings, error) { return world.ceilings, world.ceilingsErr },
		vault:    func() (programVaultScope, error) { return world.vault, nil },
		put:      world.store.put,
		tagged:   func() bool { return world.tagged },
		now:      func() time.Time { return world.now },
	}, settings)
}

// A file dropped onto ur.io's Harness (§29.9): its bytes are read in memory through every reader check, the sheet comes
// back with its review id, the import writes the program untrusted, and the page reads its instructions and trusts it.
// A drop past the compressed limit is refused as too large, its reader having been handed no more than the limit and
// one byte, and nothing is written.
func TestProgramsPageImportFromBytesInMemory(t *testing.T) {
	world := newTestProgramImportWorld(t, nil)
	settings := DefaultProgramSettings()
	data := testImportFile(t, testImportProgram(), nil)
	importer := testProgramPageImporter(world, settings)
	list, err := NewProgramList(&ProgramListSources{Definitions: world.store.definitions, Put: world.store.put,
		Tagged: func() bool { return false }, SidecarId: Id{10}}, settings)
	if err != nil {
		t.Fatal(err)
	}
	host, err := NewProgramPageHost(&ProgramPageHostArgs{
		List:     func() (*ProgramList, error) { return list, nil },
		Import:   func() (ProgramPageImporter, error) { return importer, nil },
		Settings: settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	drop := &testProgramPageCountingReader{reader: bytes.NewReader(data)}
	reply := testProgramPageDecode(t, host.HandleImportJson(context.Background(), []byte(`{"id":"i1","op":"program_import_review"}`), drop))
	sheet := &ProgramImportReview{}
	if !reply.Ok || json.Unmarshal(reply.Programs, sheet) != nil || sheet.ReviewId == "" || sheet.Trusted || len(sheet.Agents) != 2 ||
		drop.count != len(data) {
		t.Fatalf("the drop's sheet: %+v %s, %d of %d bytes read", reply, reply.Programs, drop.count, len(data))
	}
	choices, err := json.Marshal(testImportChoices().Models)
	if err != nil {
		t.Fatal(err)
	}
	reply = testProgramPageDecode(t, host.HandleJson(context.Background(),
		[]byte(`{"id":"i2","op":"program_import","review":"`+sheet.ReviewId+`","models":`+string(choices)+`}`)))
	result := &ProgramImportResult{}
	if !reply.Ok || json.Unmarshal(reply.Programs, result) != nil || result.Trusted || result.Kind != ProgramKindImported ||
		world.store.putCount() != 1 {
		t.Fatalf("the import: %+v %s", reply, reply.Programs)
	}
	reply = testProgramPageDecode(t, host.HandleJson(context.Background(),
		[]byte(`{"id":"t1","op":"program_trust_review","program":"`+result.ProgramId.String()+`"}`)))
	review := &ProgramTrustReview{}
	if !reply.Ok || json.Unmarshal(reply.Programs, review) != nil || review.Trusted || len(review.Agents) != 2 ||
		!strings.Contains(review.Agents[0].Instructions, "IMPORTED-INSTRUCTION") {
		t.Fatalf("the trust review: %+v %s", reply, reply.Programs)
	}
	reply = testProgramPageDecode(t, host.HandleJson(context.Background(),
		[]byte(`{"id":"t2","op":"program_trust","program":"`+result.ProgramId.String()+`","version":"`+review.Version.String()+`"}`)))
	if !reply.Ok || !world.store.program(result.ProgramId).Trusted {
		t.Fatalf("trust: %+v %s", reply, reply.Programs)
	}

	// the person's own text over the version they read (§29.13); the version it replaced takes no second edit
	trusted, err := list.TrustReview(context.Background(), result.ProgramId)
	if err != nil {
		t.Fatal(err)
	}
	rewrite := []byte(`{"id":"e1","op":"program_instructions","program":"` + result.ProgramId.String() + `","version":"` + trusted.Version.String() +
		`","agent":"` + trusted.Agents[1].Name + `","instructions":"Check each number."}`)
	reply = testProgramPageDecode(t, host.HandleJson(context.Background(), rewrite))
	edited := &ProgramInstructionsResult{}
	if !reply.Ok || json.Unmarshal(reply.Programs, edited) != nil || !edited.Changed || edited.ProgramId != result.ProgramId || edited.Version == trusted.Version {
		t.Fatalf("the edit: %+v %s", reply, reply.Programs)
	}
	now, err := list.TrustReview(context.Background(), result.ProgramId)
	if err != nil || now.Version != edited.Version || now.Agents[1].Instructions != "Check each number." || now.Agents[0].Instructions != trusted.Agents[0].Instructions {
		t.Fatalf("the program after the edit: %+v %v", now, err)
	}
	if reply = testProgramPageDecode(t, host.HandleJson(context.Background(), rewrite)); reply.Ok || world.store.putCount() != 3 {
		t.Fatalf("a stale edit was saved: %+v", reply)
	}

	small := DefaultProgramSettings()
	small.CompressedMaxByteCount = int64(len(data) / 2)
	smallHost, err := NewProgramPageHost(&ProgramPageHostArgs{
		Import:   func() (ProgramPageImporter, error) { return testProgramPageImporter(world, small), nil },
		Settings: small,
	})
	if err != nil {
		t.Fatal(err)
	}
	if smallHost.ArchiveMaxByteCount() != small.CompressedMaxByteCount {
		t.Fatalf("the page's archive bound %d", smallHost.ArchiveMaxByteCount())
	}
	large := &testProgramPageCountingReader{reader: bytes.NewReader(data)}
	reply = testProgramPageDecode(t, smallHost.HandleImportJson(context.Background(), []byte(`{"id":"i3","op":"program_import_review"}`), large))
	if reply.Ok || reply.Code != "too_large" || reply.Reason != ProgramPageReasonAgentxRefused || reply.Rule != programPageCompressedRule ||
		int64(large.count) > small.CompressedMaxByteCount+1 || world.store.putCount() != 3 {
		t.Fatalf("a drop past the limit: %+v, %d bytes read of a %d limit", reply, large.count, small.CompressedMaxByteCount)
	}
}

// The page host's request rules: a field its operation does not read, an unknown operation, a request past its bound,
// an archive operation sent without its archive, a malformed id and a closed host are each refused with the request's
// id where it reads, and nothing is thrown.
func TestProgramsPageRequestShapes(t *testing.T) {
	settings := DefaultProgramSettings()
	settings.PageRequestMaxByteCount = 256
	host, err := NewProgramPageHost(&ProgramPageHostArgs{Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	for _, refused := range []struct {
		request string
		id      string
		code    string
		reason  string
	}{
		{request: `{"id":"a1","op":"program_show","program":"` + NewId().String() + `","origin":"page"}`, id: "a1", code: "invalid"},
		{request: `{"id":"a2","op":"program_show","search":"x"}`, id: "a2", code: "invalid"},
		{request: `{"id":"a3","op":"program_delete"}`, id: "a3", code: "unknown_operation"},
		{request: `{"id":"a4","op":"program_list","search":"` + strings.Repeat("x", 300) + `"}`, code: "too_large"},
		{request: `{"id":"a5","op":"program_export","review":"r"}`, id: "a5", code: "invalid", reason: ProgramPageReasonArchiveCall},
		{request: `{"id":"a6","op":"program_import_review"}`, id: "a6", code: "invalid", reason: ProgramPageReasonArchiveCall},
		{request: `{"id":"a 7","op":"program_list"}`, code: "invalid"},
		{request: `{"id":"a8","op":"program_show","program":"not-an-id"}`, id: "a8", code: "invalid"},
		{request: `{"id":"a9","op":"program_list"}`, id: "a9", code: "unavailable"},
		{request: `{"id":"b1","op":"program_instructions","trusted":true}`, id: "b1", code: "invalid"},
		{request: `not json`, code: "invalid"},
	} {
		reply := testProgramPageDecode(t, host.HandleJson(context.Background(), []byte(refused.request)))
		if reply.Ok || reply.Id != refused.id || reply.Code != refused.code || reply.Reason != refused.reason {
			t.Errorf("%s: %+v", refused.request, reply)
		}
	}
	host.Close()
	if reply := testProgramPageDecode(t, host.HandleJson(context.Background(), []byte(`{"id":"c1","op":"program_list"}`))); reply.Ok ||
		reply.Code != "unavailable" || reply.Id != "c1" {
		t.Fatalf("a closed host: %+v", reply)
	}
	encoded, archive := host.HandleExportJson(context.Background(), []byte(`{"id":"c2","op":"program_export","review":"r"}`))
	if reply := testProgramPageDecode(t, encoded); reply.Ok || archive != nil {
		t.Fatalf("a closed host's export: %+v, %d bytes", reply, len(archive))
	}
}

// The frame's port as a test hears it: every message posted, in order.
type testProgramPagePort struct {
	posted chan []byte
}

func newTestProgramPagePort() *testProgramPagePort {
	return &testProgramPagePort{posted: make(chan []byte, 64)}
}

// Keeps message; never blocks while the test reads in step.
func (self *testProgramPagePort) Post(message []byte) {
	self.posted <- message
}

// The next message posted, with its status's own JSON, failing past a guard.
func (self *testProgramPagePort) next(t *testing.T) (*ProgramPageStatusMessage, json.RawMessage) {
	t.Helper()
	select {
	case posted := <-self.posted:
		message := &ProgramPageStatusMessage{}
		raw := &struct {
			Status json.RawMessage `json:"status"`
		}{}
		if err := json.Unmarshal(posted, message); err != nil || json.Unmarshal(posted, raw) != nil {
			t.Fatalf("the message %s: %v", posted, err)
		}
		if message.Kind != ProgramPageStatusMessageKind {
			t.Fatalf("the message's kind: %s", posted)
		}
		return message, raw.Status
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("nothing was posted")
		return nil, nil
	}
}

// Fails where anything was posted since the last read.
func (self *testProgramPagePort) quiet(t *testing.T, label string) {
	t.Helper()
	select {
	case posted := <-self.posted:
		t.Fatalf("%s: posted %s", label, posted)
	default:
	}
}

// One wait a subscription began, and the channel that ends it.
type testProgramPageWait struct {
	d    time.Duration
	fire chan time.Time
}

// A subscription's waits and clock, driven by the test: each wait is heard with its length and ends when the test
// fires it, and the clock moves only when the test moves it.
type testProgramPageClock struct {
	waits chan testProgramPageWait

	stateLock sync.Mutex
	now       time.Time
}

func newTestProgramPageClock(now time.Time) *testProgramPageClock {
	return &testProgramPageClock{waits: make(chan testProgramPageWait, 16), now: now}
}

func (self *testProgramPageClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

func (self *testProgramPageClock) advance(d time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.now = self.now.Add(d)
}

func (self *testProgramPageClock) After(d time.Duration) <-chan time.Time {
	fire := make(chan time.Time, 1)
	self.waits <- testProgramPageWait{d: d, fire: fire}
	return fire
}

// The next wait a subscription began, which proves the read before it done; failing where it is not d long.
func (self *testProgramPageClock) next(t *testing.T, d time.Duration) testProgramPageWait {
	t.Helper()
	select {
	case wait := <-self.waits:
		if wait.d != d {
			t.Fatalf("the subscription waited %v, want %v", wait.d, d)
		}
		return wait
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("the subscription never waited")
		return testProgramPageWait{}
	}
}

// The feeds the page host's subscriptions opened, each woken by the test and heard ending.
type testProgramPageFeeds struct {
	stateLock sync.Mutex
	changed   []func()
	ended     chan int
}

func newTestProgramPageFeeds() *testProgramPageFeeds {
	return &testProgramPageFeeds{ended: make(chan int, 16)}
}

// Sidecar.WatchProgramStatus's shape: the feed's number is its order of opening.
func (self *testProgramPageFeeds) watch(changed func()) (func(), error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	index := len(self.changed)
	self.changed = append(self.changed, changed)
	return func() { self.ended <- index }, nil
}

// Wakes feed index, as a program record or a Harness event would.
func (self *testProgramPageFeeds) wake(index int) {
	self.stateLock.Lock()
	changed := self.changed[index]
	self.stateLock.Unlock()
	changed()
}

// Fails unless feed index is heard ending.
func (self *testProgramPageFeeds) awaitEnded(t *testing.T, index int) {
	t.Helper()
	select {
	case ended := <-self.ended:
		if ended != index {
			t.Fatalf("feed %d ended, want %d", ended, index)
		}
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatalf("feed %d never ended", index)
	}
}

// The page's authorization as a test sets it.
type testProgramPageAuthorization struct {
	stateLock sync.Mutex
	err       error
	checks    int
}

func (self *testProgramPageAuthorization) check() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.checks += 1
	return self.err
}

func (self *testProgramPageAuthorization) set(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.err = err
}

// The page asks the same v1 status object the sdk's Programs().Status and ur daemon's program.status answer: the
// program's, byte for byte the native list's JSON with exactly DESIGN-UI.md's keys, and with no program every
// program's view; an unknown program is not_found, a malformed one invalid, and without the agents' cards the page
// is told unavailable, never an idle status.
func TestProgramsPageStatusMatchesNative(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Nightly review", "entry", "tester")
	other := world.program("Support mail", "entry")
	desk2 := NewId()
	entry := world.card("entry", program.Id, desk2, "desk2", AgentStateWaiting, time.Minute, time.Hour)
	entry.Work = world.statusWork("Review tonight's changes", AgentWorkDone, AgentWorkFailed, AgentWorkDoing, AgentWorkTodo)
	tester := world.card("tester", program.Id, desk2, "desk2", AgentStateWorking, time.Minute, 30*time.Minute)
	tester.Parent, tester.Activity = "entry", "running go test"
	world.card("entry", other.Id, desk2, "desk2", AgentStateIdle, time.Minute, time.Hour)
	list := world.list(t)
	authorization := &testProgramPageAuthorization{}
	host, err := NewProgramPageHost(&ProgramPageHostArgs{List: func() (*ProgramList, error) { return list, nil },
		Authorized: authorization.check})
	if err != nil {
		t.Fatal(err)
	}

	native, err := list.Status(t.Context(), program.Id)
	if err != nil {
		t.Fatal(err)
	}
	testProgramStatusKeys(t, native)
	nativeJson, err := json.Marshal(native)
	if err != nil {
		t.Fatal(err)
	}
	reply := testProgramPageDecode(t, host.HandleJson(t.Context(), []byte(`{"id":"p1","op":"program_status","program":"`+program.Id.String()+`"}`)))
	if !reply.Ok || reply.Id != "p1" || !bytes.Equal(reply.Programs, nativeJson) {
		t.Fatalf("the page's status %+v\n%s\nwant %s", reply, reply.Programs, nativeJson)
	}
	paged := &ProgramStatus{}
	if err := json.Unmarshal(reply.Programs, paged); err != nil || paged.Busy != AgentStateWorking || paged.Progress.Total != 4 {
		t.Fatalf("the page's status reads back as %+v, %v", paged, err)
	}
	nativeView, err := list.Statuses(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	nativeViewJson, err := json.Marshal(nativeView)
	if err != nil {
		t.Fatal(err)
	}
	reply = testProgramPageDecode(t, host.HandleJson(t.Context(), []byte(`{"id":"p2","op":"program_status"}`)))
	if !reply.Ok || !bytes.Equal(reply.Programs, nativeViewJson) || len(nativeView.Programs) != 2 {
		t.Fatalf("every program's status %+v\n%s\nwant %s", reply, reply.Programs, nativeViewJson)
	}
	for _, refused := range []struct {
		request string
		code    string
	}{
		{request: `{"id":"p3","op":"program_status","program":"` + NewId().String() + `"}`, code: "not_found"},
		{request: `{"id":"p3","op":"program_status","program":"not-an-id"}`, code: "invalid"},
		{request: `{"id":"p3","op":"program_status","program":"` + program.Id.String() + `","part":"all"}`, code: "invalid"},
	} {
		if reply := testProgramPageDecode(t, host.HandleJson(t.Context(), []byte(refused.request))); reply.Ok ||
			reply.Code != refused.code || reply.Id != "p3" {
			t.Errorf("%s: %+v", refused.request, reply)
		}
	}
	world.agentsErr = errors.New("agents repo unreachable")
	for _, request := range []string{`{"id":"p4","op":"program_status","program":"` + program.Id.String() + `"}`, `{"id":"p4","op":"program_status"}`} {
		if reply := testProgramPageDecode(t, host.HandleJson(t.Context(), []byte(request))); reply.Ok || reply.Code != "unavailable" ||
			len(reply.Programs) != 0 {
			t.Errorf("a status without the cards, %s: %+v", request, reply)
		}
	}
	if !ProgramPageOperation(ProgramPageOpStatus) || !ProgramPageOperation(ProgramPageOpSubscribe) ||
		!ProgramPageOperation(ProgramPageOpUnsubscribe) {
		t.Fatal("the page host does not name its status operations")
	}
}

// A subscription posts each status as it stands, the native list's JSON byte for byte; a wake within
// PageStatusMinInterval of its last read waits out the rest before it reads again, so a burst of changes is one post;
// a wake after it reads at once; a working run's last_active moving alone, and a read that fails, post nothing;
// following every program posts each one's object on its own; and unsubscribing and closing end the subscription and
// its feed, nothing posted after.
func TestProgramsPageSubscribeCoalescesAtMostTwiceASecond(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Support mail", "entry")
	other := world.program("Weekly report", "entry")
	desk2 := NewId()
	entry := world.card("entry", program.Id, desk2, "desk2", AgentStateWorking, time.Minute, time.Hour)
	entry.Work = world.statusWork("Answer this week's mail", AgentWorkDone, AgentWorkDoing)
	world.card("entry", other.Id, desk2, "desk2", AgentStateIdle, time.Minute, time.Hour)
	list := world.list(t)
	settings := DefaultProgramSettings()
	if settings.PageStatusMinInterval != 500*time.Millisecond || settings.PageStatusCheckInterval != 5*time.Second {
		t.Fatalf("the page's intervals %v and %v", settings.PageStatusMinInterval, settings.PageStatusCheckInterval)
	}
	clock := newTestProgramPageClock(world.now)
	feeds := newTestProgramPageFeeds()
	port := newTestProgramPagePort()
	host, err := NewProgramPageHost(&ProgramPageHostArgs{List: func() (*ProgramList, error) { return list, nil },
		Authorized: func() error { return nil }, Watch: feeds.watch, Port: port, Now: clock.Now, After: clock.After})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Close)
	nativeJson := func() []byte {
		t.Helper()
		status, err := list.Status(t.Context(), program.Id)
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(status)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	reply := testProgramPageDecode(t, host.HandleJson(t.Context(),
		[]byte(`{"id":"s1","op":"program_subscribe","subscription":"follow-1","program":"`+program.Id.String()+`"}`)))
	subscribed := &ProgramPageSubscribed{}
	if !reply.Ok || json.Unmarshal(reply.Programs, subscribed) != nil || subscribed.Subscription != "follow-1" {
		t.Fatalf("program_subscribe: %+v %s", reply, reply.Programs)
	}
	message, status := port.next(t)
	if message.Subscription != "follow-1" || message.Ended || !bytes.Equal(status, nativeJson()) {
		t.Fatalf("the first post %+v\n%s\nwant %s", message, status, nativeJson())
	}
	clock.next(t, settings.PageStatusCheckInterval)

	// two changes and two wakes at once: the read waits out the least interval, then posts the latest state once
	entry.State = AgentStateWaiting
	feeds.wake(0)
	throttle := clock.next(t, settings.PageStatusMinInterval)
	port.quiet(t, "within the least interval")
	entry.Work = world.statusWork("Answer this week's mail", AgentWorkDone, AgentWorkDone)
	feeds.wake(0)
	clock.advance(settings.PageStatusMinInterval)
	throttle.fire <- time.Time{}
	message, status = port.next(t)
	if message.Status == nil || message.Status.Busy != AgentStateWaiting || message.Status.Progress.Done != 2 ||
		!bytes.Equal(status, nativeJson()) {
		t.Fatalf("after the burst: %+v %s", message, status)
	}
	// the second wake stood while the read waited, so the loop wakes at once and, within the least interval of its
	// read, waits out the rest, then reads with nothing to post
	clock.next(t, settings.PageStatusCheckInterval)
	clock.next(t, settings.PageStatusMinInterval).fire <- time.Time{}
	clock.next(t, settings.PageStatusCheckInterval)
	port.quiet(t, "the stale wake")

	// a wake past the least interval reads at once
	clock.advance(time.Second)
	entry.State = AgentStateWorking
	feeds.wake(0)
	if message, _ := port.next(t); message.Status == nil || message.Status.Busy != AgentStateWorking {
		t.Fatalf("after a late wake: %+v", message)
	}
	clock.next(t, settings.PageStatusCheckInterval)

	// a working run's last active moving alone is no change
	clock.advance(time.Second)
	entry.StatusTime = world.now.Add(-30 * time.Second)
	feeds.wake(0)
	clock.next(t, settings.PageStatusCheckInterval)
	port.quiet(t, "a time-only change")

	// a read that fails posts nothing, and the timed read after it finds the change
	clock.advance(time.Second)
	world.agentsErr = errors.New("agents repo unreachable")
	feeds.wake(0)
	check := clock.next(t, settings.PageStatusCheckInterval)
	port.quiet(t, "a failed read")
	world.agentsErr = nil
	entry.State = AgentStateIdle
	clock.advance(settings.PageStatusCheckInterval)
	check.fire <- time.Time{}
	if message, _ := port.next(t); message.Status == nil || message.Status.Busy != AgentStateIdle {
		t.Fatalf("the timed read: %+v", message)
	}
	clock.next(t, settings.PageStatusCheckInterval)

	// unsubscribing ends the subscription and its feed, and its id is free again
	if reply := testProgramPageDecode(t, host.HandleJson(t.Context(), []byte(`{"id":"u1","op":"program_unsubscribe","subscription":"follow-1"}`))); !reply.Ok {
		t.Fatalf("program_unsubscribe: %+v", reply)
	}
	feeds.awaitEnded(t, 0)
	port.quiet(t, "after unsubscribing")

	// following every program posts each program's object on its own
	if reply := testProgramPageDecode(t, host.HandleJson(t.Context(), []byte(`{"id":"s2","op":"program_subscribe","subscription":"follow-1"}`))); !reply.Ok {
		t.Fatalf("a subscription of every program: %+v", reply)
	}
	seen := map[Id]bool{}
	for range 2 {
		message, _ := port.next(t)
		if message.Subscription != "follow-1" || message.Status == nil {
			t.Fatalf("every program's post: %+v", message)
		}
		seen[message.Status.Program] = true
	}
	if !seen[program.Id] || !seen[other.Id] {
		t.Fatalf("every program's posts named %v", seen)
	}
	clock.next(t, settings.PageStatusCheckInterval)

	// the page host's close ends it and its feed, with nothing more posted
	host.Close()
	feeds.awaitEnded(t, 1)
	port.quiet(t, "after close")
	if reply := testProgramPageDecode(t, host.HandleJson(t.Context(), []byte(`{"id":"s3","op":"program_subscribe","subscription":"follow-2"}`))); reply.Ok ||
		reply.Code != "unavailable" {
		t.Fatalf("a subscription after close: %+v", reply)
	}
}

// The page reads its own programs' status only while it stands authorized: unset or failing, the page's check refuses
// program_status and program_subscribe (not_authorized) with nothing read; offline, with other devices' status files
// stale, the page still answers what it holds under its standing authorization, the dot offline rather than idle; a
// check that fails between the read and the answer, or before a subscription's read or post, gives the page nothing of
// it, and the subscription is retired with its last message saying why, its feed ended, its id gone.
func TestProgramsPageStatusNeedsAuthorizationOnlineAndOffline(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Support mail", "entry")
	desk2 := NewId()
	// the page is offline: desk2's last status is older than StatusStaleAfter
	world.card("entry", program.Id, desk2, "desk2", AgentStateWorking, 20*time.Minute, time.Hour)
	authorization := &testProgramPageAuthorization{}
	// the agents' read calls revoke where set, as a sign-out during a read would
	revokeDuringRead := false
	sources := &ProgramListSources{
		Definitions: func(ctx context.Context) ([]*ProgramVersion, error) { return world.versions, nil },
		Agents: func(ctx context.Context) ([]*ProgramListAgent, error) {
			if revokeDuringRead {
				authorization.set(errors.New("signed out"))
			}
			return world.agents, nil
		},
		LocalAgents: func() ([]*ProgramLocalAgent, error) { return nil, nil },
		Tagged:      func() bool { return false },
		SidecarId:   world.self,
		Now:         func() time.Time { return world.now },
	}
	list, err := NewProgramList(sources, nil)
	if err != nil {
		t.Fatal(err)
	}
	statusRequest := `{"id":"a1","op":"program_status","program":"` + program.Id.String() + `"}`
	subscribeRequest := `{"id":"a2","op":"program_subscribe","subscription":"follow-1","program":"` + program.Id.String() + `"}`

	// no check at all refuses
	port := newTestProgramPagePort()
	unset, err := NewProgramPageHost(&ProgramPageHostArgs{List: func() (*ProgramList, error) { return list, nil }, Port: port})
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []string{statusRequest, subscribeRequest} {
		if reply := testProgramPageDecode(t, unset.HandleJson(t.Context(), []byte(request))); reply.Ok || reply.Code != "refused" ||
			reply.Reason != ProgramPageReasonNotAuthorized || len(reply.Programs) != 0 {
			t.Errorf("no authorization, %s: %+v", request, reply)
		}
	}
	unset.Close()

	clock := newTestProgramPageClock(world.now)
	feeds := newTestProgramPageFeeds()
	host, err := NewProgramPageHost(&ProgramPageHostArgs{List: func() (*ProgramList, error) { return list, nil },
		Authorized: authorization.check, Watch: feeds.watch, Port: port, Now: clock.Now, After: clock.After})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Close)
	// before admission, or after consent was withdrawn, the check fails and nothing is read
	authorization.set(errors.New("not admitted"))
	for _, request := range []string{statusRequest, subscribeRequest} {
		if reply := testProgramPageDecode(t, host.HandleJson(t.Context(), []byte(request))); reply.Ok ||
			reply.Reason != ProgramPageReasonNotAuthorized {
			t.Errorf("not admitted, %s: %+v", request, reply)
		}
	}
	port.quiet(t, "while not admitted")

	// offline under a standing authorization: the stale status reads as unreachable
	authorization.set(nil)
	reply := testProgramPageDecode(t, host.HandleJson(t.Context(), []byte(statusRequest)))
	offline := &ProgramStatus{}
	if !reply.Ok || json.Unmarshal(reply.Programs, offline) != nil || offline.Busy != AgentStateOffline || offline.DevicesOffline != 1 {
		t.Fatalf("offline: %+v %s", reply, reply.Programs)
	}

	// a check that fails between the read and the answer gives the page nothing
	revokeDuringRead = true
	if reply := testProgramPageDecode(t, host.HandleJson(t.Context(), []byte(statusRequest))); reply.Ok ||
		reply.Reason != ProgramPageReasonNotAuthorized || len(reply.Programs) != 0 {
		t.Fatalf("revoked during the read: %+v", reply)
	}
	revokeDuringRead = false

	// a subscription loses its authorization before a read: retired, its last message saying why
	authorization.set(nil)
	if reply := testProgramPageDecode(t, host.HandleJson(t.Context(), []byte(subscribeRequest))); !reply.Ok {
		t.Fatalf("program_subscribe: %+v", reply)
	}
	if message, _ := port.next(t); message.Status == nil || message.Status.Busy != AgentStateOffline {
		t.Fatalf("the first post: %+v", message)
	}
	clock.next(t, DefaultProgramSettings().PageStatusCheckInterval)
	authorization.set(errors.New("signed out"))
	feeds.wake(0)
	clock.next(t, DefaultProgramSettings().PageStatusMinInterval).fire <- time.Time{}
	message, status := port.next(t)
	if !message.Ended || message.Subscription != "follow-1" || message.Code != "refused" ||
		message.Reason != ProgramPageReasonNotAuthorized || message.Status != nil || len(status) != 0 {
		t.Fatalf("the retired subscription's last message: %+v", message)
	}
	feeds.awaitEnded(t, 0)
	port.quiet(t, "after the retirement")
	if reply := testProgramPageDecode(t, host.HandleJson(t.Context(), []byte(`{"id":"a3","op":"program_unsubscribe","subscription":"follow-1"}`))); reply.Ok ||
		reply.Code != "not_found" || reply.Reason != ProgramPageReasonSubscriptionNotFound {
		t.Fatalf("the retired subscription's id: %+v", reply)
	}

	// a subscription whose authorization fails during its read posts nothing of it
	authorization.set(nil)
	revokeDuringRead = true
	if reply := testProgramPageDecode(t, host.HandleJson(t.Context(), []byte(subscribeRequest))); !reply.Ok {
		t.Fatalf("a new subscription: %+v", reply)
	}
	message, status = port.next(t)
	if !message.Ended || message.Reason != ProgramPageReasonNotAuthorized || len(status) != 0 {
		t.Fatalf("revoked during the subscription's read: %+v", message)
	}
	feeds.awaitEnded(t, 1)
	port.quiet(t, "after the read's revocation")
}

// A share host shows no live progress (DESIGN-COMPUTE §29.11; .stack/plan/PROGRAM-PROGRESS.md: a share's page is its
// frozen declaration, live status stays on the member's own devices): the files that serve a share read no status and
// open no status feed, and the page host's status operations stand behind the page's own authorization, which a share's
// visitor never has.
func TestProgramsPageShareHostShowsNoLiveProgress(t *testing.T) {
	for _, file := range []string{"program_share_serve.go", "program_share_page.go", "program_share_graph.go"} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, live := range []string{"ProgramStatus", ".Status(", ".Statuses(", "WatchProgramStatus", "ProgramPageOpStatus",
			"ProgramPageOpSubscribe", "program_status", "program_subscribe", "HarnessWorkUpdate", "WorkProgress("} {
			if strings.Contains(string(data), live) {
				t.Errorf("%s reads live progress: %s", file, live)
			}
		}
	}
	host, err := NewProgramPageHost(&ProgramPageHostArgs{List: func() (*ProgramList, error) { return newTestProgramListWorld().list(t), nil },
		Port: newTestProgramPagePort()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Close)
	for _, request := range []string{`{"id":"v1","op":"program_status"}`, `{"id":"v2","op":"program_subscribe","subscription":"share-visitor"}`} {
		if reply := testProgramPageDecode(t, host.HandleJson(t.Context(), []byte(request))); reply.Ok ||
			reply.Reason != ProgramPageReasonNotAuthorized {
			t.Errorf("a page with no authorization, %s: %+v", request, reply)
		}
	}
}

// The subscriptions' rules: the page names each by an id of the page Worker's letters, which no other of its
// subscriptions holds; past PageSubscriptionMaxCount, or with no port or a zero interval, it is refused; an id it does
// not hold is not_found; a field the operation does not read is refused unread.
func TestProgramsPageSubscriptionShapes(t *testing.T) {
	world := newTestProgramListWorld()
	world.program("Support mail", "entry")
	list := world.list(t)
	settings := DefaultProgramSettings()
	settings.PageSubscriptionMaxCount = 2
	clock := newTestProgramPageClock(world.now)
	port := newTestProgramPagePort()
	args := &ProgramPageHostArgs{List: func() (*ProgramList, error) { return list, nil }, Authorized: func() error { return nil },
		Port: port, Settings: settings, Now: clock.Now, After: clock.After}
	host, err := NewProgramPageHost(args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Close)
	for _, subscription := range []string{"a", "b"} {
		if reply := testProgramPageDecode(t, host.HandleJson(t.Context(), []byte(`{"id":"s","op":"program_subscribe","subscription":"`+subscription+`"}`))); !reply.Ok {
			t.Fatalf("subscription %s: %+v", subscription, reply)
		}
		port.next(t)
		clock.next(t, settings.PageStatusCheckInterval)
	}
	for _, refused := range []struct {
		request string
		code    string
		reason  string
	}{
		{request: `{"id":"r1","op":"program_subscribe","subscription":"a"}`, code: "refused", reason: ProgramPageReasonSubscriptionExists},
		{request: `{"id":"r1","op":"program_subscribe","subscription":"c"}`, code: "refused", reason: ProgramPageReasonSubscriptionsFull},
		{request: `{"id":"r1","op":"program_subscribe"}`, code: "invalid"},
		{request: `{"id":"r1","op":"program_subscribe","subscription":"a b"}`, code: "invalid"},
		{request: `{"id":"r1","op":"program_subscribe","subscription":"` + strings.Repeat("x", 65) + `"}`, code: "invalid"},
		{request: `{"id":"r1","op":"program_subscribe","subscription":"d","program":"not-an-id"}`, code: "invalid"},
		{request: `{"id":"r1","op":"program_subscribe","subscription":"d","search":"x"}`, code: "invalid"},
		{request: `{"id":"r1","op":"program_unsubscribe","subscription":"zz"}`, code: "not_found", reason: ProgramPageReasonSubscriptionNotFound},
		{request: `{"id":"r1","op":"program_unsubscribe"}`, code: "invalid"},
		{request: `{"id":"r1","op":"program_unsubscribe","subscription":"a","program":"` + NewId().String() + `"}`, code: "invalid"},
	} {
		if reply := testProgramPageDecode(t, host.HandleJson(t.Context(), []byte(refused.request))); reply.Ok || reply.Id != "r1" ||
			reply.Code != refused.code || reply.Reason != refused.reason {
			t.Errorf("%s: %+v", refused.request, reply)
		}
	}
	port.quiet(t, "after the refusals")
	for _, change := range []func(args *ProgramPageHostArgs, settings *ProgramSettings){
		func(args *ProgramPageHostArgs, settings *ProgramSettings) { args.Port = nil },
		func(args *ProgramPageHostArgs, settings *ProgramSettings) { settings.PageStatusMinInterval = 0 },
		func(args *ProgramPageHostArgs, settings *ProgramSettings) { settings.PageStatusCheckInterval = 0 },
	} {
		changedArgs := *args
		changedSettings := *settings
		changedArgs.Settings = &changedSettings
		change(&changedArgs, &changedSettings)
		other, err := NewProgramPageHost(&changedArgs)
		if err != nil {
			t.Fatal(err)
		}
		if reply := testProgramPageDecode(t, other.HandleJson(t.Context(), []byte(`{"id":"z1","op":"program_subscribe","subscription":"z"}`))); reply.Ok ||
			reply.Code != "unavailable" {
			t.Errorf("a host that cannot post or space its reads: %+v", reply)
		}
		other.Close()
	}
	port.quiet(t, "the refused hosts")
}
