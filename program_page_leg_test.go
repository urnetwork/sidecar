//go:build !js && !ios_extension && !sidecar_http

// ur.io's programs page host (PROG-M13-19; DESIGN-COMPUTE §29.6, §29.9, §29.10, §29.11): its leg's refusals, a runner
// that is ur.io's page and a share served from it, natively, and a dropped file read in memory through PROG-M13-07's
// reader under the same limits, imported and trusted through the page's requests. The binding's route under Node, the
// list and a run in the page's Harness and the export's Blob, is the sdk's (js/cmd/sidecarwasm/programs_js_test.go).

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"go/build/constraint"
	"io"
	"os"
	"strings"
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
	return &bridge.SidecarRow{SidecarId: sidecarId.Bytes(), MemberId: memberId.Bytes(), Capabilities: uint32(capabilities)}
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
		Devices:   &ProgramCommunityDevices{Ref: StorageStoreRef{Mode: StorageModeHosted}, MemberId: fixture.member, Rows: rows},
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
		int64(large.count) > small.CompressedMaxByteCount+1 || world.store.putCount() != 2 {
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
