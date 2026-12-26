//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Requests for access as a test sets them, and what was decided on them.
type testPageAccessHost struct {
	requests []*PendingAccessRequest
	decided  []*DirectoryDecideArgs
	err      error
}

func (self *testPageAccessHost) pending(ctx context.Context) []*PendingAccessRequest {
	return self.requests
}

func (self *testPageAccessHost) decide(ctx context.Context, args *DirectoryDecideArgs) error {
	if self.err == nil {
		self.decided = append(self.decided, args)
	}
	return self.err
}

func newTestPageAccess(t *testing.T, access PageApprovalAccess) (*PageApprovalChannel, *testPageAccessHost, *PendingAccessRequest) {
	t.Helper()
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(channel.Close)
	request := &PendingAccessRequest{RequestId: NewId(), RequesterSidecarId: NewId(), Access: &access}
	host := &testPageAccessHost{requests: []*PendingAccessRequest{request}}
	channel.access = host
	return channel, host, request
}

// The one card of request, with a decision that confirms it.
func testPageAccessDecision(t *testing.T, channel *PageApprovalChannel, request *PendingAccessRequest, decision string) PageApprovalDecision {
	t.Helper()
	view, err := channel.Pending(t.Context(), "")
	if err != nil || len(view.Items) != 1 {
		t.Fatalf("pending: %+v %v", view, err)
	}
	item := view.Items[0]
	if item.Id != request.RequestId.String() || item.Kind != SidecarApprovalAccessRequest || item.Access == nil || *item.Access != *request.Access || len(item.Decisions) != 2 {
		t.Fatalf("the card is %+v", item)
	}
	return PageApprovalDecision{ApprovalId: request.RequestId, Decision: decision, Confirmation: item.Confirmation}
}

// A page approves a teammate's request with the confirmation of the card that the person saw, once, and for no more
// than was asked.
func TestPageApprovesARequestForAccess(t *testing.T) {
	asked := time.Now().Add(7 * 24 * time.Hour).UnixMilli()
	channel, host, request := newTestPageAccess(t, PageApprovalAccess{RepoId: "r", ProjectName: "Notes", PersonName: "ben@example.com", Access: "reader", AskedUntilMillis: asked})
	decision := testPageAccessDecision(t, channel, request, SidecarDecisionApprove)
	for name, wrong := range map[string]func(decision *PageApprovalDecision){
		"no confirmation":      func(decision *PageApprovalDecision) { decision.Confirmation = "" },
		"another confirmation": func(decision *PageApprovalDecision) { decision.Confirmation = pageApprovalDigest("another") },
		"negative hours":       func(decision *PageApprovalDecision) { decision.AccessHours = -1 },
		"hours without end":    func(decision *PageApprovalDecision) { decision.AccessHours = pageAccessHoursMax + 1 },
		"hours of a denial": func(decision *PageApprovalDecision) {
			decision.Decision, decision.AccessHours = SidecarDecisionDeny, 1
		},
		"a revocation": func(decision *PageApprovalDecision) { decision.Decision = SidecarDecisionRevoke },
	} {
		refused := decision
		wrong(&refused)
		if err := channel.Decide(t.Context(), refused); !errors.Is(err, ErrSidecarApprovalDecision) || len(host.decided) != 0 {
			t.Errorf("%s: %v, %d decided", name, err, len(host.decided))
		}
	}
	decision.AccessHours = 1
	from := time.Now().Add(time.Hour).UnixMilli()
	if err := channel.Decide(t.Context(), decision); err != nil {
		t.Fatal(err)
	}
	if args := host.decided[0]; !args.Approve || args.RequestId != request.RequestId || args.GrantExpiresMillis < from || asked <= args.GrantExpiresMillis {
		t.Fatalf("decided %+v", args)
	}
	if err := channel.Decide(t.Context(), decision); !errors.Is(err, ErrSidecarApprovalUnknown) || len(host.decided) != 1 {
		t.Fatalf("a second time: %v, %d decided", err, len(host.decided))
	}
}

// What the person has already is part of the card: once it changed, the card they saw approves nothing.
func TestPageApprovesNoRequestThatChanged(t *testing.T) {
	channel, host, request := newTestPageAccess(t, PageApprovalAccess{RepoId: "r", Access: "reader"})
	decision := testPageAccessDecision(t, channel, request, SidecarDecisionApprove)
	changed := *request.Access
	changed.StandsAccess = "writer"
	request.Access = &changed
	if err := channel.Decide(t.Context(), decision); !errors.Is(err, ErrSidecarApprovalDecision) || len(host.decided) != 0 {
		t.Fatalf("the older card: %v, %d decided", err, len(host.decided))
	}
	host.requests = nil
	if err := channel.Decide(t.Context(), decision); !errors.Is(err, ErrSidecarApprovalUnknown) || len(host.decided) != 0 {
		t.Fatalf("answered elsewhere meanwhile: %v, %d decided", err, len(host.decided))
	}
}

// After the person's prompt the request still has to ask the same.
func TestPageRechecksARequestForAccess(t *testing.T) {
	channel, host, request := newTestPageAccess(t, PageApprovalAccess{RepoId: "r", Access: "reader"})
	item := PageApprovalItem{Id: request.RequestId.String(), Access: request.Access}
	_, recheck := channel.accessRun(item, PageApprovalDecision{ApprovalId: request.RequestId, Decision: SidecarDecisionApprove})
	if err := recheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	changed := *request.Access
	changed.Access = "writer"
	host.requests = []*PendingAccessRequest{{RequestId: request.RequestId, Access: &changed}}
	if err := recheck(t.Context()); !errors.Is(err, ErrSidecarApprovalUnknown) {
		t.Fatalf("it asks for more now: %v", err)
	}
	host.requests = nil
	if err := recheck(t.Context()); !errors.Is(err, ErrSidecarApprovalUnknown) {
		t.Fatalf("it is gone: %v", err)
	}
}

// A failed decision leaves the card, and a denial names no time.
func TestPageDeniesARequestForAccess(t *testing.T) {
	channel, host, request := newTestPageAccess(t, PageApprovalAccess{RepoId: "r", Access: "reader"})
	decision := testPageAccessDecision(t, channel, request, SidecarDecisionDeny)
	host.err = errors.New("no connection")
	if err := channel.Decide(t.Context(), decision); !errors.Is(err, host.err) {
		t.Fatalf("offline: %v", err)
	}
	host.err = nil
	if err := channel.Decide(t.Context(), testPageAccessDecision(t, channel, request, SidecarDecisionDeny)); err != nil {
		t.Fatal(err)
	}
	if args := host.decided[0]; args.Approve || args.GrantExpiresMillis != 0 {
		t.Fatalf("denied with %+v", args)
	}
}

// A page is shown only what this device decides, a repo, with the access that an approval replaces.
func TestPendingAccessRequestsAreReposThatThisDeviceDecides(t *testing.T) {
	memberId, repoId := NewId(), NewId()
	view := func(kind DirectoryTargetKind, decidable bool) *DirectoryRequestView {
		return &DirectoryRequestView{RequestId: NewId(), RequesterSidecarId: NewId(), TargetKind: kind, Decidable: decidable, Request: &protocol.DirectoryRequest{
			Target: &protocol.RequestTarget{RepoId: repoId.Bytes()}, Subject: memberId.Bytes(), SubjectIsMember: true,
			Role: uint32(protocol.RepoGrantRole_REPO_GRANT_ROLE_READER), GrantExpiresMillis: 7, NotAfterMillis: 6, FiledBy: uint32(DirectoryFiledByPerson), Reason: "to read it",
		}}
	}
	shown := view(DirectoryTargetKindRepo, true)
	names := &DirectoryRequestNames{MemberId: memberId, MemberName: "ben@example.com", DeviceName: "Ben's laptop", ProjectName: "Notes",
		Stands: &RepoAccessRow{Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER, ExpiresMillis: 9}}
	none := &DirectoryRequestNames{}
	requests := pendingAccessRequestsOf([]*DirectoryRequestView{view(DirectoryTargetKindRepo, false), view(DirectoryTargetKindWorker, true), shown}, []*DirectoryRequestNames{none, none, names})
	want := PageApprovalAccess{RepoId: repoId.String(), ProjectName: "Notes", MemberId: memberId.String(), PersonName: "ben@example.com", DeviceName: "Ben's laptop",
		Subject: memberId.String(), Access: "reader", AskedUntilMillis: 7, AnswerUntilMillis: 6, FiledBy: "person", Reason: "to read it",
		StandsAccess: "writer", StandsUntilMillis: 9}
	if len(requests) != 1 || requests[0].RequestId != shown.RequestId || *requests[0].Access != want {
		t.Fatalf("%d shown, the first %+v", len(requests), requests[0].Access)
	}
}
