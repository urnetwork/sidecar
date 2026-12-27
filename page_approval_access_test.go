//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Requests for access as a test sets them, and what was decided on them.
type testPageAccessHost struct {
	requests []*PendingAccessRequest
	decided  []*DirectoryDecideArgs
	err      error
	browser  *testPageBrowser
}

func (self *testPageAccessHost) pending(ctx context.Context) []*PendingAccessRequest {
	return self.requests
}

func (self *testPageAccessHost) decide(ctx context.Context, args *DirectoryDecideArgs) error {
	if self.err != nil {
		return self.err
	}
	if args.Approve {
		// as the directory does before it signs
		if _, err := args.Check([]byte("the grant")); err != nil {
			return err
		}
	}
	self.decided = append(self.decided, args)
	return nil
}

// Approves as the page does, with the browser's key.
func (self *testPageAccessHost) approve(t *testing.T, channel *PageApprovalChannel, decision PageApprovalDecision) error {
	t.Helper()
	step, err := channel.DecideWithPresence(t.Context(), decision)
	if err != nil {
		return err
	}
	if step == nil || step.Ceremony == nil || step.Ceremony.Operation != PagePresenceDecide {
		t.Fatalf("the key was not asked for: %+v", step)
	}
	_, err = self.browser.complete(channel, step)
	return err
}

// A page whose browser holds a key.
func newTestPageAccess(t *testing.T, access PageApprovalAccess) (*PageApprovalChannel, *testPageAccessHost, *PendingAccessRequest) {
	t.Helper()
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	channel := newTestPresencePageChannel(t, world)
	host, request := bindTestPageAccess(t, channel, access)
	enrollTestPageKey(t, world, channel, host.browser)
	return channel, host, request
}

func bindTestPageAccess(t *testing.T, channel *PageApprovalChannel, access PageApprovalAccess) (*testPageAccessHost, *PendingAccessRequest) {
	t.Helper()
	request := &PendingAccessRequest{RequestId: NewId(), RequesterSidecarId: NewId(), Access: &access,
		Facts: harnessSaveFact(func(facts *harnessSaveFacts) {
			facts.part(HarnessSaveWordAccessGiven, "somebody gets access to a repository")
		})}
	host := &testPageAccessHost{requests: []*PendingAccessRequest{request}, browser: newTestPageBrowser(t)}
	channel.access = host
	return host, request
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
	channel, host, request := newTestPageAccess(t, PageApprovalAccess{RepoId: "r", ProjectName: "Notes", PersonName: "ben@example.com", Access: "reader"})
	// the page counts on the sidecar's clock, which stands on a date of its own here
	clock := clockOrReal(channel.sidecar.clock)
	asked := clock.Now().Add(7 * 24 * time.Hour).UnixMilli()
	request.Access.AskedUntilMillis = asked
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
	if err := channel.Decide(t.Context(), decision); !errors.Is(err, ErrSidecarActPresence) || len(host.decided) != 0 {
		t.Fatalf("without the key: %v, %d decided", err, len(host.decided))
	}
	decision.AccessHours = 1
	from := clock.Now().Add(time.Hour).UnixMilli()
	if err := host.approve(t, channel, decision); err != nil || len(host.decided) != 1 {
		t.Fatalf("with the key: %v, %d decided", err, len(host.decided))
	}
	if args := host.decided[0]; !args.Approve || args.RequestId != request.RequestId || args.GrantExpiresMillis < from || asked <= args.GrantExpiresMillis {
		t.Fatalf("decided %+v", args)
	}
	if err := host.approve(t, channel, decision); !errors.Is(err, ErrSidecarApprovalUnknown) || len(host.decided) != 1 {
		t.Fatalf("a second time: %v, %d decided", err, len(host.decided))
	}
}

// A page whose browser holds no key offers to add one, or says that it can't, and gives no access; a denial needs none.
func TestPageWithoutAKeyGivesNoAccess(t *testing.T) {
	for _, state := range []string{PagePresenceEnroll, PagePresenceUnavailable} {
		world := newTestApproverWorld(t)
		t.Cleanup(world.sidecar.InstallApproverLog(world.log))
		channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(channel.Close)
		if state == PagePresenceEnroll {
			if err := channel.EnablePresence(newTestPagePresenceStore(t)); err != nil {
				t.Fatal(err)
			}
		}
		host, request := bindTestPageAccess(t, channel, PageApprovalAccess{RepoId: "r", Access: "reader"})
		card := testPageCard(t, channel, request.RequestId)
		if card.Presence != state || !slices.Equal(card.Decisions, []string{SidecarDecisionDeny}) {
			t.Fatalf("%s: the card is %+v", state, card)
		}
		decision := PageApprovalDecision{ApprovalId: request.RequestId, Decision: SidecarDecisionApprove, Confirmation: card.Confirmation}
		if _, err := channel.DecideWithPresence(t.Context(), decision); !errors.Is(err, ErrSidecarApprovalDecision) {
			t.Errorf("%s: %v", state, err)
		}
		if err := channel.Decide(t.Context(), decision); !errors.Is(err, ErrSidecarApprovalDecision) {
			t.Errorf("%s, at once: %v", state, err)
		}
		// whatever the card offered
		run, _ := channel.accessRun(card, decision)
		if err := run(t.Context(), nil); !errors.Is(err, ErrSidecarActPresence) || len(host.decided) != 0 {
			t.Errorf("%s, with no check: %v, %d decided", state, err, len(host.decided))
		}
		decision.Decision = SidecarDecisionDeny
		if step, err := channel.DecideWithPresence(t.Context(), decision); err != nil || step != nil || len(host.decided) != 1 || host.decided[0].Approve {
			t.Errorf("%s, denied: %+v %v, %d decided", state, step, err, len(host.decided))
		}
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

// Nobody approves a request that the key origin's sheet can't say. A denial needs no lines.
func TestPageApprovesNoRequestThatItCantSay(t *testing.T) {
	channel, host, request := newTestPageAccess(t, PageApprovalAccess{RepoId: "r", Access: "reader"})
	request.Facts = nil
	card := testPageCard(t, channel, request.RequestId)
	if !slices.Equal(card.Decisions, []string{SidecarDecisionDeny}) {
		t.Fatalf("the card is %+v", card)
	}
	decision := PageApprovalDecision{ApprovalId: request.RequestId, Decision: SidecarDecisionApprove, Confirmation: card.Confirmation}
	if _, err := channel.DecideWithPresence(t.Context(), decision); !errors.Is(err, ErrSidecarApprovalDecision) || len(host.decided) != 0 {
		t.Fatalf("approved: %v, %d decided", err, len(host.decided))
	}
}

// After the person's prompt the request still has to ask the same.
func TestPageRechecksARequestForAccess(t *testing.T) {
	channel, host, request := newTestPageAccess(t, PageApprovalAccess{RepoId: "r", Access: "reader"})
	item := PageApprovalItem{Id: request.RequestId.String(), Access: request.Access, Facts: request.Facts}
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
	// it changes while the browser asks for the key
	host.requests = []*PendingAccessRequest{request}
	step, err := channel.DecideWithPresence(t.Context(), testPageAccessDecision(t, channel, request, SidecarDecisionApprove))
	if err != nil {
		t.Fatal(err)
	}
	host.requests = []*PendingAccessRequest{{RequestId: request.RequestId, Access: &changed}}
	if _, err := host.browser.complete(channel, step); !errors.Is(err, ErrSidecarApprovalUnknown) || len(host.decided) != 0 {
		t.Fatalf("it asks for more after the key: %v, %d decided", err, len(host.decided))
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
	if step, err := channel.DecideWithPresence(t.Context(), testPageAccessDecision(t, channel, request, SidecarDecisionDeny)); err != nil || step != nil {
		t.Fatalf("a denial asked for the key: %+v %v", step, err)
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
