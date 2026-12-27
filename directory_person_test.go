//go:build !sidecar_http && !ios_extension

package sidecar_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A filer that signs only with its person's check, as the log can ask, and refuses an access of no kind it gives.
type testCheckedStatements struct {
	*testStatements
	notGiven bool
	// the calls left that end with no connection, before anything is asked or signed
	offline int
	answer  func() error
	asked   int
}

var errTestOffline = errors.New("no connection")

func (self *testCheckedStatements) SignRepoAccess(ctx context.Context, access *sidecar.DirectoryRepoAccess) ([]byte, error) {
	if self.notGiven {
		return nil, sidecar.ErrDirectoryAccessNotGiven
	}
	if 0 < self.offline {
		self.offline -= 1
		return nil, errTestOffline
	}
	self.asked += 1
	if self.answer == nil {
		return nil, fmt.Errorf("%w: none was given", sidecar.ErrSidecarActPresence)
	}
	if err := self.answer(); err != nil {
		return nil, fmt.Errorf("%w: %w", sidecar.ErrSidecarActPresence, err)
	}
	return self.testStatements.SignRepoAccess(ctx, access)
}

// Binds device's requests to statements and to a check of who calls, nil for none.
func (self *testDecideEnv) bindPerson(device *testDirectoryDevice, statements sidecar.DirectoryStatements, person func(ctx context.Context) error) {
	self.t.Helper()
	sidecarId := device.writer.sidecarId
	ledger, err := sidecar.NewApprovalLedger(self.ledgers[sidecarId].Root(), sidecar.DefaultSidecarSettings().Mcp, self.world.clock)
	if err != nil {
		self.t.Fatal(err)
	}
	binding := self.binding(device)
	binding.Journal = ledger
	binding.Statements = statements
	binding.Receipts = self.receipts[sidecarId]
	binding.Person = person
	device.client.BindRequests(binding)
}

// An approval whose check its person puts away signs nothing, then and at every later sync, a restart's included, and
// they can still deny, which the asker reads.
func TestADecisionPutAwaySignsNothingAndCanStillBeDenied(t *testing.T) {
	env := newTestDecideEnv(t)
	filed := env.mustFile(env.requester, env.ask())
	statements := &testCheckedStatements{testStatements: env.statements[env.approver.writer.sidecarId]}
	statements.answer = func() error { return errors.New("put away") }
	env.bindPerson(env.approver, statements, nil)
	if _, err := env.decide(env.approver, filed.RequestId, true); !errors.Is(err, sidecar.ErrSidecarActPresence) {
		t.Fatalf("an approval put away answered %v", err)
	}
	statements.answer = func() error { return nil }
	for range 2 {
		env.upkeep(env.approver)
		env.bindPerson(env.approver, statements, nil)
	}
	if statements.asked != 1 || statements.signCount != 0 || len(env.log.positions) != 0 {
		t.Fatalf("after it was put away: asked %d times, %d signed, %d filed", statements.asked, statements.signCount, len(env.log.positions))
	}
	if view := env.request(env.approver, filed.RequestId); view.State != sidecar.DirectoryRequestPending || !view.Decidable {
		t.Fatalf("a request nobody decided reads %s, decidable %t", view.State, view.Decidable)
	}
	env.mustDecide(env.approver, filed.RequestId, false)
	env.upkeep(env.requester)
	if view := env.request(env.requester, filed.RequestId); view.State != sidecar.DirectoryRequestDenied {
		t.Fatalf("the asker reads %s", view.State)
	}
	if statements.signCount != 0 || len(env.log.positions) != 0 {
		t.Fatal("a denial signed a grant")
	}
}

// The same request approved after its check was put away once: one grant.
func TestADecisionPutAwayCanBeApprovedLater(t *testing.T) {
	env := newTestDecideEnv(t)
	filed := env.mustFile(env.requester, env.ask())
	statements := &testCheckedStatements{testStatements: env.statements[env.approver.writer.sidecarId]}
	env.bindPerson(env.approver, statements, nil)
	if _, err := env.decide(env.approver, filed.RequestId, true); !errors.Is(err, sidecar.ErrSidecarActPresence) {
		t.Fatalf("an approval with no check answered %v", err)
	}
	statements.answer = func() error { return nil }
	env.mustDecide(env.approver, filed.RequestId, true)
	if statements.signCount != 1 || len(env.log.positions) != 1 {
		t.Fatalf("%d signed, %d filed", statements.signCount, len(env.log.positions))
	}
}

// An approval that a lost connection cut short before anything was signed, taken up by a sync where the log asks the
// person's check: a sync can't ask them, so nothing is signed, then or later, and they can still deny.
func TestADecisionCutShortIsNotSignedBySyncWithoutTheirCheck(t *testing.T) {
	env := newTestDecideEnv(t)
	filed := env.mustFile(env.requester, env.ask())
	statements := &testCheckedStatements{testStatements: env.statements[env.approver.writer.sidecarId], offline: 1}
	env.bindPerson(env.approver, statements, nil)
	if _, err := env.decide(env.approver, filed.RequestId, true); !errors.Is(err, errTestOffline) {
		t.Fatalf("an approval with no connection answered %v", err)
	}
	// a restart, and the sync that takes the decision up with nobody there to check
	env.bindPerson(env.approver, statements, nil)
	if _, err := env.approver.client.ResumeDecisions(t.Context()); !errors.Is(err, sidecar.ErrSidecarActPresence) {
		t.Fatalf("the sync that took it up answered %v", err)
	}
	// from now on a check would be passed, so whatever still held the approval would sign it
	statements.answer = func() error { return nil }
	for range 2 {
		if _, err := env.approver.client.ResumeDecisions(t.Context()); err != nil {
			t.Fatal(err)
		}
		env.upkeep(env.approver)
	}
	if statements.asked != 1 || statements.signCount != 0 || len(env.log.positions) != 0 {
		t.Fatalf("asked %d times, %d signed, %d filed", statements.asked, statements.signCount, len(env.log.positions))
	}
	if view := env.request(env.approver, filed.RequestId); view.State != sidecar.DirectoryRequestPending || !view.Decidable {
		t.Fatalf("the request reads %s, decidable %t", view.State, view.Decidable)
	}
	env.mustDecide(env.approver, filed.RequestId, false)
	env.upkeep(env.requester)
	if view := env.request(env.requester, filed.RequestId); view.State != sidecar.DirectoryRequestDenied {
		t.Fatalf("the asker reads %s", view.State)
	}
	if statements.signCount != 0 || len(env.log.positions) != 0 {
		t.Fatal("a denial signed a grant")
	}
}

// An approval that a lost connection cut short, approved again for less time: the person's newest choice is signed, once.
func TestAnApprovalCutShortIsGivenAsChosenNext(t *testing.T) {
	env := newTestDecideEnv(t)
	filed := env.mustFile(env.requester, env.ask())
	statements := &testCheckedStatements{testStatements: env.statements[env.approver.writer.sidecarId], offline: 1, answer: func() error { return nil }}
	env.bindPerson(env.approver, statements, nil)
	if _, err := env.decide(env.approver, filed.RequestId, true); !errors.Is(err, errTestOffline) {
		t.Fatalf("an approval with no connection answered %v", err)
	}
	less := env.world.clock.Now().Add(time.Hour).UnixMilli()
	if _, err := env.approver.client.Decide(t.Context(), &sidecar.DirectoryDecideArgs{RequestId: filed.RequestId, Approve: true, GrantExpiresMillis: less}); err != nil {
		t.Fatal(err)
	}
	env.upkeep(env.approver)
	if statements.signCount != 1 || statements.accesses[0].ExpiresMillis != less {
		t.Fatalf("%d signed, the first until %d, chosen %d", statements.signCount, statements.accesses[0].ExpiresMillis, less)
	}
}

// A request that names no access asks to look only, and an approval of it gives no more.
func TestARequestAsksToLookOnlyUnlessItSaysMore(t *testing.T) {
	env := newTestDecideEnv(t)
	ask := env.ask()
	ask.Role = 0
	filed := env.mustFile(env.requester, ask)
	if ask.Role != 0 {
		t.Error("the caller's own request was changed")
	}
	if view := env.request(env.approver, filed.RequestId); view.Request.GetRole() != uint32(protocol.RepoGrantRole_REPO_GRANT_ROLE_READER) {
		t.Fatalf("the request asks for role %d", view.Request.GetRole())
	}
	env.mustDecide(env.approver, filed.RequestId, true)
	accesses := env.statements[env.approver.writer.sidecarId].accesses
	if len(accesses) != 1 || accesses[0].Role != uint32(protocol.RepoGrantRole_REPO_GRANT_ROLE_READER) {
		t.Fatalf("given: %+v", accesses)
	}
	writing := env.ask()
	writing.Role = uint32(protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER)
	more := env.mustFile(env.requester, writing)
	if view := env.request(env.approver, more.RequestId); view.Request.GetRole() != writing.Role {
		t.Fatalf("a request to write asks for role %d", view.Request.GetRole())
	}
}

// An access this device never gives is refused with nothing signed, and the request can still be denied.
func TestAnAccessNotGivenIsRefusedAndCanBeDenied(t *testing.T) {
	env := newTestDecideEnv(t)
	filed := env.mustFile(env.requester, env.ask())
	statements := &testCheckedStatements{testStatements: env.statements[env.approver.writer.sidecarId], notGiven: true}
	env.bindPerson(env.approver, statements, nil)
	if _, err := env.decide(env.approver, filed.RequestId, true); !errors.Is(err, sidecar.ErrDirectoryAccessNotGiven) {
		t.Fatalf("an approval of it answered %v", err)
	}
	env.mustDecide(env.approver, filed.RequestId, false)
	if statements.signCount != 0 || len(env.log.positions) != 0 {
		t.Fatal("something was signed")
	}
}

// A call that is no person's own files, decides and cancels nothing, and leaves nothing a later sync would finish.
func TestOnlyAPersonAsksDecidesAndCancels(t *testing.T) {
	env := newTestDecideEnv(t)
	filed := env.mustFile(env.requester, env.ask())
	refusal := errors.New("no person")
	refuses := func(ctx context.Context) error { return refusal }
	for _, device := range []*testDirectoryDevice{env.requester, env.approver} {
		env.bindPerson(device, env.statements[device.writer.sidecarId], refuses)
	}
	if _, err := env.requester.client.Request(t.Context(), env.ask()); !errors.Is(err, refusal) {
		t.Errorf("a request: %v", err)
	}
	if err := env.requester.client.Cancel(t.Context(), filed.RequestId); !errors.Is(err, refusal) {
		t.Errorf("a cancel: %v", err)
	}
	for _, approve := range []bool{true, false} {
		if _, err := env.decide(env.approver, filed.RequestId, approve); !errors.Is(err, refusal) {
			t.Errorf("a decision, approve %t: %v", approve, err)
		}
	}
	env.upkeep(env.approver)
	env.upkeep(env.requester)
	if len(env.log.positions) != 0 || env.statements[env.approver.writer.sidecarId].signCount != 0 {
		t.Fatal("a later sync signed what a refused call asked")
	}
	views := env.requests(env.requester, nil)
	if len(views) != 1 || views[0].State != sidecar.DirectoryRequestPending {
		t.Fatalf("%d requests stand after the refused calls", len(views))
	}
}

// With what nobody asked for held, a device writes nothing by itself: not a run, whatever its session's claims value, nor
// a repo that stood before the directory. A person's own announcement is written.
func TestAHeldDirectoryAnnouncesNothingByItself(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	admin := world.memberWriter(sidecar.NewId())
	world.publish()
	predating := world.createRepo(protocol.RepoKind_REPO_KIND_GENERAL, nil, admin)
	world.directoryFixture.Repos[world.directoryId].Admins[0].At = world.directoryAuth.Tip().Pin().GetVersion() + 1
	world.publish()
	device := world.deviceWith(admin, &testDirectoryClientOptions{holdUnasked: true})
	device.mustSync(t)
	if writes, err := device.client.MaintainRepos(t.Context()); err != nil || len(writes) != 0 {
		t.Fatalf("%d repos announced unasked, %v", len(writes), err)
	}
	for _, claims := range []sidecar.DirectoryRunClaims{sidecar.DirectoryRunClaimsAuto, sidecar.DirectoryRunClaimsPrompt} {
		if err := device.client.Runs().Started(&sidecar.DirectoryRunStart{RunId: sidecar.NewId(), Claims: claims, Title: "a private title"}); err != nil {
			t.Fatal(err)
		}
		if err := device.client.SetRuns(t.Context(), "", claims); !errors.Is(err, sidecar.ErrDirectoryRunsHeld) {
			t.Errorf("turning runs on answered %v", err)
		}
	}
	world.clock.Advance(2 * time.Hour)
	device.mustSync(t)
	if err := device.client.Runs().Reconcile(); err != nil {
		t.Fatal(err)
	}
	device.flush(t)
	reader := world.reader(nil)
	reader.mustSync(t)
	if items := reader.items(t); len(items) != 0 {
		t.Fatalf("a teammate reads %d items nobody chose to show", len(items))
	}
	if _, err := device.client.AnnounceRepo(t.Context(), &sidecar.DirectoryRepoAnnounceArgs{RepoId: predating, DisplayName: "Design notes", Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	device.flush(t)
	reader.mustSync(t)
	if shown := testRepoItemShown(t, reader, predating); shown == nil || shown.Announcement.GetWhat().GetTitle() != "Design notes" {
		t.Fatalf("what a person showed: %v", shown)
	}
}
