//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// A desktop app's send and personal address that finish on approval (owner decision 1099), through the methods and the
// actual approval inbox, gate, ledger and mail of mail_completion_test.go's world. All of it is synthetic.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One daemon over the completion world's mail, with apps' sessions on it.
type testMailOnApprovalWorld struct {
	t       *testing.T
	host    *testMailCompletionHost
	core    *Sidecar
	scope   MemberReviewScope
	methods map[string]*DaemonMethod
}

// One app's session.
type testMailOnApprovalApp struct {
	world   *testMailOnApprovalWorld
	session chan struct{}
}

// The completion world's mailbox behind a daemon that hosts it.
func newTestMailOnApprovalWorld(t *testing.T) *testMailOnApprovalWorld {
	t.Helper()
	core, _, _ := newIdentityTestSidecar(t)
	host := newTestMailCompletionHost(t)
	// two apps' sends report at once, and the tests read what is kept instead
	binding := *host.mail.client.binding
	binding.Event = nil
	host.mail.client.Bind(&binding)
	world := &testMailOnApprovalWorld{t: t, host: host, core: core, scope: MemberReviewScope{
		Network: testNetworkId.String(), SidecarId: host.mail.device, Generation: 1, MemberId: host.mail.member,
	}}
	world.start(0)
	return world
}

// Starts the daemon, which holds nothing of an earlier one's.
func (self *testMailOnApprovalWorld) start(endedCount int) {
	self.methods = map[string]*DaemonMethod{}
	for _, method := range DaemonMailOnApprovalMethods(&DaemonMailOnApprovalArgs{
		// pid 200 is a harness's
		UnderHarness: func(ctx context.Context, call *DaemonCall) bool {
			return call.Hello.PeerPid <= 0 || call.Hello.PeerPid == 200
		},
		Mail: func(*Sidecar) (MailOnApprovalClient, error) { return self.host.mail.client, nil },
		Scope: func(ctx context.Context, call *DaemonCall, scope *MemberReviewScope) error {
			if *scope != self.scope {
				return ErrMemberTeamScopeRefused
			}
			return nil
		},
		EndedCount: endedCount,
	}) {
		self.methods[method.Name] = method
	}
}

// Another app, on a session of its own.
func (self *testMailOnApprovalWorld) app() *testMailOnApprovalApp {
	return &testMailOnApprovalApp{world: self, session: make(chan struct{})}
}

// Calls name as the person's app, with edit applied to the call.
func (self *testMailOnApprovalApp) call(name string, params any, edit func(call *DaemonCall)) (*DaemonMailOnApprovalReply, error) {
	self.world.t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		self.world.t.Fatal(err)
	}
	method := self.world.methods[name]
	call := &DaemonCall{
		Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 100}, Params: encoded, Network: testNetworkId.String(),
		NetworkId: testNetworkId, Sidecar: self.world.core, Confirmed: method.Confirm, SessionDone: self.session,
	}
	if edit != nil {
		edit(call)
	}
	reply, err := method.Handler(self.world.t.Context(), call)
	if err != nil {
		return nil, err
	}
	if withdrawn, ok := reply.(*DaemonMailOnApprovalWithdrawReply); ok {
		return &DaemonMailOnApprovalReply{Done: withdrawn.Withdrawn}, nil
	}
	return reply.(*DaemonMailOnApprovalReply), nil
}

// The params of the completion world's draft, chosen to go on approval.
func (self *testMailOnApprovalWorld) draft() *DaemonMailOnApprovalSendParams {
	draft := testMailCompletionDraft()
	return &DaemonMailOnApprovalSendParams{
		DaemonMailOnApprovalParams: DaemonMailOnApprovalParams{MemberReviewScope: self.scope, WhenApproved: true},
		From:                       draft.From, To: draft.To, Cc: draft.Cc, Bcc: draft.Bcc, Subject: draft.Subject, Text: draft.Text,
	}
}

// The params of a new address, chosen to be made on approval.
func (self *testMailOnApprovalWorld) address(localPart string) *DaemonMailOnApprovalAddressParams {
	return &DaemonMailOnApprovalAddressParams{
		DaemonMailOnApprovalParams: DaemonMailOnApprovalParams{MemberReviewScope: self.scope, WhenApproved: true}, LocalPart: localPart,
	}
}

// Starts name and answers its handle and its approval, which must be held.
func (self *testMailOnApprovalApp) held(name string, params any) (Id, Id) {
	self.world.t.Helper()
	reply, err := self.call(name, params, nil)
	if err != nil || reply.Done || reply.Action == nil || reply.ApprovalId == nil || *reply.Action == *reply.ApprovalId {
		self.world.t.Fatalf("%s is not held: %+v, %v", name, reply, err)
	}
	return *reply.Action, *reply.ApprovalId
}

// Asks after action until it ended, or for none to wait.
func (self *testMailOnApprovalApp) wait(action Id, wait time.Duration) (*DaemonMailOnApprovalReply, error) {
	self.world.t.Helper()
	return self.call(DaemonMethodMailOnApprovalWait, &DaemonMailOnApprovalActionParams{
		Network: testNetworkId.String(), Action: action, WaitMs: wait.Milliseconds(),
	}, nil)
}

// Takes action back, and answers whether the daemon did.
func (self *testMailOnApprovalApp) withdraw(action Id) bool {
	self.world.t.Helper()
	reply, err := self.call(DaemonMethodMailOnApprovalWithdraw, &DaemonMailOnApprovalActionParams{Network: testNetworkId.String(), Action: action}, nil)
	if err != nil {
		self.world.t.Fatal(err)
	}
	return reply.Done
}

// How many approval requests this device filed.
func (self *testMailOnApprovalWorld) filedCount() int {
	inbox := self.host.world.inbox
	inbox.stateLock.Lock()
	defer inbox.stateLock.Unlock()
	return len(inbox.approvalIdRequests)
}

// Fails unless nothing was sent and no use of an approval was taken.
func (self *testMailOnApprovalWorld) nothingSent(when string, approvalIds ...Id) {
	self.t.Helper()
	if deposits := self.host.parts.snapshot(); len(deposits) != 0 {
		self.t.Errorf("%s: %d deposits", when, len(deposits))
	}
	for _, approvalId := range approvalIds {
		if reserves := self.host.world.state(approvalId).Reserves; len(reserves) != 0 {
			self.t.Errorf("%s: approval %s took %d uses", when, approvalId, len(reserves))
		}
	}
}

// One approval sends the exact message once. More asks answer the same send, and the same yes again sends nothing.
func TestMailOnApprovalDaemonSendsOnce(t *testing.T) {
	world := newTestMailOnApprovalWorld(t)
	app := world.app()
	action, approvalId := app.held(DaemonMethodMailOnApprovalSend, world.draft())
	if standing, err := app.wait(action, 0); err != nil || standing.Done || standing.ApprovalId == nil || *standing.ApprovalId != approvalId {
		t.Fatalf("before the decision: %+v, %v", standing, err)
	}
	request := world.host.request(approvalId, "Approving sends this message.")
	if len(request.Request.GetRunId()) != 0 || len(request.Request.GetAgentId()) != 0 {
		t.Fatal("the request names a run or an agent")
	}
	world.nothingSent("before the decision", approvalId)

	signed := world.host.approve(request)
	sent, err := app.wait(action, time.Minute)
	if err != nil || !sent.Done || sent.Send == nil || sent.Send.SendId == (Id{}) || len(sent.Send.Recipients) != 4 {
		t.Fatalf("after the approval: %+v, %v", sent, err)
	}
	if _, err := world.host.world.inbox.Receive(t.Context(), signed); err != nil {
		t.Fatal(err)
	}
	world.host.world.inbox.notify(approvalId)
	again, err := app.wait(action, time.Second)
	if err != nil || again.Send == nil || again.Send.SendId != sent.Send.SendId {
		t.Errorf("asked again: %+v, %v", again, err)
	}
	if app.withdraw(action) {
		t.Error("a send that was made was taken back")
	}
	if len(world.host.parts.snapshot()) != 1 || len(world.host.world.state(approvalId).Reserves) != 1 || world.host.world.status(approvalId) != ApprovalStatusSpent {
		t.Error("the approval was used other than once")
	}
}

// A clock whose timers are the test's to fire.
type testMailOnApprovalClock struct {
	RealClock
	timers chan testMailOnApprovalTimer
}

type testMailOnApprovalTimer struct {
	timeout  time.Duration
	function func()
}

func (self *testMailOnApprovalClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	self.timers <- testMailOnApprovalTimer{timeout: timeout, function: function}
	return func() bool { return false }
}

// A wait ends on the Sidecar's own clock, at the longest one the socket allows however long was asked for, and says that
// the action still waits.
func TestMailOnApprovalDaemonWaitEndsOnTheClock(t *testing.T) {
	world := newTestMailOnApprovalWorld(t)
	clock := &testMailOnApprovalClock{timers: make(chan testMailOnApprovalTimer, 1)}
	world.core.clock = clock
	app := world.app()
	action, approvalId := app.held(DaemonMethodMailOnApprovalSend, world.draft())
	for asked, want := range map[time.Duration]time.Duration{
		time.Second: time.Second, mailOnApprovalWaitMax: mailOnApprovalWaitMax, 48 * time.Hour: mailOnApprovalWaitMax,
	} {
		type answer struct {
			reply *DaemonMailOnApprovalReply
			err   error
		}
		answers := make(chan answer, 1)
		go func() {
			reply, err := app.wait(action, asked)
			answers <- answer{reply: reply, err: err}
		}()
		var timer testMailOnApprovalTimer
		select {
		case timer = <-clock.timers:
		case early := <-answers:
			t.Fatalf("a wait of %s ended with no timer: %+v, %v", asked, early.reply, early.err)
		}
		if timer.timeout != want {
			t.Errorf("a wait of %s takes %s, want %s", asked, timer.timeout, want)
		}
		timer.function()
		if standing := <-answers; standing.err != nil || standing.reply.Done || standing.reply.ApprovalId == nil || *standing.reply.ApprovalId != approvalId {
			t.Errorf("a wait of %s answered %+v, %v", asked, standing.reply, standing.err)
		}
	}
	world.nothingSent("after the waits", approvalId)
	if !app.withdraw(action) {
		t.Error("the action no longer waits")
	}
}

// One approval creates the exact address once.
func TestMailOnApprovalDaemonCreatesOnce(t *testing.T) {
	world := newTestMailOnApprovalWorld(t)
	app := world.app()
	action, approvalId := app.held(DaemonMethodMailOnApprovalAddress, world.address("letters"))
	path, err := MailAddressPath("letters@acme.root.example")
	if err != nil {
		t.Fatal(err)
	}
	if world.host.mail.configRepo.versionCount(path) != 0 {
		t.Fatal("the address stands before the approval")
	}
	world.host.approve(world.host.request(approvalId, "Approving creates this address."))
	created, err := app.wait(action, time.Minute)
	if err != nil || !created.Done || created.Address != "letters@acme.root.example" || created.Send != nil {
		t.Fatalf("after the approval: %+v, %v", created, err)
	}
	if world.host.mail.configRepo.versionCount(path) != 1 || len(world.host.world.state(approvalId).Reserves) != 1 {
		t.Error("the address was not created exactly once")
	}
}

// The words the person saw are the words that go: what the app does with its params later changes nothing, and a
// message with other words is another request, which the first one's approval does not send.
func TestMailOnApprovalDaemonSendsOnlyWhatWasShown(t *testing.T) {
	world := newTestMailOnApprovalWorld(t)
	app := world.app()
	params := world.draft()
	action, approvalId := app.held(DaemonMethodMailOnApprovalSend, params)
	request := world.host.request(approvalId, "Approving sends this message.")
	params.Text = "Dinner at nine."
	changed, changedApprovalId := app.held(DaemonMethodMailOnApprovalSend, params)
	if changedApprovalId == approvalId || world.host.request(changedApprovalId, "Approving sends this message.").Sha256() == request.Sha256() {
		t.Fatal("other words took the first request")
	}
	world.host.approve(request)
	if sent, err := app.wait(action, time.Minute); err != nil || sent.Send == nil {
		t.Fatalf("the approved one: %+v, %v", sent, err)
	}
	if standing, err := app.wait(changed, 0); err != nil || standing.Done {
		t.Errorf("the changed one: %+v, %v", standing, err)
	}
	if len(world.host.parts.snapshot()) != 1 || len(world.host.world.state(changedApprovalId).Reserves) != 0 {
		t.Error("the changed message went too")
	}
	if read := testMailSendRead(t, world.host.mail, MailFolderSent, "Plans"); read == nil {
		t.Error("no sent copy")
	}

	// the held copy itself no longer the one that was approved
	third, thirdApprovalId := app.held(DaemonMethodMailOnApprovalSend, world.draft())
	func() {
		client := world.host.mail.client
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		for completion := range client.completions {
			if completion.approvalId == thirdApprovalId {
				completion.action.Effect.(*mailSendEffect).content.draft.Text = "Changed"
			}
		}
	}()
	world.host.approve(world.host.request(thirdApprovalId, "Approving sends this message."))
	if refused, err := app.wait(third, time.Minute); !errors.Is(err, ErrApprovalRefused) {
		t.Errorf("a changed copy: %+v, %v", refused, err)
	}
	if len(world.host.parts.snapshot()) != 1 {
		t.Error("a changed copy went")
	}
}

// A reply with a file goes on approval as it was written: its thread and its file are in what the person approved and in
// what is sent, and either of them changed is another request.
func TestMailOnApprovalDaemonSendsThreadAndFiles(t *testing.T) {
	world := newTestMailOnApprovalWorld(t)
	app := world.app()
	client := world.host.mail.client
	draftId := NewId()
	file, err := client.AttachDraftFile(t.Context(), draftId, "lease.txt", strings.NewReader("the lease itself"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	request := func(name string, params *DaemonMailOnApprovalSendParams) (Id, *StoredApprovalRequest) {
		t.Helper()
		action, approvalId := app.held(DaemonMethodMailOnApprovalSend, params)
		request := world.host.request(approvalId, "Approving sends this message.")
		digest := string(request.Action.Action.GetBodySha256())
		if other, twice := seen[digest]; twice {
			t.Errorf("%s is the request of %s", name, other)
		}
		seen[digest] = name
		return action, request
	}
	params := world.draft()
	request("neither", params)
	params.InReplyTo, params.References, params.ReplySubject = "2@x.example", []string{"1@x.example"}, "Lease"
	request("a thread", params)
	params.DraftId, params.Files = &draftId, []*MailDraftFile{file}
	action, approved := request("both", params)
	world.host.approve(approved)
	if sent, err := app.wait(action, time.Minute); err != nil || sent.Send == nil {
		t.Fatalf("after the approval: %+v, %v", sent, err)
	}
	read := testMailSendRead(t, world.host.mail, MailFolderSent, params.Subject)
	if read == nil {
		t.Fatal("no sent copy")
	}
	headers := map[string]string{}
	for _, header := range read.Headers {
		headers[header.Name] = header.Value
	}
	if headers["In-Reply-To"] != "<2@x.example>" || !strings.Contains(headers["References"], "<1@x.example>") {
		t.Errorf("what was sent has the thread %q and %q", headers["In-Reply-To"], headers["References"])
	}
	if len(read.Attachments) != 1 || read.Attachments[0].Name != "lease.txt" {
		t.Errorf("what was sent has the files %+v", read.Attachments)
	}
	params.Files = []*MailDraftFile{{Id: NewId(), Name: file.Name, Type: file.Type, ByteCount: file.ByteCount, Sha256: file.Sha256}}
	filed := world.filedCount()
	if reply, err := app.call(DaemonMethodMailOnApprovalSend, params, nil); !errors.Is(err, ErrMailDraftFileAbsent) || world.filedCount() != filed {
		t.Errorf("a file that is not there: %+v, %v, %d requests where there were %d", reply, err, world.filedCount(), filed)
	}
}

// The time that a message's files get is for the request alone. One that waited for its approval longer than that still
// goes once it is approved, with its file, and once.
func TestMailOnApprovalDaemonSendsFilesApprovedLate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newTestMailOnApprovalWorld(t)
		app := world.app()
		draftId := NewId()
		file, err := world.host.mail.client.AttachDraftFile(t.Context(), draftId, "lease.txt", strings.NewReader("the lease itself"))
		if err != nil {
			t.Fatal(err)
		}
		params := world.draft()
		params.DraftId, params.Files = &draftId, []*MailDraftFile{file}
		action, approvalId := app.held(DaemonMethodMailOnApprovalSend, params)
		time.Sleep(daemonMailSendFilesTimeout + time.Minute)
		synctest.Wait()
		if standing, err := app.wait(action, 0); err != nil || standing.Done || standing.ApprovalId == nil || *standing.ApprovalId != approvalId {
			t.Fatalf("past the files' time: %+v, %v", standing, err)
		}
		world.nothingSent("before the approval", approvalId)
		approved := world.host.request(approvalId, "Approving sends this message.")
		world.host.approve(approved)
		sent, err := app.wait(action, time.Minute)
		if err != nil || sent.Send == nil {
			t.Fatalf("after the approval: %+v, %v", sent, err)
		}
		world.host.approve(approved)
		time.Sleep(daemonMailSendFilesTimeout + time.Minute)
		synctest.Wait()
		if again, err := app.wait(action, 0); err != nil || again.Send == nil || again.Send.SendId != sent.Send.SendId {
			t.Errorf("asked again: %+v, %v", again, err)
		}
		if deposits, uses := len(world.host.parts.snapshot()), len(world.host.world.state(approvalId).Reserves); deposits != 1 || uses != 1 {
			t.Errorf("one approval made %d deposits with %d uses", deposits, uses)
		}
		read := testMailSendRead(t, world.host.mail, MailFolderSent, params.Subject)
		if read == nil || len(read.Attachments) != 1 || read.Attachments[0].Name != "lease.txt" {
			t.Errorf("the sent copy: %+v", read)
		}
	})
}

// Without the person's choice in this very request, and their confirmation, nothing is filed. The daemon remembers no
// earlier choice.
func TestMailOnApprovalDaemonNeedsTheChoiceEachTime(t *testing.T) {
	world := newTestMailOnApprovalWorld(t)
	app := world.app()
	first, _ := app.held(DaemonMethodMailOnApprovalSend, world.draft())
	if !app.withdraw(first) {
		t.Fatal("no withdrawal")
	}
	filed := world.filedCount()
	unchosenDraft, unchosenAddress := world.draft(), world.address("letters")
	unchosenDraft.WhenApproved, unchosenAddress.WhenApproved = false, false
	for name, params := range map[string]any{DaemonMethodMailOnApprovalSend: unchosenDraft, DaemonMethodMailOnApprovalAddress: unchosenAddress} {
		if reply, err := app.call(name, params, nil); !errors.Is(err, ErrMailOnApprovalNotChosen) {
			t.Errorf("%s with the choice off: %+v, %v", name, reply, err)
		}
	}
	for name, params := range map[string]any{DaemonMethodMailOnApprovalSend: world.draft(), DaemonMethodMailOnApprovalAddress: world.address("letters")} {
		if !world.methods[name].Confirm {
			t.Errorf("%s is no Confirm method", name)
		}
		if reply, err := app.call(name, params, func(call *DaemonCall) { call.Confirmed = false }); !errors.Is(err, ErrMailOnApprovalNotChosen) {
			t.Errorf("%s unconfirmed: %+v, %v", name, reply, err)
		}
	}
	if now := world.filedCount(); now != filed {
		t.Errorf("%d requests filed", now-filed)
	}
	world.nothingSent("with no choice")
}

// Every method refuses a caller that is not the person's own app, and a start refuses another network, device,
// enrollment or member.
func TestMailOnApprovalDaemonRefusesOthers(t *testing.T) {
	world := newTestMailOnApprovalWorld(t)
	app := world.app()
	filed := world.filedCount()
	for name := range world.methods {
		for stranger, edit := range testMemberReviewStrangers() {
			if _, err := app.call(name, world.draft(), edit); !errors.Is(err, ErrMailOnApprovalPersonOnly) {
				t.Errorf("%s from %s: %v", name, stranger, err)
			}
		}
	}
	for other, edit := range map[string]func(scope *MemberReviewScope){
		"another network":    func(scope *MemberReviewScope) { scope.Network = NewId().String() },
		"another device":     func(scope *MemberReviewScope) { scope.SidecarId = NewId() },
		"another generation": func(scope *MemberReviewScope) { scope.Generation += 1 },
		"another member":     func(scope *MemberReviewScope) { scope.MemberId = NewId() },
	} {
		draft, address := world.draft(), world.address("letters")
		edit(&draft.MemberReviewScope)
		edit(&address.MemberReviewScope)
		if _, err := app.call(DaemonMethodMailOnApprovalSend, draft, nil); !errors.Is(err, ErrMemberTeamScopeRefused) {
			t.Errorf("a send for %s: %v", other, err)
		}
		if _, err := app.call(DaemonMethodMailOnApprovalAddress, address, nil); !errors.Is(err, ErrMemberTeamScopeRefused) {
			t.Errorf("an address for %s: %v", other, err)
		}
	}
	if now := world.filedCount(); now != filed {
		t.Errorf("%d requests filed", now-filed)
	}
	world.nothingSent("for others")
}

// The daemon's own signed enrollment is what a start is held to where the host sets no other check, and the mail's own
// member after it.
func TestMailOnApprovalDaemonHoldsTheMember(t *testing.T) {
	core, _, net, _ := newTestMemberTeamScope(t)
	testHostAsDaemon(t, core)
	mailAsked := 0
	self := map[string]*DaemonMethod{}
	for _, method := range DaemonMailOnApprovalMethods(&DaemonMailOnApprovalArgs{
		UnderHarness: func(context.Context, *DaemonCall) bool { return false },
		Mail: func(*Sidecar) (MailOnApprovalClient, error) {
			mailAsked += 1
			return nil, ErrMailUnbound
		},
	}) {
		self[method.Name] = method
	}
	identity := core.Identity()
	start := func(edit func(scope *MemberReviewScope)) error {
		params := &DaemonMailOnApprovalSendParams{From: "a@example.com", To: []string{"b@example.com"}}
		params.WhenApproved = true
		params.MemberReviewScope = MemberReviewScope{Network: identity.NetworkId.String(), SidecarId: identity.SidecarId, Generation: identity.Generation, MemberId: net.ownerMemberId}
		if edit != nil {
			edit(&params.MemberReviewScope)
		}
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		_, err = self[DaemonMethodMailOnApprovalSend].Handler(t.Context(), &DaemonCall{
			Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 100}, Params: encoded, Network: identity.NetworkId.String(),
			NetworkId: identity.NetworkId, Sidecar: core, Confirmed: true, SessionDone: make(chan struct{}),
		})
		return err
	}
	for other, edit := range map[string]func(scope *MemberReviewScope){
		"another network":    func(scope *MemberReviewScope) { scope.Network = NewId().String() },
		"another device":     func(scope *MemberReviewScope) { scope.SidecarId = NewId() },
		"another generation": func(scope *MemberReviewScope) { scope.Generation += 1 },
		"another member":     func(scope *MemberReviewScope) { scope.MemberId = NewId() },
		"no member":          func(scope *MemberReviewScope) { scope.MemberId = Id{} },
	} {
		if err := start(edit); !errors.Is(err, ErrMemberTeamScopeRefused) {
			t.Errorf("%s: %v", other, err)
		}
	}
	if mailAsked != 0 {
		t.Errorf("the mail was asked %d times for others", mailAsked)
	}
	if err := start(nil); !errors.Is(err, ErrMailUnbound) || mailAsked != 1 {
		t.Errorf("the daemon's own member: %v", err)
	}

	host := newTestMailCompletionHost(t)
	other := NewId()
	pending := func(id Id) { t.Fatal("filed for another member", id) }
	if _, err := host.mail.client.SendOnApprovalFor(t.Context(), other, testMailCompletionDraft(), pending); !errors.Is(err, ErrApprovalRefused) {
		t.Errorf("the mail's own check of a send: %v", err)
	}
	if _, err := host.mail.client.CreateAddressOnApprovalFor(t.Context(), other, "letters", pending); !errors.Is(err, ErrApprovalRefused) {
		t.Errorf("the mail's own check of an address: %v", err)
	}
}

// Two apps on one daemon send the same words. One yes finishes the one it was asked for, neither app can ask after or
// take back the other's, and the ordinary send of `ur` or another app neither joins the request nor spends its yes.
func TestMailOnApprovalDaemonKeepsAppsApart(t *testing.T) {
	world := newTestMailOnApprovalWorld(t)
	first, second := world.app(), world.app()
	firstAction, firstApprovalId := first.held(DaemonMethodMailOnApprovalSend, world.draft())
	secondAction, secondApprovalId := second.held(DaemonMethodMailOnApprovalSend, world.draft())
	if firstAction == secondAction || firstApprovalId == secondApprovalId {
		t.Fatal("two apps share one request")
	}
	// what another app can see of a request is its approval, which names no action
	if _, err := second.wait(firstApprovalId, 0); !errors.Is(err, ErrMailOnApprovalUnknown) {
		t.Errorf("asked by its approval: %v", err)
	}
	client := world.host.mail.client
	_, err := client.SubmitSend(t.Context(), testMailCompletionDraft())
	ordinary := world.host.world.pendingRequest(err)
	if ordinary.Request.GetVersion() != 2 || ordinary.ApprovalId() == firstApprovalId || ordinary.ApprovalId() == secondApprovalId {
		t.Fatal("an ordinary send joined an app's request")
	}
	// the yes to the ordinary send finishes neither app's
	if _, err := world.host.world.inbox.Receive(t.Context(), world.host.world.approve(ordinary)); err != nil {
		t.Fatal(err)
	}
	for name, app := range map[string]*testMailOnApprovalApp{"first": first, "second": second} {
		action := map[string]Id{"first": firstAction, "second": secondAction}[name]
		if standing, err := app.wait(action, 0); err != nil || standing.Done {
			t.Errorf("the %s app after another's yes: %+v, %v", name, standing, err)
		}
	}
	world.nothingSent("after a yes to an ordinary send", firstApprovalId, secondApprovalId)

	world.host.approve(world.host.request(firstApprovalId, "Approving sends this message."))
	if sent, err := first.wait(firstAction, time.Minute); err != nil || sent.Send == nil {
		t.Fatalf("the first app's: %+v, %v", sent, err)
	}
	if standing, err := second.wait(secondAction, 0); err != nil || standing.Done {
		t.Errorf("the second app's after the first's yes: %+v, %v", standing, err)
	}
	if len(world.host.parts.snapshot()) != 1 || len(world.host.world.state(secondApprovalId).Reserves) != 0 {
		t.Error("one yes finished two actions")
	}
	if !second.withdraw(secondAction) || second.withdraw(secondAction) {
		t.Error("the second app's withdrawal")
	}
}

// A restart between the yes and the send holds nothing: the yes sends nothing then, neither by itself nor through an
// ordinary send, even one that carries it.
func TestMailOnApprovalDaemonRestartHoldsNothing(t *testing.T) {
	world := newTestMailOnApprovalWorld(t)
	app := world.app()
	action, approvalId := app.held(DaemonMethodMailOnApprovalSend, world.draft())
	request := world.host.request(approvalId, "Approving sends this message.")
	// the daemon ends with its sessions, then another starts over the same approvals
	close(app.session)
	if _, err := app.wait(action, time.Minute); !errors.Is(err, ErrApprovalCancelled) && !errors.Is(err, context.Canceled) {
		t.Fatalf("as the daemon ended: %v", err)
	}
	world.host.world.open()
	world.start(0)
	signed := world.host.approve(request)
	next := world.app()
	if _, err := next.wait(action, 0); !errors.Is(err, ErrMailOnApprovalUnknown) {
		t.Errorf("the new daemon knows the action: %v", err)
	}
	client := world.host.mail.client
	_, err := client.SubmitSend(t.Context(), testMailCompletionDraft())
	if ordinary := world.host.world.pendingRequest(err); ordinary.ApprovalId() == approvalId {
		t.Error("an ordinary send took the yes")
	}
	carrying := testMailCompletionDraft()
	carrying.Action.Decision = &bridge.Signed{}
	if err := proto.Unmarshal(signed, carrying.Action.Decision); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SubmitSend(t.Context(), carrying); !errors.Is(err, ErrApprovalRefused) {
		t.Errorf("an ordinary send carrying the yes: %v", err)
	}
	world.nothingSent("after a restart", approvalId)
}

// An action ends with the session that started it, with the mail a lock or a sign-out closes, with its withdrawal,
// with a no and with its deadline. A yes afterwards sends nothing, and each ends with its own reason.
func TestMailOnApprovalDaemonEndsUnsent(t *testing.T) {
	for name, ending := range map[string]struct {
		end  func(world *testMailOnApprovalWorld, app *testMailOnApprovalApp, action Id, request *StoredApprovalRequest)
		want error
	}{
		"the session ended": {want: ErrApprovalCancelled, end: func(world *testMailOnApprovalWorld, app *testMailOnApprovalApp, action Id, request *StoredApprovalRequest) {
			close(app.session)
		}},
		"the mail closed": {want: ErrApprovalCancelled, end: func(world *testMailOnApprovalWorld, app *testMailOnApprovalApp, action Id, request *StoredApprovalRequest) {
			world.host.mail.client.Close()
		}},
		"withdrawn": {want: ErrApprovalCancelled, end: func(world *testMailOnApprovalWorld, app *testMailOnApprovalApp, action Id, request *StoredApprovalRequest) {
			if !app.withdraw(action) {
				t.Error("no withdrawal")
			}
		}},
		"denied": {want: ErrApprovalDenied, end: func(world *testMailOnApprovalWorld, app *testMailOnApprovalApp, action Id, request *StoredApprovalRequest) {
			denial := world.host.world.decision(request, world.host.world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 0)
			if _, err := world.host.world.inbox.Receive(t.Context(), denial); err != nil {
				t.Fatal(err)
			}
			world.host.world.inbox.notify(request.ApprovalId())
		}},
		"expired": {want: ErrApprovalExpired, end: func(world *testMailOnApprovalWorld, app *testMailOnApprovalApp, action Id, request *StoredApprovalRequest) {
			world.host.world.clock.advance(48 * time.Hour)
			world.host.world.inbox.notify(request.ApprovalId())
		}},
	} {
		world := newTestMailOnApprovalWorld(t)
		app, reader := world.app(), world.app()
		action, approvalId := app.held(DaemonMethodMailOnApprovalSend, world.draft())
		request := world.host.request(approvalId, "Approving sends this message.")
		ending.end(world, app, action, request)
		if reply, err := reader.wait(action, time.Minute); !errors.Is(err, ending.want) {
			t.Errorf("%s: %+v, %v", name, reply, err)
		}
		if name != "denied" && name != "expired" {
			world.host.approve(request)
		}
		world.nothingSent(name, approvalId)
	}
}

// Where the device's gate asks nobody in this process, the start answers the ordinary approval, which finishes nothing
// here, and names no action to wait for.
func TestMailOnApprovalDaemonAnswersAnOrdinaryApproval(t *testing.T) {
	world := newTestMailOnApprovalWorld(t)
	binding := *world.host.mail.client.binding
	world.host.mail.gate.pending = true
	binding.Gate = world.host.mail.gate
	world.host.mail.client.Bind(&binding)
	app := world.app()
	reply, err := app.call(DaemonMethodMailOnApprovalSend, world.draft(), nil)
	if err != nil || !reply.Done || reply.Action != nil || reply.ApprovalId == nil || reply.Send != nil || reply.Address != "" {
		t.Errorf("an ordinary approval: %+v, %v", reply, err)
	}
	world.nothingSent("an ordinary approval")
}

// The daemon keeps the results of the newest ended actions, so an app that lost one answer can ask again.
func TestMailOnApprovalDaemonKeepsAFewResults(t *testing.T) {
	world := newTestMailOnApprovalWorld(t)
	world.start(2)
	app := world.app()
	actions := []Id{}
	for range 3 {
		action, _ := app.held(DaemonMethodMailOnApprovalSend, world.draft())
		if !app.withdraw(action) {
			t.Fatal("no withdrawal")
		}
		if _, err := app.wait(action, time.Minute); !errors.Is(err, ErrApprovalCancelled) {
			t.Fatal(err)
		}
		actions = append(actions, action)
	}
	if _, err := app.wait(actions[0], 0); !errors.Is(err, ErrMailOnApprovalUnknown) {
		t.Errorf("the oldest: %v", err)
	}
	for _, action := range actions[1:] {
		if _, err := app.wait(action, 0); !errors.Is(err, ErrApprovalCancelled) {
			t.Errorf("a newer one: %v", err)
		}
	}
	names := []string{}
	for name := range world.methods {
		names = append(names, name)
	}
	slices.Sort(names)
	if want := []string{DaemonMethodMailOnApprovalAddress, DaemonMethodMailOnApprovalSend, DaemonMethodMailOnApprovalWait, DaemonMethodMailOnApprovalWithdraw}; !slices.Equal(names, want) {
		t.Errorf("the methods are %v", names)
	}
}
