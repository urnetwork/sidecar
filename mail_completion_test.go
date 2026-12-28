//go:build !sidecar_http && !js && !ios_extension

// QD-2011 through the actual approval inbox, gate, ledger, mailcfg and delivery code. All data, devices,
// messages and stores are synthetic. No SMTP sender or external service runs.
package sidecar

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The mail world's device owns the approval world's gate, with a second synthetic device for decisions.
type testMailCompletionHost struct {
	world     *testApprovalWorld
	mail      *mailClientTestWorld
	parts     *mailSendTestParts
	mailboxId Id
	events    []SidecarEvent
	refused   bool
}

// Install the same device and member in both fixtures. Lookups use the client's outbox and alias records.
func newTestMailCompletionHost(t *testing.T) *testMailCompletionHost {
	t.Helper()
	mail, parts, mailbox := newMailSendTestWorld(t)
	host := newTestMailCompletionHostOf(t, mail, mailbox)
	host.parts = parts
	return host
}

// The approval world's gate and lookups around a mail world a test already has.
func newTestMailCompletionHostOf(t *testing.T, mail *mailClientTestWorld, mailbox Id) *testMailCompletionHost {
	t.Helper()
	world := newTestApprovalWorld(t)
	world.spend.keys[mail.device] = world.spend.keys[world.spend.laptop]
	world.spend.laptop, world.spend.member = mail.device, mail.member
	world.states = &testApprovalStates{testSpendFixtureState: world.spend.state(), approvers: []Id{mail.member}}
	world.open()
	host := &testMailCompletionHost{world: world, mail: mail, mailboxId: mailbox}
	config, err := mail.client.mailConfig()
	if err != nil {
		t.Fatal(err)
	}
	config.gate = host
	world.lookups[SidecarActionAliasCreate] = config.Lookup
	world.lookups[SidecarActionAliasDelete] = config.Lookup
	binding := *mail.client.binding
	binding.Gate = host
	binding.Event = func(event SidecarEvent) {
		if event.Kind == SidecarEventMailSend || event.Kind == SidecarEventApprovalPending {
			host.events = append(host.events, event)
		}
	}
	mail.client.Bind(&binding)
	return host
}

// The installed gate, including after a simulated restart.
func (self *testMailCompletionHost) ApprovalGate() (*ApprovalGate, error) {
	return self.world.gate, nil
}

// The fixture's current local policy.
func (self *testMailCompletionHost) authorizePolicy(kind SidecarActionKind) error {
	if self.refused {
		return ErrSidecarGateDenied
	}
	return nil
}

// Send the original action through the real gate.
func (self *testMailCompletionHost) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	return self.world.gate.Authorize(ctx, action, decision)
}

// Keep an actual registered lookup.
func (self *testMailCompletionHost) RegisterEffectLookup(kind SidecarActionKind, lookup SidecarEffectLookup) func() {
	self.world.lookups[kind] = lookup
	return func() { delete(self.world.lookups, kind) }
}

// One deposit plus internet recipients in distinct header roles.
func testMailCompletionDraft() *MailSendArgs {
	return &MailSendArgs{From: testMailSendFrom, To: []string{testMailIngestRecipient, "reader@outside.example"},
		Cc: []string{"copy@outside.example"}, Bcc: []string{"blind@outside.example"}, Subject: "Plans", Text: "Dinner at eight."}
}

// Check the exact request a real approver renders and the prior build's closed version set.
func (self *testMailCompletionHost) request(id Id, disclosure string) *StoredApprovalRequest {
	self.world.t.Helper()
	request := self.world.pendingRequest(&ApprovalPendingError{ApprovalId: id})
	if request.Request.GetVersion() != 3 || request.Request.GetUses() != 1 || !strings.Contains(RenderApprovalRequest(request).Text(), disclosure) {
		self.world.t.Fatal("missing one-use disclosure")
	}
	if _, err := parseApprovalVersions(request.Bytes, CanonicalActionVersionKnown, func(version uint32) bool { return version == 1 || version == 2 }); !errors.Is(err, ErrApprovalVersionUnknown) {
		self.world.t.Fatal("an older approver accepted the request", err)
	}
	return request
}

// Retransmitted signed decisions and concurrent duplicate hints carry no additional authority.
func (self *testMailCompletionHost) approve(request *StoredApprovalRequest) []byte {
	self.world.t.Helper()
	signed := self.world.approve(request)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := self.world.inbox.Receive(self.world.t.Context(), signed); err != nil {
				self.world.t.Error(err)
			}
			self.world.inbox.notify(request.ApprovalId())
		}()
	}
	wg.Wait()
	return signed
}

// While the network may send no internet mail nobody is asked to approve any, on either path to the gate. The same
// draft goes once the account is verified, on a decision made then, and a retry of it still answers its send.
func TestMailSendAsksNobodyWhileTheNetworkMayNotSend(t *testing.T) {
	host := newTestMailCompletionHost(t)
	client, world := host.mail.client, host.world
	draft := &MailSendArgs{From: testMailSendFrom, To: []string{"reader@outside.example"}, Subject: "Plans", Text: "Dinner at eight."}
	stand := func(verified bool) {
		testMailSendBindOutbox(host.mail, newTestMailOutboxSigner(host.mail.device), testMailOutboxStanding(AbuseStandingStandard, verified))
	}
	refused := func(result *MailSendResult, err error) {
		t.Helper()
		if err != nil || result.SendId != (Id{}) || len(result.Recipients) != 1 || result.Recipients[0].Outcome != MailSendInternetRefused ||
			result.Recipients[0].Address != "reader@outside.example" {
			t.Fatalf("a send the network may not make: %+v, %v", result, err)
		}
	}
	stand(false)
	refused(client.SubmitSend(t.Context(), draft))
	refused(client.SendOnApproval(t.Context(), draft, func(id Id) { t.Errorf("a person was asked to approve %s", id) }))
	if len(host.events) != 0 || len(testMailSendOutbox(t, host.mail)) != 0 {
		t.Fatalf("a refused send raised %+v or queued", host.events)
	}

	stand(true)
	_, err := client.SubmitSend(t.Context(), draft)
	var pending *ApprovalPendingError
	if !errors.As(err, &pending) {
		t.Fatalf("the same draft on a verified account: %v", err)
	}
	host.approve(world.pendingRequest(pending))
	sent, err := client.SubmitSend(t.Context(), draft)
	if err != nil || sent.SendId == (Id{}) || len(sent.Recipients) != 1 || sent.Recipients[0].Outcome != MailSendQueued {
		t.Fatalf("the approved send: %+v, %v", sent, err)
	}

	// what went is not taken back by a standing lost after it
	stand(false)
	if again, err := client.SubmitSend(t.Context(), draft); err != nil || again.SendId != sent.SendId {
		t.Fatalf("a retry of the send that went: %+v, %v, want %s", again, err, sent.SendId)
	}
}

// A send wakes on verified intake, spends once and preserves the exact copy and original key.
func TestMailCompletionSend(t *testing.T) {
	host := newTestMailCompletionHost(t)
	client, world := host.mail.client, host.world
	draft := testMailCompletionDraft()
	waiting := make(chan Id, 1)
	type answer struct {
		result *MailSendResult
		err    error
	}
	finished := make(chan answer, 1)
	go func() {
		result, err := client.SendOnApproval(t.Context(), draft, func(id Id) { waiting <- id })
		finished <- answer{result: result, err: err}
	}()
	var id Id
	select {
	case id = <-waiting:
	case early := <-finished:
		t.Fatal("no pending action", early.err)
	case <-time.After(time.Minute):
		t.Fatal("no request")
	}
	request := host.request(id, "Approving sends this message.")
	if len(host.parts.snapshot()) != 0 || len(world.state(id).Reserves) != 0 {
		t.Fatal("effect before approval")
	}
	// The caller owns its slices. Changing them after submission cannot edit the retained input.
	draft.To[0], draft.Cc[0], draft.Bcc[0] = "other@outside.example", "also@outside.example", "else@outside.example"
	world.inbox.notify(NewId())
	world.inbox.notify(id)
	signed := host.approve(request)
	select {
	case done := <-finished:
		if done.err != nil || done.result == nil || !done.result.SentCopy || len(done.result.Recipients) != 4 ||
			done.result.Recipients[0].Address != testMailIngestRecipient || done.result.Recipients[2].Address != "copy@outside.example" ||
			done.result.Recipients[3].Address != "blind@outside.example" || len(done.result.EffectKey) == 0 {
			t.Fatalf("send result %+v, %v", done.result, done.err)
		}
		if len(host.events) != 2 || host.events[0].Kind != SidecarEventApprovalPending || host.events[1].Kind != SidecarEventMailSend ||
			host.events[1].ApprovalId == nil || *host.events[1].ApprovalId != id || host.events[1].SendId == nil ||
			*host.events[1].SendId != done.result.SendId || host.events[1].Outcome != "queued" {
			t.Fatal("wrong completion event", host.events)
		}
	case <-time.After(time.Minute):
		t.Fatal("the verified decision did not wake the send")
	}
	if _, err := world.inbox.Receive(t.Context(), signed); err != nil {
		t.Fatal(err)
	}
	if client.WithdrawApproval(id) || world.status(id) != ApprovalStatusSpent || len(world.state(id).Reserves) != 1 ||
		len(host.parts.snapshot()) != 1 || testMailSendRead(t, host.mail, MailFolderSent, "Plans") == nil {
		t.Fatal("wrong post-claim status, deposit count or sent copy")
	}
}

// Address creation spends exactly once. Loss of authority, identity, target or a local withdrawal prevents it.
func TestMailCompletionAddress(t *testing.T) {
	for _, step := range []string{"approve", "withdraw", "grant", "mailbox", "wrong device", "denied", "expired", "restart"} {
		t.Logf("Case %s", step)
		host := newTestMailCompletionHost(t)
		client, world := host.mail.client, host.world
		var id Id
		result, err := client.CreateAddressOnApproval(t.Context(), "letters", func(pending Id) {
			id = pending
			request := host.request(id, "Approving creates this address.")
			switch step {
			case "withdraw":
				if !client.WithdrawApproval(id) || client.WithdrawApproval(id) {
					t.Fatal("withdrawal not serialized")
				}
			case "grant":
				host.mail.configAuthority.grant(host.mail.device)
			case "mailbox":
				for completion := range client.completions {
					completion.mailboxId = NewId()
				}
			case "wrong device":
				world.gate.args.SidecarId = NewId()
			case "denied":
				denial := world.decision(request, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 0)
				if _, err := world.inbox.Receive(t.Context(), denial); err != nil {
					t.Fatal(err)
				}
				return
			case "expired":
				world.clock.advance(48 * time.Hour)
			case "restart":
				world.open()
			}
			host.approve(request)
		})
		if id == (Id{}) {
			t.Fatal("no address approval", err)
		}
		path, _ := MailAddressPath("letters@acme.root.example")
		if step == "approve" {
			if err != nil || result == nil || !result.Known || result.MailboxRepoId != host.mailboxId || host.mail.configRepo.versionCount(path) != 1 ||
				len(world.state(id).Reserves) != 1 || client.WithdrawApproval(id) {
				t.Fatalf("address result %+v, %v", result, err)
			}
		} else if err == nil || result != nil || host.mail.configRepo.versionCount(path) != 0 || len(world.state(id).Reserves) != 0 {
			t.Fatal("unexpected address action", result, err)
		}
	}
}

// An inexact action, any missing authority or an interrupted lifetime cannot spend. Legacy submission, even
// with a signed approval explicitly in hand, cannot reuse a withdrawn action after restart.
func TestMailCompletionRefusal(t *testing.T) {
	for _, step := range []string{"from", "to", "cc", "bcc", "roles", "subject", "body", "network", "member", "policy", "sender", "holder", "withdraw", "close", "cancel", "revoke", "denied", "expired", "harness"} {
		t.Logf("Case %s", step)
		testMailCompletionRefusal(t, step)
	}
}

// Cancel this request before starting another refusal case.
func testMailCompletionRefusal(t *testing.T, step string) {
	t.Helper()
	host := newTestMailCompletionHost(t)
	client, world := host.mail.client, host.world
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var id Id
	var signed []byte
	result, err := client.SendOnApproval(ctx, testMailCompletionDraft(), func(pending Id) {
		id = pending
		request := host.request(id, "Approving sends this message.")
		var completion *mailCompletion
		for current := range client.completions {
			completion = current
		}
		draft := completion.action.Effect.(*mailSendEffect).content.draft
		switch step {
		case "from":
			draft.From = "other@acme.root.example"
		case "to":
			draft.To[0] = "changed@outside.example"
		case "cc":
			draft.Cc[0] = "changed@outside.example"
		case "bcc":
			draft.Bcc[0] = "changed@outside.example"
		case "roles":
			draft.Cc, draft.Bcc = nil, append(draft.Cc, draft.Bcc...)
		case "subject":
			draft.Subject = "Changed"
		case "body":
			draft.Text = "Changed"
		case "network":
			completion.networkId = NewId()
		case "member":
			completion.memberId = NewId()
		case "policy":
			host.refused = true
		case "sender":
			delete(host.parts.maySend, host.mail.device.String()+" "+testMailSendFrom)
		case "holder":
			holderId := NewId()
			client.storageStateOverride = func() *SidecarStorageState {
				return &SidecarStorageState{Mode: string(StorageModeIsland), Holder: "Laptop", HolderId: &holderId}
			}
		case "withdraw":
			if !client.WithdrawApproval(id) {
				t.Fatal("withdrawal failed")
			}
		case "close":
			client.Close()
		case "cancel":
			cancel()
		case "denied":
			denial := world.decision(request, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 0)
			if _, err := world.inbox.Receive(t.Context(), denial); err != nil {
				t.Fatal(err)
			}
			return
		case "expired":
			world.clock.advance(48 * time.Hour)
		case "harness":
			attempt := world.decision(request, world.spend.laptop, protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 1)
			if _, err := world.inbox.Receive(t.Context(), attempt); !errors.Is(err, ErrApprovalRefused) {
				t.Fatal("harness accepted", err)
			}
			client.WithdrawApproval(id)
			return
		}
		signed = host.approve(request)
		if step == "revoke" {
			delete(world.states.approvalCapable, [2]Id{world.spend.phone, world.spend.member})
			// the approval counts for nothing: the request waits for another, here until it is withdrawn
			if status, err := world.inbox.Status(id); err != nil || status.State != ApprovalStatusPending {
				t.Fatal("a revoked device's approval still counts", status, err)
			}
			client.WithdrawApproval(id)
		}
	})
	if id == (Id{}) || err == nil || result != nil || len(world.state(id).Reserves) != 0 || len(host.parts.snapshot()) != 0 ||
		len(host.events) != 2 || host.events[1].SendId != nil || host.events[1].ApprovalId == nil || *host.events[1].ApprovalId != id {
		t.Fatal("unexpected use or event", err, result, host.events)
	}
	if step == "withdraw" {
		world.open()
		fresh := testMailCompletionDraft()
		_, err := client.SubmitSend(t.Context(), fresh)
		next := world.pendingRequest(err)
		if next.ApprovalId() == id || next.Request.GetVersion() != 2 {
			t.Fatal("legacy request joined version 3")
		}
		fresh.Action.Decision = &bridge.Signed{}
		if err := proto.Unmarshal(signed, fresh.Action.Decision); err != nil {
			t.Fatal(err)
		}
		if _, err := client.SubmitSend(t.Context(), fresh); !errors.Is(err, ErrApprovalRefused) || len(host.parts.snapshot()) != 0 {
			t.Fatal("explicit presentation reused a withdrawn decision", err)
		}
	}
}

// A host that cannot expose a local gate keeps its ordinary pending result. Agent and template requests
// cannot enter the completion route.
func TestMailCompletionLegacy(t *testing.T) {
	mail, parts, _ := newMailSendTestWorld(t)
	mail.gate.pending = true
	pending := func(id Id) { t.Fatal("legacy host advertised completion", id) }
	draft := testMailCompletionDraft()
	if _, err := mail.client.SendOnApproval(t.Context(), draft, pending); !errors.As(err, new(*ApprovalPendingError)) {
		t.Fatal(err)
	}
	if _, err := mail.client.CreateAddressOnApproval(t.Context(), "letters", pending); !errors.As(err, new(*ApprovalPendingError)) {
		t.Fatal(err)
	}
	draft.Uses = 2
	if _, err := mail.client.SendOnApproval(t.Context(), draft, pending); !errors.Is(err, ErrMailSendInvalid) {
		t.Fatal(err)
	}
	id := NewId()
	draft.Uses = 1
	draft.Action.AgentId = &id
	if _, err := mail.client.SendOnApproval(t.Context(), draft, pending); !errors.Is(err, ErrMailSendInvalid) || len(parts.snapshot()) != 0 {
		t.Fatal(err)
	}
}

// Version 3 is closed to all other action shapes. Only the request version changes. The action and the
// signed decision keep their own version and field rules.
func TestMailCompletionVersions(t *testing.T) {
	world := newTestApprovalWorld(t)
	mail := world.mailAction("reader@outside.example")
	alias, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionAliasCreate), Alias: "letters"})
	if err != nil {
		t.Fatal(err)
	}
	group, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionAliasCreate), Alias: "letters", AliasGroup: "team"})
	if err != nil {
		t.Fatal(err)
	}
	template, err := NewMailTemplateAction(testMailSendFrom, []string{"reader@outside.example"})
	if err != nil {
		t.Fatal(err)
	}
	target, err := (&FetchClient{settings: DefaultFetchSettings()}).checkUrl("https://example.com/u/opaque-token")
	if err != nil {
		t.Fatal(err)
	}
	unsubscribe, err := mailUnsubscribeAction(NewId(), MailMessageRef{Month: MailYearMonthOf(testMailIngestReceiveMillis), Id: NewId()},
		&mailUnsubscribePrepared{target: target, storedSha256: make([]byte, 32), host: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"mail", "address", "unsubscribe", "group", "template", "dns", "run", "agent", "taint", "summary", "zero", "two"} {
		t.Logf("Case %s", step)
		canonical := mail.Bytes
		switch step {
		case "address":
			canonical = alias.Bytes
		case "unsubscribe":
			canonical = unsubscribe.Bytes
		case "group":
			canonical = group.Bytes
		case "template":
			canonical = template.Bytes
		case "dns":
			canonical = testRecordStored(t, testRecordDnsAction())
		}
		request := testRecordRequest(t, canonical)
		request.Version, request.Uses = 3, 1
		request.RunId, request.AgentId, request.Summary = nil, nil, ""
		switch step {
		case "run":
			request.RunId = NewId().Bytes()
		case "agent":
			request.AgentId = NewId().Bytes()
		case "taint":
			request.Tainted = true
		case "summary":
			request.Summary = "agent supplied"
		case "zero":
			request.Uses = 0
		case "two":
			request.Uses = 2
		}
		_, err := ParseStoredApprovalRequest(testRecordStored(t, request))
		if step == "mail" || step == "address" || step == "unsubscribe" {
			if err != nil {
				t.Fatal(err)
			}
		} else if !errors.Is(err, ErrRecordStoredInvalid) {
			t.Fatal("wrong shape accepted", err)
		}
	}
}

// A new explicit call cannot join a stale id, even when it carries byte-identical input. The client retains
// no action beyond its memory limit and cannot run a prior decision after cancellation.
func TestMailCompletionBounded(t *testing.T) {
	host := newTestMailCompletionHost(t)
	client, world := host.mail.client, host.world
	client.settings.ApprovalPendingMaxCount = 1
	var first Id
	_, err := client.SendOnApproval(t.Context(), testMailCompletionDraft(), func(id Id) {
		first = id
		_, err := client.SendOnApproval(t.Context(), testMailCompletionDraft(), func(Id) { t.Fatal("over capacity") })
		if !errors.Is(err, ErrApprovalRefused) {
			t.Fatal("unbounded waits", err)
		}
		if !client.WithdrawApproval(id) {
			t.Fatal("withdrawal failed")
		}
	})
	if !errors.Is(err, ErrApprovalCancelled) {
		t.Fatal("missing terminal withdrawal", err)
	}
	_, err = client.SendOnApproval(t.Context(), testMailCompletionDraft(), func(id Id) {
		if first == id {
			t.Fatal("stale id reused")
		}
		host.approve(host.request(first, "Approving sends this message."))
		client.WithdrawApproval(id)
	})
	if !errors.Is(err, ErrApprovalCancelled) || len(world.state(first).Reserves) != 0 || len(host.parts.snapshot()) != 0 || len(client.completions) != 0 {
		t.Fatal("stale approval spent or a pending action leaked", err)
	}
}

// An installed gate keeps ordinary calls. Only the one exact call on its original Sidecar can reach a private
// native gate, and it can enter once. No unscoped call can borrow it even concurrently.
func TestMailCompletionNativeScope(t *testing.T) {
	owner := &Sidecar{}
	action := testSidecarAction(t, SidecarActionMail)
	private := &testRecordingGate{}
	scoped := func() *sidecarMailGate { return &sidecarMailGate{owner: owner, action: action, gate: private} }
	contextFor := func(scope *sidecarMailGate) context.Context {
		return context.WithValue(t.Context(), sidecarMailGateKey{}, scope)
	}
	ctx := contextFor(scoped())
	copied := *action
	if !errors.Is(owner.Authorize(ctx, &copied, nil), ErrSidecarGateDenied) ||
		!errors.Is((&Sidecar{}).Authorize(ctx, action, nil), ErrSidecarGateDenied) ||
		!errors.Is(owner.Authorize(ctx, action, &bridge.Signed{}), ErrSidecarGateDenied) {
		t.Fatal("another call reached the private gate")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if !errors.Is(owner.Authorize(cancelled, action, nil), ErrSidecarGateDenied) {
		t.Fatal("cancelled call passed")
	}
	malformed := testSidecarAction(t, SidecarActionMail)
	malformed.Canonical = nil
	if !errors.Is(owner.Authorize(ctx, malformed, nil), ErrSidecarActionInvalid) {
		t.Fatal("malformed action reached gate")
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := owner.Authorize(ctx, action, nil); err != nil && !errors.Is(err, ErrSidecarGateDenied) {
				t.Error(err)
			}
			if !errors.Is(owner.Authorize(t.Context(), action, nil), ErrSidecarGateDenied) {
				t.Error("ordinary call borrowed a gate")
			}
		}()
	}
	wg.Wait()
	if len(private.actions) != 1 || !owner.mailGateAbsent() {
		t.Fatal("private gate escaped or replayed")
	}
	installed := &testRecordingGate{}
	remove := owner.InstallGate(installed)
	defer remove()
	if err := owner.Authorize(t.Context(), action, nil); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(owner.Authorize(contextFor(scoped()), action, nil), ErrSidecarGateDenied) ||
		len(installed.actions) != 1 || len(private.actions) != 1 {
		t.Fatal("replaced an installed host")
	}
}

// The private route takes a send, a personal address and an unsubscribe, and no other outward action.
func TestMailCompletionNativeKinds(t *testing.T) {
	owner := &Sidecar{}
	for _, kind := range sidecarGateKinds {
		action, private := testSidecarAction(t, kind), &testRecordingGate{}
		ctx := context.WithValue(t.Context(), sidecarMailGateKey{}, &sidecarMailGate{owner: owner, action: action, gate: private})
		completes := kind == SidecarActionMail || kind == SidecarActionAliasCreate || kind == SidecarActionMailUnsubscribe
		if err := owner.Authorize(ctx, action, nil); (err == nil) != completes || (len(private.actions) == 1) != completes {
			t.Errorf("kind %d reached the private gate %d times: %v", kind, len(private.actions), err)
		}
	}
}

// Join a private gate to the real address action with a synthetic current-state probe. The request continues
// through Sidecar.Authorize, the real inbox, spend and alias creation. Neither route becomes a host gate.
func TestMailCompletionNativeAddress(t *testing.T) {
	for _, step := range []string{"approved", "stale", "replaced", "unavailable"} {
		t.Logf("Case %s", step)
		testMailCompletionNativeAddress(t, step)
	}
}

// Keep the private gate and pending completion local to one address attempt.
func testMailCompletionNativeAddress(t *testing.T, step string) {
	t.Helper()
	host := newTestMailCompletionHost(t)
	world, client := host.world, host.mail.client
	owner := &Sidecar{}
	if step == "unavailable" {
		if _, err := client.localCompletionGate(t.Context(), owner, client.binding.Engine); !errors.Is(err, ErrApprovalNoState) {
			t.Fatal(err)
		}
		return
	}
	available := true
	var id Id
	completion, err := client.newCompletion(t.Context(), nil, func(pending Id) {
		id = pending
		switch step {
		case "stale":
			available = false
		case "replaced":
			remove := owner.InstallGate(&testRecordingGate{})
			t.Cleanup(remove)
		}
		host.approve(host.request(id, "Approving creates this address."))
	})
	if err != nil || completion == nil {
		t.Fatal(err)
	}
	defer completion.remove()
	completion.localPart = "letters"
	completion.native = &mailNativeGate{owner: owner, gate: world.gate, current: func(engine *AclEngine) bool { return available && owner.mailGateAbsent() }}
	config, err := client.mailConfig()
	if err != nil {
		t.Fatal(err)
	}
	client.binding.Gate = owner
	config.gate = owner
	ctx := context.WithValue(t.Context(), mailCompletionKey{}, completion)
	address, err := client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "letters"})
	if id == (Id{}) {
		t.Fatal("no request", err)
	}
	if step == "approved" {
		if err != nil || address == nil || !address.Known || len(world.state(id).Reserves) != 1 || !owner.mailGateAbsent() {
			t.Fatal("private address", err)
		}
	} else if err == nil || address != nil || len(world.state(id).Reserves) != 0 {
		t.Fatal("used stale native state")
	}
}

// Once the use is claimed, withdrawal cannot undo it. A copied action presented with the same signed decision
// must not join the active spend or learn the first caller's result.
func TestMailCompletionClaim(t *testing.T) {
	host := newTestMailCompletionHost(t)
	client, world := host.mail.client, host.world
	probed := false
	address, err := client.CreateAddressOnApproval(t.Context(), "letters", func(id Id) {
		request := host.request(id, "Approving creates this address.")
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(host.approve(request), signed); err != nil {
			t.Fatal(err)
		}
		var copied SidecarAction
		for completion := range client.completions {
			copied = *completion.action
		}
		host.mail.configRepo.beforeWrite = func() {
			probed = true
			if client.WithdrawApproval(id) {
				t.Fatal("claimed use withdrawn")
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := world.gate.Authorize(ctx, &copied, signed); !errors.Is(err, ErrApprovalRefused) || copied.Outcome != nil {
				t.Error("copied presentation joined the live spend", err)
			}
		}
	})
	if !probed || err != nil || address == nil || !address.Known {
		t.Fatal("missing claimed address or probe", err)
	}
}

// Construct the native gate over a signed local projection and an enrolled in-memory store. Only a gate
// built from the live identity, log and matching installed rows can file or spend. A later enrollment of
// the same device in the same network cannot revive a gate that began before sign-out.
func TestMailCompletionNativeState(t *testing.T) {
	net := newTestConfigNet(t)
	instance, _, _ := enrolledInstance(t)
	enrollTestNetwork(t, instance, net.networkId)
	device := net.owner.sidecarId
	owner := &Sidecar{instance: instance, networkId: &net.networkId, settings: validSidecarSettings(), log: NewNoopLogger()}
	owner.identity = &SidecarIdentity{SidecarId: device, NetworkId: net.networkId, ClientId: NewId(), Generation: 1, IdentityPublicKey: net.owner.publicKey()}
	config := &ConfigClient{}
	config.configLog.Store(net.log)
	engine := NewAclEngine(device, nil, nil, nil)
	follower := &SidecarConfigFollower{sidecar: owner, state: NewMonitorValue(SidecarConfigFollowerStanding), client: config, aclEngine: engine}
	owner.configFollower.Store(follower)
	client := &MailClient{networkId: net.networkId, sidecarId: device, sidecar: owner}
	if _, err := client.localCompletionGate(t.Context(), owner, engine); !errors.Is(err, ErrApprovalNoState) {
		t.Fatal("accepted a projection before ACL installation", err)
	}
	rows, err := config.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Install(rows, nil); err != nil {
		t.Fatal(err)
	}
	active, err := client.localCompletionGate(t.Context(), owner, engine)
	if err != nil || active == nil || !active.current(engine) || !owner.mailGateAbsent() {
		t.Fatal("could not build a private gate", err)
	}
	ledger, err := owner.ApprovalLedger()
	if err != nil || active.gate.args.Ledger != ledger {
		t.Fatal("wrong local ledger", err)
	}
	if again, err := client.localCompletionGate(t.Context(), owner, engine); err != nil || again != active {
		t.Fatal("did not reuse the same inbox", err)
	}
	// an approved recipient is checked under the same state, as the device binds it, unless a host's own gate stands
	bound, err := NewMailClient(&MailClientArgs{NetworkId: net.networkId, SidecarId: device, Store: newTestMemoryStore()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bound.Close)
	bound.sidecar = owner
	bound.bindFromSidecar(t.Context(), nil)
	spendState := func() (SpendState, error) {
		bound.stateLock.Lock()
		defer bound.stateLock.Unlock()
		return bound.binding.SpendState()
	}
	if state, err := spendState(); err != nil || state == nil {
		t.Fatal("an app with no installed gate reads no state for its approved recipients", err)
	}
	remove := owner.InstallGate(&testRecordingGate{})
	if _, err := spendState(); !errors.Is(err, ErrApprovalNoState) {
		t.Fatal("an installed gate that is no approval gate did not keep the check", err)
	}
	remove()
	reject := func(what string) {
		t.Helper()
		if _, err := active.gate.args.states(); !errors.Is(err, ErrApprovalNoState) || active.current(engine) || !owner.mailGateAbsent() {
			t.Fatal(what, err)
		}
	}
	config.startFork.Store(&ConfigForkError{N: net.n})
	reject("forked client")
	if _, err := spendState(); !errors.Is(err, ErrApprovalNoState) {
		t.Fatal("a forked client gave a state for approved recipients", err)
	}
	config.startFork.Store(nil)
	owner.identity.Generation++
	reject("replaced client")
	owner.identity.Generation--
	key := owner.identity.IdentityPublicKey
	owner.identity.IdentityPublicKey = make([]byte, len(key))
	reject("wrong identity key")
	if _, err := client.localCompletionGate(t.Context(), owner, engine); !errors.Is(err, ErrApprovalNoState) {
		t.Fatal("built a gate for a key the config did not admit", err)
	}
	owner.identity.IdentityPublicKey = key
	network := net.networkId
	owner.networkId = &network
	reject("re-enrollment")
	next, err := client.localCompletionGate(t.Context(), owner, engine)
	if err != nil || next == active || !next.current(engine) {
		t.Fatal("shared an inbox across enrollments", err)
	}
	follower.moveTo(SidecarConfigFollowerClosed, "")
	if next.current(engine) || !owner.mailGateAbsent() {
		t.Fatal("closed follower supplied approval state")
	}
	if _, err := spendState(); !errors.Is(err, ErrApprovalNoState) {
		t.Fatal("a closed follower gave a state for approved recipients", err)
	}
}
