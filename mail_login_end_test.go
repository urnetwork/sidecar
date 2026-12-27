//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// LOGIN-DONE-1 (UI-157, P0): "Done with this login" on a burner's vault and mailbox, its messages stored by the real
// ingest, its lists' server on loopback and its gate the real approval gate, on which no request may be filed. One
// confirmation unsubscribes from the site's own signed lists, one that mailed once among them, and from no other
// sender's, burns the address and puts the login in Trash, in that order, each step shown. A failed unsubscribe doesn't
// stop the burn, and a failed burn keeps the login. An address that another login uses is kept. Put back restores the
// login for 30 days. No agent reaches it: the gate takes the confirmation for that one action alone, and ur daemon asks
// the person for the computer's unlock. Every name and address is synthetic.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A burner made for shop.sender.example, the list server as the way out, and the real gate.
type testLoginEndWorld struct {
	*mailBurnerTestWorld
	mailboxId Id
	list      *testMailUnsubscribeList
	approvals *testApprovalWorld
	created   *MailBurnerCreated
}

func newTestLoginEndWorld(t *testing.T) *testLoginEndWorld {
	t.Helper()
	world := &testLoginEndWorld{mailBurnerTestWorld: newMailBurnerTestWorld(t), list: newTestMailUnsubscribeList(t), approvals: newTestApprovalWorld(t)}
	mailboxId, err := world.client.mailboxId()
	if err != nil {
		t.Fatal(err)
	}
	world.mailboxId = mailboxId
	if world.created, err = world.client.CreateBurner(t.Context(), &MailBurnerCreateArgs{Site: "shop.sender.example"}); err != nil {
		t.Fatal(err)
	}
	password := "a synthetic password"
	if _, err := world.client.UpdateVaultEntry(t.Context(), &MailVaultEntryUpdate{EntryId: world.created.EntryId, Password: &password}); err != nil {
		t.Fatal(err)
	}
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	bound := *binding
	bound.Gate = &testMailUnsubscribeApprovalGate{world: world.approvals}
	world.client.Bind(&bound)
	testMailUnsubscribeUse(world.client, world.list)
	return world
}

// Gives the world's device its member's outbox, as a consented device has it: the burner's world binds no policy.
func (self *testLoginEndWorld) mayQueue() {
	self.client.stateLock.Lock()
	defer self.client.stateLock.Unlock()
	self.client.partsOverride = &testMailBurnerReplyParts{
		mailSendTestParts: &mailSendTestParts{mailClientTestParts: self.parts.mailClientTestParts},
		vaultParts:        self.parts,
	}
}

// One message of shape to the burner, its sender's domain the one that passed at reception.
func (self *testLoginEndWorld) deposit(shape *testMailUnsubscribeShape, subject string, domain string) {
	self.t.Helper()
	message := shape.raw(subject)
	trailer := testMailIngestTrailer(self.ingest.receiverId, message)
	trailer.Recipients = []string{self.created.Address}
	trailer.Evidence.Spf.Domain = domain
	trailer.Evidence.Dkim[0].Domain = domain
	self.ingest.repo.deposit(self.ingest.receiverId, self.ingest.receiverId, testMailIngestPlaintext(self.t, message, trailer))
	self.ingestAll(self.mailboxId)
}

// The review, which must be answered.
func (self *testLoginEndWorld) review() *MailLoginEndReview {
	self.t.Helper()
	review, err := self.client.ReviewLoginEnd(self.t.Context(), self.created.EntryId)
	if err != nil {
		self.t.Fatal(err)
	}
	return review
}

// The confirmed act over the login as it stands now.
func (self *testLoginEndWorld) end() (*MailLoginEndState, error) {
	self.t.Helper()
	return self.client.EndLogin(self.t.Context(), self.created.EntryId, &MailLoginEndArgs{Review: self.review().Review, Confirmed: true})
}

// Fails unless state is these three steps and this reason.
func testLoginEndSteps(t *testing.T, when string, state *MailLoginEndState, unsubscribe string, reason string, burn string, deleted string) {
	t.Helper()
	want := MailLoginEndState{Unsubscribe: unsubscribe, UnsubscribeReason: reason, Burn: burn, Delete: deleted}
	if state == nil || *state != want {
		t.Fatalf("%s: %+v, want %+v", when, state, want)
	}
}

func TestLoginDoneUnsubscribesBurnsAndPutsTheLoginInTrash(t *testing.T) {
	world := newTestLoginEndWorld(t)
	ctx := t.Context()
	world.deposit(testMailUnsubscribeDefault(), "Weekly list", "sender.example")
	stranger := testMailUnsubscribeDefault()
	stranger.list = "<https://example.org/u/a-stranger>"
	stranger.from = "Someone <news@stranger.example>"
	stranger.signatures[0].domain = "stranger.example"
	world.deposit(stranger, "Other list", "stranger.example")

	review := world.review()
	testLoginEndSteps(t, "before the tap", &review.State, MailLoginEndWaiting, "", MailLoginEndWaiting, MailLoginEndWaiting)
	if review.ListCount != 1 || review.Address != world.created.Address || review.SiteUrl != "https://shop.sender.example" || review.Site == "" || len(review.KeptFor) != 0 {
		t.Fatalf("the review %+v", review)
	}
	if _, err := world.client.EndLogin(ctx, world.created.EntryId, &MailLoginEndArgs{Review: review.Review}); !errors.Is(err, ErrMailClientInvalid) {
		t.Fatalf("an act nobody confirmed: %v", err)
	}
	if _, err := world.client.EndLogin(ctx, world.created.EntryId, &MailLoginEndArgs{Review: "another login's", Confirmed: true}); !errors.Is(err, ErrMailLoginEndChanged) {
		t.Fatalf("an act on something else than was shown: %v", err)
	}
	if len(world.list.taken()) != 0 || !world.resolve(world.created.Address).Known {
		t.Fatal("a refused act did something")
	}

	// while the list is asked the address still stands, and the steps say where the act is
	var asked []MailLoginEndState
	state := world.client.unsubscribeState()
	state.stateLock.Lock()
	state.egress = func() (*FetchClient, FetchSessionOpener, error) {
		running, err := world.client.LoginEndState(ctx, world.created.EntryId)
		if err != nil || !world.resolve(world.created.Address).Known {
			t.Errorf("the address was gone before the list was asked: %v", err)
			return nil, nil, ErrMailUnsubscribeEgress
		}
		asked = append(asked, *running)
		return world.list.egress()
	}
	state.stateLock.Unlock()

	ended, err := world.client.EndLogin(ctx, world.created.EntryId, &MailLoginEndArgs{Review: review.Review, Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	testLoginEndSteps(t, "the act", ended, MailLoginEndDone, "", MailLoginEndDone, MailLoginEndDone)
	if len(asked) != 1 || asked[0] != (MailLoginEndState{Unsubscribe: MailLoginEndWorking, Burn: MailLoginEndWaiting, Delete: MailLoginEndWaiting, Running: true}) {
		t.Fatalf("the steps while the list was asked %+v", asked)
	}
	if taken := world.list.taken(); len(taken) != 1 || taken[0].method != http.MethodPost || taken[0].path != "/u/opaque-token" {
		t.Fatalf("%d requests: the site's list alone is left", len(taken))
	}
	if !world.approvals.nothingFiled() {
		t.Fatal("the act filed a request beside the person's one confirmation")
	}
	if book, err := world.client.blockBook(ctx); err != nil || len(book.decisions) != 0 {
		t.Fatalf("the act left %d decisions in bw/: %v", len(book.decisions), err)
	}
	if world.resolve(world.created.Address).Known {
		t.Fatal("the address still takes mail")
	}

	// in Trash the login is in no list, fills nothing, takes no write and comes back whole
	if entries, err := world.client.VaultEntries(ctx); err != nil || len(entries) != 0 {
		t.Fatalf("the login still stands: %d, %v", len(entries), err)
	}
	if _, err := world.client.VaultEntry(ctx, world.created.EntryId); !errors.Is(err, ErrMailVaultEntryAbsent) {
		t.Fatalf("a login in Trash was read: %v", err)
	}
	if _, err := world.client.PutVaultEntry(ctx, &protocol.VaultEntry{EntryId: world.created.EntryId.Bytes(), Title: "another"}); !errors.Is(err, ErrMailVaultEntryAbsent) {
		t.Fatalf("a login in Trash was written over: %v", err)
	}
	vault, err := world.client.Vault()
	if err != nil {
		t.Fatal(err)
	}
	if filled, err := vault.fillLogins(ctx, &MailFillQuery{Origin: "https://shop.sender.example", Max: 8}); err != nil || len(filled.Logins) != 0 {
		t.Fatalf("a login in Trash is offered to a sign-in form: %+v, %v", filled, err)
	}
	if _, err := world.client.ReviewLoginEnd(ctx, world.created.EntryId); !errors.Is(err, ErrMailVaultEntryAbsent) {
		t.Fatalf("a login in Trash was reviewed: %v", err)
	}
	now := world.clock.Now().UnixMilli()
	trashed, err := world.client.TrashedVaultEntries(ctx)
	if err != nil || len(trashed) != 1 || trashed[0].EntryId != world.created.EntryId || !trashed[0].Burned ||
		trashed[0].TrashedMillis != now || trashed[0].EndsMillis != now+(30*24*time.Hour).Milliseconds() {
		t.Fatalf("Trash %+v, %v", trashed, err)
	}
	world.clock.now = world.clock.now.Add(29 * 24 * time.Hour)
	if err := world.client.PutBackVaultEntry(ctx, world.created.EntryId); err != nil {
		t.Fatal(err)
	}
	entry, err := world.client.VaultEntry(ctx, world.created.EntryId)
	if err != nil || entry.GetPassword() != "a synthetic password" || entry.GetState() != protocol.VaultEntryState_VAULT_ENTRY_BURNED || entry.GetTrashed() != 0 {
		t.Fatalf("the login put back: %v", err)
	}
	if world.resolve(world.created.Address).Known {
		t.Fatal("a burned address came back")
	}
	if err := world.client.PutBackVaultEntry(ctx, world.created.EntryId); !errors.Is(err, ErrMailVaultEntryAbsent) {
		t.Fatalf("put back twice: %v", err)
	}

	// with its address burned only the login is left to delete, and after 30 days it is gone for good
	review = world.review()
	testLoginEndSteps(t, "a burned login", &review.State, MailLoginEndSkipped, "", MailLoginEndSkipped, MailLoginEndWaiting)
	if _, err := world.end(); err != nil {
		t.Fatal(err)
	}
	if len(world.list.taken()) != 1 {
		t.Fatal("a list was asked again")
	}
	world.clock.now = world.clock.now.Add(30 * 24 * time.Hour)
	if trashed, err := world.client.TrashedVaultEntries(ctx); err != nil || len(trashed) != 0 {
		t.Fatalf("Trash after 30 days %+v, %v", trashed, err)
	}
	if err := world.client.PutBackVaultEntry(ctx, world.created.EntryId); !errors.Is(err, ErrMailVaultEntryAbsent) {
		t.Fatalf("put back after 30 days: %v", err)
	}
	if err := world.client.purgeTrashedLogins(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := world.client.VaultEntry(ctx, world.created.EntryId); !errors.Is(err, ErrMailVaultEntryDeleted) {
		t.Fatalf("after the purge: %v", err)
	}
}

// Each way a list can fail says why, and the address is burned and the login deleted all the same. The list is asked
// once.
func TestLoginDoneAFailedUnsubscribeDoesNotStopTheBurn(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		reason string
		asked  int
	}{
		{name: "refused", status: http.StatusNotFound, reason: MailLoginEndRefused, asked: 1},
		{name: "a redirect", status: http.StatusFound, reason: MailLoginEndRefused, asked: 1},
		{name: "a server in trouble", status: http.StatusServiceUnavailable, reason: MailLoginEndNoAnswer, asked: 1},
		{name: "no way out", reason: MailLoginEndOffline},
	} {
		t.Log(test.name)
		world := newTestLoginEndWorld(t)
		world.deposit(testMailUnsubscribeDefault(), "Weekly list", "sender.example")
		if test.status == 0 {
			testMailUnsubscribeUse(world.client, nil)
		} else {
			world.list.answer(test.status)
		}
		ended, err := world.end()
		if err != nil {
			t.Fatal(err)
		}
		testLoginEndSteps(t, "the act", ended, MailLoginEndFailed, test.reason, MailLoginEndDone, MailLoginEndDone)
		if world.resolve(world.created.Address).Known || len(world.list.taken()) != test.asked {
			t.Fatalf("the address stands, or %d requests", len(world.list.taken()))
		}
	}
}

// Spam, mail whose sender didn't pass, and a list that signs nothing or sits on another site get no answer: there is no
// step for them.
func TestLoginDoneAsksOnlyTheSitesOwnSignedLists(t *testing.T) {
	for _, test := range []struct {
		name   string
		domain string
		edit   func(shape *testMailUnsubscribeShape)
	}{
		{name: "unsigned", domain: "sender.example", edit: func(shape *testMailUnsubscribeShape) { shape.signatures[0].headers = "from:to:subject" }},
		{name: "another site", domain: "stranger.example", edit: func(shape *testMailUnsubscribeShape) {
			shape.from, shape.signatures[0].domain = "News <news@stranger.example>", "stranger.example"
		}},
		{name: "a public inbox", domain: mailBlockGmailDomain, edit: func(shape *testMailUnsubscribeShape) {
			shape.from, shape.signatures[0].domain = "News <news@"+mailBlockGmailDomain+">", mailBlockGmailDomain
		}},
		{name: "no list", domain: "sender.example", edit: func(shape *testMailUnsubscribeShape) { shape.list, shape.noPost = "", true }},
	} {
		t.Log(test.name)
		world := newTestLoginEndWorld(t)
		shape := testMailUnsubscribeDefault()
		test.edit(shape)
		world.deposit(shape, "A message", test.domain)
		if review := world.review(); review.ListCount != 0 || review.State.Unsubscribe != MailLoginEndSkipped {
			t.Fatalf("the review %+v", review)
		}
		ended, err := world.end()
		if err != nil {
			t.Fatal(err)
		}
		testLoginEndSteps(t, "the act", ended, MailLoginEndSkipped, "", MailLoginEndDone, MailLoginEndDone)
		if world.list.dialCount() != 0 {
			t.Fatal("something was sent")
		}
	}
}

// The address that another login uses stays with its lists, and the sheet names that login.
func TestLoginDoneAnAddressThatAnotherLoginUsesIsKept(t *testing.T) {
	world := newTestLoginEndWorld(t)
	ctx := t.Context()
	world.deposit(testMailUnsubscribeDefault(), "Weekly list", "sender.example")
	before := world.review()
	other, err := world.client.PutVaultEntry(ctx, &protocol.VaultEntry{Address: world.created.Address, Title: "A second shop", Urls: []string{"second.example"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.client.EndLogin(ctx, world.created.EntryId, &MailLoginEndArgs{Review: before.Review, Confirmed: true}); !errors.Is(err, ErrMailLoginEndChanged) {
		t.Fatalf("a burn that the other login came before: %v", err)
	}
	review := world.review()
	if !slices.Equal(review.KeptFor, []string{"A second shop"}) || review.ListCount != 0 {
		t.Fatalf("the review %+v", review)
	}
	ended, err := world.end()
	if err != nil {
		t.Fatal(err)
	}
	testLoginEndSteps(t, "the act", ended, MailLoginEndSkipped, "", MailLoginEndSkipped, MailLoginEndDone)
	if !world.resolve(world.created.Address).Known || world.list.dialCount() != 0 {
		t.Fatal("an address in use was burned, or its list left")
	}
	entries, err := world.client.VaultEntries(ctx)
	if err != nil || len(entries) != 1 || !slices.Equal(entries[0].GetEntryId(), other.GetEntryId()) || entries[0].GetState() != protocol.VaultEntryState_VAULT_ENTRY_LIVE {
		t.Fatalf("the other login %+v, %v", entries, err)
	}
}

// A burn that fails keeps the login, since its address may take mail still. The same tap goes on with what is left and
// asks no list again.
func TestLoginDoneABurnThatFailsKeepsTheLogin(t *testing.T) {
	world := newTestLoginEndWorld(t)
	world.deposit(testMailUnsubscribeDefault(), "Weekly list", "sender.example")
	review := world.review()
	world.parts.vaultStore.failLock.Lock()
	world.parts.vaultStore.failWrites = 1
	world.parts.vaultStore.failLock.Unlock()
	ended, err := world.end()
	if err == nil {
		t.Fatal("a burn that failed was answered as done")
	}
	testLoginEndSteps(t, "the act", ended, MailLoginEndDone, "", MailLoginEndFailed, MailLoginEndWaiting)
	if _, err := world.client.VaultEntry(t.Context(), world.created.EntryId); err != nil {
		t.Fatalf("the login went without its burn: %v", err)
	}
	again := world.review()
	testLoginEndSteps(t, "before the second tap", &again.State, MailLoginEndDone, "", MailLoginEndFailed, MailLoginEndWaiting)
	if again.Review != review.Review {
		t.Fatal("a step that failed asks for a new confirmation")
	}
	if ended, err = world.end(); err != nil {
		t.Fatal(err)
	}
	testLoginEndSteps(t, "the second tap", ended, MailLoginEndDone, "", MailLoginEndDone, MailLoginEndDone)
	if len(world.list.taken()) != 1 {
		t.Fatalf("the list was asked %d times", len(world.list.taken()))
	}
}

// A list that takes mail alone gets one, from the login's own address: left once its server took it, and taken back where
// it didn't go in time.
func TestLoginDoneMailsAListThatTakesNoPost(t *testing.T) {
	for _, sends := range []bool{true, false} {
		world := newTestLoginEndWorld(t)
		signer := newTestMailOutboxSigner(world.device)
		world.mayQueue()
		testMailSendBindOutbox(world.mailClientTestWorld, signer, testMailOutboxStanding(AbuseStandingStandard, true))
		settings := *world.client.inboxSettings()
		settings.LoginEnd = DefaultMailLoginEndSettings()
		if !sends {
			// real time, in which the mail is written and queued too before it is waited for
			settings.LoginEnd.UnsubscribeTimeout = testScaled(2 * time.Second)
		}
		world.client.settings.Inbox = &settings
		shape := testMailUnsubscribeDefault()
		shape.noPost = true
		shape.list = "<mailto:remove@sender.example?subject=leave&cc=other@example.net>"
		shape.signatures[0].headers = "from:to:subject:list-unsubscribe"
		world.deposit(shape, "Weekly list", "sender.example")
		if review := world.review(); review.ListCount != 1 {
			t.Fatalf("the review %+v", review)
		}
		stop := make(chan struct{})
		done := make(chan []string, 1)
		go func() {
			// the sender: it takes the one mail, or takes none
			recipients := []string{}
			for {
				select {
				case <-stop:
					done <- recipients
					return
				default:
					runtime.Gosched()
				}
				mailbox := newMailSmtpMailbox(world.ingest.store, nil, nil, nil, nil)
				keys, err := mailbox.ListOutbox(context.Background())
				if err != nil || len(keys) == 0 || len(recipients) != 0 {
					continue
				}
				file, err := mailbox.ReadOutbox(context.Background(), keys[0])
				if err != nil {
					continue
				}
				verified, err := VerifySmtpOutboxEntry(file, func(sidecarId Id) []byte { return signer.publicKey() })
				if err == nil {
					recipients = append(recipients, verified.Message.Recipients...)
				} else {
					recipients = append(recipients, "unverified: "+err.Error())
				}
				file.Close()
				if sends {
					mailbox.WriteOutcomes(context.Background(), keys[0], []*SmtpDomainOutcome{{Domain: "sender.example", Outcome: SmtpOutcomeSent, UpdateTime: world.clock.Now()}})
				}
			}
		}()
		ended, err := world.end()
		close(stop)
		recipients := <-done
		if err != nil {
			t.Fatal(err)
		}
		if sends {
			testLoginEndSteps(t, "a mail that went", ended, MailLoginEndDone, "", MailLoginEndDone, MailLoginEndDone)
		} else {
			testLoginEndSteps(t, "a mail that didn't go", ended, MailLoginEndFailed, MailLoginEndNoAnswer, MailLoginEndDone, MailLoginEndDone)
			if files := testMailSendOutbox(t, world.mailClientTestWorld); len(files) != 0 {
				t.Fatalf("%d mails still wait to be sent from a burned address", len(files))
			}
		}
		if len(recipients) != 1 || recipients[0] != "remove@sender.example" {
			t.Fatalf("the mail's recipients %v", recipients)
		}
		if world.list.dialCount() != 0 || !world.approvals.nothingFiled() {
			t.Fatal("a mailed unsubscribe sent a POST or filed a request")
		}
	}
}

// The person's confirmation stands for exactly the action made of it: another action, an agent's, one with a decision
// beside it or one of another kind is refused under it, with nothing run and nothing filed.
func TestLoginDoneTheGateTakesTheConfirmedActionAlone(t *testing.T) {
	world := newTestApprovalWorld(t)
	stored, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionMailUnsubscribe), BodySha256: make([]byte, 32), Host: "example.com", Url: "https://example.com/u/opaque-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	runs := 0
	newAction := func() *SidecarAction {
		action, err := NewSidecarAction(stored, SidecarRiskNormal, SidecarRiskNormal, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		action.Effect = &mailUnsubscribeEffect{entries: newFetchMemoryEffectEntries(4), post: func(ctx context.Context) (int, error) {
			runs += 1
			return http.StatusOK, nil
		}}
		return action
	}
	confirmed := newAction()
	agents := newAction()
	agentId := world.agentId
	agents.AgentId = &agentId
	mail := world.action(world.mailAction("remove@example.net"))
	mail.RunId, mail.AgentId = nil, nil
	for name, action := range map[string]*SidecarAction{"another action": newAction(), "an agent's": agents, "a mail": mail} {
		under := confirmed
		if name != "another action" {
			under = action
		}
		if err := world.gate.Authorize(withMailLoginEndAction(t.Context(), under), action, nil); !errors.Is(err, ErrApprovalRefused) {
			t.Errorf("%s passed: %v", name, err)
		}
	}
	if runs != 0 || !world.nothingFiled() {
		t.Fatalf("%d refused actions ran, or something was filed", runs)
	}
	if err := world.gate.Authorize(withMailLoginEndAction(t.Context(), confirmed), confirmed, nil); err != nil || runs != 1 || confirmed.Outcome == nil || confirmed.Outcome.State != ApprovalOutcomeDone {
		t.Fatalf("the confirmed action: %v, %d runs", err, runs)
	}
	if !world.nothingFiled() {
		t.Fatal("the confirmed action filed a request")
	}
}

// A paired device's person ends a login at the receiver: the review, the act, Trash and Put back are the receiver's.
func TestLoginDoneFromAPairedDevice(t *testing.T) {
	ctx := t.Context()
	pair, receiver := newMailRemoteAppsTestPair(t, true)
	device := pair.paired.client
	created, err := receiver.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "shop.sender.example"})
	if err != nil {
		t.Fatal(err)
	}
	review, err := device.ReviewLoginEnd(ctx, created.EntryId)
	if err != nil || review.Address != created.Address {
		t.Fatalf("E's review %+v, %v", review, err)
	}
	if _, err := device.EndLogin(ctx, created.EntryId, &MailLoginEndArgs{Review: "another login's", Confirmed: true}); !errors.Is(err, ErrMailLoginEndChanged) {
		t.Fatalf("E's act on something else than was shown: %v", err)
	}
	ended, err := device.EndLogin(ctx, created.EntryId, &MailLoginEndArgs{Review: review.Review, Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	testLoginEndSteps(t, "E's act", ended, MailLoginEndSkipped, "", MailLoginEndDone, MailLoginEndDone)
	if state, err := device.LoginEndState(ctx, created.EntryId); err != nil || *state != *ended {
		t.Fatalf("E's steps %+v, %v", state, err)
	}
	if receiver.resolve(created.Address).Known {
		t.Fatal("the address stands at R")
	}
	if trashed, err := device.TrashedVaultEntries(ctx); err != nil || len(trashed) != 1 || trashed[0].EntryId != created.EntryId {
		t.Fatalf("E's Trash %+v, %v", trashed, err)
	}
	if err := device.PutBackVaultEntry(ctx, created.EntryId); err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.client.VaultEntry(ctx, created.EntryId); err != nil {
		t.Fatalf("the login E put back: %v", err)
	}

	pair, receiver = newMailRemoteAppsTestPair(t, false)
	if created, err = receiver.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "shop.sender.example"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pair.paired.client.ReviewLoginEnd(ctx, created.EntryId); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Fatalf("a device that isn't its person's: %v", err)
	}
}

// ur daemon asks the person for the computer's unlock once for the whole act, its prompt naming the login and that the
// address goes with it. No harness, hook or agent gets that far, and a login that changed is refused.
func TestLoginDoneDaemonAsksForOneUnlock(t *testing.T) {
	world := newTestMailSecretWorld(t)
	session := make(chan struct{})
	entryId := world.vault.login.EntryId
	world.vault.loginEnd = &MailLoginEndReview{
		EntryId: entryId, Site: "a synthetic shop", Address: "otter@acme.example", Review: "what the person was shown",
		State: MailLoginEndState{Unsubscribe: MailLoginEndWaiting, Burn: MailLoginEndWaiting, Delete: MailLoginEndWaiting},
	}
	params := &DaemonMailLoginEndParams{MemberReviewScope: world.scope, EntryId: entryId, Review: "what the person was shown"}
	for name, edit := range map[string]func(call *DaemonCall){
		"a harness's process": func(call *DaemonCall) { call.Hello.PeerPid = 200 },
		"an agent":            func(call *DaemonCall) { call.Hello.Agent = "agent" },
		"a hook":              func(call *DaemonCall) { call.Hello.Mode = DaemonModeHook },
		"an unconfirmed call": func(call *DaemonCall) { call.Confirmed = false },
	} {
		for _, method := range []string{
			DaemonMethodMailLoginEnd, DaemonMethodMailLoginEndReview, DaemonMethodMailLoginEndState, DaemonMethodMailLoginTrash, DaemonMethodMailLoginPutBack,
		} {
			if answer := <-world.call(method, session, params, edit); !errors.Is(answer.err, ErrMailSecretPersonOnly) {
				t.Errorf("%s reached %s: %v", name, method, answer.err)
			}
		}
	}
	world.untouched("a refused caller")
	if answer := <-world.call(DaemonMethodMailLoginEnd, session, &DaemonMailLoginEndParams{MemberReviewScope: world.scope, EntryId: entryId, Review: "another"}, nil); answer.err != nil ||
		answer.result.(*DaemonMailLoginEndReply).Refused != PersonUnlockChanged {
		t.Fatalf("a changed login: %+v, %v", answer.result, answer.err)
	}
	world.untouched("a changed login")

	answers := world.call(DaemonMethodMailLoginEnd, session, params, nil)
	shown := world.prompt()
	if words := shown.Words(); words != "leave any mailing lists, burn the address for good and delete the login for a synthetic shop (shop.example), account otter@acme.example" {
		t.Errorf("the prompt says %q", words)
	}
	shown.answer <- nil
	answer := <-answers
	reply, _ := answer.result.(*DaemonMailLoginEndReply)
	if answer.err != nil || reply == nil || reply.Refused != "" || reply.Failed || reply.State == nil || reply.State.Delete != MailLoginEndDone {
		t.Fatalf("the act: %+v, %v", reply, answer.err)
	}
	if encoded, err := json.Marshal(world.vault.ended); err != nil || len(world.vault.ended) != 1 || !world.vault.ended[0].Confirmed || world.vault.ended[0].Review != params.Review {
		t.Fatalf("what was asked of the vault: %s, %v", encoded, err)
	}
	if log := world.log.text(); strings.Contains(log, "synthetic") || strings.Contains(log, "otter") {
		t.Errorf("the log names the login: %q", log)
	}

	// an address that stays isn't named as one that goes
	world.vault.loginEnd.State.Burn = MailLoginEndSkipped
	answers = world.call(DaemonMethodMailLoginEnd, session, params, nil)
	shown = world.prompt()
	if words := shown.Words(); words != "delete the login for a synthetic shop (shop.example), account otter@acme.example" {
		t.Errorf("the prompt says %q", words)
	}
	shown.answer <- &PersonUnlockRefusal{Reason: PersonUnlockDeclined}
	if answer := <-answers; answer.err != nil || answer.result.(*DaemonMailLoginEndReply).Refused != PersonUnlockDeclined || len(world.vault.ended) != 1 {
		t.Fatalf("a declined unlock: %+v, %v", answer.result, answer.err)
	}
}
