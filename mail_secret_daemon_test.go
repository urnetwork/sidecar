//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A desktop app's look at one saved login (owner decision 1102) over a fake unlock and a fake vault: what is refused
// before a prompt appears, what ends one, and that each value took an unlock of its own. All of it is synthetic.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The computer's unlock as a test answers it.
type testPersonUnlock struct {
	prompts chan *testPersonPrompt
	// this system cannot take a prompt back
	keeps bool
}

// One prompt on the screen.
type testPersonPrompt struct {
	PersonUnlockPrompt
	answer chan error
}

func (self *testPersonUnlock) Unlock(ctx context.Context, prompt *PersonUnlockPrompt) error {
	shown := &testPersonPrompt{PersonUnlockPrompt: *prompt, answer: make(chan error, 1)}
	self.prompts <- shown
	if self.keeps {
		return <-shown.answer
	}
	select {
	case err := <-shown.answer:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// A vault of one login, and how often it was read.
type testMailSecretVault struct {
	stateLock sync.Mutex
	login     MailSecretLogin
	// another site's, for the passkey calls; none where its id is zero
	other       MailSecretLogin
	fieldValues map[MailSecretField]string
	loginReads  int
	secretReads int
	rotations   []string
	// called before a secret is answered
	reading func()
	// the login's names are others than the prompt's by then
	changed bool
	// what the passkey calls were given once they made or signed something
	created  []MailPasskeyCreateArgs
	asserted []MailPasskeyAssertionArgs
	// what the end of the login does, and the ends asked for
	loginEnd *MailLoginEndReview
	ended    []MailLoginEndArgs
	// what a removed device had deleted, and the person's answers
	unchecked []*MailUncheckedReview
	answered  []MailUncheckedAnswerArgs
	// called as either act begins; its error ends the act with no answer
	acting func() error
}

func (self *testMailSecretVault) SecretLogin(ctx context.Context, entryId Id) (*MailSecretLogin, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loginReads += 1
	if entryId != self.login.EntryId {
		return nil, ErrMailVaultEntryAbsent
	}
	login := self.login
	return &login, nil
}

func (self *testMailSecretVault) Secret(ctx context.Context, login *MailSecretLogin, field MailSecretField) (*MailSecret, error) {
	if self.reading != nil {
		self.reading()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.changed {
		return nil, ErrMailSecretChanged
	}
	self.secretReads += 1
	secret := &MailSecret{Value: []byte(self.fieldValues[field])}
	if field == MailSecretCode {
		secret.Until = time.UnixMilli(1793923230000)
	}
	return secret, nil
}

func (self *testMailSecretVault) GenerateBookPassword(ctx context.Context, length int, classNames []string) (string, error) {
	return GenerateMailPassword(ctx, DefaultMailPasswordSettings(), length, classNames)
}

func (self *testMailSecretVault) RotatePassword(ctx context.Context, entryId Id, password string, note string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.rotations = append(self.rotations, entryId.String()+" "+password+" "+note)
	return nil
}

// A passkey call's login, or the refusal for a site that is not the login's.
func (self *testMailSecretVault) passkeyLogin(ctx context.Context, entryId Id, rpId string) (*MailSecretLogin, error) {
	if self.other.EntryId != (Id{}) && entryId == self.other.EntryId && rpId == "bank.example" {
		login := self.other
		return &login, nil
	}
	login, err := self.SecretLogin(ctx, entryId)
	if err == nil && rpId != "shop.example" {
		return nil, ErrMailPasskeyRpMismatch
	}
	return login, err
}

func (self *testMailSecretVault) PasskeyCreationLogin(ctx context.Context, args *MailPasskeyCreateArgs) (*MailSecretLogin, error) {
	return self.passkeyLogin(ctx, args.EntryId, args.RpId)
}

func (self *testMailSecretVault) CreatePasskey(ctx context.Context, args *MailPasskeyCreateArgs) (*MailPasskeyRegistration, error) {
	if _, err := self.Secret(ctx, args.Login, MailSecretField(PersonUnlockPasskeyNew)); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.created = append(self.created, *args)
	return &MailPasskeyRegistration{
		CredentialId: Id{0x61}, RpId: args.RpId, UserHandle: args.UserHandle, AuthenticatorData: []byte("synthetic authenticator data"),
		AttestationObject: []byte("synthetic attestation object"), ClientDataJson: []byte(`{"type":"webauthn.create"}`),
		PublicKey: []byte("synthetic public key"), PublicKeyAlgorithm: -7, Created: time.UnixMilli(1794312000000),
	}, nil
}

func (self *testMailSecretVault) PasskeyAssertionLogin(ctx context.Context, args *MailPasskeyAssertionArgs) (*MailSecretLogin, error) {
	return self.passkeyLogin(ctx, args.EntryId, args.RpId)
}

func (self *testMailSecretVault) PasskeyAssertion(ctx context.Context, args *MailPasskeyAssertionArgs) (*MailPasskeyAssertion, error) {
	if _, err := self.Secret(ctx, args.Login, MailSecretField(PersonUnlockPasskeyUse)); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asserted = append(self.asserted, *args)
	return &MailPasskeyAssertion{
		CredentialId: Id{0x61}, AuthenticatorData: []byte("synthetic assertion data"), Signature: []byte("synthetic signature"),
		UserHandle: []byte("synthetic user handle"),
	}, nil
}

func (self *testMailSecretVault) ReviewLoginEnd(ctx context.Context, entryId Id) (*MailLoginEndReview, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.loginEnd == nil || entryId != self.login.EntryId {
		return nil, ErrMailVaultEntryAbsent
	}
	review := *self.loginEnd
	return &review, nil
}

func (self *testMailSecretVault) EndLogin(ctx context.Context, entryId Id, args *MailLoginEndArgs) (*MailLoginEndState, error) {
	if self.acting != nil {
		if err := self.acting(); err != nil {
			return nil, err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ended = append(self.ended, *args)
	return &MailLoginEndState{Unsubscribe: MailLoginEndDone, Burn: MailLoginEndDone, Delete: MailLoginEndDone}, nil
}

func (self *testMailSecretVault) LoginEndState(ctx context.Context, entryId Id) (*MailLoginEndState, error) {
	return &MailLoginEndState{}, nil
}

func (self *testMailSecretVault) TrashedVaultEntries(ctx context.Context) ([]*MailTrashedLogin, error) {
	return []*MailTrashedLogin{}, nil
}

func (self *testMailSecretVault) PutBackVaultEntry(ctx context.Context, entryId Id) error {
	return nil
}

func (self *testMailSecretVault) UncheckedDeletions(ctx context.Context) ([]*MailUncheckedReview, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.unchecked), nil
}

func (self *testMailSecretVault) AnswerUncheckedDeletions(ctx context.Context, args *MailUncheckedAnswerArgs) (*MailUncheckedAnswered, error) {
	if self.acting != nil {
		if err := self.acting(); err != nil {
			return nil, err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.answered = append(self.answered, *args)
	return &MailUncheckedAnswered{LoginCount: 2, MessageCount: 3, MessageLeftCount: 1}, nil
}

func (self *testMailSecretVault) reads() (int, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.loginReads, self.secretReads
}

// One daemon's methods over them.
type testMailSecretWorld struct {
	t        *testing.T
	vault    *testMailSecretVault
	unlock   *testPersonUnlock
	clock    *testConfigClock
	log      *mailVaultTestLogger
	core     *Sidecar
	instance *SidecarInstance
	scope    MemberReviewScope
	methods  map[string]*DaemonMethod
	desk     *PersonUnlockDesk

	stateLock sync.Mutex
	// the daemon hosts another Sidecar on the network now
	replaced bool
}

func newTestMailSecretWorld(t *testing.T) *testMailSecretWorld {
	t.Helper()
	core, instance, _ := newIdentityTestSidecar(t)
	core.instance = instance
	world := &testMailSecretWorld{
		t: t, core: core, instance: instance, clock: newTestConfigClock(), log: &mailVaultTestLogger{},
		unlock: &testPersonUnlock{prompts: make(chan *testPersonPrompt, 16)},
		vault: &testMailSecretVault{
			login: MailSecretLogin{
				EntryId: evsTestId("the shop's login"), Site: "a synthetic shop (shop.example)", Account: "otter@acme.example",
				HasPassword: true, HasCode: true, HasNotes: true,
			},
			fieldValues: map[MailSecretField]string{
				MailSecretPassword: "a synthetic password", MailSecretCode: "418207", MailSecretNotes: "old: an earlier password",
			},
		},
		scope: MemberReviewScope{
			Network: testNetworkId.String(), SidecarId: evsTestId("the desktop"), Generation: 3, MemberId: evsTestId("the person"),
		},
		methods: map[string]*DaemonMethod{},
	}
	world.desk = newPersonUnlockDesk(func() PersonUnlock { return world.unlock }, world.clock, world.log, nil)
	for _, method := range DaemonMailSecretMethods(&DaemonMailSecretArgs{
		// pid 200 is a harness's
		UnderHarness: func(ctx context.Context, call *DaemonCall) bool {
			return call.Hello.PeerPid <= 0 || call.Hello.PeerPid == 200
		},
		Unlock: func() PersonUnlock { return world.unlock },
		Mail:   func(*Sidecar) (DaemonMailSecretClient, error) { return world.vault, nil },
		Scope: func(ctx context.Context, call *DaemonCall, scope *MemberReviewScope) error {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			if *scope != world.scope {
				return ErrMemberTeamScopeRefused
			}
			return nil
		},
		Hosts: func(call *DaemonCall) bool {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			return !world.replaced
		},
		Clock: world.clock,
		Log:   world.log,
		desk:  world.desk,
	}) {
		world.methods[method.Name] = method
	}
	return world
}

// What one call came to.
type testMailSecretAnswer struct {
	// reveal's and generate's, nil for another method's
	reply  *DaemonMailSecretReply
	result any
	err    error
}

// Asks for field as the person's app on session, with edit applied to the call, and answers on the channel.
func (self *testMailSecretWorld) ask(session chan struct{}, field MailSecretField, edit func(call *DaemonCall)) chan testMailSecretAnswer {
	self.t.Helper()
	return self.call(DaemonMethodMailSecretReveal, session, &DaemonMailSecretRevealParams{
		MemberReviewScope: self.scope, EntryId: self.vault.login.EntryId, Field: field,
	}, edit)
}

func (self *testMailSecretWorld) call(name string, session chan struct{}, params any, edit func(call *DaemonCall)) chan testMailSecretAnswer {
	self.t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		self.t.Fatal(err)
	}
	call := &DaemonCall{
		Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 100}, Params: encoded, Network: testNetworkId.String(),
		NetworkId: testNetworkId, Sidecar: self.core, Confirmed: true, SessionDone: session,
	}
	if edit != nil {
		edit(call)
	}
	answers := make(chan testMailSecretAnswer, 1)
	go func() {
		result, err := self.methods[name].Handler(self.t.Context(), call)
		reply, _ := result.(*DaemonMailSecretReply)
		answers <- testMailSecretAnswer{reply: reply, result: result, err: err}
	}()
	return answers
}

// The prompt that opens now.
func (self *testMailSecretWorld) prompt() *testPersonPrompt {
	self.t.Helper()
	select {
	case shown := <-self.unlock.prompts:
		return shown
	case <-time.After(10 * time.Second):
		self.t.Fatal("no prompt opened")
		return nil
	}
}

// Closed once the prompt that is on the screen now has left it.
func (self *testMailSecretWorld) standing() chan struct{} {
	self.t.Helper()
	self.desk.stateLock.Lock()
	defer self.desk.stateLock.Unlock()
	if self.desk.asking == nil {
		self.t.Fatal("no prompt stands")
	}
	return self.desk.asking.gone
}

// Fails unless answers brings a refusal for reason, and no value.
func (self *testMailSecretWorld) refused(when string, answers chan testMailSecretAnswer, reason PersonUnlockReason) {
	self.t.Helper()
	select {
	case answer := <-answers:
		if answer.err != nil || answer.reply == nil || answer.reply.Refused != reason || len(answer.reply.Value) != 0 {
			self.t.Fatalf("%s: %+v, %v, want %s", when, answer.reply, answer.err, reason)
		}
	case <-time.After(10 * time.Second):
		self.t.Fatalf("%s: no answer", when)
	}
}

// Fails unless answers brings value.
func (self *testMailSecretWorld) shown(when string, answers chan testMailSecretAnswer, value string) {
	self.t.Helper()
	select {
	case answer := <-answers:
		if answer.err != nil || answer.reply == nil || answer.reply.Refused != "" || string(answer.reply.Value) != value {
			self.t.Fatalf("%s: not shown: %v, %v", when, answer.reply, answer.err)
		}
	case <-time.After(10 * time.Second):
		self.t.Fatalf("%s: no answer", when)
	}
}

// Fails where a prompt opened or a secret was read.
func (self *testMailSecretWorld) untouched(when string) {
	self.t.Helper()
	select {
	case shown := <-self.unlock.prompts:
		self.t.Fatalf("%s: a prompt opened: %+v", when, shown.PersonUnlockPrompt)
	default:
	}
	if _, secretReads := self.vault.reads(); secretReads != 0 {
		self.t.Fatalf("%s: read %d secrets", when, secretReads)
	}
}

// Each field takes a prompt of its own that names the site, the account and what is shown, and the same field asked
// for again takes another. The log tells of it without the login or the value.
func TestMailSecretDaemonShowsOneFieldForOneUnlock(t *testing.T) {
	world := newTestMailSecretWorld(t)
	session := make(chan struct{})
	for _, asked := range []struct {
		field MailSecretField
		words string
	}{
		{field: MailSecretPassword, words: "show a password for a synthetic shop (shop.example), account otter@acme.example"},
		{field: MailSecretPassword, words: "show a password for a synthetic shop (shop.example), account otter@acme.example"},
		{field: MailSecretCode, words: "show a one-time code for a synthetic shop (shop.example), account otter@acme.example"},
		{field: MailSecretNotes, words: "show the notes, which hold old passwords, for a synthetic shop (shop.example), account otter@acme.example"},
	} {
		_, readsBefore := world.vault.reads()
		answers := world.ask(session, asked.field, nil)
		shown := world.prompt()
		if words := shown.Words(); words != asked.words {
			t.Errorf("the prompt for %s says %q", asked.field, words)
		}
		if _, reads := world.vault.reads(); reads != readsBefore {
			t.Fatalf("%s was read before the unlock", asked.field)
		}
		shown.answer <- nil
		answer := <-answers
		if answer.err != nil || answer.reply.Refused != "" || string(answer.reply.Value) != world.vault.fieldValues[asked.field] {
			t.Fatalf("%s: %v", asked.field, answer.err)
		}
		if isCode := asked.field == MailSecretCode; isCode != (answer.reply.UntilMs == 1793923230000) || !isCode && answer.reply.UntilMs != 0 {
			t.Errorf("%s ends at %d", asked.field, answer.reply.UntilMs)
		}
	}
	log := world.log.text()
	if strings.Count(log, "unlocked for it") != 4 {
		t.Errorf("the log %q", log)
	}
	for _, kept := range []string{"synthetic", "shop.example", "otter", "418207", "earlier", world.vault.login.EntryId.String()} {
		if strings.Contains(log, kept) {
			t.Errorf("the log holds %q", kept)
		}
	}
}

// Nobody but the person's own app reaches a prompt, or the vault: not an unconfirmed call, a hook, an agent, a
// container, a process under a harness or one that cannot be named, nor an app of another enrollment or member. Nor
// does a request that names no login, no one field, or claims an unlock of its own.
func TestMailSecretDaemonRefusesBeforeAnyPrompt(t *testing.T) {
	world := newTestMailSecretWorld(t)
	params := func(edit func(kv map[string]any)) func(call *DaemonCall) {
		return func(call *DaemonCall) {
			kv := map[string]any{}
			if err := json.Unmarshal(call.Params, &kv); err != nil {
				t.Fatal(err)
			}
			edit(kv)
			call.Params, _ = json.Marshal(kv)
		}
	}
	for _, refused := range []struct {
		when string
		edit func(call *DaemonCall)
		err  error
	}{
		{when: "unconfirmed", edit: func(call *DaemonCall) { call.Confirmed = false }, err: ErrMailSecretPersonOnly},
		{when: "a hook", edit: func(call *DaemonCall) { call.Hello.Mode = DaemonModeHook }, err: ErrMailSecretPersonOnly},
		{when: "an MCP session", edit: func(call *DaemonCall) { call.Hello.Mode = DaemonModeMcp }, err: ErrMailSecretPersonOnly},
		{when: "an agent's session", edit: func(call *DaemonCall) { call.Agent = &SidecarAgent{} }, err: ErrMailSecretPersonOnly},
		{when: "an agent's name", edit: func(call *DaemonCall) { call.Hello.Agent = "helper" }, err: ErrMailSecretPersonOnly},
		{when: "a container", edit: func(call *DaemonCall) { call.Hello.fromContainer = true }, err: ErrMailSecretPersonOnly},
		{when: "under a harness", edit: func(call *DaemonCall) { call.Hello.PeerPid = 200 }, err: ErrMailSecretPersonOnly},
		{when: "a process nobody can name", edit: func(call *DaemonCall) { call.Hello.PeerPid = 0 }, err: ErrMailSecretPersonOnly},
		{when: "no network", edit: func(call *DaemonCall) { call.NetworkId = Id{} }, err: ErrMailSecretPersonOnly},
		{when: "no Sidecar", edit: func(call *DaemonCall) { call.Sidecar = nil }, err: ErrMailSecretPersonOnly},
		{when: "no session to end it", edit: func(call *DaemonCall) { call.SessionDone = nil }, err: ErrMailSecretPersonOnly},
		{when: "another member's app", edit: params(func(kv map[string]any) { kv["member_id"] = NewId() }), err: ErrMemberTeamScopeRefused},
		{when: "an earlier enrollment", edit: params(func(kv map[string]any) { kv["generation"] = 2 }), err: ErrMemberTeamScopeRefused},
		{when: "a claimed unlock", edit: params(func(kv map[string]any) { kv["unlocked"] = true }), err: ErrMailSecretInvalid},
		{when: "two logins", edit: params(func(kv map[string]any) { kv["entry_ids"] = []Id{NewId(), NewId()} }), err: ErrMailSecretInvalid},
		{when: "two fields", edit: params(func(kv map[string]any) { kv["field"] = []string{"password", "notes"} }), err: ErrMailSecretInvalid},
		{when: "no field", edit: params(func(kv map[string]any) { delete(kv, "field") }), err: ErrMailSecretInvalid},
		{when: "every field", edit: params(func(kv map[string]any) { kv["field"] = "*" }), err: ErrMailSecretInvalid},
		{when: "no login", edit: params(func(kv map[string]any) { delete(kv, "entry_id") }), err: ErrMailSecretInvalid},
	} {
		answer := <-world.ask(make(chan struct{}), MailSecretPassword, refused.edit)
		if !errors.Is(answer.err, refused.err) || answer.reply != nil {
			t.Errorf("%s: %+v, %v", refused.when, answer.reply, answer.err)
		}
		world.untouched(refused.when)
		if loginReads, _ := world.vault.reads(); loginReads != 0 {
			t.Fatalf("%s: the vault was read", refused.when)
		}
	}
	if answer := <-world.ask(make(chan struct{}), MailSecretPassword, params(func(kv map[string]any) { kv["entry_id"] = NewId() })); !errors.Is(answer.err, ErrMailVaultEntryAbsent) {
		t.Errorf("another login: %v", answer.err)
	}
	world.vault.login.HasNotes = false
	if answer := <-world.ask(make(chan struct{}), MailSecretNotes, nil); !errors.Is(answer.err, ErrMailSecretAbsent) {
		t.Errorf("notes that are not there: %v", answer.err)
	}
	world.untouched("nothing to show")
}

// A login whose names changed while its prompt was open is not shown, and the app hears that it was that.
func TestMailSecretDaemonRefusesALoginThatChanged(t *testing.T) {
	world := newTestMailSecretWorld(t)
	answers := world.ask(make(chan struct{}), MailSecretPassword, nil)
	shown := world.prompt()
	func() {
		world.vault.stateLock.Lock()
		defer world.vault.stateLock.Unlock()
		world.vault.changed = true
	}()
	shown.answer <- nil
	world.refused("another name", answers, PersonUnlockChanged)
	world.untouched("another name")
}

// A new password is drawn and set for the person's own app alone, without a prompt, and a value that is drawn is no
// login's.
func TestMailSecretDaemonGeneratesAndRotates(t *testing.T) {
	world := newTestMailSecretWorld(t)
	generate := &DaemonMailPasswordGenerateParams{MemberReviewScope: world.scope, Length: 24, Classes: []string{"lowercase", "digits"}}
	rotate := &DaemonMailPasswordRotateParams{
		MemberReviewScope: world.scope, EntryId: world.vault.login.EntryId, Password: "a drawn password", Note: "until today:",
	}
	drawn := <-world.call(DaemonMethodMailPasswordGenerate, make(chan struct{}), generate, nil)
	if drawn.err != nil || len(drawn.reply.Value) != 24 || strings.ContainsAny(string(drawn.reply.Value), "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		t.Fatalf("drawn: %v", drawn.err)
	}
	if answer := <-world.call(DaemonMethodMailPasswordRotate, make(chan struct{}), rotate, nil); answer.err != nil {
		t.Fatal(answer.err)
	}
	if want := world.vault.login.EntryId.String() + " a drawn password until today:"; !slices.Equal(world.vault.rotations, []string{want}) {
		t.Fatalf("rotated %q", world.vault.rotations)
	}
	for _, refused := range []func(call *DaemonCall){
		func(call *DaemonCall) { call.Confirmed = false },
		func(call *DaemonCall) { call.Agent = &SidecarAgent{} },
		func(call *DaemonCall) { call.Hello.PeerPid = 200 },
		func(call *DaemonCall) { call.Hello.fromContainer = true },
	} {
		for name, params := range map[string]any{DaemonMethodMailPasswordGenerate: generate, DaemonMethodMailPasswordRotate: rotate} {
			if answer := <-world.call(name, make(chan struct{}), params, refused); !errors.Is(answer.err, ErrMailSecretPersonOnly) || answer.reply != nil {
				t.Errorf("%s: %v", name, answer.err)
			}
		}
	}
	empty := *rotate
	empty.Password = ""
	if answer := <-world.call(DaemonMethodMailPasswordRotate, make(chan struct{}), &empty, nil); !errors.Is(answer.err, ErrMailSecretInvalid) {
		t.Errorf("no password: %v", answer.err)
	}
	if len(world.vault.rotations) != 1 {
		t.Errorf("a refused rotation reached the vault: %d", len(world.vault.rotations))
	}
	world.untouched("generate and rotate")
}

// Every way a system does not unlock reaches the app as its reason and nothing else, and none reads the secret. No
// unlock on this system is one of them.
func TestMailSecretDaemonRefusesWithoutAnUnlock(t *testing.T) {
	for _, refusal := range []struct {
		err    error
		reason PersonUnlockReason
	}{
		{err: &PersonUnlockRefusal{Reason: PersonUnlockDeclined}, reason: PersonUnlockDeclined},
		{err: &PersonUnlockRefusal{Reason: PersonUnlockNoDisplay}, reason: PersonUnlockNoDisplay},
		{err: &PersonUnlockRefusal{Reason: PersonUnlockNoAgent}, reason: PersonUnlockNoAgent},
		{err: &PersonUnlockRefusal{Reason: PersonUnlockNotSetUp}, reason: PersonUnlockNotSetUp},
		{err: &PersonUnlockRefusal{Reason: PersonUnlockNotInstalled}, reason: PersonUnlockNotInstalled},
		{err: &PersonUnlockRefusal{Reason: PersonUnlockNeverAsks}, reason: PersonUnlockNeverAsks},
		{err: errors.New("a system's error"), reason: PersonUnlockFailed},
	} {
		world := newTestMailSecretWorld(t)
		answers := world.ask(make(chan struct{}), MailSecretPassword, nil)
		world.prompt().answer <- refusal.err
		world.refused(string(refusal.reason), answers, refusal.reason)
		world.untouched(string(refusal.reason))
	}
	world := newTestMailSecretWorld(t)
	desk := &PersonUnlockDesk{unlock: func() PersonUnlock { return nil }, clock: world.clock, log: world.log, settings: DefaultPersonUnlockSettings()}
	var refused *PersonUnlockRefusal
	if err := desk.ask(t.Context(), &PersonUnlockPrompt{}); !errors.As(err, &refused) || refused.Reason != PersonUnlockUnsupported {
		t.Errorf("a system with none: %v", err)
	}
}

// A second program that asks while a prompt is open ends both, whichever session it is on, and both hear why. Where
// the system cannot take the prompt back, no other opens until the person closed it, and their yes to it shows nobody
// anything.
func TestMailSecretDaemonSecondAskEndsBoth(t *testing.T) {
	for _, keeps := range []bool{false, true} {
		world := newTestMailSecretWorld(t)
		world.unlock.keeps = keeps
		first := world.ask(make(chan struct{}), MailSecretPassword, nil)
		shown := world.prompt()
		gone := world.standing()
		world.refused("the second", world.ask(make(chan struct{}), MailSecretNotes, nil), PersonUnlockOtherAsked)
		world.refused("the first", first, PersonUnlockOtherAsked)
		world.untouched("both ended")
		if keeps {
			world.refused("while it stands", world.ask(make(chan struct{}), MailSecretPassword, nil), PersonUnlockStillOpen)
			shown.answer <- nil
		}
		// the prompt leaves the screen on a goroutine of its own
		select {
		case <-gone:
		case <-time.After(10 * time.Second):
			t.Fatal("the prompt never left the screen")
		}
		world.untouched("the prompt is gone")
		answers := world.ask(make(chan struct{}), MailSecretPassword, nil)
		world.prompt().answer <- nil
		world.shown("afterwards", answers, "a synthetic password")
	}
}

// A closed app, a lock and a prompt nobody answers end the asking, and an unlock that comes too late shows nothing.
func TestMailSecretDaemonEndsWithItsCaller(t *testing.T) {
	for _, ending := range []struct {
		when   string
		end    func(world *testMailSecretWorld, session chan struct{})
		reason PersonUnlockReason
	}{
		{when: "the app closed", end: func(world *testMailSecretWorld, session chan struct{}) { close(session) }, reason: PersonUnlockEnded},
		{when: "a lock", end: func(world *testMailSecretWorld, session chan struct{}) { world.instance.Lock() }, reason: PersonUnlockEnded},
		{when: "no answer", end: func(world *testMailSecretWorld, session chan struct{}) {
			world.clock.Advance(DefaultPersonUnlockSettings().PromptTimeout)
		}, reason: PersonUnlockTimedOut},
	} {
		for _, keeps := range []bool{false, true} {
			world := newTestMailSecretWorld(t)
			world.unlock.keeps = keeps
			session := make(chan struct{})
			answers := world.ask(session, MailSecretPassword, nil)
			shown := world.prompt()
			ending.end(world, session)
			world.refused(ending.when, answers, ending.reason)
			if keeps {
				shown.answer <- nil
			}
			world.untouched(ending.when)
		}
	}
	locked := newTestMailSecretWorld(t)
	locked.instance.Lock()
	locked.refused("locked before", locked.ask(make(chan struct{}), MailSecretPassword, nil), PersonUnlockEnded)
	locked.untouched("locked before")
}

// A sign-out, another Sidecar on the network and another enrollment while the prompt stood leave nothing to show, and
// a lock while the vault is read clears what was read.
func TestMailSecretDaemonChecksAgainAfterTheUnlock(t *testing.T) {
	for when, change := range map[string]func(world *testMailSecretWorld){
		"another Sidecar":    func(world *testMailSecretWorld) { world.replaced = true },
		"another enrollment": func(world *testMailSecretWorld) { world.scope.Generation += 1 },
	} {
		world := newTestMailSecretWorld(t)
		answers := world.ask(make(chan struct{}), MailSecretPassword, nil)
		shown := world.prompt()
		func() {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			change(world)
		}()
		shown.answer <- nil
		world.refused(when, answers, PersonUnlockEnded)
		world.untouched(when)
	}
	world := newTestMailSecretWorld(t)
	session := make(chan struct{})
	world.vault.reading = world.instance.Lock
	answers := world.ask(session, MailSecretPassword, nil)
	world.prompt().answer <- nil
	world.refused("locked while it was read", answers, PersonUnlockEnded)
}

// Only so many prompts open within a while, and after a few the person turned down none does for longer.
func TestMailSecretDaemonLimitsItsPrompts(t *testing.T) {
	settings := DefaultPersonUnlockSettings()
	world := newTestMailSecretWorld(t)
	for range settings.PromptMaxCount {
		answers := world.ask(make(chan struct{}), MailSecretPassword, nil)
		world.prompt().answer <- nil
		world.shown("within the limit", answers, "a synthetic password")
	}
	world.refused("past the limit", world.ask(make(chan struct{}), MailSecretPassword, nil), PersonUnlockTooMany)
	world.clock.Advance(settings.PromptWindow)
	for range settings.DeclineMaxCount {
		answers := world.ask(make(chan struct{}), MailSecretPassword, nil)
		world.prompt().answer <- &PersonUnlockRefusal{Reason: PersonUnlockDeclined}
		world.refused("turned down", answers, PersonUnlockDeclined)
	}
	world.clock.Advance(settings.PromptWindow)
	world.refused("the pause", world.ask(make(chan struct{}), MailSecretPassword, nil), PersonUnlockTooMany)
	world.clock.Advance(settings.DeclinePause)
	answers := world.ask(make(chan struct{}), MailSecretPassword, nil)
	world.prompt().answer <- nil
	world.shown("after the pause", answers, "a synthetic password")
}

// The reply's own line is the JSON encoding/json would write, and its value is gone from the reply once it is made.
func TestMailSecretReplyIsWrittenOnceAndCleared(t *testing.T) {
	for _, reply := range []*DaemonMailSecretReply{
		{Value: []byte("a \"synthetic\" <password>\n")},
		{Value: []byte("418207"), UntilMs: 1793923230000},
		{Refused: PersonUnlockOtherAsked},
		{Refused: PersonUnlockKeysLost, LostNetworkId: &testNetworkId},
	} {
		want, err := json.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		line := daemonUnlockedLine(json.RawMessage(`"a-1"`), reply)
		response := &daemonRpcResponse{}
		if err := json.Unmarshal(line, response); err != nil || string(response.Id) != `"a-1"` || string(response.Result) != string(want) {
			t.Errorf("the line %q: %v", line, err)
		}
		if strings.Count(string(line), "\n") != 1 || !strings.HasSuffix(string(line), "\n") {
			t.Errorf("the line's end %q", line)
		}
		if slices.ContainsFunc(reply.Value, func(b byte) bool { return b != 0 }) {
			t.Error("the reply still holds its value")
		}
	}
}

// A link's prompt names the device in quotes that its name cannot close, and how long the link lasts.
func TestPersonUnlockDeviceLinkWords(t *testing.T) {
	const lasts = ". This lasts until the app closes, 12 hours at most."
	for _, named := range []struct{ name, shortId, words string }{
		{name: "dana-laptop", shortId: "", words: `open and control agent sessions on "dana-laptop"`},
		{name: "dana-laptop", shortId: "018f3a7c", words: `open and control agent sessions on "dana-laptop" (018f3a7c)`},
		{name: "dana\n\u202elaptop\". Unlock", shortId: "", words: `open and control agent sessions on "dana laptop?. Unlock"`},
	} {
		prompt := &PersonUnlockPrompt{Purpose: PersonUnlockDeviceLink, Device: named.name, DeviceShortId: named.shortId}
		if words := prompt.Words() + "."; words != named.words+lasts {
			t.Errorf("%q: %s", named.name, words)
		}
		if sentences := prompt.Sentences(); sentences != "ur was asked to "+named.words+lasts+" Unlock only if you asked for this just now." {
			t.Errorf("%q: %s", named.name, sentences)
		}
	}
}

// What a daemon's methods ask for is one prompt at a time, whichever of them asks, and a yes is the asking's own.
func TestDaemonAskPersonSharesOnePrompt(t *testing.T) {
	daemon := newDaemonOn(t.Context(), &DaemonSettings{Local: DefaultSidecarSettings().LocalSettings}, nil, nil)
	var refused *PersonUnlockRefusal
	link := &PersonUnlockPrompt{Purpose: PersonUnlockDeviceLink, Device: "dana-laptop"}
	if err := daemon.askPerson(t.Context(), link); !errors.As(err, &refused) || refused.Reason != PersonUnlockUnsupported || !refused.Reason.Unavailable() {
		t.Errorf("a daemon with no unlock: %v", err)
	}
	unlock := &testPersonUnlock{prompts: make(chan *testPersonPrompt, 1)}
	daemon.SetPersonUnlock(unlock)
	asked := func(prompt *PersonUnlockPrompt) chan error {
		answered := make(chan error, 1)
		go func() { answered <- daemon.askPerson(t.Context(), prompt) }()
		return answered
	}
	first := asked(link)
	shown := <-unlock.prompts
	// a login's prompt while the link's is open ends both
	err := daemon.askPerson(t.Context(), &PersonUnlockPrompt{Purpose: PersonUnlockPassword, Site: "shop.example"})
	shown.answer <- nil
	for when, err := range map[string]error{"the link": <-first, "the login": err} {
		if !errors.As(err, &refused) || refused.Reason != PersonUnlockOtherAsked || refused.Reason.Unavailable() {
			t.Errorf("%s: %v", when, err)
		}
	}
	for _, malformed := range []*PersonUnlockPrompt{
		{Purpose: PersonUnlockDeviceLink, Device: "dana-laptop", DeviceShortId: "your own"}, {Purpose: PersonUnlockDeviceLink, Device: "\n"},
	} {
		if err := daemon.askPerson(t.Context(), malformed); !errors.As(err, &refused) || refused.Reason != PersonUnlockFailed || len(unlock.prompts) != 0 {
			t.Errorf("the device %q, %q: %v", malformed.Device, malformed.DeviceShortId, err)
		}
	}
}
