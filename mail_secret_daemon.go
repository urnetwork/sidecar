//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A desktop app's look at a saved login (§15.8, §18.5; owner decision 1102): Burner on Windows, Linux and macOS shows
// and copies a login's password, its one-time code or its notes, and gives it a new password, while the vault stays
// with ur daemon.
//
//	reveal    one field of one login, once the person unlocked the computer for it. ur asks for the unlock itself
//	          (person_unlock.go), its prompt naming the site and the account, and the value goes into the answer of the
//	          call that waits: there is no token, no grant and no unlocked state that another call, session or program
//	          could use. What a caller claims of an unlock is not in the wire at all
//	generate  a password the core draws by the phone's rules. It needs no unlock, since it is no login's yet
//	passkeys  a passkey made for a login's site and a signature that signs in with it (mail_passkey_daemon.go), each
//	          after an unlock of its own
//	an end    "Done with this login", after an unlock of its own, and the logins in Trash (mail_login_end_daemon.go)
//	unchecked what a removed device had deleted and nobody can check, deleted after an unlock of its own or kept
//	          (mail_unchecked_daemon.go)
//	rotate    the login's new password. The old one goes into its history and its notes inside the vault, so an app
//	          that changes a password is not given the one before, nor the notes
//
//	who       the person's own app: a confirmed control call on the member's own enrollment, from no agent's session, no
//	          container and no process under a harness of any network the daemon hosts. Anyone else is refused before a
//	          prompt appears and before the vault is read. While a hosted network's keys are lost nobody can tell its
//	          sessions from the person's programs, so the person is refused too, with the network that is to be mended
//	an end    a caller that leaves, a lock, a sign-out, another Sidecar in the network's place and the daemon's end take
//	          the prompt back, and all of it is checked once more after the person answered
//	never     no secret is logged, kept or put into an error: the daemon clears the reply once it is written
//	          (daemonUnlockedReply). The log says that a secret was shown, and which kind, and names no login
//
// No other method of the daemon answers a password, notes or a login's one-time code (cli's daemon_mail.go).

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// A MailClient as these methods use it: *MailClient is one, and a test stands a fake in.
type DaemonMailSecretClient interface {
	SecretLogin(ctx context.Context, entryId Id) (*MailSecretLogin, error)
	Secret(ctx context.Context, login *MailSecretLogin, field MailSecretField) (*MailSecret, error)
	GenerateBookPassword(ctx context.Context, length int, classNames []string) (string, error)
	RotatePassword(ctx context.Context, entryId Id, password string, note string) error
	PasskeyCreationLogin(ctx context.Context, args *MailPasskeyCreateArgs) (*MailSecretLogin, error)
	CreatePasskey(ctx context.Context, args *MailPasskeyCreateArgs) (*MailPasskeyRegistration, error)
	PasskeyAssertionLogin(ctx context.Context, args *MailPasskeyAssertionArgs) (*MailSecretLogin, error)
	PasskeyAssertion(ctx context.Context, args *MailPasskeyAssertionArgs) (*MailPasskeyAssertion, error)
	ReviewLoginEnd(ctx context.Context, entryId Id) (*MailLoginEndReview, error)
	EndLogin(ctx context.Context, entryId Id, args *MailLoginEndArgs) (*MailLoginEndState, error)
	LoginEndState(ctx context.Context, entryId Id) (*MailLoginEndState, error)
	TrashedVaultEntries(ctx context.Context) ([]*MailTrashedLogin, error)
	PutBackVaultEntry(ctx context.Context, entryId Id) error
	UncheckedDeletions(ctx context.Context) ([]*MailUncheckedReview, error)
	AnswerUncheckedDeletions(ctx context.Context, args *MailUncheckedAnswerArgs) (*MailUncheckedAnswered, error)
}

var _ DaemonMailSecretClient = (*MailClient)(nil)

// What the methods are built on outside ur daemon. A nil part takes the closed reading: every caller is a harness's,
// and there is no unlock.
type DaemonMailSecretArgs struct {
	// Whether the call's process has a harness among its ancestors.
	UnderHarness func(ctx context.Context, call *DaemonCall) bool
	// Where UnderHarness says yes for want of a network's lost keys alone, that network, which the refusal then names.
	// Nil names none. It lets nobody in.
	LostNetwork func(ctx context.Context, call *DaemonCall) *Id
	// The computer's unlock, asked for at each prompt.
	Unlock func() PersonUnlock
	// The mail of a Sidecar; nil for its own.
	Mail func(sidecar *Sidecar) (DaemonMailSecretClient, error)
	// Refuses a scope that is not the daemon's own on the call's network; nil for the member's signed enrollment.
	Scope func(ctx context.Context, call *DaemonCall, scope *MemberReviewScope) error
	// Whether the daemon hosts the call's Sidecar still; nil for always.
	Hosts func(call *DaemonCall) bool
	// Nil is DefaultPersonUnlockSettings, real time and no logging.
	Settings *PersonUnlockSettings
	Clock    Clock
	Log      Logger
	// the prompts of the daemon the methods are for, which its other methods ask through too; nil is one of their own
	desk *PersonUnlockDesk
}

// The methods of one daemon.
type mailSecretDaemon struct {
	args *DaemonMailSecretArgs
	log  Logger
	desk *PersonUnlockDesk
}

// The methods of this daemon: a harness of any network it hosts counts as the caller's.
func (self *Daemon) MailSecretMethods() []*DaemonMethod {
	return DaemonMailSecretMethods(&DaemonMailSecretArgs{
		UnderHarness: programDaemonUnderHarness(self),
		LostNetwork:  programDaemonLostNetwork(self),
		desk:         self.sharedUnlockDesk(),
		Hosts: func(call *DaemonCall) bool {
			running, ok := self.SidecarForNetwork(call.NetworkId)
			return ok && running == call.Sidecar
		},
		Clock: self.clock,
		Log:   self.log,
	})
}

// The methods over args.
func DaemonMailSecretMethods(args *DaemonMailSecretArgs) []*DaemonMethod {
	own := DaemonMailSecretArgs{}
	if args != nil {
		own = *args
	}
	if own.UnderHarness == nil {
		own.UnderHarness = func(ctx context.Context, call *DaemonCall) bool { return true }
	}
	if own.LostNetwork == nil {
		own.LostNetwork = func(ctx context.Context, call *DaemonCall) *Id { return nil }
	}
	if own.desk == nil {
		current := own.Unlock
		if current == nil {
			current = func() PersonUnlock { return nil }
		}
		own.desk = newPersonUnlockDesk(current, own.Clock, own.Log, own.Settings)
	}
	if own.Mail == nil {
		own.Mail = func(sidecar *Sidecar) (DaemonMailSecretClient, error) { return sidecar.Mail() }
	}
	if own.Scope == nil {
		own.Scope = func(ctx context.Context, call *DaemonCall, scope *MemberReviewScope) error {
			_, err := memberReviewScopeOf(ctx, call, scope)
			return err
		}
	}
	if own.Hosts == nil {
		own.Hosts = func(call *DaemonCall) bool { return true }
	}
	if own.Log == nil {
		own.Log = NewNoopLogger()
	}
	self := &mailSecretDaemon{
		args: &own,
		log:  own.Log,
		desk: own.desk,
	}
	loginEndLost := func(lost *Id) any {
		return &DaemonMailLoginEndReply{Refused: PersonUnlockKeysLost, LostNetworkId: lost}
	}
	loginTrashLost := func(lost *Id) any {
		return &DaemonMailLoginTrashReply{Refused: PersonUnlockKeysLost, LostNetworkId: lost}
	}
	uncheckedLost := func(lost *Id) any {
		return &DaemonMailUncheckedReply{Refused: PersonUnlockKeysLost, LostNetworkId: lost}
	}
	return []*DaemonMethod{
		self.method(DaemonMethodMailSecretReveal, self.reveal, func(lost *Id) any {
			return &DaemonMailSecretReply{Refused: PersonUnlockKeysLost, LostNetworkId: lost}
		}),
		self.method(DaemonMethodMailPasswordGenerate, self.generate, func(lost *Id) any {
			return &DaemonMailSecretReply{Refused: PersonUnlockKeysLost, LostNetworkId: lost}
		}),
		self.method(DaemonMethodMailPasswordRotate, self.rotate, func(lost *Id) any {
			return &DaemonMailPasswordRotateReply{Refused: PersonUnlockKeysLost, LostNetworkId: lost}
		}),
		self.method(DaemonMethodMailPasskeyCreate, self.createPasskey, func(lost *Id) any {
			return &DaemonMailPasskeyRegistration{Refused: PersonUnlockKeysLost, LostNetworkId: lost}
		}),
		self.method(DaemonMethodMailPasskeyAssert, self.assertPasskey, func(lost *Id) any {
			return &DaemonMailPasskeyAssertion{Refused: PersonUnlockKeysLost, LostNetworkId: lost}
		}),
		self.method(DaemonMethodMailLoginEndReview, self.reviewLoginEnd, loginEndLost),
		self.method(DaemonMethodMailLoginEnd, self.endLogin, loginEndLost),
		self.method(DaemonMethodMailLoginEndState, self.loginEndState, loginEndLost),
		self.method(DaemonMethodMailLoginTrash, self.loginTrash, loginTrashLost),
		self.method(DaemonMethodMailLoginPutBack, self.putBackLogin, loginTrashLost),
		self.method(DaemonMethodMailUnchecked, self.uncheckedList, uncheckedLost),
		self.method(DaemonMethodMailUncheckedAnswer, self.uncheckedAnswer, uncheckedLost),
	}
}

// admit's refusal of a call that a network's lost keys alone keep from being told apart from a harness's.
type mailSecretLostNetwork struct {
	networkId Id
}

// Says why the call is refused, for the person.
func (self *mailSecretLostNetwork) Error() string {
	return "network " + self.networkId.String() + " lost its keys on this computer, so nobody can tell its sessions from the person's programs"
}

// A Confirm method of the person's own app: handler's answers, and refused's where a network's keys are lost.
func (self *mailSecretDaemon) method(name string, handler func(ctx context.Context, call *DaemonCall) (any, error), refused func(lost *Id) any) *DaemonMethod {
	return &DaemonMethod{Name: name, Network: true, Confirm: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		reply, err := handler(ctx, call)
		var lost *mailSecretLostNetwork
		if errors.As(err, &lost) {
			return refused(&lost.networkId), nil
		}
		return reply, err
	}}
}

// Whether a call says of itself that it is the person's own app's, on a hosted network and with a session that ends: a
// confirmed control call of no agent and no container. A harness's shell can say the same, so each method that asks this
// asks for the call's ancestry as well, by its own rule.
func daemonCallFromApp(call *DaemonCall) bool {
	return call != nil && call.Hello != nil && call.Hello.Mode == DaemonModeControl && call.Confirmed && call.Agent == nil &&
		call.Hello.Agent == "" && !call.Hello.fromContainer && call.Sidecar != nil && call.NetworkId != (Id{}) &&
		call.SessionDone != nil
}

// Refuses a call that is not the person's own app's, reads its params into params, which holds scope, and answers the
// call's mail. A network whose keys are lost refuses the person too, and the refusal says which it is.
func (self *mailSecretDaemon) admit(ctx context.Context, call *DaemonCall, params any, scope *MemberReviewScope) (DaemonMailSecretClient, error) {
	if !daemonCallFromApp(call) {
		return nil, ErrMailSecretPersonOnly
	}
	if self.args.UnderHarness(ctx, call) {
		if lost := self.args.LostNetwork(ctx, call); lost != nil {
			return nil, &mailSecretLostNetwork{networkId: *lost}
		}
		return nil, ErrMailSecretPersonOnly
	}
	if err := decodeDaemonSocketParams(call, params); err != nil {
		return nil, ErrMailSecretInvalid
	}
	if err := self.args.Scope(ctx, call, scope); err != nil {
		return nil, err
	}
	return self.args.Mail(call.Sidecar)
}

// See the file header's reveal row.
func (self *mailSecretDaemon) reveal(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonMailSecretRevealParams{}
	client, err := self.admit(ctx, call, params, &params.MemberReviewScope)
	if err != nil {
		return nil, err
	}
	fields := []MailSecretField{MailSecretPassword, MailSecretCode, MailSecretNotes}
	if params.EntryId == (Id{}) || !slices.Contains(fields, params.Field) {
		return nil, ErrMailSecretInvalid
	}
	var login *MailSecretLogin
	var secret *MailSecret
	refused, err := self.unlocked(ctx, call, &params.MemberReviewScope, func(ctx context.Context) (*PersonUnlockPrompt, error) {
		var err error
		if login, err = client.SecretLogin(ctx, params.EntryId); err != nil {
			return nil, err
		}
		if !login.Holds(params.Field) {
			return nil, ErrMailSecretAbsent
		}
		return &PersonUnlockPrompt{Purpose: PersonUnlockPurpose(params.Field), Site: login.Site, Account: login.Account}, nil
	}, func(ctx context.Context) error {
		var err error
		secret, err = client.Secret(ctx, login, params.Field)
		return err
	})
	if err != nil || refused != "" {
		if secret != nil {
			clear(secret.Value)
		}
		if err != nil {
			return nil, err
		}
		return &DaemonMailSecretReply{Refused: refused}, nil
	}
	self.log.Infof("[mail]showed a login's %s to its person, who unlocked for it", params.Field)
	reply := &DaemonMailSecretReply{Value: secret.Value}
	if !secret.Until.IsZero() {
		reply.UntilMs = secret.Until.UnixMilli()
	}
	return reply, nil
}

// One use of a login that a person unlocks for: names reads the login and answers what the prompt says of it, and use
// runs once they did, on the login names read. Answers why nothing was used, or why what use made may not be given out
// any more; an error is the vault's.
func (self *mailSecretDaemon) unlocked(ctx context.Context, call *DaemonCall, scope *MemberReviewScope,
	names func(ctx context.Context) (*PersonUnlockPrompt, error), use func(ctx context.Context) error) (PersonUnlockReason, error) {
	ctx, end := mailSecretWhileOpen(ctx, call)
	defer end()
	prompt, err := names(ctx)
	if err != nil {
		return "", err
	}
	err = self.desk.ask(ctx, prompt)
	var refusal *PersonUnlockRefusal
	switch {
	case errors.As(err, &refusal):
		return refusal.Reason, nil
	case err != nil:
		return "", err
	case !self.args.Hosts(call) || self.args.Scope(ctx, call, scope) != nil:
		// the prompt may have stood for minutes
		return PersonUnlockEnded, nil
	}
	err = use(ctx)
	switch {
	case errors.Is(err, ErrMailSecretChanged):
		return PersonUnlockChanged, nil
	case ctx.Err() != nil || !mailSecretOpen(call):
		return PersonUnlockEnded, nil
	}
	return "", err
}

// An act that deletes once the person unlocked for it, for unlocked's use: whether it began, and its own error, which
// unlocked drops for PersonUnlockEnded where the app or ur was gone by the end.
type mailSecretAct struct {
	begun bool
	err   error
}

// run as unlocked's use.
func (self *mailSecretAct) of(run func(ctx context.Context) error) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		self.begun = true
		self.err = run(ctx)
		return self.err
	}
}

// Whether nobody knows what became of an act that answered nothing: it was cut off, and where another device does it, that
// one may have gone on. Its reply then has neither an answer nor a refusal, and never says that nothing was done.
func (self *mailSecretAct) lost(refused PersonUnlockReason) bool {
	return self.begun && (refused == PersonUnlockEnded || errors.Is(self.err, context.DeadlineExceeded) || errors.Is(self.err, context.Canceled))
}

// See the file header's generate row.
func (self *mailSecretDaemon) generate(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonMailPasswordGenerateParams{}
	client, err := self.admit(ctx, call, params, &params.MemberReviewScope)
	if err != nil {
		return nil, err
	}
	password, err := client.GenerateBookPassword(ctx, params.Length, params.Classes)
	if err != nil {
		return nil, err
	}
	return &DaemonMailSecretReply{Value: []byte(password)}, nil
}

// See the file header's rotate row.
func (self *mailSecretDaemon) rotate(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonMailPasswordRotateParams{}
	client, err := self.admit(ctx, call, params, &params.MemberReviewScope)
	if err != nil {
		return nil, err
	}
	if params.EntryId == (Id{}) || params.Password == "" {
		return nil, ErrMailSecretInvalid
	}
	if err := client.RotatePassword(ctx, params.EntryId, params.Password, params.Note); err != nil {
		return nil, err
	}
	return &DaemonMailPasswordRotateReply{}, nil
}

// Whether the call's session and its Sidecar still stand, and nothing is locked.
func mailSecretOpen(call *DaemonCall) bool {
	select {
	case <-call.SessionDone:
		return false
	default:
	}
	return personUnlockStands(call.Sidecar)
}

// ctx, ending too once mailSecretOpen does not hold, until end is called.
func mailSecretWhileOpen(ctx context.Context, call *DaemonCall) (open context.Context, end func()) {
	return personUnlockWhileOpen(ctx, call.Sidecar, call.SessionDone)
}
