//go:build !ios_extension

// The protected page's browser presence (page-member-presence; CO-48, §16.6's host table and its browser profile,
// §18.8's split): the page Worker approves its own requests on the PRESENCE channel, with a presence key of the
// browser's authenticator registered to this device, and another Sidecar's on DEVICE. The Worker runs no WebAuthn
// itself. Each ceremony an operation needs goes to the key origin's own document, https://sidecar.ur.io in ur.io's page or
// in a window of its own, as a typed prompt, which that document runs on the person's fresh click beside what is approved,
// and answers with the browser's bounded fields. ur.io's own page answers none (owner decision 1441):
//
//	session   one operation that takes presence runs as a session, at most one per channel: enrolling this browser's
//	          key (RegisterPresenceKey), deciding this sidecar's own request, or an admission whose act a live key of
//	          this device covers. Its id is fresh random, known only to the page that started it, and each answer
//	          names it
//	step      each call answers the session's next step: the ceremony now waiting, which the page answers once, or
//	          its end. A ceremony waits PagePresenceSettings.CeremonyTimeout for the page to take it and answer, and
//	          a cancel, the channel's close or the page leaving ends the session, which signs nothing it has not
//	          signed yet
//	challenge every challenge is made here: fresh random for a create, SHA-256 of the native bytes the proof or the
//	          countersignature covers for an assertion, never a value the page gives
//	recheck   after a ceremony returns and before anything is signed or filed, the page's standing and the exact card
//	          are read again (page_approval_channel.go)
//
// Where the leg has no browser presence (the sidecar_http leg, or a page that turned none on), the page's own
// requests show unavailable and take the person's no alone. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The ceremonies a prompt names.
const (
	// A new credential: navigator.credentials.create under RP ur.io with user verification, attestation none.
	PagePresenceCreate = "create"
	// The new credential's proof of possession over its KeyRegister's bytes before field 9 (QD-086).
	PagePresenceProveRegistration = "prove_registration"
	// An enrolled credential's assertion over an act's countersigned bytes: a decision, or a covered config act.
	PagePresenceDecide = "decide"
	// No ceremony of the authenticator's: the person's press in the key origin's sheet (page_member_press.go).
	PagePresencePress = "press"
)

// The states a page's presence shows.
const (
	// This leg or page has no browser presence: the page's own requests cannot be decided here.
	PagePresenceUnavailable = "unavailable"
	// No live presence key of this device is held in this browser: the person may enroll one.
	PagePresenceEnroll = "enroll"
	// A live presence key of this device is held in this browser.
	PagePresenceReady = "ready"
)

var (
	// The answer names no ceremony this page's session waits on, or the session ended.
	ErrPagePresenceSession = errors.New("no such presence ceremony waits on this page")
	// Another presence session of this page is still running.
	ErrPagePresenceBusy = errors.New("another presence ceremony is in progress on this page")
	// The browser's answer is not the one the ceremony asked for.
	ErrPagePresenceAnswer = errors.New("the browser's answer does not match its presence ceremony")
)

// Bounds on the page's browser presence ceremonies.
type PagePresenceSettings struct {
	// How long an operation waits for the page to take each ceremony and answer it: a person's prompt, as
	// Ingest.PresencePromptTimeout bounds the daemon's.
	CeremonyTimeout time.Duration
	// The largest credential id an answer may carry, CTAP2's 1,023 bytes.
	CredentialIdMaxByteCount int
	// The largest clientDataJSON an answer may carry.
	ClientDataMaxByteCount int
	// The largest SubjectPublicKeyInfo a create answer may carry.
	PublicKeySpkiMaxByteCount int
	// The largest authenticatorData an assertion may carry; the least is 37, an RP hash, flags and a counter.
	AuthenticatorDataMaxByteCount int
	// A DER ECDSA P-256 signature's bounds.
	SignatureMinByteCount int
	SignatureMaxByteCount int
	// The bytes of a credential id's SHA-256 its KeyRegister's key_id keeps, as the FIDO provider's (cli/).
	KeyIdByteCount int
	// A create ceremony's fresh random challenge and WebAuthn user handle.
	CreateChallengeByteCount int
	UserIdByteCount          int
}

// A 60 s ceremony, the daemon's prompt bound; CTAP2's and WebAuthn's sizes.
func DefaultPagePresenceSettings() *PagePresenceSettings {
	return &PagePresenceSettings{
		CeremonyTimeout:               60 * time.Second,
		CredentialIdMaxByteCount:      1023,
		ClientDataMaxByteCount:        4096,
		PublicKeySpkiMaxByteCount:     256,
		AuthenticatorDataMaxByteCount: 4096,
		SignatureMinByteCount:         8,
		SignatureMaxByteCount:         72,
		KeyIdByteCount:                16,
		CreateChallengeByteCount:      32,
		UserIdByteCount:               16,
	}
}

// Whether every bound is usable: a key_id fits a KeyRegister's.
func (self *PagePresenceSettings) valid() bool {
	return 0 < self.CeremonyTimeout && 0 < self.CredentialIdMaxByteCount && 0 < self.ClientDataMaxByteCount &&
		0 < self.PublicKeySpkiMaxByteCount && 37 <= self.AuthenticatorDataMaxByteCount &&
		0 < self.SignatureMinByteCount && self.SignatureMinByteCount <= self.SignatureMaxByteCount &&
		0 < self.KeyIdByteCount && self.KeyIdByteCount <= configKeyIdMaxByteCount &&
		0 < self.CreateChallengeByteCount && 0 < self.UserIdByteCount
}

// One ceremony the protected top-level page runs for the page Worker, on the person's fresh click. A create names a
// fresh challenge and user handle; an assertion the challenge and the one credential it asks.
type PagePresenceCeremony struct {
	Operation    string `json:"operation"`
	Challenge    []byte `json:"challenge"`
	UserId       []byte `json:"user_id,omitempty"`
	CredentialId []byte `json:"credential_id,omitempty"`
	// What a decide signs, for the sheet that asks to say it: empty where nothing is signed (page_member_unlock.go).
	Signs []PresenceActSign `json:"signs,omitempty"`
	// What it does, in the lines that the sheet draws: who, what and how much (harness_save_facts.go). A step of a save
	// without them is refused.
	Facts []*ApprovalLine `json:"facts,omitempty"`
}

// The browser's answer to a ceremony, the bounded fields browser-presence.js copies: a create's credential id, public
// key and client data; an assertion's credential id, client data, authenticator data and signature.
type PagePresenceAnswer struct {
	CredentialId      []byte `json:"credential_id"`
	PublicKeySpki     []byte `json:"public_key_spki,omitempty"`
	ClientDataJson    []byte `json:"client_data_json"`
	AuthenticatorData []byte `json:"authenticator_data,omitempty"`
	Signature         []byte `json:"signature,omitempty"`
}

// Where a page operation that takes the browser's presence stands: the ceremony waiting for the page, or the end.
type PagePresenceStep struct {
	// The session the page's answer names, while a ceremony waits.
	SessionId string                `json:"session_id,omitempty"`
	Ceremony  *PagePresenceCeremony `json:"ceremony,omitempty"`
	// Set once the operation ended, with whether what it signed still waits to post (ErrSidecarActPending), which the
	// native log retries with the same bytes.
	Done    bool `json:"done,omitempty"`
	Pending bool `json:"pending,omitempty"`
}

// This page's presence as the person sees it before enrolling: the device and member a key would be registered for,
// and the digest an enrollment confirms. It carries no credential data.
type PagePresenceView struct {
	State        string `json:"state"`
	SidecarId    string `json:"sidecar_id,omitempty"`
	MemberId     string `json:"member_id,omitempty"`
	Confirmation string `json:"confirmation,omitempty"`
}

// A leg's browser presence, which EnablePresence sets (page_member_presence_browser.go).
type pagePresenceHost interface {
	// Whether this browser holds a live presence key of this device, and the device's member.
	held() bool
	standing() (sidecarId Id, memberId Id, err error)
	// Registers a new key of the browser's through session's ceremonies, countersigned where a live key covers it.
	enroll(ctx context.Context, session *pagePresenceSession) error
	// The presence check session's ceremonies answer: an assertion of the held key over an act's countersigned bytes.
	check(session *pagePresenceSession) SidecarPresenceCheck
}

// One operation's ceremonies, between the goroutine running it and the page's calls.
type pagePresenceSession struct {
	id       Id
	ctx      context.Context
	cancel   context.CancelFunc
	settings PagePresenceSettings
	// the operation's next ceremony, taken by the page's next call
	rounds chan *pagePresenceRound
	// closed once the operation ended, err set before
	done chan struct{}
	err  error

	stateLock sync.Mutex
	// the ceremony the page was given and has not answered
	asked *pagePresenceRound
}

// A ceremony and where its one answer goes.
type pagePresenceRound struct {
	ceremony PagePresenceCeremony
	answers  chan *PagePresenceAnswer
}

// Offers ceremony to the page and waits for its answer, within CeremonyTimeout and the session.
func (self *pagePresenceSession) ask(ceremony PagePresenceCeremony) (*PagePresenceAnswer, error) {
	wait, cancel := context.WithTimeout(self.ctx, self.settings.CeremonyTimeout)
	defer cancel()
	round := &pagePresenceRound{ceremony: ceremony, answers: make(chan *PagePresenceAnswer, 1)}
	select {
	case self.rounds <- round:
	case <-wait.Done():
		return nil, fmt.Errorf("%w: %w", ErrPagePresenceSession, wait.Err())
	}
	select {
	case answer := <-round.answers:
		return answer, nil
	case <-wait.Done():
		return nil, fmt.Errorf("%w: %w", ErrPagePresenceSession, wait.Err())
	}
}

// The session's next step: the ceremony it offers, or its end. The error is the operation's, or ctx's while it waits.
func (self *pagePresenceSession) next(ctx context.Context) (*PagePresenceStep, error) {
	select {
	case round := <-self.rounds:
		self.stateLock.Lock()
		self.asked = round
		self.stateLock.Unlock()
		ceremony := round.ceremony
		return &PagePresenceStep{SessionId: self.id.String(), Ceremony: &ceremony}, nil
	case <-self.done:
		if self.err != nil && !errors.Is(self.err, ErrSidecarActPending) {
			return nil, self.err
		}
		return &PagePresenceStep{Done: true, Pending: self.err != nil}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// The ceremony that waits, for its one answer: the person's press, or the authenticator's. Nil where none of that kind waits.
func (self *pagePresenceSession) takeAsked(isPress bool) *pagePresenceRound {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	round := self.asked
	if round == nil || (round.ceremony.Operation == PagePresencePress) != isPress {
		return nil
	}
	self.asked = nil
	return round
}

// Takes the waiting ceremony's one answer; false where none waits, or one for the person's press alone.
func (self *pagePresenceSession) answer(answer *PagePresenceAnswer) bool {
	round := self.takeAsked(false)
	if round == nil {
		return false
	}
	round.answers <- answer
	return true
}

// Starts run as this channel's one presence session and answers its first step. finish runs exactly once: when the
// operation ended, with its error, before the session is let go, or with the refusal when none could start. A first
// step the caller does not receive ends the session, whose id the page then never learned.
func (self *PageApprovalChannel) beginPresence(
	ctx context.Context,
	run func(ctx context.Context, session *pagePresenceSession) error,
	finish func(err error),
) (*PagePresenceStep, error) {
	sessionCtx, cancel := context.WithCancel(self.ctx)
	session := &pagePresenceSession{id: NewId(), ctx: sessionCtx, cancel: cancel, settings: self.settings.Presence,
		rounds: make(chan *pagePresenceRound), done: make(chan struct{})}
	if !func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.session != nil {
			return false
		}
		self.session = session
		return true
	}() {
		cancel()
		finish(ErrPagePresenceBusy)
		return nil, ErrPagePresenceBusy
	}
	go func() {
		err := run(sessionCtx, session)
		finish(err)
		self.stateLock.Lock()
		if self.session == session {
			self.session = nil
		}
		self.stateLock.Unlock()
		cancel()
		session.err = err
		close(session.done)
	}()
	step, err := self.nextPresence(ctx, session)
	if err != nil {
		session.cancel()
	}
	return step, err
}

// The session's next step, waiting no longer than ctx or the channel.
func (self *PageApprovalChannel) nextPresence(ctx context.Context, session *pagePresenceSession) (*PagePresenceStep, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(self.ctx, cancel)
	defer stop()
	return session.next(ctx)
}

// The running session of id, nil for none.
func (self *PageApprovalChannel) presenceSession(id string) *pagePresenceSession {
	sessionId, err := ParseId(id)
	if err != nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.session == nil || self.session.id != sessionId {
		return nil
	}
	return self.session
}

// Whether one of the page's operations holds its one presence session.
func (self *PageApprovalChannel) presenceRunning() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.session != nil
}

// The browser host and its state for this page: unavailable without one.
func (self *PageApprovalChannel) presenceState() (pagePresenceHost, string) {
	self.stateLock.Lock()
	host := self.presence
	self.stateLock.Unlock()
	switch {
	case host == nil:
		return nil, PagePresenceUnavailable
	case host.held():
		return host, PagePresenceReady
	}
	return host, PagePresenceEnroll
}

// This page's presence: its state, and for a consented, approval-capable device the digest an enrollment confirms.
func (self *PageApprovalChannel) PresenceStatus(ctx context.Context) (*PagePresenceView, error) {
	view, _, err := self.presenceView(ctx)
	return view, err
}

// PresenceStatus's view and the host behind it, nil where the page has none.
func (self *PageApprovalChannel) presenceView(ctx context.Context) (*PagePresenceView, pagePresenceHost, error) {
	if err := self.ready(ctx); err != nil {
		return nil, nil, err
	}
	host, state := self.presenceState()
	view := &PagePresenceView{State: state}
	if host == nil {
		return view, nil, nil
	}
	sidecarId, memberId, err := host.standing()
	if err != nil {
		return nil, nil, err
	}
	view.SidecarId, view.MemberId = sidecarId.String(), memberId.String()
	view.Confirmation = self.confirmation(struct {
		Presence string
		View     PagePresenceView
	}{Presence: "enroll", View: *view})
	return view, host, nil
}

// Enrolls this browser's authenticator as a presence key of this device (§16.6's register row) on the person's
// confirmation of the status they were shown: a session whose ceremonies create the credential and prove it, and
// where a live key of this device covers the KeyRegister, countersign it with that key.
func (self *PageApprovalChannel) EnrollPresence(ctx context.Context, confirmation string) (*PagePresenceStep, error) {
	view, host, err := self.presenceView(ctx)
	if err != nil {
		return nil, err
	}
	if host == nil {
		return nil, ErrSidecarApprovalNotEligible
	}
	if confirmation == "" || view.Confirmation != confirmation {
		return nil, ErrSidecarApprovalDecision
	}
	return self.beginPresence(ctx, func(ctx context.Context, session *pagePresenceSession) error {
		return host.enroll(ctx, session)
	}, func(err error) {
		if err == nil || errors.Is(err, ErrSidecarActPending) {
			self.notify()
		}
	})
}

// Whether this browser holds a live presence key of this device, which PresenceCheck asks for.
func (self *PageApprovalChannel) PresenceHeld() bool {
	_, state := self.presenceState()
	return state == PagePresenceReady
}

// The presence check of an act this Worker makes for the person's press on one of its screens, nil while the browser
// holds no live key of this device. Each call of it runs a session of its own: ask hands the page the session's one
// ceremony, and the page answers it with AnswerPresence or ends it with CancelPresence, as any other's. The session
// ends with ctx too, and there is no evidence once the page may no longer decide.
func (self *PageApprovalChannel) PresenceCheck(ctx context.Context, ask func(step *PagePresenceStep)) SidecarPresenceCheck {
	host, state := self.presenceState()
	if state != PagePresenceReady {
		return nil
	}
	return func(message []byte) (*bridge.WebAuthnEvidence, error) {
		var evidence *bridge.WebAuthnEvidence
		ended := make(chan error, 1)
		step, err := self.beginPresence(ctx, func(sessionCtx context.Context, session *pagePresenceSession) error {
			stop := context.AfterFunc(ctx, session.cancel)
			defer stop()
			answered, err := host.check(session)(message)
			if err != nil {
				return err
			}
			if err := self.ready(sessionCtx); err != nil {
				return err
			}
			// an answer can overtake the cancel of a caller who left
			if err := ctx.Err(); err != nil {
				return err
			}
			evidence = answered
			return nil
		}, func(err error) {
			ended <- err
		})
		if err != nil {
			return nil, err
		}
		ask(step)
		if err := <-ended; err != nil {
			return nil, err
		}
		return evidence, nil
	}
}

// Gives the waiting ceremony of session sessionId the browser's answer and answers the session's next step.
func (self *PageApprovalChannel) AnswerPresence(ctx context.Context, sessionId string, answer PagePresenceAnswer) (*PagePresenceStep, error) {
	if err := self.ready(ctx); err != nil {
		return nil, err
	}
	session := self.presenceSession(sessionId)
	if session == nil || !session.answer(&answer) {
		return nil, ErrPagePresenceSession
	}
	return self.nextPresence(ctx, session)
}

// Ends session sessionId, as the person's cancel or a refused prompt does, and answers once it ended: what it had not
// signed it never signs.
func (self *PageApprovalChannel) CancelPresence(ctx context.Context, sessionId string) error {
	session := self.presenceSession(sessionId)
	if session == nil {
		return ErrPagePresenceSession
	}
	session.cancel()
	select {
	case <-session.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
