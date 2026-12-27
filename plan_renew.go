//go:build !ios_extension && !sidecar_http

// A plan's renewal (DESIGN-COMPUTE §30.6's Renewal and The access token is shared rows, §25.7's strict rule; R-PLAN-8,
// D-PLAN-2; PLAN-M12-04): one device at a time, and one access token shared by all of the person's devices.
//
//	shared     a call takes the access token from the device's synced copy of the login (plan_store.go) while it came
//	           with the renewal token the login holds and is more than RefreshBeforeExpiry from its expiry, whatever
//	           attempt stands, so a plan in use renews about once an access token's life in all, not once on each device
//	begin      otherwise the device renews, as the landed strict code does for a service (oauth_strict.go): the
//	           renewal token opened first, then the record's refresh written (a new attempt id, this device, the
//	           generation it will present, the time), landing only while no attempt stands and the login holds that
//	           generation; then a note committed durably in the device's own state; only then the token presented, by
//	           the plan's chosen exit (§30.8). After a crash, an attempt of this device's with no note was never
//	           presented, and is presented then
//	answer     the new renewal token and its access token written in one write (PlanStore.writeRenewal), only while
//	           the record still names the attempt and the generation presented; else the answer is late and both are
//	           dropped unused
//	refused    a revoked login (invalid_grant, or the plans line's revoked codes, OpenAI's reuse word among them) rejects it, so
//	           every device asks the person to sign in again; a 403 or the plan's not_allowed codes turn it off, the
//	           tier not let in, asking for no new sign-in (plan_not_allowed); any other refusal left the token unspent
//	           and clears the attempt
//	lost       a plan has no grace (§30.4): an answer lost to a timeout, a broken connection, a 5xx or a crash rejects
//	           the login for a lost renewal, refresh kept, so the attempt's own answer, should it still come, restores
//	           it
//	unsent     a request that never left this device, no exit, name or company answering, presented nothing: its note
//	           says so, then the attempt goes and the note with it, the login as it stood before it, though another device
//	           gave the answer up meanwhile. Where the record cannot take that yet, the note stays, and this device's next
//	           call puts back by it a login given up since
//	call ends  a renewal goes on to its answer's write without the call that asked for it, and an answer the store does
//	           not take yet is offered it again until StrictPresentTimeout (oauth_present.go), so a run the person
//	           stopped never costs them a sign-in
//	another's  a device that finds another device's attempt and no current access token presents nothing: it waits for
//	           the attempt's write, reading the record at each change its watch reports and at least every
//	           StrictAttemptPollInterval, up to StrictAttemptWait (30 s) from the attempt's time, or from now where
//	           that device's clock runs ahead, past which it rejects the login for a lost renewal
//	401        a call's 401 with the shared token makes that token stale, so the next call renews once; a 401 with a
//	           token this call's own renewal brought rejects the login (§30.6, §30.7)
//	idle       nothing renews a plan no call is using: a renewal runs only inside a call's PlanToken
//
// The renewal's tokens reach no error, log or record, and while a call holds one it is in the daemon's secret matcher
// (PlanOpened, through the connection store's registration). No code here signs in to or calls OpenAI or xAI on its
// own: the token endpoint is the one the sign-in used, held to the signed policy's plans line at each use, and tests run
// on computetest's fakes. Barriers: plan_renew.attempt.after once the attempt is written and before its note,
// plan_renew.present.before once the note is committed and before the token leaves, keyed by the repo's id.

package sidecar

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Why a plan's call gets no access token (§30.6, §30.9): identifiers, which a screen words for itself.
type PlanRefusalCode string

const (
	// The login was ended at the company, or its renewal was lost: the person signs in again.
	PlanCodeSignInRequired PlanRefusalCode = "plan_signin_required"
	// The company does not let the account's tier in; signing in again does not help.
	PlanCodeNotAllowed PlanRefusalCode = "plan_not_allowed"
	// The company's limit stands until Until (§30.9).
	PlanCodeLimit PlanRefusalCode = "plan_limit"
	// The newest verified policy lists the plan off, or not at all.
	PlanCodeOff PlanRefusalCode = "plan_off"
	// The company could not be asked, or refused without ending the login.
	PlanCodeUnreachable PlanRefusalCode = "plan_unreachable"
)

// The expiry that marks an access token its company refused, long past.
const planAccessStaleMs = 1

// Wrapped by every PlanRefusal.
var ErrPlanRefused = errors.New("plan refused")

// A plan's call refused, with its code, and for plan_limit when it ends. Its text names no token, host or account.
type PlanRefusal struct {
	Code   PlanRefusalCode
	PlanId string
	Until  time.Time
	text   string
	cause  error
}

// The code and the words, never a value.
func (self *PlanRefusal) Error() string {
	return fmt.Sprintf("%s: %s", self.Code, self.text)
}

// ErrPlanRefused and the cause.
func (self *PlanRefusal) Unwrap() []error {
	if self.cause == nil {
		return []error{ErrPlanRefused}
	}
	return []error{ErrPlanRefused, self.cause}
}

// A refusal of planId's call.
func planRefusal(code PlanRefusalCode, planId string, cause error, format string, args ...any) *PlanRefusal {
	return &PlanRefusal{Code: code, PlanId: planId, text: fmt.Sprintf(format, args...), cause: cause}
}

// An access token for one call (§30.7): the shared one, or the one this call's renewal brought, held in the secret
// matcher until Clear. Not safe for concurrent use.
type PlanAccess struct {
	PlanId   string
	RepoId   Id
	ClientId string
	// The renewal token's generation the access token came with.
	Generation uint64
	ExpiresAt  time.Time
	// Brought by this call's own renewal: a 401 with it ends the login.
	Fresh bool
	// The exit the call leaves by (§30.8).
	Egress ModelEgress
	opened *PlanOpened
}

// The bearer token; nil once cleared.
func (self *PlanAccess) AccessToken() []byte {
	if self.opened == nil {
		return nil
	}
	return self.opened.AccessToken()
}

// Zeroes the token and takes it out of the matcher.
func (self *PlanAccess) Clear() {
	if self.opened != nil {
		self.opened.Clear()
		self.opened = nil
	}
}

// An access token for one call of a plan (PLAN.md's seam): the plan's renewal, or a source that refuses until it lands.
type PlanTokenSource interface {
	// An access token for one call of planId, renewing first where none is current; a *PlanRefusal where the login
	// cannot serve.
	PlanToken(ctx context.Context, planId string) (*PlanAccess, error)
	// The company answered access's call 401: see the file header's 401 row. Nil where the caller may ask PlanToken once
	// more; a *PlanRefusal where the login ended.
	PlanUnauthorized(ctx context.Context, access *PlanAccess) error
}

// The client a plan's renewal leaves by: one over the exit egress names (§30.8), which ModelEgressDialer gives.
// A source that cannot give one refuses, and nothing is presented.
type PlanHttpSource func(ctx context.Context, planId string, egress ModelEgress) (*http.Client, error)

// What builds a PlanRenewer.
type planRenewerArgs struct {
	Store *PlanStore
	// The device's own state, where the attempts' notes are committed; with none, no renewal is attempted.
	Notes func() (SidecarStore, error)
	// A watch of a repo's writes, as a Sidecar's repo change listener; nil polls alone.
	Watch func(repoId Id, notify func()) func()
	Http  PlanHttpSource
	// The person's current choice as they made it, nil when a fixture always uses the saved route.
	Choice func(context.Context, string) (ModelEgress, error)
	// Whether this device's calls leave as a page's do (ModelEgress.onLeg); nil says they do not.
	Page func() bool
	// Nil reads real time.
	Clock Clock
}

// One device's renewal of its person's plan logins: see the file header. Safe for concurrent use: one renewal of a
// plan at a time on this device (slots), every write held to the version it read.
type PlanRenewer struct {
	store  *PlanStore
	notes  func() (SidecarStore, error)
	watch  func(repoId Id, notify func()) func()
	http   PlanHttpSource
	choice func(context.Context, string) (ModelEgress, error)
	page   func() bool
	clock  Clock

	slotsLock sync.Mutex
	// a plan's slot, held by the one call renewing it on this device
	slots map[string]chan struct{}
	// the renewals under way, each to its answer's write whatever becomes of its call (oauth_present.go)
	presentations *strictPresentations
}

// A renewal over args.
func newPlanRenewer(args *planRenewerArgs) (*PlanRenewer, error) {
	if args == nil || args.Store == nil || args.Notes == nil || args.Http == nil {
		return nil, errors.New("plans: a renewal needs its store, notes and exit")
	}
	return &PlanRenewer{store: args.Store, notes: args.Notes, watch: args.Watch, http: args.Http, choice: args.Choice, page: args.Page,
		clock: clockOrReal(args.Clock), slots: map[string]chan struct{}{}, presentations: newStrictPresentations()}, nil
}

// Takes planId's slot on this device, waiting while another call holds it, or a renewal goes on without its call; the
// release.
func (self *PlanRenewer) slot(ctx context.Context, planId string) (func(), error) {
	slot := func() chan struct{} {
		self.slotsLock.Lock()
		defer self.slotsLock.Unlock()
		slot := self.slots[planId]
		if slot == nil {
			slot = make(chan struct{}, 1)
			self.slots[planId] = slot
		}
		return slot
	}()
	select {
	case slot <- struct{}{}:
		if err := self.presentations.wait(ctx, planId); err != nil {
			<-slot
			return nil, err
		}
		return func() { <-slot }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// The oauth settings the store reads: the token answer's bounds, the attempt's id and its wait.
func (self *PlanRenewer) oauth() *OauthSettings {
	return self.store.connections.settings
}

// See PlanTokenSource.
func (self *PlanRenewer) PlanToken(ctx context.Context, planId string) (*PlanAccess, error) {
	release, err := self.slot(ctx, planId)
	if err != nil {
		return nil, err
	}
	defer release()
	for reads := 0; reads <= max(0, self.store.settings.RenewalReadMaxCount); reads += 1 {
		definition, _, err := self.store.Definition(planId)
		if errors.Is(err, ErrPlanOff) {
			return nil, planRefusal(PlanCodeOff, planId, err, "the newest policy does not list the plan on")
		}
		if err != nil {
			return nil, err
		}
		entry, err := self.store.Get(ctx, planId)
		if err != nil {
			return nil, err
		}
		if refusal := self.standing(entry); refusal != nil {
			attempt := self.unspentAttempt(entry)
			if attempt == nil {
				return nil, refusal
			}
			// given up over this device's own renewal, which spent nothing: put back, and read again
			if err := self.clearAttempt(ctx, attempt); err != nil {
				return nil, planRefusal(PlanCodeUnreachable, planId, err, "a renewal that spent nothing could not be put back yet")
			}
			continue
		}
		if self.choice != nil {
			choice, err := self.choice(ctx, planId)
			if err != nil {
				return nil, err
			}
			if choice != entry.Connection.Plan.Egress {
				if err := self.store.changeModelExit(ctx, entry, choice); err != nil {
					return nil, err
				}
				continue
			}
		}
		access, moved, err := self.access(ctx, entry, definition)
		if moved {
			continue
		}
		return access, err
	}
	return nil, planRefusal(PlanCodeUnreachable, planId, nil, "the login kept changing under the renewal")
}

// This device's attempt that entry's login was given up over with its renewal token unspent (the file header's unsent
// row); nil for none.
func (self *PlanRenewer) unspentAttempt(entry *ConnectionEntry) *ConnectionRefreshAttempt {
	me, _, err := self.store.member(false)
	if err != nil {
		return nil
	}
	notes, err := self.notes()
	if err != nil || notes == nil {
		return nil
	}
	attempt := &ConnectionRefreshAttempt{store: self.store.connections, notes: notes, repoId: entry.RepoId, Refresh: entry.Connection.Refresh}
	if !attempt.givenUpUnspent(entry.Connection, me) {
		return nil
	}
	return attempt
}

// The refusal entry's state answers, nil where the login may serve.
func (self *PlanRenewer) standing(entry *ConnectionEntry) *PlanRefusal {
	connection := entry.Connection
	planId := connection.Plan.Id
	switch connection.State {
	case ConnectionStateRejected:
		return planRefusal(PlanCodeSignInRequired, planId, nil, "the login ended: sign in again")
	case ConnectionStateOff:
		return planRefusal(PlanCodeNotAllowed, planId, nil, "the company does not let this plan's tier in")
	case ConnectionStateLimited:
		until := time.UnixMilli(connection.Plan.LimitedUntilMs)
		if self.clock.Now().Before(until) {
			refusal := planRefusal(PlanCodeLimit, planId, nil, "the plan's limit is reached")
			refusal.Until = until
			return refusal
		}
	}
	return nil
}

// The shared access token where it is current, else a renewal by this device or a wait for another's; moved where
// the record changed under it, so the caller reads it again.
func (self *PlanRenewer) access(ctx context.Context, entry *ConnectionEntry, definition *PlanDefinition) (*PlanAccess, bool, error) {
	connection := entry.Connection
	if connection.planAccessCurrent() && self.current(connection) {
		opened, err := self.store.openRepo(ctx, entry.RepoId)
		if err != nil {
			return nil, false, err
		}
		if opened.Version != entry.Version {
			opened.Clear()
			return nil, true, nil
		}
		return self.accessOf(opened, false), false, nil
	}
	me, _, err := self.store.member(true)
	if err != nil {
		return nil, false, err
	}
	notes, err := self.notes()
	if err == nil && notes == nil {
		err = errors.New("no state on this device")
	}
	if err != nil {
		// with nowhere to note an attempt, none is made: presenting without the note could not be recovered
		return nil, false, planRefusal(PlanCodeUnreachable, definition.Id, err, "the plan needs this device's own state to renew")
	}
	refresh := connection.Refresh
	switch {
	case refresh == nil:
		return self.begin(ctx, notes, entry, definition, me)
	case refresh.SidecarId == me.SidecarId:
		attempt := &ConnectionRefreshAttempt{store: self.store.connections, notes: notes, repoId: entry.RepoId, Refresh: refresh}
		if refresh.Generation != connection.Tokens[0].Generation || refresh.ClientId != connection.Tokens[0].ClientId {
			// an attempt of this device's on a generation that is no longer the login's: its answer would be late
			return nil, true, self.clearAttempt(ctx, attempt)
		}
		note, err := attempt.readNote()
		if err != nil {
			return nil, false, err
		}
		if note == nil || note.Unspent {
			// never presented: the device stopped between the attempt's write and its note, or the request did not leave
			if err := attempt.writeNote(&connectionStrictNote{Format: connectionStrictNoteFormat, RepoId: entry.RepoId,
				AttemptId: refresh.AttemptId, ClientId: refresh.ClientId, Generation: refresh.Generation}); err != nil {
				return nil, false, err
			}
			return self.present(ctx, attempt, definition)
		}
		// presented, its answer never written: a plan has no grace, so the login is lost
		attempt.note = note
		return nil, false, self.lost(ctx, attempt, definition.Id, nil)
	}
	return self.await(ctx, notes, entry, definition)
}

// Whether connection's access token is more than RefreshBeforeExpiry from its expiry now.
func (self *PlanRenewer) current(connection *Connection) bool {
	expiresAt := time.UnixMilli(connection.Plan.AccessExpiresMs)
	return self.clock.Now().Add(self.oauth().RefreshBeforeExpiry).Before(expiresAt)
}

// A PlanAccess over opened.
func (self *PlanRenewer) accessOf(opened *PlanOpened, fresh bool) *PlanAccess {
	connection := opened.Connection
	return &PlanAccess{
		PlanId: connection.Plan.Id, RepoId: opened.RepoId, ClientId: opened.ClientId(),
		Generation: connection.Plan.AccessGeneration, ExpiresAt: time.UnixMilli(connection.Plan.AccessExpiresMs),
		Fresh: fresh, Egress: connection.Plan.Egress.onLeg(self.page != nil && self.page()), opened: opened,
	}
}

// A new attempt: the renewal token opened, the attempt written, the note committed, then the token presented.
func (self *PlanRenewer) begin(ctx context.Context, notes SidecarStore, entry *ConnectionEntry, definition *PlanDefinition, me *deviceSealSelf) (*PlanAccess, bool, error) {
	// this device can open the renewal token, so the attempt it writes is one it can present
	opened, err := self.store.openRepo(ctx, entry.RepoId)
	if err != nil {
		return nil, false, err
	}
	token := opened.Connection.Tokens[0]
	generation, clientId := token.Generation, token.ClientId
	opened.Clear()
	attemptId := make([]byte, self.oauth().RefreshAttemptIdByteCount)
	if _, err := rand.Read(attemptId); err != nil {
		return nil, false, err
	}
	refresh := &ConnectionRefresh{AttemptId: attemptId, SidecarId: me.SidecarId, ClientId: clientId, Generation: generation,
		AtMs: self.clock.Now().UnixMilli()}
	written, err := self.store.Update(ctx, entry.RepoId, func(connection *Connection) (*Connection, error) {
		standing := connection.Tokens[0]
		if connection.Refresh != nil || (connection.State != ConnectionStateActive && connection.State != ConnectionStateLimited) ||
			standing.ClientId != clientId || standing.Generation != generation {
			// another device's attempt, or a change: nothing written, the caller reads again
			return nil, nil
		}
		connection.Refresh = refresh
		return connection, nil
	})
	if err != nil {
		return nil, false, err
	}
	if written == nil || written.Connection.Refresh == nil || string(written.Connection.Refresh.AttemptId) != string(attemptId) {
		return nil, true, nil
	}
	testHookBarrier("plan_renew.attempt.after", entry.RepoId.String())
	attempt := &ConnectionRefreshAttempt{store: self.store.connections, notes: notes, repoId: entry.RepoId, Refresh: refresh}
	if err := attempt.writeNote(&connectionStrictNote{Format: connectionStrictNoteFormat, RepoId: entry.RepoId,
		AttemptId: attemptId, ClientId: clientId, Generation: generation}); err != nil {
		// nothing presented: the attempt stands, and this device's next call presents it
		return nil, false, err
	}
	return self.present(ctx, attempt, definition)
}

// What a presentation came to: the token for one call, or whether the record moved so the caller reads it again.
type planPresented struct {
	access *PlanAccess
	again  bool
	err    error
}

// Presents the attempt's renewal token, its note committed, by the plan's exit, and takes what comes back, to the
// answer's write though ctx ends first (see the file header).
func (self *PlanRenewer) present(ctx context.Context, attempt *ConnectionRefreshAttempt, definition *PlanDefinition) (*PlanAccess, bool, error) {
	presented, err := presentStrictToken(ctx, self.presentations, self.clock, self.oauth().StrictPresentTimeout, definition.Id,
		func(ctx context.Context) *planPresented {
			access, again, err := self.presentAttempt(ctx, attempt, definition)
			return &planPresented{access: access, again: again, err: err}
		},
		func(presented *planPresented) {
			// the next call reads it from the login
			if presented.access != nil {
				presented.access.Clear()
			}
		})
	if err != nil {
		return nil, false, err
	}
	return presented.access, presented.again, presented.err
}

// The presentation itself, on its own ctx.
func (self *PlanRenewer) presentAttempt(ctx context.Context, attempt *ConnectionRefreshAttempt, definition *PlanDefinition) (*PlanAccess, bool, error) {
	testHookBarrier("plan_renew.present.before", attempt.repoId.String())
	opened, err := self.store.openRepo(ctx, attempt.repoId)
	if err != nil {
		return nil, false, self.unsent(ctx, attempt, definition.Id, err)
	}
	answer, err := func() (*connectTokenAnswer, error) {
		defer opened.Clear()
		connection := opened.Connection
		if !attempt.current(connection) {
			return nil, errConnectionAttemptMoved
		}
		endpoints := connection.Issuer.Endpoints
		if endpoints == nil || !definition.AllowsUrl(endpoints.Token) {
			// a token goes to no host the plans line does not list (§30.4): not presented
			return nil, planRefusal(PlanCodeUnreachable, definition.Id, nil, "the login's token endpoint is off the plan's signed hosts")
		}
		client, err := self.http(ctx, definition.Id, connection.Plan.Egress.onLeg(self.page != nil && self.page()))
		if err != nil {
			return nil, planRefusal(PlanCodeUnreachable, definition.Id, err, "the plan's exit is not available")
		}
		form := url.Values{}
		form.Set("grant_type", connectGrantRefreshToken)
		form.Set("refresh_token", string(opened.RefreshToken()))
		form.Set("client_id", attempt.Refresh.ClientId)
		return connectTokenPost(ctx, planHttpDoer(client), endpoints.Token, form, connection.Tokens[0].Scopes, self.oauth(), self.clock)
	}()
	var refusal *connectTokenRefusal
	var planRefused *PlanRefusal
	switch {
	case errors.Is(err, errConnectionAttemptMoved):
		attempt.forget()
		return nil, true, nil
	case errors.As(err, &planRefused):
		return nil, false, self.unsent(ctx, attempt, definition.Id, planRefused)
	case ctx.Err() != nil:
		// past StrictPresentTimeout: the attempt and its note stand for this device's next call
		return nil, false, ctx.Err()
	case err == nil:
		return self.answered(ctx, attempt, definition, answer)
	case errors.As(err, &refusal):
		return nil, false, self.refused(ctx, attempt, definition, refusal)
	case errors.Is(err, errConnectTokenLost) && !errors.Is(err, errConnectTokenUnsent):
		return nil, false, self.lost(ctx, attempt, definition.Id, err)
	}
	return nil, false, self.unsent(ctx, attempt, definition.Id, err)
}

// The attempt's token never left this device for cause (see the file header): its note says so, the attempt cleared, the
// refusal the caller answers.
func (self *PlanRenewer) unsent(ctx context.Context, attempt *ConnectionRefreshAttempt, planId string, cause error) error {
	attempt.keepUnspent()
	// where the record cannot take it now, the attempt stands with that note: this device's next call presents it, or puts
	// back a login given up since
	self.clearAttempt(ctx, attempt)
	if errors.Is(cause, errConnectTokenUnsent) {
		return planRefusal(PlanCodeUnreachable, planId, cause, "the company was not reached to renew the login")
	}
	return cause
}

// Writes the attempt's answer, offered again while the store cannot take it, until ctx ends: it is held here alone.
func (self *PlanRenewer) write(ctx context.Context, args *planRenewalWrite) (*ConnectionEntry, bool, error) {
	for {
		entry, written, err := self.store.writeRenewal(ctx, args)
		if err == nil || connectionWriteRefused(err) || ctx.Err() != nil || !strictWriteAgain(ctx, self.clock, self.oauth()) {
			return entry, written, err
		}
	}
}

// A plan's client as the token request leaves by it: never following a redirect, so a token goes to no other host.
func planHttpDoer(client *http.Client) connectHttpDoer {
	return HttpClientWithoutRedirects(client)
}

// The attempt's answer: its tokens written in one write while the record names the attempt, else dropped as late.
func (self *PlanRenewer) answered(ctx context.Context, attempt *ConnectionRefreshAttempt, definition *PlanDefinition, answer *connectTokenAnswer) (*PlanAccess, bool, error) {
	defer answer.clear()
	if len(answer.refreshToken) == 0 {
		// both companies rotate the renewal token at every renewal (§30.3): one that names none spent the old one and
		// left the login no way on
		return nil, false, self.lost(ctx, attempt, definition.Id, errors.New("an answer without its renewal token"))
	}
	// the life the answer names, else the plans line's (ChatGPT's 3,600 s), else the longest a provider's lasts
	life := answer.expiresIn
	if life <= 0 {
		life = time.Duration(definition.Renewal.AccessTokenSeconds) * time.Second
	}
	if life <= 0 {
		life = self.oauth().AccessTokenMaxAge
	}
	entry, written, err := self.write(ctx, &planRenewalWrite{
		RepoId: attempt.repoId, Attempt: attempt.Refresh, RefreshToken: answer.refreshToken, AccessToken: answer.accessToken,
		ExpiresAt: self.clock.Now().Add(life), Scopes: answer.scopes,
	})
	if err != nil {
		// the answer is held here alone: the note stands, and a plan with no grace is lost at the next call
		return nil, false, err
	}
	attempt.forget()
	if !written || entry == nil {
		// late: the person signed in again, or another answer landed; these tokens are dropped unused
		return nil, true, nil
	}
	opened, err := self.store.openRepo(ctx, attempt.repoId)
	if err != nil {
		return nil, false, err
	}
	if opened.Connection.Plan.AccessGeneration != attempt.Refresh.Generation+1 {
		opened.Clear()
		return nil, true, nil
	}
	return self.accessOf(opened, true), false, nil
}

// Whether code is one of codes, or one of the extra words that mean the same.
func planErrorCode(code string, codes []string, also ...string) bool {
	return slices.Contains(codes, code) || slices.Contains(also, code)
}

// The attempt's refusal: a revoked login rejected, a tier not let in turned off, anything else the attempt cleared,
// each only while the record names the attempt.
func (self *PlanRenewer) refused(ctx context.Context, attempt *ConnectionRefreshAttempt, definition *PlanDefinition, refusal *connectTokenRefusal) error {
	planId := definition.Id
	switch {
	case planErrorCode(refusal.code, definition.Errors.Revoked, connectErrorInvalidGrant):
		defer attempt.forget()
		if err := self.mark(ctx, attempt, ConnectionStateRejected, ConnectionReasonInvalidGrant); err != nil {
			return err
		}
		return planRefusal(PlanCodeSignInRequired, planId, refusal, "the company ended the login: sign in again")
	case refusal.status == http.StatusForbidden || planErrorCode(refusal.code, definition.Errors.NotAllowed):
		defer attempt.forget()
		if err := self.mark(ctx, attempt, ConnectionStateOff, ConnectionReasonNotAllowed); err != nil {
			return err
		}
		return planRefusal(PlanCodeNotAllowed, planId, refusal, "the company does not let this plan's tier in")
	}
	attempt.keepUnspent()
	if err := self.clearAttempt(ctx, attempt); err != nil {
		return err
	}
	return planRefusal(PlanCodeUnreachable, planId, refusal, "the company refused the renewal (%s)", planRefusalWord(refusal.code))
}

// code as a refusal's text may carry it: an OAuth error word, else other.
func planRefusalWord(code string) string {
	if code == "" || 64 < len(code) || strings.IndexFunc(code, func(c rune) bool { return !(c == '_' || 'a' <= c && c <= 'z') }) >= 0 {
		return "other"
	}
	return code
}

// Marks the login state with reason, the attempt cleared, while the record names the attempt; a late refusal leaves a
// new login alone.
func (self *PlanRenewer) mark(ctx context.Context, attempt *ConnectionRefreshAttempt, state ConnectionState, reason ConnectionReason) error {
	_, err := self.store.Update(ctx, attempt.repoId, func(connection *Connection) (*Connection, error) {
		if !attempt.current(connection) || connection.State == ConnectionStateRemoved {
			return nil, nil
		}
		connection.Refresh = nil
		connection.State, connection.Reason = state, reason
		connection.Plan.LimitedUntilMs = 0
		return connection, nil
	})
	return err
}

// Clears the record's refresh while it names the attempt.
func (self *PlanRenewer) clearAttempt(ctx context.Context, attempt *ConnectionRefreshAttempt) error {
	_, err := self.store.Update(ctx, attempt.repoId, func(connection *Connection) (*Connection, error) {
		refresh := connection.Refresh
		if refresh == nil || string(refresh.AttemptId) != string(attempt.Refresh.AttemptId) {
			return nil, nil
		}
		attempt.clear(connection)
		return connection, nil
	})
	if err == nil {
		attempt.forget()
	}
	return err
}

// The attempt's answer lost: the login rejected for a lost renewal, refresh kept, while the record names the attempt
// and the login serves; the refusal the caller answers.
func (self *PlanRenewer) lost(ctx context.Context, attempt *ConnectionRefreshAttempt, planId string, cause error) error {
	_, err := self.store.Update(ctx, attempt.repoId, func(connection *Connection) (*Connection, error) {
		if !attempt.current(connection) || (connection.State != ConnectionStateActive && connection.State != ConnectionStateLimited) {
			return nil, nil
		}
		connection.State, connection.Reason = ConnectionStateRejected, ConnectionReasonRefreshLost
		connection.Plan.LimitedUntilMs = 0
		return connection, nil
	})
	if err != nil {
		return err
	}
	attempt.forget()
	return planRefusal(PlanCodeSignInRequired, planId, cause, "a renewal was cut off: sign in again")
}

// Another device's attempt stands and no access token is current: waits for its write, reading the record at each
// change and at least every StrictAttemptPollInterval, until it changes (the caller reads it again) or StrictAttemptWait
// from the attempt's time has passed (rejected for a lost renewal).
func (self *PlanRenewer) await(ctx context.Context, notes SidecarStore, entry *ConnectionEntry, definition *PlanDefinition) (*PlanAccess, bool, error) {
	attempt := &ConnectionRefreshAttempt{store: self.store.connections, notes: notes, repoId: entry.RepoId, Refresh: entry.Connection.Refresh}
	lostAt := attempt.Refresh.lostAt(self.clock.Now(), self.oauth().StrictAttemptWait)
	notify := make(chan struct{}, 1)
	if self.watch != nil {
		remove := self.watch(entry.RepoId, func() {
			select {
			case notify <- struct{}{}:
			default:
			}
		})
		defer remove()
	}
	for {
		// read right after subscribing, so a write between the caller's read and the watch is not missed
		read, err := self.store.connections.Read(ctx, entry.RepoId)
		if err != nil {
			return nil, false, err
		}
		if read.Version != entry.Version {
			return nil, true, nil
		}
		remaining := lostAt.Sub(self.clock.Now())
		if remaining <= 0 {
			// the attempt's write never came: rejected, refresh kept, so its own answer may still restore it
			_, err := self.store.Update(ctx, entry.RepoId, func(connection *Connection) (*Connection, error) {
				if !attempt.current(connection) || (connection.State != ConnectionStateActive && connection.State != ConnectionStateLimited) {
					return nil, nil
				}
				connection.State, connection.Reason = ConnectionStateRejected, ConnectionReasonRefreshLost
				connection.Plan.LimitedUntilMs = 0
				return connection, nil
			})
			if err != nil {
				return nil, false, err
			}
			return nil, false, planRefusal(PlanCodeSignInRequired, definition.Id, nil, "another device's renewal was cut off: sign in again")
		}
		wait := remaining
		if poll := self.oauth().StrictAttemptPollInterval; 0 < poll && poll < wait {
			wait = poll
		}
		select {
		case <-notify:
		case <-self.clock.After(wait):
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
}

// See PlanTokenSource.
func (self *PlanRenewer) PlanUnauthorized(ctx context.Context, access *PlanAccess) error {
	if access == nil {
		return errors.New("plans: no access to judge")
	}
	written := false
	_, err := self.store.Update(ctx, access.RepoId, func(connection *Connection) (*Connection, error) {
		written = false
		if connection.Plan.AccessGeneration != access.Generation || connection.Tokens[0].Generation != access.Generation ||
			connection.State == ConnectionStateRemoved {
			// a newer token was written since: the caller asks again
			return nil, nil
		}
		if access.Fresh {
			if connection.State != ConnectionStateActive && connection.State != ConnectionStateLimited {
				return nil, nil
			}
			connection.State, connection.Reason = ConnectionStateRejected, ConnectionReasonUnauthorized
			connection.Plan.LimitedUntilMs = 0
		} else if connection.Plan.AccessExpiresMs == planAccessStaleMs {
			// another device refused at the same time said so already: each write of it again would only take a write from
			// the renewal and from the devices waiting for it
			return nil, nil
		} else {
			// stale for every device: the next call renews once
			connection.Plan.AccessExpiresMs = planAccessStaleMs
		}
		written = true
		return connection, nil
	})
	if err != nil {
		return err
	}
	if access.Fresh && written {
		return planRefusal(PlanCodeSignInRequired, access.PlanId, nil, "the company refused a fresh token: sign in again")
	}
	return nil
}

// One source per device, with one renewal at a time for a given plan. Its
// requests use the same checked route as the login and model traffic.
func (self *Sidecar) PlanTokenSource() (PlanTokenSource, error) {
	store, err := self.PlanStore()
	if err != nil {
		return nil, err
	}
	client, err := self.ConnectionClient()
	if err != nil {
		return nil, err
	}
	plans, err := sidecarComputeComponent[sidecarPlans](self, planComponentName)
	if err != nil {
		return nil, err
	}
	plans.storeLock.Lock()
	defer plans.storeLock.Unlock()
	if plans.renewer != nil {
		return plans.renewer, nil
	}
	plans.renewer, err = newPlanRenewer(&planRenewerArgs{
		Store: store, Watch: client.watch, Http: self.modelPlanHttpClient, Clock: self.clock, Choice: self.modelPlanChoice, Page: self.modelEgressPage,
		Notes: func() (SidecarStore, error) {
			return self.LocalStore().Directory(connectionNotesDirectory, connectionNotesClass)
		},
	})
	if err != nil {
		return nil, err
	}
	return plans.renewer, nil
}
