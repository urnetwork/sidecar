//go:build !ios_extension && !sidecar_http

// Ending a plan's login (DESIGN-COMPUTE §30.6's Sign out, A lost device and A member who leaves rows, as QD-1773 amends
// the last; R-PLAN-8; PLAN-M12-07): Disconnect, Replace, a lost device, and the person's own Leave. Each is the person's
// confirmed act on their own approval-capable device that is not read_only (as a sign-in's, plan_signin.go), never an
// agent's, an MCP session's or an enclave's.
//
//	how         neither company ends one device's login alone, so every end is the whole login's, at the company: a
//	            login whose sign-in named a revocation endpoint (OpenAI's) is revoked there by this device, its
//	            renewal token presented by the plan's exit (revoked); one with none (xAI's) is ended by the person on
//	            the company's page where they remove the app, which the screen opens (page). The plans line names no
//	            such page yet: the screen words it until a policy carries one (§30.4)
//	no copy     a device that holds no copy of the login refuses to end it and names the devices that can
//	            (PlanEndNoCopyError), changing nothing, as the landed Disconnect does
//	renewing    a login whose renewal is out is not ended until that has settled, StrictAttemptWait at most: the company
//	            may be giving it a new token, which this device does not hold. A renewal whose answer was lost stops no end
//	Disconnect  the login marked removed first, so every device stops using it at once; then ended at the company; then
//	            its repo deleted. A revocation that fails keeps the repo, the record removed, for the person to try
//	            again (Disconnect takes up a removed record) or to go on anyway, told that the login lapses unused
//	Replace     offered once a device that could read the login is revoked (PlansToReplace; the connection lifecycle
//	            raises plan_replace): the sign-in begins first, so whatever refuses it leaves the login standing; then the
//	            login is ended at the company, which ends it on every device, marked rejected so they stop, and handed
//	            back as a sign-in of the same account, written as its next generation once its iss and sub are the
//	            login's (ErrPlanAccountMismatch otherwise, nothing written)
//	Leave       the person's own Leave runs Disconnect for each plan, as it does for each connected service
//	            (oauth_leave.go). A removal by someone else ends nothing at the company (QD-1629, QD-1773): the removed
//	            device can no longer read the shared copy, so the login lapses there; the connection lifecycle does
//	            nothing for a device whose member others removed
//
// No token reaches a result, an error or a log line here. Safe for concurrent use: each act's writes are held to the
// versions they read.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"
)

// How a login ends at its company, as a plan or a result shows it: identifiers.
type PlanEndHow string

const (
	// Revoked at the company by this device.
	PlanEndRevoked PlanEndHow = "revoked"
	// The company ends no login from an app: the person removes the app on its page.
	PlanEndPage PlanEndHow = "page"
)

var (
	// The login was not ended at its company: nothing was deleted, and no device uses it.
	ErrPlanNotRevoked = errors.New("plans: the login was not ended at its company")
	// Wrapped by every PlanEndNoCopyError.
	ErrPlanEndNoCopy = errors.New("plans: this device holds no copy of the login to end it from")
)

// This device holds no copy of the login: one of Devices, which hold one, can end it. Its text names no device.
type PlanEndNoCopyError struct {
	PlanId  string
	Devices []Id
}

// Names no device.
func (self *PlanEndNoCopyError) Error() string {
	return ErrPlanEndNoCopy.Error() + ": end it from another of your devices"
}

// ErrPlanEndNoCopy.
func (self *PlanEndNoCopyError) Unwrap() error {
	return ErrPlanEndNoCopy
}

// What ending a login does, for the person's confirmation: never a token.
type PlanEndPlan struct {
	PlanId  string     `json:"plan_id"`
	RepoId  Id         `json:"repo_id"`
	Account string     `json:"account"`
	How     PlanEndHow `json:"how"`
}

// What ending a login came to.
type PlanEnded struct {
	PlanId  string     `json:"plan_id"`
	RepoId  Id         `json:"repo_id"`
	Account string     `json:"account"`
	How     PlanEndHow `json:"how"`
	// Whether the company ended it: a revocation that answered, never a page, which is the person's to visit.
	Revoked bool `json:"revoked"`
	// Whether the login's repo was deleted.
	Deleted bool `json:"deleted"`
	// This device holds no copy of the login yet, so nothing was done to it: another of the person's devices ends it.
	NoCopy bool `json:"no_copy,omitempty"`
}

// How entry's login ends at its company.
func planEndHow(connection *Connection) PlanEndHow {
	if connection.Issuer != nil && connection.Issuer.Endpoints != nil && connection.Issuer.Endpoints.Revocation != "" {
		return PlanEndRevoked
	}
	return PlanEndPage
}

// The devices whose copies of connection's renewal token stand, but me.
func planCopyHolders(connection *Connection, me Id) []Id {
	holders := []Id{}
	if len(connection.Tokens) == 0 || connection.Tokens[0].RefreshToken == nil {
		return holders
	}
	for _, entry := range connection.Tokens[0].RefreshToken.Entries {
		if entry != nil && entry.SidecarId != me && !slices.Contains(holders, entry.SidecarId) {
			holders = append(holders, entry.SidecarId)
		}
	}
	return holders
}

// What ends a login at its company and deletes it, for Disconnect, Replace and a sign-in's confirmed replacement.
type planEnder struct {
	store *PlanStore
	http  PlanHttpSource
	clock Clock
}

// Whether a renewal of connection's login may still bring a token this device does not hold (see the file header's
// renewing row).
func (self *planEnder) renewing(connection *Connection) bool {
	if connection.Refresh == nil || connection.State != ConnectionStateActive && connection.State != ConnectionStateLimited {
		return false
	}
	lostAt := time.UnixMilli(connection.Refresh.AtMs).Add(self.store.connections.settings.StrictAttemptWait)
	return self.clock.Now().Before(lostAt)
}

// This device's copy of entry's renewal token, which the caller clears: PlanEndNoCopyError where none is sealed to it.
func (self *planEnder) open(entry *ConnectionEntry, me *deviceSealSelf) (*ConnectionOpened, error) {
	connection := entry.Connection
	opened, err := self.store.connections.openOwn(entry.RepoId, connection, me.SidecarId, connection.Tokens[0])
	if errors.Is(err, ErrDeviceSealNoEntry) {
		return nil, &PlanEndNoCopyError{PlanId: connection.Plan.Id, Devices: planCopyHolders(connection, me.SidecarId)}
	}
	return opened, err
}

// Ends entry's login at its company by opened, this device's copy (see the file header's how row): nil where it was
// revoked, or where its company ends none from an app.
func (self *planEnder) revoke(ctx context.Context, entry *ConnectionEntry, opened *ConnectionOpened) error {
	connection := entry.Connection
	if planEndHow(connection) != PlanEndRevoked {
		return nil
	}
	planId := connection.Plan.Id
	definition, _, err := self.store.Definition(planId)
	if err != nil {
		// a plan the policy lists off names no host a token may go to
		return planRefusal(PlanCodeOff, planId, err, "the newest policy does not list the plan on, so its company is not asked")
	}
	endpoint := connection.Issuer.Endpoints.Revocation
	if !definition.AllowsUrl(endpoint) {
		return planRefusal(PlanCodeUnreachable, planId, nil, "the login's revocation endpoint is off the plan's signed hosts")
	}
	client, err := self.http(ctx, planId, connection.Plan.Egress)
	if err != nil {
		return planRefusal(PlanCodeUnreachable, planId, err, "the plan's exit is not available")
	}
	// A revocation uses the copy opened above. The login is already marked
	// removed, so a fresh search would miss its pinned exit.
	if held, ok := client.Transport.(interface{ UsePlanExit(*ServiceExit) }); ok {
		held.UsePlanExit(connection.Exit)
	}
	var doer connectHttpDoer = planHttpDoer(client)
	if definition.SignIn.Referrer != "" {
		doer = &planReferrerDoer{doer: doer, referrer: definition.SignIn.Referrer}
	}
	form := url.Values{}
	form.Set("token", string(opened.RefreshToken()))
	form.Set("token_type_hint", connectTokenTypeHintRefresh)
	form.Set("client_id", connection.Tokens[0].ClientId)
	if err := connectRevokePost(ctx, doer, endpoint, form, self.store.connections.settings, self.clock); err != nil {
		var refusal *connectTokenRefusal
		if errors.As(err, &refusal) {
			return planRefusal(PlanCodeUnreachable, planId, err, "the company refused to end the login (%s)", planRefusalWord(refusal.code))
		}
		return planRefusal(PlanCodeUnreachable, planId, err, "the company's answer to ending the login did not arrive")
	}
	return nil
}

// Disconnects entry's login (see the file header's Disconnect row), by me, which holds a copy: marked removed, ended at
// the company, deleted. ErrPlanNotRevoked, beside what came of it, where the company was not asked or refused and the
// person did not go on anyway.
func (self *planEnder) end(ctx context.Context, entry *ConnectionEntry, me *deviceSealSelf, anyway bool) (*PlanEnded, error) {
	connection := entry.Connection
	opened, err := self.open(entry, me)
	if err != nil {
		return nil, err
	}
	defer opened.Clear()
	result := &PlanEnded{PlanId: connection.Plan.Id, RepoId: entry.RepoId, How: planEndHow(connection)}
	if connection.Account != nil {
		result.Account = connection.Account.Name
	}
	// every device stops using it before anything ends at the company
	if _, err := self.store.Update(ctx, entry.RepoId, func(connection *Connection) (*Connection, error) {
		if connection.Tokens[0].Generation != entry.Connection.Tokens[0].Generation || self.renewing(connection) {
			return nil, ErrConnectionDisconnectChanged
		}
		if connection.State == ConnectionStateRemoved {
			return nil, nil
		}
		connection.State, connection.Reason, connection.Refresh = ConnectionStateRemoved, "", nil
		connection.Plan.LimitedUntilMs = 0
		return connection, nil
	}); err != nil {
		return nil, err
	}
	revokeErr := self.revoke(ctx, entry, opened)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	result.Revoked = revokeErr == nil && result.How == PlanEndRevoked
	if revokeErr != nil {
		self.report(result.PlanId, revokeErr)
	}
	if revokeErr != nil && !anyway {
		return result, fmt.Errorf("%w: nothing was deleted, and no device uses the login: %w", ErrPlanNotRevoked, revokeErr)
	}
	if err := self.store.connections.repos.deleteRepo(ctx, entry.RepoId); err != nil {
		// another of the person's devices may have deleted it first
		if repo, repoErr := self.store.connections.sealer.host.repo(entry.RepoId); repoErr != nil || repo == nil || !repo.Deleted {
			return result, err
		}
	}
	result.Deleted = true
	self.report(result.PlanId, nil)
	return result, nil
}

// Reports a failed revocation or the deletion of a login on all devices.
func (self *planEnder) report(planId string, revokeErr error) {
	plan := planSupportLogPlan(planId)
	if revokeErr != nil {
		self.store.supportLog.Event(SupportLogCodePlansRevokeFailed, SupportLogFieldPlan(plan))
		return
	}
	self.store.supportLog.Event(SupportLogCodePlansDisconnected, SupportLogFieldPlan(plan))
}

// What builds a PlanEnd, each read at use.
type planEndArgs struct {
	Store  *PlanStore
	Signin *PlanSignin
	// Whether this device is approval-capable in its newest verified state.
	ApprovalCapable func() (bool, error)
	Http            PlanHttpSource
	Clock           Clock
}

// The person's acts that end a plan's login on one device: see the file header.
type PlanEnd struct {
	ender           *planEnder
	signin          *PlanSignin
	approvalCapable func() (bool, error)
}

// The acts over args.
func newPlanEnd(args *planEndArgs) (*PlanEnd, error) {
	if args == nil || args.Store == nil || args.Signin == nil || args.ApprovalCapable == nil || args.Http == nil {
		return nil, errors.New("plans: ending a login needs its store, sign-in, approval capability and exit")
	}
	return &PlanEnd{ender: &planEnder{store: args.Store, http: args.Http, clock: clockOrReal(args.Clock)}, signin: args.Signin,
		approvalCapable: args.ApprovalCapable}, nil
}

// Holds an act to the person's own confirmed act on their approval-capable device that is not read_only: this device.
func (self *PlanEnd) who(origin SidecarActOrigin) (*deviceSealSelf, Id, error) {
	if origin != SidecarActConfirmed {
		return nil, Id{}, ErrPlanSigninRefused
	}
	capable, err := self.approvalCapable()
	if err != nil {
		return nil, Id{}, fmt.Errorf("%w: %w", ErrPlanSigninRefused, err)
	}
	if !capable {
		return nil, Id{}, ErrPlanSigninRefused
	}
	me, memberId, err := self.ender.store.member(true)
	if err != nil {
		return nil, Id{}, fmt.Errorf("%w: %w", ErrPlanSigninRefused, err)
	}
	return me, memberId, nil
}

// The person's login of planId to end: the standing one, else one a Disconnect left removed. ErrPlanNotConnected for
// none.
func (self *PlanEnd) login(ctx context.Context, memberId Id, planId string, removedToo bool) (*ConnectionEntry, error) {
	entries, err := self.ender.store.list(ctx, memberId)
	if err != nil {
		return nil, err
	}
	if entry := planLoginOf(entries, planId); entry != nil {
		return entry, nil
	}
	if removedToo {
		for _, entry := range entries {
			if entry.Connection.Plan.Id == planId {
				return entry, nil
			}
		}
	}
	return nil, ErrPlanNotConnected
}

// What disconnecting planId's login would do now, for the person's confirmation.
func (self *PlanEnd) Plan(ctx context.Context, planId string) (*PlanEndPlan, error) {
	_, memberId, err := self.ender.store.member(false)
	if err != nil {
		return nil, err
	}
	entry, err := self.login(ctx, memberId, planId, true)
	if err != nil {
		return nil, err
	}
	return planEndPlanOf(entry), nil
}

// The plan of entry's end.
func planEndPlanOf(entry *ConnectionEntry) *PlanEndPlan {
	plan := &PlanEndPlan{PlanId: entry.Connection.Plan.Id, RepoId: entry.RepoId, How: planEndHow(entry.Connection)}
	if entry.Connection.Account != nil {
		plan.Account = entry.Connection.Account.Name
	}
	return plan
}

// What Disconnect is asked.
type PlanEndArgs struct {
	// The person's confirmation of the act: SidecarActConfirmed alone.
	Origin SidecarActOrigin
	PlanId string
	// The person goes on though the company could not end the login, which then lapses unused there.
	Anyway bool
}

// Disconnects the person's login of args.PlanId: see the file header's Disconnect row.
func (self *PlanEnd) Disconnect(ctx context.Context, args *PlanEndArgs) (*PlanEnded, error) {
	if args == nil {
		return nil, ErrPlanSigninRefused
	}
	me, memberId, err := self.who(args.Origin)
	if err != nil {
		return nil, err
	}
	entry, err := self.login(ctx, memberId, args.PlanId, true)
	if err != nil {
		return nil, err
	}
	return self.ender.end(ctx, entry, me, args.Anyway)
}

// Disconnects each of the person's plan logins, for their own Leave (oauth_leave.go): what came of each, and
// ErrPlanNotRevoked joined for each the company did not end where the person did not go on anyway. With shown, the repos
// the person's confirmation listed, a login it did not list stands, ErrConnectionDisconnectChanged joined for it: one
// made while the act was ending others.
func (self *PlanEnd) Leave(ctx context.Context, origin SidecarActOrigin, shown []Id, anyway bool) ([]*PlanEnded, error) {
	me, memberId, err := self.who(origin)
	if err != nil {
		return nil, err
	}
	entries, err := self.ender.store.list(ctx, memberId)
	if err != nil {
		return nil, err
	}
	ended := []*PlanEnded{}
	failed := []error{}
	for _, entry := range entries {
		if shown != nil && !slices.Contains(shown, entry.RepoId) {
			failed = append(failed, ErrConnectionDisconnectChanged)
			continue
		}
		result, err := self.ender.end(ctx, entry, me, anyway)
		if result != nil {
			ended = append(ended, result)
		}
		if err != nil {
			if !errors.Is(err, ErrPlanNotRevoked) && !errors.Is(err, ErrPlanEndNoCopy) {
				return ended, err
			}
			if errors.Is(err, ErrPlanEndNoCopy) {
				planned := planEndPlanOf(entry)
				ended = append(ended, &PlanEnded{PlanId: planned.PlanId, RepoId: planned.RepoId, Account: planned.Account, How: planned.How, NoCopy: true})
			}
			failed = append(failed, err)
		}
	}
	return ended, errors.Join(failed...)
}

// What each of the person's plan logins would do as they leave, for the confirmation.
func (self *PlanEnd) LeavePlan(ctx context.Context) ([]*PlanEndPlan, error) {
	_, memberId, err := self.ender.store.member(false)
	if err != nil {
		return nil, err
	}
	entries, err := self.ender.store.list(ctx, memberId)
	if err != nil {
		return nil, err
	}
	plans := []*PlanEndPlan{}
	for _, entry := range entries {
		plans = append(plans, planEndPlanOf(entry))
	}
	return plans, nil
}

// What Replace is asked.
type PlanReplaceArgs struct {
	// The person's confirmation of the act: SidecarActConfirmed alone.
	Origin SidecarActOrigin
	PlanId string
	// As a sign-in's (PlanSigninArgs).
	Locale         string
	NoticeAccepted bool
	AppScheme      string
}

// A Replace under way: how the login was ended, and the sign-in of the same account that writes its next generation,
// one of the two, which the caller completes and closes.
type PlanReplacing struct {
	Ended      *PlanEnded
	Browser    *PlanSigninBrowser
	DeviceCode *PlanSigninDeviceCode
}

// Replaces the person's login of args.PlanId: see the file header's Replace row.
func (self *PlanEnd) Replace(ctx context.Context, args *PlanReplaceArgs) (*PlanReplacing, error) {
	if !self.signin.settings.SignInOn {
		return nil, ErrPlanSigninDark
	}
	if args == nil {
		return nil, ErrPlanSigninRefused
	}
	me, memberId, err := self.who(args.Origin)
	if err != nil {
		return nil, err
	}
	entry, err := self.login(ctx, memberId, args.PlanId, false)
	if err != nil {
		return nil, err
	}
	connection := entry.Connection
	if self.ender.renewing(connection) {
		// before anything ends at the company
		return nil, ErrConnectionDisconnectChanged
	}
	opened, err := self.ender.open(entry, me)
	if err != nil {
		return nil, err
	}
	defer opened.Clear()
	target := &planReplaceTarget{repoId: entry.RepoId, subject: connection.Subject}
	if connection.Issuer != nil {
		target.iss = connection.Issuer.Iss
	}
	signinArgs := &PlanSigninArgs{Origin: args.Origin, PlanId: args.PlanId, Locale: args.Locale, NoticeAccepted: args.NoticeAccepted,
		Egress: connection.Plan.Egress, AppScheme: args.AppScheme}
	replacing := &PlanReplacing{Ended: &PlanEnded{PlanId: args.PlanId, RepoId: entry.RepoId, How: planEndHow(connection)}}
	if connection.Account != nil {
		replacing.Ended.Account = connection.Account.Name
	}
	// the sign-in first: whatever refuses it leaves the login standing
	closeFlow := func() {}
	definition, _, err := self.ender.store.Definition(args.PlanId)
	if err != nil {
		return nil, err
	}
	switch definition.SignIn.Kind {
	case PlanSignInBrowser:
		replacing.Browser, err = self.signin.beginBrowser(ctx, signinArgs, target)
		if err == nil {
			closeFlow = replacing.Browser.Close
		}
	case PlanSignInDeviceCode:
		replacing.DeviceCode, err = self.signin.beginDeviceCode(ctx, signinArgs, target)
		if err == nil {
			closeFlow = replacing.DeviceCode.Close
		}
	default:
		err = fmt.Errorf("%w: the plan signs in a way this build does not know", ErrPlanSigninPlatform)
	}
	if err != nil {
		return nil, err
	}
	if err := self.ender.revoke(ctx, entry, opened); err != nil {
		closeFlow()
		return nil, fmt.Errorf("%w: the login stands as it was: %w", ErrPlanNotRevoked, err)
	}
	replacing.Ended.Revoked = replacing.Ended.How == PlanEndRevoked
	// every device stops using the ended login, and asks to sign in again until this sign-in writes the next generation
	if _, err := self.ender.store.Update(ctx, entry.RepoId, func(connection *Connection) (*Connection, error) {
		if connection.Tokens[0].Generation != entry.Connection.Tokens[0].Generation {
			return nil, ErrConnectionDisconnectChanged
		}
		if connection.State == ConnectionStateRemoved {
			return nil, nil
		}
		// a renewal begun since presents a token the company has just ended
		connection.State, connection.Reason, connection.Refresh = ConnectionStateRejected, ConnectionReasonInvalidGrant, nil
		connection.Plan.LimitedUntilMs = 0
		return connection, nil
	}); err != nil {
		closeFlow()
		return nil, err
	}
	return replacing, nil
}

// The person's plan logins a revoked device could read, for Replace (§30.6's A lost device): the connection
// lifecycle's listing (ConnectionsToReplace) over the plan logins, each a held copy where the record's sealed entries
// name the device, else one that stood while it was admitted.
func PlansToReplace(entries []*ConnectionEntry, args *ConnectionReplaceListArgs) []*ConnectionToReplace {
	plans := slices.DeleteFunc(slices.Clone(entries), func(entry *ConnectionEntry) bool { return entry.Connection.Kind != ConnectionKindPlan })
	return ConnectionsToReplace(plans, args)
}

// The sign-in flows share the same per-device host id and approval checks as Replace and Leave.
func (self *Sidecar) PlanSignin() (*PlanSignin, error) {
	end, err := self.PlanEnd()
	if err != nil {
		return nil, err
	}
	return end.signin, nil
}

// The device's login lifecycle. Resolve the plan store before taking its component lock.
func (self *Sidecar) PlanEnd() (*PlanEnd, error) {
	store, err := self.PlanStore()
	if err != nil {
		return nil, err
	}
	component, err := sidecarComputeComponent[sidecarPlans](self, planComponentName)
	if err != nil {
		return nil, err
	}
	component.storeLock.Lock()
	defer component.storeLock.Unlock()
	if component.end != nil {
		return component.end, nil
	}
	signin, err := newPlanSignin(&planSigninArgs{
		Store: store, ApprovalCapable: self.connectApprovalCapable, Clock: self.clock,
		Http: self.planHttpClient,
		Notes: func() (SidecarStore, error) {
			return self.LocalStore().Directory(connectionNotesDirectory, connectionNotesClass)
		},
		Disclosures: func() (PlanConnectDisclosure, error) { return self.PlanDisclosureCheck() },
	})
	if err != nil {
		return nil, err
	}
	signin.signedIn = self.planSignedIn
	component.end, err = newPlanEnd(&planEndArgs{Store: store, Signin: signin, ApprovalCapable: self.connectApprovalCapable, Http: self.planHttpClient, Clock: self.clock})
	return component.end, err
}

// A device never sends a token without a configured plan exit. The default build keeps
// sign-in dark pending verification of the companies' sign-in policies (QD-1772).
func (self *Sidecar) planHttpClient(ctx context.Context, planId string, egress ModelEgress) (*http.Client, error) {
	source, err := self.PlanTokenSource()
	if err != nil {
		return nil, err
	}
	renewer, ok := source.(*PlanRenewer)
	if !ok || renewer.http == nil {
		return nil, ErrPlanSigninDark
	}
	return renewer.http(ctx, planId, egress)
}
