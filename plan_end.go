//go:build !ios_extension && !sidecar_http

// Ending a plan's login (DESIGN-COMPUTE §30.6's Sign out and A member who leaves rows; R-PLAN-8; PLAN-M12-07): Disconnect
// and the person's own Leave. Each is the person's confirmed act on the device that signed in, approval-capable and not
// read_only (as a sign-in's, plan_signin.go), never an agent's, an MCP session's or an enclave's. No other device holds
// the login, so none can end it: a person who lost a device ends its login on the company's own page.
//
//	how         a login whose sign-in named a revocation endpoint is revoked there by this device, its renewal token
//	            presented by the plan's exit (revoked); one with none is ended by the person on the company's page where
//	            they remove the app, which the screen opens (page)
//	Disconnect  the login marked removed first, so nothing uses it at once; then ended at the company; then deleted from
//	            this device. A revocation that fails keeps it, marked removed, for the person to try again (Disconnect
//	            takes up a removed one) or to go on anyway, told that the login lapses unused. One whose tokens this
//	            device can't open any more is deleted, told as not ended at the company
//	kept        the client the company issued for the account, this device's host id and how long the account is at its
//	            limit (plan_known.go): the next sign-in is the same app's, and no limit ends by signing out
//	Leave       the person's own Leave runs Disconnect for each plan here, as it does for each connected service
//	            (oauth_leave.go)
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
	// The login was not ended at its company: nothing uses it any more. A sign-in answers it where the login that another
	// account's took the place of was not, and keeps the new one (PresentPlanSignin).
	ErrPlanNotRevoked = errors.New("plans: the company could not be told that the login ended: remove the app in your account there")
)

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
}

// How entry's login ends at its company.
func planEndHow(connection *Connection) PlanEndHow {
	if connection.Issuer != nil && connection.Issuer.Endpoints != nil && connection.Issuer.Endpoints.Revocation != "" {
		return PlanEndRevoked
	}
	return PlanEndPage
}

// What ends a login at its company and deletes it, for Disconnect and a sign-in's confirmed replacement.
type planEnder struct {
	store *PlanStore
	http  PlanHttpSource
	clock Clock
}

// Ends entry's login at its company by opened (see the file header's how row): nil where it was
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

// Disconnects entry's login (see the file header's Disconnect row), by me: marked removed, ended at the company,
// deleted. ErrPlanNotRevoked, beside what came of it, where the company was not asked or refused; the login is kept then
// unless the person goes on anyway or its tokens do not open.
func (self *planEnder) end(ctx context.Context, entry *ConnectionEntry, me *deviceSealSelf, anyway bool) (*PlanEnded, error) {
	connection := entry.Connection
	opened, err := self.store.connections.openOwn(entry.RepoId, connection, me.SidecarId, connection.Tokens[0])
	unreadable := errors.Is(err, ErrDeviceSealNoEntry)
	if err != nil && !unreadable {
		return nil, err
	}
	if opened != nil {
		defer opened.Clear()
	}
	result := &PlanEnded{PlanId: connection.Plan.Id, RepoId: entry.RepoId, How: planEndHow(connection)}
	if connection.Account != nil {
		result.Account = connection.Account.Name
	}
	// nothing uses it from here on, before anything ends at the company
	if _, err := self.store.Update(ctx, entry.RepoId, func(connection *Connection) (*Connection, error) {
		if connection.Tokens[0].Generation != entry.Connection.Tokens[0].Generation || self.renewing(connection) {
			return nil, ErrConnectionDisconnectChanged
		}
		if connection.State == ConnectionStateRemoved {
			return nil, nil
		}
		connection.State, connection.Reason, connection.Refresh = ConnectionStateRemoved, "", nil
		connection.Plan.LimitedUntilMs, connection.Plan.LimitUnknown = 0, false
		return connection, nil
	}); err != nil {
		return nil, err
	}
	var revokeErr error
	if unreadable {
		revokeErr = err
	} else {
		revokeErr = self.revoke(ctx, entry, opened)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	result.Revoked = revokeErr == nil && result.How == PlanEndRevoked
	if revokeErr != nil {
		self.report(result.PlanId, revokeErr)
	}
	if revokeErr != nil && !anyway && !unreadable {
		return result, fmt.Errorf("%w: it is kept unused to try again: %w", ErrPlanNotRevoked, revokeErr)
	}
	if err := self.store.connections.repos.deleteRepo(ctx, entry.RepoId); err != nil {
		return result, err
	}
	result.Deleted = true
	self.report(result.PlanId, nil)
	if unreadable && !anyway {
		return result, fmt.Errorf("%w: this device can't open the login any more", ErrPlanNotRevoked)
	}
	return result, nil
}

// Whether a renewal may still bring connection tokens that this act would not end. One that was lost, or stopped with the
// app, brings none, and does not keep a person from ending the login.
func (self *planEnder) renewing(connection *Connection) bool {
	return connection.Refresh != nil && (connection.State == ConnectionStateActive || connection.State == ConnectionStateLimited) &&
		connection.Refresh.underWay(self.clock.Now(), self.store.connections.settings.StrictAttemptWait)
}

// Reports a failed revocation or the deletion of a login.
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
			if !errors.Is(err, ErrPlanNotRevoked) {
				return ended, err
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

// The sign-in flows share the same approval checks as Disconnect and Leave.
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
		Http:        self.planHttpClient,
		Disclosures: func() (PlanConnectDisclosure, error) { return self.PlanDisclosureCheck() },
	})
	if err != nil {
		return nil, err
	}
	signin.signedIn = self.planSignedIn
	component.end, err = newPlanEnd(&planEndArgs{Store: store, Signin: signin, ApprovalCapable: self.connectApprovalCapable, Http: self.planHttpClient, Clock: self.clock})
	return component.end, err
}

// A device never sends a token without a configured plan exit.
func (self *Sidecar) planHttpClient(ctx context.Context, planId string, egress ModelEgress) (*http.Client, error) {
	source, err := self.PlanTokenSource()
	if err != nil {
		return nil, err
	}
	renewer, ok := source.(*PlanRenewer)
	if !ok || renewer.http == nil {
		return nil, ErrServiceEgressUnavailable
	}
	return renewer.http(ctx, planId, egress)
}
