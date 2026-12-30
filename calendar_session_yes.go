//go:build !ios_extension && !sidecar_http

// The person's yes before an agent changes a calendar of a service that asks for one, Google's in the signed list
// (DESIGN-COMPUTE §23.9; owner decision 1709; Q-CONN-7, CO-40):
//
//	which    a service whose definition says confirm: session. Every other one is as CO-40 has it, whoever provides it
//	first    the first event an agent of a session adds, changes or removes on a calendar of one account goes to the person
//	         as kind 25, whatever the run read, with the change shown. Field 70 names first_in_session, so the card says that
//	         a yes to all of it holds for the rest of the session on that account, and nothing but a person's own decision
//	         answers it (record_approval_session.go)
//	after    §23.9 as ever: a run that read nothing writes at once, and what always asks still does
//	both     a first change that would ask in any case, for its attendees or because the run is tainted, asks once: one card,
//	         with every reason on it
//	session  the run at the top (RunStore.Session): its subagents and a connected harness's are of it. A fork, a session
//	         that goes on in a new run, and one on another device ask anew
//	account  the connection's issuer and subject, which the target of every link through it binds (CalendarLinkTarget). A
//	         request is of this account where its own link, as it stands now, still leads where the request says and does
//	         so through this account. A link that was removed or points elsewhere since proves nothing
//	at once  while the first card waits, another change of the session waits on it too, and files none of its own
//	never    listing asks nothing. What the person changes or adds themselves comes by no tool of an agent's, and asks nothing
//	schedule a scheduled program's run holds the yes where the standing approval its person gave names this very calendar
//	         (ProgramStandingApproval.CoversCalendar): that card names it, and the approval ends with any change of the
//	         program. Any other calendar asks in each run, which waits as it does for its other approvals (K-86)
//
// A value is one call's. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Where a yes that holds for a session is looked for: the inbox of the gate that the calls' actions go to, and the session
// a run is of.
type CalendarSessionYeses struct {
	Inbox *ApprovalInbox
	Runs  interface {
		Session(runId Id) (Id, error)
	}
}

// The yes to an agent's changes in one session and one account, as the gate looks for it.
type calendarSessionYes struct {
	yeses   *CalendarSessionYeses
	session Id
	// the member's links, by their repo ids
	repoIdLinks map[Id]*CalendarLink
	account     *CalendarConnectionAccount
}

var _ ApprovalSessionYes = (*calendarSessionYes)(nil)

// See ApprovalSessionYes.
func (self *calendarSessionYes) AsksSame(runId Id, action *protocol.CanonicalAction) bool {
	if SidecarActionKind(action.GetKind()) != SidecarActionCalendarWrite {
		return false
	}
	link := self.repoIdLinks[recordIdOf(action.GetCalendarLink())]
	target, err := CalendarLinkTarget(link, self.account)
	if err != nil || !bytes.Equal(target, action.GetCalendarTarget()) {
		return false
	}
	session, err := self.yeses.Runs.Session(runId)
	return err == nil && session == self.session
}

// Whether the service of call's link asks for the person's yes to an agent's first change in a session, and no standing
// approval of a scheduled run holds it.
func (self *CalendarToolEnv) asksSessionYes(ctx context.Context, tool string, call *calendarToolCall) bool {
	if call.definition == nil || call.definition.Confirm != ServiceConfirmSession {
		return false
	}
	if _, isScheduled := scheduledToolScope(ctx, tool, self.RunId, self.AgentId); isScheduled {
		return self.scheduledCalendarReview(ctx, tool, call)
	}
	return true
}

// What names the yes to the gate for call, whose links are entries. Nil where the run's session, or the approvals, can't be
// read: every change then asks for itself.
func (self *CalendarTools) sessionYesOf(env *CalendarToolEnv, entries []*CalendarLinkEntry, call *calendarToolCall) *calendarSessionYes {
	if self.sessionYeses == nil || call.account == nil {
		return nil
	}
	yeses, err := self.sessionYeses()
	if err != nil || yeses == nil || yeses.Inbox == nil || yeses.Runs == nil {
		return nil
	}
	session, err := yeses.Runs.Session(env.RunId)
	if err != nil {
		return nil
	}
	yes := &calendarSessionYes{yeses: yeses, session: session, repoIdLinks: map[Id]*CalendarLink{}, account: call.account}
	for _, entry := range entries {
		yes.repoIdLinks[entry.RepoId] = entry.Link
	}
	return yes
}

// Whether a change of events goes to the gate naming first_in_session: until the yes is given, and where this run and agent
// asked for these very events before, whose own answer the gate then finds. So a retry never writes what its card's no, or
// the switches the person turned off, refused.
func (self *calendarSessionYes) presents(env *CalendarToolEnv, events []*protocol.CalendarEventAction) bool {
	if self == nil {
		return true
	}
	inbox := self.yeses.Inbox
	if slices.ContainsFunc(inbox.filedRequests(SidecarActionCalendarWrite, &env.RunId, &env.AgentId), func(request *StoredApprovalRequest) bool {
		return approvalAsksSessionYes(request.Action.Action) &&
			slices.EqualFunc(request.Action.Action.GetCalendarEvents(), events, func(a *protocol.CalendarEventAction, b *protocol.CalendarEventAction) bool {
				return proto.Equal(a, b)
			})
	}) {
		return true
	}
	given, _ := inbox.sessionYes(SidecarActionCalendarWrite, self)
	return !given
}
