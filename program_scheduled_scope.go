//go:build !ios_extension && !sidecar_http

// Every destination restriction precedes the ordinary exception for a
// clean run. An agent or host cannot supply a scope in its arguments.
package sidecar

import (
	"context"
	"slices"
)

// Re-read the active standing approval and check the invocation that
// will use it. Missing evidence can only send the action for review.
func scheduledToolScope(ctx context.Context, tool string, runId, agentId Id) (*ProgramStandingApproval, bool) {
	call, ok := HarnessCallFromContext(ctx)
	marker := ctx.Value(approvalScheduleContextKey{})
	scheduled := marker != nil || ok && call.run != nil && call.run.scheduleRestricted
	if !scheduled || !ok || call.run == nil || call.run.schedule == nil || call.run.schedule != marker ||
		call.run.Id() != runId || call.run.AgentId() != agentId || call.toolName != tool || call.run.Tainted() || ctx.Err() != nil {
		return nil, scheduled
	}
	origin := call.run.schedule
	if origin.review == nil || !slices.Contains(origin.tools, tool) {
		return nil, true
	}
	current, err := origin.review(ctx, call)
	if err != nil || current == nil || current.scope == nil || !current.scope.CoversTool(tool) ||
		current.run != runId || current.agent != agentId || call.run.Tainted() || ctx.Err() != nil {
		return nil, true
	}
	return current.scope, true
}

// The tier is chosen before a tool can wait for a fresh log read.
// The claimed host list is only a ceiling. Execute verifies it again.
func (self *HarnessCall) scheduledFetchReview(url string) bool {
	if self == nil || self.run == nil || !self.run.scheduleRestricted {
		return false
	}
	origin := self.run.schedule
	host, ok := ApprovalUntrustedUrlHost(url)
	return !ok || host == "" || origin == nil || self.run.Tainted() || self.toolName != WebFetchToolName && self.toolName != HarnessToolCurl ||
		!slices.Contains(origin.tools, WebFetchToolName) || !slices.Contains(origin.fetchHosts, host)
}

// A late narrowing or cancellation must stop even an initially clean GET.
func (self *HarnessCall) scheduledFetchAllowed(ctx context.Context, url string) bool {
	if self == nil || self.run == nil || !self.run.scheduleRestricted {
		return true
	}
	scope, scheduled := scheduledToolScope(ctx, WebFetchToolName, self.run.Id(), self.run.AgentId())
	host, ok := ApprovalUntrustedUrlHost(url)
	return scheduled && scope != nil && ok && host != "" && scope.CoversFetchHost(host)
}

// On an ordinary clean run the connection's original consent covers
// both writes and sends. A schedule adds its connection and method bounds.
func (self *ServiceToolEnv) writeNeedsReview(ctx context.Context, call *ServiceCall) bool {
	if self.CountsTainted || self.Tainted() {
		return true
	}
	scope, scheduled := scheduledToolScope(ctx, ServiceToolCall, self.RunId, self.AgentId)
	return (self.scheduled || scheduled) && (scope == nil || call == nil || !scope.CoversConnection(call.Label, call.Method))
}

// Field 48 describes only this outward request, never the run's data.
func (self *ServiceToolEnv) requestReasons(ctx context.Context) []RunTaintReason {
	reasons := self.taintReasons()
	if len(reasons) != 0 || self.CountsTainted || self.Tainted() {
		return reasons
	}
	if self.scheduled || ctx.Value(approvalScheduleContextKey{}) != nil {
		return []RunTaintReason{RunTaintReason(approvalScheduledScopeReason)}
	}
	return reasons
}

// A clean write without attendees must still be to the approved calendar
// on the original account. An invitation follows kind 25 in all cases.
func (self *CalendarToolEnv) scheduledCalendarReview(ctx context.Context, tool string, call *calendarToolCall) bool {
	scope, scheduled := scheduledToolScope(ctx, tool, self.RunId, self.AgentId)
	if !scheduled {
		return self.scheduled
	}
	if scope == nil || call == nil || call.entry == nil {
		return true
	}
	target, err := CalendarLinkTarget(call.entry.Link, call.account)
	return err != nil || len(target) != len(ProgramSha256{}) || !scope.CoversCalendar(call.entry.RepoId, ProgramSha256(target))
}

// A schedule must cover every recipient, including members of the same
// network. A multi-use template is never supplied by this check.
func (self *programScheduledRun) coversMail(ctx context.Context, action MailConfigActionArgs, recipients []string) bool {
	if self == nil || action.RunId == nil || action.AgentId == nil || len(recipients) == 0 {
		return false
	}
	scope, scheduled := scheduledToolScope(ctx, "mail_send", *action.RunId, *action.AgentId)
	if !scheduled || scope == nil {
		return false
	}
	for _, recipient := range recipients {
		if !scope.CoversMailRecipient(recipient) {
			return false
		}
	}
	return true
}
