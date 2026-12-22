//go:build !ios_extension && !sidecar_http

// Kind 25's facts for the automatic decision (DESIGN-COMPUTE §27.4's calendar row, §27.7, §23.9): the classifier decides
// a tainted run's calendar write only on a calendar its provider reports as neither shared nor published, and only
// where no event carries a URL the run may not name. Both are read as the request is decided, never taken from the
// call that filed it: the link by the action's repo id, its target checked again, its sharing asked of the provider,
// and each event's title, location and description put to the run's listed URLs. A read that fails gives no facts,
// and the person decides.

package sidecar

import (
	"context"
	"errors"
)

// The facts of request's calendar write, on the link its action names; runUrls is the list its run may name URLs from,
// nil for none, which flags every URL.
func (self *CalendarComponent) SafetyFacts(ctx context.Context, request *StoredApprovalRequest, runUrls CalendarRunUrls) (*SafetyCalendarFacts, error) {
	if request == nil || request.Request == nil || request.Action == nil || SidecarActionKind(request.Action.Action.GetKind()) != SidecarActionCalendarWrite {
		return nil, errors.New("calendar: only a calendar write has calendar facts")
	}
	action := request.Action.Action
	call, audience, code, err := self.openAction(ctx, action)
	if err != nil {
		return nil, err
	}
	if code != "" {
		return nil, &CalendarError{Code: code}
	}
	defer call.close()
	facts := &SafetyCalendarFacts{Unshared: audience.Reported && len(audience.Sharees) == 0 && !audience.Published}
	runId := recordIdOf(request.Request.GetRunId())
	for _, event := range action.GetCalendarEvents() {
		if 0 < len(CalendarFlaggedUrls(runUrls, runId, event.GetTitle(), event.GetLocation(), event.GetDescription())) {
			facts.FlaggedUrlCount += 1
		}
	}
	return facts, nil
}

// The facts of request's calendar write on this Sidecar's links and its fetches' listed URLs: what SafetyAutoApprover
// asks before it decides a kind 25.
func (self *Sidecar) safetyCalendarFacts(ctx context.Context, request *StoredApprovalRequest) (*SafetyCalendarFacts, error) {
	component, err := self.CalendarComponent()
	if err != nil {
		return nil, err
	}
	var runUrls CalendarRunUrls
	if listed, err := self.FetchRunUrls(); err == nil {
		runUrls = listed
	}
	return component.SafetyFacts(ctx, request, runUrls)
}
