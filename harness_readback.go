//go:build !ios_extension && !sidecar_http

// Outcome observations (§31.7). Only the native tool holding the authorized
// client can certify a mutation. No receipt, worker text or event field can
// substitute for the object's readback.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"time"
)

// Counts only. An event returned by a provider never reaches the model
// through the outcome check, including a changed title or description.
type harnessReadback struct {
	verified  int
	different int
	unknown   int
}

// Each result belongs to its issuing tool until journaled in the turn's order.
func (self *harnessReadback) add(other harnessReadback) {
	self.verified += other.verified
	self.different += other.different
	self.unknown += other.unknown
}

// Check a single confirmed write once, while the same link, authorization,
// disclosure and limited-use marks still apply. This never calls a mutation.
func (self *harnessReadback) calendar(ctx context.Context, client CalendarClient, zone *time.Location, event *CalendarActionEvent, state string) {
	switch state {
	case CalendarStateAdded, CalendarStateUpdated, CalendarStateDeleted:
	default:
		return
	}
	action := calendarEventAction(event)
	read, _, err := calendarSettleRead(ctx, client, action, zone)
	missing := err != nil && CalendarErrorCodeOf(err) == CalendarCodeNotFound
	if err != nil && !missing {
		self.unknown++
		return
	}
	ok := false
	switch {
	case state == CalendarStateDeleted && event.Occurrence.IsZero():
		ok = missing
	case missing || read == nil:
	case state == CalendarStateDeleted:
		ok = slices.ContainsFunc(read.ExceptionDates, func(excluded time.Time) bool { return excluded.Equal(event.Occurrence) })
	case event.Occurrence.IsZero():
		ok = calendarEventHolds(read, action, zone)
	default:
		ok = calendarEventHolds(calendarOverrideAt(read, event.Occurrence), action, zone)
	}
	if ok {
		self.verified++
	} else {
		self.different++
	}
}

// A check can read exactly the resource named by the write, with the
// caller's existing connection, policy, scope and class of read.
func harnessSameResource(write, read *ServiceCall) bool {
	return write != nil && read != nil && write.Class == ServiceRuleWrite && read.Class == ServiceRuleRead && read.Ruled &&
		read.Method == http.MethodGet && !read.HasBody && write.RepoId == read.RepoId && write.Service == read.Service &&
		write.Account == read.Account && write.Host == read.Host && write.Path == read.Path && write.Query == read.Query
}

// Only direct resource mutations have a provider-independent read path.
// Never expand a URL from the response, resend a write or follow a redirect.
func (self *ServiceComponent) verifyMutation(ctx context.Context, env *ServiceToolEnv, call *ServiceCall, args *serviceCallArguments, result *HarnessToolResult) {
	if env.readback == nil || call.Class != ServiceRuleWrite || result == nil {
		return
	}
	var write ServiceCallDetails
	if json.Unmarshal(result.Details, &write) != nil || write.Status < http.StatusOK || write.Status >= http.StatusMultipleChoices {
		env.readback.unknown++
		return
	}
	switch call.Method {
	case http.MethodDelete:
	case http.MethodPut, http.MethodPatch:
		// A read cannot verify an empty patch or an opaque payload. Do not
		// fetch a resource when there is no submitted field to compare.
		var fields map[string]json.RawMessage
		if json.Unmarshal(write.Request, &fields) != nil || len(fields) == 0 {
			env.readback.unknown++
			return
		}
	default:
		env.readback.unknown++
		return
	}
	readEnv := *env
	readEnv.verifyOnly = call
	readEnv.readback = nil
	readEnv.Ask = nil
	readEnv.Authorize = nil
	readArgs := &serviceCallArguments{connection: args.connection, method: http.MethodGet, path: args.path, query: args.query}
	answer, _, err := self.call(ctx, &readEnv, readArgs)
	var read ServiceCallDetails
	if err != nil || answer == nil || json.Unmarshal(answer.Details, &read) != nil {
		env.readback.unknown++
		return
	}
	env.readback.service(&write, &read)
}

// Compare the actual returned fields, permitting server metadata and
// rejecting omitted or changed submitted values. No response is forwarded.
func (self *harnessReadback) service(write, read *ServiceCallDetails) {
	if write.Method == http.MethodDelete && (read.Status == http.StatusGone || read.Status == http.StatusNotFound) {
		self.verified++
		return
	}
	if read.Status < http.StatusOK || read.Status >= http.StatusMultipleChoices {
		self.unknown++
		return
	}
	if write.Method == http.MethodDelete {
		self.different++
		return
	}
	var wanted, got map[string]json.RawMessage
	if json.Unmarshal(write.Request, &wanted) != nil || len(wanted) == 0 || json.Unmarshal(read.Body, &got) != nil {
		self.unknown++
		return
	}
	for name, requested := range wanted {
		left, err := CanonicalJson(requested)
		right, other := CanonicalJson(got[name])
		if err != nil || other != nil || !bytes.Equal(left, right) {
			self.different++
			return
		}
	}
	self.verified++
}

// Observe only this invocation's check, separately from the delivery result.
// The mail client never acquires a second send or a wider mailbox permission.
func mailSentCopyObserver(ctx context.Context) func(string) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok {
		return nil
	}
	return func(status string) {
		switch status {
		case "verified":
			call.readback.verified++
		case "different":
			call.readback.different++
		default:
			call.readback.unknown++
		}
	}
}
