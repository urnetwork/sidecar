//go:build !ios_extension && !sidecar_http

// Outcome observations (§31.7). Only the native tool holding the authorized
// client can certify a mutation. No receipt, worker text or event field can
// substitute for the object's readback.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Counts, and what a differing write differs in. An event returned by a provider never reaches the model
// through the outcome check, including a changed title or description: a difference names the parts that
// differ, in URnetwork's words or by the fields the write itself named.
type harnessReadback struct {
	verified    int
	different   int
	unknown     int
	differences []string
}

// Each result belongs to its issuing tool until journaled in the turn's order.
func (self *harnessReadback) add(other harnessReadback) {
	self.verified += other.verified
	self.different += other.different
	self.unknown += other.unknown
	self.differences = append(self.differences, other.differences...)
}

// Counts a write whose readback differs in what.
func (self *harnessReadback) differ(what string) {
	self.different++
	self.differences = append(self.differences, what)
}

// The writes that differ as the check's evidence says it (§31.7): "1 write differs on readback: the event's start and end."
func (self *harnessReadback) differenceText() string {
	writes := "1 write differs on readback"
	if self.different != 1 {
		writes = fmt.Sprintf("%d writes differ on readback", self.different)
	}
	return writes + ": " + strings.Join(self.differences, "; ") + ". Do not repeat an outward action."
}

// The writes whose readback holds what was written.
func (self *harnessReadback) verifiedText() string {
	if self.verified == 1 {
		return "1 write verified by readback"
	}
	return fmt.Sprintf("%d writes verified by readback", self.verified)
}

// names in a sentence: "start", "start and end", "title, start and end".
func harnessReadbackNames(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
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
	difference := ""
	switch {
	case state == CalendarStateDeleted && event.Occurrence.IsZero():
		if !missing {
			difference = "the event is still there"
		}
	case missing || read == nil:
		difference = "the event is not there"
	case state == CalendarStateDeleted:
		if !slices.ContainsFunc(read.ExceptionDates, func(excluded time.Time) bool { return excluded.Equal(event.Occurrence) }) {
			difference = "the occurrence is still there"
		}
	default:
		held := read
		if !event.Occurrence.IsZero() {
			held = calendarOverrideAt(read, event.Occurrence)
		}
		if held == nil {
			difference = "the occurrence is not there"
		} else if names := calendarEventDifferences(held, action, zone); 0 < len(names) {
			difference = "the event's " + harnessReadbackNames(names)
		}
	}
	if difference == "" {
		self.verified++
	} else {
		self.differ(difference)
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
		self.differ("the item is still there")
		return
	}
	var wanted, got map[string]json.RawMessage
	if json.Unmarshal(write.Request, &wanted) != nil || len(wanted) == 0 || json.Unmarshal(read.Body, &got) != nil {
		self.unknown++
		return
	}
	fields := []string{}
	for _, name := range slices.Sorted(maps.Keys(wanted)) {
		left, err := CanonicalJson(wanted[name])
		right, other := CanonicalJson(got[name])
		if err != nil || other != nil || !bytes.Equal(left, right) {
			fields = append(fields, strconv.Quote(name))
		}
	}
	switch len(fields) {
	case 0:
		self.verified++
	case 1:
		self.differ("the field " + fields[0])
	default:
		self.differ("the fields " + harnessReadbackNames(fields))
	}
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
			call.readback.differ("the copy in Sent")
		default:
			call.readback.unknown++
		}
	}
}
