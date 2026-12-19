//go:build !ios_extension && !sidecar_http

// Check each outward operation against the effective approved scope.
package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Synthetic terms only. A matching tool cannot cover any additional
// recipient, operation, host, calendar, connection or untrusted action.
func TestChannel5EffectiveScope(t *testing.T) {
	link := NewId()
	target := ProgramSha256{1}
	terms := &ProgramStandingApproval{
		Tools: []string{"mail_send", CalendarToolAdd, CalendarToolDelete, WebFetchToolName, ServiceToolCall},
		Scope: ProgramStandingScope{
			MailRecipients: []string{"a@example.test"}, MailDomains: []string{"team.example.test"},
			Calendars:   []*ProgramStandingCalendar{{Link: link, Target: target}},
			Connections: []*ProgramStandingConnection{{Label: "Reports", Methods: []string{"POST"}}},
			FetchHosts:  []string{"news.example.test"},
		},
	}
	mail := &protocol.CanonicalAction{Kind: uint32(SidecarActionMail), Recipients: []string{"a@example.test", "b@team.example.test"}}
	write := &protocol.CanonicalAction{Kind: uint32(SidecarActionServiceWrite), ServiceCall: &protocol.ServiceCallFields{
		Label: "Reports", Method: "POST", Class: approvalComputeServiceClassWrite,
	}}
	fetch := &protocol.CanonicalAction{Kind: uint32(SidecarActionFetchUnlistedUrl), Host: "news.example.test"}
	calendar := &protocol.CanonicalAction{Kind: uint32(SidecarActionCalendarWrite), CalendarLink: link.Bytes(), CalendarTarget: target[:],
		CalendarEvents: []*protocol.CalendarEventAction{{Operation: approvalComputeEventOperationAdd, Attendees: []string{"a@example.test"}}},
	}
	check := func(tool string, action *protocol.CanonicalAction, want bool) {
		t.Helper()
		if programStandingActionCovered(terms, tool, action, false) != want {
			t.Errorf("wrong scope for %s, expected coverage %t", tool, want)
		}
		if programStandingActionCovered(terms, tool, action, true) {
			t.Errorf("trusted a tainted %s", tool)
		}
	}
	check("mail_send", mail, true)
	mail.Recipients = append(mail.Recipients, "other@example.test")
	check("mail_send", mail, false)
	mail.Recipients = nil
	check("mail_send", mail, false)
	check(ServiceToolCall, write, true)
	write.ServiceCall.Method = "DELETE"
	check(ServiceToolCall, write, false)
	write.ServiceCall.Method = "POST"
	write.ServiceCall.Class = approvalComputeServiceClassSend
	check(ServiceToolCall, write, false)
	check(WebFetchToolName, fetch, true)
	check("mail_send", fetch, false)
	fetch.Host = "news.example.test.other.test"
	check(WebFetchToolName, fetch, false)
	fetch.Host = "news.example.test"
	fetch.TaintReasons = []string{"untrusted"}
	check(WebFetchToolName, fetch, false)
	fetch.TaintReasons = nil
	fetch.Scope = true
	check(WebFetchToolName, fetch, false)
	check(CalendarToolAdd, calendar, false)
	calendar.Auto = &protocol.AutoFields{Basis: approvalComputeAutoBasisAlways, Rules: []uint32{uint32(SafetyRuleReachesPeople)}}
	check(CalendarToolAdd, calendar, true)
	calendar.CalendarEvents[0].Attendees = nil
	check(CalendarToolAdd, calendar, false)
	calendar.CalendarEvents[0].Attendees = []string{"a@example.test"}
	check(CalendarToolDelete, calendar, false)
	calendar.CalendarEvents = append(calendar.CalendarEvents, &protocol.CalendarEventAction{Operation: approvalComputeEventOperationRemove})
	check(CalendarToolAdd, calendar, false)
	calendar.CalendarEvents = calendar.CalendarEvents[:1]
	calendar.CalendarTarget = []byte{1}
	check(CalendarToolAdd, calendar, false)
	calendar.CalendarTarget = target[:]
	calendar.CalendarLink = NewId().Bytes()
	check(CalendarToolAdd, calendar, false)
	// No ordinary tool choice extends to lifecycle, payments or support.
	for kind := uint32(19); kind <= 22; kind++ {
		check("mail_send", &protocol.CanonicalAction{Kind: kind}, false)
	}
	check(ServiceToolCall, &protocol.CanonicalAction{Kind: 27}, false)
}
