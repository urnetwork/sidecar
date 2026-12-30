//go:build !ios_extension && !sidecar_http

// Kind 25's action (DESIGN-COMPUTE §23.9's One approval a call; D-MAILCAL-9, D-MCP-17; MAILCAL-M13-05): the daemon's
// CanonicalAction for one calendar write call, at version 5, built from the call, the link and what the provider
// answered, never the agent's words as the action:
//
//	50 calendar_label     the link's label
//	51 calendar_host      the provider's host, lowercase punycode
//	52 calendar_audience  the sharing or publishing the provider reports now, else empty
//	53 calendar_events    each event whole, a CalendarEventAction in the call's order: operation, uid, occurrence, the
//	                      revision a change or removal expects, title, start and end with zone, all-day, recurrence,
//	                      location, reminders, attendees, what the provider will mail and to whom, the whole
//	                      description, a change's fields before it, and the source the agent cites
//	54 calendar_link      the link's repo id
//	55 calendar_target    its target (CalendarLinkTarget), which binds the link's account and calendar
//	56 calendar_name      the calendar's display name as the provider reports it
//	70 auto               basis taint, or always where an event has attendees before or after the write, with the
//	                      action-alone rules SafetyAutoFields finds: reaches_people, hidden_text and secret
//
// A write to one occurrence carries that instance, as the write leaves it and as it stood, under the occurrence's start,
// with its series' uid and revision. Times are RFC 3339 with their offset, an all-day event's dates as dates; reminders
// are minutes before the start in decimal; attendees are addresses, their domains lowercase punycode as the card shows
// them, one that reads as no address as it stands; the mails name every override's attendees too, where a write takes
// the whole series. CalendarFlaggedUrls names
// the URLs a tainted run's text carries that §22.5's listed-URL rule does not admit, which the card shows whole and
// SAFE's flagged_url rule reads. Package-level functions are safe for concurrent use.

package sidecar

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"github.com/urnetwork/sidecar/protocol"
)

// The forms the action writes times in: identifiers of the format.
const (
	calendarActionDateLayout = "2006-01-02"
	calendarActionTimeLayout = time.RFC3339
)

// What a provider will mail for an event (§23.9's Why attendees always wait), as field 53's mails name them.
const (
	calendarActionMailInvitation   = "invitation to "
	calendarActionMailUpdate       = "update to "
	calendarActionMailCancellation = "cancellation to "
	calendarActionMailDecline      = "decline to "
)

// A URL in event text: http or https up to the first space or bracket.
var calendarActionUrlPattern = &lazyRegexp{expression: `(?i)\bhttps?://[^\s<>"'()\[\]{}]+`}

// One event of a write call as its action carries it.
type CalendarActionEvent struct {
	// approvalComputeEventOperationAdd, Change or Remove.
	Operation uint32
	// The event as the write leaves it: an addition's or a change's whole event, a removal's as read.
	Event *CalendarEvent
	// A change's event as read before it; nil otherwise.
	Before *CalendarEvent
	// The instance's start an occurrence write names; zero for the whole event. Event and Before are then that instance,
	// so the card shows the instance written, not its series.
	Occurrence time.Time
	// Whether the series the occurrence is of is all-day, so its start is a date.
	SeriesAllDay bool
	// Whether the calendar object the write changes holds attendees, in its series or any override of it, before the
	// write or after it: a write to it reaches people whichever instance it names (§23.9's Why attendees always wait).
	Attended bool
	// The revision a change or removal expects; empty for an addition.
	Expected string
	// The person's own addresses, by which the organizer is the person's or another's.
	OwnAddresses []string
	// The message the agent cites, its id as mail_list names it; empty for none.
	Source string
}

// What the action is built from.
type CalendarWriteActionArgs struct {
	Link     *CalendarLink
	RepoId   Id
	Calendar string
	Audience *CalendarAudience
	Events   []*CalendarActionEvent
	// google, microsoft: the connection's issuer and subject, which the target binds (CalendarLinkTarget), and the
	// API host its calls reach, field 51's host for a link that keeps no URL; nil and empty for caldav.
	Connection *CalendarConnectionAccount
	Host       string
	// The session's first change to this account, whose service asks for the person's yes to it (calendar_session_yes.go).
	FirstInSession bool
	// The daemon's credentials, for field 70's secret rule; nil holds the rule.
	Secrets SafetySecretMatcher
	// Nil reads the defaults.
	Safety *SafetySettings
}

// An address as the action keeps it: its domain lowercase punycode; false for one that is no address.
func calendarActionAddress(address string) (string, bool) {
	address = strings.TrimSpace(address)
	local, domain, ok := strings.Cut(address, "@")
	if !ok || local == "" || domain == "" || strings.ContainsAny(address, " \t\r\n<>,;:\"") || strings.Contains(domain, "@") {
		return "", false
	}
	ascii, err := idna.Lookup.ToASCII(strings.ToLower(domain))
	if err != nil || ascii == "" {
		return "", false
	}
	return local + "@" + ascii, true
}

// A time as field 53 writes it: a date for an all-day event, RFC 3339 with its offset otherwise.
func calendarActionTime(at time.Time, allDay bool) string {
	if at.IsZero() {
		return ""
	}
	if allDay {
		return at.Format(calendarActionDateLayout)
	}
	return at.Format(calendarActionTimeLayout)
}

// Reminders as field 53 writes them: minutes in decimal.
func calendarActionReminders(reminders []int) []string {
	out := []string{}
	for _, minutes := range reminders {
		out = append(out, strconv.Itoa(minutes))
	}
	return out
}

// An attendee's address as field 53 writes it: as the action keeps an address, and one that reads as none as it stands,
// which the card flags, so no one a write reaches is left off the action.
func calendarActionAttendee(address string) string {
	if read, ok := calendarActionAddress(address); ok {
		return read
	}
	return strings.TrimSpace(address)
}

// Attendees as field 53 writes them, each once.
func calendarActionAttendees(event *CalendarEvent) []string {
	out := []string{}
	if event == nil {
		return out
	}
	for _, attendee := range event.Attendees {
		if attendee == nil {
			continue
		}
		if address := calendarActionAttendee(attendee.Address); address != "" && !slices.Contains(out, address) {
			out = append(out, address)
		}
	}
	return out
}

// Everyone an event's provider mails for it: its attendees and those of each override its series carries, each once.
func calendarActionMailed(event *CalendarEvent) []string {
	out := calendarActionAttendees(event)
	if event == nil {
		return out
	}
	for _, override := range event.Overrides {
		for _, address := range calendarActionAttendees(override) {
			if !slices.Contains(out, address) {
				out = append(out, address)
			}
		}
	}
	return out
}

// Whether event, its series or any override of it, has an attendee.
func calendarEventAttended(event *CalendarEvent) bool {
	return 0 < len(calendarActionMailed(event))
}

// Whether event's organizer is someone else than the person: an invitation they received.
func calendarActionOrganizedElsewhere(event *CalendarEvent, ownAddresses []string) bool {
	if event == nil || event.Organizer == nil || event.Organizer.Address == "" {
		return false
	}
	return !slices.Contains(ownAddresses, strings.ToLower(event.Organizer.Address))
}

// What the provider will mail for one event of the write, and to whom (§23.9): invitations for an addition with
// attendees, updates for a change, cancellations to attendees a change drops or an organizer's removal reaches, a
// decline to an invitation's organizer when the person removes it.
func calendarActionMails(event *CalendarActionEvent) []string {
	mails := []string{}
	after := calendarActionMailed(event.Event)
	switch event.Operation {
	case approvalComputeEventOperationAdd:
		for _, address := range after {
			mails = append(mails, calendarActionMailInvitation+address)
		}
	case approvalComputeEventOperationChange:
		if calendarActionOrganizedElsewhere(event.Before, event.OwnAddresses) {
			break
		}
		before := calendarActionMailed(event.Before)
		for _, address := range after {
			mails = append(mails, calendarActionMailUpdate+address)
		}
		for _, address := range before {
			if !slices.Contains(after, address) {
				mails = append(mails, calendarActionMailCancellation+address)
			}
		}
	case approvalComputeEventOperationRemove:
		if calendarActionOrganizedElsewhere(event.Event, event.OwnAddresses) {
			if organizer, ok := calendarActionAddress(event.Event.Organizer.Address); ok {
				mails = append(mails, calendarActionMailDecline+organizer)
			}
			break
		}
		for _, address := range after {
			mails = append(mails, calendarActionMailCancellation+address)
		}
	}
	return mails
}

// An event's values as CalendarEventFields holds a change's before.
func calendarActionFields(event *CalendarEvent) *protocol.CalendarEventFields {
	return &protocol.CalendarEventFields{
		Title:       event.Title,
		Start:       calendarActionTime(event.Start, event.AllDay),
		End:         calendarActionTime(event.End, event.AllDay),
		Zone:        event.Zone,
		AllDay:      event.AllDay,
		Recurrence:  event.Recurrence,
		Location:    event.Location,
		Reminders:   calendarActionReminders(event.Reminders),
		Attendees:   calendarActionAttendees(event),
		Description: event.Description,
	}
}

// Whether any event of the write has attendees, before the write or after it: outward in any run (§23.9).
func calendarActionReachesPeople(events []*CalendarActionEvent) bool {
	for _, event := range events {
		if event.Attended || calendarEventAttended(event.Event) || calendarEventAttended(event.Before) {
			return true
		}
	}
	return false
}

// The text a card renders of the events, which field 70's secret and hidden_text rules read.
func calendarActionText(events []*CalendarActionEvent) string {
	var text strings.Builder
	for _, event := range events {
		for _, part := range []*CalendarEvent{event.Event, event.Before} {
			if part == nil {
				continue
			}
			text.WriteString(part.Title + "\n" + part.Location + "\n" + part.Description + "\n")
		}
	}
	return text.String()
}

// Kind 25's action for args (see the file header), held to version 5's rules by NewCanonicalAction. An ics link has
// no target and is refused, as a write through it is.
func CalendarWriteAction(args *CalendarWriteActionArgs) (*StoredCanonicalAction, error) {
	if args == nil || args.Link == nil || len(args.Events) == 0 {
		return nil, fmt.Errorf("%w: a calendar write without its link or events", ErrCanonicalActionInvalid)
	}
	target, err := CalendarLinkTarget(args.Link, args.Connection)
	if err != nil {
		return nil, err
	}
	linkHost := args.Link.Host()
	if args.Link.Form.Oauth() {
		linkHost = args.Host
	}
	host, err := idna.Lookup.ToASCII(strings.ToLower(linkHost))
	if err != nil || host == "" {
		return nil, fmt.Errorf("%w: a calendar link's host that is no domain", ErrCanonicalActionInvalid)
	}
	calendarName := args.Calendar
	if calendarName == "" && args.Link.Calendar != nil {
		calendarName = args.Link.Calendar.Name
	}
	action := &protocol.CanonicalAction{
		Kind:             uint32(SidecarActionCalendarWrite),
		CalendarLabel:    args.Link.Label,
		CalendarHost:     host,
		CalendarAudience: args.Audience.Text(),
		CalendarLink:     args.RepoId.Bytes(),
		CalendarTarget:   target,
		CalendarName:     calendarName,
	}
	if action.CalendarEvents, err = calendarEventActions(args.Events); err != nil {
		return nil, err
	}
	reachesPeople := calendarActionReachesPeople(args.Events)
	action.Auto = SafetyAutoFields(SidecarActionCalendarWrite, &SafetyAutoFacts{
		OutwardInAnyRun: reachesPeople,
		ReachesPeople:   reachesPeople,
		FirstInSession:  args.FirstInSession,
		Text:            calendarActionText(args.Events),
		Secrets:         args.Secrets,
	}, args.Safety)
	return NewCanonicalAction(action)
}

// The events as the action holds them, a change's with its values before.
func calendarEventActions(events []*CalendarActionEvent) ([]*protocol.CalendarEventAction, error) {
	actions := []*protocol.CalendarEventAction{}
	for _, event := range events {
		if event == nil || event.Event == nil {
			return nil, fmt.Errorf("%w: a calendar write's event missing", ErrCanonicalActionInvalid)
		}
		eventAction := calendarEventAction(event)
		if event.Operation == approvalComputeEventOperationChange {
			if event.Before == nil {
				return nil, fmt.Errorf("%w: a change without its prior values", ErrCanonicalActionInvalid)
			}
			eventAction.Before = calendarActionFields(event.Before)
		}
		actions = append(actions, eventAction)
	}
	return actions, nil
}

// The same normalized event fields bind the approval and the readback.
func calendarEventAction(event *CalendarActionEvent) *protocol.CalendarEventAction {
	written := event.Event
	return &protocol.CalendarEventAction{
		Operation:   event.Operation,
		Uid:         written.Uid,
		Occurrence:  calendarActionTime(event.Occurrence, event.SeriesAllDay),
		Expected:    event.Expected,
		Title:       written.Title,
		Start:       calendarActionTime(written.Start, written.AllDay),
		End:         calendarActionTime(written.End, written.AllDay),
		Zone:        written.Zone,
		AllDay:      written.AllDay,
		Recurrence:  written.Recurrence,
		Location:    written.Location,
		Reminders:   calendarActionReminders(written.Reminders),
		Attendees:   calendarActionAttendees(written),
		Mails:       calendarActionMails(event),
		Description: written.Description,
		Source:      event.Source,
	}
}

// What decides whether a run may name a URL (§22.5's listed-URL rule): WebSearchRunUrls, or nil, under which every URL
// is flagged.
type CalendarRunUrls interface {
	UrlListed(runId Id, rawUrl string) bool
}

// The URLs in texts a run's listed-URL rule does not admit, each once, in the order they appear: what a tainted run's
// card shows whole and flags (§23.9's Text from a tainted run). With no rule, every URL is flagged.
func CalendarFlaggedUrls(runUrls CalendarRunUrls, runId Id, texts ...string) []string {
	flagged := []string{}
	for _, text := range texts {
		for _, found := range calendarActionUrlPattern.FindAllString(text, -1) {
			found = strings.TrimRight(found, ".,;:!?")
			if slices.Contains(flagged, found) {
				continue
			}
			if runUrls == nil || !runUrls.UrlListed(runId, found) {
				flagged = append(flagged, found)
			}
		}
	}
	return flagged
}

// The URLs in text, each once: what a source's check finds of an event's title and location.
func calendarTextUrls(text string) []string {
	urls := []string{}
	for _, found := range calendarActionUrlPattern.FindAllString(text, -1) {
		found = strings.TrimRight(found, ".,;:!?")
		if !slices.Contains(urls, found) {
			urls = append(urls, found)
		}
	}
	return urls
}
