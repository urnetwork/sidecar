//go:build !ios_extension && !sidecar_http

// A Microsoft calendar on a connection, through Microsoft Graph (DESIGN-COMPUTE §23.7's microsoft row, §23.9's
// Microsoft row, §25.13; D-MAILCAL-4, R-CONN-11; MAILCAL-M13-12): CalendarGraphClient, Graph's v1.0 calendar
// endpoints as plain JSON through the call's CalendarOauthDoer. Every request carries Prefer: IdType="ImmutableId", so
// an event's id survives a move between folders, outlook.timezone="UTC", so times read as UTC, and
// outlook.body-content-type="text", so a description reads as its text and never as a page's source:
//
//	Calendar  GET me/calendars/{id}: its name and canEdit
//	Audience  unreported: the calendar feature's scope reads no calendar permissions, so a card says that anyone who
//	          can see the calendar will see the text (§23.9's field 52)
//	List      GET me/calendars/{id}/calendarView over the window: single events, occurrences and exceptions, never a
//	          series master, paged by @odata.nextLink up to ReadEventMaxCount
//	Add       POST me/calendars/{id}/events with the uid's digits as transactionId, Graph's guard against a create
//	          sent again: an event the transactionId already made is answered, and none made twice
//	Update    PATCH me/calendars/{id}/events/{ref} only after reading the event and finding its changeKey the one the
//	          action names, since Graph documents no If-Match on events (conflict otherwise)
//	Delete    DELETE alike, after the same read
//	settle    after a lost answer (§23.9's Microsoft row): an addition is found by its transactionId in its time range,
//	          as applied; none sends it again under the same transactionId for an event without attendees and leaves one
//	          with them uncertain; a change at the changeKey named goes again after the same read only without
//	          attendees, since nothing stops a late first request applying and mailing too
//
// An event the daemon added reads back under the daemon's uid by its transactionId; any other under Graph's iCalUId.
// Not built yet, and so refused with nothing sent: Get by a uid (Graph finds an addition by its transactionId in the
// addition's window, MAILCAL-M13-12's Lookup rows), and a write naming a recurrence or an occurrence's series, since
// Graph's patternedRecurrence is not translated from an RRULE yet. Graph keeps one reminder an event: a write that names
// one sets it, one that names none leaves the calendar's, and one that names more is refused with nothing sent, so no
// reminder the person approved is left out unsaid. A change or removal names its event by the
// reference a listing gave. Graph's refusals map to §23.11's codes, none echoing a body: 401 link_rejected (the doer
// refreshed once already); 429 rate_limited with Retry-After; 403 read_only_link; 404 not_found; 400 invalid_event;
// any other 4xx a refusal that wrote nothing; a 5xx or a lost answer unreachable, which a write's dispatch keeps
// sending. Not safe for concurrent use: each call opens its own.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Graph's words: identifiers of its API.
const (
	calendarGraphPrefer          = `IdType="ImmutableId", outlook.timezone="UTC", outlook.body-content-type="text"`
	calendarGraphDateTimeLayout  = "2006-01-02T15:04:05"
	calendarGraphSeriesMaster    = "seriesMaster"
	calendarGraphResponseNone    = "none"
	calendarGraphTextContentType = "text"
	// an attendee's kinds, beside resource, a room or a thing
	calendarGraphRequired = "required"
	calendarGraphOptional = "optional"
)

var (
	// A write naming a recurrence on a microsoft link, refused with nothing sent (see the file header).
	errCalendarGraphSeriesUnbuilt = errors.New("calendar: a recurring event on a microsoft link is not written yet")
	// A write naming more reminders than Graph keeps, refused with nothing sent.
	errCalendarGraphReminders = errors.New("calendar: an event on a microsoft link has one reminder")
	// A Get by uid on a microsoft link, refused with nothing sent (see the file header).
	errCalendarGraphGetUnbuilt = errors.New("calendar: an event on a microsoft link is read by its reference or in a window")
)

// What a Graph client is built on.
type CalendarGraphClientArgs struct {
	// Graph's base, its service definition's (https://graph.microsoft.com/v1.0). Required.
	Base string
	// The connection's calls. Required.
	Doer CalendarOauthDoer
	// The link: its calendar's id. Required.
	Link *CalendarLink
	// Nil takes DefaultCalendarSettings.
	Settings *CalendarSettings
}

// See the file header.
type CalendarGraphClient struct {
	base       *url.URL
	doer       CalendarOauthDoer
	calendarId string
	settings   *CalendarSettings
}

var _ CalendarClient = (*CalendarGraphClient)(nil)

// A client over args.
func NewCalendarGraphClient(args *CalendarGraphClientArgs) (*CalendarGraphClient, error) {
	if args == nil || args.Doer == nil || args.Link == nil || args.Link.Calendar == nil || args.Link.Calendar.Id == "" {
		return nil, calendarRefusal(CalendarCodeNoLink, nil)
	}
	base, err := url.Parse(strings.TrimSuffix(args.Base, "/") + "/")
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return nil, calendarRefusal(CalendarCodeUnreachable, errors.New("calendar: a graph base that is no https URL"))
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultCalendarSettings()
	}
	return &CalendarGraphClient{base: base, doer: args.Doer, calendarId: args.Link.Calendar.Id, settings: settings}, nil
}

// A time as Graph writes it: a local date-time and the zone it is in.
type calendarGraphDateTime struct {
	DateTime string `json:"dateTime"`
	TimeZone string `json:"timeZone"`
}

// An address and its name, as Graph writes a person.
type calendarGraphEmail struct {
	Address string `json:"address"`
	Name    string `json:"name,omitempty"`
}

// One attendee as Graph writes it, its answer in Graph's words.
type calendarGraphAttendee struct {
	Type   string `json:"type,omitempty"`
	Status *struct {
		Response string `json:"response"`
	} `json:"status,omitempty"`
	EmailAddress calendarGraphEmail `json:"emailAddress"`
}

// Graph's event resource, the fields the client reads.
type calendarGraphEvent struct {
	Id            string                 `json:"id"`
	ChangeKey     string                 `json:"changeKey"`
	ICalUid       string                 `json:"iCalUId"`
	TransactionId string                 `json:"transactionId"`
	Subject       string                 `json:"subject"`
	Body          *calendarGraphBody     `json:"body"`
	Start         *calendarGraphDateTime `json:"start"`
	End           *calendarGraphDateTime `json:"end"`
	IsAllDay      bool                   `json:"isAllDay"`
	IsCancelled   bool                   `json:"isCancelled"`
	IsOrganizer   bool                   `json:"isOrganizer"`
	Location      *struct {
		DisplayName string `json:"displayName"`
	} `json:"location"`
	Attendees []*calendarGraphAttendee `json:"attendees"`
	Organizer *struct {
		EmailAddress calendarGraphEmail `json:"emailAddress"`
	} `json:"organizer"`
	ResponseStatus *struct {
		Response string `json:"response"`
	} `json:"responseStatus"`
	IsReminderOn bool `json:"isReminderOn"`
	// its reminder's minutes before the start, set where it is off too
	ReminderMinutes int             `json:"reminderMinutesBeforeStart"`
	Type            string          `json:"type"`
	SeriesMasterId  string          `json:"seriesMasterId"`
	OriginalStart   string          `json:"originalStart"`
	Recurrence      json.RawMessage `json:"recurrence"`
}

// An event's body: its content type and the text.
type calendarGraphBody struct {
	ContentType string `json:"contentType"`
	Content     string `json:"content"`
}

// A page of calendarView.
type calendarGraphEvents struct {
	Value    []*calendarGraphEvent `json:"value"`
	NextLink string                `json:"@odata.nextLink"`
}

// Graph's error body: its code.
type calendarGraphErrorBody struct {
	Error struct {
		Code string `json:"code"`
	} `json:"error"`
}

// A provider's refusal as §23.11's code (see the file header).
func (self *CalendarGraphClient) refusal(response *http.Response) *CalendarError {
	body := &calendarGraphErrorBody{}
	json.NewDecoder(io.LimitReader(response.Body, calendarHttpErrorBodyByteCount)).Decode(body)
	switch status := response.StatusCode; {
	case status == http.StatusUnauthorized:
		return calendarRefusal(CalendarCodeLinkRejected, errCalendarHttpRefused)
	case status == http.StatusTooManyRequests:
		retryAfter := time.Duration(0)
		if seconds, err := strconv.ParseInt(strings.TrimSpace(response.Header.Get("Retry-After")), 10, 64); err == nil && 0 <= seconds {
			retryAfter = time.Duration(seconds) * time.Second
		}
		return &CalendarError{Code: CalendarCodeRateLimited, RetryAfter: retryAfter, cause: errCalendarHttpRefused}
	case status == http.StatusForbidden:
		return calendarRefusal(CalendarCodeReadOnlyLink, errCalendarHttpRefused)
	case status == http.StatusNotFound:
		return calendarRefusal(CalendarCodeNotFound, errCalendarHttpRefused)
	case status == http.StatusConflict, status == http.StatusPreconditionFailed:
		return calendarRefusal(CalendarCodeConflict, errCalendarHttpRefused)
	case status == http.StatusRequestEntityTooLarge:
		return calendarRefusal(CalendarCodeTooLarge, errCalendarHttpRefused)
	case status == http.StatusBadRequest:
		return calendarRefusal(CalendarCodeInvalidEvent, errCalendarHttpRefused)
	case http.StatusBadRequest <= status && status < http.StatusInternalServerError && status != http.StatusRequestTimeout:
		return calendarRefusal(CalendarCodeUnreachable, errCalendarHttpRefused)
	}
	// a 5xx or a timeout: the answer may have been lost
	return calendarRefusal(CalendarCodeUnreachable, nil)
}

// Sends one request to target with body as JSON where set; the answer decoded into into where set.
func (self *CalendarGraphClient) exchange(ctx context.Context, method string, target *url.URL, body any, into any) error {
	_, err := waitForWork(ctx, nil, calendarAnswerWait(RealClock{}, self.settings), func(callCtx context.Context) (struct{}, error) {
		return struct{}{}, self.exchangeWithin(callCtx, ctx, method, target, body, into)
	})
	return err
}

// The exchange within callCtx, which ends at the request's time or with ctx, its caller's.
func (self *CalendarGraphClient) exchangeWithin(callCtx context.Context, ctx context.Context, method string, target *url.URL, body any, into any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return calendarRefusal(CalendarCodeInvalidEvent, err)
		}
		reader = bytes.NewReader(data)
	}
	request, err := http.NewRequestWithContext(callCtx, method, target.String(), reader)
	if err != nil {
		return calendarRefusal(CalendarCodeUnreachable, err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Prefer", calendarGraphPrefer)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := self.doer.Do(request)
	if err != nil {
		if code := CalendarErrorCodeOf(err); code != "" {
			return err
		}
		if callCtx.Err() != nil && ctx.Err() == nil {
			return calendarRefusal(CalendarCodeTimeout, err)
		}
		return calendarRefusal(CalendarCodeUnreachable, err)
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || http.StatusMultipleChoices <= response.StatusCode {
		return self.refusal(response)
	}
	if into == nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, int64(self.settings.ResponseMaxByteCount)+1))
	if err != nil {
		return calendarRefusal(CalendarCodeUnreachable, err)
	}
	if self.settings.ResponseMaxByteCount < len(data) {
		return calendarRefusal(CalendarCodeTooLarge, errCalendarHttpTooLarge)
	}
	if err := json.Unmarshal(data, into); err != nil {
		return calendarRefusal(CalendarCodeUnreachable, err)
	}
	return nil
}

// The link's calendar's path, with more after it.
func (self *CalendarGraphClient) path(more ...string) *url.URL {
	elements := append([]string{"me", "calendars", self.calendarId}, more...)
	return self.base.JoinPath(elements...)
}

// See CalendarClient.
func (self *CalendarGraphClient) Calendar(ctx context.Context) (*CalendarInfo, error) {
	calendar := &struct {
		Name    string `json:"name"`
		CanEdit bool   `json:"canEdit"`
	}{}
	if err := self.exchange(ctx, http.MethodGet, self.path(), nil, calendar); err != nil {
		return nil, err
	}
	return &CalendarInfo{Name: calendar.Name, Writable: calendar.CanEdit, Events: true}, nil
}

// The account's calendars (GET me/calendars), for a link's save to pick from: at most ReadEventMaxCount of them.
func (self *CalendarGraphClient) Calendars(ctx context.Context) ([]*CalendarOauthCalendar, error) {
	page := &struct {
		Value []*struct {
			Id                string `json:"id"`
			Name              string `json:"name"`
			CanEdit           bool   `json:"canEdit"`
			IsDefaultCalendar bool   `json:"isDefaultCalendar"`
		} `json:"value"`
	}{}
	if err := self.exchange(ctx, http.MethodGet, self.base.JoinPath("me", "calendars"), nil, page); err != nil {
		return nil, err
	}
	calendars := []*CalendarOauthCalendar{}
	for _, item := range page.Value {
		if item == nil || item.Id == "" || max(0, self.settings.ReadEventMaxCount) <= len(calendars) {
			continue
		}
		calendars = append(calendars, &CalendarOauthCalendar{Id: item.Id, Name: item.Name, Writable: item.CanEdit, Default: item.IsDefaultCalendar})
	}
	return calendars, nil
}

// See CalendarClient: unreported (see the file header).
func (self *CalendarGraphClient) Audience(ctx context.Context) (*CalendarAudience, error) {
	return &CalendarAudience{Reported: false}, nil
}

// A Graph date-time in UTC, as the Prefer header asks; a date where allDay.
func calendarGraphTimeOf(value *calendarGraphDateTime) (time.Time, error) {
	if value == nil {
		return time.Time{}, errors.New("calendar: a graph event without its time")
	}
	zone := time.UTC
	if value.TimeZone != "" && value.TimeZone != "UTC" {
		loaded, err := time.LoadLocation(value.TimeZone)
		if err != nil {
			return time.Time{}, err
		}
		zone = loaded
	}
	for _, layout := range []string{"2006-01-02T15:04:05.9999999", calendarGraphDateTimeLayout} {
		if at, err := time.ParseInLocation(layout, value.DateTime, zone); err == nil {
			return at, nil
		}
	}
	return time.Time{}, errors.New("calendar: a graph date-time that does not read")
}

// Graph's answer word in the tools' (CalendarAttendee.Answer's uppercase).
func calendarGraphAnswer(response string) string {
	switch response {
	case "accepted":
		return "ACCEPTED"
	case "tentativelyAccepted":
		return "TENTATIVE"
	case "declined":
		return "DECLINED"
	case "notResponded":
		return "NEEDS-ACTION"
	}
	return ""
}

// An event of Graph's as the tools read one, false where it does not read.
func calendarGraphEventOf(graph *calendarGraphEvent) (*CalendarEvent, bool) {
	if graph == nil || graph.Id == "" {
		return nil, false
	}
	start, err := calendarGraphTimeOf(graph.Start)
	if err != nil {
		return nil, false
	}
	end, err := calendarGraphTimeOf(graph.End)
	if err != nil || end.Before(start) {
		return nil, false
	}
	uid := graph.ICalUid
	if digits, ok := CalendarEventUidDigits(graph.TransactionId + calendarEventUidDomain); ok {
		uid = digits + calendarEventUidDomain
	}
	if uid == "" {
		return nil, false
	}
	event := &CalendarEvent{Uid: uid, Title: graph.Subject, Start: start, End: end, Zone: "UTC", AllDay: graph.IsAllDay,
		Revision: graph.ChangeKey, Ref: graph.Id}
	if graph.IsAllDay {
		event.Zone = ""
	}
	if graph.Body != nil {
		event.Description = graph.Body.Content
	}
	if graph.Location != nil {
		event.Location = graph.Location.DisplayName
	}
	if graph.IsReminderOn && 0 <= graph.ReminderMinutes {
		event.Reminders = []int{graph.ReminderMinutes}
	}
	if graph.IsCancelled {
		event.Status = "CANCELLED"
	}
	if graph.SeriesMasterId != "" {
		if at, err := time.Parse(time.RFC3339, graph.OriginalStart); err == nil {
			event.RecurrenceId = at
		} else {
			event.RecurrenceId = start
		}
	}
	for _, attendee := range graph.Attendees {
		if attendee == nil || attendee.EmailAddress.Address == "" {
			continue
		}
		read := &CalendarAttendee{Address: attendee.EmailAddress.Address, Name: attendee.EmailAddress.Name, Kind: attendee.Type}
		if attendee.Type == calendarGraphOptional {
			read.Role = calendarAttendeeOptional
		}
		if attendee.Status != nil {
			read.Answer = calendarGraphAnswer(attendee.Status.Response)
		}
		event.Attendees = append(event.Attendees, read)
	}
	if graph.Organizer != nil && graph.Organizer.EmailAddress.Address != "" {
		event.Organizer = &CalendarAttendee{Address: graph.Organizer.EmailAddress.Address, Name: graph.Organizer.EmailAddress.Name}
	}
	if graph.ResponseStatus != nil && !graph.IsOrganizer && graph.ResponseStatus.Response != calendarGraphResponseNone {
		event.OwnAnswer = strings.ToLower(calendarGraphAnswer(graph.ResponseStatus.Response))
	}
	return event, true
}

// See CalendarClient.
func (self *CalendarGraphClient) List(ctx context.Context, args *CalendarListArgs) (*CalendarListing, error) {
	if args == nil || !args.Start.Before(args.End) {
		return nil, ErrCalendarToolArgs
	}
	target := self.path("calendarView")
	target.RawQuery = url.Values{
		"startDateTime": {args.Start.UTC().Format(time.RFC3339)},
		"endDateTime":   {args.End.UTC().Format(time.RFC3339)},
		"$top":          {strconv.Itoa(max(1, self.settings.OauthListPageCount))},
	}.Encode()
	listing := &CalendarListing{Events: []*CalendarEvent{}}
	// at most OauthListPageMaxCount pages, whatever Graph's links say: past them the listing reads truncated
	for pages := 1; ; pages += 1 {
		page := &calendarGraphEvents{}
		if err := self.exchange(ctx, http.MethodGet, target, nil, page); err != nil {
			return nil, err
		}
		for _, item := range page.Value {
			if item != nil && (item.IsCancelled || item.Type == calendarGraphSeriesMaster) {
				continue
			}
			event, ok := calendarGraphEventOf(item)
			if !ok {
				listing.Skipped += 1
				continue
			}
			if max(0, self.settings.ReadEventMaxCount) <= len(listing.Events) {
				listing.Truncated = true
				break
			}
			listing.Events = append(listing.Events, event)
		}
		if listing.Truncated || page.NextLink == "" {
			break
		}
		if max(1, self.settings.OauthListPageMaxCount) <= pages {
			listing.Truncated = true
			break
		}
		// the next page only on Graph's own host, as the base names it
		next, err := url.Parse(page.NextLink)
		if err != nil || next.Scheme != self.base.Scheme || next.Host != self.base.Host {
			return nil, calendarRefusal(CalendarCodeUnreachable, errCalendarHttpRedirect)
		}
		target = next
	}
	slices.SortStableFunc(listing.Events, func(a *CalendarEvent, b *CalendarEvent) int {
		if c := a.Start.Compare(b.Start); c != 0 {
			return c
		}
		return strings.Compare(a.Uid, b.Uid)
	})
	return listing, nil
}

// See calendarSettleReader (§23.9's Microsoft row): an addition is the event of the addition's time range that carries
// its transactionId, which reads back under the daemon's uid; a change or removal is not read here yet (Get), so it
// reads gone and settles uncertain.
func (self *CalendarGraphClient) settleRead(ctx context.Context, event *protocol.CalendarEventAction, zone *time.Location) (*CalendarEvent, error) {
	if event.GetOperation() != approvalComputeEventOperationAdd {
		return self.Get(ctx, event.GetUid())
	}
	added, err := calendarEventOfAction(event, nil, zone)
	if err != nil {
		return nil, calendarRefusal(CalendarCodeNotFound, err)
	}
	end := added.End
	if !end.After(added.Start) {
		end = added.Start.Add(time.Minute)
	}
	listing, err := self.List(ctx, &CalendarListArgs{Start: added.Start, End: end})
	if err != nil {
		return nil, err
	}
	for _, listed := range listing.Events {
		if listed.Uid == event.GetUid() {
			return listed, nil
		}
	}
	return nil, calendarRefusal(CalendarCodeNotFound, nil)
}

// See calendarSettleReader: Graph documents no conditional write on events.
func (self *CalendarGraphClient) conditionalWrites() bool {
	return false
}

// See CalendarClient: refused, nothing sent (see the file header).
func (self *CalendarGraphClient) Get(ctx context.Context, uid string) (*CalendarEvent, error) {
	return nil, calendarRefusal(CalendarCodeNotFound, errCalendarGraphGetUnbuilt)
}

// The event a reference names, as it stands.
func (self *CalendarGraphClient) read(ctx context.Context, ref string) (*CalendarEvent, error) {
	graph := &calendarGraphEvent{}
	if err := self.exchange(ctx, http.MethodGet, self.path("events", ref), nil, graph); err != nil {
		return nil, err
	}
	event, ok := calendarGraphEventOf(graph)
	if !ok {
		return nil, calendarRefusal(CalendarCodeNotFound, nil)
	}
	return event, nil
}

// A time as Graph takes it: an all-day event's date at midnight in its zone, else the instant in UTC.
func calendarGraphDateTimeOf(at time.Time, allDay bool, zone string) *calendarGraphDateTime {
	if allDay {
		if zone == "" {
			zone = "UTC"
		}
		return &calendarGraphDateTime{DateTime: at.Format("2006-01-02") + "T00:00:00", TimeZone: zone}
	}
	return &calendarGraphDateTime{DateTime: at.UTC().Format(calendarGraphDateTimeLayout), TimeZone: "UTC"}
}

// The fields a write sets, every one the tools manage, an empty one clearing Graph's; refused for a recurrence.
func calendarGraphBodyOf(event *CalendarEvent) (map[string]any, error) {
	if event.Recurrence != "" || 0 < len(event.RecurrenceDates) || 0 < len(event.ExceptionDates) {
		return nil, calendarRefusal(CalendarCodeInvalidEvent, errCalendarGraphSeriesUnbuilt)
	}
	if 1 < len(event.Reminders) {
		return nil, calendarRefusal(CalendarCodeInvalidEvent, errCalendarGraphReminders)
	}
	attendees := []*calendarGraphAttendee{}
	for _, attendee := range event.Attendees {
		kind := attendee.Kind
		switch {
		case kind != "":
		case strings.EqualFold(attendee.Role, calendarAttendeeOptional):
			kind = calendarGraphOptional
		default:
			kind = calendarGraphRequired
		}
		attendees = append(attendees, &calendarGraphAttendee{Type: kind,
			EmailAddress: calendarGraphEmail{Address: attendee.Address, Name: attendee.Name}})
	}
	body := map[string]any{
		"subject":   event.Title,
		"body":      &calendarGraphBody{ContentType: calendarGraphTextContentType, Content: event.Description},
		"location":  map[string]any{"displayName": event.Location},
		"start":     calendarGraphDateTimeOf(event.Start, event.AllDay, event.Zone),
		"end":       calendarGraphDateTimeOf(event.End, event.AllDay, event.Zone),
		"isAllDay":  event.AllDay,
		"attendees": attendees,
	}
	for _, minutes := range event.Reminders {
		body["isReminderOn"], body["reminderMinutesBeforeStart"] = true, minutes
	}
	return body, nil
}

// See CalendarClient.
func (self *CalendarGraphClient) Add(ctx context.Context, event *CalendarEvent, options *CalendarWriteOptions) (*CalendarWritten, error) {
	digits, ok := CalendarEventUidDigits(event.Uid)
	if !ok {
		// an addition always carries a uid the daemon made, whose digits are its transactionId here
		return nil, calendarRefusal(CalendarCodeInvalidEvent, errCalendarHttpRefused)
	}
	body, err := calendarGraphBodyOf(event)
	if err != nil {
		return nil, err
	}
	body["transactionId"] = digits
	graph := &calendarGraphEvent{}
	if err := self.exchange(ctx, http.MethodPost, self.path("events"), body, graph); err != nil {
		return nil, err
	}
	return &CalendarWritten{Uid: event.Uid, Revision: graph.ChangeKey, Ref: graph.Id}, nil
}

// The event a change or removal names, read and held to the changeKey expected (see the file header).
func (self *CalendarGraphClient) standing(ctx context.Context, event *CalendarEvent, expected string) (string, error) {
	if event.Ref == "" {
		return "", calendarRefusal(CalendarCodeNotFound, errCalendarGraphGetUnbuilt)
	}
	standing, err := self.read(ctx, event.Ref)
	if err != nil {
		return "", err
	}
	if standing.Revision != expected {
		return "", calendarRefusal(CalendarCodeConflict, errCalendarHttpRefused)
	}
	return event.Ref, nil
}

// See CalendarClient.
func (self *CalendarGraphClient) Update(ctx context.Context, event *CalendarEvent, expected string, options *CalendarWriteOptions) (*CalendarWritten, error) {
	body, err := calendarGraphBodyOf(event)
	if err != nil {
		return nil, err
	}
	ref, err := self.standing(ctx, event, expected)
	if err != nil {
		return nil, err
	}
	graph := &calendarGraphEvent{}
	if err := self.exchange(ctx, http.MethodPatch, self.path("events", ref), body, graph); err != nil {
		return nil, err
	}
	return &CalendarWritten{Uid: event.Uid, Revision: graph.ChangeKey, Ref: graph.Id}, nil
}

// See CalendarClient.
func (self *CalendarGraphClient) Delete(ctx context.Context, event *CalendarEvent, expected string, options *CalendarWriteOptions) error {
	ref, err := self.standing(ctx, event, expected)
	if err != nil {
		return err
	}
	return self.exchange(ctx, http.MethodDelete, self.path("events", ref), nil, nil)
}
