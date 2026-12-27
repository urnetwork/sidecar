//go:build !ios_extension && !sidecar_http

// A caldav link's client (DESIGN-COMPUTE §23.7's caldav row; RFC 4791, RFC 6638; MAILCAL-M13-03): CalendarClient over
// one link's collection, through its CalendarHttp.
//
//	reads    the collection's properties by PROPFIND (its name, zone, privileges, sharing and publishing); events by
//	         REPORT calendar-query with the window's time-range and calendar-data's expand (RFC 4791 §9.6.5): an object
//	         the server expanded answers its instances as they stand, in UTC, each with its RECURRENCE-ID, shown in the
//	         calendar's own zone (the rule is not in the answer, so its words are not either); one it did
//	         not (a master with its rule) is expanded on the device by CalendarExpand within the window and its cap;
//	         one event by GET of <collection>/<uid>.ics, the href this client writes, and else by a calendar-query whose
//	         prop-filter matches the UID. Every object's calendar data goes through the capped iCalendar reader
//	         (CalendarParseIcs), never go-webdav's decoder, whose recursion and parameter parsing are unbounded on data
//	         anyone can put in a calendar (calendar_ical.go's header)
//	writes   on emersion/go-webdav's client (v0.8.0, the first with a conditional PUT): an addition PUT to
//	         <collection>/<uid>.ics with If-None-Match: *, so a retry writes no second copy (DESIGN AU4); a change PUT
//	         and a removal DELETE with If-Match on the ETag read. An event with attendees carries ORGANIZER from the
//	         principal's calendar-user-address-set with SCHEDULE-AGENT=SERVER, since a server schedules only its
//	         owner's events (RFC 6638 §3.1); a removal sends Schedule-Reply: F where the options say (§8.1). The written
//	         object is go-ical's encoding of CalendarWriteIcs's calendar, VTIMEZONEs from the release's tzdata. A change
//	         replaces the object whole, so it writes back what Get read of it beyond the model (calendar_ical_rest.go),
//	         and is refused, invalid_event, over an object with a part that would be lost
//	answers  401 link_rejected, 403 naming DAV:need-privileges read_only_link, 404 not_found, 412 conflict (the
//	         transport's mapping, calendar_http.go)
//
// The person's own addresses, which an event's OwnAnswer and an organizer are read by, come from the principal's
// calendar-user-address-set, read once per client. Every href is kept relative to the collection (§23.11's records,
// compute-plan-calendar-record-href). Not safe for concurrent use: one call holds one client.

package sidecar

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/emersion/go-ical"
	"github.com/emersion/go-webdav"
	"github.com/emersion/go-webdav/caldav"
)

// The format a calendar-query's times take (RFC 4791 §9.9): UTC.
const calendarCaldavTimeLayout = "20060102T150405Z"

// A change of an object that holds a part no write writes back.
var errCalendarIcsPartial = errors.New("calendar: the event's object holds a part this build does not write")

// What an object's resource name ends in.
const calendarCaldavObjectSuffix = ".ics"

// See the file header.
type CalendarCaldavClient struct {
	http       *CalendarHttp
	link       *CalendarLink
	settings   *CalendarSettings
	collection *url.URL
	principal  *url.URL
	zone       *time.Location
	webdav     *caldav.Client
	// the principal's addresses, read once; nil before
	addresses []string
}

// A client of link's collection over http.
func NewCalendarCaldavClient(http *CalendarHttp, link *CalendarLink) (*CalendarCaldavClient, error) {
	if http == nil || link == nil || link.Form != CalendarLinkFormCaldav {
		return nil, calendarRefusal(CalendarCodeNoLink, nil)
	}
	collection, err := url.Parse(link.Url)
	if err != nil {
		return nil, calendarRefusal(CalendarCodeNoLink, err)
	}
	if !strings.HasSuffix(collection.Path, "/") {
		collection.Path += "/"
	}
	principal, err := url.Parse(link.Account)
	if err != nil {
		return nil, calendarRefusal(CalendarCodeNoLink, err)
	}
	zone := time.UTC
	if link.TimeZone != "" {
		if loaded, err := time.LoadLocation(link.TimeZone); err == nil {
			zone = loaded
		}
	}
	client, err := caldav.NewClient(http, collection.String())
	if err != nil {
		return nil, calendarRefusal(CalendarCodeNoLink, err)
	}
	return &CalendarCaldavClient{
		http:       http,
		link:       link,
		settings:   http.transport.settings,
		collection: collection,
		principal:  principal,
		zone:       zone,
		webdav:     client,
	}, nil
}

// The caps a provider's answer is read under.
func (self *CalendarCaldavClient) caps() *CalendarIcsCaps {
	return NewCalendarIcsCaps(self.settings, self.settings.ResponseMaxByteCount, self.settings.ReadEventMaxCount)
}

// The collection's properties, its 200 propstat.
func (self *CalendarCaldavClient) collectionProps(ctx context.Context) (*calendarDavProp, error) {
	multistatus, answered, err := self.http.propfind(ctx, self.collection, calendarDavDepthZero, calendarDavCollectionProps)
	if err != nil {
		return nil, err
	}
	response := calendarDavResponseFor(multistatus, answered, self.collection)
	if response == nil {
		return nil, calendarRefusal(CalendarCodeNotFound, nil)
	}
	prop := response.ok()
	if prop == nil {
		return nil, calendarRefusal(CalendarCodeNotFound, nil)
	}
	return prop, nil
}

// See CalendarClient: the collection's name, zone and privileges as it reports them now.
func (self *CalendarCaldavClient) Calendar(ctx context.Context) (*CalendarInfo, error) {
	prop, err := self.collectionProps(ctx)
	if err != nil {
		return nil, err
	}
	return calendarDavCollectionInfo(prop), nil
}

// See CalendarClient: the sharing and publishing the collection reports now.
func (self *CalendarCaldavClient) Audience(ctx context.Context) (*CalendarAudience, error) {
	prop, err := self.collectionProps(ctx)
	if err != nil {
		return nil, err
	}
	return calendarDavAudience(prop), nil
}

// The principal's calendar-user-address-set's addresses, read once.
func (self *CalendarCaldavClient) ownAddresses(ctx context.Context) ([]string, error) {
	if self.addresses != nil {
		return self.addresses, nil
	}
	multistatus, answered, err := self.http.propfind(ctx, self.principal, calendarDavDepthZero,
		[][2]string{{calendarCaldavNamespace, "calendar-user-address-set"}})
	if err != nil {
		return nil, err
	}
	addresses := []string{}
	if response := calendarDavResponseFor(multistatus, answered, self.principal); response != nil {
		if prop := response.ok(); prop != nil {
			addresses = calendarDavAddresses(prop.CalendarUserAddressSet, self.settings.AddressSetMaxCount)
		}
	}
	self.addresses = addresses
	return addresses, nil
}

// The REPORT body of a calendar-query over the window, expanded where expand, or matching uid where it is set.
func calendarCaldavQueryBody(start time.Time, end time.Time, expand bool, uid string) []byte {
	var body bytes.Buffer
	body.WriteString(xml.Header)
	body.WriteString(`<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/>`)
	if expand {
		body.WriteString(`<c:calendar-data><c:expand start="` + start.UTC().Format(calendarCaldavTimeLayout) + `" end="` +
			end.UTC().Format(calendarCaldavTimeLayout) + `"/></c:calendar-data>`)
	} else {
		body.WriteString(`<c:calendar-data/>`)
	}
	body.WriteString(`</d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT">`)
	if uid != "" {
		var escaped bytes.Buffer
		xml.EscapeText(&escaped, []byte(uid))
		body.WriteString(`<c:prop-filter name="UID"><c:text-match collation="i;octet">` + escaped.String() + `</c:text-match></c:prop-filter>`)
	} else {
		body.WriteString(`<c:time-range start="` + start.UTC().Format(calendarCaldavTimeLayout) + `" end="` +
			end.UTC().Format(calendarCaldavTimeLayout) + `"/>`)
	}
	body.WriteString(`</c:comp-filter></c:comp-filter></c:filter></c:calendar-query>`)
	return body.Bytes()
}

// One object a REPORT or GET answered: its href relative to the collection, its ETag and its events.
type calendarCaldavObject struct {
	ref      string
	revision string
	events   []*CalendarEvent
}

// A REPORT's objects, each object's data read by the capped reader, with keepRest for a write that may follow; objects
// that do not read are counted.
func (self *CalendarCaldavClient) report(ctx context.Context, body []byte, ownAddresses []string, keepRest bool) ([]*calendarCaldavObject, int, error) {
	request, err := http.NewRequestWithContext(ctx, calendarDavReport, self.collection.String(), bytes.NewReader(body))
	if err != nil {
		return nil, 0, calendarRefusal(CalendarCodeUnreachable, err)
	}
	request.Header.Set("Depth", calendarDavDepthOne)
	request.Header.Set("Content-Type", calendarDavXmlContentType)
	response, err := self.http.send(request, self.settings.ResponseMaxByteCount, false)
	if err != nil {
		return nil, 0, err
	}
	answered := response.Request.URL
	data, err := calendarHttpReadBody(response)
	if err != nil {
		return nil, 0, err
	}
	multistatus := &calendarDavMultistatus{}
	if err := xml.Unmarshal(data, multistatus); err != nil {
		return nil, 0, calendarRefusal(CalendarCodeUnreachable, err)
	}
	objects := []*calendarCaldavObject{}
	skipped := 0
	for i := range multistatus.Responses {
		response := &multistatus.Responses[i]
		prop := response.ok()
		if prop == nil || prop.CalendarData == nil || len(response.Hrefs) == 0 {
			continue
		}
		ref, ok := self.relative(answered, response.Hrefs[0])
		if !ok {
			skipped += 1
			continue
		}
		ics, err := CalendarParseIcs([]byte(*prop.CalendarData), &CalendarParseArgs{Caps: self.caps(), Zone: self.zone,
			OwnAddresses: ownAddresses, KeepRest: keepRest})
		if err != nil {
			skipped += 1
			continue
		}
		object := &calendarCaldavObject{ref: ref, events: ics.Events}
		if prop.GetEtag != nil {
			object.revision = calendarCaldavRevision(*prop.GetEtag)
		}
		skipped += ics.Skipped
		objects = append(objects, object)
	}
	return objects, skipped, nil
}

// An href as this client keeps it: relative to the collection, false for one outside it.
func (self *CalendarCaldavClient) relative(base *url.URL, href string) (string, bool) {
	reference, err := url.Parse(strings.TrimSpace(href))
	if err != nil {
		return "", false
	}
	resolved := base.ResolveReference(reference)
	if !strings.EqualFold(resolved.Host, self.collection.Host) {
		return "", false
	}
	path := resolved.EscapedPath()
	prefix := self.collection.EscapedPath()
	if !strings.HasPrefix(path, prefix) || len(path) == len(prefix) {
		return "", false
	}
	return path[len(prefix):], true
}

// An ETag as a header or getetag gives it, kept as its value: a strong one unquoted, a weak one whole.
func calendarCaldavRevision(etag string) string {
	etag = strings.TrimSpace(etag)
	if strings.HasPrefix(etag, `"`) && strings.HasSuffix(etag, `"`) && 2 <= len(etag) {
		return etag[1 : len(etag)-1]
	}
	return etag
}

// A revision as an If-Match names it.
func calendarCaldavIfMatch(revision string) webdav.ConditionalMatch {
	if strings.HasPrefix(revision, "W/") {
		return webdav.ConditionalMatch(revision)
	}
	return webdav.ConditionalMatch(`"` + revision + `"`)
}

// See CalendarClient: each instance overlapping the window, the server's expansion taken where it gave one and the
// device's otherwise.
func (self *CalendarCaldavClient) List(ctx context.Context, args *CalendarListArgs) (*CalendarListing, error) {
	if args == nil || !args.Start.Before(args.End) {
		return nil, calendarRefusal(CalendarCodeInvalidEvent, nil)
	}
	ownAddresses, err := self.ownAddresses(ctx)
	if err != nil {
		return nil, err
	}
	objects, skipped, err := self.report(ctx, calendarCaldavQueryBody(args.Start, args.End, true, ""), ownAddresses, false)
	if err != nil {
		return nil, err
	}
	listing := &CalendarListing{Skipped: skipped}
	for _, object := range objects {
		for _, event := range object.events {
			event.Ref, event.Revision = object.ref, object.revision
			// a server's expansion answers every instance in UTC (RFC 4791 §9.6.5): shown in the calendar's own zone, the
			// start its occurrence is named by too
			if event.Zone == time.UTC.String() && !event.AllDay && self.zone != time.UTC {
				event.Start, event.End, event.Zone = event.Start.In(self.zone), event.End.In(self.zone), self.zone.String()
				event.RecurrenceId = event.RecurrenceId.In(self.zone)
			}
			instances, err := calendarListInstances(event, args, self.settings)
			if err != nil {
				listing.Skipped += 1
				continue
			}
			listing.Events = append(listing.Events, instances...)
		}
	}
	calendarListingSort(listing, self.settings)
	return listing, nil
}

// The instances of event in the window: a series the provider did not expand is expanded by CalendarExpand, each
// instance a copy carrying its start, end and recurrence id; an event that does not recur is itself where it overlaps.
func calendarListInstances(event *CalendarEvent, args *CalendarListArgs, settings *CalendarSettings) ([]*CalendarEvent, error) {
	if event.Recurrence == "" && len(event.RecurrenceDates) == 0 {
		if !calendarEventOverlaps(event, args) {
			return nil, nil
		}
		return []*CalendarEvent{event}, nil
	}
	expansion, err := CalendarExpand(event, &CalendarExpandArgs{Start: args.Start, End: args.End,
		Caps: NewCalendarIcsCaps(settings, 0, 0)})
	if err != nil {
		return nil, err
	}
	instances := []*CalendarEvent{}
	for _, instance := range expansion.Instances {
		source := event
		if instance.Override != nil {
			source = instance.Override
		}
		copied := *source
		copied.Overrides = nil
		copied.Start, copied.End, copied.RecurrenceId = instance.Start, instance.End, instance.RecurrenceId
		copied.Recurrence = event.Recurrence
		copied.Ref, copied.Revision = event.Ref, event.Revision
		instances = append(instances, &copied)
	}
	return instances, nil
}

// Whether a single event overlaps the window (RFC 4791 §9.9): it starts before the window ends and ends after it
// starts, one of no length counting at its start.
func calendarEventOverlaps(event *CalendarEvent, args *CalendarListArgs) bool {
	if !event.End.After(event.Start) {
		return !event.Start.Before(args.Start) && event.Start.Before(args.End)
	}
	return event.Start.Before(args.End) && event.End.After(args.Start)
}

// Sorts a listing's events by start then uid, and cuts it at ReadEventMaxCount.
func calendarListingSort(listing *CalendarListing, settings *CalendarSettings) {
	sort.SliceStable(listing.Events, func(i int, j int) bool {
		a, b := listing.Events[i], listing.Events[j]
		if !a.Start.Equal(b.Start) {
			return a.Start.Before(b.Start)
		}
		return a.Uid < b.Uid
	})
	if maxCount := max(0, settings.ReadEventMaxCount); maxCount < len(listing.Events) {
		listing.Events = listing.Events[:maxCount]
		listing.Truncated = true
	}
}

// The href this client writes an event of uid at, relative to the collection.
func calendarCaldavRef(uid string) string {
	return url.PathEscape(uid) + calendarCaldavObjectSuffix
}

// The collection's URL with ref, relative to it, appended.
func (self *CalendarCaldavClient) objectUrl(ref string) (*url.URL, error) {
	reference, err := url.Parse(ref)
	if err != nil || reference.IsAbs() || strings.HasPrefix(ref, "/") || strings.Contains(ref, "..") {
		return nil, calendarRefusal(CalendarCodeNotFound, err)
	}
	return self.collection.ResolveReference(reference), nil
}

// One object read by GET, its data by the capped reader; not_found where none stands.
func (self *CalendarCaldavClient) get(ctx context.Context, ref string, ownAddresses []string) (*calendarCaldavObject, error) {
	target, err := self.objectUrl(ref)
	if err != nil {
		return nil, err
	}
	response, err := self.http.request(ctx, http.MethodGet, target, nil, http.Header{"Accept": {"text/calendar"}},
		self.settings.ResponseMaxByteCount, false)
	if err != nil {
		return nil, err
	}
	revision := calendarCaldavRevision(response.Header.Get("ETag"))
	data, err := calendarHttpReadBody(response)
	if err != nil {
		return nil, err
	}
	ics, err := CalendarParseIcs(data, &CalendarParseArgs{Caps: self.caps(), Zone: self.zone, OwnAddresses: ownAddresses, KeepRest: true})
	if err != nil {
		return nil, calendarRefusal(CalendarCodeInvalidEvent, err)
	}
	return &calendarCaldavObject{ref: ref, revision: revision, events: ics.Events}, nil
}

// The series of uid an object holds, its overrides joined to it; nil for none.
func calendarCaldavSeries(object *calendarCaldavObject, uid string) *CalendarEvent {
	for _, event := range object.events {
		if event.Uid == uid {
			event.Ref, event.Revision = object.ref, object.revision
			return event
		}
	}
	return nil
}

// See CalendarClient: the event at this client's href for uid, else the one a calendar-query finds by its UID.
func (self *CalendarCaldavClient) Get(ctx context.Context, uid string) (*CalendarEvent, error) {
	if uid == "" {
		return nil, calendarRefusal(CalendarCodeNotFound, nil)
	}
	ownAddresses, err := self.ownAddresses(ctx)
	if err != nil {
		return nil, err
	}
	object, err := self.get(ctx, calendarCaldavRef(uid), ownAddresses)
	if err == nil {
		if event := calendarCaldavSeries(object, uid); event != nil {
			return event, nil
		}
	} else if CalendarErrorCodeOf(err) != CalendarCodeNotFound {
		return nil, err
	}
	objects, _, err := self.report(ctx, calendarCaldavQueryBody(time.Time{}, time.Time{}, false, uid), ownAddresses, true)
	if err != nil {
		return nil, err
	}
	for _, object := range objects {
		if event := calendarCaldavSeries(object, uid); event != nil {
			return event, nil
		}
	}
	return nil, calendarRefusal(CalendarCodeNotFound, nil)
}

// event as written: where its series or an override of it has attendees and no organizer of someone else's, ORGANIZER
// the principal's first address with SCHEDULE-AGENT=SERVER (RFC 6638 §3.1), the same on each that has attendees; the
// event itself is not changed.
func (self *CalendarCaldavClient) written(ctx context.Context, event *CalendarEvent) (*CalendarEvent, error) {
	copied := *event
	copied.Overrides = nil
	for _, override := range event.Overrides {
		if override != nil {
			overrideCopied := *override
			copied.Overrides = append(copied.Overrides, &overrideCopied)
		}
	}
	for _, each := range append([]*CalendarEvent{&copied}, copied.Overrides...) {
		organized, err := self.organized(ctx, each)
		if err != nil {
			return nil, err
		}
		each.Organizer = organized
	}
	return &copied, nil
}

// The organizer one event or override is written with: see written.
func (self *CalendarCaldavClient) organized(ctx context.Context, event *CalendarEvent) (*CalendarAttendee, error) {
	if len(event.Attendees) == 0 {
		return event.Organizer, nil
	}
	addresses, err := self.ownAddresses(ctx)
	if err != nil {
		return nil, err
	}
	if event.Organizer != nil && event.Organizer.Address != "" &&
		!slices.Contains(addresses, strings.ToLower(event.Organizer.Address)) {
		// an invitation the person received keeps its organizer
		return event.Organizer, nil
	}
	if len(addresses) == 0 {
		// no address of the person's to send invitations from: the server could schedule nothing as theirs
		return nil, calendarRefusal(CalendarCodeInvalidEvent, nil)
	}
	organizer := &CalendarAttendee{Address: addresses[0], ScheduleAgent: "SERVER"}
	if event.Organizer != nil {
		organizer.Name = event.Organizer.Name
	}
	return organizer, nil
}

// event as the iCalendar object go-webdav's client writes: CalendarWriteIcs's, decoded once from its own output.
func (self *CalendarCaldavClient) object(event *CalendarEvent) (*ical.Calendar, error) {
	data, err := CalendarWriteIcs(event, &CalendarWriteArgs{Now: self.http.transport.clock.Now(), Settings: self.settings})
	if err != nil {
		return nil, calendarRefusal(CalendarCodeInvalidEvent, err)
	}
	calendar, err := ical.NewDecoder(bytes.NewReader(data)).Decode()
	if err != nil {
		return nil, calendarRefusal(CalendarCodeInvalidEvent, err)
	}
	return calendar, nil
}

// One PUT of event at ref under options, through go-webdav's conditional PUT.
func (self *CalendarCaldavClient) put(ctx context.Context, event *CalendarEvent, ref string, options *caldav.PutCalendarObjectOptions) (*CalendarWritten, error) {
	written, err := self.written(ctx, event)
	if err != nil {
		return nil, err
	}
	calendar, err := self.object(written)
	if err != nil {
		return nil, err
	}
	target, err := self.objectUrl(ref)
	if err != nil {
		return nil, err
	}
	object, err := self.webdav.PutCalendarObject(ctx, target.EscapedPath(), calendar, options)
	if err != nil {
		return nil, calendarErrorOf(err)
	}
	return &CalendarWritten{Uid: event.Uid, Revision: calendarCaldavRevision(object.ETag), Ref: ref}, nil
}

// See CalendarClient: a new resource at <collection>/<uid>.ics, only where none stands (If-None-Match: *).
func (self *CalendarCaldavClient) Add(ctx context.Context, event *CalendarEvent, options *CalendarWriteOptions) (*CalendarWritten, error) {
	if event == nil || event.Uid == "" {
		return nil, calendarRefusal(CalendarCodeInvalidEvent, nil)
	}
	if !self.link.Writable {
		return nil, calendarRefusal(CalendarCodeReadOnlyLink, nil)
	}
	return self.put(ctx, event, calendarCaldavRef(event.Uid), &caldav.PutCalendarObjectOptions{IfNoneMatch: webdav.ConditionalMatch("*")})
}

// See CalendarClient: the event's resource replaced only at expected (If-Match), and never where that would lose a part
// of it (calendarIcsRewritable).
func (self *CalendarCaldavClient) Update(ctx context.Context, event *CalendarEvent, expected string, options *CalendarWriteOptions) (*CalendarWritten, error) {
	if event == nil || event.Uid == "" || event.Ref == "" || expected == "" {
		return nil, calendarRefusal(CalendarCodeInvalidEvent, nil)
	}
	if !self.link.Writable {
		return nil, calendarRefusal(CalendarCodeReadOnlyLink, nil)
	}
	if !calendarIcsRewritable(event) {
		return nil, calendarRefusal(CalendarCodeInvalidEvent, errCalendarIcsPartial)
	}
	return self.put(ctx, event, event.Ref, &caldav.PutCalendarObjectOptions{IfMatch: calendarCaldavIfMatch(expected)})
}

// See CalendarClient: the event's resource removed only at expected (If-Match), Schedule-Reply: F where options say.
func (self *CalendarCaldavClient) Delete(ctx context.Context, event *CalendarEvent, expected string, options *CalendarWriteOptions) error {
	if event == nil || event.Ref == "" || expected == "" {
		return calendarRefusal(CalendarCodeInvalidEvent, nil)
	}
	if !self.link.Writable {
		return calendarRefusal(CalendarCodeReadOnlyLink, nil)
	}
	target, err := self.objectUrl(event.Ref)
	if err != nil {
		return err
	}
	if options != nil && options.ScheduleReplyFalse {
		ctx = calendarHttpWithHeader(ctx, http.Header{"Schedule-Reply": {"F"}})
	}
	err = self.webdav.RemoveAll(ctx, target.EscapedPath(), &webdav.RemoveAllOptions{IfMatch: calendarCaldavIfMatch(expected)})
	if err != nil {
		var refusal *CalendarError
		if errors.As(err, &refusal) {
			return refusal
		}
		return calendarErrorOf(err)
	}
	return nil
}
