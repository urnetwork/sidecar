//go:build !ios_extension && !sidecar_http

// An ics link's client (DESIGN-COMPUTE §23.7's ics row; MAILCAL-M13-03): a feed read by its secret address, never
// written. The address is the opened link's secret, its path and query the credential, borrowed for the call; the
// record keeps only its scheme and host in the clear.
//
//	fetch   GET the address, at most IcsFileMaxByteCount, with If-None-Match and If-Modified-Since from the file kept;
//	        a 304 keeps it another IcsCacheDuration, a 200 replaces it
//	cache   the file kept in memory for IcsCacheDuration from its fetch or its last 304 (§23.7: "the file kept in
//	        memory for 15 minutes"), by the link's repo id and the SHA-256 of its address, so a replaced address reads
//	        afresh; at most IcsCacheMaxCount files a device, on the transport (CalendarTransport.icsCached)
//	reads   the feed's events through the capped reader (CalendarParseIcs), its own zone or the link's for floating
//	        times, recurring series expanded by CalendarExpand within the window, at most ReadEventMaxCount instances
//	writes  none: Add, Update and Delete answer read_only_link; its audience is unreported, a feed saying nothing of who
//	        else reads it
//
// Not safe for concurrent use: one call holds one client.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/url"
	"time"
)

// See the file header.
type CalendarIcsClient struct {
	http     *CalendarHttp
	link     *CalendarLink
	repoId   Id
	address  []byte
	settings *CalendarSettings
	zone     *time.Location
}

// A client of opened's feed over http.
func NewCalendarIcsClient(http *CalendarHttp, opened *CalendarLinkOpened) (*CalendarIcsClient, error) {
	if http == nil || opened == nil || opened.Link == nil || opened.Link.Form != CalendarLinkFormIcs || len(opened.Secret()) == 0 {
		return nil, calendarRefusal(CalendarCodeNoLink, nil)
	}
	zone := time.UTC
	if opened.Link.TimeZone != "" {
		if loaded, err := time.LoadLocation(opened.Link.TimeZone); err == nil {
			zone = loaded
		}
	}
	return &CalendarIcsClient{
		http:     http,
		link:     opened.Link,
		repoId:   opened.RepoId,
		address:  opened.Secret(),
		settings: http.transport.settings,
		zone:     zone,
	}, nil
}

// The feed's file: the one kept while it is fresh, else a conditional GET, which a 304 answers by keeping it again.
func (self *CalendarIcsClient) file(ctx context.Context) ([]byte, error) {
	transport := self.http.transport
	addressSha256 := sha256.Sum256(self.address)
	now := transport.clock.Now()
	kept := transport.icsCached(self.repoId, addressSha256)
	if kept != nil && now.Before(kept.fetched.Add(self.settings.IcsCacheDuration)) {
		return kept.body, nil
	}
	target, err := url.Parse(string(self.address))
	if err != nil {
		return nil, calendarRefusal(CalendarCodeNoLink, nil)
	}
	header := http.Header{"Accept": {"text/calendar"}}
	if kept != nil {
		if kept.etag != "" {
			header.Set("If-None-Match", kept.etag)
		}
		if kept.lastModified != "" {
			header.Set("If-Modified-Since", kept.lastModified)
		}
	}
	response, err := self.http.request(ctx, http.MethodGet, target, nil, header, self.settings.IcsFileMaxByteCount, kept != nil)
	if err != nil {
		return nil, err
	}
	if response.StatusCode == http.StatusNotModified {
		response.Body.Close()
		kept.fetched = transport.clock.Now()
		transport.icsKeep(self.repoId, kept)
		return kept.body, nil
	}
	etag, lastModified := response.Header.Get("ETag"), response.Header.Get("Last-Modified")
	body, err := calendarHttpReadBody(response)
	if err != nil {
		return nil, err
	}
	transport.icsKeep(self.repoId, &calendarIcsCacheEntry{
		addressSha256: addressSha256,
		etag:          etag,
		lastModified:  lastModified,
		body:          body,
		fetched:       transport.clock.Now(),
	})
	return body, nil
}

// The feed's events read by the capped reader.
func (self *CalendarIcsClient) events(ctx context.Context) (*CalendarIcs, error) {
	body, err := self.file(ctx)
	if err != nil {
		return nil, err
	}
	caps := NewCalendarIcsCaps(self.settings, self.settings.IcsFileMaxByteCount, self.settings.IcsComponentMaxCount)
	ics, err := CalendarParseIcs(body, &CalendarParseArgs{Caps: caps, Zone: self.zone})
	if err != nil {
		return nil, calendarErrorOfIcs(err)
	}
	return ics, nil
}

// A read refusal of the iCalendar reader as §23.11's code.
func calendarErrorOfIcs(err error) *CalendarError {
	if errors.Is(err, ErrCalendarIcsTooLarge) {
		return calendarRefusal(CalendarCodeTooLarge, err)
	}
	return calendarRefusal(CalendarCodeUnreachable, err)
}

// See CalendarClient: the link's own name and zone, never writable.
func (self *CalendarIcsClient) Calendar(ctx context.Context) (*CalendarInfo, error) {
	name := ""
	if self.link.Calendar != nil {
		name = self.link.Calendar.Name
	}
	return &CalendarInfo{Name: name, TimeZone: self.link.TimeZone, Events: true}, nil
}

// See CalendarClient: a feed reports nothing of who reads it.
func (self *CalendarIcsClient) Audience(ctx context.Context) (*CalendarAudience, error) {
	return &CalendarAudience{}, nil
}

// See CalendarClient: the feed's instances overlapping the window.
func (self *CalendarIcsClient) List(ctx context.Context, args *CalendarListArgs) (*CalendarListing, error) {
	if args == nil || !args.Start.Before(args.End) {
		return nil, calendarRefusal(CalendarCodeInvalidEvent, nil)
	}
	ics, err := self.events(ctx)
	if err != nil {
		return nil, err
	}
	listing := &CalendarListing{Skipped: ics.Skipped}
	for _, event := range ics.Events {
		instances, err := calendarListInstances(event, args, self.settings)
		if err != nil {
			listing.Skipped += 1
			continue
		}
		listing.Events = append(listing.Events, instances...)
	}
	calendarListingSort(listing, self.settings)
	return listing, nil
}

// See CalendarClient: the feed's event of uid.
func (self *CalendarIcsClient) Get(ctx context.Context, uid string) (*CalendarEvent, error) {
	ics, err := self.events(ctx)
	if err != nil {
		return nil, err
	}
	for _, event := range ics.Events {
		if event.Uid == uid && event.RecurrenceId.IsZero() {
			return event, nil
		}
	}
	return nil, calendarRefusal(CalendarCodeNotFound, nil)
}

// See CalendarClient: a feed is never written.
func (self *CalendarIcsClient) Add(ctx context.Context, event *CalendarEvent, options *CalendarWriteOptions) (*CalendarWritten, error) {
	return nil, calendarRefusal(CalendarCodeReadOnlyLink, nil)
}

// See CalendarClient: a feed is never written.
func (self *CalendarIcsClient) Update(ctx context.Context, event *CalendarEvent, expected string, options *CalendarWriteOptions) (*CalendarWritten, error) {
	return nil, calendarRefusal(CalendarCodeReadOnlyLink, nil)
}

// See CalendarClient: a feed is never written.
func (self *CalendarIcsClient) Delete(ctx context.Context, event *CalendarEvent, expected string, options *CalendarWriteOptions) error {
	return calendarRefusal(CalendarCodeReadOnlyLink, nil)
}
