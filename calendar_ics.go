//go:build !ios_extension && !sidecar_http

// An ics link's client (DESIGN-COMPUTE §23.7's ics row; MAILCAL-M13-03): a feed read by its secret address, never
// written. The address is the opened link's secret, its path and query the credential, borrowed for the call; the
// record keeps only its scheme and host in the clear.
//
//	fetch   GET the address, at most IcsFileMaxByteCount, with If-None-Match and If-Modified-Since from the file kept;
//	        a 304 keeps it another IcsCacheDuration, a 200 replaces it. Calls that need the same file at once wait for
//	        one fetch of it, which goes on while any of them waits (WorkJoin; DESIGN-THIRD-PASS §53.4)
//	cache   the file kept in memory as the capped reader read it (CalendarParseIcs), so it is parsed once, for
//	        IcsCacheDuration from its fetch or its last 304 (§23.7: "the file kept in memory for 15 minutes"), by the
//	        link's repo id and the SHA-256 of its address, so a replaced address reads afresh; at most IcsCacheMaxCount
//	        files a device, on the transport (CalendarTransport.icsCached)
//	reads   the feed's events, its own zone or the link's for floating times, recurring series expanded by
//	        CalendarExpand within the window, at most ReadEventMaxCount instances; what is kept is every call's, so an
//	        event is handed out as a copy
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

// The feed's events: the kept ones while they are fresh, else a fetch's, one for every call that waits for it. Nobody
// changes them.
func (self *CalendarIcsClient) events(ctx context.Context) (*CalendarIcs, error) {
	transport := self.http.transport
	key := calendarIcsKey{repoId: self.repoId, addressSha256: sha256.Sum256(self.address), zone: self.zone.String()}
	if kept := transport.icsCached(key); kept != nil && kept.fresh(transport) {
		return kept.ics, kept.err
	}
	// read here: the address is borrowed for this call, which the fetch may outlast
	target, err := url.Parse(string(self.address))
	if err != nil {
		return nil, calendarRefusal(CalendarCodeNoLink, nil)
	}
	release := self.http.hold()
	ics, first, err := transport.icsReads.Do(ctx, key, func(ctx context.Context) (*CalendarIcs, error) {
		defer release()
		return self.fetch(ctx, key, target)
	})
	if !first {
		release()
		err = calendarErrorAgain(err)
	}
	if err != nil {
		return nil, calendarErrorOf(err)
	}
	return ics, nil
}

// The feed at target read and kept: a GET, conditional where a file past its time is kept, which a 304 answers by
// keeping it again.
func (self *CalendarIcsClient) fetch(ctx context.Context, key calendarIcsKey, target *url.URL) (*CalendarIcs, error) {
	transport := self.http.transport
	kept := transport.icsCached(key)
	if kept != nil && kept.fresh(transport) {
		// a fetch that ended as this call came to it
		return kept.ics, kept.err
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
		transport.icsKeep(kept)
		return kept.ics, kept.err
	}
	etag, lastModified := response.Header.Get("ETag"), response.Header.Get("Last-Modified")
	body, err := calendarHttpReadBody(response)
	if err != nil {
		return nil, err
	}
	caps := NewCalendarIcsCaps(self.settings, self.settings.IcsFileMaxByteCount, self.settings.IcsComponentMaxCount)
	ics, err := CalendarParseIcs(body, &CalendarParseArgs{Caps: caps, Zone: self.zone})
	if err != nil {
		ics, err = nil, calendarErrorOfIcs(err)
	}
	// a file that doesn't read is kept as one that does, so it isn't fetched for every call
	transport.icsKeep(&calendarIcsCacheEntry{key: key, etag: etag, lastModified: lastModified, ics: ics, err: err, fetched: transport.clock.Now()})
	return ics, err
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
		copied := *event
		instances, err := calendarListInstances(&copied, args, self.settings)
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
			copied := *event
			return &copied, nil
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
