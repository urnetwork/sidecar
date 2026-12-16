//go:build !ios_extension && !sidecar_http

// Manual import from a journaled native Calendar Add proposal (§23.11). A local card carries its own
// validated event in memory. Its wire notice keeps the existing small shape, with no event text or link.

package sidecar

import "time"

// Owned by one published notice and read-only after stamping. The event was built solely from the addition's
// checked fields. It has no provider identity, source message, organizer or invitation method.
type calendarProposalOffer struct {
	agent    string
	seq      uint64
	body     string
	index    int
	event    CalendarEvent
	settings CalendarSettings
	now      time.Time
}

// Binds an offer to the original index even when other items of the call were invalid. Declined writes
// have no offer. Neither the Sidecar nor the link store is retained by the published event.
func (self *calendarProposalProjection) offer(notice calendarProposalNotice, body []byte) *calendarProposalOffer {
	event := self.events[*notice.Index]
	if event == nil || notice.State != "proposed" {
		return nil
	}
	uid, err := NewCalendarEventUid(self.writeKey, *notice.Index)
	if err != nil {
		return nil
	}
	offer := &calendarProposalOffer{
		body: string(body), index: *notice.Index, event: *event,
		settings: *self.core.settings, now: self.core.clock.Now(),
	}
	offer.settings.Egress = nil
	offer.event.Uid = uid.Uid()
	return offer
}

// Reads only the untouched notice that left the native result publisher. Decoding an event, replaying its JSON
// or changing a subscriber's copy cannot turn arbitrary calendar data into an add action.
func (self *HarnessEvent) calendarProposalOffer() *calendarProposalOffer {
	if self == nil || self.Type != harnessEventCalendarProposal || self.Enclave != "" || len(self.fields) != 1 {
		return nil
	}
	offer := self.calendarOffer
	if offer == nil || offer.seq == 0 || self.Seq != offer.seq || self.Agent != offer.agent || string(self.Field("card")) != offer.body {
		return nil
	}
	return offer
}

// Returns an independent copy for the person's add sheet, or nil where the card offers no manual addition.
// The caller presents the proposed fields as the agent's input. Only the person saves an event.
func (self *HarnessEvent) CalendarProposal() *CalendarProposal {
	offer := self.calendarProposalOffer()
	if offer == nil {
		return nil
	}
	return calendarToolProposal(&calendarWriteItem{index: offer.index, event: &offer.event})
}

// Encodes one offered event for the person's desktop calendar. Returns new bytes on each call, with no
// scheduling method. This never opens a provider, sends an invitation or writes a file.
func (self *HarnessEvent) CalendarProposalIcs() ([]byte, error) {
	offer := self.calendarProposalOffer()
	if offer == nil {
		return nil, ErrCalendarEventInvalid
	}
	content, err := CalendarWriteIcs(&offer.event, &CalendarWriteArgs{Now: offer.now, Settings: &offer.settings})
	if err != nil {
		return nil, ErrCalendarEventInvalid
	}
	if len(content) > offer.settings.IcsFileMaxByteCount {
		return nil, ErrCalendarIcsTooLarge
	}
	return content, nil
}
