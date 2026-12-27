// The person's preview of local history (DESIGN-COMPUTE §37.10, §37.12).
// A disclosure records an export's filters and format, or the entries a packet
// opened and for whom, never a file's name.
// A matching disclosure is evidence of a possible copy, never of a purge.
package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A place by reference only. No surrounding text travels with the preview.
type RedactionPlace struct {
	EntryId Id     `json:"entry_id"`
	Kind    string `json:"kind"`
	AtMs    int64  `json:"at_ms"`
}

// A previous copy that left the vault, by the id and time of its own
// disclosure: an export, or a packet of the entries it names.
type RedactionExport struct {
	DisclosureId Id `json:"disclosure_id"`
	// DisclosureBody.act: RecordDisclosureActExport, or a packet's or an opening's
	Act uint32 `json:"act"`
	// An export's format, 0 for a packet.
	Format RecordExportFormat `json:"format"`
	AtMs   int64              `json:"at_ms"`
	// Whom a packet was made for, as the person typed it, less the value itself.
	Recipient string `json:"recipient,omitempty"`
}

// Whether a destination could retain a copy, and the advice for a token.
// The designation is the one held when the value was sent.
type RedactionCaveat struct {
	// A recorded context with a marker, omission or stub may differ from what was sent.
	Possible bool            `json:"possible,omitempty"`
	Sent     RedactionSentTo `json:"sent"`
	Notice   string          `json:"notice"`
	Rotate   bool            `json:"rotate,omitempty"`
}

// The known exposures of one value's entries, the newest epoch's first, each destination once. Two devices that listed a
// value before they shared a key hold it under two, and each entry says only where its own device sent it.
func redactionCaveats(entries []*RedactionEntry) []RedactionCaveat {
	var caveats []RedactionCaveat
	for _, entry := range entries {
		for _, caveat := range entry.Caveats() {
			i := slices.IndexFunc(caveats, func(held RedactionCaveat) bool { return held.Sent.goesWith(caveat.Sent) })
			if i < 0 {
				caveats = append(caveats, caveat)
				continue
			}
			rotate := caveats[i].Rotate || caveat.Rotate
			if caveats[i].Possible {
				// what one device only takes for possible another may know
				caveats[i] = caveat
			}
			caveats[i].Rotate = rotate
		}
	}
	return caveats
}

// Reports known exposures only. A missing record makes no assurance.
func (self *RedactionEntry) Caveats() []RedactionCaveat {
	var result []RedactionCaveat
	for _, sent := range self.SentTo {
		notice := "Redaction cannot recall this copy."
		switch sent.Kind {
		case RedactionSentToModel:
			// The wire labels are shared with legs that omit inference.
			switch sent.Label {
			case "local", "A1", "A2":
				continue
			case "AP":
				notice = "The trusted TEE platform could have kept a copy."
			default:
				notice = "Redaction cannot remove it from the provider's logs."
			}
		case RedactionSentToHarness:
			notice = "Redaction cannot remove it from the provider's logs."
		case RedactionSentToPush:
			notice = "A push may have left copies in other clones."
		case RedactionSentToSync, RedactionSentToFeedback:
			notice = "Redaction cannot remove it there."
		}
		result = append(result, RedactionCaveat{Possible: sent.Possible, Sent: sent, Notice: notice, Rotate: self.Class == ScrubClassVendor || self.Class == ScrubClassAlways})
	}
	return result
}

// A candidate place in a previous export. Keep just its filter fields
// between pages, never the matched body or the original query.
type scrubHistoryHit struct {
	entryId Id
	timeMs  int64
	runId   []byte
	kind    RecordKind
}

// Tests the same half-open interval, kinds and run as RecordExportArgs.takes.
// A packet names the entries it carries.
func (self scrubHistoryHit) included(atMs int64, body *protocol.DisclosureBody) bool {
	if body.GetAct() != RecordDisclosureActExport {
		return slices.ContainsFunc(body.GetEntryIds(), func(entryId []byte) bool { return bytes.Equal(entryId, self.entryId[:]) })
	}
	return self.timeMs <= atMs && self.timeMs >= body.GetSinceMillis() &&
		(body.GetUntilMillis() == 0 || self.timeMs < body.GetUntilMillis()) &&
		(len(body.GetKinds()) == 0 || slices.Contains(body.GetKinds(), uint32(self.kind))) &&
		(len(body.GetRunId()) == 0 || bytes.Equal(self.runId, body.GetRunId()))
}

// Only the filters or the entries named are relevant, irrespective of a stated purpose.
type scrubHistoryDisclosure struct {
	export RedactionExport
	body   *protocol.DisclosureBody
}

// Collects matches in the entries page answers, and in the bodies apart
// shows for those that page left deferred, which is where what an agent
// read and said is filed (§24.5). A changing page count or an unavailable
// body leaves PlacesCounted false. A nil apart leaves every deferred body.
func (self *RedactionPreview) scanHistory(ctx context.Context, value []byte, settings *ScrubSettings, page func(context.Context, int, int) ([]*RecordReadEntry, int, error),
	apart func(visit func(*RecordReadEntry) error) error) error {
	temporary, err := NewRedactionList(&RedactionListArgs{Settings: settings})
	if err != nil {
		return err
	}
	if _, err := temporary.Redact(value); err != nil {
		return err
	}
	self.fileNames = map[Id]bool{}
	projection := scrubHistory{RedactionList: temporary, preview: true, fileNames: self.fileNames}
	reads := newScrubHistoryReads()
	for i := range self.Caveats {
		sent := &self.Caveats[i].Sent
		sent.Provider = projection.historyName(sent.Provider)
		sent.Model = projection.historyName(sent.Model)
	}
	var hits []scrubHistoryHit
	var exports []scrubHistoryDisclosure
	runs, threads := map[string]bool{}, map[string]bool{}
	places := []RedactionPlace{}
	complete := true
	scan := func(entry *RecordReadEntry) {
		if entry.Kind().privateRedaction() {
			return
		}
		// what a redaction wrote may still hold another value
		body := entry.wordedBody()
		if body == nil || entry.BodyInvalid || entry.BodyGeneric {
			complete = false
			return
		}
		header := entry.Header.Header
		when := header.GetTimeMillis()
		if entry.Kind() == RecordKindDisclosure {
			body := &protocol.DisclosureBody{}
			if proto.Unmarshal(entry.Body, body) == nil {
				switch act := body.GetAct(); {
				case act == RecordDisclosureActExport && body.GetBodies(), act == RecordDisclosureActPacket, act == RecordDisclosureActOpening:
					exports = append(exports, scrubHistoryDisclosure{export: RedactionExport{
						DisclosureId: entry.EntryId, Act: act, Format: RecordExportFormat(body.GetFormat()), AtMs: when,
						Recipient: projection.historyName(body.GetRecipient()),
					}, body: body})
				}
			}
		}
		_, count, err := projection.projectHistoryFields(entry.Kind(), body)
		if err != nil {
			complete = false
			return
		}
		reads.collect(entry, projection, count != 0)
		if count == 0 {
			return
		}
		runId := header.GetRunId()
		hits = append(hits, scrubHistoryHit{entryId: entry.EntryId, timeMs: when, runId: bytes.Clone(runId), kind: entry.Kind()})
		thread := &protocol.ThreadBody{}
		switch {
		case entry.Kind() == RecordKindThread && proto.Unmarshal(body, thread) == nil:
			// a thread's versions are one place
			threads[string(thread.GetThreadId())] = true
		case 0 < len(runId):
			runs[string(runId)] = true
		default:
			self.OtherCount++
		}
		if len(places) < settings.SamplePlaceCount {
			places = append(places, RedactionPlace{EntryId: entry.EntryId, Kind: entry.Kind().String(), AtMs: when})
		}
	}
	deferred := map[Id]bool{}
	total := -1
	for from := 0; total < 0 || from < total; {
		entries, count, err := page(ctx, from, settings.HistoryPageCount)
		if err != nil {
			return err
		}
		if total < 0 {
			total = count
		}
		if count != total || len(entries) == 0 && from < total {
			complete = false
			break
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			if entry.State.KeyGone() && entry.Redacted == nil {
				continue
			}
			if apart != nil && entry.State == RecordEntryDeferred {
				deferred[entry.EntryId] = true
				continue
			}
			scan(entry)
		}
		from += len(entries)
	}
	if len(deferred) != 0 {
		err := apart(func(entry *RecordReadEntry) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			delete(deferred, entry.EntryId)
			if !entry.State.KeyGone() || entry.Redacted != nil {
				scan(entry)
			}
			return nil
		})
		if err := ctx.Err(); err != nil {
			return err
		}
		complete = complete && err == nil && len(deferred) == 0
	}
	for _, disclosure := range exports {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, hit := range hits {
			if hit.included(disclosure.export.AtMs, disclosure.body) {
				self.Exports = append(self.Exports, disclosure.export)
				break
			}
		}
	}
	if err := reads.appendCaveats(ctx, self, value, settings); err != nil {
		return err
	}
	self.PlacesCounted = complete
	self.PlaceCount = len(hits)
	self.RunCount, self.ThreadCount = len(runs), len(threads)
	// one found in more places than a sample holds may be part of other text, as a short one may
	if self.Sample = self.Sample || settings.SamplePlaceCount < len(hits); self.Sample && 0 < len(places) {
		self.Places = places
	}
	self.NeverLeft = complete && len(hits) != 0 && len(self.Exports) == 0 && len(self.Caveats) == 0 && !reads.unsettled()
	return nil
}

// Where the string stands, in the words of the question about it (§37.12's count row): "Found in 6 places: 4 runs, 1
// memory entry, 1 thread."
func (self *RedactionPreview) Found() string {
	total, parts := 0, []string{}
	for _, part := range []struct {
		count     int
		one, many string
	}{
		{count: self.RunCount, one: "run", many: "runs"},
		{count: self.MemoryCount, one: "memory entry", many: "memory entries"},
		{count: self.ThreadCount, one: "thread", many: "threads"},
		{count: self.OtherCount, one: "other record", many: "other records"},
		{count: len(self.Exports), one: "export", many: "exports"},
	} {
		switch total += part.count; part.count {
		case 0:
		case 1:
			parts = append(parts, "1 "+part.one)
		default:
			parts = append(parts, fmt.Sprintf("%d %s", part.count, part.many))
		}
	}
	switch total {
	case 0:
		return "Found in 0 places."
	case 1:
		return "Found in 1 place: " + parts[0] + "."
	}
	return fmt.Sprintf("Found in %d places: %s.", total, strings.Join(parts, ", "))
}
