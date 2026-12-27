//go:build !ios_extension && !sidecar_http

// How far a redaction came across the devices that hold a person's history (DESIGN-COMPUTE §37.9's confirms and result
// rows; RECORD.md section 6.4, kind 44; QD-1937, QD-2021), read from the vault's own entries, so every device says the
// same.
//
//	holders    the person's consented devices and their agents' enclaves. A page Worker holds nothing, and a device
//	           revoked or removed meanwhile is a holder no more, so nothing waits on it
//	decisions  a device confirms one version that redacts a value once its own list has it and what it shows is
//	           redrawn. All it sealed before that comes before the confirmation in its own chain, and what it seals
//	           after is masked. An enclave confirms like any device: it holds the list, and decides nothing of it
//	erasures   a holder confirms each erasure of a redaction once its reader dropped the bodies it names: at the
//	           ERASE, whose note names them, since the erasure's entry comes last, and never from a device that went away
//	           before it wrote it, whoever ended the erasure in its place. One that a sweep names and its reader took no
//	           word of, as a removed device's from before this one's log, it confirms once it read the vault whole after
//	           that sweep: the keys were gone before it, so no body opened
//	sweeps     the device that rewrites history says, for each value, which confirmations it had read when a whole scan
//	           found the value nowhere, which erasures were not yet confirmed by all, and how many entries it was in.
//	           Only one that could rewrite the vault when it was pushed counts
//	rescans    a device that looked all of the history through with a release's new rules says with which, and up to when it
//	           had read it (scrub_rescan.go). As a sweep, it counts from one that could rewrite the vault alone
//	done       a sweep covers a confirmation of every holder, and every holder confirmed every erasure the value's
//	           sweeps name. A device that comes to the person's later confirms like any other

package sidecar

import (
	"bytes"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One device or enclave that holds the history a redaction rewrites.
type scrubHolder struct {
	id Id
	// it may erase in the vault, so it can rewrite its history
	admin bool
}

// One finished scan, as its device wrote it.
type scrubSweep struct {
	confirmIds map[Id]bool
	erasureIds []Id
	placeCount int
	// the entries of the value's runs that a provider's encrypted reasoning went from
	reasoningCount int
	// all that was pushed before it was read, by evs's time: 0 where its device said nothing of it
	readMillis int64
}

// What the vault's confirmations say.
type scrubConfirms struct {
	// by holder and decision version: the entry that confirmed it, the first read, and that entry's place in the holder's
	// chain
	decisions map[Id]map[Id]scrubConfirm
	// by holder: the erasures it confirmed
	erasures map[Id]map[Id]bool
	// by holder: the decisions its full list has no room for, as it said
	full map[Id]map[Id]bool
	// by decision version
	sweeps map[Id][]*scrubSweep
	// every erasure a redaction made that this device's reader applied: those with an entry in read order, then those it
	// read the ERASE of alone
	redactions []Id
	// the other erasures the sweeps name
	unread []Id
	// by holder: the newest rules it looked all of the history through with
	rescans map[Id]scrubRescan
}

// One device's word that it looked the vault's history through with a release's rules.
type scrubRescan struct {
	rulesVersion int
	// all that was pushed before it was read, by evs's time
	readMillis int64
}

// One confirmation of a decision.
type scrubConfirm struct {
	entryId    Id
	seq        uint64
	timeMillis int64
	// since when it stands, for whoever waits on from it
	sinceMillis int64
}

// The confirmations and the redactions' erasures among entries, the vault's kinds 44 and 36 as its reader verified
// them, and in taken, those it read an ERASE of. rewrites says whether an entry's writer could rewrite the vault's
// history when it was pushed: any other one's erasures and sweeps count for nothing.
func scrubConfirmFold(entries []*RecordReadEntry, taken []Id, rewrites func(entry *RecordReadEntry) bool) *scrubConfirms {
	confirms := &scrubConfirms{decisions: map[Id]map[Id]scrubConfirm{}, erasures: map[Id]map[Id]bool{}, full: map[Id]map[Id]bool{},
		sweeps: map[Id][]*scrubSweep{}, rescans: map[Id]scrubRescan{}}
	for _, entry := range entries {
		if entry.Header == nil || entry.Header.Header == nil || entry.State != RecordEntryLive || entry.BodyInvalid {
			continue
		}
		header := entry.Header.Header
		writerId := recordIdOf(header.GetWriterSidecarId())
		if _, merged := entry.SourceLogId(); merged {
			// another vault's word on its own copies
			continue
		}
		switch entry.Kind() {
		case RecordKindErasure:
			body := &protocol.ErasureBody{}
			if proto.Unmarshal(entry.Body, body) != nil || body.GetReason() != recordErasureReasonRedaction || !rewrites(entry) {
				// one from a writer that could not erase stands for nothing (recordErasureStands)
				continue
			}
			if id := recordIdOf(body.GetErasureId()); !slices.Contains(confirms.redactions, id) {
				confirms.redactions = append(confirms.redactions, id)
			}
		case RecordKindRedactionConfirm:
			body := &protocol.RedactionConfirmBody{}
			if proto.Unmarshal(entry.CommittedBody(), body) != nil || recordRedactionConfirmValidate(DefaultRecordBodySettings(), body) != nil {
				continue
			}
			if confirms.decisions[writerId] == nil {
				confirms.decisions[writerId], confirms.erasures[writerId], confirms.full[writerId] = map[Id]scrubConfirm{}, map[Id]bool{}, map[Id]bool{}
			}
			for _, id := range body.GetDecisionIds() {
				if _, held := confirms.decisions[writerId][Id(id)]; !held {
					confirms.decisions[writerId][Id(id)] = scrubConfirm{entryId: entry.EntryId, seq: header.GetSeq(), timeMillis: header.GetTimeMillis(), sinceMillis: entry.sinceMillis()}
				}
			}
			for _, id := range body.GetErasureIds() {
				confirms.erasures[writerId][Id(id)] = true
			}
			for _, id := range body.GetFullIds() {
				confirms.full[writerId][Id(id)] = true
			}
			if len(body.GetSweeps()) == 0 && body.GetRulesVersion() == 0 || !rewrites(entry) {
				continue
			}
			if version := int(body.GetRulesVersion()); version != 0 && confirms.rescans[writerId].rulesVersion <= version {
				// no scan read past its own word
				confirms.rescans[writerId] = scrubRescan{rulesVersion: version, readMillis: min(body.GetRulesReadMs(), entry.PushTimeMillis)}
			}
			for _, row := range body.GetSweeps() {
				sweep := &scrubSweep{
					confirmIds: map[Id]bool{}, placeCount: int(row.GetPlaceCount()), reasoningCount: int(row.GetReasoningCount()),
					// no scan read past its own word
					readMillis: min(row.GetReadMs(), entry.PushTimeMillis),
				}
				for _, id := range row.GetConfirmIds() {
					sweep.confirmIds[Id(id)] = true
				}
				for _, id := range row.GetErasureIds() {
					sweep.erasureIds = append(sweep.erasureIds, Id(id))
					if !slices.Contains(confirms.unread, Id(id)) {
						confirms.unread = append(confirms.unread, Id(id))
					}
				}
				decisionId := Id(row.GetDecisionId())
				confirms.sweeps[decisionId] = append(confirms.sweeps[decisionId], sweep)
			}
		}
	}
	for _, id := range taken {
		if !slices.Contains(confirms.redactions, id) {
			confirms.redactions = append(confirms.redactions, id)
		}
	}
	confirms.unread = slices.DeleteFunc(confirms.unread, func(id Id) bool { return slices.Contains(confirms.redactions, id) })
	return confirms
}

// The first confirmation device made of a version that redacts value, false for none.
func (self *scrubConfirms) confirmed(device Id, value *scrubShareValue) (scrubConfirm, bool) {
	first, found := scrubConfirm{}, false
	for _, id := range value.redactIds {
		if confirm, ok := self.decisions[device][id]; ok && (!found || confirm.seq < first.seq) {
			first, found = confirm, true
		}
	}
	return first, found
}

// Whether device said that its full list has no room for value.
func (self *scrubConfirms) refused(device Id, value *scrubShareValue) bool {
	return slices.ContainsFunc(value.redactIds, func(id Id) bool { return self.full[device][id] })
}

// Every confirmation of value the holders made that is among those read, and whether every device among them made one.
func (self *scrubConfirms) confirmsOf(value *scrubShareValue, holders []scrubHolder) ([]Id, bool) {
	ids, all := []Id{}, true
	for _, holder := range holders {
		confirm, ok := self.confirmed(holder.id, value)
		if !ok {
			all = false
			continue
		}
		if !slices.Contains(ids, confirm.entryId) {
			ids = append(ids, confirm.entryId)
		}
	}
	slices.SortFunc(ids, Id.Cmp)
	return ids, all
}

// Whether a sweep of value read past every confirmation of ids.
func (self *scrubConfirms) covered(value *scrubShareValue, ids []Id) bool {
	for _, decisionId := range value.redactIds {
		for _, sweep := range self.sweeps[decisionId] {
			if !slices.ContainsFunc(ids, func(id Id) bool { return !sweep.confirmIds[id] }) {
				return true
			}
		}
	}
	return false
}

// Whether a whole scan for value ended since its last round began.
func (self *scrubConfirms) swept(value *scrubShareValue) bool {
	return slices.ContainsFunc(value.redactIds, func(id Id) bool { return len(self.sweeps[id]) != 0 })
}

// How far value's redaction came among holders.
func (self *scrubConfirms) progress(value *scrubShareValue, holders []scrubHolder) *RedactionProgress {
	progress := &RedactionProgress{DeviceCount: len(holders)}
	owed := map[Id]bool{}
	for _, decisionId := range slices.Concat(value.pastIds, value.redactIds) {
		for _, sweep := range self.sweeps[decisionId] {
			progress.PlaceCount = max(progress.PlaceCount, sweep.placeCount)
			progress.ReasoningCount = max(progress.ReasoningCount, sweep.reasoningCount)
			for _, erasureId := range sweep.erasureIds {
				owed[erasureId] = true
			}
		}
	}
	for _, holder := range holders {
		_, confirmed := self.confirmed(holder.id, value)
		waits := !confirmed
		for erasureId := range owed {
			waits = waits || !self.erasures[holder.id][erasureId]
		}
		if waits {
			progress.WaitingFor = append(progress.WaitingFor, RedactionHolder{SidecarId: holder.id, ListFull: !confirmed && self.refused(holder.id, value)})
		}
	}
	ids, all := self.confirmsOf(value, holders)
	progress.swept = self.covered(value, ids)
	progress.Done = all && progress.swept && len(holders) != 0 && len(progress.WaitingFor) == 0
	return progress
}

// Says what a redaction not swept yet waits for beside the confirmations, so the person reads it: a device that may erase,
// where none of holders does; those among them that go on with the search index's part of an erasure of open, its eraser or,
// once that one is gone or may erase no more, each that may, a redaction's first and any other where nothing else is waited
// for; and where nothing is, on a device deviceId that may not rewrite the history itself, those that may, since one of them
// has the rest to do and nobody else can.
func (self *RedactionProgress) waits(open []recordOpenErasure, holders []scrubHolder, deviceId Id) {
	if self.swept {
		return
	}
	admins := slices.DeleteFunc(slices.Clone(holders), func(holder scrubHolder) bool { return !holder.admin })
	self.NoneErases = len(admins) == 0
	goesOn := func(holder scrubHolder, erasure recordOpenErasure) bool {
		return holder.id == erasure.eraserId || !slices.ContainsFunc(admins, func(admin scrubHolder) bool { return admin.id == erasure.eraserId })
	}
	index := func(redaction bool) {
		for _, holder := range admins {
			if slices.ContainsFunc(open, func(erasure recordOpenErasure) bool { return erasure.redaction == redaction && goesOn(holder, erasure) }) &&
				!slices.ContainsFunc(self.WaitingFor, func(waits RedactionHolder) bool { return waits.SidecarId == holder.id }) {
				self.WaitingFor = append(self.WaitingFor, RedactionHolder{SidecarId: holder.id, Indexing: true})
			}
		}
	}
	if index(true); len(self.WaitingFor) == 0 {
		index(false)
	}
	if len(self.WaitingFor) == 0 && !slices.ContainsFunc(admins, func(holder scrubHolder) bool { return holder.id == deviceId }) {
		for _, holder := range admins {
			self.WaitingFor = append(self.WaitingFor, RedactionHolder{SidecarId: holder.id})
		}
	}
}

// The erasures not every holder confirmed yet: the redactions', and those among others.
func (self *scrubConfirms) unconfirmed(holders []scrubHolder, others []Id) []Id {
	ids := []Id{}
	for _, erasureId := range slices.Concat(self.redactions, others) {
		if slices.ContainsFunc(holders, func(holder scrubHolder) bool { return !self.erasures[holder.id][erasureId] }) {
			ids = append(ids, erasureId)
		}
	}
	return ids
}

// What the holder id has still to confirm: one version that redacts each value of applied it has confirmed none of, and
// each erasure a redaction made, those of unread among them; and that its list has no room for each value of refused,
// where it has not said so. Nil for nothing; at most a body's caps, the rest at the next pass.
func (self *scrubConfirms) owes(id Id, applied []*scrubShareValue, unread []Id, refused []*scrubShareValue) *protocol.RedactionConfirmBody {
	limit := DefaultRecordBodySettings().RedactionConfirmCount
	body := &protocol.RedactionConfirmBody{}
	for _, value := range applied {
		if _, confirmed := self.confirmed(id, value); !confirmed && len(value.redactIds) != 0 && len(body.DecisionIds) < limit {
			body.DecisionIds = append(body.DecisionIds, value.redactIds[0].Bytes())
		}
	}
	for _, erasureId := range slices.Concat(self.redactions, unread) {
		if !self.erasures[id][erasureId] && len(body.ErasureIds) < limit {
			body.ErasureIds = append(body.ErasureIds, erasureId.Bytes())
		}
	}
	for _, value := range refused {
		if len(value.redactIds) != 0 && !self.refused(id, value) && len(body.FullIds) < limit {
			body.FullIds = append(body.FullIds, value.redactIds[0].Bytes())
		}
	}
	if len(body.DecisionIds)+len(body.ErasureIds)+len(body.FullIds) == 0 {
		return nil
	}
	slices.SortFunc(body.DecisionIds, bytes.Compare)
	return body
}
