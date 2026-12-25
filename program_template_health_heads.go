//go:build !ios_extension && !sidecar_http

// A sealed snapshot of authenticated chain heads for *one* vault. It
// makes no ordering claim between independent devices or their pushes.
package sidecar

import (
	"maps"
	"slices"
)

// The writer's signed sequence and leaf, or the empty chain of an
// authorized writer that has never published. Zero is never a wildcard.
type templateHealthHead struct {
	WriterId Id            `json:"writer_id"`
	Sequence uint64        `json:"sequence"`
	Leaf     ProgramSha256 `json:"leaf"`
}

// Keep one strictly ordered head per writer in the canonical private body.
func (self *templateHealthOrigin) validHeads() bool {
	if len(self.Heads) == 0 {
		return false
	}
	var previous Id
	for _, head := range self.Heads {
		if previous.Cmp(head.WriterId) >= 0 || (head.Sequence == 0) != (head.Leaf == (ProgramSha256{})) {
			return false
		}
		previous = head.WriterId
	}
	return true
}

// Resolve the complete authenticated writer set independently from the
// stored observation. This includes surviving chains of former writers.
// The value is whether the writer keeps a stream here at auth: the others,
// a sidecar that only deposits among them, are here for a chain they have.
// pins are every writer's, as viewPinned reads them.
func templateHealthWriters(log *recordReadLog, pins *recordPins, auth RecordAuthView) (map[Id]bool, error) {
	config, ok := auth.(*configRecordAuth)
	if !ok || config == nil || config.state == nil || log == nil || !log.complete ||
		!programDefinitionChainsComplete(log, pins) || log.pinIndex != nil && log.pinIndex.retainedGap {
		return nil, ErrProgramStandingHistoryUnproved
	}
	writers := map[Id]bool{}
	for _, id := range config.state.SidecarIds() {
		if auth.Writes(log.logId, id) {
			writers[id] = true
		}
	}
	for id, pin := range pins.writerHeads {
		if pin.Seq == 0 {
			continue
		}
		if chain := log.writerChains[id]; chain == nil || chain.seqLeafs[pin.Seq] != pin.Leaf {
			return nil, ErrProgramStandingHistoryUnproved
		}
		// A writer admitted only after this pin is not a member of the old
		// view. Its entries still cannot alter or fill an old prefix.
		if _, found := writers[id]; !found && len(auth.IdentityKey(id)) != 0 {
			writers[id] = false
		}
	}
	return writers, nil
}

// At append capture every signed head in one synchronized reader view.
func templateHealthHeads(log *recordReadLog, pins *recordPins, auth RecordAuthView) ([]templateHealthHead, error) {
	writers, err := templateHealthWriters(log, pins, auth)
	if err != nil {
		return nil, err
	}
	ids := slices.SortedFunc(maps.Keys(writers), func(a, b Id) int { return a.Cmp(b) })
	var heads []templateHealthHead
	for _, id := range ids {
		head := pins.writerHeads[id]
		heads = append(heads, templateHealthHead{WriterId: id, Sequence: head.Seq, Leaf: head.Leaf})
	}
	return heads, nil
}

// Resolve each historical leaf against its independently authenticated
// chain. A later signed suffix is allowed. The observation itself must
// immediately extend the named runner head. A writer without a stream of its
// own may be missing: its first entry can follow the observation, which then
// says as little about it as an earlier head would.
func (self *templateHealthOrigin) provesHeads(log *recordReadLog, writers map[Id]bool, entry *RecordReadEntry) bool {
	if self == nil || !self.validHeads() || entry == nil || entry.Header == nil || entry.Header.Header == nil {
		return false
	}
	header := entry.Header.Header
	runner := recordIdOf(header.GetWriterSidecarId())
	found, missing := false, maps.Clone(writers)
	for _, head := range self.Heads {
		if _, known := writers[head.WriterId]; !known {
			return false
		}
		delete(missing, head.WriterId)
		chain := log.writerChains[head.WriterId]
		if head.Sequence != 0 && (chain == nil || head.Sequence > chain.head || chain.seqLeafs[head.Sequence] != head.Leaf || chain.forkedLeafs[head.Leaf]) {
			return false
		}
		if head.WriterId == runner {
			if header.GetSeq() == 0 || header.GetSeq()-1 != head.Sequence || len(header.GetPrevSha256()) != len(head.Leaf) ||
				ProgramSha256(header.GetPrevSha256()) != head.Leaf {
				return false
			}
			found = true
		}
	}
	for _, streams := range missing {
		if streams {
			return false
		}
	}
	return found
}

// Membership depends on the sequence of this writer alone.
func (self *templateHealthOrigin) contains(position templateHealthPosition) bool {
	index, found := slices.BinarySearchFunc(self.Heads, position.writer, func(head templateHealthHead, id Id) int { return head.WriterId.Cmp(id) })
	return found && position.sequence != 0 && position.sequence <= self.Heads[index].Sequence
}
