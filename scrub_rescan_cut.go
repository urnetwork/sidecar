//go:build !ios_extension

// The cuts between the pieces of a session part (DESIGN-COMPUTE §24.5), for a rescan (§37.5's versions row; QD-2051): it
// reads the history entry by entry, and a part too large for one entry is cut wherever its bytes ran out, so a value can
// stand half in one piece and half in the next. The two ends at each cut are read once more, joined.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What the current rules find where the two ends meet. What touches an end's far side, where the part goes on, may be a
// fragment, and the piece it is of was looked through by itself.
func (self *scrubRescanCut) candidates(settings *ScrubSettings) []scrubCandidate {
	text := slices.Concat(self.before, self.after)
	return slices.DeleteFunc(scrubFindCandidates(text, false, settings, nil), func(candidate scrubCandidate) bool {
		return candidate.start == 0 && !self.starts || candidate.end == len(text) && !self.ends
	})
}

// reviewMatches for what a rescan found in one body of kind, and for a piece of a session part also for what stands across
// its cuts to the pieces beside it that this device looked through before, held or fetched. False leaves the body to be
// looked through again, and its cuts with it.
func (self *RedactionList) reviewBody(kind RecordKind, where *RedactWhere, body []byte, matches []scrubCandidate) bool {
	piece := &protocol.SessionBlobBody{}
	if kind != RecordKindSessionBlob || proto.Unmarshal(body, piece) != nil || len(piece.GetPartSha256()) != sha256.Size {
		return self.reviewMatches(where, matches)
	}
	whole, settings := self.rescanCutsMet(where, piece)
	for _, cut := range whole {
		matches = append(matches, cut.candidates(settings)...)
	}
	if !self.reviewMatches(where, matches) {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for at, cut := range whole {
		if self.rescanCuts[at] == cut {
			delete(self.rescanCuts, at)
		}
	}
	return true
}

// Keeps piece's ends for its cuts, and answers those cuts that have both ends now.
func (self *RedactionList) rescanCutsMet(where *RedactWhere, piece *protocol.SessionBlobBody) (map[scrubRescanCutKey]*scrubRescanCut, *ScrubSettings) {
	content, index, count := piece.GetContent(), piece.GetIndex(), piece.GetCount()
	at := scrubRescanCutKey{partSha256: [sha256.Size]byte(piece.GetPartSha256()), count: count}
	if where.RunId != nil {
		at.runId = *where.RunId
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	size := min(self.settings.RescanCutByteCount, len(content))
	whole := map[scrubRescanCutKey]*scrubRescanCut{}
	keep := func(after uint32, end func(cut *scrubRescanCut)) {
		at.after = after
		// a cut under review elsewhere keeps the ends it was read with
		cut := scrubRescanCut{}
		if held := self.rescanCuts[at]; held != nil {
			cut = *held
		}
		end(&cut)
		if self.rescanCuts == nil {
			self.rescanCuts = map[scrubRescanCutKey]*scrubRescanCut{}
		}
		self.rescanCuts[at] = &cut
		if cut.before != nil && cut.after != nil {
			whole[at] = &cut
		}
	}
	if 0 < size && 0 < index {
		keep(index, func(cut *scrubRescanCut) {
			cut.after, cut.ends = bytes.Clone(content[:size]), index+1 == count && size == len(content)
		})
	}
	if 0 < size && index+1 < count {
		keep(index+1, func(cut *scrubRescanCut) {
			cut.before, cut.starts = bytes.Clone(content[len(content)-size:]), index == 0 && size == len(content)
		})
	}
	return whole, self.settings
}
