//go:build !ios_extension

package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// What a card says of a recovery (ApprovalRecoveryMeanings): whose code it was, what becomes of it and who can stop it,
// and from when its device can get in. An admission's card stops nothing, so it tells nobody to.
func TestApprovalRecoveryMeanings(t *testing.T) {
	const at = 1_798_074_123_000
	const window, admission = SidecarApprovalRecoveryWindow, SidecarApprovalAdmission
	const mine, ask, from = ApprovalNoteDoesRecoverMine, ApprovalNoteDoesRecoverAsk, ApprovalNoteDoesRecoverFrom
	for _, each := range []struct {
		what   string
		kind   string
		stopBy string
		alone  bool
		at     int64
		mine   bool
		ids    []string
	}{
		{what: "an Owner's", kind: window, stopBy: SidecarStopByOwner, alone: true, at: at, ids: []string{ask, ApprovalNoteDoesRecoverOwner, from}},
		{what: "the reader's own", kind: window, stopBy: SidecarStopByOwner, alone: true, at: at, mine: true, ids: []string{mine, ApprovalNoteDoesRecoverOwner, from}},
		{what: "an Owner's that a later one overtook", kind: window, stopBy: SidecarStopByOwner, at: at, ids: []string{ask, ApprovalNoteDoesRecoverCosign, from}},
		{what: "an Admin's", kind: window, stopBy: SidecarStopByAdmin, at: at, ids: []string{ask, ApprovalNoteDoesRecoverSigned, from}},
		{what: "one from before the time", kind: window, stopBy: SidecarStopByAdmin, ids: []string{ApprovalNoteDoesRecoverSigned}},
		{what: "one from before all of it", kind: window},
		{what: "its admission", kind: admission, at: at, ids: []string{ask, from}},
		{what: "the reader's own admission", kind: admission, at: at, mine: true, ids: []string{from}},
		{what: "an admission without a recovery", kind: admission},
		{what: "another kind", kind: SidecarApprovalAdmissionAlarm, stopBy: SidecarStopByAdmin, at: at},
	} {
		notes := ApprovalRecoveryMeanings(each.kind, each.stopBy, each.alone, each.at, each.mine)
		ids := []string{}
		for _, note := range notes {
			ids = append(ids, note.Id)
		}
		if !slices.Equal(ids, each.ids) || !approvalNotesWorded(notes, nil) {
			t.Errorf("%s says %q, want %q", each.what, ids, each.ids)
		}
		if each.at == 0 || len(notes) == 0 {
			continue
		}
		last := notes[len(notes)-1]
		if len(last.Values) != 1 || last.Values[0].Kind != ApprovalValueTime || last.Values[0].Number != at || !strings.Contains(last.Text, "2026-12-24T01:02:03Z") {
			t.Errorf("%s: its time is %+v, %q", each.what, last.Values, last.Text)
		}
	}
}
