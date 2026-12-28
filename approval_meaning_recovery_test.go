//go:build !ios_extension

package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// What a card says of a recovery (ApprovalRecovery): whose code it was, what becomes of it and who can stop it,
// and from when its device can get in. An admission's card stops nothing, so it tells nobody to.
func TestApprovalRecoveryMeanings(t *testing.T) {
	const at = 1_798_074_123_000
	const window, admission = SidecarApprovalRecoveryWindow, SidecarApprovalAdmission
	const mine, ask, from = ApprovalNoteDoesRecoverMine, ApprovalNoteDoesRecoverAsk, ApprovalNoteDoesRecoverFrom
	for _, each := range []struct {
		what string
		ApprovalRecovery
		ids []string
	}{
		{what: "an Owner's", ApprovalRecovery: ApprovalRecovery{Kind: window, StopBy: SidecarStopByOwner, Alone: true, ActivatesAfterMs: at}, ids: []string{ask, ApprovalNoteDoesRecoverOwner, from}},
		{what: "the reader's own", ApprovalRecovery: ApprovalRecovery{Kind: window, StopBy: SidecarStopByOwner, Alone: true, ActivatesAfterMs: at, Mine: true}, ids: []string{mine, ApprovalNoteDoesRecoverOwner, from}},
		{what: "the reader's own on a device that the same code let in", ApprovalRecovery: ApprovalRecovery{Kind: window, StopBy: SidecarStopByOwner, Alone: true, DenyAsksSignature: true, ActivatesAfterMs: at, Mine: true}, ids: []string{mine, ApprovalNoteDoesRecoverSameCode, from}},
		{what: "an Owner's that a later one overtook", ApprovalRecovery: ApprovalRecovery{Kind: window, StopBy: SidecarStopByOwner, ActivatesAfterMs: at}, ids: []string{ask, ApprovalNoteDoesRecoverCosign, from}},
		{what: "an Admin's", ApprovalRecovery: ApprovalRecovery{Kind: window, StopBy: SidecarStopByAdmin, ActivatesAfterMs: at}, ids: []string{ask, ApprovalNoteDoesRecoverSigned, from}},
		{what: "one from before the time", ApprovalRecovery: ApprovalRecovery{Kind: window, StopBy: SidecarStopByAdmin}, ids: []string{ApprovalNoteDoesRecoverSigned}},
		{what: "one from before all of it", ApprovalRecovery: ApprovalRecovery{Kind: window}},
		{what: "its admission", ApprovalRecovery: ApprovalRecovery{Kind: admission, ActivatesAfterMs: at}, ids: []string{ask, from}},
		{what: "the reader's own admission", ApprovalRecovery: ApprovalRecovery{Kind: admission, ActivatesAfterMs: at, Mine: true}, ids: []string{from}},
		{what: "an admission without a recovery", ApprovalRecovery: ApprovalRecovery{Kind: admission}},
		{what: "one that this device refuses", ApprovalRecovery: ApprovalRecovery{Kind: SidecarApprovalRecoveryUnseen, Refused: true}, ids: []string{ApprovalNoteDoesRecoverRefused}},
		{what: "one that stands", ApprovalRecovery: ApprovalRecovery{Kind: SidecarApprovalRecoveryUnseen}},
		{what: "another kind", ApprovalRecovery: ApprovalRecovery{Kind: SidecarApprovalAdmissionAlarm, StopBy: SidecarStopByAdmin, ActivatesAfterMs: at}},
	} {
		notes := each.Meanings()
		ids := []string{}
		for _, note := range notes {
			ids = append(ids, note.Id)
		}
		if !slices.Equal(ids, each.ids) || !approvalNotesWorded(notes, nil) {
			t.Errorf("%s says %q, want %q", each.what, ids, each.ids)
		}
		if each.ActivatesAfterMs == 0 || len(notes) == 0 {
			continue
		}
		last := notes[len(notes)-1]
		if len(last.Values) != 1 || last.Values[0].Kind != ApprovalValueTime || last.Values[0].Number != at || !strings.Contains(last.Text, "2026-12-24T01:02:03Z") {
			t.Errorf("%s: its time is %+v, %q", each.what, last.Values, last.Text)
		}
	}
}
