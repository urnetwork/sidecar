//go:build !ios_extension && !sidecar_http && !js

// Reopen the private installation through the same enrolled control fixture.
package sidecar

import "testing"

// A replaced writer, session, seal or review requires another visible offer. The conversation that an offer opened goes on
// through its own turns, and no further than that start of the import.
func TestImportTalkCurrentReview(t *testing.T) {
	s, f := testImportLive(t, nil)
	rows, err := s.InstalledPacks(t.Context(), "")
	if err != nil || len(rows) != 1 || rows[0].Live == nil || rows[0].Live.TalkReview == nil {
		t.Fatal("missing offer", err)
	}
	req := ProgramImportTalk{Input: rows[0].Reference.Name, Session: rows[0].Live.TalkSession, Review: *rows[0].Live.TalkReview}
	state, model, err := s.reviewedImportTalk(t.Context(), req)
	if err != nil || state.binding != f.active.binding || model != rows[0].Reference.Fields.Model {
		t.Fatal("current review refused", err)
	}
	saved := f.active
	for name, change := range map[string]struct {
		edit func(*programImportState)
		// The conversation it opened goes on: a turn began or ended, and nothing else.
		goesOn bool
	}{
		"nothing":         {edit: func(*programImportState) {}, goesOn: true},
		"a new revision":  {edit: func(s *programImportState) { s.binding.Revision = NewId() }, goesOn: true},
		"a turn":          {edit: func(s *programImportState) { s.binding.Phase, s.binding.Revision = "running", NewId() }, goesOn: true},
		"a rest":          {edit: func(s *programImportState) { s.binding.Phase, s.binding.Revision = "ready", NewId() }, goesOn: true},
		"another start":   {edit: func(s *programImportState) { s.binding.Incarnation++ }},
		"another member":  {edit: func(s *programImportState) { s.binding.MemberId = NewId() }},
		"another agent":   {edit: func(s *programImportState) { s.binding.AgentId = NewId() }},
		"a stop":          {edit: func(s *programImportState) { s.binding.Phase = "stopped" }},
		"another session": {edit: func(s *programImportState) { s.session = NewId() }},
		"another name":    {edit: func(s *programImportState) { s.agentName = "other" }},
		"no certainty":    {edit: func(s *programImportState) { s.uncertain = true }},
	} {
		f.active = saved
		change.edit(&f.active)
		if _, _, err := s.reviewedImportTalk(t.Context(), req); (err == nil) != (change.goesOn && f.active.binding == saved.binding) {
			t.Errorf("%s: the earlier offer opens Talk: %v", name, err)
		}
		now, talks, err := s.openedImportTalk(t.Context(), req)
		if goesOn := err == nil && talks == model && state.binding.sameStart(now.binding); goesOn != change.goesOn {
			t.Errorf("%s: the conversation goes on: %t, %v", name, goesOn, err)
		}
	}
	f.active = saved
	// what the conversation's own turn holds or spends opens nothing new, and closes nothing: the next turn is asked for
	bill := f.bill
	limit := rows[0].Live.Budget.LimitNanoUsd
	for name, spend := range map[string]func(){
		"a call under way holds the rest of the month": func() { f.bill.HeldNanoUsd = limit },
		"the month is spent":                           func() { f.bill.ModelNanoUsd = &limit },
	} {
		f.bill = bill
		spend()
		if _, _, err := s.reviewedImportTalk(t.Context(), req); err == nil {
			t.Errorf("%s: Talk opens", name)
		}
		if now, _, err := s.openedImportTalk(t.Context(), req); err != nil || !state.binding.sameStart(now.binding) {
			t.Errorf("%s: the open conversation ended: %v", name, err)
		}
	}
	f.bill = bill
	f.config["agent/config"] = []byte("changed")
	if _, _, err := s.reviewedImportTalk(t.Context(), req); err == nil || f.applied != 0 {
		t.Fatal("changed configuration or implicit write", err)
	}
	if _, _, err := s.openedImportTalk(t.Context(), req); err == nil {
		t.Fatal("a conversation outlived the configuration it was opened under")
	}
}
