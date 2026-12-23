//go:build !ios_extension && !sidecar_http && !js

// Reopen the private installation through the same enrolled control fixture.
package sidecar

import "testing"

// A replaced writer, session, seal or review requires another visible offer.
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
	// the import begins to work on what its person said there, and rests again
	for _, phase := range []string{"running", "ready"} {
		f.active.binding.Phase = phase
		if working, _, err := s.reviewedImportTalk(t.Context(), req); err != nil || working.binding.talk() != saved.binding.talk() {
			t.Fatalf("the Talk ended as its import was %s: %v", phase, err)
		}
	}
	for _, change := range []func(*programImportState){
		func(s *programImportState) { s.binding.Incarnation++ },
		func(s *programImportState) { s.binding.Revision = NewId() },
		func(s *programImportState) { s.binding.MemberId = NewId() },
		func(s *programImportState) { s.binding.AgentId = NewId() },
		func(s *programImportState) { s.binding.Phase = "stopped" },
		func(s *programImportState) { s.session = NewId() },
		func(s *programImportState) { s.agentName = "other" },
		func(s *programImportState) { s.uncertain = true },
	} {
		f.active = saved
		change(&f.active)
		if _, _, err := s.reviewedImportTalk(t.Context(), req); err == nil {
			t.Fatal("an earlier offer survived a replacement")
		}
	}
	f.active = saved
	f.config["agent/config"] = []byte("changed")
	if _, _, err := s.reviewedImportTalk(t.Context(), req); err == nil || f.applied != 0 {
		t.Fatal("changed configuration or implicit write", err)
	}
}
