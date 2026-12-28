//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"slices"
	"testing"
	"time"
)

// The sentence before the yes, for one and for several, of the person's own and of somebody else's.
func TestSignsOutSentences(t *testing.T) {
	day := time.Date(2026, time.September, 12, 12, 0, 0, 0, time.Local).UnixMilli()
	firefox := SidecarSignedOutBrowser{SidecarId: NewId(), Name: "Firefox on\u202e Linux", LastUseMs: day}
	unnamed := SidecarSignedOutBrowser{SidecarId: NewId(), LastUseMs: day}
	start := unnamed.SidecarId.String()[:8]
	for _, each := range []struct {
		signsOut *SidecarSignsOut
		id       string
		text     string
		lines    []string
	}{
		{signsOut: &SidecarSignsOut{Browsers: []SidecarSignedOutBrowser{firefox}, Days: 90, Mine: true}, id: ApprovalNoteSignsOutBrowser,
			text: "This also signs out Firefox on Linux, last used on 12 September 2026.", lines: nil},
		{signsOut: &SidecarSignsOut{Browsers: []SidecarSignedOutBrowser{firefox, unnamed, unnamed}, Days: 90, Mine: true}, id: ApprovalNoteSignsOutBrowsers,
			text:  "This also signs out 3 browsers you haven't used for 90 days.",
			lines: []string{"Firefox on Linux, last used on 12 September 2026", start + ", last used on 12 September 2026", start + ", last used on 12 September 2026"}},
		{signsOut: &SidecarSignsOut{Browsers: []SidecarSignedOutBrowser{unnamed}, Days: 90}, id: ApprovalNoteSignsOutTheirBrowser,
			text: "This also signs out their browser " + start + ", last used on 12 September 2026.", lines: nil},
		{signsOut: &SidecarSignsOut{Browsers: []SidecarSignedOutBrowser{unnamed, unnamed}, Days: 30}, id: ApprovalNoteSignsOutTheirBrowsers,
			text:  "This also signs out 2 browsers they haven't used for 30 days.",
			lines: []string{start + ", last used on 12 September 2026", start + ", last used on 12 September 2026"}},
	} {
		note := each.signsOut.Note()
		if note.Id != each.id || note.Text != each.text || len(note.Values) != 2 || !slices.Equal(each.signsOut.Lines(), each.lines) {
			t.Errorf("%s says %q, %v", note.Id, note.Text, each.signsOut.Lines())
		}
	}
	for _, none := range []*SidecarSignsOut{nil, {Days: 90}} {
		if none.Note() != nil || len(none.Lines()) != 0 || len(none.Ids()) != 0 {
			t.Errorf("nobody signed out says %+v", none.Note())
		}
	}
	if ids := testApprovalConstants(t, "approval_signs_out.go", "ApprovalNote"); len(ids) != len(approvalSignsOutSentences) {
		t.Errorf("%d ids with %d sentences", len(ids), len(approvalSignsOutSentences))
	}
}
