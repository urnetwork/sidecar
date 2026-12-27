//go:build (unix || windows) && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// An attached harness's words, redacted whole before they are cut.

import (
	"crypto/rand"
	"strings"
	"testing"
)

// An attached harness's words are redacted whole before they are cut (DESIGN-COMPUTE §37.8's cut row): of a value across
// the cut the beginning alone would show, both where the text is past its bound and where its message is.
func TestAttachedResultIsCheckedBeforeItIsCut(t *testing.T) {
	bound := DefaultSkillSettings().BodyByteCount
	half := bound * 7 / 16
	list := newTestRedactionList(t, nil, 87)
	check, err := NewScrubLiveCheck(func() *RedactionList { return list }, nil, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := list.Redact([]byte(testScrubCutHidden)); err != nil {
		t.Fatal(err)
	}
	for name, words := range map[string]string{
		"past its bound": testScrubCutText(bound - 8),
		// each character takes two bytes in the message, so the whole of it fits only at half its length
		"past its message": strings.Repeat(`"`, half-9) + " " + testScrubCutHidden + " " + strings.Repeat(`"`, half-len(testScrubCutHidden)+7),
	} {
		for _, limited := range []bool{false, true} {
			d := newTestAttachedDispatch(t)
			d.local.redact = func(text string) string { return check.RedactText(text, nil, nil, nil) }
			if err := d.host.publish(t.Context()); err != nil {
				t.Fatal(err)
			}
			task := d.next(t, true)
			if task == nil {
				t.Fatal("missing delivery")
			}
			text, limit := words, ""
			if limited {
				text, limit = "stopped", words
			}
			if err := d.host.EndTurn(t.Context(), d.relay, "session", task.Thread, text, "failed", limit); err != nil {
				t.Fatal(err)
			}
			d.host.pollNewSessions(t.Context(), d.session)
			thread, err := d.sender.agents.Thread(t.Context(), d.sent.RepoId, d.sent.Message.Thread)
			if err != nil {
				t.Fatal(err)
			}
			run := thread.Messages[len(thread.Messages)-1].Message.Run
			if run == nil || run.Op != "result" || run.Text == nil {
				t.Fatalf("%s: the thread ends with %+v", name, run)
			}
			shown := *run.Text
			if limited {
				shown = run.Limit
			}
			// the cut falls inside the marker that stands for the value
			end := shown[max(0, len(shown)-10):]
			if part := testRgPartOf(shown, testScrubCutHidden); part != "" || !strings.Contains(end, " [RED") || bound < len(shown) {
				t.Errorf("%s: %d bytes that end with %q show %q of the value", name, len(shown), end, part)
			}
		}
	}
}
