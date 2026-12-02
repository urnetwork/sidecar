//go:build !sidecar_http && !js && !ios_extension

package sidecar

// MAILCAL-M13-09: sign-in mail withheld (DESIGN-COMPUTE §23.4, §23.5; Q-MAILCAL-15): the classifier on a synthetic
// corpus of senders' shapes (testdata/calendar/signin/corpus.json), codes and reset, magic and verification links
// classed and ordinary links not; the withholding's stand-in naming the sender's domain; local models and A1 and A2
// TEEs getting sign-in mail and AP and none not unless the person allows it; a code a run's later text repeats masked;
// the Harness's tools withholding by the switch, and a re-render withholding as the call did. Synthetic values only.

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// One message of the corpus and its class.
type testMailSignInCase struct {
	From    string `json:"from"`
	Subject string `json:"subject"`
	Text    string `json:"text"`
	Class   string `json:"class"`
}

// The corpus.
func testMailSignInCorpus(t *testing.T) []*testMailSignInCase {
	t.Helper()
	data, err := os.ReadFile("testdata/calendar/signin/corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	corpus := &struct {
		Messages []*testMailSignInCase `json:"messages"`
	}{}
	if err := json.Unmarshal(data, corpus); err != nil {
		t.Fatal(err)
	}
	return corpus.Messages
}

// Codes, reset, magic and verification links from synthetic senders' shapes are classed; ordinary links, an order
// number, a time and an unsubscribe confirmation are not.
func TestMailSignInCorpus(t *testing.T) {
	for _, c := range testMailSignInCorpus(t) {
		signIn := MailSignInClassify(c.From, c.Subject, c.Text, "")
		if string(signIn.Class) != strings.TrimPrefix(c.Class, "none") {
			t.Errorf("%q from %q: class %q, want %q", c.Subject, c.From, signIn.Class, c.Class)
		}
		if signIn.Class != MailSignInNone && (signIn.Domain == "" || len(signIn.Codes)+len(signIn.Links) == 0) {
			t.Errorf("%q: %+v", c.Subject, signIn)
		}
	}
	// the index entry's code alone classes a message
	if MailSignInClassify("x@id.example", "Hi", "", "771204").Class != MailSignInCode {
		t.Error("the entry's code did not class the message")
	}
}

// For AP and none, unless the person allows it, the snippet and text become the stand-in naming the sender's domain.
func TestMailSignInWithheldForApAndNone(t *testing.T) {
	signIn := MailSignInClassify("Service <no-reply@login.service.example>", "Your code", "Your code is 482913.", "")
	for _, label := range []ComputeLabel{ComputeLabelAp, ComputeLabelNone, ComputeLabel("unknown")} {
		if MailSignInModelGets(label, HarnessSignInMailWithhold) {
			t.Errorf("%s gets sign-in mail by default", label)
		}
	}
	if standIn := MailSignInWithhold(signIn); standIn != "a sign-in code from login.service.example (withheld)" {
		t.Errorf("the stand-in %q", standIn)
	}
	link := MailSignInClassify("Shop <hello@shop.example>", "Reset", "https://shop.example/account/password/reset?token=t", "")
	if standIn := MailSignInWithhold(link); standIn != "a sign-in link from shop.example (withheld)" {
		t.Errorf("the link's stand-in %q", standIn)
	}
	if MailSignInWithhold(MailSignInClassify("a@b.example", "Hi", "No code here.", "")) != "" {
		t.Error("ordinary mail withheld")
	}
}

// A local model and an A1 or A2 TEE get sign-in mail whatever the switch.
func TestMailSignInShownToLocalAndA1(t *testing.T) {
	for _, label := range []ComputeLabel{ComputeLabelLocal, ComputeLabelA1, ComputeLabelA2} {
		if !MailSignInModelGets(label, HarnessSignInMailWithhold) {
			t.Errorf("%s does not get sign-in mail", label)
		}
	}
}

// A code a local model repeated is masked in the run's later text before it reaches a model that may not read it.
func TestMailSignInMaskRepeats(t *testing.T) {
	masker := &MailSignInMasker{}
	masker.Add(MailSignInClassify("no-reply@login.service.example", "Code", "Your code is 482913.", ""))
	masker.Add(MailSignInClassify("hello@shop.example", "Reset", "https://shop.example/account/password/reset?token=abc", ""))
	answer := "Your code is 482913 and the reset link is https://shop.example/account/password/reset?token=abc."
	masked, any := masker.Mask(answer)
	if !any || strings.Contains(masked, "482913") || strings.Contains(masked, "token=abc") {
		t.Errorf("masked %q", masked)
	}
	if plain, any := masker.Mask("Nothing to mask."); any || plain != "Nothing to mask." {
		t.Errorf("masked ordinary text %q", plain)
	}
}

// The person's switch, allow, lets sign-in mail go wherever the run's model goes: the Harness's tools then withhold
// nothing, and by default they withhold.
func TestMailSignInAllowSwitch(t *testing.T) {
	if !MailSignInModelGets(ComputeLabelNone, HarnessSignInMailAllow) || !MailSignInModelGets(ComputeLabelAp, HarnessSignInMailAllow) {
		t.Error("allow does not let sign-in mail go")
	}
	for _, allow := range []bool{false, true} {
		mail := newTestHarnessMail(t, nil)
		if allow {
			mail.tools.signInMail = func(ctx context.Context) HarnessSignInMail { return HarnessSignInMailAllow }
		}
		mail.deposit(testMailIngestMessage("Your verification code", "Your verification code is 482913."))
		run := newTestHarnessMailRun()
		listed := testHarnessMailListed(t, mustHarnessMail(t)(mail.tools.List(context.Background(), run.env, []byte(`{}`))))
		read := testHarnessMailRead(t, mustHarnessMail(t)(mail.tools.Read(context.Background(), run.env, []byte(`{"id":"`+listed.Messages[0].Id+`"}`))))
		withheld := !strings.Contains(read.Text, "482913") && !strings.Contains(listed.Messages[0].Snippet, "482913")
		if withheld == allow || read.SignIn != string(MailSignInCode) {
			t.Errorf("allow %v: listed %q, read %q", allow, listed.Messages[0].Snippet, read.Text)
		}
	}
}

// A call that withheld re-renders withheld, whatever the switch says at the rebuild, so the rebuild matches the call.
func TestMailSignInRebuildMatches(t *testing.T) {
	mail := newTestHarnessMail(t, nil)
	mail.deposit(testMailIngestMessage("Your verification code", "Your verification code is 482913."))
	run := newTestHarnessMailRun()
	id := testHarnessMailListed(t, mustHarnessMail(t)(mail.tools.List(context.Background(), run.env, []byte(`{}`)))).Messages[0].Id
	result := mustHarnessMail(t)(mail.tools.Read(context.Background(), run.env, []byte(`{"id":"`+id+`"}`)))
	details := &harnessMailDetails{}
	if err := json.Unmarshal(result.Details, details); err != nil || !details.MailReference.SignInWithheld {
		t.Fatalf("the reference: %s", result.Details)
	}
	// the person allows sign-in mail after the call: the rebuild still renders what the call sent
	mail.tools.signInMail = func(ctx context.Context) HarnessSignInMail { return HarnessSignInMailAllow }
	text, err := NewHarnessMailRerender(mail.tools).Restore(context.Background(), &SessionMailReference{RepoId: mail.mailboxId,
		MessageIds: []string{id}, Start: details.MailReference.Start, MaxChars: details.MailReference.MaxChars, SignInWithheld: true})
	if err != nil || text != result.Text || strings.Contains(text, "482913") {
		t.Fatalf("the rebuild: %v\n%s\nwant\n%s", err, text, result.Text)
	}
}
