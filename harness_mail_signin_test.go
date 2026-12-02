//go:build !sidecar_http && !js && !ios_extension

package sidecar

// MAILCAL-M13-09: sign-in mail withheld (DESIGN-COMPUTE §23.4, §23.5; Q-MAILCAL-15): the classifier on a synthetic
// corpus of senders' shapes (testdata/calendar/signin/corpus.json), codes and reset, magic and verification links
// classed, a click-tracking link in a message whose subject asks for one among them, and ordinary links, a sign-in page
// that carries no secret among them, not; the withholding's stand-in naming the sender's domain, with the code or link
// masked wherever the sender, subject, header, attachment or invitation it keeps repeats it; local models and A1 and A2
// TEEs getting sign-in mail and AP and none not unless the person allows it; a code a run's later text repeats masked
// however it is spaced; the Harness's tools withholding by the switch, an event's source with them, and a re-render
// withholding as the call did.
// Synthetic values only.

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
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

// A subject asks for a sign-in by its words, whole, however they are hyphenated or spaced; then a click-tracking link in
// the message is a sign-in link, and the stand-in and the masker take it as one.
func TestMailSignInSubjectAsks(t *testing.T) {
	for subject, want := range map[string]bool{"Reset your password": true, "Re: passwords": false, "SIGN\u2011IN to Docs": true,
		"Log  in": true, "Catalog in print": false, "Blogin": false, "Forgotten passwords": false, "登录提醒": true, "Verify your email": true,
		"Verifying things": false, "Confirm your appointment": false, "Confirm your email address": true, "": false} {
		if mailSignInRules.asks(subject) != want {
			t.Errorf("%q asks for a sign-in: %v", subject, !want)
		}
	}
	link := "https://click.mailer.example/ls/click?upn=u001Zq8vT2x"
	asked := MailSignInClassify("Docs <team@docs.example>", "Sign in to Docs", "Open "+link+".", "")
	if asked.Class != MailSignInLink || len(asked.Links) != 1 || asked.Links[0] != link ||
		MailSignInWithhold(asked) != "a sign-in link from docs.example (withheld)" {
		t.Errorf("a tracked link in a message that asks: %+v", asked)
	}
	if masked, any := newMailSignInMasker(asked).Mask("it was " + link); !any || strings.Contains(masked, "upn=") {
		t.Errorf("a repeat of it: %q", masked)
	}
	if plain := MailSignInClassify("Docs <team@docs.example>", "What is new in Docs", "Open "+link+".", ""); plain.Class != MailSignInNone {
		t.Errorf("a tracked link in a message that asks for none: %+v", plain)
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
	// however the code is spaced or punctuated, and the link without its scheme or as HTML writes it
	masker.Add(MailSignInClassify("hello@app.example", "Sign in", "https://app.example/magic?u=7&token=zz9", ""))
	for _, repeat := range []string{"482 913", "482-913", "4 8 2 9 1 3", "**482**-**913**", "code482913is", "(482913)",
		"shop.example/account/password/reset?token=abc", "https://app.example/magic?u=7&amp;token=zz9", "app.example/magic?u=7&token=zz9"} {
		if masked, any := masker.Mask("it says " + repeat + "."); !any || masked != "it says "+mailSignInMask+"." &&
			masked != "it says code"+mailSignInMask+"is." && masked != "it says ("+mailSignInMask+")." && !strings.Contains(masked, mailSignInMask) {
			t.Errorf("a repeat as %q: %q", repeat, masked)
		}
	}
	// another number that holds the code's digits is another number
	for _, other := range []string{"1482913", "4829130"} {
		if masked, any := masker.Mask("order " + other); any {
			t.Errorf("%s masked as %q", other, masked)
		}
	}
	// a code of letters and digits, in either case
	masker.Add(MailSignInClassify("noreply@games.example", "", "Your one-time code: QX7F2K9", ""))
	if masked, any := masker.Mask("use qx7f2k9"); !any || masked != "use "+mailSignInMask {
		t.Errorf("a code in lowercase: %q", masked)
	}
}

// What a withheld message keeps, its sender, subject and time, its header fields, attachments' names and an
// invitation's words, repeats no code or link: a subject that is the code's itself is masked.
func TestMailSignInKeepsNoRepeat(t *testing.T) {
	const link = "https://shop.example/reset?token=s3cr3t"
	entry := &protocol.IndexEntry{From: "482-913 <no-reply@login.service.example>", Subject: "482-913 is your code", Snippet: "Use 482913.",
		OneTimeCode: "482913", Time: 7, Attachments: []*protocol.MailAttachment{{Name: "code-482913.txt", Type: "text/plain", Size: 3}}}
	signIn := MailSignInClassify(entry.GetFrom(), entry.GetSubject(), "Use 482913 or "+link+" to sign in.", entry.GetOneTimeCode())
	if signIn.Class != MailSignInCode || len(signIn.Codes) != 1 || len(signIn.Links) != 1 {
		t.Fatalf("the class %+v", signIn)
	}
	read := &HarnessMailRead{
		MailReadResult: &MailReadResult{Entry: entry, Text: "Use 482913.", Headers: []*MailReadHeader{
			{Name: "Subject", Value: "482-913 is your code"}, {Name: "X-Link", Value: link}},
			Attachments: []*MailReadAttachment{{Name: "code-482913.txt", ByteCount: 3}}},
		Body: "Use 482913 or " + link + " to sign in.", Window: "Use 482913", TotalChars: 60, NextStart: 10,
		Invitation: &CalendarInvitation{Events: []*CalendarInvitationEvent{{Title: "Code 482 913", Location: link, Organizer: "482913"}}},
	}
	before, err := json.Marshal(read)
	if err != nil {
		t.Fatal(err)
	}
	withheldEntry, withheld := MailSignInWithholdEntry(entry, signIn), MailSignInWithholdRead(read, signIn)
	kept, err := json.Marshal([]any{withheldEntry, withheld})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"482913", "482-913", "482 913", "s3cr3t"} {
		if strings.Contains(string(kept), secret) {
			t.Errorf("%q kept: %s", secret, kept)
		}
	}
	if withheldEntry.GetSubject() != mailSignInMask+" is your code" || withheldEntry.GetTime() != 7 ||
		!strings.Contains(withheldEntry.GetFrom(), "no-reply@login.service.example") ||
		withheldEntry.GetSnippet() != "a sign-in code from login.service.example (withheld)" ||
		withheld.Window != withheldEntry.GetSnippet() || withheld.TotalChars != 0 || withheld.NextStart != 0 ||
		withheld.Headers[0].Value != mailSignInMask+" is your code" || withheld.Invitation.Events[0].Title != "Code "+mailSignInMask {
		t.Errorf("kept %s", kept)
	}
	// the read and its entry themselves are not changed
	if after, err := json.Marshal(read); err != nil || string(after) != string(before) {
		t.Errorf("the read changed: %s", after)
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
		mail.deposit(testMailIngestMessage("482913 is your verification code", "Your verification code is 482913."))
		run := newTestHarnessMailRun()
		listed := mustHarnessMail(t)(mail.tools.List(context.Background(), run.env, []byte(`{}`)))
		id := testHarnessMailListed(t, listed).Messages[0].Id
		read := mustHarnessMail(t)(mail.tools.Read(context.Background(), run.env, []byte(`{"id":"`+id+`"}`)))
		withheld := !strings.Contains(read.Text, "482913") && !strings.Contains(listed.Text, "482913")
		if withheld == allow || testHarnessMailRead(t, read).SignIn != string(MailSignInCode) {
			t.Errorf("allow %v: listed %s, read %s", allow, listed.Text, read.Text)
		}
	}
}

// An event that cites a sign-in message is flagged by the message as its run was given it, listed or read, so no title an
// agent tries tells it a code withheld from it; where the person allows sign-in mail, by the message's own words.
func TestMailSignInSourceWithheld(t *testing.T) {
	for _, allow := range []bool{false, true} {
		mail := newTestHarnessMail(t, nil)
		if allow {
			mail.tools.signInMail = func(ctx context.Context) HarnessSignInMail { return HarnessSignInMailAllow }
		}
		mail.deposit(testMailIngestMessage("482-913 is your code", "Your code is 482913."))
		run := newTestHarnessMailRun()
		id := testHarnessMailListed(t, mustHarnessMail(t)(mail.tools.List(context.Background(), run.env, []byte(`{}`)))).Messages[0].Id
		for _, read := range []bool{false, true} {
			if read {
				mustHarnessMail(t)(mail.tools.Read(context.Background(), run.env, []byte(`{"id":"`+id+`"}`)))
			}
			source, ok, err := mail.tools.RunRead(context.Background(), run.env.RunId, id)
			if err != nil || !ok {
				t.Fatalf("read %v: %+v, %v, %v", read, source, ok, err)
			}
			held := source.Sender + "\n" + source.Subject + "\n" + source.Snippet + "\n" + source.Text
			if strings.Contains(source.Text, "482913") != allow || (!allow && strings.Contains(held, "482")) {
				t.Errorf("allow %v, read %v: %q", allow, read, held)
			}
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
