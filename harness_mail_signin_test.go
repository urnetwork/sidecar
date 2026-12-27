//go:build !sidecar_http && !js && !ios_extension

package sidecar

// MAILCAL-M13-09: sign-in mail withheld (DESIGN-COMPUTE §23.4, §23.5; Q-MAILCAL-15): the classifier on a synthetic
// corpus of senders' shapes (testdata/calendar/signin/corpus.json), codes and reset, magic and verification links
// classed, a click-tracking link in a message whose subject asks for one among them, and ordinary links, a sign-in page
// that carries no secret among them, not; the withholding's stand-in naming the sender's domain, with the code or link
// masked wherever the sender, subject, header, attachment or invitation it keeps repeats it, a code however it is spaced;
// one switch for every model (QD-1630), withhold unless the person allows it; the Harness's tools withholding by it, and
// an event's source with them. No rebuild re-renders a read, so none withholds again (QD-1631).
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
	if masked, any := newMailSignInMasker(asked).mask("it was " + link); !any || strings.Contains(masked, "upn=") {
		t.Errorf("a repeat of it: %q", masked)
	}
	if plain := MailSignInClassify("Docs <team@docs.example>", "What is new in Docs", "Open "+link+".", ""); plain.Class != MailSignInNone {
		t.Errorf("a tracked link in a message that asks for none: %+v", plain)
	}
}

// For every model, unless the person allows it, the snippet and text become the stand-in naming the sender's domain:
// the tools read the switch alone, never the run's model, and only allow lets sign-in mail go.
func TestMailSignInWithheldFromEveryModel(t *testing.T) {
	mail := newTestHarnessMail(t, nil)
	for mode, withholds := range map[HarnessSignInMail]bool{HarnessSignInMailWithhold: true, "": true, "sometimes": true, HarnessSignInMailAllow: false} {
		mail.tools.signInMail = func(ctx context.Context) HarnessSignInMail { return mode }
		if mail.tools.withholds(context.Background()) != withholds {
			t.Errorf("sign_in_mail %q withholds %v", mode, !withholds)
		}
	}
	signIn := MailSignInClassify("Service <no-reply@login.service.example>", "Your code", "Your code is 482913.", "")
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

// A sign-in message's code and link are masked wherever what the withholding keeps of that message repeats them: a code
// however its characters are spaced or punctuated, in either case, a link whole, without its scheme or as HTML writes
// it; a number that holds the code's digits is another number, and ordinary text stands.
func TestMailSignInMaskInItsMessage(t *testing.T) {
	code := newMailSignInMasker(MailSignInClassify("no-reply@login.service.example", "Code", "Your code is 482913.", ""))
	for _, repeat := range []string{"482913", "482 913", "482-913", "4 8 2 9 1 3", "**482**-**913**", "code482913is", "(482913)"} {
		if masked, any := code.mask("it says " + repeat + "."); !any || strings.Contains(masked, "482") || !strings.Contains(masked, mailSignInMask) {
			t.Errorf("the code as %q: %q", repeat, masked)
		}
	}
	for _, other := range []string{"1482913", "4829130"} {
		if masked, any := code.mask("order " + other); any {
			t.Errorf("%s masked as %q", other, masked)
		}
	}
	if plain, any := code.mask("Nothing to mask."); any || plain != "Nothing to mask." {
		t.Errorf("masked ordinary text %q", plain)
	}
	link := newMailSignInMasker(MailSignInClassify("hello@app.example", "Sign in", "https://app.example/magic?u=7&token=zz9", ""))
	for _, repeat := range []string{"https://app.example/magic?u=7&token=zz9", "app.example/magic?u=7&token=zz9",
		"https://app.example/magic?u=7&amp;token=zz9"} {
		if masked, any := link.mask("it says " + repeat + "."); !any || masked != "it says "+mailSignInMask+"." {
			t.Errorf("the link as %q: %q", repeat, masked)
		}
	}
	// a code of letters and digits, in either case
	mixed := newMailSignInMasker(MailSignInClassify("noreply@games.example", "", "Your one-time code: QX7F2K9", ""))
	if masked, any := mixed.mask("use qx7f2k9"); !any || masked != "use "+mailSignInMask {
		t.Errorf("a code in lowercase: %q", masked)
	}
	// one message's masker holds nothing of another's
	if masked, any := code.mask("use qx7f2k9 at app.example/magic?u=7&token=zz9"); any {
		t.Errorf("another message's code or link masked: %q", masked)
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

// A message whose subject says it brings a code is withheld where its text shows the code with no code word beside it,
// opening with it or far below a greeting: mail_list's and mail_read's results hold no digit of it, and an event's
// source neither. A message whose subject brings none keeps its numbers.
func TestMailSignInCodeItsSubjectBrings(t *testing.T) {
	greeting := "Hello Dana,\n\nSomebody, we hope you, is signing in to Example from a new phone in Lisbon, Portugal. To let them " +
		"in, type the number below on the page you opened:\n\n"
	for _, c := range []struct {
		subject string
		body    string
		shown   string
		class   MailSignInClass
	}{
		{subject: "Your verification code", body: "482913\n\nIt expires in 10 minutes.", class: MailSignInCode},
		{subject: "Your Example sign-in code", body: greeting + "482 913\n\nExample, 1 Harbor Way", class: MailSignInCode},
		{subject: "Ferry crossings", body: greeting + "482 913\n", shown: "482 913"},
	} {
		mail := newTestHarnessMail(t, nil)
		mail.deposit(testMailIngestMessage(c.subject, c.body))
		run := newTestHarnessMailRun()
		listed := mustHarnessMail(t)(mail.tools.List(context.Background(), run.env, []byte(`{}`)))
		entry := testHarnessMailListed(t, listed).Messages[0]
		id := entry.Id
		read := testHarnessMailRead(t, mustHarnessMail(t)(mail.tools.Read(context.Background(), run.env, []byte(`{"id":"`+id+`"}`))))
		if read.SignIn != string(c.class) {
			t.Errorf("%q read as %q, want %q", c.subject, read.SignIn, c.class)
		}
		source, ok, err := mail.tools.RunRead(context.Background(), run.env.RunId, id)
		if err != nil || !ok {
			t.Fatalf("%q as a source: %v, %v", c.subject, ok, err)
		}
		if c.class == MailSignInNone {
			if !strings.Contains(read.Text, c.shown) || !strings.Contains(source.Text, c.shown) {
				t.Errorf("%q lost its number: %s", c.subject, read.Text)
			}
			continue
		}
		given := strings.Join([]string{entry.Subject, entry.Snippet, read.Text, source.Subject, source.Snippet, source.Text}, "\n")
		for _, half := range []string{"482", "913"} {
			if strings.Contains(given, half) {
				t.Errorf("%q gives the code's %s: %s", c.subject, half, given)
			}
		}
	}
}

// Every code that MailSignInClassify keeps of a message is out of its index, so a search can't be asked for one (QD-2067),
// and a number after the one that the subject brings stays in it.
func TestIndexMailMaskTakesTheCodeItsSubjectBrings(t *testing.T) {
	subject := "Your Example sign-in code"
	body := "Somebody signs in to Example from a new phone in Lisbon. To let them in, type the number below on the page that " +
		"you opened a moment ago:\n\n482 913\n\nExample, room 4412"
	signIn := MailSignInClassify("Example <no-reply@id.example>", subject, body, "")
	if len(signIn.Codes) != 1 || signIn.Codes[0] != "482913" {
		t.Fatalf("the message is withheld for the codes %q", signIn.Codes)
	}
	docs := indexExtractMail([]byte("m"), []byte("Subject: "+subject+"\r\n\r\n"+body), DefaultIndexFormatSettings())
	if len(docs) != 1 {
		t.Fatalf("%d documents", len(docs))
	}
	indexed := string(docs[0].Fields[indexFieldBody])
	if strings.Contains(indexed, "482") || strings.Contains(indexed, "913") || !strings.Contains(indexed, "room 4412") {
		t.Fatalf("the index holds %q", indexed)
	}
}

// A snippet is cut at its cap wherever that falls. One that ends inside the code its subject brings is withheld as one that
// shows the whole code is, so mail_list gives no digit of it.
func TestMailSignInCodeItsSnippetCuts(t *testing.T) {
	subject := "Your Example sign-in code"
	greeting := strings.Repeat("Somebody signs in to Example. ", 6)
	for _, code := range []string{"482 913", "482-913", "48291377", "4Q7KX9TZ"} {
		for shown := 1; shown <= len(code); shown += 1 {
			text := greeting + strings.Repeat("-", mailIndexSnippetMaxByteCount-len(greeting)-shown-1) + " " + code + "\n\nExample, 1 Harbor Way"
			snippet := mailSnippet(text)
			if !strings.HasSuffix(snippet, " "+code[:shown]) {
				t.Fatalf("%q shows %q", code, snippet)
			}
			if signIn := MailSignInClassify("no-reply@id.example", subject, snippet, ""); signIn.Class != MailSignInCode {
				t.Errorf("a snippet that ends with %q of %q is %q", code[:shown], code, signIn.Class)
			}
			if signIn := MailSignInClassify("no-reply@id.example", "Ferry crossings", snippet, ""); signIn.Class != MailSignInNone {
				t.Errorf("a snippet that ends with %q under a subject that brings no code is %q", code[:shown], signIn.Class)
			}
		}
	}
	mail := newTestHarnessMail(t, nil)
	mail.deposit(testMailIngestMessage(subject, greeting+"Type this now: 482 913\n\nExample, 1 Harbor Way"))
	listed := mustHarnessMail(t)(mail.tools.List(context.Background(), newTestHarnessMailRun().env, []byte(`{}`)))
	if entry := testHarnessMailListed(t, listed).Messages[0]; entry.SignIn != string(MailSignInCode) || strings.Contains(entry.Snippet, "482") {
		t.Errorf("mail_list gives %q, a %q", entry.Snippet, entry.SignIn)
	}
}

// The person's switch, allow, lets sign-in mail go to every model: the Harness's tools then withhold nothing, and by
// default they withhold.
func TestMailSignInAllowSwitch(t *testing.T) {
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
