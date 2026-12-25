//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The secrets check of what is sent to support (support_scan.go).

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The secrets row of DESIGN-COMPUTE §28.6: what a person hid from their history is not told to support either. No
// pattern knows such a value, only their list, so an agent's message with it, in the text, a file or a file's name, is
// refused, and the person is warned of their own.
func TestSupportScanReadsThePersonsList(t *testing.T) {
	world := newTestSupportWorld(t)
	hidden := "blue-harbor-4417"
	list := newTestRedactionList(t, nil, 86)
	if _, err := list.Redact([]byte(hidden)); err != nil {
		t.Fatal(err)
	}
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	redactor.SetList(list, func() bool { return true })
	world.host.scanShared = func(text []byte) ([]RedactMatch, error) { return redactor.Scan(text), nil }

	text := "the sync stops at " + hidden
	encoded := base64.StdEncoding.EncodeToString([]byte("the machine is " + hidden + " here"))
	for _, step := range []struct {
		text   string
		files  []*SupportFile
		file   int
		offset int
	}{
		{text: text, file: -1, offset: strings.Index(text, hidden)},
		{text: "the settings say " + encoded, file: -1, offset: -1},
		{text: "see the log", files: []*SupportFile{{Name: "one.txt", Data: []byte("plain")}, {Name: "two.txt", Data: []byte(text)}},
			file: 1, offset: strings.Index(text, hidden)},
		{text: "see the log", files: []*SupportFile{{Name: hidden + ".txt", Data: []byte("plain")}}, file: 0},
	} {
		args := world.harnessArgs(step.text, testSupportCleanRun("call-1"))
		args.Files = step.files
		_, err := world.send(args)
		var refusal *SupportRefusalError
		if !errors.As(err, &refusal) || refusal.Refusal != SupportRefusalSecretInMessage || refusal.FileIndex != step.file || refusal.SecretClass == "" {
			t.Fatalf("an agent's message with what the person hides in %d: %v", step.file, err)
		}
		if 0 <= step.offset && refusal.SecretOffset != step.offset {
			t.Errorf("the refusal points at %d, want %d", refusal.SecretOffset, step.offset)
		}
		if strings.Contains(err.Error(), hidden) {
			t.Error("the refusal names the value")
		}
	}
	person := &SupportSendArgs{Surface: SupportSurfacePerson, Text: text}
	if _, err := world.send(person); SupportRefusalOf(err) != SupportRefusalSecretWarned {
		t.Fatalf("the person's own message: %v", err)
	}
	person.SecretConfirmed = true
	if result, err := world.send(person); err != nil || result.Outcome != SupportOutcomeQueued {
		t.Fatalf("the person's confirmed message: %v", err)
	}

	// a list that cannot be asked sends nothing unchecked
	world.host.scanShared = func([]byte) ([]RedactMatch, error) { return nil, ErrSidecarStoreLocked }
	if _, err := world.send(world.harnessArgs("the sync stops", testSupportCleanRun("call-2"))); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("a message no list read: %v", err)
	}
	// nor does the person's own word let one by that a list would have to be asked about
	world.host.scanShared = func([]byte) ([]RedactMatch, error) { return nil, ErrRedactionListUnavailable }
	if _, err := world.send(&SupportSendArgs{Surface: SupportSurfacePerson, Text: text, SecretConfirmed: true}); !errors.Is(err, ErrRedactionListUnavailable) ||
		!errors.Is(err, ErrSupportUnchecked) {
		t.Fatalf("the person's confirmed message with a list that does not read: %v", err)
	}
	world.host.scanShared = nil
	if result, err := world.send(world.harnessArgs("the sync stops", testSupportCleanRun("call-3"))); err != nil || result.Outcome != SupportOutcomeQueued {
		t.Fatalf("a plain message: %v", err)
	}
}

// A message that waits is scanned again as it leaves: one with what its person hid meanwhile is not sent, but by their own
// Resend, one no list can be asked about waits on, and one its person confirmed goes.
func TestSupportScanReadsAMessageThatWaited(t *testing.T) {
	world := newTestSupportWorld(t)
	hidden := "blue-harbor-4417"
	inFile := world.harnessArgs("see the log", testSupportCleanRun("call-2"))
	inFile.Surface, inFile.Sender, inFile.Run = SupportSurfacePerson, nil, nil
	inFile.Files = []*SupportFile{{Name: "one.txt", Data: []byte("it stops at " + hidden)}}
	hide := func(text []byte) ([]RedactMatch, error) {
		if start := bytes.Index(text, []byte(hidden)); 0 <= start {
			return []RedactMatch{{Rule: "listed", Start: start, End: start + len(hidden)}}, nil
		}
		return nil, nil
	}
	refs := []string{}
	for _, args := range []*SupportSendArgs{world.harnessArgs("the sync stops at "+hidden, testSupportCleanRun("call-1")), inFile} {
		sent, err := world.send(args)
		if err != nil || sent.Outcome != SupportOutcomeQueued {
			t.Fatalf("a message before its value was hidden: %+v, %v", sent, err)
		}
		refs = append(refs, sent.ClientRef)
	}
	world.host.scanShared = hide
	if sent, err := world.send(&SupportSendArgs{Surface: SupportSurfacePerson, Text: "I mean " + hidden, SecretConfirmed: true}); err != nil ||
		sent.Outcome != SupportOutcomeQueued {
		t.Fatalf("a message its person confirmed: %+v, %v", sent, err)
	}
	posted := func() []string {
		texts := []string{}
		for _, post := range world.service.snapshot() {
			texts = append(texts, post.body.Text)
		}
		slices.Sort(texts)
		return texts
	}

	// a list that cannot be asked sends nothing, whatever its person confirmed (§28.6)
	world.host.scanShared = func([]byte) ([]RedactMatch, error) { return nil, ErrRedactionListUnavailable }
	world.pass()
	if texts := posted(); len(texts) != 0 {
		t.Fatalf("with no list to ask %q left", texts)
	}
	if message := testSupportOutboxMessage(world.outbox(), refs[0]); message == nil || message.State != "sending" {
		t.Fatalf("with no list to ask the message is %+v", message)
	}

	world.host.scanShared = hide
	world.clock.advance(world.client.settings.RetryMaxInterval)
	world.pass()
	for _, ref := range refs[:2] {
		if message := testSupportOutboxMessage(world.outbox(), ref); message == nil || message.State != "not_sent" || message.Hold != SupportHoldSecret {
			t.Errorf("with its value hidden the message is %+v", message)
		}
	}
	if texts := posted(); !slices.Equal(texts, []string{"I mean " + hidden}) {
		t.Fatalf("with the value hidden %q left", texts)
	}

	if _, err := world.client.Resend(t.Context(), refs[0]); err != nil {
		t.Fatal(err)
	}
	world.pass()
	if texts := posted(); !slices.Equal(texts, []string{"I mean " + hidden, "the sync stops at " + hidden}) {
		t.Fatalf("after the person sent it again %q left", texts)
	}

	// one given up for the network alone told its person of no value, so their Resend is no answer about one
	world.host.scanShared, world.service.failNext = nil, 1<<20
	unsent, err := world.send(testSupportPersonArgs("later I saw " + hidden))
	if err != nil {
		t.Fatal(err)
	}
	world.passTheWindow()
	if message := testSupportOutboxMessage(world.outbox(), unsent.ClientRef); message == nil || message.State != "not_sent" || message.Hold != "" {
		t.Fatalf("after its window the message is %+v", message)
	}
	world.host.scanShared, world.service.failNext = hide, 0
	for _, sent := range []bool{false, true} {
		if _, err := world.client.Resend(t.Context(), unsent.ClientRef); err != nil {
			t.Fatal(err)
		}
		world.pass()
		message := testSupportOutboxMessage(world.outbox(), unsent.ClientRef)
		if left := slices.Contains(posted(), "later I saw "+hidden); left != sent || !sent && (message == nil || message.Hold != SupportHoldSecret) {
			t.Fatalf("sent again, it left: %t, want %t, and it is %+v", left, sent, message)
		}
	}
}

// What a person confirms is the matches a message held then (§28.6): a value they hide while it waits holds it again, in
// its text, a file or a file's name, until they send it once more, and one they keep meanwhile does not.
func TestSupportConfirmedMessageIsHeldForAValueHiddenAfterIt(t *testing.T) {
	hiddenFirst, hiddenLater := "blue-harbor-4417", "green-meadow-9026"
	scan := func(values ...string) func(text []byte) ([]RedactMatch, error) {
		return func(text []byte) ([]RedactMatch, error) {
			matches := []RedactMatch{}
			for _, value := range values {
				if start := bytes.Index(text, []byte(value)); 0 <= start {
					matches = append(matches, RedactMatch{Rule: "listed", Start: start, End: start + len(value)})
				}
			}
			slices.SortFunc(matches, func(a RedactMatch, b RedactMatch) int { return a.Start - b.Start })
			return matches, nil
		}
	}
	for name, step := range map[string]struct {
		text  string
		files []*SupportFile
	}{
		"text": {text: "it goes from " + hiddenFirst + " to " + hiddenLater},
		"file": {text: "it is at " + hiddenFirst, files: []*SupportFile{{Name: "one.txt", Data: []byte("then at " + hiddenLater)}}},
		"name": {text: "it is at " + hiddenFirst, files: []*SupportFile{{Name: hiddenLater + ".txt", Data: []byte("plain")}}},
	} {
		world := newTestSupportWorld(t)
		world.host.scanShared = scan(hiddenFirst)
		args := &SupportSendArgs{Surface: SupportSurfacePerson, Text: step.text, Files: step.files}
		if _, err := world.send(args); SupportRefusalOf(err) != SupportRefusalSecretWarned {
			t.Fatalf("%s: the first value warns: %v", name, err)
		}
		args.SecretConfirmed = true
		sent, err := world.send(args)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		world.host.scanShared = scan(hiddenFirst, hiddenLater)
		world.pass()
		if posts := world.service.snapshot(); len(posts) != 0 {
			t.Fatalf("%s: it left with a value hidden after its person confirmed it: %d posts", name, len(posts))
		}
		message := testSupportOutboxMessage(world.outbox(), sent.ClientRef)
		if message == nil || message.State != "not_sent" || message.Hold != SupportHoldSecret {
			t.Fatalf("%s: with its other value hidden the message is %+v", name, message)
		}

		// they send it all the same, and the value they keep since is no reason to ask them again
		if _, err := world.client.Resend(t.Context(), sent.ClientRef); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		world.host.scanShared = scan(hiddenLater)
		world.pass()
		if posts := world.service.snapshot(); len(posts) != 1 {
			t.Fatalf("%s: sent again by its person, it left %d times", name, len(posts))
		}
	}
}

// A file with more matches than a message keeps is confirmed whole, and one of an earlier build, which kept only that its
// person confirmed it, goes as it did.
func TestSupportConfirmedMessageKeepsABoundedCountOfMatches(t *testing.T) {
	world := newTestSupportWorld(t)
	world.client.settings.HiddenSpanMaxCount = 2
	matches := []RedactMatch{{Rule: "listed", Start: 0, End: 3}, {Rule: "listed", Start: 4, End: 7}, {Rule: "listed", Start: 8, End: 11}}
	world.host.scanShared = func(text []byte) ([]RedactMatch, error) { return matches, nil }
	scanner, err := world.client.scanner(nil)
	if err != nil {
		t.Fatal(err)
	}
	hidden, err := scanner.hidden("one two six and more", nil, nil, nil)
	if err != nil || len(hidden.Spans) != 1 || hidden.Spans[0].Start != 0 || hidden.Spans[0].End != len("one two six and more") {
		t.Fatalf("past the count: %+v, %v", hidden, err)
	}
	matches = matches[:2]
	if hidden, err = scanner.hidden("one two six and more", nil, nil, nil); err != nil || len(hidden.Spans) != 2 {
		t.Fatalf("within the count: %+v, %v", hidden, err)
	}
	if found, err := world.client.checkHidden(supportWriteOwner{}, &supportOutboxItem{SecretConfirmed: true, Body: []byte("{}")}); err != nil || found != nil {
		t.Fatalf("an earlier build's confirmed message: %+v, %v", found, err)
	}
}

// A sign-in code or link refuses an agent's message (§28.6, §28.13), and the numbers and links a report about a program
// is full of do not.
func TestSupportScanFindsSignInCodesAndLinks(t *testing.T) {
	settings := DefaultSupportSettings()
	for text, want := range map[string]string{
		"it says Your code is 493021 and stops":                                            "493021",
		"the login code: 493 021 never works":                                              "493 021",
		"the page took 493021 as my passcode twice":                                        "493021",
		"your one-time password (OTP) is 493021":                                           "493021",
		"your login code for Example is 493021":                                            "493021",
		"your verification code\n\n493021\n":                                               "493021",
		"it prints {\"verification_code\": \"493021\"}":                                    "493021",
		"it logs {\\\"otpCode\\\":\\\"493021\\\"}":                                         "493021",
		"it was run with MFA_CODE=493021 set":                                              "493021",
		"your OTP code is 493021":                                                          "493021",
		"open https://app.example/login?next=%2Freset%3Ftoken%3D8f3kd02mfa9sk1":            "https://app.example/login",
		"the loop ends at 48211 where my code calls it":                                    "",
		"my code 48211 lines long is slow":                                                 "",
		"my code: line 48211 fails":                                                        "",
		"my code port 48211 is taken":                                                      "",
		"see https://git.example/org/auth/commit/8f3cd02ba9e1c4d58f3cd02ba9e1c4d58f3cd02b": "",
		"see https://git.example/org/auth/actions/runs/123456789012":                       "",
		"it opens https://app.example/oauth/authorize?client_id=8f3kd02mfa9sk1&redirect_uri=https%3A%2F%2Fapp.example%2Fcb":     "",
		"it answers https://app.example/oauth/callback?error=access_denied&error_description=Request+1234567+was+denied+by+you": "",
		"see https://git.example/org/repo/blob/main/auth/session.go#L10482-L10490":                                              "",
		"see https://git.example/org/repo/blob/main/auth/session.go#L1482-L1490":                                                "",
		"see https://git.example/org/auth/issues/12#issuecomment-1234567890":                                                    "",
		"see https://docs.example/oauth/client-credentials-v2#2-create-token":                                                   "",
		"see https://docs.example/auth/login?v=1.24.3#troubleshootingGuide":                                                     "",
		"it opens https://app.example/#/reset/8f3kd02mfa9sk1":                                                                   "https://app.example/#/reset",
		"it opens https://app.example/magic#8f3kd02mfa9sk1":                                                                     "https://app.example/magic",
		"it opens https://app.example/verify/3f2a1b4c-9d1e-4c3b-8a7f-0123456789ab":                                              "https://app.example/verify",
		"Ihr Bestätigungscode ist 493021":                                                                                       "493021",
		"votre code de vérification est 493021":                                                                                 "493021",
		"tu código de verificación es 493021":                                                                                   "493021",
		"493021 è il tuo codice di verifica":                                                                                    "493021",
		"您的验证码是493021，请勿泄露":                                                                                                     "493021",
		"验证码：493021":                                                                "493021",
		"確認コードは493021です":                                                            "493021",
		"第48211行的验证码组件":                                                             "",
		"493021 is your verification code, it said":                                 "493021",
		"your one-time password is \"K7Q2M9\" they wrote":                           "K7Q2M9",
		"Ihr Bestätigungscode: 493021":                                              "493021",
		"open https://app.example/signin?token=8f3kd02mfa9sk1 on the phone":         "https://app.example/signin",
		"it opens https://app.example/reset-password/8f3kd02mfa9sk1.":               "https://app.example/reset-password",
		"the build ends with error code 4041":                                       "",
		"exit code 137137, then status code: 5031":                                  "",
		"the login code fails since version 20481":                                  "",
		"your code is broken on line 4821":                                          "",
		"see https://git.example/org/repo/blob/main/auth/session.go":                "",
		"see https://git.example/org/repo/blob/main/auth/oauth2_client_exchange.go": "",
		"see https://git.example/org/auth/issues/123456":                            "",
		"the page https://app.example/login?lang=en is blank":                       "",
		"the page https://app.example/docs/8f3kd02mfa9sk1 is blank":                 "",
		"verification code entry at 10:4530 fails with request 493021 in the log":   "",
		"port 49302 is taken, and " + strings.Repeat("the login code path, ", 4096): "",
	} {
		match := supportSignIn([]byte(text), settings)
		switch {
		case want == "" && match != nil:
			t.Errorf("a %s in %.80q", match.Class, text)
		case want != "" && (match == nil || !strings.HasPrefix(text[match.Offset:], want)):
			t.Errorf("none found where it stands in %.80q: %+v", text, match)
		}
	}
	world := newTestSupportWorld(t)
	_, err := world.send(world.harnessArgs("it says your code is 493021", testSupportCleanRun("call-1")))
	var refusal *SupportRefusalError
	if !errors.As(err, &refusal) || refusal.Refusal != SupportRefusalSecretInMessage || refusal.SecretClass != supportSecretSignInCode {
		t.Fatalf("an agent's sign-in code: %v", err)
	}
	if result, err := world.send(world.harnessArgs("the build ends with error code 4041", testSupportCleanRun("call-2"))); err != nil ||
		result.Outcome != SupportOutcomeQueued {
		t.Fatalf("an error code: %v", err)
	}
}
