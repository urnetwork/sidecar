//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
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

// A sign-in code or link refuses an agent's message (§28.6, §28.13), and the numbers and links a report about a program
// is full of do not.
func TestSupportScanFindsSignInCodesAndLinks(t *testing.T) {
	settings := DefaultSupportSettings()
	for text, want := range map[string]string{
		"it says Your code is 493021 and stops":                                     "493021",
		"the login code: 493 021 never works":                                       "493 021",
		"the page took 493021 as my passcode twice":                                 "",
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
