// The unlock's own judgement (unlock.go; owner decision 1102): what a credential dialog's answer must be before it
// counts, over a fake of the system's calls, and what LocalAuthentication's errors come to. The dialogs themselves
// need their system and a person.

package cli

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Windows' calls as a test answers them, one answer an asking.
type testUrCredentialCalls struct {
	hidden, locked bool

	answers []testUrCredentialAnswer
	// each asking's "again"
	asked []bool
	// the credentials handed out, and how many went back
	credentials []*urCredential
	freeCount   int
}

type testUrCredentialAnswer struct {
	// the dialog's own error
	err error
	// the credential's bytes, "" for an empty password
	text string
	// what Windows answers for it
	account    string
	accountErr error
}

func (self *testUrCredentialCalls) answer() *testUrCredentialAnswer {
	return &self.answers[len(self.asked)-1]
}

func (self *testUrCredentialCalls) onScreen() (bool, bool) { return !self.hidden, self.locked }

func (self *testUrCredentialCalls) ownAccount() (string, error) { return "S-1-5-21-1", nil }

func (self *testUrCredentialCalls) ask(caption string, message string, again bool) (*urCredential, error) {
	self.asked = append(self.asked, again)
	if err := self.answer().err; err != nil {
		return nil, err
	}
	credential := &urCredential{buffer: []byte("credential " + self.answer().text), free: func() { self.freeCount += 1 }}
	self.credentials = append(self.credentials, credential)
	return credential, nil
}

func (self *testUrCredentialCalls) isEmptyPassword(credential *urCredential) bool {
	return self.answer().text == ""
}

func (self *testUrCredentialCalls) account(credential *urCredential) (string, error) {
	return self.answer().account, self.answer().accountErr
}

// Only this account's own credential unlocks. A wrong one and another account's are asked for again, three times at
// most, and so is an empty password where the account has one, or whoever presses Enter would make this a computer that
// can't ask. An account that has none and a dialog the person closed end it, and no credential is left in memory.
func TestUrCredentialUnlockTakesOnlyThisAccount(t *testing.T) {
	own := testUrCredentialAnswer{text: "right", account: "S-1-5-21-1"}
	other := testUrCredentialAnswer{text: "right", account: "S-1-5-21-2"}
	wrong := testUrCredentialAnswer{text: "wrong", accountErr: errUrCredentialWrong}
	empty := testUrCredentialAnswer{account: "S-1-5-21-1"}
	emptyAway := testUrCredentialAnswer{accountErr: errUrCredentialRestricted}
	pressedEnter := testUrCredentialAnswer{accountErr: errUrCredentialWrong}
	restricted := testUrCredentialAnswer{text: "right", accountErr: errUrCredentialRestricted}
	broken := testUrCredentialAnswer{text: "right", accountErr: errors.New("a system's error")}
	for name, unlock := range map[string]struct {
		calls  testUrCredentialCalls
		reason sidecar.PersonUnlockReason
		asked  []bool
	}{
		"this account":           {calls: testUrCredentialCalls{answers: []testUrCredentialAnswer{own}}, asked: []bool{false}},
		"at the third try":       {calls: testUrCredentialCalls{answers: []testUrCredentialAnswer{wrong, other, own}}, asked: []bool{false, true, true}},
		"never right":            {calls: testUrCredentialCalls{answers: []testUrCredentialAnswer{wrong, wrong, wrong}}, reason: sidecar.PersonUnlockDeclined, asked: []bool{false, true, true}},
		"another account's":      {calls: testUrCredentialCalls{answers: []testUrCredentialAnswer{other, other, other}}, reason: sidecar.PersonUnlockDeclined, asked: []bool{false, true, true}},
		"closed":                 {calls: testUrCredentialCalls{answers: []testUrCredentialAnswer{{err: errUrCredentialCancelled}}}, reason: sidecar.PersonUnlockDeclined, asked: []bool{false}},
		"an empty password":      {calls: testUrCredentialCalls{answers: []testUrCredentialAnswer{empty}}, reason: sidecar.PersonUnlockNotSetUp, asked: []bool{false}},
		"none, away from here":   {calls: testUrCredentialCalls{answers: []testUrCredentialAnswer{emptyAway}}, reason: sidecar.PersonUnlockNotSetUp, asked: []bool{false}},
		"Enter alone":            {calls: testUrCredentialCalls{answers: []testUrCredentialAnswer{pressedEnter, pressedEnter, pressedEnter}}, reason: sidecar.PersonUnlockDeclined, asked: []bool{false, true, true}},
		"no sign-in allowed":     {calls: testUrCredentialCalls{answers: []testUrCredentialAnswer{restricted}}, reason: sidecar.PersonUnlockFailed, asked: []bool{false}},
		"a locked screen":        {calls: testUrCredentialCalls{locked: true}, reason: sidecar.PersonUnlockEnded},
		"nobody's screen":        {calls: testUrCredentialCalls{hidden: true}, reason: sidecar.PersonUnlockNoDisplay},
		"no dialog":              {calls: testUrCredentialCalls{answers: []testUrCredentialAnswer{{err: errors.New("a system's error")}}}, reason: sidecar.PersonUnlockFailed, asked: []bool{false}},
		"no sign-in to judge it": {calls: testUrCredentialCalls{answers: []testUrCredentialAnswer{broken}}, reason: sidecar.PersonUnlockFailed, asked: []bool{false}},
	} {
		calls := unlock.calls
		err := (&urCredentialUnlock{calls: &calls}).Unlock(t.Context(), &sidecar.PersonUnlockPrompt{Purpose: sidecar.PersonUnlockPassword})
		var refusal *sidecar.PersonUnlockRefusal
		if unlock.reason == "" && err != nil || unlock.reason != "" && (!errors.As(err, &refusal) || refusal.Reason != unlock.reason) {
			t.Errorf("%s: %v, want %q", name, err, unlock.reason)
		}
		if !slices.Equal(calls.asked, unlock.asked) || calls.freeCount != len(calls.credentials) {
			t.Errorf("%s: asked %v, freed %d of %d", name, calls.asked, calls.freeCount, len(calls.credentials))
		}
		for _, credential := range calls.credentials {
			if slices.ContainsFunc(credential.buffer, func(b byte) bool { return b != 0 }) {
				t.Errorf("%s: a credential stays in memory", name)
			}
		}
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	calls := &testUrCredentialCalls{answers: []testUrCredentialAnswer{own}}
	if err := (&urCredentialUnlock{calls: calls}).Unlock(ended, &sidecar.PersonUnlockPrompt{}); err == nil || len(calls.asked) != 0 {
		t.Errorf("an asking that ended opened a dialog: %v", err)
	}
}

// Each LocalAuthentication error is a refusal, and one ur does not know is the system's failure.
func TestUrLaErrorsAreRefusals(t *testing.T) {
	for code, reason := range map[int64]sidecar.PersonUnlockReason{
		-2: sidecar.PersonUnlockDeclined, -4: sidecar.PersonUnlockEnded, -5: sidecar.PersonUnlockNotSetUp, -1004: sidecar.PersonUnlockNoDisplay,
		0: sidecar.PersonUnlockFailed, -999: sidecar.PersonUnlockFailed,
	} {
		var refusal *sidecar.PersonUnlockRefusal
		if err := sidecar.PersonUnlockLaError(code); !errors.As(err, &refusal) || refusal.Reason != reason {
			t.Errorf("LAError %d: %v, want %q", code, err, reason)
		}
	}
}

// Asks the person at this computer with the system's own prompt, where UR_UNLOCK_BY_HAND is set: what only a real
// screen shows. Unlock, then once more and cancel.
func TestUrPlatformUnlockByHand(t *testing.T) {
	if os.Getenv("UR_UNLOCK_BY_HAND") == "" {
		t.Skip("it needs a person at the screen: set UR_UNLOCK_BY_HAND=1")
	}
	unlock := urPlatformPersonUnlock(sidecar.NewNoopLogger())
	if unlock == nil {
		t.Fatal("this system has no unlock")
	}
	prompt := &sidecar.PersonUnlockPrompt{Purpose: sidecar.PersonUnlockPassword, Site: "a synthetic shop (shop.example)", Account: "otter@acme.example"}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	if err := unlock.Unlock(ctx, prompt); err != nil {
		t.Fatalf("the first prompt, which was to be unlocked: %v, %v", err, errors.Unwrap(err))
	}
	t.Log("unlocked")
	var refusal *sidecar.PersonUnlockRefusal
	if err := unlock.Unlock(ctx, prompt); !errors.As(err, &refusal) || refusal.Reason != sidecar.PersonUnlockDeclined {
		t.Fatalf("the second prompt, which was to be cancelled: %v", err)
	}
	t.Log("asked again, and cancelled")
}
