//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The askings of person_unlock_keys.go over a fake unlock: what sets a first pass, what refuses one, and what a prompt says.

package sidecar

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// A first pass over ur's keys asks for the computer's own unlock where the computer has one, and sets nothing where the
// person turns it down, lets it pass or leaves. A computer that has none to ask with leaves it to the confirmation.
func TestAFirstPassAsksForTheComputersUnlock(t *testing.T) {
	refusal := func(reason PersonUnlockReason) error { return &PersonUnlockRefusal{Reason: reason} }
	for name, c := range map[string]struct {
		answer  error
		refused PersonUnlockReason
	}{
		"unlocked":           {},
		"turned down":        {answer: refusal(PersonUnlockDeclined), refused: PersonUnlockDeclined},
		"a prompt failed":    {answer: refusal(PersonUnlockFailed), refused: PersonUnlockFailed},
		"no helper":          {answer: refusal(PersonUnlockNotInstalled)},
		"no agent":           {answer: refusal(PersonUnlockNoAgent)},
		"no screen":          {answer: refusal(PersonUnlockNoDisplay)},
		"no password":        {answer: refusal(PersonUnlockNotSetUp)},
		"a system that nods": {answer: refusal(PersonUnlockNeverAsks)},
		"another system":     {answer: refusal(PersonUnlockUnsupported)},
	} {
		daemon := newDispatchTestDaemon(t)
		unlock := &testPersonUnlock{prompts: make(chan *testPersonPrompt, 1)}
		daemon.SetPersonUnlock(unlock)
		call := &DaemonCall{daemon: daemon, Confirmed: true, SessionDone: make(chan struct{})}
		answered := make(chan error, 1)
		go func() { answered <- call.AskFirstPass(t.Context()) }()
		shown := testFirstPassPrompt(t, unlock)
		if want := "set a pass that opens all of ur's keys on this computer"; shown.Purpose != PersonUnlockFirstPass || shown.Words() != want {
			t.Errorf("%s: the prompt %+v, %q", name, shown.PersonUnlockPrompt, shown.Words())
		}
		shown.answer <- c.answer
		if reason := testFirstPassRefusal(t, answered); reason != c.refused {
			t.Errorf("%s: refused for %q, want %q", name, reason, c.refused)
		}
	}
}

// A caller that leaves takes the prompt with it and gets no yes, a computer without any unlock asks nobody, and a call
// without the person's confirmation raises no prompt.
func TestAFirstPassEndsWithItsCaller(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	unlock := &testPersonUnlock{prompts: make(chan *testPersonPrompt, 1)}
	daemon.SetPersonUnlock(unlock)
	session := make(chan struct{})
	call := &DaemonCall{daemon: daemon, Confirmed: true, SessionDone: session}
	answered := make(chan error, 1)
	go func() { answered <- call.AskFirstPass(t.Context()) }()
	testFirstPassPrompt(t, unlock)
	close(session)
	if reason := testFirstPassRefusal(t, answered); reason != PersonUnlockEnded {
		t.Errorf("the caller left: %q", reason)
	}
	go func() {
		answered <- (&DaemonCall{daemon: daemon, SessionDone: make(chan struct{})}).AskFirstPass(t.Context())
	}()
	if reason := testFirstPassRefusal(t, answered); reason != PersonUnlockFailed || len(unlock.prompts) != 0 {
		t.Errorf("a call nobody confirmed: %q, %d prompts", reason, len(unlock.prompts))
	}
	bare := newDispatchTestDaemon(t)
	go func() {
		answered <- (&DaemonCall{daemon: bare, Confirmed: true, SessionDone: make(chan struct{})}).AskFirstPass(t.Context())
	}()
	if reason := testFirstPassRefusal(t, answered); reason != "" {
		t.Errorf("a computer without an unlock: %q", reason)
	}
}

// The prompt that opens now.
func testFirstPassPrompt(t *testing.T, unlock *testPersonUnlock) *testPersonPrompt {
	t.Helper()
	select {
	case shown := <-unlock.prompts:
		return shown
	case <-time.After(10 * time.Second):
		t.Fatal("no prompt opened")
		return nil
	}
}

// What an asking was refused for, "" for none.
func testFirstPassRefusal(t *testing.T, answered chan error) PersonUnlockReason {
	t.Helper()
	select {
	case err := <-answered:
		var refusal *PersonUnlockRefusal
		if err != nil && !errors.As(err, &refusal) {
			t.Fatalf("answered %v", err)
		}
		if refusal == nil {
			return ""
		}
		return refusal.Reason
	case <-time.After(10 * time.Second):
		t.Fatal("the asking never ended")
		return ""
	}
}

// The prompt for another device names the network, and the device by how the number begins that the person compared, or by
// its short id. One that says neither, or something else in their place, is not shown.
func TestADevicesPromptNamesItsNumber(t *testing.T) {
	prompt := &PersonUnlockPrompt{Purpose: PersonUnlockDeviceAdmit, Network: "acme\" now", DeviceNumber: "01234 56789"}
	if want := `let another device into the network "acme? now", the one whose number begins 01234 56789. Whoever has that device can then act there`; prompt.Words() != want || !prompt.whole() {
		t.Errorf("%q, whole %t", prompt.Words(), prompt.whole())
	}
	prompt.DeviceNumber, prompt.DeviceShortId = "", "018f3a7c"
	if want := `let another device into the network "acme? now", the one whose ID begins 018f3a7c. Whoever has that device can then act there`; prompt.Words() != want || !prompt.whole() {
		t.Errorf("%q, whole %t", prompt.Words(), prompt.whole())
	}
	for _, unsaid := range []*PersonUnlockPrompt{
		{Network: "acme"}, {DeviceNumber: "01234 56789"}, {Network: "acme", DeviceNumber: "0123456789"}, {Network: "acme", DeviceNumber: "your phone", DeviceShortId: "018f3a7c"},
		{Network: "acme", DeviceNumber: "01234 5678x"}, {Network: "acme", DeviceShortId: "your phone"},
	} {
		unsaid.Purpose = PersonUnlockDeviceAdmit
		if unsaid.whole() {
			t.Errorf("a prompt with %q, %q and %q is one to answer", unsaid.Network, unsaid.DeviceNumber, unsaid.DeviceShortId)
		}
	}
}

// A recovery code's prompt names the network, in quotes that its name cannot close, and one that names none is not shown.
func TestARecoveryCodesPromptNamesTheNetwork(t *testing.T) {
	prompt := &PersonUnlockPrompt{Purpose: PersonUnlockRecoveryCode, Network: "acme\" now"}
	if want := `make a recovery code for the network "acme? now", in the place of any older one. Whoever has the code can sign a device in as you`; prompt.Words() != want || !prompt.whole() {
		t.Errorf("%q, whole %t", prompt.Words(), prompt.whole())
	}
	key := &PersonUnlockPrompt{Purpose: PersonUnlockKeyAdd, Network: "acme\" now"}
	if want := `add an approval key on this computer for the network "acme? now". Whoever has the key can approve as you here, and let in other devices`; key.Words() != want || !key.whole() {
		t.Errorf("%q, whole %t", key.Words(), key.whole())
	}
	authKey := &PersonUnlockPrompt{Purpose: PersonUnlockAuthKey, Network: "acme\" now", DeviceCount: 5}
	if want := `make a key that lets 5 devices into the network "acme? now" without asking anybody. Whoever has the key can bring a device in`; authKey.Words() != want || !authKey.whole() {
		t.Errorf("%q, whole %t", authKey.Words(), authKey.whole())
	}
	if authKey.DeviceCount = 1; !strings.HasPrefix(authKey.Words(), "make a key that lets 1 device into") {
		t.Errorf("%q", authKey.Words())
	}
	if authKey.DeviceCount = 0; authKey.whole() {
		t.Error("a key's prompt that names no count is one to answer")
	}
	start := &PersonUnlockPrompt{Purpose: PersonUnlockNetworkStart, Network: "acme\" now"}
	if want := `set up Burner, Bot and Storage for the network "acme? now" on this computer, as its first device`; start.Words() != want || !start.whole() {
		t.Errorf("%q, whole %t", start.Words(), start.whole())
	}
	move := &PersonUnlockPrompt{Purpose: PersonUnlockStorageMove, Network: "acme\" now"}
	if want := `move this computer's storage for the network "acme? now" to URnetwork, where the network's own devices can read it`; move.Words() != want || !move.whole() {
		t.Errorf("%q, whole %t", move.Words(), move.whole())
	}
	without := &PersonUnlockPrompt{Purpose: PersonUnlockStorageMoveWithout, Device: "nas\" now"}
	if want := `go on without the device "nas? now" and remove it from your network. What only that device has is lost`; without.Words() != want || !without.whole() {
		t.Errorf("%q, whole %t", without.Words(), without.whole())
	}
	removed := &PersonUnlockPrompt{Purpose: PersonUnlockRemovedDelete, Device: "phone\" now"}
	if want := `delete for good all the saved logins and the mail that the removed device "phone? now" had deleted`; removed.Words() != want || !removed.whole() {
		t.Errorf("%q, whole %t", removed.Words(), removed.whole())
	}
	if (&PersonUnlockPrompt{Purpose: PersonUnlockRemovedDelete}).whole() {
		t.Error("a deletion that names no device is one to answer")
	}
	leave := &PersonUnlockPrompt{Purpose: PersonUnlockStorageMoveLeave, Device: "nas\" now"}
	if leave.whole() {
		t.Error("a prompt that counts no folder is one to answer")
	}
	for _, c := range []struct {
		names  []string
		closed int
		want   string
	}{
		{names: []string{""}, want: "put 1 folder in the trash"},
		{names: []string{"mail", "1a2b3c4d"}, want: "put 2 folders in the trash (mail, 1a2b3c4d)"},
		{names: []string{"mail", "a\nb", "", "c", "d"}, closed: 1, want: "put 5 folders in the trash (mail, a b, c and 2 more) and leave 1 folder closed that isn't yours"},
		{closed: 2, want: "leave 2 folders closed that aren't yours"},
	} {
		leave.setFolders(c.names, c.closed)
		if want := `go on without the device "nas? now", remove it from your network and ` + c.want + ". What only that device has is lost"; leave.Words() != want || !leave.whole() {
			t.Errorf("%q, whole %t", leave.Words(), leave.whole())
		}
	}
	if (&PersonUnlockPrompt{Purpose: PersonUnlockStorageMoveWithout, Network: "acme"}).whole() {
		t.Error("a prompt that names no device is one to answer")
	}
	takeout := &PersonUnlockPrompt{Purpose: PersonUnlockTakeout, Network: "acme\" now", Folder: "/home/ada/a \"copy\"\nhere"}
	if want := `copy everything you have in the network "acme? now" into the folder "/home/ada/a ?copy? here", as files that any program on this computer can read`; takeout.Words() != want || !takeout.whole() {
		t.Errorf("%q, whole %t", takeout.Words(), takeout.whole())
	}
	takeout.Purpose, takeout.Folder = PersonUnlockTakeoutLogins, "/"+strings.Repeat("d", 200)+"/last"
	if words := takeout.Words(); !strings.Contains(words, "with all your saved logins and their passwords") || !strings.Contains(words, `the folder "…ddd`) || !strings.Contains(words, `ddd/last", as files`) {
		t.Errorf("%q", words)
	}
	takeout.Folder = " \n"
	if takeout.whole() {
		t.Error("a copy that names no folder is one to answer")
	}
	for _, purpose := range []PersonUnlockPurpose{PersonUnlockRecoveryCode, PersonUnlockKeyAdd, PersonUnlockAuthKey, PersonUnlockNetworkStart, PersonUnlockStorageMove, PersonUnlockTakeout, PersonUnlockTakeoutLogins} {
		if (&PersonUnlockPrompt{Purpose: purpose, Network: " \n", Folder: "/copy", DeviceCount: 1}).whole() {
			t.Errorf("a prompt for %s that names no network is one to answer", purpose)
		}
	}
}
