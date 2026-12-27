// ur keychain recovery-bind and ur login's offer (D-CORE-25): the existing code typed on the terminal binds exactly its
// own keys, with a genesis_sig over this island's anchor, and no word reaches stdout or the daemon; ur login offers it
// only where the daemon says this device is an island's first with no binding, and a no binds nothing.

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A recovery target of an island's first device, which offers its member's existing code or not.
func newTestIslandRecoveryTarget(offer bool) *testUrRecoveryTarget {
	genesisSha256 := sha256.Sum256([]byte("an island's synthetic Signed Genesis"))
	return &testUrRecoveryTarget{networkId: sidecar.NewId(), genesisSha256: genesisSha256[:], offer: offer}
}

// Fixed synthetic input keeps the words checked for leaks distinct from the status text.
func testRecoveryBindCode(t *testing.T) (string, []byte, []byte) {
	t.Helper()
	code, err := sidecar.NewRecoveryCode(strings.NewReader("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	words, err := code.Words()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := code.Keys()
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Erase()
	return strings.Join(words, " "), keys.SigningPublicKey(), keys.XwingPublicKey()
}

func checkTestRecoveryBinding(t *testing.T, target *testUrRecoveryTarget, signingPublicKey []byte, xwingPublicKey []byte) {
	t.Helper()
	if len(target.bindings) != 1 {
		t.Fatalf("%d bindings", len(target.bindings))
	}
	binding := target.bindings[0]
	if !bytes.Equal(binding.SigningPublicKey, signingPublicKey) || !bytes.Equal(binding.XwingPublicKey, xwingPublicKey) {
		t.Fatal("the binding is not the typed code's")
	}
	if err := sidecar.VerifyRecoveryGenesisSig(binding.SigningPublicKey, target.networkId, target.genesisSha256, binding.GenesisSig); err != nil {
		t.Fatal(err)
	}
	if target.compromises[0] {
		t.Error("a bind of an existing code rode as a compromise")
	}
}

func checkTestNoWordPrinted(t *testing.T, words string, printed string) {
	t.Helper()
	fields := map[string]bool{}
	for _, field := range strings.Fields(printed) {
		fields[field] = true
	}
	for _, word := range strings.Fields(words) {
		if 4 < len(word) && fields[word] && word != "recovery" && word != "rotate" {
			t.Errorf("stdout holds the code's word %q: %q", word, printed)
		}
	}
}

func TestKeychainRecoveryBindBindsTheTypedCode(t *testing.T) {
	target := newTestIslandRecoveryTarget(true)
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	words, signingPublicKey, xwingPublicKey := testRecoveryBindCode(t)

	// with no terminal nothing is read or signed
	if code := cli.main(context.Background(), []string{"ur", "keychain", "recovery-bind"}); code == urExitOk || len(target.bindings) != 0 {
		t.Fatalf("with no terminal: exit %d, %d bindings", code, len(target.bindings))
	}
	// a code with a bad word is refused before the daemon is asked
	tty := &testTty{lines: []string{"abandon abandon abandon"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "keychain", "recovery-bind"}); code == urExitOk || len(target.bindings) != 0 {
		t.Fatalf("a malformed code: exit %d, %d bindings", code, len(target.bindings))
	}

	tty = &testTty{lines: []string{words}}
	stdout.Reset()
	if code := cli.main(context.Background(), []string{"ur", "keychain", "recovery-bind"}); code != urExitOk {
		t.Fatalf("exit %d: %q", code, stderr.String())
	}
	checkTestRecoveryBinding(t, target, signingPublicKey, xwingPublicKey)
	checkTestNoWordPrinted(t, words, stdout.String())
	if strings.Contains(tty.written.String(), words) {
		t.Error("the terminal echoed the code")
	}
}

func TestLoginOffersIslandRecoveryBind(t *testing.T) {
	target := newTestIslandRecoveryTarget(true)
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
		return "ur-authkey-synthetic", func() {}, nil
	}
	words, signingPublicKey, xwingPublicKey := testRecoveryBindCode(t)

	// a no binds nothing and says how to bind or draw one later
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "login"}); code != urExitOk || len(target.bindings) != 0 {
		t.Fatalf("a no: exit %d, %d bindings: %q", code, len(target.bindings), stderr.String())
	}
	if !strings.Contains(tty.written.String(), "bind your existing recovery code?") || !strings.Contains(stdout.String(), "ur keychain recovery-bind") {
		t.Fatalf("the offer: %q / %q", tty.written.String(), stdout.String())
	}

	tty = &testTty{lines: []string{"yes", words}}
	stdout.Reset()
	if code := cli.main(context.Background(), []string{"ur", "login"}); code != urExitOk {
		t.Fatalf("a yes: exit %d: %q", code, stderr.String())
	}
	checkTestRecoveryBinding(t, target, signingPublicKey, xwingPublicKey)
	checkTestNoWordPrinted(t, words, stdout.String())
}

// A login whose code nobody unlocked the computer for stands all the same, and says that no code was bound.
func TestLoginStandsWithoutTheUnlockForACode(t *testing.T) {
	target := newTestIslandRecoveryTarget(true)
	target.unlockRefused = sidecar.PersonUnlockNotSetUp
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
		return "ur-authkey-synthetic", func() {}, nil
	}
	words, _, _ := testRecoveryBindCode(t)
	// one terminal, however often ur opens it
	tty := &testTty{lines: []string{"yes", words}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "login"}); code != urExitOk || len(target.bindings) != 0 {
		t.Fatalf("exit %d, %d bindings: %q", code, len(target.bindings), stderr.String())
	}
	if said := stdout.String(); !strings.Contains(said, "no recovery code was bound: "+urUnlockReasonWords[sidecar.PersonUnlockNotSetUp]) ||
		!strings.Contains(said, "Set one, then get your 12 words") {
		t.Errorf("a login without a code says %q", said)
	}
	checkTestNoWordPrinted(t, words, stdout.String())
}

// Pro, Team, a network store or an island whose member is bound: ur login asks nothing.
func TestLoginOffersNoRecoveryBindOffAnIsland(t *testing.T) {
	target := newTestIslandRecoveryTarget(false)
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
		return "ur-authkey-synthetic", func() {}, nil
	}
	tty := &testTty{}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "login"}); code != urExitOk || len(target.bindings) != 0 {
		t.Fatalf("exit %d, %d bindings: %q", code, len(target.bindings), stderr.String())
	}
	if tty.written.Len() != 0 {
		t.Errorf("the terminal was asked: %q", tty.written.String())
	}
}
