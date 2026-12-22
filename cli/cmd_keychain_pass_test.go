package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon whose pass changes reach a keychain.
type testUrKeychainTarget struct {
	*testUrDaemonTarget
	instance *sidecar.SidecarInstance
}

func (self *testUrKeychainTarget) changePass(oldPass []byte, newPass []byte) error {
	return self.instance.ChangePass(oldPass, newPass)
}

// A keychain that the key store opened has no pass. ur keychain pass sets the first, with Enter for the current one, and
// from then on asks for it.
func TestKeychainPassSetsTheFirstPass(t *testing.T) {
	settings := sidecar.DefaultSidecarSettings()
	settings.KeychainSettings.AutoLockTimeout = 0
	settings.KeychainSettings.PassMemoryByteCount = 1024 * 1024
	settings.KeychainSettings.PassIterationCount = 1
	instance, err := sidecar.NewSidecarInstance(t.Context(), &sidecar.SidecarInstanceArgs{
		Backend: sidecar.NewSidecarMemoryBackend(), KeyStore: sidecar.NewSidecarMemoryKeyStore(), Settings: settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	daemon := startTestControlDaemon(t, &testUrKeychainTarget{testUrDaemonTarget: &testUrDaemonTarget{}, instance: instance}, nil)
	run := func(want int, lines ...string) string {
		t.Helper()
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: lines}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(context.Background(), []string{"ur", "keychain", "pass"}); code != want {
			t.Fatalf("ur keychain pass with %q ends with %d, not %d: %s", lines, code, want, stderr)
		}
		if !strings.HasPrefix(tty.written.String(), "Press Enter alone if no pass is set yet.\ncurrent pass: ") {
			t.Errorf("ur keychain pass asks %q", tty.written.String())
		}
		return stderr.String()
	}
	run(urExitOk, "", "the first pass", "the first pass")
	instance.Lock()
	if err := instance.Unlock([]byte("another pass")); !errors.Is(err, sidecar.ErrSidecarPassRefused) {
		t.Errorf("another pass opens the keychain: %v", err)
	}
	if err := instance.Unlock([]byte("the first pass")); err != nil {
		t.Errorf("the first pass does not open the keychain: %v", err)
	}
	if said := run(urExitFailed, "", "a second pass", "a second pass"); !strings.Contains(said, "pass refused") {
		t.Errorf("with a pass set and none typed ur says %q", said)
	}
	if said := run(urExitFailed, "the first pass", "", ""); !strings.Contains(said, "no pass was typed") {
		t.Errorf("with no new pass typed ur says %q", said)
	}
	run(urExitOk, "the first pass", "a second pass", "a second pass")
}
