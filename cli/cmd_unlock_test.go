package cli

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A key store that a test locks and unlocks, as a person does a desktop's keyring.
type testKeyring struct {
	sidecar.SidecarKeyStore
	locked atomic.Bool
}

func (self *testKeyring) PutSecret(name string, value []byte) sidecar.SidecarKeyStoreStatus {
	if self.locked.Load() {
		return sidecar.SidecarKeyStoreLocked
	}
	return self.SidecarKeyStore.PutSecret(name, value)
}

func (self *testKeyring) GetSecret(name string) ([]byte, sidecar.SidecarKeyStoreStatus) {
	if self.locked.Load() {
		return nil, sidecar.SidecarKeyStoreLocked
	}
	return self.SidecarKeyStore.GetSecret(name)
}

// A person who never set a pass, and whose keyring was locked as the daemon started: ur status and ur unlock say that it
// is closed, and ur unlock then opens the keychain by it and asks for no pass. Once a pass is set, the keyring still opens
// what ur lock closed, and the pass is asked for where it doesn't.
func TestUnlockWithNoPassReadsTheKeyStore(t *testing.T) {
	settings := sidecar.DefaultSidecarSettings()
	settings.Log = sidecar.NewNoopLogger()
	settings.KeychainSettings.AutoLockTimeout = 0
	settings.KeychainSettings.PassMemoryByteCount = 1024 * 1024
	settings.KeychainSettings.PassIterationCount = 1
	keyring := &testKeyring{SidecarKeyStore: sidecar.NewSidecarMemoryKeyStore()}
	backend := sidecar.NewSidecarMemoryBackend()
	open := func() *sidecar.SidecarInstance {
		instance, err := sidecar.NewSidecarInstance(t.Context(), &sidecar.SidecarInstanceArgs{Backend: backend, KeyStore: keyring, Settings: settings})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(instance.Close)
		return instance
	}
	first := open()
	if err := first.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	first.Close()
	keyring.locked.Store(true)
	instance := open()
	if err := instance.Unlock(nil); err == nil {
		t.Fatal("a locked keyring opened the keychain")
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		network := &urDaemonNetwork{daemon: daemon, instance: instance}
		if err := registerUrDaemonMethods(daemon, "test", network, osKeyStoreSecretService, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
	})
	run := func(command string, lines ...string) (int, string, string) {
		t.Helper()
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: lines}
		cli.openTty = func() (urTty, error) { return tty, nil }
		code := cli.main(context.Background(), []string{"ur", command})
		if asked := strings.Contains(tty.written.String(), "pass: "); asked != (0 < len(lines)) {
			t.Errorf("ur %s asks %q", command, tty.written.String())
		}
		return code, stdout.String(), stderr.String()
	}
	requireState := func(when string, want sidecar.SidecarInstanceState) {
		t.Helper()
		if state, _ := instance.State(); state != want {
			t.Fatalf("%s the keychain is %s, not %s", when, state, want)
		}
	}

	const told = "ur's key is in your desktop's keyring, which is closed."
	if _, stdout, _ := run("status"); !strings.Contains(stdout, "key store:  secret_service\n") || !strings.Contains(stdout, "locked:     "+told) {
		t.Errorf("ur status with a locked keyring:\n%s", stdout)
	}
	if code, _, stderr := run("unlock"); code != urExitFailed || !strings.Contains(stderr, told) {
		t.Errorf("ur unlock with a locked keyring ends with %d: %s", code, stderr)
	}
	requireState("with a locked keyring", sidecar.SidecarInstanceLocked)
	keyring.locked.Store(false)
	if code, _, stderr := run("unlock"); code != urExitOk || stderr != "ur is open. Its key is kept on this computer, so it asks for no pass.\n" {
		t.Errorf("ur unlock with the keyring open ends with %d: %s", code, stderr)
	}
	requireState("with the keyring open", sidecar.SidecarInstanceOpen)
	if _, stdout, _ := run("status"); !strings.Contains(stdout, "key store:  secret_service\n") || strings.Contains(stdout, "locked:") {
		t.Errorf("ur status with the keyring open:\n%s", stdout)
	}

	if err := instance.ChangePass(nil, []byte("a pass")); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := run("lock"); code != urExitOk {
		t.Fatalf("ur lock ends with %d: %s", code, stderr)
	}
	if code, _, stderr := run("unlock"); code != urExitOk {
		t.Errorf("ur unlock with a pass set and the keyring open ends with %d: %s", code, stderr)
	}
	requireState("with a pass set and the keyring open", sidecar.SidecarInstanceOpen)
	keyring.locked.Store(true)
	if code, _, stderr := run("lock"); code != urExitOk {
		t.Fatalf("ur lock ends with %d: %s", code, stderr)
	}
	if code, _, stderr := run("unlock", "a pass"); code != urExitOk || !strings.Contains(stderr, told) || !strings.HasSuffix(stderr, "\nur is open.\n") {
		t.Errorf("ur unlock with the pass ends with %d: %s", code, stderr)
	}
	requireState("with the pass", sidecar.SidecarInstanceOpen)
}

// A person who set a pass opens the keychain with it while their keyring stays locked, and one who mistypes it is told of
// the pass, not sent to the keyring.
func TestUnlockByAPassWhileTheKeyStoreIsLocked(t *testing.T) {
	settings := sidecar.DefaultSidecarSettings()
	settings.Log = sidecar.NewNoopLogger()
	settings.KeychainSettings.AutoLockTimeout = 0
	settings.KeychainSettings.PassMemoryByteCount = 1024 * 1024
	settings.KeychainSettings.PassIterationCount = 1
	keyring := &testKeyring{SidecarKeyStore: sidecar.NewSidecarMemoryKeyStore()}
	backend := sidecar.NewSidecarMemoryBackend()
	open := func() *sidecar.SidecarInstance {
		instance, err := sidecar.NewSidecarInstance(t.Context(), &sidecar.SidecarInstanceArgs{Backend: backend, KeyStore: keyring, Settings: settings})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(instance.Close)
		return instance
	}
	first := open()
	if err := first.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	if err := first.ChangePass(nil, []byte("a pass")); err != nil {
		t.Fatal(err)
	}
	first.Close()
	keyring.locked.Store(true)
	network := &urDaemonNetwork{instance: open()}
	// the daemon's start
	err := network.instance.Unlock(nil)
	if _, wait, passOpens := network.keyStoreStanding(); err == nil || wait != osKeyStoreWaitClosed || !passOpens {
		t.Fatalf("a locked keyring reads %q, a pass opens %t: %v", wait, passOpens, err)
	}
	if err := network.unlock([]byte("another pass")); !errors.Is(err, sidecar.ErrSidecarPassRefused) || strings.Contains(err.Error(), "keyring") {
		t.Errorf("a mistyped pass: %v", err)
	}
	if err := network.unlock([]byte("a pass")); err != nil {
		t.Errorf("the pass with the keyring locked: %v", err)
	}
	if state, _ := network.instance.State(); state != sidecar.SidecarInstanceOpen {
		t.Errorf("with the pass the keychain is %s", state)
	}
}

// ur doctor sends a person whose keyring is locked to the keyring, and one who locked the keychain to ur unlock.
func TestDoctorNamesALockedKeyStore(t *testing.T) {
	cli, _, _ := newTestUrCli("")
	doctor := &urDoctor{cli: cli}
	locked := []urNetworkStatus{{NetworkId: sidecar.NewId(), State: "locked"}}
	for _, c := range []struct {
		wait osKeyStoreWait
		want string
	}{
		{wait: osKeyStoreWaitClosed, want: "which is closed"},
		{wait: osKeyStoreWaitFailed, want: "which didn't answer"},
		{want: "unlock"},
	} {
		findings := doctor.identities(&urStatusReply{Networks: locked, KeyStore: string(osKeyStoreSecretService), KeyStoreWait: string(c.wait)})
		if len(findings) != 1 || !strings.Contains(findings[0].message, c.want) || !strings.Contains(findings[0].message, "ur unlock") ||
			strings.Contains(findings[0].message, "keyring") != (c.wait != "") {
			t.Errorf("%q: %+v", c.wait, findings)
		}
	}
}
