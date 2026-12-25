package main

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

// A person who never set a pass, and whose keyring was locked as the daemon started: ur status names the keyring, ur
// unlock with Enter alone says what to unlock and then opens the keychain by it. Once a pass is set, Enter opens nothing
// that ur lock closed.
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
		if command == "unlock" && !strings.HasPrefix(tty.written.String(), "Press Enter alone if no pass is set.\npass: ") {
			t.Errorf("ur unlock asks %q", tty.written.String())
		}
		return code, stdout.String(), stderr.String()
	}
	requireState := func(when string, want sidecar.SidecarInstanceState) {
		t.Helper()
		if state, _ := instance.State(); state != want {
			t.Fatalf("%s the keychain is %s, not %s", when, state, want)
		}
	}

	const told = "it is locked: unlock it, and ur goes on by itself"
	if _, stdout, _ := run("status"); !strings.Contains(stdout, "key store:  secret_service ("+told+")\n") {
		t.Errorf("ur status with a locked keyring:\n%s", stdout)
	}
	if code, _, stderr := run("unlock", ""); code != urExitFailed || !strings.Contains(stderr, "the system's key store holds what opens it, and "+told) {
		t.Errorf("ur unlock with a locked keyring ends with %d: %s", code, stderr)
	}
	requireState("with a locked keyring", sidecar.SidecarInstanceLocked)
	keyring.locked.Store(false)
	if code, _, stderr := run("unlock", ""); code != urExitOk {
		t.Errorf("ur unlock with the keyring open ends with %d: %s", code, stderr)
	}
	requireState("with the keyring open", sidecar.SidecarInstanceOpen)
	if _, stdout, _ := run("status"); !strings.Contains(stdout, "key store:  secret_service\n") {
		t.Errorf("ur status with the keyring open:\n%s", stdout)
	}

	if err := instance.ChangePass(nil, []byte("a pass")); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := run("lock"); code != urExitOk {
		t.Fatalf("ur lock ends with %d: %s", code, stderr)
	}
	if code, _, stderr := run("unlock", ""); code != urExitFailed || !strings.Contains(stderr, errUrPassNeeded.Error()) {
		t.Errorf("ur unlock with no pass, where one is set, ends with %d: %s", code, stderr)
	}
	requireState("with no pass typed", sidecar.SidecarInstanceLocked)
	if code, _, stderr := run("unlock", "a pass"); code != urExitOk {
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
	if err := network.instance.Unlock(nil); err == nil || network.keyStoreRefusal() != urKeyStoreLocked {
		t.Fatalf("a locked keyring reads %q: %v", network.keyStoreRefusal(), err)
	}
	if err := network.unlock([]byte("another pass")); !errors.Is(err, sidecar.ErrSidecarPassRefused) || strings.Contains(err.Error(), "key store") {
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
		refusal string
		want    string
	}{
		{refusal: urKeyStoreLocked, want: "it is locked: unlock it, and ur goes on by itself"},
		{refusal: urKeyStoreFailed, want: "it does not answer: nothing was deleted, and ur goes on by itself once it does"},
		{want: "unlock"},
	} {
		findings := doctor.identities(&urStatusReply{Networks: locked, KeyStoreRefusal: c.refusal})
		if len(findings) != 1 || !strings.Contains(findings[0].message, c.want) || !strings.Contains(findings[0].message, "ur unlock") ||
			strings.Contains(findings[0].message, "key store") != (c.refusal != "") {
			t.Errorf("%q: %+v", c.refusal, findings)
		}
	}
}
