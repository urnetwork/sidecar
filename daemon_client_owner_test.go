//go:build !windows && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// What a desktop app and ur rest on when they reach a daemon (§5.8): the socket is the caller's own user's, and an app
// installed while the daemon runs is served in the container it makes.

package sidecar

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Another user's listener at the path is refused before anything is sent to it.
func TestDaemonSocketOfAnotherUserIsRefused(t *testing.T) {
	started := startTestDaemon(t, nil)
	dial := func(path string, settings *DaemonClientSettings) error {
		client, err := DialDaemonWithSettings(t.Context(), path, &DaemonHello{Mode: DaemonModeControl, Version: testDaemonVersion}, settings)
		if err == nil {
			client.Close()
		}
		return err
	}
	if err := dial(started.socketPath, DefaultDaemonClientSettings()); err != nil {
		t.Fatalf("this user's own daemon: %v", err)
	}
	// none there: the dial names it
	if err := dial(started.socketPath+"-none", DefaultDaemonClientSettings()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no socket: %v", err)
	}
	t.Cleanup(func() { daemonCallerUid = os.Getuid })
	daemonCallerUid = func() int { return os.Getuid() + 1 }
	if err := dial(started.socketPath, DefaultDaemonClientSettings()); !errors.Is(err, ErrDaemonSocketOwner) {
		t.Fatalf("another user's socket: %v", err)
	}
	// an enclave's agents' container does not map the owner of the socket bound into it (EnclaveContainerSocket.Listen)
	if err := dial(started.socketPath, DefaultContainerDaemonClientSettings()); err != nil {
		t.Fatalf("a container's socket: %v", err)
	}
}

// A container an app makes after the daemon started gets its socket at the next look.
func TestDaemonServesAnAppGroupMadeLater(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "ur")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	container := filepath.Join(root, "group")
	path := filepath.Join(container, "ur")
	before := daemonAppGroupSocketPathsOf
	t.Cleanup(func() { daemonAppGroupSocketPathsOf = before })
	daemonAppGroupSocketPathsOf = func(instance string, home string) []string {
		if info, err := os.Stat(container); err != nil || !info.IsDir() {
			return nil
		}
		return []string{path}
	}
	clock := newTokenTestClock()
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		settings.Clock = clock
	})
	if paths := started.daemon.ServeAppGroupSockets(); len(paths) != 0 {
		t.Fatalf("no container yet, and it listens at %v", paths)
	}
	if err := os.Mkdir(container, 0o700); err != nil {
		t.Fatal(err)
	}
	clock.awaitArmed(t, 1)
	clock.Advance(started.daemon.settings.Local.AppGroupLookInterval)
	// it has looked once it waits for the next look
	clock.awaitArmed(t, 2)
	client, err := DialDaemon(context.Background(), path, &DaemonHello{Mode: DaemonModeControl, Version: testDaemonVersion})
	if err != nil {
		t.Fatalf("the new container's socket: %v", err)
	}
	client.Close()
}
