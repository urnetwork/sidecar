//go:build !js && !ios && !android && !sdk_mobile_bind && !windows

// An agent's one sign-in (daemon_first_sign_in.go; owner decision 1173): the empty machine that may have it, everything
// that makes a machine not empty, and a key that would make a lasting device, whatever the call says.

package sidecar

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A daemon of instance in directory's state root, whose account has its home in home.
func newTestFirstSignInDaemon(t *testing.T, directory string, home string) *Daemon {
	t.Helper()
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	return newDaemonOn(t.Context(), &DaemonSettings{
		Instance: "default", StateDirectory: directory, Local: DefaultSidecarSettings().LocalSettings,
		AccountHome: func() string { return home },
	}, nil, nil)
}

// The claim is given on an empty machine alone, once, and also after the daemon was started again.
func TestClaimFirstSignInOnAnEmptyMachineAlone(t *testing.T) {
	account := func(root string) string {
		directory, err := sidecarStateDirectoryFor("default", runtime.GOOS, func(name string) string {
			if name == "LOCALAPPDATA" {
				return filepath.Join(root, "home", "AppData", "Local")
			}
			return ""
		}, func() (string, error) { return filepath.Join(root, "home"), nil })
		if err != nil {
			t.Fatal(err)
		}
		return directory
	}
	for _, c := range []struct {
		when    string
		prepare func(root string, own string)
		empty   bool
	}{
		{when: "nothing there", prepare: func(root string, own string) {}, empty: true},
		{when: "files that say nothing of a network", empty: true, prepare: func(root string, own string) {
			writeTestFile(t, filepath.Join(filepath.Dir(own), "update.json"), "{}")
			writeTestFile(t, filepath.Join(own, "support-log", "ring"), "x")
			writeTestFile(t, filepath.Join(filepath.Dir(own), "other", "daemon.log"), "x")
		}},
		{when: "a daemon with its keys on disk ran here, or its network was signed out", prepare: func(root string, own string) {
			writeTestFile(t, filepath.Join(own, stateJsonPath), `{"networks":[]}`)
		}},
		{when: "a network's folder", prepare: func(root string, own string) {
			writeTestFile(t, filepath.Join(own, networkTreeName, NewId().String(), "keychain.wrap"), "x")
		}},
		{when: "another instance has a network", prepare: func(root string, own string) {
			writeTestFile(t, filepath.Join(filepath.Dir(own), "work", stateJsonPath), "{}")
		}},
		{when: "the account's own folder has one, and this daemon was started with another", prepare: func(root string, own string) {
			writeTestFile(t, filepath.Join(account(root), stateJsonPath), "{}")
		}},
		{when: "signed in before", prepare: func(root string, own string) {
			writeTestFile(t, filepath.Join(own, daemonEphemeralNetworkName), "")
		}},
	} {
		root := t.TempDir()
		own := filepath.Join(root, "state", "ur", "default")
		daemon := newTestFirstSignInDaemon(t, own, filepath.Join(root, "home"))
		c.prepare(root, own)
		release, err := daemon.ClaimFirstSignIn()
		if (err == nil) != c.empty || !c.empty && !(errors.Is(err, ErrDaemonFirstSignIn) && errors.Is(err, ErrDaemonMethodPersonOnly)) {
			t.Errorf("%s: %v", c.when, err)
		}
		if err != nil {
			continue
		}
		if _, err := daemon.ClaimFirstSignIn(); !errors.Is(err, ErrDaemonFirstSignIn) {
			t.Errorf("%s: a second claim beside the first: %v", c.when, err)
		}
		if network, ok := DaemonEphemeralNetworkOf(own); ok {
			t.Errorf("%s: an open claim names %+v", c.when, network)
		}
		// a sign-in that failed gives the claim back, and one that worked keeps it past the daemon
		release()
		if _, err := daemon.ClaimFirstSignIn(); err != nil {
			t.Fatalf("%s: after a release: %v", c.when, err)
		}
		networkId := NewId()
		if err := daemon.KeepEphemeralNetwork(&DaemonEphemeralNetwork{NetworkId: networkId, Name: "a synthetic\x1b[2J\u202e net"}); err != nil {
			t.Fatal(err)
		}
		if network, ok := DaemonEphemeralNetworkOf(own); !ok || network.NetworkId != networkId || network.Name != "a synthetic[2J net" {
			t.Errorf("%s: kept %+v", c.when, network)
		}
		if _, err := newTestFirstSignInDaemon(t, own, "").ClaimFirstSignIn(); !errors.Is(err, ErrDaemonFirstSignIn) {
			t.Errorf("%s: after the daemon started again: %v", c.when, err)
		}
	}
}

// What the core holds an agent's sign-in to: nothing is sent for more than an ephemeral machine's first one, and a key
// the server makes a lasting device of leaves nothing here and no device there.
func TestEnrollFirstEphemeralKeepsAnEphemeralDeviceAlone(t *testing.T) {
	credential := func() *SidecarEnrollCredential {
		return &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), Ephemeral: true, FirstEphemeral: true}
	}
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for when, c := range map[string]struct {
		world  *testEnrollWorld
		change func(credential *SidecarEnrollCredential)
	}{
		"a keychain on disk":     {world: newTestEnrollWorldOn(t, backend)},
		"not ephemeral":          {world: newTestEnrollWorld(t), change: func(credential *SidecarEnrollCredential) { credential.Ephemeral = false }},
		"--replace":              {world: newTestEnrollWorld(t), change: func(credential *SidecarEnrollCredential) { credential.Replace = true }},
		"a network in it before": {world: newTestTwoNetworks(t).worlds[0]},
	} {
		asked := len(c.world.api.requestedPaths())
		credential := credential()
		if c.change != nil {
			c.change(credential)
		}
		if err := c.world.sidecar.Enroll(t.Context(), credential); !errors.Is(err, ErrSidecarEnrollFirstEphemeral) {
			t.Errorf("%s: %v", when, err)
		}
		for _, path := range c.world.api.requestedPaths()[asked:] {
			if path == "/network/enroll" {
				t.Errorf("%s: the key was sent", when)
			}
		}
	}

	// the server's word counts and not the call's: a standing key's client goes again
	world := newTestEnrollWorld(t)
	before := backendSnapshot(t, world.backend)
	if err := world.sidecar.Enroll(t.Context(), credential()); !errors.Is(err, ErrSidecarEnrollFirstEphemeral) {
		t.Fatalf("a standing key: %v", err)
	}
	if len(world.api.clients) != 1 || len(world.api.removed) != 1 || world.api.removed[0] != world.api.clients[0] || world.sidecar.NetworkId() != nil {
		t.Errorf("a standing key made %v and removed %v", world.api.clients, world.api.removed)
	}
	if !snapshotsEqual(before, backendSnapshot(t, world.backend)) {
		t.Error("a refused sign-in left something here")
	}

	// one whose removal fails says which device is left, and where
	world.api.networkName = "a stranger's net"
	world.api.removeRefusal = &testApiRefusal{status: http.StatusServiceUnavailable, code: "unavailable"}
	err = world.sidecar.Enroll(t.Context(), credential())
	var left *SidecarEnrollLeftError
	if !errors.Is(err, ErrSidecarEnrollFirstEphemeral) || !errors.As(err, &left) || left.ClientId != world.api.clients[1] ||
		left.NetworkId != world.api.networkId || left.NetworkName != "a stranger's net" || !strings.Contains(err.Error(), left.ClientId.String()) {
		t.Errorf("a removal that failed: %+v, %v", left, err)
	}
	if !snapshotsEqual(before, backendSnapshot(t, world.backend)) {
		t.Error("a refused sign-in left something here")
	}

	// an ephemeral key's is kept, and its name is read from the token
	world.api.removeRefusal, world.api.closeCapability = nil, "synthetic-close"
	if err := world.sidecar.Enroll(t.Context(), credential()); err != nil {
		t.Fatal(err)
	}
	if networkId := world.sidecar.NetworkId(); networkId == nil || *networkId != world.api.networkId || world.sidecar.TokenNetworkName() != "a stranger's net" {
		t.Errorf("the ephemeral device is in %v, %q", networkId, world.sidecar.TokenNetworkName())
	}
	// and written down beside what is sealed, for whoever is asked whether to erase it
	noted := func() string { return world.sidecar.instance.currentDocument().networkName(world.api.networkId) }
	for deadline := time.Now().Add(testScaled(10 * time.Second)); noted() != "a stranger's net" && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if name := noted(); name != "a stranger's net" {
		t.Errorf("the state calls the network %q", name)
	}

	// a person's own ephemeral sign-in takes either key, as before
	own := newTestEnrollWorld(t)
	if err := own.sidecar.Enroll(t.Context(), &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), Ephemeral: true}); err != nil {
		t.Errorf("a person's: %v", err)
	}
}
