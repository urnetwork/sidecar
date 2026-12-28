//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"testing"
)

// A daemon that has just started, its two git fronts, and what they answer for mounts.
type testGitStart struct {
	started *testDaemon
	running *Sidecar
	rights  *testGitSshRights
	mounts  *EvsMounts
}

// A start over mounts, on loopback and ports of the system's choice. Any device's key may fetch, so that ssh stays closed for
// want of a mount alone.
func newTestGitStart(t *testing.T, mounts *EvsMounts) *testGitStart {
	t.Helper()
	started := startTestDaemon(t, func(settings *DaemonSettings) { settings.Local.FirstPort = 0 })
	running, _ := newTlsTestSidecar(t, newTlsTestClock())
	rights := &testGitSshRights{changed: make(chan func(), 1), followed: make(chan context.Context, 1)}
	rights.set(daemonGitUploadPack)
	started.daemon.GitSsh().rights = rights
	if err := started.daemon.SetGitListen([]string{"127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	return &testGitStart{started: started, running: running, rights: rights, mounts: mounts}
}

// Both fronts asked as ur mount add and a daemon's start ask them: how many listeners stand, and http's address.
func (self *testGitStart) serve(t *testing.T) (int, string) {
	t.Helper()
	status, err := self.started.daemon.GitHttp().Serve(self.running, self.mounts)
	if err != nil && !errors.Is(err, ErrDaemonGitHttpNoMount) {
		t.Fatal(err)
	}
	if _, err := self.started.daemon.GitSsh().Serve(self.running, self.mounts); err != nil && !errors.Is(err, ErrDaemonGitSshNoMount) {
		t.Fatal(err)
	}
	address := ""
	if status != nil {
		address = status.Addresses[0]
	}
	return len(self.started.daemon.LocalListeners()), address
}

// A directory that an agent mounted opens neither of git's listeners, at the mount and at every later start; the person's own
// mount of the same directory opens both, an agent's later mount of it doesn't close them, and they serve no agent's mount
// beside it.
func TestDaemonGitServesOnlyWhatAPersonMounted(t *testing.T) {
	git := evsTestGitRunner(t)
	store, state := newEvsTestStore(t), t.TempDir()
	// the mounts as a daemon that starts reads them
	open := func() *EvsMounts {
		client := newEvsTestClient(t, http.NotFoundHandler(), store).client
		mounts, err := NewEvsMounts(client, state, git)
		if err != nil {
			t.Fatal(err)
		}
		if err := mounts.Load(t.Context()); err != nil {
			t.Fatal(err)
		}
		return mounts
	}
	shared, agents, dir := evsTestId("a person's repo"), evsTestId("an agent's repo"), t.TempDir()
	add := func(mounts *EvsMounts, repoId Id, dir string, person bool) *EvsLocalRepo {
		mount, err := mounts.Add(t.Context(), repoId, &EvsMountArgs{Dir: dir, AgentLabel: "agent one", Person: person})
		if err != nil {
			t.Fatal(err)
		}
		return mount
	}

	mounts := open()
	first := newTestGitStart(t, mounts)
	if add(mounts, shared, dir, false).Served() {
		t.Error("an agent's mount is served")
	}
	add(mounts, agents, t.TempDir(), false)
	if count, _ := first.serve(t); count != 0 {
		t.Fatalf("an agent's mount opened %d listeners", count)
	}
	mounts = open()
	second := newTestGitStart(t, mounts)
	if count, _ := second.serve(t); count != 0 {
		t.Fatalf("after a new start an agent's mount opened %d listeners", count)
	}

	add(mounts, shared, dir, true)
	if count, _ := second.serve(t); count != 2 {
		t.Fatalf("a person's mount: %d listeners", count)
	}
	if !add(mounts, shared, dir, false).Served() {
		t.Error("an agent's later mount took the person's away")
	}
	mounts = open()
	third := newTestGitStart(t, mounts)
	count, address := third.serve(t)
	if count != 2 {
		t.Fatalf("after a new start a person's mount: %d listeners", count)
	}
	for repoId, want := range map[Id]int{shared: http.StatusOK, agents: http.StatusUnauthorized} {
		mount, ok := mounts.Get(repoId)
		if !ok {
			t.Fatal("a mount is gone")
		}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+address+EvsGitHttpPath(repoId)+"/info/refs?service=git-upload-pack", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.SetBasicAuth(EvsGitHttpUser, mount.HttpPassword())
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != want {
			t.Errorf("a mount served %t answered %d", mount.Served(), response.StatusCode)
		}
	}
	if _, _, ok := third.started.daemon.GitSsh().mountOf(agents); ok {
		t.Error("git's ssh serves an agent's mount")
	}
}

// Where git's listeners stand moves at once, for the listeners that are open and for those that open later, ssh's host key
// kept; a daemon started with --listen keeps its own.
func TestDaemonGitListenMovesWhatStands(t *testing.T) {
	client := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client
	mounts, err := NewEvsMounts(client, t.TempDir(), evsTestGitRunner(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mounts.Add(t.Context(), evsTestId("a repo"), &EvsMountArgs{Dir: t.TempDir(), Person: true}); err != nil {
		t.Fatal(err)
	}
	start := newTestGitStart(t, mounts)
	if count, _ := start.serve(t); count != 2 {
		t.Fatalf("%d listeners", count)
	}
	daemon := start.started.daemon
	before := daemon.GitSsh().status()
	// another address of loopback: nothing here listens beyond this computer
	if err := daemon.SetGitListen([]string{"::1", "::1"}); err != nil {
		t.Skipf("this system has no ::1: %v", err)
	}
	for _, listener := range daemon.LocalListeners() {
		if len(listener.Addresses) != 1 {
			t.Fatalf("a listener %+v", listener)
		}
		if host, _, err := net.SplitHostPort(listener.Addresses[0]); err != nil || host != "::1" {
			t.Errorf("a listener stayed at %v", listener.Addresses)
		}
	}
	if after := daemon.GitSsh().status(); after == nil || after.HostKey != before.HostKey {
		t.Errorf("ssh moved from %+v to %+v", before, after)
	}
	if addresses, fixed := daemon.GitListen(); fixed || !slices.Equal(addresses, []string{"::1"}) {
		t.Errorf("listens on %v, fixed %t", addresses, fixed)
	}
	// no interface has this address: asking for it again says so again, where a closed port is no success
	for range 2 {
		if err := daemon.SetGitListen([]string{"192.0.2.1"}); err == nil {
			t.Error("git's listeners stand at an address that this computer doesn't have")
		}
	}
	if err := daemon.SetGitListen([]string{"127.0.0.1"}); err != nil || len(daemon.LocalListeners()) != 2 {
		t.Errorf("back on this computer: %d listeners, %v", len(daemon.LocalListeners()), err)
	}
	for _, address := range []string{"", "localhost", "0.0.0.0", "::", "127.0.0.1:80", "224.0.0.1"} {
		if err := daemon.SetGitListen([]string{address}); !errors.Is(err, ErrDaemonLocalArgs) {
			t.Errorf("%q: %v", address, err)
		}
	}

	fixed := startTestDaemon(t, func(settings *DaemonSettings) { settings.Listen = []string{"127.0.0.1"} }).daemon
	if err := fixed.SetGitListen(nil); !errors.Is(err, ErrDaemonGitListenFixed) {
		t.Errorf("a daemon with --listen: %v", err)
	}
	if addresses, told := fixed.GitListen(); !told || !slices.Equal(addresses, []string{"127.0.0.1"}) {
		t.Errorf("a daemon with --listen says %v, %t", addresses, told)
	}
}
