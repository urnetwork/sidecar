// ur login on a network whose keys are lost: it says what is lost and asks before anyone signs in, starts the network
// over only once confirmed, and enrolls into that network. ur setup does not count such a network as signed in.

package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon target that hosts networks and starts them over, noting the order of its calls.
type testUrStartOverTarget struct {
	testUrSetupTarget
	old   sidecar.Id
	calls []string
	pids  []int
}

// The hosted network a login names, by its name.
func (self *testUrStartOverTarget) adminNetwork(hello *sidecar.DaemonHello, network string) (*urAdminNetworkReply, error) {
	for _, hosted := range self.networks {
		if hosted.Name == network {
			return &urAdminNetworkReply{NetworkId: &hosted.NetworkId, Name: network}, nil
		}
	}
	return nil, &sidecar.DaemonNetworkError{Reason: "unknown"}
}

func (self *testUrStartOverTarget) startOver(ctx context.Context, network string, pid int) (*sidecar.SidecarStartOverResult, error) {
	self.pids = append(self.pids, pid)
	self.calls = append(self.calls, "start over "+network)
	return &sidecar.SidecarStartOverResult{OldSidecarId: self.old}, nil
}

func (self *testUrStartOverTarget) enroll(ctx context.Context, credential *sidecar.SidecarEnrollCredential, network string) (*urEnrollReply, error) {
	self.calls = append(self.calls, "enroll "+network)
	credential.Erase()
	return &urEnrollReply{Generation: 1}, nil
}

func TestLoginStartsALostNetworkOverOnceConfirmed(t *testing.T) {
	const label = "k7q2m9"
	networkId, sidecarId := sidecar.NewId(), sidecar.NewId()
	lost := urNetworkStatus{NetworkId: networkId, Name: label, SidecarId: &sidecarId, State: string(sidecar.SidecarStateUnenrolled), Reason: string(sidecar.SidecarReasonKeystoreLost)}
	other := urNetworkStatus{NetworkId: sidecar.NewId(), Name: "m4x8p3", SidecarId: &sidecarId, State: string(sidecar.SidecarStateOnline)}
	started := []string{"sign in", "start over " + networkId.String(), "enroll " + networkId.String()}
	for _, row := range []struct {
		name     string
		networks []urNetworkStatus
		args     []string
		answers  []string
		want     []string
	}{
		{"confirmed", []urNetworkStatus{lost}, []string{"login"}, []string{"y"}, started},
		{"by setup", []urNetworkStatus{lost}, []string{"setup"}, []string{"y"}, started},
		{"by name", []urNetworkStatus{other, lost}, []string{"login", "--network=" + label}, []string{"y"}, started},
		{"declined", []urNetworkStatus{lost}, []string{"login"}, []string{""}, nil},
		{"another network", []urNetworkStatus{other, lost}, []string{"login"}, nil, []string{"sign in", "enroll "}},
		{"nothing lost", []urNetworkStatus{other}, []string{"login", "--network=" + other.Name}, nil, []string{"sign in", "enroll " + other.Name}},
	} {
		cli, tty, _, state, _ := testInstallBatch(t, row.answers...)
		testInstallFile(t, filepath.Join(state, "sidecar.json"), "{}", 0o600)
		target := &testUrStartOverTarget{testUrSetupTarget: testUrSetupTarget{networks: row.networks}, old: sidecarId}
		daemon := startTestControlDaemon(t, target, nil)
		cli.socketPath = func(string) (string, error) { return daemon.socketPath, nil }
		cli.offerPresenceKey = nil
		cli.login = func(context.Context, *urCli, *urLoginInvite) (string, func(), error) {
			target.calls = append(target.calls, "sign in")
			return "synthetic-key", nil, nil
		}
		code := cli.main(t.Context(), append([]string{"ur"}, row.args...))
		if !slices.Equal(target.calls, row.want) {
			t.Errorf("%s: exit %d after %q, want %q: %s%s", row.name, code, target.calls, row.want, tty.written.String(), cli.stderr)
		}
		said := tty.written.String()
		asked := strings.Contains(said, "This device lost its keys for network "+label+". Signing in starts it over as a new device.\n") &&
			strings.Contains(said, "start over as a new device? [y/N] ")
		if asked != (row.answers != nil) || strings.Contains(said, "ur devices revoke "+sidecarId.String()) != slices.Equal(row.want, started) {
			t.Errorf("%s: ur said %q", row.name, said)
		}
		if slices.ContainsFunc(target.pids, func(pid int) bool { return pid != os.Getpid() }) {
			t.Errorf("%s: the daemon was given the callers %v of %d", row.name, target.pids, os.Getpid())
		}
	}
}

// A daemon target that also recovers by code.
type testUrLostRecoverTarget struct {
	testUrStartOverTarget
	recovers testUrRecoverTarget
}

func (self *testUrLostRecoverTarget) recoveryMethods() []*sidecar.DaemonMethod {
	return testUrNamedRecoveryMethods(&self.recovers, func(call string, network string) {
		self.calls = append(self.calls, call+" "+network)
	})
}

// A person who holds only the 12 words, on a device whose keys are lost: ur login --recover starts the network over
// before it enrolls, as ur login does, since the daemon refuses an enrollment without that and the words would then let
// nobody in. A no signs nobody in and reads no code. --network names the lost one where the daemon hosts another too.
func TestLoginRecoverStartsALostNetworkOver(t *testing.T) {
	networkId, sidecarId := sidecar.NewId(), sidecar.NewId()
	lost := urNetworkStatus{NetworkId: networkId, Name: "k7q2m9", SidecarId: &sidecarId, State: string(sidecar.SidecarStateUnenrolled), Reason: string(sidecar.SidecarReasonKeystoreLost)}
	other := urNetworkStatus{NetworkId: sidecar.NewId(), Name: "p4x8ra", State: string(sidecar.SidecarStateOnline)}
	alone := sidecar.SidecarStatus{State: sidecar.SidecarStateUnenrolled, Reason: sidecar.SidecarReasonKeystoreLost}
	recovered := []string{"sign in", "start over " + networkId.String(), "enroll " + networkId.String(), "recover " + networkId.String()}
	words := testUrRecoveryWords(t)
	for _, row := range []struct {
		name     string
		status   sidecar.SidecarStatus
		networks []urNetworkStatus
		options  []string
		answers  []string
		want     []string
	}{
		{"confirmed", alone, []urNetworkStatus{lost}, nil, []string{"y", words}, recovered},
		{"declined", alone, []urNetworkStatus{lost}, nil, []string{""}, nil},
		{"beside another network", sidecar.SidecarStatus{State: sidecar.SidecarStateOnline}, []urNetworkStatus{other, lost}, []string{"--network=" + lost.Name},
			[]string{"y", words}, recovered},
	} {
		cli, tty, _, state, _ := testInstallBatch(t, row.answers...)
		testInstallFile(t, filepath.Join(state, "sidecar.json"), "{}", 0o600)
		target := &testUrLostRecoverTarget{testUrStartOverTarget: testUrStartOverTarget{
			testUrSetupTarget: testUrSetupTarget{
				testUrDaemonTarget: testUrDaemonTarget{statusValue: row.status},
				networks:           row.networks,
			},
			old: sidecarId,
		}, recovers: testUrRecoverTarget{
			recovery: &sidecar.SidecarRecovery{Phase: sidecar.SidecarRecoveryPending, Waiting: "the admission is filed and not yet landed"},
		}}
		daemon := startTestControlDaemon(t, target, nil)
		cli.socketPath = func(string) (string, error) { return daemon.socketPath, nil }
		cli.login = func(context.Context, *urCli, *urLoginInvite) (string, func(), error) {
			target.calls = append(target.calls, "sign in")
			return "synthetic-key", nil, nil
		}
		code := cli.main(t.Context(), append([]string{"ur", "login", "--recover"}, row.options...))
		if !slices.Equal(target.calls, row.want) || (code == urExitOk) != (row.want != nil) || slices.Equal(target.recovers.words, []string{words}) != (row.want != nil) {
			t.Errorf("%s: exit %d after %q, want %q: %s%s", row.name, code, target.calls, row.want, tty.written.String(), cli.stderr)
		}
		if said := tty.written.String(); !strings.Contains(said, "start over as a new device? [y/N] ") {
			t.Errorf("%s: ur asked %q", row.name, said)
		}
	}
}

// identity.start_over is a Confirm method: only a confirmed control call runs it.
func TestStartOverIsConfirmOnly(t *testing.T) {
	methods := urStartOverMethods(&testUrStartOverTarget{})
	if len(methods) != 1 || methods[0].Name != urMethodStartOver || !methods[0].Confirm {
		t.Fatalf("methods %+v", methods)
	}
	if _, err := methods[0].Handler(t.Context(), &sidecar.DaemonCall{}); err == nil || errors.Is(err, context.Canceled) {
		t.Errorf("a start over of no network: %v", err)
	}
	if methods := urStartOverMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Error("a target with no Sidecar starts one over")
	}
}
