//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// A daemon that hosts two networks, with a run in the second alone, of a harness that isn't listed and gives no mark.
// Process 50 is the person's `ur`, 70 one that the harness's shell runs.
func newTestFileFindNetworks(t *testing.T) (*Daemon, func() *RunFile) {
	t.Helper()
	table := &testMarkTable{testProcessTable: testProcessTable{}, marks: map[int]string{10: "", 50: "", 60: "", 70: ""}}
	table.add(10, 1, 100, "zsh")
	table.add(50, 10, 500, "ur")
	table.add(60, 10, 600, "renamed")
	table.add(70, 60, 700, "ur")
	daemon := newDispatchTestDaemon(t)
	daemon.settings.Ingest.Processes = table
	var runs *RunStore
	for range 2 {
		network := NewId()
		hosted := &Sidecar{settings: DefaultSidecarSettings(), networkId: &network, log: NewNoopLogger()}
		hosted.settings.Ingest.Processes = table
		hosted.instance = newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
		if err := hosted.instance.Unlock(nil); err != nil {
			t.Fatal(err)
		}
		enrollTestNetwork(t, hosted.instance, network)
		if err := daemon.AddSidecar(network, hosted); err != nil {
			t.Fatal(err)
		}
		var err error
		if runs, err = hosted.Runs(); err != nil {
			t.Fatal(err)
		}
	}
	run := &RunFile{RunId: NewId(), Harness: "renamed", ProcessId: 60, ProcessStartMillis: 600}
	if err := runs.Create(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	return daemon, func() *RunFile {
		t.Helper()
		kept, err := runs.Get(run.RunId)
		if err != nil {
			t.Fatal(err)
		}
		return kept
	}
}

// Whose search it is doesn't depend on the network that is asked: an agent of another hosted network's run never
// searches as the person, and that run takes the private mark and the taint. A private answer marks it with no mail
// in it, too, and no answer comes without the mark.
func TestDaemonFileFindKnowsEveryNetworksRuns(t *testing.T) {
	for _, one := range []struct {
		name      string
		pid       int64
		untrusted string
		private   bool
		// what the asked network lets an agent use
		agents  FileFindMail
		want    FileFindMail
		marked  bool
		tainted bool
	}{
		{name: "the person", pid: 50, untrusted: "include", private: true, agents: FileFindMailRun, want: FileFindMailPerson},
		{name: "an agent with mail", pid: 70, private: true, agents: FileFindMailRun, want: FileFindMailRun, marked: true},
		{name: "an agent without mail, by a session", pid: 70, private: true, agents: FileFindMailNone, want: FileFindMailNone, marked: true},
		{name: "an agent's names alone", pid: 70, agents: FileFindMailRun, want: FileFindMailRun},
		{name: "an agent that includes outside words", pid: 70, untrusted: "include", agents: FileFindMailNone, want: FileFindMailNone, tainted: true},
	} {
		daemon, run := newTestFileFindNetworks(t)
		guard := daemonCallGuardOf(daemon, &DaemonHello{PeerPid: one.pid})
		asked := FileFindMail(99)
		out, err := daemonFindFiles(t.Context(), guard, FileFindArgs{Query: "rent", Untrusted: one.untrusted}, func(ctx context.Context, underHarness bool) FileFindMail {
			if !underHarness {
				return FileFindMailPerson
			}
			return one.agents
		}, func(ctx context.Context, args FileFindArgs, taint func(ctx context.Context) error) (*FileFindResult, error) {
			asked = args.Mail
			if args.Untrusted == "include" {
				if err := taint(ctx); err != nil {
					return nil, err
				}
			}
			return &FileFindResult{Private: one.private}, nil
		})
		if err != nil || out == nil || asked != one.want {
			t.Errorf("%s: %+v, %v, with the mail of %d", one.name, out, err, asked)
		}
		if kept := run(); slices.Contains(kept.Marks, daemonContentPrivateMark) != one.marked || kept.Tainted != one.tainted {
			t.Errorf("%s: the run is %+v", one.name, kept)
		}
	}

	// a caller that the system doesn't name is no person, and gets nothing private
	daemon, _ := newTestFileFindNetworks(t)
	private := func(ctx context.Context, args FileFindArgs, taint func(ctx context.Context) error) (*FileFindResult, error) {
		if args.Mail != FileFindMailNone {
			t.Errorf("an unknown caller searched the mail of %d", args.Mail)
		}
		return &FileFindResult{Private: true}, nil
	}
	mail := func(ctx context.Context, underHarness bool) FileFindMail {
		if !underHarness {
			return FileFindMailPerson
		}
		return FileFindMailNone
	}
	for _, hello := range []*DaemonHello{nil, {}} {
		if out, err := daemonFindFiles(t.Context(), daemonCallGuardOf(daemon, hello), FileFindArgs{Query: "rent"}, mail, private); out != nil || !errors.Is(err, errDaemonContentUntold) {
			t.Errorf("an unknown caller: %+v, %v", out, err)
		}
	}
	if out, err := daemonFindFiles(t.Context(), daemonNoGuard{}, FileFindArgs{Query: "rent"}, mail, private); out != nil || !errors.Is(err, ErrDaemonMethodUnruled) {
		t.Errorf("without a guard: %+v, %v", out, err)
	}
}
