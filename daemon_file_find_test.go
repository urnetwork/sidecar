//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
)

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
		networks := newTestCallerNetworks(t)
		guard := daemonCallGuardOf(networks.daemon, &DaemonHello{PeerPid: one.pid})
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
		if kept := networks.run(); slices.Contains(kept.Marks, daemonContentPrivateMark) != one.marked || kept.Tainted != one.tainted {
			t.Errorf("%s: the run is %+v", one.name, kept)
		}
	}

	// a caller that the system doesn't name is no person, and gets nothing private
	networks := newTestCallerNetworks(t)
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
		if out, err := daemonFindFiles(t.Context(), daemonCallGuardOf(networks.daemon, hello), FileFindArgs{Query: "rent"}, mail, private); out != nil || !errors.Is(err, errDaemonContentUntold) {
			t.Errorf("an unknown caller: %+v, %v", out, err)
		}
	}
	if out, err := daemonFindFiles(t.Context(), daemonNoGuard{}, FileFindArgs{Query: "rent"}, mail, private); out != nil || !errors.Is(err, ErrDaemonMethodUnruled) {
		t.Errorf("without a guard: %+v, %v", out, err)
	}
}
