// The local fixture has a sealed review identity, no real host or side effect.
package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A dry run, a refusal and final confirmed actions all use the registered paths.
func TestUrImportChanges(t *testing.T) {
	digest := sidecar.ProgramSha256{1}
	before := strings.Repeat("a", 40)
	after := strings.Repeat("b", 40)
	applied := []string{}
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodComputeDisclosureList, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &sidecar.ComputeDisclosureList{Disclosures: []*sidecar.ComputeDisclosureView{{Id: "import:enclave", Version: 1, Asks: true, Covered: true}, {Id: "enclave:hippius", Version: 1, Asks: true, Covered: true}}}, nil
		}}); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{sidecar.DaemonMethodPackFeatured, sidecar.DaemonMethodPackChanges, sidecar.DaemonMethodPackUpdate,
			sidecar.DaemonMethodPackRemoval, sidecar.DaemonMethodPackRemove, sidecar.DaemonMethodPackWarning, sidecar.DaemonMethodPackKeep} {
			err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				var request sidecar.ProgramPackChange
				if json.Unmarshal(call.Params, &request) != nil {
					return nil, sidecar.ErrProgramImportTree
				}
				if name == sidecar.DaemonMethodPackFeatured && request.Category == "coding" && !call.Confirmed {
					return []sidecar.ProgramImportCard{{Skill: sidecar.ProgramFeaturedSkill{Name: "folding", Category: "coding", Summary: "Fixture"}, PricePerHour: 120_000_000}}, nil
				}
				if request.Input != "folding" {
					return nil, sidecar.ErrProgramImportChanged
				}
				if call.Confirmed {
					if request.Reviewed != digest {
						return nil, sidecar.ErrProgramImportChanged
					}
					applied = append(applied, name)
					switch name {
					case sidecar.DaemonMethodPackUpdate:
						if !request.LicenceReviewed {
							return nil, sidecar.ErrProgramImportLicence
						}
						return &sidecar.ProgramImportProgress{Phase: "ready"}, nil
					case sidecar.DaemonMethodPackRemove:
						return true, nil
					case sidecar.DaemonMethodPackKeep:
						return request.Reason == "Unsafe script", nil
					}
					return nil, sidecar.ErrProgramImportChanged
				}
				switch name {
				case sidecar.DaemonMethodPackChanges:
					return &sidecar.ProgramImportUpdate{Before: &sidecar.ProgramImportReference{Name: "folding", Fields: &protocol.ImportFields{Commit: before}},
						After:    &sidecar.ProgramPackReview{Offer: &sidecar.ProgramImportOffer{Provider: "hippius", Label: "AP", PricePerHour: 120_000_000}, Reference: &sidecar.ProgramImportReference{Name: "folding", Fields: &protocol.ImportFields{Commit: after, UpdateOf: before}}},
						Commits:  []sidecar.ProgramImportCommit{{Commit: after, Author: "A developer", Message: "note\u202e"}},
						Hosts: []sidecar.ProgramImportHostChange{{Host: "packages.example", Added: true, Reason: "the setup names it"}},
						Stop:  "The licence changed: MIT to Apache-2.0.", Licences: []sidecar.ProgramImportLicenceChange{{Folder: ".", Before: "MIT", After: "Apache-2.0"}}, NeedsLicenceReview: true, Digest: digest}, nil
				case sidecar.DaemonMethodPackRemoval:
					return &sidecar.ProgramImportRemoval{Name: "folding", Commit: before, Enclave: "enclave", Digest: digest}, nil
				case sidecar.DaemonMethodPackWarning:
					return &sidecar.ProgramImportNotice{Withdrawal: sidecar.ProgramFeaturedDelisting{Name: "folding", Reason: "Unsafe script"}, Commit: before, Digest: digest}, nil
				}
				return nil, sidecar.ErrProgramImportChanged
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	tty := &testTty{lines: []string{"n", "y", "y", "y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	run := func(a ...string) {
		t.Helper()
		if code := cli.main(t.Context(), append([]string{"ur", "import"}, a...)); code != urExitOk {
			t.Fatal(code, stderr.String())
		}
	}
	run("featured", "--category", "coding")
	run("update", "folding", "--dry-run")
	if !strings.Contains(stdout.String(), "$0.12/hour") || !strings.Contains(stdout.String(), "Apache-2.0") || !strings.Contains(stdout.String(), after) ||
		strings.ContainsRune(stdout.String(), '\u202e') || tty.written.Len() > 0 || len(applied) != 0 ||
		!strings.Contains(stdout.String(), "New setup host packages.example  the setup names it, closed unless you add --keep=host:packages.example\n") ||
		!strings.Contains(stdout.String(), "\nThe licence changed: MIT to Apache-2.0.\n") {
		t.Fatal(stdout.String())
	}
	run("update", "folding")
	if len(applied) != 0 {
		t.Fatal("declined change applied")
	}
	run("update", "folding")
	run("remove", "folding")
	run("keep", "folding")
	if strings.Join(applied, ",") != "import.update,import.remove,import.keep" || !strings.Contains(tty.written.String(), "Unsafe script") ||
		!strings.Contains(tty.written.String(), "branches and open pull requests stay") || !strings.Contains(tty.written.String(), "Accept the changed licences") {
		t.Fatal(applied, tty.written.String())
	}
}
