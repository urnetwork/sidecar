// The local fixture has a sealed review identity, no real host or side effect.
package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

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
						After:   &sidecar.ProgramPackReview{Offer: &sidecar.ProgramImportOffer{Provider: "hippius", Label: "AP", PricePerHour: 120_000_000}, Reference: &sidecar.ProgramImportReference{Name: "folding", Fields: &protocol.ImportFields{Commit: after, UpdateOf: before}}},
						Commits: []sidecar.ProgramImportCommit{{Commit: after, Author: "A developer", Message: "note\u202e"}},
						Hosts:   []sidecar.ProgramImportHostChange{{Host: "packages.example", Added: true, Reason: "the setup names it"}},
						Stop:    "The licence changed: MIT to Apache-2.0.", Licences: []sidecar.ProgramImportLicenceChange{{Folder: ".", Before: "MIT", After: "Apache-2.0"}}, NeedsLicenceReview: true, Digest: digest}, nil
				case sidecar.DaemonMethodPackRemoval:
					return &sidecar.ProgramImportRemoval{Name: "folding", Commit: before, Enclave: "enclave", Digest: digest,
						Line: "This deletes the enclave and its snapshot. Your program history, branches and open pull requests stay."}, nil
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

// A removal the person approves later than a call may take still ends well: only its connection is under CallTimeout
// (§43.17; IMP-14).
func TestUrImportRemoveOutlastsTheCallTimeout(t *testing.T) {
	const callTimeout = 2 * time.Second
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for name, handler := range map[string]func(ctx context.Context) (any, error){
			sidecar.DaemonMethodPackRemoval: func(ctx context.Context) (any, error) {
				return &sidecar.ProgramImportRemoval{Name: "folding", Commit: strings.Repeat("a", 40), Enclave: "enclave",
					Line: "This deletes the enclave and its snapshot.", Digest: sidecar.ProgramSha256{1}}, nil
			},
			sidecar.DaemonMethodPackRemove: func(ctx context.Context) (any, error) {
				// it starts after the caller's own timeout did, so the answer comes when that has passed
				select {
				case <-time.After(callTimeout + callTimeout/2):
					return true, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			},
		} {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return handler(ctx)
			}}); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, stderr := newTestUrCli(started.socketPath)
	cli.settings.CallTimeout = callTimeout
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	if code := cli.main(t.Context(), []string{"ur", "import", "remove", "folding"}); code != urExitOk {
		t.Fatal(code, stderr.String())
	}
}

// Show says a removed import was removed, with no price, controls or warning of an installation that is gone. A pulled one
// says its policy's line, and the fix only where a later release has one.
func TestUrImportShowRemovedAndPulled(t *testing.T) {
	commit := strings.Repeat("a", 40)
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for name, handler := range map[string]func(input string) any{
			sidecar.DaemonMethodPackList: func(input string) any {
				reference := &sidecar.ProgramImportReference{Name: input, Fields: &protocol.ImportFields{Commit: commit, Harness: "claude", Model: "model",
					Featured: &protocol.FeaturedRef{Name: input}}}
				phase := "ready"
				if input == "gone" {
					reference.Removed, phase = true, "removed"
				}
				progress := &sidecar.ProgramImportProgress{Phase: phase, Reference: reference}
				if input == "gone" || input == "pulled" {
					progress.Branches = []sidecar.ProgramImportBranchRow{
						{Repository: "ur://acme/api", Branch: "ur/" + input + "/limits", State: "open", Fetch: "git fetch ur://acme/api refs/heads/ur/" + input + "/limits"},
						{Repository: "ur://acme/api", Branch: "ur/" + input + "/older", State: "finished", PullRequest: "#7"}}
					progress.BranchesUnread = input == "gone"
				}
				if input == "refused" {
					progress.Phase = "failed"
					progress.Live = &sidecar.ProgramImportLive{SetupStep: "snapshot", Log: "The snapshot could not be verified."}
				}
				if input == "unfinished" {
					// a setup that failed: no enclave and no month, with its log
					progress.Phase = "failed"
					progress.Live = &sidecar.ProgramImportLive{SetupStep: "setup", Log: "The approved setup did not finish."}
					progress.SetupLog = []sidecar.ProgramImportLogLine{{Phase: "fetch", Text: "Checked 3 files."}, {Phase: "setup", Text: "Reached registry.example: 43 bytes.\u202e"}}
				}
				return []*sidecar.ProgramImportProgress{progress}
			},
			sidecar.DaemonMethodPackWarning: func(input string) any {
				if input == "gone" {
					t.Error("asked for a removed import's warning")
				}
				notice := &sidecar.ProgramImportNotice{Withdrawal: sidecar.ProgramFeaturedDelisting{Name: input, Date: "2026-12-03",
					Reason: "a security problem in the version you have", Advice: "Remove it."}, Commit: commit, Waits: "you to remove, update or keep it"}
				if input == "fixed" {
					notice.Update = strings.Repeat("b", 40)
				}
				return notice
			},
		} {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				var request struct {
					Input string `json:"input"`
				}
				if err := json.Unmarshal(call.Params, &request); err != nil {
					return nil, err
				}
				return handler(request.Input), nil
			}}); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	for name, want := range map[string]struct {
		has  []string
		lack []string
	}{
		"gone": {has: []string{"gone  removed  claude  model  " + commit + "\nur/gone/limits  open  git fetch ur://acme/api refs/heads/ur/gone/limits\nur/gone/older  finished  pull request #7\nYour records can't be reached now"},
			lack: []string{"this month", "pulled from"}},
		"pulled": {has: []string{"pulled was pulled from Featured skills on 2026-12-03: a security problem in the version you have.  Remove it.  The warning waits for you to remove, update or keep it.\n", "this month",
			"\nur/pulled/limits  open  git fetch ur://acme/api refs/heads/ur/pulled/limits\nur/pulled/older  finished  pull request #7\n"}, lack: []string{"later release", "can't be reached"}},
		"fixed":      {has: []string{"Remove it.  A later release features " + strings.Repeat("b", 40) + ", which ur import update fixed shows.  The warning waits for you to remove, update or keep it.\n"}},
		"refused":    {has: []string{"refused  failed  ", "this month\nsnapshot: The snapshot could not be verified.\n"}},
		"unfinished": {has: []string{"unfinished  failed  ", "\nsetup: The approved setup did not finish.\n", "\nfetch: Checked 3 files.\nsetup: Reached registry.example: 43 bytes."}, lack: []string{"\u202e"}},
	} {
		stdout.Reset()
		if code := cli.main(t.Context(), []string{"ur", "import", "show", name}); code != urExitOk {
			t.Fatal(name, code, stderr.String())
		}
		for _, text := range want.has {
			if !strings.Contains(stdout.String(), text) {
				t.Errorf("%s lacks %q:\n%s", name, text, stdout.String())
			}
		}
		for _, text := range want.lack {
			if strings.Contains(stdout.String(), text) {
				t.Errorf("%s shows %q:\n%s", name, text, stdout.String())
			}
		}
	}
}
