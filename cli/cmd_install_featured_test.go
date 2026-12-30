// No public skills are offered in a release with no approved folders. Use
// the same local card and exact approval fixture as the terminal picker.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

func testFeaturedInstallRequest(t *testing.T, socket string, skill sidecar.ProgramFeaturedSkill, imports *atomic.Int32) {
	t.Helper()
	ctx := t.Context()
	for _, answer := range []string{"n", "y"} {
		cli, tty, home, state, _ := testInstallBatch(t, "1", answer)
		cli.socketPath = func(string) (string, error) { return socket, nil }
		pin := sidecar.ProgramFeaturedSource{Name: skill.Name, Repository: skill.Repo, Commit: skill.Commit, TreeSha256: skill.TreeSha256}
		alternate := pin
		alternate.Name = "spec-kit"
		selection := &urInstallSkills{network: "net", available: []sidecar.ProgramFeaturedSource{pin, alternate}}
		opts := docopt.Opts{}
		names, err := urInstallSelect(ctx, cli, opts, nil, home, state, selection, &urInstallTunHelper{})
		if err != nil || len(names) != 0 || len(selection.selected) != 1 || selection.selected[0].Skill.Name != skill.Name || imports.Load() != 1 {
			t.Fatal("checklist selections", err, names, tty.written.String())
		}
		if err := urInstallBatch(ctx, cli, opts, nil, names, home, state, "ur", false, "", "", selection, &urInstallTunHelper{}); err != nil {
			t.Fatal(err, tty.written.String())
		}
		text := tty.written.String()
		if !strings.Contains(text, "Featured skills, each in its own enclave") || !strings.Contains(text, "1 [ ] Engineering") ||
			!strings.Contains(text, "per running hour") || !strings.Contains(text, "Import 1 featured skill? [y/N]") ||
			strings.Count(text, "[y/N]") != 1 || strings.Contains(text, "[x]") {
			t.Fatal(text)
		}
		if answer == "y" && imports.Load() != 2 || answer == "n" && imports.Load() != 1 {
			t.Fatal("unexpected Get count", imports.Load())
		}
	}
}

func TestUrInstallFeatured(t *testing.T) {
	cli, tty, home, state, _ := testInstallBatch(t)
	selection := &urInstallSkills{}
	list := &urInstallChecklist{}
	if err := selection.addRows(t.Context(), cli, list); err != nil || len(list.rows) > 0 || tty.written.Len() != 0 {
		t.Fatal("empty release must leave the checklist untouched")
	}
	selection.selected = []sidecar.ProgramImportCard{{}}
	for _, flag := range []string{"--all", "--yes", "--dry-run"} {
		err := urInstallBatch(t.Context(), cli, docopt.Opts{flag: true}, nil, nil, home, state, "ur", false, "", "", selection, &urInstallTunHelper{})
		if !errors.Is(err, errUrNoTty) || tty.written.Len() != 0 {
			t.Fatal("automatic approval", flag, err)
		}
	}
	selection.reviews = make([]*sidecar.ProgramPackReview, 2)
	if got := selection.question(3); got != "Write these changes to 3 harnesses' files and import 2 featured skills?" {
		t.Fatal(got)
	}
}

// One answer asks for every import at once: each Get here answers only once all have arrived, as the phone decides them
// in whatever order (§43.17; IMP-18). One that fails is named, one the person declined says so, and the other still ends.
func TestUrInstallAsksForImportsTogether(t *testing.T) {
	var arrived atomic.Int32
	both := make(chan struct{})
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodPackGet, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			var request sidecar.ProgramPackRequest
			if json.Unmarshal(call.Params, &request) != nil || !call.Confirmed {
				return nil, sidecar.ErrProgramImportTree
			}
			if arrived.Add(1) == 3 {
				close(both)
			}
			select {
			case <-both:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			switch request.Reference.Name {
			case "gluing":
				return nil, sidecar.ErrProgramImportChanged
			case "cutting":
				return nil, sidecar.ErrProgramImportDeclined
			}
			return &sidecar.ProgramImportProgress{Phase: "ready"}, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	skills := &urInstallSkills{}
	for _, name := range []string{"folding", "gluing", "cutting"} {
		skills.reviews = append(skills.reviews, &sidecar.ProgramPackReview{
			Reference: &sidecar.ProgramImportReference{Name: name, Task: "build", Fields: &protocol.ImportFields{}},
			Offer:     &sidecar.ProgramImportOffer{Provider: "hippius", PricePerHour: 1},
		})
	}
	err := skills.request(t.Context(), cli)
	if err == nil || err.Error() != "check the import of gluing in Programs before retrying\ncutting: This import was declined, so nothing was imported." {
		t.Fatalf("got %v", err)
	}
	if stdout.String() != "folding · ready\n" || !strings.Contains(stderr.String(), "folding, gluing, cutting: waiting for your approval") {
		t.Fatalf("got %q and %q", stdout, stderr)
	}
}
