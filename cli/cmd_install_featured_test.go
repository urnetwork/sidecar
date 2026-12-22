// No public skills are offered in a release with no approved folders. Use
// the same local card and exact approval fixture as the terminal picker.
package main

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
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
		names, err := urInstallSelect(ctx, cli, opts, nil, home, state, selection)
		if err != nil || len(names) != 0 || len(selection.selected) != 1 || selection.selected[0].Skill.Name != skill.Name || imports.Load() != 1 {
			t.Fatal("checklist selections", err, names, tty.written.String())
		}
		if err := urInstallBatch(ctx, cli, opts, nil, names, home, state, "ur", false, "", "", selection); err != nil {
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
		err := urInstallBatch(t.Context(), cli, docopt.Opts{flag: true}, nil, nil, home, state, "ur", false, "", "", selection)
		if !errors.Is(err, errUrNoTty) || tty.written.Len() != 0 {
			t.Fatal("automatic approval", flag, err)
		}
	}
	selection.reviews = make([]*sidecar.ProgramPackReview, 2)
	if got := selection.question(3); got != "Write these changes to 3 harnesses' files and import 2 featured skills?" {
		t.Fatal(got)
	}
}
