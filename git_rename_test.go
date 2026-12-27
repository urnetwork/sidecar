//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// GIT-M13-04's rename tests (DESIGN-COMPUTE §13.4's renames row): exact renames, a copy where one blob is added twice,
// basename matches, similar pairs either side of the 50% threshold, ties broken as git breaks them, and the limit past
// which inexact detection stops with git's warning, each the same as stock git's --name-status, --stat and patch,
// where the host has git.

package sidecar_test

import (
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Lines of n numbered lines, a prefix telling files apart.
func gitRenameLines(prefix string, n int) string {
	lines := strings.Builder{}
	for i := 0; i < n; i += 1 {
		fmt.Fprintf(&lines, "%s line %d of a file long enough to compare\n", prefix, i)
	}
	return lines.String()
}

// The same text with the first changed lines of it rewritten.
func gitRenameEdited(text string, changed int) string {
	lines := strings.SplitAfter(text, "\n")
	for i := 0; i < changed && i < len(lines); i += 1 {
		if lines[i] != "" {
			lines[i] = fmt.Sprintf("rewritten %d\n", i)
		}
	}
	return strings.Join(lines, "")
}

// Exact and similar renames, a copy, basename pairs, the 50% boundary and ties: stock git's pairs and scores.
func TestRenameParity(t *testing.T) {
	repository, dir := gitDiffRepository(t)
	base := gitRenameLines("base", 20)
	a := gitDiffCommit(t, repository, map[string]gitDiffCorpusFile{
		"exact/one.txt":    {content: gitRenameLines("exact", 10)},
		"copied/src.txt":   {content: gitRenameLines("copied", 10)},
		"similar/a.txt":    {content: base},
		"boundary/b49.txt": {content: gitRenameLines("b49", 100)},
		"boundary/b51.txt": {content: gitRenameLines("b51", 100)},
		"name/keep.go":     {content: gitRenameLines("keep", 12)},
		"tie/x.txt":        {content: gitRenameLines("tie", 10)},
		"tie/y.txt":        {content: gitRenameLines("tie", 10)},
		"link":             {content: "target", mode: sidecar.EvsGitModeSymlink},
	}, nil)
	b := gitDiffCommit(t, repository, map[string]gitDiffCorpusFile{
		"moved/one.txt":     {content: gitRenameLines("exact", 10)},
		"copied/a.txt":      {content: gitRenameLines("copied", 10)},
		"copied/b.txt":      {content: gitRenameLines("copied", 10)},
		"similar/b.txt":     {content: gitRenameEdited(base, 6)},
		"boundary/c49":      {content: gitRenameEdited(gitRenameLines("b49", 100), 51)},
		"boundary/c51":      {content: gitRenameEdited(gitRenameLines("b51", 100), 49)},
		"elsewhere/keep.go": {content: gitRenameEdited(gitRenameLines("keep", 12), 2)},
		"tie/z.txt":         {content: gitRenameLines("tie", 10)},
		"moved-link":        {content: "target", mode: sidecar.EvsGitModeSymlink},
	}, &a)
	gitDiffCompareCommits(t, "renames", repository, dir, a, b)
	diff, err := repository.Diff(t.Context(), &sidecar.GitDiffArgs{From: a.String(), To: b.String(), Context: -1})
	if err != nil {
		t.Fatal(err)
	}
	statuses := map[string]string{}
	for _, file := range diff.Files {
		statuses[file.NewPath+"<-"+file.OldPath] = string(file.Status)
	}
	for _, want := range []string{"moved/one.txt<-exact/one.txt", "similar/b.txt<-similar/a.txt", "elsewhere/keep.go<-name/keep.go", "moved-link<-link"} {
		if statuses[want] != "R" {
			t.Errorf("%s reads %q among %v", want, statuses[want], statuses)
		}
	}
}

// Past the rename limit inexact detection stops, as git's does, with its warning; exact renames are still found.
func TestRenameParityPastTheLimit(t *testing.T) {
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git on this host")
	}
	settings := sidecar.DefaultGitSettings()
	settings.RenameDiffLimit = 2
	dir, fileSystem := gitWorldWorktree(t)
	repository, err := sidecar.InitGitRepository(t.Context(), &sidecar.GitInitArgs{FileSystem: fileSystem, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	before, after := map[string]gitDiffCorpusFile{}, map[string]gitDiffCorpusFile{}
	for i := 0; i < 3; i += 1 {
		text := gitRenameLines(fmt.Sprintf("similar %d", i), 10)
		before[fmt.Sprintf("old/%d.txt", i)] = gitDiffCorpusFile{content: text}
		after[fmt.Sprintf("new/%d.md", i)] = gitDiffCorpusFile{content: gitRenameEdited(text, 2)}
	}
	before["exact.txt"] = gitDiffCorpusFile{content: "the same\n"}
	after["moved/exact.txt"] = gitDiffCorpusFile{content: "the same\n"}
	a := gitDiffCommit(t, repository, before, nil)
	b := gitDiffCommit(t, repository, after, &a)
	diff, err := repository.Diff(t.Context(), &sidecar.GitDiffArgs{From: a.String(), To: b.String(), Context: -1})
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(gitPath, "-c", "diff.renameLimit=2", "diff", "--name-status", a.String(), b.String())
	command.Dir = dir
	command.Env = []string{"HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "LC_ALL=C", "PATH=" + os.Getenv("PATH")}
	stderr := &strings.Builder{}
	command.Stderr = stderr
	out, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := gitDiffText(diff.NameStatus()); got != string(out) {
		t.Errorf("past the limit:\n--- stock git\n%s--- bundled git\n%s", out, got)
	}
	if got := gitDiffText(diff.Warnings); got != stderr.String() {
		t.Errorf("the warnings:\n--- stock git\n%s--- bundled git\n%s", stderr.String(), got)
	}
}

// Random moves with random edits among unrelated additions and deletions, so destinations compete for sources, keep
// their best candidates and take them best first, some across a shared basename: the pairs and scores the same as
// stock git's in every form.
func TestRenameParityRandom(t *testing.T) {
	repository, dir := gitDiffRepository(t)
	// one seed, so a draw that fails is drawn again
	random := rand.New(rand.NewPCG(1767398400, 0))
	vocabulary := []string{}
	for i := 0; i < 40; i += 1 {
		vocabulary = append(vocabulary, fmt.Sprintf("a line of text number %d for the rename corpus\n", i))
	}
	text := func(count int) string {
		lines := strings.Builder{}
		for ; 0 < count; count -= 1 {
			lines.WriteString(vocabulary[random.IntN(len(vocabulary))])
		}
		return lines.String()
	}
	edit := func(content string, percent int) string {
		lines := strings.SplitAfter(content, "\n")
		for i := range lines {
			if lines[i] != "" && random.IntN(100) < percent {
				lines[i] = vocabulary[random.IntN(len(vocabulary))]
			}
		}
		return strings.Join(lines, "")
	}
	directories := []string{"", "src/", "docs/", "src/deep/"}
	for round := 0; round < 12; round += 1 {
		before, after := map[string]gitDiffCorpusFile{}, map[string]gitDiffCorpusFile{}
		for i := random.IntN(12) + 4; 0 < i; i -= 1 {
			name := fmt.Sprintf("%sfile%d.txt", directories[random.IntN(len(directories))], random.IntN(30))
			content := text(4 + random.IntN(30))
			before[name] = gitDiffCorpusFile{content: content}
			switch pick := random.IntN(10); {
			case pick < 3:
				after[name] = gitDiffCorpusFile{content: content}
			case pick < 8:
				moved := fmt.Sprintf("%smoved%d.txt", directories[random.IntN(len(directories))], random.IntN(30))
				if random.IntN(3) == 0 {
					moved = directories[random.IntN(len(directories))] + gitRenameBaseName(name)
				}
				after[moved] = gitDiffCorpusFile{content: edit(content, random.IntN(90))}
			}
		}
		for i := random.IntN(4); 0 < i; i -= 1 {
			after[fmt.Sprintf("new/unrelated%d.txt", i)] = gitDiffCorpusFile{content: text(5 + random.IntN(20))}
		}
		a := gitDiffCommit(t, repository, before, nil)
		b := gitDiffCommit(t, repository, after, &a)
		gitDiffCompareCommits(t, fmt.Sprintf("rename round %d", round), repository, dir, a, b)
	}
}

// What follows a path's last slash.
func gitRenameBaseName(path string) string {
	return path[strings.LastIndexByte(path, '/')+1:]
}
