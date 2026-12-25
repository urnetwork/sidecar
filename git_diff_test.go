//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// GIT-M13-04's diff tests (DESIGN-COMPUTE §13.5's diff row): the bundled git's diff of two commits, and of the index
// and the worktree, reads byte for byte as stock git's on the corpus in testdata/git/diff/ and on random edits made
// with a fixed seed, in every form (unified at several contexts, --stat, --name-only, --name-status), where the host
// has git; a NUL in the first 8,000 bytes makes a file binary; and the line diff is minimal where it should be.

package sidecar_test

import (
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A repository for the corpus: the bundled git's layout on a temporary directory, which stock git reads too.
func gitDiffRepository(t *testing.T) (*sidecar.GitRepository, string) {
	t.Helper()
	dir, fileSystem := gitWorldWorktree(t)
	repository, err := sidecar.InitGitRepository(t.Context(), &sidecar.GitInitArgs{FileSystem: fileSystem})
	if err != nil {
		t.Fatal(err)
	}
	return repository, dir
}

// One file of a corpus tree: its content and mode.
type gitDiffCorpusFile struct {
	content string
	mode    uint32
}

// A commit of files, by path, with parent where given, through the store alone.
func gitDiffCommit(t *testing.T, repository *sidecar.GitRepository, files map[string]gitDiffCorpusFile, parent *sidecar.EvsGitOid) sidecar.EvsGitOid {
	t.Helper()
	objects := repository.Objects()
	held := map[string]gitTestFile{}
	for path, file := range files {
		oid, err := objects.WriteBlob(strings.NewReader(file.content), int64(len(file.content)))
		if err != nil {
			t.Fatal(err)
		}
		mode := file.mode
		if mode == 0 {
			mode = sidecar.EvsGitModeFile
		}
		held[path] = gitTestFile{mode: mode, oid: oid}
	}
	ident, err := (&sidecar.EvsGitIdent{Name: []byte("corpus"), Email: []byte("corpus@example.com"), TimeSeconds: 1767225600, TimeZone: "+0000"}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	commit := &sidecar.EvsGitCommit{TreeOid: gitTestTree(t, objects, held), Author: ident, Committer: ident, Message: []byte("corpus\n")}
	if parent != nil {
		commit.ParentOids = []sidecar.EvsGitOid{*parent}
	}
	oid, err := objects.WriteCommit(commit)
	if err != nil {
		t.Fatal(err)
	}
	return oid
}

// Stock git in dir with no config but what args name, its standard output, or a skip where the host has none.
func gitDiffStock(t *testing.T, dir string, args ...string) string {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git on this host")
	}
	command := exec.Command(gitPath, append([]string{"-c", "core.abbrev=7"}, args...)...)
	command.Dir = dir
	command.Env = []string{"HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "LC_ALL=C", "PATH=" + os.Getenv("PATH")}
	out, err := command.Output()
	if err != nil {
		t.Fatalf("git %s: %v", strings.Join(args, " "), err)
	}
	return string(out)
}

// The text of lines as git prints them: each with its LF.
func gitDiffText(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// Every form of the diff from a to b, the bundled git's against stock git's.
func gitDiffCompareCommits(t *testing.T, label string, repository *sidecar.GitRepository, dir string, a sidecar.EvsGitOid, b sidecar.EvsGitOid) {
	t.Helper()
	for _, context := range []int{3, 0, 1, 10} {
		diff, err := repository.Diff(t.Context(), &sidecar.GitDiffArgs{From: a.String(), To: b.String(), Context: context})
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		forms := []struct {
			name  string
			lines []string
			args  []string
		}{
			{name: "patch", lines: diff.Patch(), args: []string{"diff", fmt.Sprintf("-U%d", context)}},
			{name: "stat", lines: diff.Stat(), args: []string{"diff", "--stat"}},
			{name: "name-only", lines: diff.NameOnly(), args: []string{"diff", "--name-only"}},
			{name: "name-status", lines: diff.NameStatus(), args: []string{"diff", "--name-status"}},
		}
		for _, form := range forms {
			if form.name != "patch" && context != 3 {
				continue
			}
			want := gitDiffStock(t, dir, append(form.args, a.String(), b.String())...)
			if got := gitDiffText(form.lines); got != want {
				t.Errorf("%s, %s at -U%d:\n--- stock git\n%s--- bundled git\n%s", label, form.name, context, want, got)
			}
		}
	}
}

// The corpus's cases: testdata/git/diff/<case>/{a,b}/, each tree's files compared commit to commit.
func TestDiffParityCorpus(t *testing.T) {
	cases, err := os.ReadDir(filepath.Join("testdata", "git", "diff"))
	if err != nil {
		t.Fatal(err)
	}
	repository, dir := gitDiffRepository(t)
	// a case's side: every file under it, which must stand, so a corpus laid out wrong fails rather than passing on
	// two empty trees
	read := func(root string) map[string]gitDiffCorpusFile {
		files := map[string]gitDiffCorpusFile{}
		err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			relative, _ := filepath.Rel(root, path)
			files[filepath.ToSlash(relative)] = gitDiffCorpusFile{content: string(content)}
			return nil
		})
		if err != nil {
			t.Fatalf("corpus side %s: %v", root, err)
		}
		return files
	}
	compared := 0
	for _, entry := range cases {
		if !entry.IsDir() {
			continue
		}
		root := filepath.Join("testdata", "git", "diff", entry.Name())
		a := gitDiffCommit(t, repository, read(filepath.Join(root, "a")), nil)
		b := gitDiffCommit(t, repository, read(filepath.Join(root, "b")), &a)
		gitDiffCompareCommits(t, entry.Name(), repository, dir, a, b)
		compared += 1
	}
	if compared < 9 {
		t.Fatalf("the corpus holds %d cases, not the 9 it was written with", compared)
	}
}

// Random edits with a fixed seed, over lines drawn from a small set so many repeat, and over indented code with blank
// lines, where the indent heuristic places the hunks: every form the same as stock git's.
func TestDiffParityRandomEdits(t *testing.T) {
	repository, dir := gitDiffRepository(t)
	// one seed, so a draw that fails is drawn again
	random := rand.New(rand.NewPCG(1767225600, 0))
	alphabets := [][]string{
		{"a\n", "b\n", "c\n", "d\n", "\n", "}\n", "{\n"},
		{"func f() {\n", "\tx := 1\n", "\treturn x\n", "}\n", "\n", "\tif x {\n", "\t\ty()\n", "\t}\n", "// note\n"},
		{"alpha\n", "beta\n", "gamma\n", "delta\n", "epsilon\n", "zeta\n", "eta\n", "theta\n"},
	}
	for round := 0; round < 60; round += 1 {
		alphabet := alphabets[round%len(alphabets)]
		lines := []string{}
		for count := random.IntN(120); 0 < count; count -= 1 {
			lines = append(lines, alphabet[random.IntN(len(alphabet))])
		}
		edited := []string{}
		for _, line := range lines {
			switch random.IntN(10) {
			case 0:
			case 1:
				edited = append(edited, alphabet[random.IntN(len(alphabet))], line)
			case 2:
				edited = append(edited, alphabet[random.IntN(len(alphabet))])
			default:
				edited = append(edited, line)
			}
		}
		before, after := strings.Join(lines, ""), strings.Join(edited, "")
		if random.IntN(4) == 0 {
			after = strings.TrimSuffix(after, "\n")
		}
		a := gitDiffCommit(t, repository, map[string]gitDiffCorpusFile{"file.txt": {content: before}}, nil)
		b := gitDiffCommit(t, repository, map[string]gitDiffCorpusFile{"file.txt": {content: after}}, &a)
		gitDiffCompareCommits(t, fmt.Sprintf("round %d", round), repository, dir, a, b)
	}
}

// Modes, links, additions, deletions and a type change, each shown as git shows it.
func TestDiffParityModesAndKinds(t *testing.T) {
	repository, dir := gitDiffRepository(t)
	a := gitDiffCommit(t, repository, map[string]gitDiffCorpusFile{
		"run.sh":            {content: "#!/bin/sh\necho one\n"},
		"same.sh":           {content: "#!/bin/sh\n"},
		"link":              {content: "target", mode: sidecar.EvsGitModeSymlink},
		"turns.txt":         {content: "a file\n"},
		"gone.txt":          {content: "gone\n"},
		"empty.txt":         {content: ""},
		"dir/a.go":          {content: "package dir\n"},
		"weird name":        {content: "spaces\n"},
		"dos.txt":           {content: "one\r\ntwo\r\nthree\r\n"},
		"\u00e9t\u00e9.txt": {content: "summer\n"},
	}, nil)
	b := gitDiffCommit(t, repository, map[string]gitDiffCorpusFile{
		"run.sh":            {content: "#!/bin/sh\necho two\n", mode: sidecar.EvsGitModeExecutable},
		"same.sh":           {content: "#!/bin/sh\n", mode: sidecar.EvsGitModeExecutable},
		"link":              {content: "elsewhere", mode: sidecar.EvsGitModeSymlink},
		"turns.txt":         {content: "a file\n", mode: sidecar.EvsGitModeSymlink},
		"new.txt":           {content: "new\n"},
		"empty.txt":         {content: "now full\n"},
		"dir/a.go":          {content: "package dir\n\nfunc A() {}\n"},
		"weird name":        {content: "spaces, changed\n"},
		"tab\tname":         {content: "quoted\n"},
		"dos.txt":           {content: "one\r\n2\r\nthree\r\nfour\r\n"},
		"\u00e9t\u00e9.txt": {content: "summer, changed\n"},
	}, &a)
	gitDiffCompareCommits(t, "modes and kinds", repository, dir, a, b)
}

// The worktree against the index, the index against HEAD and the worktree against HEAD, after stock git's own add.
func TestDiffParityWorktreeAndIndex(t *testing.T) {
	repository, dir := gitDiffRepository(t)
	write := func(path string, content string) {
		full := filepath.Join(dir, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.txt", "one\ntwo\nthree\n")
	write("b.txt", "bee\n")
	write("moved/c.txt", "a file that will move, long enough to be similar\nline two\nline three\n")
	gitDiffStock(t, dir, "add", "-A")
	gitDiffStock(t, dir, "-c", "user.name=corpus", "-c", "user.email=corpus@example.com", "commit", "-q", "-m", "first")
	write("a.txt", "one\n2\nthree\nfour\n")
	gitDiffStock(t, dir, "mv", "moved/c.txt", "c.txt")
	gitDiffStock(t, dir, "add", "a.txt")
	write("a.txt", "one\n2\nthree\nfour\nfive\n")
	if err := os.Remove(filepath.Join(dir, "b.txt")); err != nil {
		t.Fatal(err)
	}
	reopened, err := sidecar.OpenGitRepository(t.Context(), &sidecar.GitOpenArgs{FileSystem: repository.FileSystem()})
	if err != nil {
		t.Fatal(err)
	}
	for _, side := range []struct {
		label string
		args  *sidecar.GitDiffArgs
		stock []string
	}{
		{label: "worktree", args: &sidecar.GitDiffArgs{Context: -1}, stock: []string{"diff"}},
		{label: "staged", args: &sidecar.GitDiffArgs{Staged: true, Context: -1}, stock: []string{"diff", "--cached"}},
		{label: "head", args: &sidecar.GitDiffArgs{From: "HEAD", Context: -1}, stock: []string{"diff", "HEAD"}},
	} {
		diff, err := reopened.Diff(t.Context(), side.args)
		if err != nil {
			t.Fatalf("%s: %v", side.label, err)
		}
		for _, form := range []struct {
			name  string
			lines []string
			flag  string
		}{
			{name: "patch", lines: diff.Patch()}, {name: "stat", lines: diff.Stat(), flag: "--stat"},
			{name: "name-status", lines: diff.NameStatus(), flag: "--name-status"},
		} {
			args := side.stock
			if form.flag != "" {
				args = append(append([]string{}, args...), form.flag)
			}
			want := gitDiffStock(t, dir, args...)
			if got := gitDiffText(form.lines); got != want {
				t.Errorf("%s, %s:\n--- stock git\n%s--- bundled git\n%s", side.label, form.name, want, got)
			}
		}
	}
}

// A NUL in a file's first 8,000 bytes makes it binary, `Binary files ... differ`, counted by its sizes in --stat; one
// past them leaves it text.
func TestBinaryDetection(t *testing.T) {
	repository, dir := gitDiffRepository(t)
	text := strings.Repeat("x", 8000)
	a := gitDiffCommit(t, repository, map[string]gitDiffCorpusFile{
		"early.bin": {content: "ab\x00cd"}, "late.txt": {content: text + "\x00 past the sniff\n"},
	}, nil)
	b := gitDiffCommit(t, repository, map[string]gitDiffCorpusFile{
		"early.bin": {content: "ab\x00cde"}, "late.txt": {content: text + "\x00 past the sniff, changed\n"}, "new.bin": {content: "\x00"},
	}, &a)
	diff, err := repository.Diff(t.Context(), &sidecar.GitDiffArgs{From: a.String(), To: b.String(), Context: -1})
	if err != nil {
		t.Fatal(err)
	}
	binary := map[string]bool{}
	for _, file := range diff.Files {
		binary[file.NewPath] = file.Binary
	}
	if !binary["early.bin"] || binary["late.txt"] || !binary["new.bin"] {
		t.Fatalf("binary: %v", binary)
	}
	patch := gitDiffText(diff.Patch())
	if !strings.Contains(patch, "Binary files a/early.bin and b/early.bin differ\n") || !strings.Contains(patch, "Binary files /dev/null and b/new.bin differ\n") {
		t.Fatalf("the patch:\n%s", patch)
	}
	gitDiffCompareCommits(t, "binary", repository, dir, a, b)
}

// The line diff's minimal answers on small vectors: the changed lines' counts are the edit distance where the
// heuristics cannot engage.
func TestMyersMinimalVectors(t *testing.T) {
	repository, _ := gitDiffRepository(t)
	for _, vector := range []struct {
		a, b           string
		added, deleted int
	}{
		{a: "", b: "", added: 0, deleted: 0},
		{a: "a\n", b: "", added: 0, deleted: 1},
		{a: "", b: "a\nb\n", added: 2, deleted: 0},
		{a: "a\nb\nc\n", b: "a\nc\n", added: 0, deleted: 1},
		{a: "a\nb\nc\na\nb\nb\na\n", b: "c\nb\na\nb\na\nc\n", added: 2, deleted: 3},
		{a: "a\nb\nc\n", b: "a\nb\nc", added: 1, deleted: 1},
		{a: "x\ny\nz\n", b: "x\ny\nz\n", added: 0, deleted: 0},
		{a: "1\n2\n3\n4\n5\n", b: "0\n1\n2\n4\n5\n6\n", added: 2, deleted: 1},
	} {
		a := gitDiffCommit(t, repository, map[string]gitDiffCorpusFile{"f": {content: vector.a}}, nil)
		b := gitDiffCommit(t, repository, map[string]gitDiffCorpusFile{"f": {content: vector.b}}, &a)
		diff, err := repository.Diff(t.Context(), &sidecar.GitDiffArgs{From: a.String(), To: b.String(), Context: -1})
		if err != nil {
			t.Fatal(err)
		}
		added, deleted := 0, 0
		for _, file := range diff.Files {
			added, deleted = added+file.Added, deleted+file.Deleted
		}
		if added != vector.added || deleted != vector.deleted {
			t.Errorf("%q -> %q: +%d -%d, want +%d -%d", vector.a, vector.b, added, deleted, vector.added, vector.deleted)
		}
	}
}

// The structured details carry what the UI shows: each file's status, paths and hunks.
func TestDiffDetails(t *testing.T) {
	repository, _ := gitDiffRepository(t)
	a := gitDiffCommit(t, repository, map[string]gitDiffCorpusFile{"a.txt": {content: "one\ntwo\n"}}, nil)
	b := gitDiffCommit(t, repository, map[string]gitDiffCorpusFile{"a.txt": {content: "one\n2\n"}}, &a)
	diff, err := repository.Diff(t.Context(), &sidecar.GitDiffArgs{From: a.String(), To: b.String(), Context: -1})
	if err != nil {
		t.Fatal(err)
	}
	details := diff.Details()
	if len(details.Files) != 1 || details.Files[0].Status != "M" || details.Files[0].NewPath != "a.txt" ||
		len(details.Files[0].Hunks) != 1 || details.Files[0].Added != 1 || details.Files[0].Deleted != 1 {
		t.Fatalf("the details: %+v", details.Files)
	}
	kinds := []string{}
	for _, line := range details.Files[0].Hunks[0].Lines {
		kinds = append(kinds, line.Kind+line.Text)
	}
	sort.Strings(kinds)
	if strings.Join(kinds, "|") != " one|+2|-two" {
		t.Fatalf("the hunk's lines: %q", kinds)
	}
}

// --stat past its 80 columns: long names cut to "..." and their end from a slash, graphs scaled with at least one of
// each kind, a binary row's sizes, and renames named with their shared directories outside braces, as stock git fits
// them.
func TestDiffStatParityFits(t *testing.T) {
	repository, dir := gitDiffRepository(t)
	before, after := map[string]gitDiffCorpusFile{}, map[string]gitDiffCorpusFile{}
	deep := "a/very/long/directory/name/that/keeps/going/for/a/while/and/then/some/more/"
	for i, count := range []int{1, 3, 40, 200, 999} {
		path := fmt.Sprintf("%sfile-%d.txt", deep[:min(len(deep), 17*i+3)], i)
		before[path] = gitDiffCorpusFile{content: strings.Repeat("old\n", count)}
		after[path] = gitDiffCorpusFile{content: strings.Repeat("new\n", count/2+1) + strings.Repeat("old\n", count/3)}
	}
	before["bin.dat"] = gitDiffCorpusFile{content: "\x00\x01\x02"}
	after["bin.dat"] = gitDiffCorpusFile{content: "\x00\x01\x02\x03\x04"}
	// renames whose names share leading directories, trailing parts, both and neither
	for _, rename := range [][2]string{
		{"src/old/file.go", "src/new/file.go"}, {"left/b.txt", "right/b.txt"}, {"x.txt", "dir/x.txt"},
		{"p/q/c.txt", "p/c.txt"}, {"top/one.md", "top/two.md"}, {"same/deep/k.txt", "same/deeper/k.txt"},
	} {
		content := gitRenameLines(rename[0], 12)
		before[rename[0]] = gitDiffCorpusFile{content: content}
		after[rename[1]] = gitDiffCorpusFile{content: content}
	}
	a := gitDiffCommit(t, repository, before, nil)
	b := gitDiffCommit(t, repository, after, &a)
	gitDiffCompareCommits(t, "stat fits", repository, dir, a, b)
}

// Large random texts with many edits, where the search's costs pass its heuristics' bounds: every form the same as
// stock git's.
func TestDiffParityLargeEdits(t *testing.T) {
	repository, dir := gitDiffRepository(t)
	// one seed, so a draw that fails is drawn again
	random := rand.New(rand.NewPCG(1767312000, 0))
	for round := 0; round < 6; round += 1 {
		vocabulary := 3 + random.IntN(300)
		lines := []string{}
		for count := 1500 + random.IntN(3000); 0 < count; count -= 1 {
			lines = append(lines, fmt.Sprintf("line %d\n", random.IntN(vocabulary)))
		}
		edited := []string{}
		for at := 0; at < len(lines); {
			switch pick := random.IntN(100); {
			case pick < 70:
				for run := 1 + random.IntN(30); 0 < run && at < len(lines); run -= 1 {
					edited = append(edited, lines[at])
					at += 1
				}
			case pick < 85:
				at += 1 + random.IntN(8)
			default:
				for run := 1 + random.IntN(8); 0 < run; run -= 1 {
					edited = append(edited, fmt.Sprintf("line %d\n", random.IntN(2*vocabulary)))
				}
			}
		}
		a := gitDiffCommit(t, repository, map[string]gitDiffCorpusFile{"big.txt": {content: strings.Join(lines, "")}}, nil)
		b := gitDiffCommit(t, repository, map[string]gitDiffCorpusFile{"big.txt": {content: strings.Join(edited, "")}}, &a)
		gitDiffCompareCommits(t, fmt.Sprintf("large round %d", round), repository, dir, a, b)
	}
}
