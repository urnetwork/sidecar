//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// JJ-14 over many histories: the same random edits and commands go to ur jj and to the pinned stock jj, and after each
// both hold the same commits, change ids, bookmarks and files, and read the same from them.

import (
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// One side's visible commit, named by what it holds and stands on.
type jjRandomCommit struct {
	oid       EvsGitOid
	change    string
	shape     string
	message   string
	bookmarks string
	current   bool
}

// One random history on both sides.
type jjRandomTest struct {
	*jjStockTest
	stockDir string
	random   *rand.Rand
	// Stock jj's change ids by ur jj's.
	theirs map[string]string
	// The operation each side was at after a step.
	operations [][2]string
	history    []string
	count      int
}

// The ids a label or a marker names, which differ between the sides.
var jjRandomIds = regexp.MustCompile(`\b[k-z]{8} [0-9a-f]{8}\b`)

// A line that opens, parts or ends a conflict in a file.
var jjRandomMarkers = regexp.MustCompile(`^(<{7,}|\|{7,}|={7,}|>{7,}|\+{7,}|-{7,}|%{7,}|\\{7,})`)

func (self *jjRandomTest) fail(format string, args ...any) {
	self.t.Helper()
	self.t.Fatalf("%s\nafter\n  %s", fmt.Sprintf(format, args...), strings.Join(self.history, "\n  "))
}

// Runs stock jj, answering what it says and whether it went well.
func (self *jjRandomTest) try(args ...string) (string, bool) {
	self.t.Helper()
	// ur jj's own form of markers, which is one of stock jj's
	command := exec.Command(self.path, append([]string{"--config=ui.conflict-marker-style=git"}, args...)...)
	command.Dir = self.stockDir
	command.Env = []string{"HOME=" + self.dir, "PATH=" + os.Getenv("PATH"), "JJ_CONFIG=" + os.DevNull, "LC_ALL=C",
		"JJ_USER=planner", "JJ_EMAIL=planner@ur.invalid", "PAGER=cat", "EDITOR=true"}
	output, err := command.CombinedOutput()
	return string(output), err == nil
}

// Names commits by content, message and parents, the git tree and the conflict's labels among the content.
func jjRandomShapes(t *testing.T, repository *GitRepository, commits []*jjRandomCommit) {
	t.Helper()
	names := map[EvsGitOid]string{}
	var name func(oid EvsGitOid) string
	name = func(oid EvsGitOid) string {
		if held, ok := names[oid]; ok {
			return held
		}
		commit := jjTestCommit(t, repository, oid)
		text := "root"
		if !jjIsRoot(oid) {
			_, content, err := repository.objects.ReadGitObject(t.Context(), oid)
			if err != nil {
				t.Fatal(err)
			}
			held, err := EvsGitCommitDecode(content)
			if err != nil {
				t.Fatal(err)
			}
			labels := jjRandomIds.ReplaceAllString(strings.Join(commit.tree.labels, "|"), "ID")
			text = fmt.Sprintf("%v %v %q %q", held.TreeOid, commit.tree.terms, labels, commit.message)
			for _, parent := range commit.parents {
				text += " <" + name(parent) + ">"
			}
		}
		names[oid] = text
		return text
	}
	for _, commit := range commits {
		commit.shape = name(commit.oid)
		commit.message = jjTestCommit(t, repository, commit.oid).message
	}
}

// Every visible commit of ur jj's side.
func (self *jjRandomTest) ours() []*jjRandomCommit {
	self.t.Helper()
	view := self.view()
	commits, seen := []*jjRandomCommit{}, map[EvsGitOid]bool{}
	waiting := slices.Collect(maps.Keys(view.heads))
	for ; 0 < len(waiting); waiting = waiting[1:] {
		oid := waiting[0]
		if seen[oid] || jjIsRoot(oid) {
			continue
		}
		seen[oid] = true
		commit := self.commit(oid)
		names := []string{}
		for name, at := range view.bookmarks {
			if at == oid {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		commits = append(commits, &jjRandomCommit{oid: oid, change: commit.change, current: view.workspaces[jjDefaultWorkspace] == oid, bookmarks: strings.Join(names, ",")})
		waiting = append(waiting, commit.parents...)
	}
	jjRandomShapes(self.t, self.repository(), commits)
	// in an order of their own, so a seed is one history
	slices.SortFunc(commits, func(a *jjRandomCommit, b *jjRandomCommit) int { return strings.Compare(a.shape, b.shape) })
	return commits
}

// Every visible commit of stock jj's side.
func (self *jjRandomTest) stocks() []*jjRandomCommit {
	self.t.Helper()
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(self.stockDir, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	defer closeFileSystem()
	repository, err := OpenGitRepository(self.t.Context(), &GitOpenArgs{FileSystem: fileSystem, Settings: DefaultGitSettings()})
	if err != nil {
		self.t.Fatal(err)
	}
	answer, ok := self.try("--ignore-working-copy", "log", "--no-graph", "-r", "all() ~ root()", "-T",
		`commit_id ++ " " ++ change_id ++ " " ++ if(current_working_copy, "@", "-") ++ " " ++ local_bookmarks.map(|b| b.name()).join(",") ++ "\n"`)
	if !ok {
		self.fail("jj log: %s", answer)
	}
	commits := []*jjRandomCommit{}
	for line := range strings.Lines(answer) {
		words := strings.Split(strings.TrimSuffix(line, "\n"), " ")
		oid, err := evsGitOidDecodeHex([]byte(words[0]))
		if err != nil || len(words) != 4 {
			self.fail("jj log answered %q", line)
		}
		names := strings.Split(words[3], ",")
		slices.Sort(names)
		commits = append(commits, &jjRandomCommit{oid: oid, change: words[1], current: words[2] == "@", bookmarks: strings.Join(names, ",")})
	}
	jjRandomShapes(self.t, repository, commits)
	return commits
}

// The files of a folder, each with what it is and holds.
func (self *jjRandomTest) files(directory string) map[string]string {
	self.t.Helper()
	files := map[string]string{}
	if err := filepath.WalkDir(directory, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, _ := filepath.Rel(directory, name)
		if entry.IsDir() {
			if relative == ".git" || relative == ".jj" {
				return fs.SkipDir
			}
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			target, err := os.Readlink(name)
			files[relative] = "link " + target
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		content, err := os.ReadFile(name)
		files[relative] = fmt.Sprintf("%v %s", info.Mode().Perm()&0o100 != 0, jjRandomIds.ReplaceAllString(string(content), "ID"))
		return err
	}); err != nil {
		self.t.Fatal(err)
	}
	return files
}

// Holds both sides to the same.
func (self *jjRandomTest) same() []*jjRandomCommit {
	self.t.Helper()
	ours, stocks := self.ours(), self.stocks()
	line := func(commit *jjRandomCommit) string {
		return fmt.Sprintf("%v [%s] %s", commit.current, commit.bookmarks, commit.shape)
	}
	left, right := map[string][]*jjRandomCommit{}, map[string][]*jjRandomCommit{}
	for _, commit := range ours {
		left[line(commit)] = append(left[line(commit)], commit)
	}
	for _, commit := range stocks {
		right[line(commit)] = append(right[line(commit)], commit)
	}
	different := []string{}
	for name := range left {
		if len(left[name]) != len(right[name]) {
			different = append(different, fmt.Sprintf("ur jj has %d, jj %d: %s", len(left[name]), len(right[name]), name))
		}
	}
	for name := range right {
		if len(left[name]) == 0 {
			different = append(different, "jj alone: "+name)
		}
	}
	if 0 < len(different) {
		slices.SortFunc(different, func(a string, b string) int { return len(a) - len(b) })
		self.fail("the commits differ:\n%s", strings.Join(different[:min(4, len(different))], "\n"))
	}
	for name, held := range left {
		if len(held) != 1 {
			continue
		}
		our, their := held[0].change, right[name][0].change
		if known, ok := self.theirs[our]; ok && known != their {
			self.fail("change %s was jj's %s and is %s: %s", our, known, their, name)
		}
		self.theirs[our] = their
	}
	oursFiles, stocksFiles := self.files(self.dir), self.files(self.stockDir)
	for name := range oursFiles {
		other, ok := stocksFiles[name]
		if ok && strings.Contains(other, jjNoLineEnd) && strings.Contains(oursFiles[name], jjNoLineEnd) {
			// a conflict with a side that has no line end: the two mark that in ways of their own
			continue
		}
		if ok && strings.Contains(oursFiles[name], "<<<<<<<") && !strings.Contains(other, "<<<<<<<") {
			// the lines merge and something else does not: ur jj shows the versions, stock jj the merged lines
			continue
		}
		if !ok || other != oursFiles[name] {
			shown, _ := self.try("--ignore-working-copy", "--config=ui.conflict-marker-style=git", "file", "show", name)
			self.fail("the file %s is\n%s\nand jj's (%v)\n%s\nwhich its commit has as\n%s", name, oursFiles[name], ok, other, shown)
		}
	}
	for name := range stocksFiles {
		if _, ok := oursFiles[name]; !ok {
			self.fail("jj alone has the file %s", name)
		}
	}
	return ours
}

// Edits the same files of both folders.
func (self *jjRandomTest) edit() {
	self.t.Helper()
	names := []string{"a.txt", "b.txt", "dir/c.txt", "dir/d.txt", "dir"}
	name := names[self.random.IntN(len(names))]
	kind := self.random.IntN(12)
	line := fmt.Sprintf("line %d\n", self.random.IntN(6))
	at := self.random.IntN(8)
	shown := func(directory string) string {
		content, _ := os.ReadFile(filepath.Join(directory, name))
		return jjRandomIds.ReplaceAllString(string(content), "ID")
	}
	if ours := shown(self.dir); strings.Contains(ours, jjNoLineEnd) || ours != shown(self.stockDir) {
		// one conflict, shown in two ways: see same
		return
	} else if kind < 10 && strings.HasPrefix(ours, "Conflict:\n") && strings.Contains(ours, " with id ") {
		// ur jj settles such a conflict by what is written in the text's place, and stock jj by no edit
		// (DESIGN-COMPUTE.md 52.4): TestJjRunConflictOfAFolder
		return
	}
	// markers that an edit breaks are the file's own lines from then on, and each side's hold commit ids of its own
	if ours := shown(self.dir); strings.Contains(ours, "ID") {
		lines := slices.Collect(strings.Lines(ours))
		if kind == 8 || 5 <= kind && kind < 8 && at < len(lines) && jjRandomMarkers.MatchString(lines[at]) {
			return
		}
	}
	self.history = append(self.history, fmt.Sprintf("(edit %s: %d %q at %d)", name, kind, line, at))
	for _, directory := range []string{self.dir, self.stockDir} {
		file := filepath.Join(directory, name)
		info, err := os.Lstat(file)
		content := []byte{}
		if err == nil && info.Mode().IsRegular() {
			if content, err = os.ReadFile(file); err != nil {
				self.t.Fatal(err)
			}
		}
		// a folder stands where the file goes, or a file where its folder does
		if err == nil && info.IsDir() && kind < 10 {
			continue
		}
		if parent, err := os.Lstat(filepath.Dir(file)); err == nil && !parent.IsDir() {
			os.Remove(filepath.Dir(file))
		}
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			self.t.Fatal(err)
		}
		lines := slices.Collect(strings.Lines(string(content)))
		at := min(at, len(lines))
		mode := fs.FileMode(0o644)
		switch {
		case kind < 5:
			lines = slices.Insert(lines, at, line)
		case kind < 7 && at < len(lines):
			lines[at] = line
		case kind < 8 && at < len(lines):
			lines = slices.Delete(lines, at, at+1)
		case kind == 8:
			lines = append(lines, "no end")
		case kind == 9:
			mode = 0o755
		case kind == 10:
			if err := os.RemoveAll(file); err != nil {
				self.t.Fatal(err)
			}
			continue
		case kind == 11:
			if err := os.RemoveAll(file); err != nil {
				self.t.Fatal(err)
			}
			if err := os.Symlink("none.txt", file); err != nil {
				self.t.Fatal(err)
			}
			continue
		}
		os.Remove(file)
		if err := os.WriteFile(file, []byte(strings.Join(lines, "")), mode); err != nil {
			self.t.Fatal(err)
		}
	}
}

// A revision both sides can name, in ur jj's words and stock jj's.
func (self *jjRandomTest) revision(commits []*jjRandomCommit) [2]string {
	switch self.random.IntN(12) {
	case 0:
		return [2]string{"@", "@"}
	case 1:
		return [2]string{"@-", "@-"}
	case 2:
		return [2]string{"root()", "root()"}
	}
	return self.commitName(commits)
}

// One that is not the root, which a bookmark can't stand on in git.
func (self *jjRandomTest) commitName(commits []*jjRandomCommit) [2]string {
	for range 20 {
		commit := commits[self.random.IntN(len(commits))]
		if their, ok := self.theirs[commit.change]; ok {
			return [2]string{commit.change[:16], their[:16]}
		}
	}
	return [2]string{"@", "@"}
}

// Several, as a revset.
func (self *jjRandomTest) revset(commits []*jjRandomCommit) [2]string {
	x, y := self.revision(commits), self.revision(commits)
	form := []string{"%[1]s", "%[1]s", "%[1]s", "%[1]s | %[2]s", "%[1]s::%[2]s", "(%[1]s:: & mutable())", "%[1]s-", "%[1]s+", "%[1]s..%[2]s", "heads(%[1]s | %[2]s)",
		"(::%[1]s ~ root())", "(%[1]s | %[2]s) & mutable()", "%[1]s:: ~ %[2]s"}[self.random.IntN(13)]
	return [2]string{fmt.Sprintf(form, x[0], y[0]), fmt.Sprintf(form, x[1], y[1])}
}

// A revset of up to depth steps over the language ur jj has, without the parentheses that would hide which operator
// binds closer.
func (self *jjRandomTest) anyRevset(commits []*jjRandomCommit, depth int) [2]string {
	if depth == 0 || self.random.IntN(4) == 0 {
		set := []string{"", "", "", "", "all()", "none()", "mutable()", "immutable()", "bookmarks()", "conflicts()", "empty()", "trunk()", "mine()"}[self.random.IntN(13)]
		if set == "" {
			return self.revision(commits)
		}
		return [2]string{set, set}
	}
	x, y := self.anyRevset(commits, depth-1), self.anyRevset(commits, depth-1)
	form := []string{"%[1]s | %[2]s", "%[1]s & %[2]s", "%[1]s ~ %[2]s", "%[1]s::%[2]s", "%[1]s..%[2]s", "~%[1]s", "::%[1]s", "%[1]s::", "..%[1]s", "%[1]s..",
		"%[1]s-", "%[1]s+", "heads(%[1]s)", "(%[1]s)", "(%[1]s)", "(%[1]s)-"}[self.random.IntN(16)]
	return [2]string{fmt.Sprintf(form, x[0], y[0]), fmt.Sprintf(form, x[1], y[1])}
}

// Holds what both sides read to the same: the commits of a random revset, and one commit's changed and held files.
func (self *jjRandomTest) sameRead(commits []*jjRandomCommit) {
	self.t.Helper()
	sorted := func(lines []string) string {
		slices.Sort(lines)
		return strings.Join(lines, " ")
	}
	set := self.anyRevset(commits, 3)
	result := self.run("log", "-G", "-r", set[0])
	answer, ok := self.try("--ignore-working-copy", "log", "-G", "-r", set[1], "-T", `change_id ++ "\n"`)
	if !ok || result.ExitCode != 0 {
		if ok || result.ExitCode == 0 {
			self.fail("the revset %s: ur jj %d %s; the revset %s: jj %v %s", set[0], result.ExitCode, result.Stderr, set[1], ok, answer)
		}
		return
	}
	ours, stocks := []string{}, []string{}
	shown := strings.Join(slices.DeleteFunc(strings.Split(string(result.Stdout), "\n"), func(line string) bool { return strings.HasPrefix(line, "parents: ") }), "\n")
	for _, commit := range commits {
		if strings.Contains(shown, commit.oid.String()[:8]) {
			ours = append(ours, self.theirs[commit.change])
		}
	}
	for line := range strings.Lines(answer) {
		if change := strings.TrimSpace(line); change != strings.Repeat("z", 32) {
			stocks = append(stocks, change)
		}
	}
	if sorted(ours) != sorted(stocks) {
		self.fail("the revset %s is\n%s\nand jj's %s\n%s\nur jj says\n%s", set[0], sorted(ours), set[1], sorted(stocks), result.Stdout)
	}
	from, to := self.revision(commits), self.revision(commits)
	for _, args := range [][2][]string{
		{{"diff", "--name-only", "-r", to[0]}, {"diff", "--name-only", "-r", to[1]}},
		{{"diff", "--name-only", "--from", from[0], "--to", to[0]}, {"diff", "--name-only", "--from", from[1], "--to", to[1]}},
		{{"file", "list", "-r", to[0]}, {"file", "list", "-r", to[1]}},
	} {
		result := self.run(args[0]...)
		answer, ok := self.try(append([]string{"--ignore-working-copy"}, args[1]...)...)
		if args[0][0] == "diff" {
			// what counts as renamed is a guess, each side's own
			ours := self.run(append([]string{"diff", "-s"}, args[0][2:]...)...)
			stocks, _ := self.try(append([]string{"--ignore-working-copy", "diff", "-s"}, args[1][2:]...)...)
			if strings.Contains(string(ours.Stdout)+stocks, " => ") {
				continue
			}
		}
		our, their := strings.Fields(string(result.Stdout)), strings.Fields(answer)
		if ok && args[0][0] == "diff" {
			// a file whose conflict is the same one is no change to ur jj, and stock jj names it with nothing to show
			their = slices.DeleteFunc(their, func(name string) bool {
				if slices.Contains(our, name) {
					return false
				}
				shown, ok := self.try(append(append([]string{"--ignore-working-copy", "diff", "--git"}, args[1][2:]...), name)...)
				return ok && strings.TrimSpace(shown) == fmt.Sprintf("diff --git a/%[1]s b/%[1]s", name)
			})
		}
		if ok != (result.ExitCode == 0) || ok && sorted(our) != sorted(their) {
			self.fail("ur jj %q answered %d %s%s\nand jj %q %v %s", args[0], result.ExitCode, result.Stdout, result.Stderr, args[1], ok, answer)
		}
	}
}

// The next command, one side's arguments and the other's.
func (self *jjRandomTest) command(commits []*jjRandomCommit) ([]string, []string) {
	self.count += 1
	message := fmt.Sprintf("message %d", self.count)
	args := [2][]string{}
	add := func(words ...string) {
		args[0], args[1] = append(args[0], words...), append(args[1], words...)
	}
	named := func(flag string, name [2]string) {
		for i := range args {
			if flag != "" {
				args[i] = append(args[i], flag)
			}
			args[i] = append(args[i], name[i])
		}
	}
	some := func(count int) bool { return self.random.IntN(count) == 0 }
	paths := func() {
		if some(3) {
			add([]string{"a.txt", "dir", "b.txt", "dir/c.txt"}[self.random.IntN(4)])
		}
	}
	bookmark := func() string { return fmt.Sprintf("mark-%d", self.random.IntN(4)) }
	switch self.random.IntN(24) {
	case 0, 1, 2:
		add("new")
		for range self.random.IntN(3) + 1 {
			named("", self.revision(commits))
		}
		if !some(4) {
			add("-m", message)
		}
	case 3, 4:
		add("new", "-m", message)
		named([]string{"-A", "-B"}[self.random.IntN(2)], self.revset(commits))
		if some(2) {
			add("--no-edit")
		}
	case 5, 6:
		add("describe", "-m", message)
		if some(2) {
			named("", self.revision(commits))
		}
	case 7, 8, 9:
		add("commit", "-m", message)
		paths()
	case 10:
		add("edit")
		named("", self.revision(commits))
	case 11:
		add("squash")
		if some(2) {
			named("-r", self.revision(commits))
		}
		add([][]string{{"-m", message}, {"-u"}, {"-m", message, "-k"}}[self.random.IntN(3)]...)
		paths()
	case 12, 13:
		add("squash")
		named("--from", self.revset(commits))
		named("--into", self.revision(commits))
		add([][]string{{"-m", message}, {"-u"}, {"-u", "-k"}}[self.random.IntN(3)]...)
		paths()
	case 14:
		add("abandon")
		named("", self.revset(commits))
		if some(3) {
			add("--retain-bookmarks")
		}
	case 15:
		add("restore")
		switch self.random.IntN(3) {
		case 0:
			named("-c", self.revision(commits))
		case 1:
			named("--from", self.revision(commits))
			if some(2) {
				named("--into", self.revision(commits))
			}
		}
		paths()
	case 16, 17, 18, 19:
		add("rebase")
		if !some(4) {
			named([]string{"-r", "-s", "-b"}[self.random.IntN(3)], self.revset(commits))
		}
		named("-d", self.revision(commits))
		if some(4) {
			named("-d", self.revision(commits))
		}
		if some(4) {
			add("--skip-emptied")
		}
	case 20:
		add("undo")
	case 21:
		if len(self.operations) == 0 {
			add("undo")
			break
		}
		at := self.operations[self.random.IntN(len(self.operations))]
		add("op", "restore")
		args[0], args[1] = append(args[0], at[0]), append(args[1], at[1])
	case 22:
		add("bookmark", []string{"create", "set"}[self.random.IntN(2)], bookmark())
		named("-r", self.commitName(commits))
	case 23:
		switch self.random.IntN(3) {
		case 0:
			add("bookmark", "delete", bookmark())
		case 1:
			add("bookmark", "rename", bookmark(), bookmark())
		case 2:
			add("bookmark", "move", "-B", bookmark())
			named("--to", self.commitName(commits))
		}
	}
	return args[0], args[1]
}

// JJ-14: see the file header.
func TestJjRunAsStockAtRandom(t *testing.T) {
	path := JjTestCurrent(t)
	// short histories by default; UR_TEST_JJ_SEEDS=<first>-<last> takes others, twice as long
	seeds, stepCount := []uint64{1, 2, 3, 4, 5, 6, 7, 8}, 20
	if text := os.Getenv("UR_TEST_JJ_SEEDS"); text != "" {
		first, last := uint64(0), uint64(0)
		if _, err := fmt.Sscanf(text, "%d-%d", &first, &last); err != nil {
			t.Fatal(err)
		}
		seeds, stepCount = seeds[:0], 40
		for ; first <= last; first += 1 {
			seeds = append(seeds, first)
		}
	}
	for _, seed := range seeds {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			test := &jjRandomTest{jjStockTest: &jjStockTest{jjRunTest: newJjRunTest(t), path: path}, stockDir: t.TempDir(), random: rand.New(rand.NewPCG(seed, 14)), theirs: map[string]string{}}
			if answer, ok := test.try("git", "init", "--colocate", "."); !ok {
				t.Fatal(answer)
			}
			test.must("status")
			commits := test.same()
			for range stepCount {
				for range test.random.IntN(4) {
					test.edit()
				}
				ours, stocks := test.command(commits)
				test.history = append(test.history, fmt.Sprintf("ur jj %q; jj %q", ours, stocks))
				result := test.run(ours...)
				answer, ok := test.try(stocks...)
				// where nothing is changed one may say so and the other refuse, so what counts is what is left
				last := func(text string) string {
					return strings.TrimSpace(strings.SplitN(strings.TrimSpace(text), "\n", 2)[0])
				}
				if ours[0] == "undo" && strings.Contains(string(result.Stderr), "There is no operation left to undo") {
					// stock jj goes on, to before its workspace was there
					return
				}
				if !ok || result.ExitCode != 0 {
					test.history = append(test.history, fmt.Sprintf("  ur jj %d %s; jj %v %s", result.ExitCode, last(string(result.Stderr)), ok, last(answer)))
				}
				commits = test.same()
				test.sameRead(commits)
				repository := test.repository()
				newest, err := (&jjStore{fileSystem: test.fileSystem, refs: repository.refs, settings: repository.settings}).newest()
				if err != nil {
					t.Fatal(err)
				}
				id, ok := test.try("--ignore-working-copy", "op", "log", "-n1", "--no-graph", "-T", "id")
				if !ok {
					t.Fatal(id)
				}
				test.operations = append(test.operations, [2]string{newest.id, strings.TrimSpace(id)})
			}
		})
	}
}
