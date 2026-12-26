//go:build !ios_extension && !sidecar_http

// ur jj's commands (DESIGN-THIRD-PASS.md 52.4's table), each on the state a jjCommand opened (jj_rewrite.go), run by
// GitRun where its caller names jj. The forms are stock jj's, printed one way: no templates, no color, and a log without
// lines between its commits, naming a commit's parents where they are not the next one.
//
//	answers  what a command shows goes to standard output, what it did to standard error, as stock jj splits them. A
//	         refusal is "Error: …" and exit 1, one the whitelist answers exit 2
//	shared   jj_share.go's bookmarks, git fetch, git push and workspaces
//
// Any command first names the files it left out of the change: one with a secret, or one too large (jj_snapshot.go).

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Each command by its full name; each answers what its operation is called.
var jjCommands map[string]func(self *jjCommand, ctx context.Context) (string, error)

// Lists the commands here, since they themselves look at the list.
func init() {
	jjCommands = map[string]func(self *jjCommand, ctx context.Context) (string, error){
		"status": (*jjCommand).status, "diff": (*jjCommand).diff, "show": (*jjCommand).show, "log": (*jjCommand).log, "evolog": (*jjCommand).evolog,
		"file list": (*jjCommand).fileList, "file show": (*jjCommand).fileShow,
		"describe": (*jjCommand).describe, "new": (*jjCommand).start, "commit": (*jjCommand).close, "edit": (*jjCommand).edit,
		"squash": (*jjCommand).squash, "abandon": (*jjCommand).abandonAll, "restore": (*jjCommand).restore, "rebase": (*jjCommand).rebaseTo,
		"undo": (*jjCommand).undo, "operation log": (*jjCommand).operationLog, "operation restore": (*jjCommand).operationRestore,
		"bookmark list": (*jjCommand).bookmarkList, "bookmark create": (*jjCommand).bookmarkCreate, "bookmark set": (*jjCommand).bookmarkSet,
		"bookmark move": (*jjCommand).bookmarkMove, "bookmark delete": (*jjCommand).bookmarkDelete, "bookmark forget": (*jjCommand).bookmarkForget,
		"bookmark rename": (*jjCommand).bookmarkRename, "bookmark track": (*jjCommand).bookmarkTrack, "bookmark untrack": (*jjCommand).bookmarkUntrack,
		"git fetch": (*jjCommand).fetched, "git push": (*jjCommand).push,
		"workspace add": (*jjCommand).workspaceAdd, "workspace list": (*jjCommand).workspaceList, "workspace forget": (*jjCommand).workspaceForget,
	}
}

// Nothing a command was asked for needs doing.
var errJjNothing = errors.New("Nothing changed.")

// Runs one command for GitRun, args holding jj's argv.
func jjRun(ctx context.Context, args *GitRunArgs, settings *GitSettings, _ *gitArgs, out *gitRunOutput) error {
	parsed, err := jjParseArgs(args.Args)
	if err == nil {
		err = jjRunParsed(ctx, args, parsed, settings, out)
	}
	if err == nil {
		return nil
	}
	unsupported := (*GitUnsupportedError)(nil)
	if errors.As(err, &unsupported) {
		out.err(unsupported.Error())
		out.exitCode = unsupported.ExitCode()
		return nil
	}
	out.err("Error: " + strings.TrimPrefix(err.Error(), "git: "))
	out.exitCode = 1
	return err
}

// The command parsed names, from its repository's opening to its end.
func jjRunParsed(ctx context.Context, args *GitRunArgs, parsed *JjParsedArgs, settings *GitSettings, out *gitRunOutput) error {
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	command, err := newJjCommand(args, parsed, settings, repository, out)
	if err != nil {
		return err
	}
	if parsed.Command == "git fetch" {
		// evs answers before the lock is taken: what it brings is taken in as the command begins
		if err := command.fetch(ctx); err != nil {
			return err
		}
	}
	defer command.store.unlock()
	if err := command.begin(ctx); err != nil {
		return err
	}
	at := command.view.workspaces[command.name]
	if left := command.snapshot.left; 0 < len(left) {
		out.err("Left out of the change:")
		for _, file := range left {
			out.err(file.String())
		}
	}
	command.before = command.view.clone()
	back := func() {
		command.view, command.undone, command.made = command.before.clone(), "", nil
		command.replaced, command.abandoned, command.former = map[EvsGitOid][]EvsGitOid{}, map[EvsGitOid]bool{}, map[string][]string{}
	}
	description, err := jjCommands[parsed.Command](command, ctx)
	if err != nil {
		back()
	}
	switch {
	case errors.Is(err, errJjNothing):
		out.err(errJjNothing.Error())
		err = nil
	case errors.Is(err, errJjDryRun):
		err = nil
	}
	if !command.store.locked {
		return err
	}
	finishErr := command.finish(ctx, description)
	if blocked := (*jjBlockedError)(nil); err == nil && errors.As(finishErr, &blocked) && !command.view.same(command.before) {
		// nothing was recorded or moved: the files taken in stay so
		back()
		return errors.Join(finishErr, command.finish(ctx, ""))
	}
	if err != nil || finishErr != nil {
		return cmp.Or(err, finishErr)
	}
	if after, ok := command.view.workspaces[command.name]; ok && !parsed.Reads && after != at {
		return command.sayCurrent(ctx)
	}
	return nil
}

// Says which change the workspace is on now.
func (self *jjCommand) sayCurrent(ctx context.Context) error {
	commit, err := self.current(ctx)
	if err != nil {
		return err
	}
	line, err := self.summary(ctx, commit)
	if err != nil {
		return err
	}
	self.out.err("Working copy  (@) now at: " + line)
	for _, oid := range commit.parents {
		parent, err := self.commit(ctx, oid)
		if err != nil {
			return err
		}
		if line, err = self.summary(ctx, parent); err != nil {
			return err
		}
		self.out.err("Parent commit (@-)      : " + line)
	}
	return self.sayConflicts(ctx, commit, self.out.err)
}

// Names commit's files in conflict.
func (self *jjCommand) sayConflicts(ctx context.Context, commit *jjCommit, say func(lines ...string)) error {
	conflicts, err := self.trees.conflicts(ctx, commit.tree)
	if err != nil || len(conflicts) == 0 {
		return err
	}
	lines := []string{}
	for name, values := range conflicts {
		lines = append(lines, fmt.Sprintf("  %s: %d sides", gitQuotePath(name), len(jjSimplified(values))/2+1))
	}
	slices.Sort(lines)
	say("There are unresolved conflicts at these paths (edit the files and take their markers out):")
	say(lines...)
	return nil
}

// Says how many commits were written again after what a command changed.
func (self *jjCommand) sayRebased(count int) {
	if 0 < count {
		self.out.err(fmt.Sprintf("Rebased %d descendant commits", count))
	}
}

// The revset flag names, else the operands, else what is taken without either.
func (self *jjCommand) namedOr(flag string, otherwise string) []string {
	if given := self.parsed.flags[flag]; 0 < len(given) {
		return given
	}
	if 0 < len(self.parsed.operands) {
		return self.parsed.operands
	}
	return []string{otherwise}
}

// flag's value, else otherwise.
func (self *jjCommand) valueOr(flag string, otherwise string) string {
	return cmp.Or(self.parsed.value(flag), otherwise)
}

// The operands as paths of the worktree, none for all of it.
func (self *jjCommand) paths() ([]string, error) {
	paths := []string{}
	for _, operand := range self.parsed.operands {
		cleaned, err := jjCleanPath(operand)
		if err != nil {
			return nil, err
		}
		if cleaned == "" {
			return []string{}, nil
		}
		paths = append(paths, cleaned)
	}
	return paths, nil
}

// The count flag asks for, -1 for no such flag.
func (self *jjCommand) count(flag string) (int, error) {
	if !self.parsed.has(flag) {
		return -1, nil
	}
	count, err := strconv.Atoi(self.parsed.value(flag))
	if err != nil || count < 0 {
		return 0, fmt.Errorf("%s takes a number, not %q", flag, self.parsed.value(flag))
	}
	return count, nil
}

// The change from one tree to another at paths, in the form the flags ask for.
func (self *jjCommand) sayDiff(ctx context.Context, from jjTree, to jjTree, paths []string) error {
	before, beforeFiles, err := self.trees.materialize(ctx, from)
	if err != nil {
		return err
	}
	after, afterFiles, err := self.trees.materialize(ctx, to)
	if err != nil {
		return err
	}
	// one conflict on both sides is no change, whatever its markers call the versions
	alike := map[string]jjValue{}
	for name, file := range afterFiles {
		if held := beforeFiles[name]; held != nil && slices.Equal(held.values, file.values) {
			alike[name] = held.written
		}
	}
	if 0 < len(alike) {
		if after, err = self.trees.edit(ctx, after, alike); err != nil {
			return err
		}
	}
	lineCount, err := self.count("--context")
	if err != nil {
		return err
	}
	side := func(oid *EvsGitOid) *EvsGitOid {
		if *oid == EvsGitEmptyTreeOid {
			return nil
		}
		return oid
	}
	diff, err := self.repository.DiffTrees(ctx, side(&before), side(&after), paths, lineCount, self.settings.RenameDiffLimit)
	if err != nil {
		return err
	}
	switch {
	case self.parsed.has("-s"):
		for _, line := range diff.NameStatus() {
			// a rename's score is git's to show
			status, names, _ := strings.Cut(line, "\t")
			self.out.out(status[:1] + " " + strings.ReplaceAll(names, "\t", " => "))
		}
	case self.parsed.has("--stat"):
		self.out.out(diff.Stat()...)
	case self.parsed.has("--name-only"):
		self.out.out(diff.NameOnly()...)
	default:
		self.out.out(diff.Patch()...)
	}
	self.out.err(diff.Warnings...)
	self.out.details = diff.Details()
	return nil
}

// What commit itself changes.
func (self *jjCommand) sayChange(ctx context.Context, commit *jjCommit, paths []string) error {
	base, err := self.baseTree(ctx, commit.parents)
	if err != nil {
		return err
	}
	return self.sayDiff(ctx, base, commit.tree, paths)
}

// status: the change's files, the change and its parents, and the files in conflict.
func (self *jjCommand) status(ctx context.Context) (string, error) {
	paths, err := self.paths()
	if err != nil {
		return "", err
	}
	commit, err := self.current(ctx)
	if err != nil {
		return "", err
	}
	base, err := self.baseTree(ctx, commit.parents)
	if err != nil {
		return "", err
	}
	if base.same(commit.tree) {
		self.out.out("The working copy has no changes.")
	} else {
		self.out.out("Working copy changes:")
		self.parsed.flags["-s"] = []string{""}
		if err := self.sayDiff(ctx, base, commit.tree, paths); err != nil {
			return "", err
		}
		self.out.details = nil
	}
	line, err := self.summary(ctx, commit)
	if err != nil {
		return "", err
	}
	self.out.out("Working copy  (@) : " + line)
	for _, oid := range commit.parents {
		parent, err := self.commit(ctx, oid)
		if err != nil {
			return "", err
		}
		if line, err = self.summary(ctx, parent); err != nil {
			return "", err
		}
		self.out.out("Parent commit (@-): " + line)
	}
	return "", self.sayConflicts(ctx, commit, self.out.out)
}

// diff: what @, the revisions of -r together, or the way --from one --to another changes.
func (self *jjCommand) diff(ctx context.Context) (string, error) {
	paths, err := self.paths()
	if err != nil {
		return "", err
	}
	if self.parsed.has("-f") || self.parsed.has("-t") {
		if self.parsed.has("-r") {
			return "", errors.New("-r goes without --from and --to")
		}
		trees := [2]jjTree{}
		for i, flag := range []string{"-f", "-t"} {
			oid, err := self.revision(ctx, self.valueOr(flag, "@"))
			if err != nil {
				return "", err
			}
			commit, err := self.commit(ctx, oid)
			if err != nil {
				return "", err
			}
			trees[i] = commit.tree
		}
		return "", self.sayDiff(ctx, trees[0], trees[1], paths)
	}
	oids := []EvsGitOid{self.view.workspaces[self.name]}
	if self.parsed.has("-r") {
		if oids, err = self.revisions(ctx, self.parsed.flags["-r"]); err != nil {
			return "", err
		}
	}
	if len(oids) == 0 {
		return "", nil
	}
	set := jjSetOf(oids...)
	between, err := self.between(ctx, jjSetOf(oids[0]), jjSetOf(oids[len(oids)-1]))
	if err != nil {
		return "", err
	}
	for oid := range between {
		if !set[oid] {
			between = nil
			break
		}
	}
	if len(between) != len(set) {
		return "", errors.New("Cannot diff revsets with gaps in.")
	}
	first, err := self.commit(ctx, oids[0])
	if err != nil {
		return "", err
	}
	last, err := self.commit(ctx, oids[len(oids)-1])
	if err != nil {
		return "", err
	}
	base, err := self.baseTree(ctx, first.parents)
	if err != nil {
		return "", err
	}
	return "", self.sayDiff(ctx, base, last.tree, paths)
}

// Who and when a git ident says, for one line.
func jjIdent(encoded []byte) (string, string) {
	ident, err := EvsGitIdentDecode(encoded)
	if err != nil {
		return "(unreadable)", ""
	}
	return fmt.Sprintf("%s <%s>", ident.Name, ident.Email), gitIdentTime(ident).Format(time.DateTime)
}

// show: one commit whole, with its change.
func (self *jjCommand) show(ctx context.Context) (string, error) {
	oid, err := self.revision(ctx, self.namedOr("-r", "@")[0])
	if err != nil {
		return "", err
	}
	commit, err := self.commit(ctx, oid)
	if err != nil {
		return "", err
	}
	self.out.out("Commit ID: "+commit.oid.String(), "Change ID: "+commit.change)
	if names := self.bookmarksAt(oid); 0 < len(names) {
		self.out.out("Bookmarks: " + strings.Join(names, " "))
	}
	if !jjIsRoot(oid) {
		for _, side := range []struct {
			name  string
			ident []byte
		}{{name: "Author   : ", ident: commit.author}, {name: "Committer: ", ident: commit.committer}} {
			who, when := jjIdent(side.ident)
			self.out.out(side.name + who + " (" + when + ")")
		}
	}
	self.out.out("")
	for line := range strings.Lines(cmp.Or(commit.message, "(no description set)\n")) {
		self.out.out("    " + strings.TrimSuffix(line, "\n"))
	}
	self.out.out("")
	return "", self.sayChange(ctx, commit, nil)
}

// One commit as log and evolog show it, next the one shown after it.
func (self *jjCommand) sayEntry(ctx context.Context, commit *jjCommit, immutable bool, next *EvsGitOid) error {
	mark := "○"
	switch {
	case commit.oid == self.view.workspaces[self.name]:
		mark = "@"
	case commit.tree.conflicted():
		mark = "×"
	case immutable:
		mark = "◆"
	}
	margin := "   "
	if mark += "  "; self.parsed.has("-G") {
		mark, margin = "", ""
	}
	words := []string{commit.change[:self.settings.Jj.IdLength]}
	if jjIsRoot(commit.oid) {
		self.out.out(mark + words[0] + " root() " + self.short(commit.oid))
		return nil
	}
	if ident, err := EvsGitIdentDecode(commit.author); err == nil {
		words = append(words, string(ident.Email))
	}
	if ident, err := EvsGitIdentDecode(commit.committer); err == nil {
		words = append(words, gitIdentTime(ident).Format(time.DateTime))
	}
	words = append(words, self.bookmarksAt(commit.oid)...)
	for name, oid := range self.view.workspaces {
		if oid == commit.oid && 1 < len(self.view.workspaces) {
			words = append(words, name+"@")
		}
	}
	words = append(words, self.short(commit.oid))
	if commit.tree.conflicted() {
		words = append(words, "(conflict)")
	}
	self.out.out(mark + strings.Join(words, " "))
	empty, err := self.empty(ctx, commit)
	if err != nil {
		return err
	}
	subject := cmp.Or(commit.subject(), "(no description set)")
	if empty {
		subject = "(empty) " + subject
	}
	self.out.out(margin + subject)
	if next == nil || len(commit.parents) != 1 || commit.parents[0] != *next {
		names := []string{}
		for _, oid := range commit.parents {
			names = append(names, self.short(oid))
		}
		self.out.out(margin + "parents: " + strings.Join(names, " "))
	}
	return nil
}

// Whether one of the flags that show a commit's change stands.
func (self *jjCommand) wantsDiff() bool {
	return self.parsed.has("-p") || self.parsed.has("-s") || self.parsed.has("--stat") || self.parsed.has("--name-only")
}

// log: the revisions of -r, else what may be rewritten with two commits before it, trunk() and @.
func (self *jjCommand) log(ctx context.Context) (string, error) {
	paths, err := self.paths()
	if err != nil {
		return "", err
	}
	limit, err := self.count("-n")
	if err != nil {
		return "", err
	}
	mutable, err := self.mutable(ctx)
	if err != nil {
		return "", err
	}
	var ordered []EvsGitOid
	switch {
	case self.parsed.has("-r"):
		if ordered, err = self.revisions(ctx, self.parsed.flags["-r"]); err != nil {
			return "", err
		}
	case 0 < len(paths):
		if ordered, err = self.revisions(ctx, []string{"::@"}); err != nil {
			return "", err
		}
	default:
		before, err := self.parentsOf(ctx, mutable)
		if err != nil {
			return "", err
		}
		trunk, err := self.trunk()
		if err != nil {
			return "", err
		}
		set := jjSetOf(trunk)
		if at, ok := self.view.workspaces[self.name]; ok {
			set[at] = true
		}
		for _, held := range []jjCommitSet{mutable, before} {
			for oid := range held {
				set[oid] = true
			}
		}
		if ordered, err = self.ordered(ctx, set); err != nil {
			return "", err
		}
		slices.Reverse(ordered)
	}
	if !self.parsed.has("--reversed") {
		slices.Reverse(ordered)
	}
	shown := []*jjCommit{}
	for _, oid := range ordered {
		if len(shown) == limit {
			break
		}
		commit, err := self.commit(ctx, oid)
		if err != nil {
			return "", err
		}
		if 0 < len(paths) {
			base, err := self.baseTree(ctx, commit.parents)
			if err != nil {
				return "", err
			}
			changes, err := self.trees.compare(ctx, base, commit.tree, func(name string) bool { return gitPathspecMatch(name, paths) })
			if err != nil {
				return "", err
			}
			if len(changes) == 0 || jjIsRoot(oid) {
				continue
			}
		}
		shown = append(shown, commit)
	}
	for i, commit := range shown {
		var next *EvsGitOid
		if i+1 < len(shown) {
			next = &shown[i+1].oid
		}
		if err := self.sayEntry(ctx, commit, !mutable[commit.oid], next); err != nil {
			return "", err
		}
		if self.wantsDiff() && !jjIsRoot(commit.oid) {
			if err := self.sayChange(ctx, commit, paths); err != nil {
				return "", err
			}
		}
	}
	self.out.details = nil
	return "", nil
}

// evolog: a change's versions, the newest first, each with the operation that made it.
func (self *jjCommand) evolog(ctx context.Context) (string, error) {
	limit, err := self.count("-n")
	if err != nil {
		return "", err
	}
	oid, err := self.revision(ctx, self.valueOr("-r", "@"))
	if err != nil {
		return "", err
	}
	former, operations := map[string][]string{}, map[string]*jjOperation{}
	if err := self.store.walk(ctx, self.newest, func(operation *jjOperation) bool {
		for next, olds := range operation.Former {
			if operations[next] == nil {
				former[next], operations[next] = olds, operation
			}
		}
		return true
	}); err != nil {
		return "", err
	}
	seen := map[string]bool{}
	for waiting := []string{oid.String()}; 0 < len(waiting) && len(seen) != limit; waiting = waiting[1:] {
		id := waiting[0]
		if seen[id] {
			continue
		}
		seen[id] = true
		at, err := evsGitOidDecodeHex([]byte(id))
		if err != nil {
			return "", errJjOperationInvalid
		}
		commit, err := self.commit(ctx, at)
		if errors.Is(err, ErrEvsGitObjectMissing) {
			// git's upkeep dropped a version no operation left standing
			continue
		}
		if err != nil {
			return "", err
		}
		var next *EvsGitOid
		if len(commit.parents) == 1 {
			next = &commit.parents[0]
		}
		if err := self.sayEntry(ctx, commit, false, next); err != nil {
			return "", err
		}
		if operation := operations[id]; operation != nil {
			self.out.out("   -- operation " + operation.id[:self.settings.Jj.OperationIdLength] + " " + operation.Description)
		}
		if olds := former[id]; self.wantsDiff() && 0 < len(olds) {
			if before, err := evsGitOidDecodeHex([]byte(olds[0])); err == nil {
				if old, err := self.commit(ctx, before); err == nil {
					if err := self.sayDiff(ctx, old.tree, commit.tree, nil); err != nil {
						return "", err
					}
				}
			}
		}
		waiting = append(waiting, former[id]...)
	}
	self.out.details = nil
	return "", nil
}

// The files of -r's commit at the operands, as git has them.
func (self *jjCommand) filesOf(ctx context.Context) ([]gitTreeFile, []string, error) {
	paths, err := self.paths()
	if err != nil {
		return nil, nil, err
	}
	oid, err := self.revision(ctx, self.valueOr("-r", "@"))
	if err != nil {
		return nil, nil, err
	}
	commit, err := self.commit(ctx, oid)
	if err != nil {
		return nil, nil, err
	}
	tree, _, err := self.trees.materialize(ctx, commit.tree)
	if err != nil || tree == EvsGitEmptyTreeOid {
		return nil, paths, err
	}
	files, err := self.files.record.treeFiles(ctx, tree)
	files = slices.DeleteFunc(files, func(file gitTreeFile) bool { return !gitPathspecMatch(file.path, paths) })
	return files, paths, err
}

// file list: the paths a commit holds.
func (self *jjCommand) fileList(ctx context.Context) (string, error) {
	files, _, err := self.filesOf(ctx)
	for _, file := range files {
		self.out.out(gitQuotePath(file.path))
	}
	return "", err
}

// file show: what a commit's files hold.
func (self *jjCommand) fileShow(ctx context.Context) (string, error) {
	files, paths, err := self.filesOf(ctx)
	if err != nil {
		return "", err
	}
	if len(paths) == 0 {
		return "", errors.New("file show takes a path")
	}
	if len(files) == 0 {
		return "", fmt.Errorf("No such path: %s", strings.Join(paths, " "))
	}
	for _, file := range files {
		if file.mode == EvsGitModeGitlink {
			continue
		}
		text, err := self.trees.readText(ctx, file.oid)
		if err != nil {
			return "", err
		}
		self.out.stdout.WriteString(text)
	}
	return "", nil
}

// The message of -m, which a command that would open an editor needs.
func (self *jjCommand) message() (string, error) {
	if !self.parsed.has("-m") {
		return "", errors.New("-m <message> is needed: nobody answers an editor here")
	}
	return jjMessage(self.parsed.flags["-m"]), nil
}

// describe: gives commits a description.
func (self *jjCommand) describe(ctx context.Context) (string, error) {
	message, err := self.message()
	if err != nil {
		return "", err
	}
	oids, err := self.revisions(ctx, slices.Concat(self.parsed.flags["-r"], self.parsed.operands))
	if err != nil {
		return "", err
	}
	if len(self.parsed.flags["-r"])+len(self.parsed.operands) == 0 {
		oids = []EvsGitOid{self.view.workspaces[self.name]}
	}
	if err := self.checkMutable(ctx, oids); err != nil {
		return "", err
	}
	changed := false
	for _, oid := range oids {
		commit, err := self.commit(ctx, self.now(oid)[0])
		if err != nil {
			return "", err
		}
		if commit.message == message {
			continue
		}
		changed = true
		if _, err := self.rewrite(ctx, commit, func(next *jjCommit) { next.message = message }); err != nil {
			return "", err
		}
		count, err := self.rebase(ctx, nil, false)
		if err != nil {
			return "", err
		}
		self.sayRebased(count)
	}
	if !changed {
		return "", errJjNothing
	}
	return "describe commit " + oids[0].String(), nil
}

// new: starts a change on commits, or between them and those after (-A) or before (-B) them.
func (self *jjCommand) start(ctx context.Context) (string, error) {
	named := slices.Concat(self.parsed.flags["-r"], self.parsed.operands)
	parents, err := self.revisions(ctx, named)
	if err != nil {
		return "", err
	}
	slices.Reverse(parents)
	if 1 < len(named) {
		// a merge's parents stand as they were named
		parents = parents[:0]
		for _, text := range named {
			oids, err := self.revisions(ctx, []string{text})
			if err != nil {
				return "", err
			}
			for _, oid := range slices.Backward(oids) {
				if !slices.Contains(parents, oid) {
					parents = append(parents, oid)
				}
			}
		}
	}
	moved := map[EvsGitOid][]EvsGitOid{}
	after, before := self.parsed.flags["-A"], self.parsed.flags["-B"]
	switch {
	case 0 < len(after)+len(before) && 0 < len(named), 0 < len(after) && 0 < len(before):
		return "", errors.New("a revision, -A and -B each say where the change goes: give one of them")
	case 0 < len(after):
		if parents, err = self.revisions(ctx, after); err != nil {
			return "", err
		}
		children, err := self.childrenOf(ctx, jjSetOf(parents...))
		if err != nil {
			return "", err
		}
		for oid := range children {
			moved[oid] = nil
		}
	case 0 < len(before):
		children, err := self.revisions(ctx, before)
		if err != nil {
			return "", err
		}
		if err := self.checkMutable(ctx, children); err != nil {
			return "", err
		}
		for _, oid := range children {
			commit, err := self.commit(ctx, oid)
			if err != nil {
				return "", err
			}
			moved[oid] = nil
			for _, parent := range commit.parents {
				if !slices.Contains(parents, parent) {
					parents = append(parents, parent)
				}
			}
		}
	case len(named) == 0:
		parents = []EvsGitOid{self.view.workspaces[self.name]}
	}
	if len(parents) == 0 {
		return "", errors.New("the revision names no commit")
	}
	children := []EvsGitOid{}
	for oid := range moved {
		children = append(children, oid)
	}
	if err := self.checkMutable(ctx, children); err != nil {
		return "", err
	}
	looping, err := self.between(ctx, jjSetOf(children...), jjSetOf(parents...))
	if err != nil {
		return "", err
	}
	for oid := range looping {
		return "", fmt.Errorf("Refusing to create a loop: commit %s would be both an ancestor and a descendant of the new commit", self.short(oid))
	}
	commit, err := self.create(ctx, jjWithoutRoot(slices.Clone(parents)), nil, jjMessage(self.parsed.flags["-m"]))
	if err != nil {
		return "", err
	}
	for _, oid := range children {
		child, err := self.commit(ctx, oid)
		if err != nil {
			return "", err
		}
		on := []EvsGitOid{}
		for _, parent := range child.parents {
			if slices.Contains(parents, parent) {
				parent = commit.oid
			}
			if !slices.Contains(on, parent) {
				on = append(on, parent)
			}
		}
		moved[oid] = on
	}
	count, err := self.rebase(ctx, moved, false)
	if err != nil {
		return "", err
	}
	self.sayRebased(count)
	if self.parsed.has("--no-edit") {
		line, err := self.summary(ctx, commit)
		if err != nil {
			return "", err
		}
		self.out.err("Created new commit " + line)
	} else if err := self.enter(ctx, commit.oid); err != nil {
		return "", err
	}
	return "new empty commit", nil
}

// base with what from holds at paths, all of from for none, both called as their labels say. What base holds there is taken
// away and what from holds is put in its place, so the versions of a conflict in either keep their names.
func (self *jjCommand) selected(ctx context.Context, base jjTree, baseLabel string, from jjTree, fromLabel string, paths []string) (jjTree, error) {
	if len(paths) == 0 {
		return from, nil
	}
	changes, err := self.trees.compare(ctx, base, from, func(name string) bool { return gitPathspecMatch(name, paths) })
	if err != nil || len(changes) == 0 {
		return base, err
	}
	before, after := map[string][]jjValue{}, map[string][]jjValue{}
	for _, change := range changes {
		before[change.path], after[change.path] = change.before, change.after
	}
	taken, err := self.trees.only(ctx, base, before)
	if err != nil {
		return jjTree{}, err
	}
	replaced := func(label string) string { return "base files for restore (from " + label + ")" }
	taken.labels = slices.Clone(taken.labels)
	for i, label := range taken.labels {
		if label != "" {
			taken.labels[i] = replaced(label)
		}
	}
	put, err := self.trees.only(ctx, from, after)
	if err != nil {
		return jjTree{}, err
	}
	return self.trees.merge(ctx, []jjTree{base, taken, put}, []string{
		baseLabel + " (restore destination)", replaced(baseLabel), "restored files (from " + fromLabel + ")"})
}

// commit: describes the change and starts another on it, which keeps what the paths leave out.
func (self *jjCommand) close(ctx context.Context) (string, error) {
	message, err := self.message()
	if err != nil {
		return "", err
	}
	paths, err := self.paths()
	if err != nil {
		return "", err
	}
	commit, err := self.current(ctx)
	if err != nil {
		return "", err
	}
	if err := self.checkMutable(ctx, []EvsGitOid{commit.oid}); err != nil {
		return "", err
	}
	base, err := self.baseTree(ctx, commit.parents)
	if err != nil {
		return "", err
	}
	baseLabel, err := self.labelOf(ctx, commit.parents)
	if err != nil {
		return "", err
	}
	tree, err := self.selected(ctx, base, baseLabel, commit.tree, self.label(commit), paths)
	if err != nil {
		return "", err
	}
	if 0 < len(paths) && tree.same(base) {
		self.out.err("The given paths hold no change, so the commit is empty.")
	}
	closed, err := self.rewrite(ctx, commit, func(next *jjCommit) { next.message, next.tree = message, tree })
	if err != nil {
		return "", err
	}
	count, err := self.rebase(ctx, nil, false)
	if err != nil {
		return "", err
	}
	self.sayRebased(count)
	next, err := self.create(ctx, []EvsGitOid{closed.oid}, &commit.tree, "")
	if err != nil {
		return "", err
	}
	if err := self.update(ctx); err != nil {
		return "", err
	}
	return "commit " + commit.oid.String(), self.enter(ctx, next.oid)
}

// edit: puts the workspace on a commit itself.
func (self *jjCommand) edit(ctx context.Context) (string, error) {
	named := slices.Concat(self.parsed.flags["-r"], self.parsed.operands)
	if len(named) != 1 {
		return "", errors.New("edit takes one revision")
	}
	oid, err := self.revision(ctx, named[0])
	if err != nil {
		return "", err
	}
	if err := self.checkMutable(ctx, []EvsGitOid{oid}); err != nil {
		return "", err
	}
	if oid == self.view.workspaces[self.name] {
		return "", errJjNothing
	}
	return "edit commit " + oid.String(), self.enter(ctx, oid)
}

// squash: moves changes, or what the paths hold of them, from commits into another, @ into its parent by itself.
func (self *jjCommand) squash(ctx context.Context) (string, error) {
	paths, err := self.paths()
	if err != nil {
		return "", err
	}
	given := cmp.Or(self.parsed.value("-f"), self.parsed.value("-r"), "@")
	sources, err := self.revisions(ctx, []string{given})
	if err != nil {
		return "", err
	}
	var into EvsGitOid
	if self.parsed.has("-f") || self.parsed.has("-t") {
		if self.parsed.has("-r") {
			return "", errors.New("-r goes without --from and --into")
		}
		if into, err = self.revision(ctx, self.valueOr("-t", "@")); err != nil {
			return "", err
		}
	} else if len(sources) == 0 {
		return "", errJjNothing
	} else {
		source, err := self.commit(ctx, sources[len(sources)-1])
		if err != nil {
			return "", err
		}
		if len(sources) != 1 {
			return "", errors.New("-r takes one revision; --from takes several")
		}
		if len(source.parents) != 1 {
			return "", errors.New("Cannot squash merge commits without a specified destination")
		}
		into = source.parents[0]
	}
	// the destination's own change stays in it
	sources = slices.DeleteFunc(sources, func(oid EvsGitOid) bool { return oid == into })
	if err := self.checkMutable(ctx, append(slices.Clone(sources), into)); err != nil {
		return "", err
	}
	terms, labels, messages := []jjTree{}, []string{}, []string{}
	after, changed := false, false
	for _, oid := range sources {
		source, err := self.commit(ctx, oid)
		if err != nil {
			return "", err
		}
		base, err := self.baseTree(ctx, source.parents)
		if err != nil {
			return "", err
		}
		baseLabel, err := self.labelOf(ctx, source.parents)
		if err != nil {
			return "", err
		}
		taken, err := self.selected(ctx, base, baseLabel, source.tree, self.label(source), paths)
		if err != nil {
			return "", err
		}
		drops := taken.same(source.tree) && !self.parsed.has("-k")
		if taken.same(base) && !drops {
			continue
		}
		changed = true
		baseLabel += " (parents of squashed revision)"
		takenLabel := "selected changes for squash (from " + self.label(source) + ")"
		if taken.same(source.tree) {
			takenLabel = self.label(source) + " (squashed revision)"
		}
		terms, labels = append(terms, base, taken), append(labels, baseLabel, takenLabel)
		if below, err := self.source.reachedBy(ctx, oid, []EvsGitOid{into}); err != nil {
			return "", err
		} else if below {
			after = true
		}
		if drops {
			if source.message != "" {
				messages = append(messages, source.message)
			}
			self.abandon(source)
			continue
		}
		rest, err := self.trees.merge(ctx, []jjTree{source.tree, taken, base}, []string{self.label(source), takenLabel, baseLabel})
		if err != nil {
			return "", err
		}
		if _, err := self.rewrite(ctx, source, func(next *jjCommit) { next.tree = rest }); err != nil {
			return "", err
		}
	}
	if !changed {
		return "", errJjNothing
	}
	self.keepBookmarks = true
	if after {
		// the destination comes after a source: it goes on without that change first, then takes it
		if _, err := self.rebase(ctx, nil, false); err != nil {
			return "", err
		}
	}
	destination, err := self.commit(ctx, self.now(into)[0])
	if err != nil {
		return "", err
	}
	tree, err := self.trees.merge(ctx, append([]jjTree{destination.tree}, terms...), append([]string{self.label(destination) + " (squash destination)"}, labels...))
	if err != nil {
		return "", err
	}
	message := destination.message
	switch {
	case self.parsed.has("-m"):
		message = jjMessage(self.parsed.flags["-m"])
	case !self.parsed.has("-u"):
		if message != "" {
			messages = append([]string{message}, messages...)
		}
		message = strings.Join(messages, "\n")
	}
	if _, err := self.rewrite(ctx, destination, func(next *jjCommit) { next.tree, next.message = tree, message }); err != nil {
		return "", err
	}
	count, err := self.rebase(ctx, nil, false)
	if err != nil {
		return "", err
	}
	self.sayRebased(count)
	return "squash commits into " + into.String(), nil
}

// abandon: takes commits out, what comes after them going on their parents without their changes.
func (self *jjCommand) abandonAll(ctx context.Context) (string, error) {
	named := slices.Concat(self.parsed.flags["-r"], self.parsed.operands)
	if len(named) == 0 {
		named = []string{"@"}
	}
	oids, err := self.revisions(ctx, named)
	if err != nil {
		return "", err
	}
	if len(oids) == 0 {
		return "", errJjNothing
	}
	if err := self.checkMutable(ctx, oids); err != nil {
		return "", err
	}
	self.out.err(fmt.Sprintf("Abandoned %d commits:", len(oids)))
	for i, oid := range slices.Backward(oids) {
		commit, err := self.commit(ctx, oid)
		if err != nil {
			return "", err
		}
		if len(oids)-i <= self.settings.Jj.NamedCommitCount {
			line, err := self.summary(ctx, commit)
			if err != nil {
				return "", err
			}
			self.out.err("  " + line)
		}
	}
	if rest := len(oids) - self.settings.Jj.NamedCommitCount; 0 < rest {
		self.out.err(fmt.Sprintf("  and %d more", rest))
	}
	for _, oid := range oids {
		commit, err := self.commit(ctx, oid)
		if err != nil {
			return "", err
		}
		self.abandon(commit)
	}
	self.keepBookmarks = self.parsed.has("--retain-bookmarks")
	count, err := self.rebase(ctx, nil, false)
	if err != nil {
		return "", err
	}
	if 0 < len(self.deletedBookmarks) {
		slices.Sort(self.deletedBookmarks)
		self.out.err("Deleted bookmarks: " + strings.Join(self.deletedBookmarks, ", "))
	}
	if 0 < count {
		self.out.err(fmt.Sprintf("Rebased %d descendant commits onto parents of abandoned commits", count))
	}
	return "abandon commit " + oids[len(oids)-1].String(), nil
}

// restore: gives a commit the files another holds, by itself @ those of its parents.
func (self *jjCommand) restore(ctx context.Context) (string, error) {
	paths, err := self.paths()
	if err != nil {
		return "", err
	}
	whole := self.parsed.has("-c")
	if whole && (self.parsed.has("-f") || self.parsed.has("-t")) {
		return "", errors.New("--changes-in goes without --from and --into")
	}
	into, err := self.revision(ctx, cmp.Or(self.parsed.value("-c"), self.parsed.value("-t"), "@"))
	if err != nil {
		return "", err
	}
	if err := self.checkMutable(ctx, []EvsGitOid{into}); err != nil {
		return "", err
	}
	commit, err := self.commit(ctx, into)
	if err != nil {
		return "", err
	}
	var from jjTree
	fromLabel := ""
	if whole || !self.parsed.has("-f") && !self.parsed.has("-t") {
		if from, err = self.baseTree(ctx, commit.parents); err == nil {
			fromLabel, err = self.labelOf(ctx, commit.parents)
		}
	} else {
		var oid EvsGitOid
		if oid, err = self.revision(ctx, self.valueOr("-f", "@")); err != nil {
			return "", err
		}
		var held *jjCommit
		if held, err = self.commit(ctx, oid); err == nil {
			from, fromLabel = held.tree, self.label(held)
		}
	}
	if err != nil {
		return "", err
	}
	tree, err := self.selected(ctx, commit.tree, self.label(commit), from, fromLabel, paths)
	if err != nil {
		return "", err
	}
	if tree.same(commit.tree) {
		return "", errJjNothing
	}
	if _, err := self.rewrite(ctx, commit, func(next *jjCommit) { next.tree = tree }); err != nil {
		return "", err
	}
	count, err := self.rebase(ctx, nil, false)
	if err != nil {
		return "", err
	}
	self.sayRebased(count)
	return "restore into commit " + into.String(), nil
}

// rebase: puts commits on others. -s with all that comes after, -b the whole branch off the destination, @'s by itself,
// -r alone, what comes after it going on what it stood on.
func (self *jjCommand) rebaseTo(ctx context.Context) (string, error) {
	if !self.parsed.has("-d") {
		return "", errors.New("-d <rev> says where the commits go")
	}
	onto := []EvsGitOid{}
	for _, text := range self.parsed.flags["-d"] {
		oid, err := self.revision(ctx, text)
		if err != nil {
			return "", err
		}
		if !slices.Contains(onto, oid) {
			onto = append(onto, oid)
		}
	}
	if 1 < min(1, len(self.parsed.flags["-r"]))+min(1, len(self.parsed.flags["-s"]))+min(1, len(self.parsed.flags["-b"])) {
		return "", errors.New("-r, -s and -b go one at a time")
	}
	moved, err := map[EvsGitOid][]EvsGitOid{}, error(nil)
	var named []EvsGitOid
	switch {
	case self.parsed.has("-r"):
		if named, err = self.revisions(ctx, self.parsed.flags["-r"]); err == nil {
			moved, err = self.extracted(ctx, named, onto)
		}
	case self.parsed.has("-s"):
		named, err = self.revisions(ctx, self.parsed.flags["-s"])
		for _, oid := range named {
			moved[oid] = onto
		}
	default:
		texts := self.parsed.flags["-b"]
		if len(texts) == 0 {
			texts = []string{"@"}
		}
		tips, err := self.revisions(ctx, texts)
		if err != nil {
			return "", err
		}
		var branch, before jjCommitSet
		if branch, err = self.apart(ctx, jjSetOf(tips...), jjSetOf(onto...)); err != nil {
			return "", err
		}
		for oid := range branch {
			if before, err = self.parentsOf(ctx, jjSetOf(oid)); err != nil {
				return "", err
			}
			first := true
			for parent := range before {
				first = first && !branch[parent]
			}
			if first {
				moved[oid] = onto
			}
		}
	}
	if err != nil {
		return "", err
	}
	for _, oid := range named {
		// one that only gives way to these may be where they go
		if slices.Contains(onto, oid) {
			return "", fmt.Errorf("Cannot rebase %s onto itself", self.short(oid))
		}
	}
	if err := self.checkMutable(ctx, slices.Collect(maps.Keys(moved))); err != nil {
		return "", err
	}
	self.keepBookmarks = true
	count, err := self.rebase(ctx, moved, self.parsed.has("--skip-emptied"))
	if err != nil {
		return "", err
	}
	if count == 0 {
		return "", errJjNothing
	}
	self.out.err(fmt.Sprintf("Rebased %d commits", count))
	return "rebase commits", nil
}

// Where rebase -r puts each commit it moves: oids, in their own order, onto what they are given, and what comes after one
// onto what that stood on. A merge among them keeps the parents that stand on none of the others.
func (self *jjCommand) extracted(ctx context.Context, oids []EvsGitOid, onto []EvsGitOid) (map[EvsGitOid][]EvsGitOid, error) {
	if err := self.checkMutable(ctx, oids); err != nil {
		return nil, err
	}
	mutable, err := self.mutable(ctx)
	if err != nil {
		return nil, err
	}
	named := jjSetOf(oids...)
	// what a commit's parents come to without those named, and the nearest of those named before it
	var past func(oid EvsGitOid) ([]EvsGitOid, error)
	past = func(oid EvsGitOid) ([]EvsGitOid, error) {
		if !named[oid] {
			return []EvsGitOid{oid}, nil
		}
		commit, err := self.commit(ctx, oid)
		if err != nil {
			return nil, err
		}
		all := []EvsGitOid{}
		for _, parent := range commit.parents {
			before, err := past(parent)
			if err != nil {
				return nil, err
			}
			for _, next := range before {
				if !slices.Contains(all, next) {
					all = append(all, next)
				}
			}
		}
		return all, nil
	}
	near := map[EvsGitOid][]EvsGitOid{}
	ordered, err := self.ordered(ctx, mutable)
	if err != nil {
		return nil, err
	}
	moved := map[EvsGitOid][]EvsGitOid{}
	for _, oid := range slices.Backward(ordered) {
		commit, err := self.commit(ctx, oid)
		if err != nil {
			return nil, err
		}
		// kept has the parents too that stand on none of those named
		before, kept, on, freed := []EvsGitOid{}, []EvsGitOid{}, []EvsGitOid{}, false
		for _, parent := range commit.parents {
			nearest := near[parent]
			if named[parent] {
				nearest, freed = []EvsGitOid{parent}, true
			}
			for _, next := range nearest {
				if !slices.Contains(before, next) {
					before = append(before, next)
				}
			}
			if len(nearest) == 0 {
				nearest = []EvsGitOid{parent}
			}
			for _, next := range nearest {
				if !slices.Contains(kept, next) {
					kept = append(kept, next)
				}
			}
			held, err := past(parent)
			if err != nil {
				return nil, err
			}
			for _, next := range held {
				if !slices.Contains(on, next) {
					on = append(on, next)
				}
			}
		}
		near[oid] = before
		switch {
		case named[oid] && 0 < len(before):
			moved[oid] = kept
		case named[oid]:
			moved[oid] = onto
		case freed:
			moved[oid] = on
		}
	}
	return moved, nil
}

// Takes another operation's state for this one's, what origin has left as it is.
func (self *jjCommand) goBack(ctx context.Context, operation *jjOperation) error {
	view, err := operation.view()
	if err != nil {
		return err
	}
	// what stood on origin is no part of it, or the next command would bring it all back
	view.tracked = self.view.tracked
	if _, ok := view.workspaces[self.name]; !ok {
		if at, ok := self.view.workspaces[self.name]; ok {
			view.workspaces[self.name] = at
		}
	}
	self.view = view
	return self.settleHeads(ctx, view.heads)
}

// undo: goes back to before the last operation, or before the one the last undo left.
func (self *jjCommand) undo(ctx context.Context) (string, error) {
	operation := self.newest
	if operation.Undone != "" {
		var err error
		if operation, err = self.store.read(operation.Undone); err != nil {
			return "", err
		}
	}
	if operation.Workspace != self.name {
		return "", fmt.Errorf("Refusing to undo operation %s because it was performed in workspace %s; op restore <operation> goes back anyway",
			operation.id[:self.settings.Jj.OperationIdLength], operation.Workspace)
	}
	before, err := self.store.before(operation)
	if err != nil {
		return "", err
	}
	if before == nil {
		return "", errors.New("There is no operation left to undo")
	}
	self.undone = before.id
	name := before.id[:self.settings.Jj.OperationIdLength]
	self.out.err("Undid operation: "+operation.line(self.settings.Jj), "Restored to operation: "+before.line(self.settings.Jj))
	return "undo: restore to operation " + name, self.goBack(ctx, before)
}

// An operation in one line.
func (self *jjOperation) line(settings *JjSettings) string {
	return strings.Join(strings.Fields(self.id[:settings.OperationIdLength]+" "+self.Agent+" "+self.Workspace+"@ "+self.when()+" "+self.Description), " ")
}

// op log: the operations, the newest first.
func (self *jjCommand) operationLog(ctx context.Context) (string, error) {
	limit, err := self.count("-n")
	if err != nil {
		return "", err
	}
	count := 0
	return "", self.store.walk(ctx, self.newest, func(operation *jjOperation) bool {
		if count == limit {
			return false
		}
		mark := "○  "
		if count == 0 {
			mark = "@  "
		}
		if self.parsed.has("-G") {
			mark = ""
		}
		self.out.out(mark + operation.line(self.settings.Jj))
		count += 1
		return true
	})
}

// op restore: goes to what an operation left.
func (self *jjCommand) operationRestore(ctx context.Context) (string, error) {
	if len(self.parsed.operands) != 1 {
		return "", errors.New("op restore takes one operation, as op log names it")
	}
	operation, err := self.store.find(ctx, self.newest, self.parsed.operands[0])
	if err != nil {
		return "", err
	}
	self.out.err("Restored to operation: " + operation.line(self.settings.Jj))
	return "restore to operation " + operation.id[:self.settings.Jj.OperationIdLength], self.goBack(ctx, operation)
}
