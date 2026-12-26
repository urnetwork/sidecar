//go:build !ios_extension && !sidecar_http

// ur jj's bookmarks, what it exchanges with origin, and its workspaces (DESIGN-THIRD-PASS.md 52.4's share and parallel
// rows):
//
//	bookmarks   git's branches. One that is tracked follows origin's of the same name: a fetch brings it forward, and
//	            two that parted are both kept until a rebase joins them
//	git fetch   what origin has, a ur:// one alone
//	git push    bookmarks to origin, a ur:// one alone, which takes added commits: a pushed commit that was rewritten
//	            since is refused there. A commit without a description, or in conflict, is not sent
//	workspaces  folders on one repository, each with a change of its own: git's linked worktrees, by the same names
//
// The state's lock is not held while evs is asked.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
)

// Refuses an origin ur jj does not exchange with.
func (self *jjCommand) checkRemote() error {
	remote := self.repository.Remote()
	switch {
	case remote == "":
		return errors.New("this repository has no origin")
	case gitHostRemote(remote):
		return errors.New("ur jj fetches from and pushes to ur:// remotes alone: use ur git here")
	}
	if name := self.parsed.value("--remote"); name != "" && name != GitRemoteName {
		return fmt.Errorf("no remote %s: origin is the only one", name)
	}
	return nil
}

// The bookmark an operand names, one of origin's with @origin or without.
func (self *jjCommand) remoteName(operand string) string {
	return strings.TrimSuffix(operand, "@"+GitRemoteName)
}

// The bookmarks the operands name, at least one, each a name git takes.
func (self *jjCommand) bookmarkNames(stand bool) ([]string, error) {
	if len(self.parsed.operands) == 0 {
		return nil, fmt.Errorf("%s takes a bookmark's name", self.parsed.Command)
	}
	for _, name := range self.parsed.operands {
		if err := GitCheckRefName(GitBranchPrefix + name); err != nil {
			return nil, err
		}
		if _, ok := self.view.bookmarks[name]; stand && !ok {
			return nil, fmt.Errorf("No such bookmark: %s", name)
		}
	}
	return self.parsed.operands, nil
}

// The commit flag names for a bookmark to stand on, @ for none.
func (self *jjCommand) bookmarkTarget(ctx context.Context, flag string) (EvsGitOid, error) {
	oid, err := self.revision(ctx, self.valueOr(flag, "@"))
	if err == nil && jjIsRoot(oid) {
		err = errors.New("git has no branch on the root commit")
	}
	return oid, err
}

// Puts bookmarks on oid, a standing one only forward unless -B says otherwise.
func (self *jjCommand) placeBookmarks(ctx context.Context, names []string, oid EvsGitOid) error {
	for _, name := range names {
		if held, ok := self.view.bookmarks[name]; ok && held != oid && !self.parsed.has("-B") {
			forward, err := self.source.reachedBy(ctx, held, []EvsGitOid{oid})
			if err != nil {
				return err
			}
			if !forward {
				return fmt.Errorf("Refusing to move bookmark backwards or sideways: %s; --allow-backwards does it", name)
			}
		}
	}
	changed := false
	for _, name := range names {
		changed = changed || self.view.bookmarks[name] != oid
		self.view.bookmarks[name] = oid
	}
	if !changed {
		return errJjNothing
	}
	return self.settleHeads(ctx, self.view.heads)
}

// bookmark list: each bookmark with its commit, and where origin's stands elsewhere.
func (self *jjCommand) bookmarkList(ctx context.Context) (string, error) {
	var only jjCommitSet
	if self.parsed.has("-r") {
		oids, err := self.revisions(ctx, self.parsed.flags["-r"])
		if err != nil {
			return "", err
		}
		only = jjSetOf(oids...)
	}
	names := map[string]bool{}
	for _, held := range []map[string]EvsGitOid{self.view.bookmarks, self.view.tracked, self.remotes} {
		for name := range held {
			names[name] = true
		}
	}
	say := func(lead string, oid EvsGitOid) error {
		commit, err := self.commit(ctx, oid)
		if err != nil {
			return err
		}
		subject := cmp.Or(commit.subject(), "(no description set)")
		self.out.out(lead + commit.change[:self.settings.Jj.IdLength] + " " + self.short(oid) + " " + subject)
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		local, held := self.view.bookmarks[name]
		remote, stands := self.remotes[name]
		_, tracked := self.view.tracked[name]
		tracked = tracked && stands
		switch {
		case 0 < len(self.parsed.operands) && !slices.Contains(self.parsed.operands, name),
			self.parsed.has("-t") && !tracked, only != nil && (!held || !only[local]):
			continue
		}
		switch {
		case held:
			if err := say(name+": ", local); err != nil {
				return "", err
			}
		case tracked:
			self.out.out(name + " (deleted)")
		}
		switch {
		case tracked && (!held || remote != local || self.parsed.has("-a")):
			if err := say("  @origin: ", remote); err != nil {
				return "", err
			}
		case stands && !tracked && self.parsed.has("-a"):
			if err := say(name+"@origin: ", remote); err != nil {
				return "", err
			}
		}
	}
	return "", nil
}

// bookmark create: new bookmarks.
func (self *jjCommand) bookmarkCreate(ctx context.Context) (string, error) {
	names, err := self.bookmarkNames(false)
	if err != nil {
		return "", err
	}
	for _, name := range names {
		if _, ok := self.view.bookmarks[name]; ok {
			return "", fmt.Errorf("Bookmark already exists: %s; bookmark set moves it", name)
		}
	}
	oid, err := self.bookmarkTarget(ctx, "-r")
	if err != nil {
		return "", err
	}
	return "create bookmark " + strings.Join(names, ", ") + " pointing to commit " + oid.String(), self.placeBookmarks(ctx, names, oid)
}

// bookmark set: bookmarks made or moved.
func (self *jjCommand) bookmarkSet(ctx context.Context) (string, error) {
	names, err := self.bookmarkNames(false)
	if err != nil {
		return "", err
	}
	oid, err := self.bookmarkTarget(ctx, "-r")
	if err != nil {
		return "", err
	}
	return "point bookmark " + strings.Join(names, ", ") + " to commit " + oid.String(), self.placeBookmarks(ctx, names, oid)
}

// bookmark move: standing bookmarks, by name or by where they stand.
func (self *jjCommand) bookmarkMove(ctx context.Context) (string, error) {
	names := []string{}
	var err error
	if self.parsed.has("-f") {
		oids, err := self.revisions(ctx, self.parsed.flags["-f"])
		if err != nil {
			return "", err
		}
		for name, oid := range self.view.bookmarks {
			if slices.Contains(oids, oid) && (len(self.parsed.operands) == 0 || slices.Contains(self.parsed.operands, name)) {
				names = append(names, name)
			}
		}
		slices.Sort(names)
	} else if names, err = self.bookmarkNames(true); err != nil {
		return "", err
	}
	oid, err := self.bookmarkTarget(ctx, "-t")
	if err != nil {
		return "", err
	}
	return "point bookmark " + strings.Join(names, ", ") + " to commit " + oid.String(), self.placeBookmarks(ctx, names, oid)
}

// bookmark delete: takes bookmarks away here. Origin keeps its own, and so does the history.
func (self *jjCommand) bookmarkDelete(ctx context.Context) (string, error) {
	names, err := self.bookmarkNames(true)
	if err != nil {
		return "", err
	}
	for _, name := range names {
		delete(self.view.bookmarks, name)
	}
	return "delete bookmark " + strings.Join(names, ", "), nil
}

// bookmark forget: the same, origin's of the name no longer followed.
func (self *jjCommand) bookmarkForget(ctx context.Context) (string, error) {
	names, err := self.bookmarkNames(true)
	if err != nil {
		return "", err
	}
	for _, name := range names {
		if err := self.follow(name, false); err != nil {
			return "", err
		}
	}
	return self.bookmarkDelete(ctx)
}

// bookmark rename.
func (self *jjCommand) bookmarkRename(ctx context.Context) (string, error) {
	names, err := self.bookmarkNames(false)
	if err != nil {
		return "", err
	}
	if len(names) != 2 {
		return "", errors.New("bookmark rename takes the old name and the new one")
	}
	oid, held := self.view.bookmarks[names[0]]
	if _, taken := self.view.bookmarks[names[1]]; !held {
		return "", fmt.Errorf("No such bookmark: %s", names[0])
	} else if taken {
		return "", fmt.Errorf("Bookmark already exists: %s", names[1])
	}
	delete(self.view.bookmarks, names[0])
	self.view.bookmarks[names[1]] = oid
	return "rename bookmark " + names[0] + " to " + names[1], nil
}

// Follows origin's branch of a bookmark's name, or stops, for git too.
func (self *jjCommand) follow(name string, wanted bool) error {
	upstream := ""
	if wanted {
		upstream = GitBranchPrefix + name
		if _, tracked := self.view.tracked[name]; !tracked {
			self.view.tracked[name] = EvsGitOid{}
		}
	} else {
		delete(self.view.tracked, name)
	}
	if slices.ContainsFunc(self.repository.state.Branches, func(branch GitConfigBranch) bool { return branch.Name == name }) == wanted {
		return nil
	}
	return self.repository.SetUpstream(name, upstream)
}

// bookmark track: follows origin's, a bookmark here made where none stands.
func (self *jjCommand) bookmarkTrack(ctx context.Context) (string, error) {
	if len(self.parsed.operands) == 0 {
		return "", errors.New("bookmark track takes a bookmark's name")
	}
	for _, operand := range self.parsed.operands {
		name := self.remoteName(operand)
		if _, ok := self.remotes[name]; !ok {
			return "", fmt.Errorf("No such remote bookmark: %s@origin, as far as was fetched", name)
		}
		if err := self.follow(name, true); err != nil {
			return "", err
		}
		if err := self.takeRemote(ctx, name, self.view.tracked[name]); err != nil {
			return "", err
		}
	}
	return "track remote bookmark " + strings.Join(self.parsed.operands, ", "), self.settleHeads(ctx, self.view.heads)
}

// bookmark untrack.
func (self *jjCommand) bookmarkUntrack(ctx context.Context) (string, error) {
	if len(self.parsed.operands) == 0 {
		return "", errors.New("bookmark untrack takes a bookmark's name")
	}
	for _, operand := range self.parsed.operands {
		name := self.remoteName(operand)
		if _, tracked := self.view.tracked[name]; !tracked {
			return "", fmt.Errorf("Remote bookmark not tracked yet: %s@origin", name)
		}
		if err := self.follow(name, false); err != nil {
			return "", err
		}
	}
	return "untrack remote bookmark " + strings.Join(self.parsed.operands, ", "), nil
}

// git fetch, before the state is opened: what it brings, begin takes in.
func (self *jjCommand) fetch(ctx context.Context) error {
	if err := self.checkRemote(); err != nil {
		return err
	}
	if 0 < len(self.parsed.operands) {
		return fmt.Errorf("git fetch takes bookmarks with -b, not %s", self.parsed.operands[0])
	}
	branches := self.parsed.flags["-b"]
	if len(branches) == 0 {
		// each branch origin has, one made elsewhere among them, as jj has it
		var err error
		if branches, err = self.repository.listedBranches(ctx); err != nil {
			return err
		}
	}
	fetched, err := self.repository.Fetch(ctx, branches)
	if err != nil {
		return err
	}
	changed := false
	for _, ref := range fetched.Refs {
		switch {
		case ref.Missing:
			self.out.err(fmt.Sprintf("bookmark: %s@origin [none]", ref.Branch))
		case gitOidEqual(ref.OldTip, ref.Tip) || ref.Tip == nil:
			continue
		case ref.OldTip == nil:
			self.out.err(fmt.Sprintf("bookmark: %s@origin [new]", ref.Branch))
		default:
			self.out.err(fmt.Sprintf("bookmark: %s@origin [updated]", ref.Branch))
		}
		changed = true
	}
	if !changed {
		self.out.err(errJjNothing.Error())
	}
	return nil
}

// git fetch, once its commits are taken in: names the bookmarks here that parted from origin's.
func (self *jjCommand) fetched(ctx context.Context) (string, error) {
	for _, name := range slices.Sorted(maps.Keys(self.view.tracked)) {
		if remote, stands := self.remotes[name]; stands && self.view.tracked[name] != remote {
			self.out.err(fmt.Sprintf("%s and %s@origin each have commits the other has not: rebase -b %s -d %s@origin joins them", name, name, name, name))
		}
	}
	return "", nil
}

// The bookmarks a push sends, those -c makes among them.
func (self *jjCommand) pushed(ctx context.Context) ([]string, error) {
	names := []string{}
	add := func(name string) {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for _, name := range self.parsed.flags["-b"] {
		if _, ok := self.view.bookmarks[name]; !ok {
			return nil, fmt.Errorf("No such bookmark: %s", name)
		}
		add(name)
	}
	if self.parsed.has("-c") {
		oids, err := self.revisions(ctx, self.parsed.flags["-c"])
		if err != nil {
			return nil, err
		}
		for _, oid := range oids {
			if jjIsRoot(oid) {
				return nil, errors.New("git has no branch on the root commit")
			}
			commit, err := self.commit(ctx, oid)
			if err != nil {
				return nil, err
			}
			name := "push-" + commit.change[:self.settings.Jj.BookmarkIdLength]
			if _, ok := self.view.bookmarks[name]; !ok {
				self.out.err("Creating bookmark " + name + " for revision " + commit.change[:self.settings.Jj.BookmarkIdLength])
			}
			self.view.bookmarks[name] = oid
			add(name)
		}
	}
	every := self.parsed.has("--all")
	var among jjCommitSet
	switch {
	case self.parsed.has("-r"):
		oids, err := self.revisions(ctx, self.parsed.flags["-r"])
		if err != nil {
			return nil, err
		}
		among = jjSetOf(oids...)
	case !every && !self.parsed.has("--tracked") && 0 < len(names):
		return names, nil
	case !every && !self.parsed.has("--tracked"):
		remotes := jjCommitSet{}
		for _, oid := range self.remotes {
			remotes[oid] = true
		}
		var err error
		if among, err = self.apart(ctx, jjSetOf(self.view.workspaces[self.name]), remotes); err != nil {
			return nil, err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(self.view.bookmarks)) {
		_, tracked := self.view.tracked[name]
		if (tracked || every || self.parsed.has("-r")) && (among == nil || among[self.view.bookmarks[name]]) {
			add(name)
		}
	}
	return names, nil
}

// Refuses to send what no one should get: a commit in conflict, or one nothing describes.
func (self *jjCommand) checkPushed(ctx context.Context, name string) error {
	remotes := jjCommitSet{}
	for _, oid := range self.remotes {
		remotes[oid] = true
	}
	sent, err := self.apart(ctx, jjSetOf(self.view.bookmarks[name]), remotes)
	if err != nil {
		return err
	}
	for oid := range sent {
		commit, err := self.commit(ctx, oid)
		if err != nil {
			return err
		}
		switch {
		case commit.tree.conflicted():
			return fmt.Errorf("Won't push commit %s since it has conflicts", self.short(oid))
		case commit.message == "":
			return fmt.Errorf("Won't push commit %s since it has no description", self.short(oid))
		}
	}
	return nil
}

// git push: see the file header.
func (self *jjCommand) push(ctx context.Context) (string, error) {
	if err := self.checkRemote(); err != nil {
		return "", err
	}
	names, err := self.pushed(ctx)
	if err != nil {
		return "", err
	}
	names = slices.DeleteFunc(names, func(name string) bool {
		remote, stands := self.remotes[name]
		return stands && remote == self.view.bookmarks[name]
	})
	if len(names) == 0 {
		return "", errJjNothing
	}
	for _, name := range names {
		if err := self.checkPushed(ctx, name); err != nil {
			return "", err
		}
		from := "new"
		if remote, ok := self.remotes[name]; ok {
			from = self.short(remote)
		}
		self.out.err(fmt.Sprintf("  %s: %s to %s", name, from, self.short(self.view.bookmarks[name])))
	}
	if self.parsed.has("--dry-run") {
		self.out.err("Dry-run requested, not pushing.")
		return "", errJjDryRun
	}
	if err := self.settleHeads(ctx, self.view.heads); err != nil {
		return "", err
	}
	// git's branches stand before evs is asked, and the lock is another command's meanwhile
	if err := self.record(ctx, "create bookmarks to push"); err != nil {
		return "", err
	}
	self.before = self.view.clone()
	if err := self.leaveBranches(); err != nil {
		return "", err
	}
	self.store.unlock()
	sent, failed := []string{}, error(nil)
	for _, name := range names {
		result, err := self.repository.Push(ctx, &GitPushArgs{Branch: name, RemoteBranch: name, RunTainted: self.args.RunTainted, AgentId: self.args.AgentId})
		rejected := (*GitPushRejectedError)(nil)
		if errors.As(err, &rejected) {
			failed = errors.Join(failed, fmt.Errorf("origin's %s was not moved: it holds commits this one does not come after. "+
				"git fetch, then rebase onto %s@origin; a pushed commit that was rewritten since goes to another bookmark", name, name))
			continue
		}
		if err != nil {
			failed = errors.Join(failed, err)
			break
		}
		if self.args.observedBranch != nil {
			self.args.observedBranch(self.repository, nil, result)
		}
		sent = append(sent, name)
	}
	if 0 < len(sent) {
		self.out.err("Pushed to origin: " + strings.Join(sent, ", "))
	}
	description := "push bookmark " + strings.Join(sent, ", ") + " to git remote origin"
	return description, errors.Join(self.afterPush(ctx, sent, description), failed)
}

// A push that was only looked at: nothing it prepared is kept.
var errJjDryRun = errors.New("dry run")

// Takes the state up again after evs was asked, with what other commands did to it, and follows what was sent.
// Where another command put this workspace on another change meanwhile, its files are that command's: the push is recorded
// here, and the command ends without its lock, so nothing is written over them.
func (self *jjCommand) afterPush(ctx context.Context, sent []string, description string) error {
	at := self.view.workspaces[self.name]
	if err := self.store.lock(ctx); err != nil {
		return err
	}
	var err error
	if self.newest, err = self.store.newest(); err != nil {
		return err
	}
	if self.view, err = self.newest.view(); err != nil {
		return err
	}
	for _, name := range sent {
		if err := self.follow(name, true); err != nil {
			return err
		}
	}
	if err := self.takeGit(ctx); err != nil {
		return err
	}
	self.before = self.view.clone()
	if self.view.workspaces[self.name] == at {
		return nil
	}
	defer self.store.unlock()
	if err := self.record(ctx, description); err != nil {
		return err
	}
	return self.leaveBranches()
}

// workspace list: each workspace with its change.
func (self *jjCommand) workspaceList(ctx context.Context) (string, error) {
	for _, name := range slices.Sorted(maps.Keys(self.view.workspaces)) {
		commit, err := self.commit(ctx, self.view.workspaces[name])
		if err != nil {
			return "", err
		}
		line, err := self.summary(ctx, commit)
		if err != nil {
			return "", err
		}
		self.out.out(name + ": " + line)
	}
	return "", nil
}

// workspace add: another folder on the repository, with a change of its own beside this one's, or on -r's.
func (self *jjCommand) workspaceAdd(ctx context.Context) (string, error) {
	if self.args.Worktrees == nil {
		return "", errGitWorktreeNowhere
	}
	if len(self.parsed.operands) != 1 {
		return "", errors.New("workspace add takes one folder")
	}
	directory, err := self.args.Worktrees.Resolve(self.parsed.operands[0])
	if err != nil {
		return "", err
	}
	at, err := self.current(ctx)
	if err != nil {
		return "", err
	}
	parents := at.parents
	if self.parsed.has("-r") {
		if parents, err = self.revisions(ctx, self.parsed.flags["-r"]); err != nil {
			return "", err
		}
		slices.Reverse(parents)
		parents = jjWithoutRoot(parents)
	}
	name := cmp.Or(self.parsed.value("--name"), filepath.Base(directory))
	if name == jjDefaultWorkspace {
		return "", errJjDefaultTaken
	}
	if _, taken := self.view.workspaces[name]; taken {
		return "", fmt.Errorf("Workspace named '%s' already exists", name)
	}
	commit, err := self.create(ctx, parents, nil, jjMessage(self.parsed.flags["-m"]))
	if err != nil {
		return "", err
	}
	if commit.tree.conflicted() {
		return "", errors.New("the files there would be in conflict: settle that in a change here first")
	}
	// git's worktree is made on the change itself, whose files are the parents'; its first command puts HEAD right
	start := &gitWorktreeStart{target: commit.oid, name: name}
	if err := self.repository.addWorktree(ctx, self.args, self.settings, directory, start); err != nil {
		return "", err
	}
	if err := self.store.setWorkspace(start.name, &jjWorkspaceState{Commit: commit.oid.String(), Head: commit.oid.String()}); err != nil {
		return "", err
	}
	self.view.workspaces[start.name] = commit.oid
	self.out.err(fmt.Sprintf("Created workspace %s in %s", start.name, self.args.Worktrees.Show(directory)))
	return "add workspace " + start.name, self.update(ctx)
}

// workspace forget: no longer keeps a workspace's change as one. Its folder stays, and a command in it begins anew.
func (self *jjCommand) workspaceForget(ctx context.Context) (string, error) {
	names := self.parsed.operands
	if len(names) == 0 {
		names = []string{self.name}
	}
	for _, name := range names {
		if _, ok := self.view.workspaces[name]; !ok {
			return "", fmt.Errorf("No such workspace: %s", name)
		}
	}
	for _, name := range names {
		oid := self.view.workspaces[name]
		delete(self.view.workspaces, name)
		self.store.forgetWorkspace(name)
		if err := self.leave(ctx, oid); err != nil {
			return "", err
		}
	}
	return "forget workspace " + strings.Join(names, ", "), self.settleHeads(ctx, self.view.heads)
}
