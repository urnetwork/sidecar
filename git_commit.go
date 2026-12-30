//go:build !ios_extension && !sidecar_http

// git commit (DESIGN-COMPUTE §13.4's commit row, §13.5's commit row; R-GIT-2, R-GIT-3; owner decision 81;
// GIT-M13-05): the index written as trees and a commit through the strict codecs, the branch HEAD names moved to it.
//
//	tree       each stage-0 entry, a path outside the sparse prefix and an unwritten collision side among them, nested
//	           as git nests them; an unmerged index refuses, as git refuses
//	committer  this sidecar's client as <client_id>@ur.invalid and the agent's name (GitCommitter), every commit, so the
//	           push's committer rule passes; the author is user.name and user.email where .git/config sets both, else
//	           the committer; both dated by GitSettings.Clock, at +0000, which leaks no device's zone
//	message    each -m a paragraph, cleaned as git's whitespace cleanup cleans them: trailing spaces and blank lines at
//	           either end dropped, runs of blank lines kept to one; an empty one refuses
//	-a         tracked files' changes and deletions staged first, as add -u stages them
//	--amend    HEAD replaced by a commit of its parents, its author kept: refused once HEAD is in the history a
//	           remote-tracking ref holds, which a fetch or a push put there, since evs never takes a rewrite, and
//	           while a merge waits on its commit. The headers another tool wrote (jj's change-id) are kept in their
//	           bytes and order, except a signature, which the new commit breaks, and a legacy encoding, as git amends
//	           it: the author and message re-encoded as UTF-8
//	merge      a merge in progress (MERGE_HEAD, GIT-M13-06) is concluded: its commit's parents HEAD and MERGE_HEAD,
//	           ours first, its message -m's or else MERGE_MSG's, as git's --no-edit takes it, made even where the tree
//	           is HEAD's, and the merge's files removed after it
//	answers    git's `[branch (root-commit) abbrev] subject`, the shortstat and the create, delete, rename and mode
//	           lines; nothing to commit answers the long status and exit status 1, unless --allow-empty
//
// Commit's summary is shown without git's break detection (-B), which only a complete rewrite would show
// (incomplete). A GitRepository is one command's: not safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

var (
	// An index with conflict stages: git refuses to commit it.
	ErrGitCommitUnmerged = errors.New("git: committing is not possible because you have unmerged files")
	// A commit whose message is empty once cleaned.
	ErrGitCommitEmptyMessage = errors.New("git: aborting commit due to empty commit message")
	// An amend of a commit a remote-tracking ref already holds.
	ErrGitAmendPushed = errors.New("git: the commit is in the remote's history already; amend only commits not yet pushed")
	// A commit with no committer: the bundled git commits only as this sidecar's client.
	ErrGitCommitNoCommitter = errors.New("git: no committer: a commit is made as this device in your network, so sign in first with ur login")
	// Nothing to commit: the index holds HEAD's tree.
	ErrGitCommitNothing = errors.New("git: nothing to commit")
	// An amend while a merge waits on its commit.
	ErrGitAmendMerging = errors.New("git: You are in the middle of a merge -- cannot amend.")
)

// Who the bundled git's commits are committed by (owner decision 81): this sidecar's client, whose
// <client_id>@ur.invalid is the committer's email, and the agent's name.
type GitCommitter struct {
	ClientId Id
	Name     string
	// The person whose agent it is, the author of what it commits, and on outside hosts its committer too; nil where
	// their name isn't known.
	Person *GitPerson
	// Why their name isn't known, nil where they set none.
	personErr error
	// Reads their name where a commit needs it and Person is nil; nil where Person and personErr say it all.
	readPerson func() (*GitPerson, error)
	// Hears that a commit was refused because they set none; nil for nobody.
	wantPerson func()
}

// A commit in a worktree of an outside host's where the person's name isn't known.
var ErrGitCommitNoPerson = errors.New("git: commits for outside git hosts carry your name and email, which aren't set")

// The same where the person's name can't be read now, as while the device is offline.
var ErrGitCommitPersonUnread = errors.New("git: your name and email for commits can't be read right now; try again once this device is online")

// Whether a command writes commits or tags, which name who made them.
func gitCommandCommits(command string) bool {
	switch command {
	case "commit", "merge", "pull", "stash", "tag":
		return true
	}
	return false
}

// Who commits in this worktree: this sidecar's client (owner decision 81), or the person where the remote is on an
// outside host, which knows no client (owner decision 1146). Such a commit names no agent: which one made it is in this
// device's own history alone.
func (self *GitRepository) committerOf(given *GitCommitter) (*GitCommitter, error) {
	if gitHostRemote(self.state.Remote) {
		if given != nil && given.Person == nil && given.readPerson != nil {
			read := *given
			read.Person, read.personErr = given.readPerson()
			given = &read
		}
		if given != nil && given.personErr != nil {
			return nil, ErrGitCommitPersonUnread
		}
		if given == nil || given.Person == nil {
			if given != nil && given.wantPerson != nil {
				given.wantPerson()
			}
			return nil, ErrGitCommitNoPerson
		}
		return &GitCommitter{Person: given.Person}, nil
	}
	if given == nil || given.ClientId == (Id{}) {
		return nil, ErrGitCommitNoCommitter
	}
	return given, nil
}

// The person's ident at seconds since the epoch.
func (self *GitPerson) ident(seconds int64) ([]byte, error) {
	return (&EvsGitIdent{Name: []byte(self.Name), Email: []byte(self.Email), TimeSeconds: seconds, TimeZone: "+0000"}).Encode()
}

// Who wrote what committer, as committerOf answered it, commits at seconds: on an outside host the person, whatever the
// worktree's config names; elsewhere the config's user, or the person, or the committer.
func (self *GitRepository) authorIdent(committer *GitCommitter, committerIdent []byte, seconds int64) ([]byte, error) {
	if !gitHostRemote(self.state.Remote) && self.userName != "" && self.userEmail != "" {
		return (&GitPerson{Name: self.userName, Email: self.userEmail}).ident(seconds)
	}
	if committer.Person != nil {
		return committer.Person.ident(seconds)
	}
	return committerIdent, nil
}

// The committer's ident at seconds since the epoch.
func (self *GitCommitter) ident(seconds int64) ([]byte, error) {
	if self.ClientId == (Id{}) && self.Person != nil {
		return self.Person.ident(seconds)
	}
	return (&EvsGitIdent{Name: []byte(self.Name), Email: []byte(SidecarCommitterEmail(self.ClientId)), TimeSeconds: seconds, TimeZone: "+0000"}).Encode()
}

// What a commit is asked to do.
type GitCommitArgs struct {
	// Each -m, a paragraph of the message.
	Messages   []string
	All        bool
	Amend      bool
	AllowEmpty bool
	Committer  *GitCommitter
}

// What a commit made.
type GitCommitResult struct {
	Oid EvsGitOid
	// The branch it moved, "" for a detached HEAD.
	Branch string
	// It has no parent.
	Root    bool
	Subject string
	// The change from its first parent (or from nothing), for the summary; nil for a merge's commit.
	Diff *GitDiff
	// It concluded a merge.
	Merge bool
}

// git's whitespace cleanup of a message: see the file header's message row.
func gitCleanMessage(paragraphs []string) string {
	joined := strings.Builder{}
	for _, paragraph := range paragraphs {
		if joined.Len() != 0 {
			joined.WriteString("\n")
		}
		joined.WriteString(paragraph)
		if !strings.HasSuffix(paragraph, "\n") {
			joined.WriteString("\n")
		}
	}
	lines := strings.Split(joined.String(), "\n")
	cleaned := []string{}
	blank := 0
	for _, line := range lines {
		line = strings.TrimRight(line, " \t\r\n")
		if line == "" {
			blank += 1
			continue
		}
		if 0 < blank && 0 < len(cleaned) {
			cleaned = append(cleaned, "")
		}
		blank = 0
		cleaned = append(cleaned, line)
	}
	if len(cleaned) == 0 {
		return ""
	}
	return strings.Join(cleaned, "\n") + "\n"
}

// A commit message's subject, as git's %s and --oneline read it: the blank lines that open the message skipped, then
// each line up to the next blank one with its trailing whitespace dropped, joined by single spaces; a line's own
// leading and inner spaces stay.
func gitSubject(message []byte) string {
	trimmed := func(line string) string {
		return strings.TrimRightFunc(line, func(r rune) bool { return r < utf8.RuneSelf && gitIsSpace(byte(r)) })
	}
	lines := strings.SplitAfter(string(message), "\n")
	at := 0
	for at < len(lines) && lines[at] != "" && trimmed(lines[at]) == "" {
		at += 1
	}
	subject := []string{}
	for ; at < len(lines); at += 1 {
		line := trimmed(lines[at])
		if line == "" {
			break
		}
		subject = append(subject, line)
	}
	return strings.Join(subject, " ")
}

// Writes the index's stage-0 entries as trees, answering the root's oid; an unmerged index refuses.
func (self *GitRepository) writeIndexTree(index *GitIndex) (EvsGitOid, error) {
	if index.Conflicted() {
		return EvsGitOid{}, ErrGitCommitUnmerged
	}
	var build func(prefix string, entries []*GitIndexEntry) (EvsGitOid, error)
	build = func(prefix string, entries []*GitIndexEntry) (EvsGitOid, error) {
		tree := &EvsGitTree{Entries: []EvsGitTreeEntry{}}
		for at := 0; at < len(entries); {
			rest := strings.TrimPrefix(entries[at].Path, prefix)
			name, _, nested := strings.Cut(rest, "/")
			if !nested {
				tree.Entries = append(tree.Entries, EvsGitTreeEntry{Mode: entries[at].Mode, Name: []byte(name), Oid: entries[at].Oid})
				at += 1
				continue
			}
			end := at
			for end < len(entries) && strings.HasPrefix(entries[end].Path, prefix+name+"/") {
				end += 1
			}
			oid, err := build(prefix+name+"/", entries[at:end])
			if err != nil {
				return EvsGitOid{}, err
			}
			tree.Entries = append(tree.Entries, EvsGitTreeEntry{Mode: EvsGitModeDirectory, Name: []byte(name), Oid: oid})
			at = end
		}
		return self.objects.WriteTree(tree)
	}
	return build("", index.Entries)
}

// Whether commit is in the history a remote-tracking ref holds.
func (self *GitRepository) pushed(ctx context.Context, commit EvsGitOid) (bool, error) {
	tracked, err := self.refs.List(GitRemotePrefix)
	if err != nil {
		return false, err
	}
	tips := make([]EvsGitOid, len(tracked))
	for i, ref := range tracked {
		tips[i] = ref.Oid
	}
	return newGitPushSource(self.objects).reachedBy(ctx, commit, tips)
}

// What an amend carries from the commit it replaces.
type gitAmendCarried struct {
	author       []byte
	extraHeaders []byte
	message      []byte
}

// The file header's --amend row over commit's headers, each with the continuation lines that follow it.
func gitAmendCarries(commit *EvsGitCommit) *gitAmendCarried {
	carried := &gitAmendCarried{author: commit.Author, message: commit.Message}
	keep := false
	for line := range bytes.Lines(commit.ExtraHeaders) {
		if line[0] != ' ' {
			name, value, _ := bytes.Cut(bytes.TrimSuffix(line, []byte("\n")), []byte(" "))
			switch string(name) {
			case "gpgsig", "gpgsig-sha256":
				keep = false
			case "encoding":
				keep = false
				carried.author = indexDecodeCharset(string(value), commit.Author)
				carried.message = indexDecodeCharset(string(value), commit.Message)
			default:
				keep = true
			}
		}
		if keep {
			carried.extraHeaders = append(carried.extraHeaders, line...)
		}
	}
	return carried
}

// Commits the index: see the file header.
func (self *GitRepository) Commit(ctx context.Context, args *GitCommitArgs) (*GitCommitResult, error) {
	commits, err := self.committerOf(args.Committer)
	if err != nil {
		return nil, err
	}
	head, err := self.refs.Head()
	if err != nil {
		return nil, err
	}
	tip, err := self.refs.ResolveHead()
	if err != nil {
		return nil, err
	}
	mergeHead, err := self.mergeHead()
	if err != nil {
		return nil, err
	}
	if mergeHead != nil && args.Amend {
		return nil, ErrGitAmendMerging
	}
	parents := []EvsGitOid{}
	var parentTree *EvsGitOid
	var amended *GitCommitView
	if tip != nil {
		parents = []EvsGitOid{*tip}
		view, err := self.objects.ReadCommit(ctx, *tip)
		if err != nil {
			return nil, err
		}
		parentTree = &view.TreeOid
		if args.Amend {
			pushed, err := self.pushed(ctx, *tip)
			if err != nil {
				return nil, err
			}
			if pushed {
				return nil, ErrGitAmendPushed
			}
			amended = view
			parents = view.ParentOids
			parentTree = nil
			if 0 < len(view.ParentOids) {
				parentView, err := self.objects.ReadCommit(ctx, view.ParentOids[0])
				if err != nil {
					return nil, err
				}
				parentTree = &parentView.TreeOid
			}
		}
	} else if args.Amend {
		return nil, fmt.Errorf("%w: you have nothing to amend", ErrGitRevUnknown)
	}
	if mergeHead != nil {
		parents = append(parents, *mergeHead)
	}
	message := gitCleanMessage(args.Messages)
	if message == "" && mergeHead != nil && len(args.Messages) == 0 {
		held, err := self.mergeMessage()
		if err != nil {
			return nil, err
		}
		message = gitCleanMessage([]string{held})
	}
	var carried *gitAmendCarried
	if amended != nil && amended.Commit != nil {
		carried = gitAmendCarries(amended.Commit)
	}
	if message == "" && amended != nil && len(args.Messages) == 0 {
		if carried == nil {
			return nil, fmt.Errorf("%w: the commit to amend does not read strictly", ErrGitCommitEmptyMessage)
		}
		message = string(carried.message)
	}
	if message == "" {
		return nil, ErrGitCommitEmptyMessage
	}
	lock, err := self.worktree.LockIndex()
	if err != nil {
		return nil, err
	}
	defer lock.Abandon()
	index, err := self.worktree.ReadIndex()
	if err != nil {
		return nil, err
	}
	if args.All {
		if index, err = self.stageTracked(ctx, index); err != nil {
			return nil, err
		}
	}
	tree, err := self.writeIndexTree(index)
	if err != nil {
		return nil, err
	}
	if !args.AllowEmpty && !args.Amend && mergeHead == nil && ((parentTree != nil && *parentTree == tree) || (parentTree == nil && tree == EvsGitEmptyTreeOid)) {
		return nil, ErrGitCommitNothing
	}
	now := clockOrReal(self.settings.Clock).Now().Unix()
	committer, err := commits.ident(now)
	if err != nil {
		return nil, fmt.Errorf("%w: an agent name git takes as no committer name", ErrGitCommitNoCommitter)
	}
	author, err := self.authorIdent(commits, committer, now)
	if err != nil {
		return nil, err
	}
	var extraHeaders []byte
	if carried != nil {
		author, extraHeaders = carried.author, carried.extraHeaders
	}
	oid, err := self.objects.WriteCommit(&EvsGitCommit{TreeOid: tree, ParentOids: parents, Author: author, Committer: committer,
		ExtraHeaders: extraHeaders, Message: []byte(message)})
	if err != nil {
		return nil, err
	}
	result := &GitCommitResult{Oid: oid, Root: len(parents) == 0, Subject: gitSubject([]byte(message))}
	if branch, found := strings.CutPrefix(head.Symbolic, GitBranchPrefix); found {
		result.Branch = branch
		if err := self.refs.Update(head.Symbolic, oid, tip); err != nil {
			return nil, err
		}
	} else if err := self.refs.SetHead(&GitHead{Oid: &oid}); err != nil {
		return nil, err
	}
	if err := lock.Commit(index); err != nil {
		return nil, err
	}
	if mergeHead != nil {
		// a binary conflict's kept versions are the agent's now, untracked files it removes or adds
		if err := self.clearMergeState(); err != nil {
			return nil, err
		}
		// a merge commit's summary is its header alone, as git's
		result.Merge = true
		return result, nil
	}
	var from *EvsGitOid
	if 0 < len(parents) {
		if from, err = self.treeOfCommit(ctx, parents[0]); err != nil {
			return nil, err
		}
	}
	if result.Diff, err = self.DiffTrees(ctx, from, &tree, nil, -1, self.settings.RenameDiffLimit); err != nil {
		return nil, err
	}
	return result, nil
}

// A commit's tree.
func (self *GitRepository) treeOfCommit(ctx context.Context, commit EvsGitOid) (*EvsGitOid, error) {
	view, err := self.objects.ReadCommit(ctx, commit)
	if err != nil {
		return nil, err
	}
	return &view.TreeOid, nil
}

// The lines git commit prints: its `[branch abbrev] subject`, the shortstat and the summary.
func (self *GitCommitResult) Lines(store *GitObjectStore, settings *GitSettings) []string {
	branch := self.Branch
	if branch == "" {
		branch = "detached HEAD"
	}
	if self.Root {
		branch += " (root-commit)"
	}
	oid := self.Oid
	lines := []string{fmt.Sprintf("[%s %s] %s", branch, gitDiffAbbrev(store, &oid, settings), self.Subject)}
	if self.Diff == nil || len(self.Diff.Files) == 0 {
		return lines
	}
	stat := GitDiffStat(self.Diff.Files, settings)
	lines = append(lines, stat[len(stat)-1])
	return append(lines, GitDiffSummary(self.Diff.Files)...)
}

// --summary's lines: each creation's and deletion's mode, each rename and copy with its similarity, each mode change.
func GitDiffSummary(files []*GitDiffFile) []string {
	lines := []string{}
	for _, file := range files {
		switch file.Status {
		case GitDiffAdded:
			lines = append(lines, fmt.Sprintf(" create mode %06o %s", file.NewMode, gitQuotePath(file.NewPath)))
		case GitDiffDeleted:
			lines = append(lines, fmt.Sprintf(" delete mode %06o %s", file.OldMode, gitQuotePath(file.OldPath)))
		case GitDiffRenamed, GitDiffCopied:
			verb := "rename"
			if file.Status == GitDiffCopied {
				verb = "copy"
			}
			lines = append(lines, fmt.Sprintf(" %s %s (%d%%)", verb, gitDiffRenameName(file.OldPath, file.NewPath), file.Score*100/gitRenameMaxScore))
			if file.OldMode != file.NewMode {
				lines = append(lines, fmt.Sprintf(" mode change %06o => %06o %s", file.OldMode, file.NewMode, gitQuotePath(file.NewPath)))
			}
		default:
			if file.OldMode != file.NewMode && file.Status != GitDiffTypeChanged {
				lines = append(lines, fmt.Sprintf(" mode change %06o => %06o %s", file.OldMode, file.NewMode, gitQuotePath(file.NewPath)))
			}
		}
	}
	return lines
}

// add -u over index: each tracked file's change staged, each tracked file gone removed; answers the new index.
func (self *GitRepository) stageTracked(ctx context.Context, index *GitIndex) (*GitIndex, error) {
	indexTime, err := self.indexTime()
	if err != nil {
		return nil, err
	}
	next := &GitIndex{Entries: slices.Clone(index.Entries)}
	for _, entry := range index.Entries {
		if entry.Stage != 0 || entry.Unwritten || entry.Mode == EvsGitModeGitlink {
			continue
		}
		state, err := self.worktree.changeState(ctx, entry, indexTime)
		if err != nil {
			return nil, err
		}
		switch state {
		case GitEntryUnchanged:
		case GitEntryDeleted:
			next.Remove(entry.Path)
		default:
			staged, err := self.stageFile(entry.Path, entry)
			if err != nil {
				return nil, err
			}
			if err := next.Set(staged); err != nil {
				return nil, err
			}
		}
	}
	return next, nil
}
