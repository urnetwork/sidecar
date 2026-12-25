//go:build !ios_extension

// The page's lines of a git repository's use and of a push to an outside git host (approval_git_host.go; owner decisions
// 1146, 1161): the values of the record, each by an id, in the place of the card's English lines. What approving does is
// said by its meanings (approval_meaning.go), so no name an agent chose is part of that sentence. A commit's subject and
// a file's name are words an agent or somebody else wrote.
//
// A value nothing changes. Safe for concurrent use.

package sidecar

import (
	"strconv"
	"strings"
)

// Kind 33's lines: the repository, its path on a host of the person's own where the name leaves some of it out, and the
// others the session has read.
func (self *GitRepositoryUse) pageLines() []*ApprovalLine {
	said := &approvalBodyLines{}
	said.text(ApprovalLineRepository, "repository.name", self.Repository)
	said.text(ApprovalLinePath, "repository.path", self.Path)
	said.text(ApprovalLineAlsoRead, "repository.also_read", self.AlsoRead...)
	return said.lines
}

// What becomes of the ref on its host, an ApprovalWordRef* id.
func (self *GitHostRefUpdate) change() string {
	switch {
	case self.New == "":
		return ApprovalWordRefDeletes
	case self.Old == "":
		return ApprovalWordRefNew
	case strings.HasPrefix(self.Ref, gitHostTagPrefix):
		return ApprovalWordRefMoves
	case 0 < self.ReplacedCount:
		return ApprovalWordRefReplaces
	}
	return ApprovalWordRefAdds
}

// Kind 34's lines: the repository, each ref with what becomes of it and its commits, the files the host runs, and what
// else the session has read. The new commits' ids are for support, but for the one each ref gets.
func (self *GitHostPush) pageLines() []*ApprovalLine {
	said := &approvalBodyLines{}
	said.text(ApprovalLineRepository, "push.repository", self.Repository)
	for i := range self.Updates {
		if 1 < len(self.Updates) {
			said.entry = i + 1
		}
		self.Updates[i].pageLines(said, "push.updates["+strconv.Itoa(i)+"]")
	}
	said.entry = 0
	said.text(ApprovalLineHostRuns, "push.runs", self.Runs...).Outside = true
	said.count(ApprovalLineHostRunsMore, "push.runs_more", self.RunsMore)
	said.text(ApprovalLineAlsoRead, "push.also_read", self.AlsoRead...)
	return said.lines
}

// The lines of one ref under name: the branch or the tag, what becomes of it, and the commits it had and gets.
func (self *GitHostRefUpdate) pageLines(said *approvalBodyLines, name string) {
	branch, isBranch := strings.CutPrefix(self.Ref, gitHostBranchPrefix)
	if isBranch {
		said.text(ApprovalLineBranch, name+".branch", branch)
	} else {
		branch = strings.TrimPrefix(self.Ref, gitHostTagPrefix)
		said.text(ApprovalLineTag, name+".tag", branch)
	}
	if quoted := strconv.QuoteToASCII(branch); quoted != `"`+branch+`"` {
		// plain letters already, so nothing is escaped a second time
		said.add(ApprovalLinePlainLetters, name+".plain_letters", approvalContent(ApprovalLinePlainLetters, quoted))
	}
	change := self.change()
	said.word(ApprovalLineRefChange, name+".change", change, strings.ReplaceAll(change, "_", " "))
	for _, commit := range []struct{ id, name, oid string }{
		{id: ApprovalLineCommitNow, name: ".old_oid", oid: self.Old}, {id: ApprovalLineCommitAfter, name: ".now_oid", oid: self.New}} {
		if commit.oid != "" {
			said.add(commit.id, name+commit.name, &ApprovalNoteValue{Id: commit.id, Kind: ApprovalValueCode, Text: commit.oid})
		}
	}
	if self.ReplacedMore {
		said.count(ApprovalLineReplacedCommitsAtLeast, name+".replaced", self.ReplacedCount)
	} else {
		said.count(ApprovalLineReplacedCommits, name+".replaced", self.ReplacedCount)
	}
	said.count(ApprovalLineNewCommits, name+".new", self.CommitCount)
	subjects, oids := []string{}, []*ApprovalNoteValue{}
	for _, commit := range self.Commits {
		subjects = append(subjects, commit.Subject)
		oids = append(oids, &ApprovalNoteValue{Kind: ApprovalValueCode, Text: commit.Oid})
	}
	said.text(ApprovalLineCommits, name+".commits", subjects...).Outside = true
	said.count(ApprovalLineOlderCommits, name+".older", self.CommitCount-len(self.Commits))
	if len(oids) != 0 {
		said.add("", name+".commit_oids", oids...).Support = true
	}
	if self.RestSha256 != "" {
		said.support(name+".rest_sha256", self.RestSha256)
	}
}
