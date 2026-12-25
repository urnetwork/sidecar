//go:build !js

// FakeGitHost's pull requests and branch protection (git_host.go; DESIGN-COMPUTE §36.7, §36.9, §41.12). A pull request
// follows its branches: a push to the head moves it and refs/pull/<n>/head, a base that comes to hold the head marks it
// merged, a deleted head closes it, and a deleted base closes it too unless that base had been merged itself, whose own
// base it then takes. Each names who did it. A closed one opens again only where its head still holds its last commit. A
// merge is made by git as the forge would make it, a merge commit, a squash or each commit replayed, and is refused for
// a draft, a conflict, a moved head, a missing check or approval, or a person who may not write.
//
// A protected branch refuses a push that isn't through a pull request, lacks a required check, drops commits or deletes
// it. An administrator passes the first two, and merges past them, unless EnforceAdmins, as the forges have it, so a
// test that protects main from its owner sets it. A required check that was skipped passes, as the forges have it too:
// the reason a CI gate of one job that always runs is worth installing (§41.15).

package computetest

import (
	"context"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"
)

// How a pull request is merged (identifiers).
type FakeGitMergeMethod string

const (
	FakeGitMergeCommit FakeGitMergeMethod = "merge"
	FakeGitMergeSquash FakeGitMergeMethod = "squash"
	FakeGitMergeRebase FakeGitMergeMethod = "rebase"
)

// A review's verdict (identifiers).
type FakeGitReviewState string

const (
	FakeGitReviewApproved         FakeGitReviewState = "APPROVED"
	FakeGitReviewChangesRequested FakeGitReviewState = "CHANGES_REQUESTED"
	FakeGitReviewCommented        FakeGitReviewState = "COMMENTED"
)

// A branch's rules (Protect).
type FakeGitProtection struct {
	// Checks and statuses that must have passed on the commit.
	RequiredChecks []string
	// A pull request must hold the base's latest commit.
	Strict bool
	// Changes come through a pull request, with at least so many approvals of people who may write.
	RequirePullRequest bool
	RequiredApprovals  int
	// Holds administrators to the rules too.
	EnforceAdmins    bool
	AllowForcePushes bool
	AllowDeletions   bool
}

// One review, one comment on the conversation, or one on a line.
type FakeGitReview struct {
	Id     int64
	Login  string
	State  FakeGitReviewState
	Body   string
	Commit string
	At     time.Time
}

type FakeGitComment struct {
	Id    int64
	Login string
	Body  string
	// A line's comment names its file and line; a conversation's neither.
	Path string
	Line int
	At   time.Time
}

// One pull request as it stands (Pull, Pulls).
type FakeGitPull struct {
	Repository string
	Number     int
	Title      string
	Body       string
	Author     string
	// The branches, and the commits they were last seen at.
	Head       string
	HeadCommit string
	Base       string
	BaseCommit string
	Draft      bool
	Open       bool
	Merged     bool
	// The commit that brought it into the base, and how.
	MergeCommit string
	MergeMethod FakeGitMergeMethod
	MergedBy    string
	MergedAt    time.Time
	// Who closed it, merged or not, and when.
	ClosedBy           string
	ClosedAt           time.Time
	CreatedAt          time.Time
	UpdatedAt          time.Time
	RequestedReviewers []string
	Reviews            []*FakeGitReview
	Comments           []*FakeGitComment

	// where the head left the base, kept as it merged: the base holds the head afterwards
	mergeBase string
}

type fakeGitPull struct {
	id   int64
	pull FakeGitPull
}

func (self *fakeGitPull) viewWithLock(repository *fakeGitRepository) *FakeGitPull {
	view := self.pull
	view.Repository = repository.fullNameWithLock()
	view.RequestedReviewers = slices.Clone(view.RequestedReviewers)
	view.Reviews, view.Comments = nil, nil
	for _, review := range self.pull.Reviews {
		copied := *review
		view.Reviews = append(view.Reviews, &copied)
	}
	for _, comment := range self.pull.Comments {
		copied := *comment
		view.Comments = append(view.Comments, &copied)
	}
	return &view
}

// The repository's pull requests, oldest first.
func (self *FakeGitHost) Pulls(fullName string) ([]*FakeGitPull, error) {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pulls := []*FakeGitPull{}
	for _, pull := range repository.pulls {
		pulls = append(pulls, pull.viewWithLock(repository))
	}
	return pulls, nil
}

// One pull request by number.
func (self *FakeGitHost) Pull(fullName string, number int) (*FakeGitPull, error) {
	repository, pull, err := self.pullOf(fullName, number)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return pull.viewWithLock(repository), nil
}

func (self *FakeGitHost) pullOf(fullName string, number int) (*fakeGitRepository, *fakeGitPull, error) {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return nil, nil, err
	}
	pull := self.pullNumbered(repository, number)
	if pull == nil {
		return nil, nil, fmt.Errorf("%w: no pull request %d in %s", ErrFakeGitArgs, number, fullName)
	}
	return repository, pull, nil
}

func (self *FakeGitHost) pullNumbered(repository *fakeGitRepository, number int) *fakeGitPull {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, pull := range repository.pulls {
		if pull.pull.Number == number {
			return pull
		}
	}
	return nil
}

// One pull request's view, read under the host's lock.
func (self *FakeGitHost) pullView(repository *fakeGitRepository, pull *fakeGitPull) *FakeGitPull {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return pull.viewWithLock(repository)
}

// Sets a branch's rules, as an administrator at the host's site; nil takes them off. branch is a name or a pattern, as
// path.Match reads one.
func (self *FakeGitHost) Protect(fullName string, branch string, login string, protection *FakeGitProtection) error {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return err
	}
	person, err := self.person(login)
	if err != nil {
		return err
	}
	if _, err := path.Match(branch, ""); err != nil {
		return fmt.Errorf("%w: a branch pattern %q", ErrFakeGitArgs, branch)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if refusal := self.permitWithLock(repository, person, fakeGitNeed{role: FakeGitRoleAdmin, permission: "administration:write"}); refusal != nil {
		return refusal
	}
	setProtectionWithLock(repository, branch, protection)
	return nil
}

func setProtectionWithLock(repository *fakeGitRepository, branch string, protection *FakeGitProtection) {
	if protection == nil {
		delete(repository.protections, branch)
		return
	}
	copied := *protection
	copied.RequiredChecks = slices.Clone(protection.RequiredChecks)
	repository.protections[branch] = &copied
}

// A branch's rules, nil where it has none.
func (self *FakeGitHost) Protection(fullName string, branch string) (*FakeGitProtection, error) {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return protectionWithLock(repository, branch), nil
}

// The rules on branch: its own, else a pattern's that matches it, the first by name.
func protectionWithLock(repository *fakeGitRepository, branch string) *FakeGitProtection {
	found := repository.protections[branch]
	if found == nil {
		pattern := ""
		for candidate := range repository.protections {
			if matched, _ := path.Match(candidate, branch); matched && (pattern == "" || candidate < pattern) {
				pattern = candidate
			}
		}
		found = repository.protections[pattern]
	}
	if found == nil {
		return nil
	}
	copied := *found
	copied.RequiredChecks = slices.Clone(found.RequiredChecks)
	return &copied
}

// Whether a person may move a branch as asked, through no pull request: "" or the host's reason.
func (self *FakeGitHost) judgeMove(ctx context.Context, repository *fakeGitRepository, principal *fakeGitPrincipal, move *fakeGitRefMove) string {
	branch, ok := strings.CutPrefix(move.ref, "refs/heads/")
	if !ok {
		return ""
	}
	var protection *FakeGitProtection
	var role FakeGitRole
	defaultBranch := ""
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		protection = protectionWithLock(repository, branch)
		role = self.roleWithLock(repository, principal)
		defaultBranch = repository.args.DefaultBranch
	}()
	if move.new == "" && branch == defaultBranch {
		return "refusing to delete the current branch: " + move.ref
	}
	if protection == nil {
		return ""
	}
	refuse := func(why string) string {
		return fmt.Sprintf("GH006: Protected branch update failed for %s. %s", move.ref, why)
	}
	switch {
	case move.new == "" && !protection.AllowDeletions:
		return refuse("Cannot delete this branch.")
	case move.new == "":
		return ""
	case move.forced && !protection.AllowForcePushes:
		return refuse("Cannot force-push to this branch.")
	case role == FakeGitRoleAdmin && !protection.EnforceAdmins:
		return ""
	case protection.RequirePullRequest || 0 < protection.RequiredApprovals:
		return refuse("Changes must be made through a pull request.")
	}
	if missing := self.missingChecks(repository, protection, move.new); 0 < len(missing) {
		return refuse(fakeGitExpectedChecks(missing, protection))
	}
	return ""
}

// The words for required checks that haven't passed.
func fakeGitExpectedChecks(missing []string, protection *FakeGitProtection) string {
	if len(missing) == 1 {
		return fmt.Sprintf("Required status check %q is expected.", missing[0])
	}
	return fmt.Sprintf("%d of %d required status checks are expected.", len(missing), len(protection.RequiredChecks))
}

// Moves the pull requests a branch's push touches: those it is the head of follow it or close with it, those whose head
// a base now holds are merged by it, and those whose base is gone lose it. The caller holds gitLock.
func (self *FakeGitHost) followBranchWithLock(ctx context.Context, repository *fakeGitRepository, login string, branch string, move *fakeGitRefMove) error {
	heads, bases := []*fakeGitPull{}, []*fakeGitPull{}
	now := self.now()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, pull := range repository.pulls {
			switch {
			case !pull.pull.Open:
			case pull.pull.Head == branch:
				heads = append(heads, pull)
				pull.pull.UpdatedAt = now
				if move.new == "" {
					pull.pull.Open, pull.pull.ClosedBy, pull.pull.ClosedAt = false, login, now
				} else {
					pull.pull.HeadCommit = move.new
				}
			case pull.pull.Base == branch:
				bases = append(bases, pull)
			}
		}
	}()
	for _, pull := range heads {
		if move.new == "" {
			continue
		}
		view := self.pullView(repository, pull)
		if _, err := self.git(ctx, repository, nil, "update-ref", fmt.Sprintf("refs/pull/%d/head", view.Number), move.new); err != nil {
			return err
		}
		if err := self.startPullCi(ctx, repository, view, "synchronize"); err != nil {
			return err
		}
	}
	for _, pull := range bases {
		if move.new == "" {
			self.loseBase(ctx, repository, login, pull)
			continue
		}
		view := self.pullView(repository, pull)
		merged, err := self.reaches(ctx, repository, move.new, view.HeadCommit)
		if err != nil {
			return err
		}
		meet, err := self.mergeBase(ctx, repository, move.old, view.HeadCommit)
		if err != nil {
			return err
		}
		self.stateLock.Lock()
		pull.pull.BaseCommit = move.new
		if merged {
			pull.pull.mergeBase = meet
			pull.pull.Open, pull.pull.Merged, pull.pull.MergeCommit = false, true, move.new
			pull.pull.MergedBy, pull.pull.ClosedBy = login, login
			pull.pull.MergedAt, pull.pull.ClosedAt, pull.pull.UpdatedAt = now, now, now
		}
		self.stateLock.Unlock()
	}
	return nil
}

// What becomes of a pull request whose base was deleted: it takes the base its own had been merged into, as a stacked
// one does, or closes.
func (self *FakeGitHost) loseBase(ctx context.Context, repository *fakeGitRepository, login string, pull *fakeGitPull) {
	now := self.now()
	next := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, below := range slices.Backward(repository.pulls) {
			if below.pull.Merged && below.pull.Head == pull.pull.Base {
				return below.pull.Base
			}
		}
		return ""
	}()
	commit := ""
	if next != "" {
		commit = self.resolve(ctx, repository, "refs/heads/"+next)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pull.pull.UpdatedAt = now
	if commit == "" {
		pull.pull.Open, pull.pull.ClosedBy, pull.pull.ClosedAt = false, login, now
		return
	}
	pull.pull.Base, pull.pull.BaseCommit = next, commit
}

// Starts what a pull request's own event starts; action is opened, synchronize or reopened.
func (self *FakeGitHost) startPullCi(ctx context.Context, repository *fakeGitRepository, view *FakeGitPull, action string) error {
	return self.startCi(ctx, repository, &fakeGitCiTrigger{
		event: FakeGitCiPullRequest, action: action, branch: view.Head, commit: view.HeadCommit, before: view.BaseCommit, pull: view.Number,
	})
}

// A pull request to open.
type FakeGitPullArgs struct {
	Repository string
	Author     string
	Title      string
	Body       string
	Head       string
	// Empty takes the default branch.
	Base               string
	Draft              bool
	RequestedReviewers []string
}

// Opens a pull request at the host's site.
func (self *FakeGitHost) OpenPull(ctx context.Context, args *FakeGitPullArgs) (*FakeGitPull, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: a pull request", ErrFakeGitArgs)
	}
	repository, err := self.repositoryOf(args.Repository)
	if err != nil {
		return nil, err
	}
	person, err := self.person(args.Author)
	if err != nil {
		return nil, err
	}
	pull, refusal := self.openPull(ctx, repository, person, args)
	if refusal != nil {
		return nil, refusal
	}
	return self.pullView(repository, pull), nil
}

// Opens a pull request, or says why the host wouldn't.
func (self *FakeGitHost) openPull(ctx context.Context, repository *fakeGitRepository, principal *fakeGitPrincipal, args *FakeGitPullArgs) (*fakeGitPull, *FakeGitRefusal) {
	head := args.Head
	base := args.Base
	owner := ""
	if refusal := func() *FakeGitRefusal {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		owner = repository.owner
		if base == "" {
			base = repository.args.DefaultBranch
		}
		if repository.args.PullsDisabled {
			return fakeGitRefuse(http.StatusNotFound, "Not Found")
		}
		for _, login := range args.RequestedReviewers {
			if reviewer := self.accountWithLock(login); reviewer == nil || self.roleWithLock(repository, &fakeGitPrincipal{login: login}).rank() < FakeGitRoleRead.rank() {
				return fakeGitInvalid("PullRequest", "Reviews may only be requested from collaborators.")
			}
		}
		return self.permitWithLock(repository, principal, fakeGitNeed{role: FakeGitRoleWrite, permission: "pull_requests:write"})
	}(); refusal != nil {
		return nil, refusal
	}
	if from, branch, ok := strings.Cut(head, ":"); ok {
		if !strings.EqualFold(from, owner) {
			self.keepUnscripted("a pull request from another repository, %s", head)
			return nil, fakeGitInvalid("PullRequest", "the fake serves no forks")
		}
		head = branch
	}
	if args.Title == "" {
		return nil, fakeGitInvalid("PullRequest", "title is missing")
	}
	repository.gitLock.Lock()
	defer repository.gitLock.Unlock()
	headCommit, baseCommit := self.resolve(ctx, repository, "refs/heads/"+head), self.resolve(ctx, repository, "refs/heads/"+base)
	for _, side := range []struct{ field, commit string }{{field: "head", commit: headCommit}, {field: "base", commit: baseCommit}} {
		if side.commit == "" {
			return nil, &FakeGitRefusal{Status: http.StatusUnprocessableEntity, Message: "Validation Failed", Errors: []map[string]any{
				{"resource": "PullRequest", "field": side.field, "code": "invalid"},
			}}
		}
	}
	// a caller that leaves gets the whole pull request or none of it
	ctx = context.WithoutCancel(ctx)
	meet, err := self.mergeBase(ctx, repository, baseCommit, headCommit)
	if err != nil {
		return nil, self.fail(ctx, err)
	}
	if meet == "" {
		return nil, fakeGitInvalid("PullRequest", "The %s branch has no history in common with %s", head, base)
	}
	if meet == headCommit {
		return nil, fakeGitInvalid("PullRequest", "No commits between %s and %s", base, head)
	}
	now := self.now()
	pull, refusal := func() (*fakeGitPull, *FakeGitRefusal) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, other := range repository.pulls {
			if other.pull.Open && other.pull.Head == head && other.pull.Base == base {
				return nil, fakeGitInvalid("PullRequest", "A pull request already exists for %s:%s.", owner, head)
			}
		}
		repository.pullCount += 1
		pull := &fakeGitPull{id: self.nextIdWithLock(), pull: FakeGitPull{
			Number: repository.pullCount, Title: args.Title, Body: args.Body, Author: principal.login, Head: head, HeadCommit: headCommit,
			Base: base, BaseCommit: baseCommit, Draft: args.Draft, Open: true, CreatedAt: now, UpdatedAt: now,
			RequestedReviewers: slices.Clone(args.RequestedReviewers),
		}}
		repository.pulls = append(repository.pulls, pull)
		return pull, nil
	}()
	if refusal != nil {
		return nil, refusal
	}
	view := self.pullView(repository, pull)
	if _, err := self.git(ctx, repository, nil, "update-ref", fmt.Sprintf("refs/pull/%d/head", view.Number), headCommit); err != nil {
		return nil, self.fail(ctx, err)
	}
	if err := self.startPullCi(ctx, repository, view, "opened"); err != nil {
		return nil, self.fail(ctx, err)
	}
	return pull, nil
}

// What a pull request's page says of merging it.
type fakeGitMergeable struct {
	// nil once it isn't open
	mergeable *bool
	state     string
	// what holds it, "" where nothing does, and whether that is a rule an administrator passes
	held   string
	passes bool
}

// Judges whether a pull request would merge now.
func (self *FakeGitHost) mergeable(ctx context.Context, repository *fakeGitRepository, view *FakeGitPull) (*fakeGitMergeable, error) {
	if !view.Open {
		return &fakeGitMergeable{state: "unknown"}, nil
	}
	base := self.resolve(ctx, repository, "refs/heads/"+view.Base)
	_, conflict, err := self.mergeTree(ctx, repository, "", base, view.HeadCommit)
	if err != nil {
		return nil, err
	}
	clean := !conflict
	answer := &fakeGitMergeable{mergeable: &clean, state: "clean"}
	var protection *FakeGitProtection
	approvals, objections := 0, 0
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		protection = protectionWithLock(repository, view.Base)
		loginStates := map[string]FakeGitReviewState{}
		for _, review := range view.Reviews {
			if review.State != FakeGitReviewCommented && FakeGitRoleWrite.rank() <= self.roleWithLock(repository, &fakeGitPrincipal{login: review.Login}).rank() {
				loginStates[review.Login] = review.State
			}
		}
		for _, state := range loginStates {
			if state == FakeGitReviewApproved {
				approvals += 1
			} else {
				objections += 1
			}
		}
	}()
	if conflict {
		answer.state, answer.held = "dirty", "Pull Request is not mergeable"
		return answer, nil
	}
	if view.Draft {
		answer.state, answer.held = "draft", "Pull Request is still a draft"
		return answer, nil
	}
	if protection != nil {
		answer.passes = !protection.EnforceAdmins
		if missing := self.missingChecks(repository, protection, view.HeadCommit); 0 < len(missing) {
			answer.state, answer.held = "blocked", fakeGitExpectedChecks(missing, protection)
			return answer, nil
		}
		if approvals < protection.RequiredApprovals {
			answer.state = "blocked"
			answer.held = fmt.Sprintf("At least %d approving review is required by reviewers with write access.", protection.RequiredApprovals)
			return answer, nil
		}
		if 0 < protection.RequiredApprovals && 0 < objections {
			answer.state, answer.held = "blocked", "Changes were requested by reviewers with write access."
			return answer, nil
		}
		if protection.Strict {
			current, err := self.reaches(ctx, repository, view.HeadCommit, base)
			if err != nil {
				return nil, err
			}
			if !current {
				answer.state, answer.held = "behind", "Head branch is out of date with the base branch."
				return answer, nil
			}
		}
	}
	if verdict := self.verdictOf(repository, view.HeadCommit); verdict != "" && verdict != FakeGitCiSuccess {
		answer.state = "unstable"
	}
	return answer, nil
}

// The tree of a three-way merge of two commits, from their merge base or the one named, and whether it conflicts.
func (self *FakeGitHost) mergeTree(ctx context.Context, repository *fakeGitRepository, base string, ours string, theirs string) (string, bool, error) {
	args := []string{"merge-tree", "--write-tree", "--no-messages", "--name-only"}
	if base != "" {
		args = append(args, "--merge-base="+base)
	}
	out, err := self.git(ctx, repository, nil, append(args, ours, theirs)...)
	if fakeGitSaidNo(err) {
		return "", true, nil
	}
	tree, _, _ := strings.Cut(string(out), "\n")
	return tree, false, err
}

// A merge to make.
type FakeGitMergeArgs struct {
	Repository string
	Number     int
	Login      string
	// Empty takes the repository's first.
	Method FakeGitMergeMethod
	// The head it must still have; empty merges whatever it has.
	HeadCommit string
	// The merge commit's or squash's title and message; empty takes the forge's.
	Title   string
	Message string
}

// Merges a pull request at the host's site and answers the commit that brought it in.
func (self *FakeGitHost) MergePull(ctx context.Context, args *FakeGitMergeArgs) (string, error) {
	if args == nil {
		return "", fmt.Errorf("%w: a merge", ErrFakeGitArgs)
	}
	repository, pull, err := self.pullOf(args.Repository, args.Number)
	if err != nil {
		return "", err
	}
	person, err := self.person(args.Login)
	if err != nil {
		return "", err
	}
	commit, refusal := self.mergePull(ctx, repository, person, pull, args)
	if refusal != nil {
		return "", refusal
	}
	return commit, nil
}

func (self *FakeGitHost) mergePull(ctx context.Context, repository *fakeGitRepository, principal *fakeGitPrincipal, pull *fakeGitPull, args *FakeGitMergeArgs) (string, *FakeGitRefusal) {
	repository.gitLock.Lock()
	defer repository.gitLock.Unlock()
	view := self.pullView(repository, pull)
	method := args.Method
	deleteBranch, admin := false, false
	owner := ""
	if refusal := func() *FakeGitRefusal {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		owner = repository.owner
		deleteBranch = repository.args.DeleteBranchOnMerge
		admin = self.roleWithLock(repository, principal) == FakeGitRoleAdmin
		if refusal := self.permitWithLock(repository, principal, fakeGitNeed{role: FakeGitRoleWrite, permission: "contents:write"}); refusal != nil {
			return refusal
		}
		if method == "" && 0 < len(repository.args.MergeMethods) {
			method = repository.args.MergeMethods[0]
		}
		if !slices.Contains(repository.args.MergeMethods, method) {
			return fakeGitRefuse(http.StatusMethodNotAllowed, "%s merges are not allowed on this repository.", method)
		}
		return nil
	}(); refusal != nil {
		return "", refusal
	}
	if !view.Open {
		return "", fakeGitRefuse(http.StatusMethodNotAllowed, "Pull Request is not mergeable")
	}
	if args.HeadCommit != "" && args.HeadCommit != view.HeadCommit {
		return "", fakeGitRefuse(http.StatusConflict, "Head branch was modified. Review and try the merge again.")
	}
	judged, err := self.mergeable(ctx, repository, view)
	if err != nil {
		return "", self.fail(ctx, err)
	}
	if judged.held != "" && !(judged.passes && admin) {
		return "", fakeGitRefuse(http.StatusMethodNotAllowed, "%s", judged.held)
	}
	base := self.resolve(ctx, repository, "refs/heads/"+view.Base)
	meet, err := self.mergeBase(ctx, repository, base, view.HeadCommit)
	if err != nil {
		return "", self.fail(ctx, err)
	}
	commit, err := self.writeMerge(ctx, repository, principal.login, view, base, method, args, owner)
	if err != nil {
		return "", self.fail(ctx, err)
	}
	if commit == "" {
		return "", fakeGitRefuse(http.StatusMethodNotAllowed, "This branch can't be rebased")
	}
	now := self.now()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		pull.pull.Open, pull.pull.Merged, pull.pull.MergeCommit, pull.pull.MergeMethod = false, true, commit, method
		pull.pull.mergeBase, pull.pull.BaseCommit = meet, base
		pull.pull.MergedBy, pull.pull.ClosedBy = principal.login, principal.login
		pull.pull.MergedAt, pull.pull.ClosedAt, pull.pull.UpdatedAt = now, now, now
	}()
	moves := []*fakeGitRefMove{{ref: "refs/heads/" + view.Base, old: base, new: commit}}
	if deleteBranch {
		moves = append(moves, &fakeGitRefMove{ref: "refs/heads/" + view.Head, old: view.HeadCommit})
	}
	if err := self.moveRefsWithLock(ctx, repository, principal.login, moves); err != nil {
		return "", self.fail(context.WithoutCancel(ctx), err)
	}
	return commit, nil
}

// The commit a merge makes, in objects no ref holds yet; "" where a commit replayed alone conflicts.
func (self *FakeGitHost) writeMerge(ctx context.Context, repository *fakeGitRepository, login string, view *FakeGitPull, base string, method FakeGitMergeMethod, args *FakeGitMergeArgs, owner string) (string, error) {
	now := self.now()
	write := func(env []string, tree string, message string, parents ...string) (string, error) {
		command := []string{"commit-tree", tree}
		for _, parent := range parents {
			command = append(command, "-p", parent)
		}
		out, err := self.gitWithEnv(ctx, repository, env, []byte(message), command...)
		return strings.TrimSpace(string(out)), err
	}
	message := func(title string, body string) string {
		if args.Title != "" {
			title = args.Title
		}
		if args.Message != "" {
			body = args.Message
		}
		if body == "" {
			return title + "\n"
		}
		return title + "\n\n" + body + "\n"
	}
	commits, err := self.commits(ctx, repository, 0, view.HeadCommit, "^"+base)
	if err != nil {
		return "", err
	}
	slices.Reverse(commits)
	if method == FakeGitMergeRebase {
		tip := base
		committer := slices.DeleteFunc(self.committerEnv(login, now), func(line string) bool { return strings.HasPrefix(line, "GIT_AUTHOR_") })
		for _, commit := range commits {
			if 1 < len(commit.Parents) {
				continue
			}
			from := tip
			if 0 < len(commit.Parents) {
				from = commit.Parents[0]
			}
			tree, conflict, err := self.mergeTree(ctx, repository, from, tip, commit.Id)
			if err != nil || conflict {
				return "", err
			}
			env := append(slices.Clone(committer),
				"GIT_AUTHOR_NAME="+commit.AuthorName, "GIT_AUTHOR_EMAIL="+commit.AuthorEmail, fmt.Sprintf("GIT_AUTHOR_DATE=%d +0000", commit.AuthoredAt.Unix()))
			if tip, err = write(env, tree, commit.Message+"\n", tip); err != nil {
				return "", err
			}
		}
		return tip, nil
	}
	tree, conflict, err := self.mergeTree(ctx, repository, "", base, view.HeadCommit)
	if err != nil || conflict {
		return "", err
	}
	if method == FakeGitMergeSquash {
		body := []string{}
		for _, commit := range commits {
			if 1 < len(commits) {
				body = append(body, "* "+commit.Message)
			}
		}
		return write(self.committerEnv(login, now), tree, message(fmt.Sprintf("%s (#%d)", view.Title, view.Number), strings.Join(body, "\n\n")), base)
	}
	return write(self.committerEnv(login, now), tree, message(fmt.Sprintf("Merge pull request #%d from %s/%s", view.Number, owner, view.Head), view.Title), base, view.HeadCommit)
}

// Brings a pull request's branch up to date with its base by a merge commit, as the page's button does.
func (self *FakeGitHost) UpdatePull(ctx context.Context, fullName string, number int, login string) (string, error) {
	repository, pull, err := self.pullOf(fullName, number)
	if err != nil {
		return "", err
	}
	person, err := self.person(login)
	if err != nil {
		return "", err
	}
	commit, refusal := self.updatePull(ctx, repository, person, pull, "")
	if refusal != nil {
		return "", refusal
	}
	return commit, nil
}

func (self *FakeGitHost) updatePull(ctx context.Context, repository *fakeGitRepository, principal *fakeGitPrincipal, pull *fakeGitPull, expected string) (string, *FakeGitRefusal) {
	repository.gitLock.Lock()
	defer repository.gitLock.Unlock()
	view := self.pullView(repository, pull)
	if refusal := func() *FakeGitRefusal {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.permitWithLock(repository, principal, fakeGitNeed{role: FakeGitRoleWrite, permission: "contents:write"})
	}(); refusal != nil {
		return "", refusal
	}
	if !view.Open {
		return "", fakeGitInvalid("PullRequest", "the pull request is closed")
	}
	if expected != "" && expected != view.HeadCommit {
		return "", fakeGitInvalid("PullRequest", "expected head sha didn’t match current head ref.")
	}
	base := self.resolve(ctx, repository, "refs/heads/"+view.Base)
	if current, err := self.reaches(ctx, repository, view.HeadCommit, base); err != nil || current {
		if err != nil {
			return "", self.fail(ctx, err)
		}
		return "", fakeGitInvalid("PullRequest", "There are no new commits on the base branch.")
	}
	tree, conflict, err := self.mergeTree(ctx, repository, "", view.HeadCommit, base)
	if err != nil {
		return "", self.fail(ctx, err)
	}
	if conflict {
		return "", fakeGitInvalid("PullRequest", "merge conflict between base and head")
	}
	out, err := self.gitWithEnv(ctx, repository, self.committerEnv(principal.login, self.now()), []byte(fmt.Sprintf("Merge branch '%s' into %s\n", view.Base, view.Head)),
		"commit-tree", tree, "-p", view.HeadCommit, "-p", base)
	if err != nil {
		return "", self.fail(ctx, err)
	}
	commit := strings.TrimSpace(string(out))
	if err := self.moveRefsWithLock(ctx, repository, principal.login, []*fakeGitRefMove{{ref: "refs/heads/" + view.Head, old: view.HeadCommit, new: commit}}); err != nil {
		return "", self.fail(context.WithoutCancel(ctx), err)
	}
	return commit, nil
}

// Changes one pull request as its caller may: their own, or any where they may write. A change refused leaves nothing.
func (self *FakeGitHost) changePull(repository *fakeGitRepository, principal *fakeGitPrincipal, pull *fakeGitPull, change func(pull *FakeGitPull, now time.Time) *FakeGitRefusal) *FakeGitRefusal {
	now := self.now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	role := FakeGitRoleWrite
	if principal != nil && strings.EqualFold(pull.pull.Author, principal.login) {
		role = FakeGitRoleRead
	}
	if refusal := self.permitWithLock(repository, principal, fakeGitNeed{role: role, permission: "pull_requests:write"}); refusal != nil {
		return refusal
	}
	changed := pull.pull
	if refusal := change(&changed, now); refusal != nil {
		return refusal
	}
	pull.pull = changed
	pull.pull.UpdatedAt = now
	return nil
}

// A person's change at the host's site.
func (self *FakeGitHost) personChangesPull(fullName string, number int, login string, change func(pull *FakeGitPull, now time.Time) *FakeGitRefusal) error {
	repository, pull, err := self.pullOf(fullName, number)
	if err != nil {
		return err
	}
	person, err := self.person(login)
	if err != nil {
		return err
	}
	if refusal := self.changePull(repository, person, pull, change); refusal != nil {
		return refusal
	}
	return nil
}

// Closes a pull request unmerged.
func (self *FakeGitHost) ClosePull(fullName string, number int, login string) error {
	return self.personChangesPull(fullName, number, login, fakeGitClose(login))
}

func fakeGitClose(login string) func(pull *FakeGitPull, now time.Time) *FakeGitRefusal {
	return func(pull *FakeGitPull, now time.Time) *FakeGitRefusal {
		if pull.Open {
			pull.Open, pull.ClosedBy, pull.ClosedAt = false, login, now
		}
		return nil
	}
}

// Opens a closed pull request again, with whatever else the caller changes of it, where its branches still allow one.
func (self *FakeGitHost) reopenPull(ctx context.Context, repository *fakeGitRepository, principal *fakeGitPrincipal, pull *fakeGitPull, change func(pull *FakeGitPull, now time.Time) *FakeGitRefusal) *FakeGitRefusal {
	repository.gitLock.Lock()
	defer repository.gitLock.Unlock()
	ctx = context.WithoutCancel(ctx)
	view := self.pullView(repository, pull)
	head, base := self.resolve(ctx, repository, "refs/heads/"+view.Head), self.resolve(ctx, repository, "refs/heads/"+view.Base)
	followed := false
	if head != "" {
		var err error
		if followed, err = self.reaches(ctx, repository, head, view.HeadCommit); err != nil {
			return self.fail(ctx, err)
		}
	}
	if refusal := self.changePull(repository, principal, pull, func(pull *FakeGitPull, now time.Time) *FakeGitRefusal {
		held := ""
		switch {
		case pull.Merged:
			held = "The pull request was merged."
		case head == "":
			held = fmt.Sprintf("The %s branch has been deleted.", pull.Head)
		case base == "":
			held = fmt.Sprintf("The %s branch has been deleted.", pull.Base)
		case !followed:
			held = fmt.Sprintf("The %s branch was force-pushed or recreated.", pull.Head)
		case slices.ContainsFunc(repository.pulls, func(other *fakeGitPull) bool {
			return other.pull.Open && other.pull.Head == pull.Head && other.pull.Base == pull.Base
		}):
			held = fmt.Sprintf("There is already an open pull request from %s to %s.", pull.Head, pull.Base)
		}
		if held != "" {
			return fakeGitInvalid("PullRequest", "state cannot be changed. %s", held)
		}
		pull.Open, pull.ClosedBy, pull.ClosedAt = true, "", time.Time{}
		pull.HeadCommit, pull.BaseCommit = head, base
		return change(pull, now)
	}); refusal != nil {
		return refusal
	}
	view = self.pullView(repository, pull)
	if _, err := self.git(ctx, repository, nil, "update-ref", fmt.Sprintf("refs/pull/%d/head", view.Number), head); err != nil {
		return self.fail(ctx, err)
	}
	if err := self.startPullCi(ctx, repository, view, "reopened"); err != nil {
		return self.fail(ctx, err)
	}
	return nil
}

// Marks a draft ready for review, or a ready one a draft again.
func (self *FakeGitHost) SetPullDraft(fullName string, number int, login string, draft bool) error {
	return self.personChangesPull(fullName, number, login, func(pull *FakeGitPull, now time.Time) *FakeGitRefusal {
		pull.Draft = draft
		return nil
	})
}

// Asks people for their review.
func (self *FakeGitHost) RequestReview(fullName string, number int, login string, reviewers ...string) error {
	return self.personChangesPull(fullName, number, login, func(pull *FakeGitPull, now time.Time) *FakeGitRefusal {
		return self.requestReviewWithLock(pull, reviewers)
	})
}

func (self *FakeGitHost) requestReviewWithLock(pull *FakeGitPull, reviewers []string) *FakeGitRefusal {
	for _, reviewer := range reviewers {
		if self.accountWithLock(reviewer) == nil || strings.EqualFold(reviewer, pull.Author) {
			return fakeGitInvalid("PullRequest", "Reviews may only be requested from collaborators.")
		}
	}
	for _, reviewer := range reviewers {
		if !slices.Contains(pull.RequestedReviewers, reviewer) {
			pull.RequestedReviewers = append(pull.RequestedReviewers, reviewer)
		}
	}
	return nil
}

// Reviews a pull request.
func (self *FakeGitHost) ReviewPull(fullName string, number int, login string, state FakeGitReviewState, body string) error {
	repository, pull, err := self.pullOf(fullName, number)
	if err != nil {
		return err
	}
	person, err := self.person(login)
	if err != nil {
		return err
	}
	if _, refusal := self.reviewPull(repository, person, pull, state, body); refusal != nil {
		return refusal
	}
	return nil
}

func (self *FakeGitHost) reviewPull(repository *fakeGitRepository, principal *fakeGitPrincipal, pull *fakeGitPull, state FakeGitReviewState, body string) (*FakeGitReview, *FakeGitRefusal) {
	now := self.now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if refusal := self.permitWithLock(repository, principal, fakeGitNeed{role: FakeGitRoleRead, permission: "pull_requests:write"}); refusal != nil {
		return nil, refusal
	}
	switch state {
	case FakeGitReviewApproved, FakeGitReviewChangesRequested:
		if strings.EqualFold(pull.pull.Author, principal.login) {
			return nil, fakeGitInvalid("PullRequestReview", "Can not approve or request changes on your own pull request")
		}
	case FakeGitReviewCommented:
	default:
		return nil, fakeGitInvalid("PullRequestReview", "an event of %q", state)
	}
	review := &FakeGitReview{Id: self.nextIdWithLock(), Login: principal.login, State: state, Body: body, Commit: pull.pull.HeadCommit, At: now}
	pull.pull.Reviews = append(pull.pull.Reviews, review)
	pull.pull.RequestedReviewers = slices.DeleteFunc(pull.pull.RequestedReviewers, func(login string) bool { return strings.EqualFold(login, principal.login) })
	pull.pull.UpdatedAt = now
	return review, nil
}

// Comments on a pull request's conversation.
func (self *FakeGitHost) CommentPull(fullName string, number int, login string, body string) error {
	repository, pull, err := self.pullOf(fullName, number)
	if err != nil {
		return err
	}
	person, err := self.person(login)
	if err != nil {
		return err
	}
	if _, refusal := self.commentPull(repository, person, pull, &FakeGitComment{Body: body}); refusal != nil {
		return refusal
	}
	return nil
}

func (self *FakeGitHost) commentPull(repository *fakeGitRepository, principal *fakeGitPrincipal, pull *fakeGitPull, comment *FakeGitComment) (*FakeGitComment, *FakeGitRefusal) {
	now := self.now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if refusal := self.permitWithLock(repository, principal, fakeGitNeed{role: FakeGitRoleRead, permission: "pull_requests:write"}); refusal != nil {
		return nil, refusal
	}
	if comment.Body == "" {
		return nil, fakeGitInvalid("IssueComment", "body is missing")
	}
	comment.Id, comment.Login, comment.At = self.nextIdWithLock(), principal.login, now
	pull.pull.Comments = append(pull.pull.Comments, comment)
	pull.pull.UpdatedAt = now
	return comment, nil
}

// A merged pull request of a repository's history (AddMergedPull).
type FakeGitMergedPullArgs struct {
	Repository string
	Author     string
	// Empty takes the author.
	MergedBy string
	Title    string
	Body     string
	// Its branch, and its commit's files, modes and removals.
	Branch  string
	Files   map[string]string
	Modes   map[string]string
	Removes []string
	// Empty takes the repository's first.
	Method FakeGitMergeMethod
}

// Commits, opens and merges a pull request in one step, starting no CI: a history a test mines.
func (self *FakeGitHost) AddMergedPull(ctx context.Context, args *FakeGitMergedPullArgs) (*FakeGitPull, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: a merged pull request", ErrFakeGitArgs)
	}
	ctx = fakeGitHistory(ctx)
	if _, err := self.Commit(ctx, &FakeGitCommitArgs{
		Repository: args.Repository, Branch: args.Branch, Author: args.Author, Message: args.Title,
		Files: args.Files, Modes: args.Modes, Removes: args.Removes,
	}); err != nil {
		return nil, err
	}
	pull, err := self.OpenPull(ctx, &FakeGitPullArgs{Repository: args.Repository, Author: args.Author, Title: args.Title, Body: args.Body, Head: args.Branch})
	if err != nil {
		return nil, err
	}
	mergedBy := args.MergedBy
	if mergedBy == "" {
		mergedBy = args.Author
	}
	if _, err := self.MergePull(ctx, &FakeGitMergeArgs{Repository: args.Repository, Number: pull.Number, Login: mergedBy, Method: args.Method}); err != nil {
		return nil, err
	}
	return self.Pull(args.Repository, pull.Number)
}
