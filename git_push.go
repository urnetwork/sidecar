//go:build !ios_extension && !sidecar_http

// Pushing to EVS (DESIGN-COMPUTE §13.4's commit and push rows, R-GIT-2, D-EVS-22; owner decisions 81, 141, 249;
// GIT-M13-03): the bundled git publishes one branch update as one evs push through the publish's core
// (EvsGitPublish, evs_git_publish.go), the path the local tier's publish feeds, never a git process and never a
// network remote:
//
//	source   the worktree's object store, its history walked in this process against the refs its fetches replayed
//	         (.git/ur/refs): the carried set (C, S and B), the descent check and a new branch's base search, each as
//	         the local tier's rev-list answers them (gitPushSource); replay's state is the kept replay states
//	         (gitReplaySourceState)
//	base     the push is built on the version the worktree's last fetch passed, its old tip that version's tip: the
//	         tip CAS (owner decision 141). A local branch that does not descend from that tip is refused as stock git
//	         refuses a non-fast-forward, before anything is read from evs; evs's tip moved past the base by a version
//	         that moved the tip (ErrEvsGitTipMoved) is `rejected (fetch first)`, so the agent fetches and merges, as
//	         with any remote. A push never merges, rebases or forces by itself
//	commits  every new commit, one no ref the worktree fetched reaches, is held by the core to the committer rule
//	         (owner decision 81): its committer <client_id>@ur.invalid of this sidecar's client, else refused before
//	         any evs write; the oids are SHA-1, which the repository's format holds to (owner decision 249)
//	run      the push's sealed provenance carries the writing run's tainted bit and agent id (GitPushArgs)
//	journal  each attempt is recorded in .git/ur/journal before its first POST; an answer resolves it, else the next
//	         fetch or push does. A committed one leaves it once the worktree's replay state is past it (git_journal.go)
//	inbox    a net change under inbox/ in an agents' repo meets AgentsInboxGuard in the write planner, refused before
//	         any evs write (§20.4)
//	after    a committed push moves refs/remotes/origin/<branch>, and the branch is fetched again so the worktree's
//	         replay state passes its own version; a fetch that fails there leaves the push committed, said in the
//	         result, and the next fetch catches up
//
// Each walk stops near the first commits both its sides reach (git_history_walk.go), and what a push's walks read is
// kept in memory for the push. A tag's push (GIT-M14-01) and a deletion are not built here: Push takes a branch.
//
// A GitRepository is one command's: not safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// A push of a branch that has no upstream, with no remote branch named and no -u.
	ErrGitPushNoUpstream = errors.New("git: the current branch has no upstream branch; push with -u to name one")
	// A push of a branch this worktree does not hold.
	ErrGitPushNoBranch = errors.New("git: src refspec does not match any")
	// A push from a detached HEAD, which names no branch.
	ErrGitPushDetached = errors.New("git: you are not currently on a branch")
	// A push to a ref a refused version stopped, which takes only its deletion (DESIGN-DETAILS 8.5).
	ErrGitPushRefStopped = errors.New("git: the remote ref is stopped at a refused version and takes only its deletion")
	// A push stock git would answer `! [rejected]`: see GitPushRejectedError.
	ErrGitPushRejected = errors.New("git: the push was rejected")
)

// The reasons a rejection names, as stock git's `! [rejected]` line does.
const (
	// evs's tip moved past what the worktree fetched: the remote holds work this worktree does not.
	GitPushFetchFirst = "fetch first"
	// The local branch does not descend from the remote's tip as the worktree fetched it.
	GitPushNonFastForward = "non-fast-forward"
)

// A rejected push: nothing of it committed, and the journal holds nothing of it.
type GitPushRejectedError struct {
	Branch       string
	RemoteBranch string
	// GitPushFetchFirst or GitPushNonFastForward.
	Reason string
	cause  error
}

// The rejection's one line, as git's.
func (self *GitPushRejectedError) Error() string {
	return fmt.Sprintf("! [rejected] %s -> %s (%s)", self.Branch, self.RemoteBranch, self.Reason)
}

// ErrGitPushRejected, and what evs answered where it answered.
func (self *GitPushRejectedError) Unwrap() []error {
	if self.cause == nil {
		return []error{ErrGitPushRejected}
	}
	return []error{ErrGitPushRejected, self.cause}
}

// What a push is asked to do.
type GitPushArgs struct {
	// The local branch, refs/heads/<Branch>; "" for the branch HEAD names.
	Branch string
	// The evs ref it updates, a branch's short name: "" for the branch's upstream on origin, else, with
	// SetUpstream, Branch's own name.
	RemoteBranch string
	// Sets the branch's upstream to the remote branch once the push commits (`push -u`).
	SetUpstream bool
	// The writing run's tainted bit and the agent the push is made for, which the push's sealed provenance carries:
	// false and nil for a person's own push, which no run binds.
	RunTainted bool
	AgentId    *Id
	// The branch's own work put in its place, a push evs keeps as a FORCE: its caller has proved whose the branch is
	// and read the tip it replaces.
	rewrites bool
}

// What a push did.
type GitPushResult struct {
	Branch       string
	RemoteBranch string
	// The remote branch's tip as the worktree fetched it, nil for none, and after the push.
	OldTip *EvsGitOid
	NewTip *EvsGitOid
	// Nothing was pushed: the remote branch's tip is the branch's already.
	UpToDate bool
	// The push created the remote branch.
	Created bool
	// The push and the version it committed at; zero when nothing was pushed.
	PushId  Id
	Version uint64
	// The commits it carried, parents first.
	Commits []EvsGitOid
	// What the journal's resolution found before the push, nil for nothing.
	Resolved []*GitJournalResolution
	// The fetch after the push that brings the worktree's replay state past its own version, where it failed: the
	// push committed, and the next fetch catches up.
	RefetchErr error
}

// Publishes one branch to evs: see the file header.
func (self *GitRepository) Push(ctx context.Context, args *GitPushArgs) (*GitPushResult, error) {
	return self.push(ctx, args, true)
}

// Push, the branch fetched again after a committed push where refetch is set.
func (self *GitRepository) push(ctx context.Context, args *GitPushArgs, refetch bool) (*GitPushResult, error) {
	_, repo, err := self.connected()
	if err != nil {
		return nil, err
	}
	if args == nil {
		args = &GitPushArgs{}
	}
	branch := args.Branch
	if branch == "" {
		head, err := self.refs.Head()
		if err != nil {
			return nil, err
		}
		name, found := strings.CutPrefix(head.Symbolic, GitBranchPrefix)
		if !found {
			return nil, ErrGitPushDetached
		}
		branch = name
	}
	if err := GitCheckRefName(GitBranchPrefix + branch); err != nil {
		return nil, err
	}
	tip, err := self.refs.Read(GitBranchPrefix + branch)
	if err != nil {
		return nil, err
	}
	if tip == nil {
		return nil, fmt.Errorf("%w: %s", ErrGitPushNoBranch, branch)
	}
	remoteBranch := args.RemoteBranch
	if remoteBranch == "" {
		for _, upstream := range self.state.Branches {
			if upstream.Name == branch {
				remoteBranch, _ = strings.CutPrefix(upstream.Merge, GitBranchPrefix)
			}
		}
	}
	if remoteBranch == "" {
		if !args.SetUpstream {
			return nil, fmt.Errorf("%w: %s", ErrGitPushNoUpstream, branch)
		}
		remoteBranch = branch
	}
	if err := GitCheckRefName(GitBranchPrefix + remoteBranch); err != nil {
		return nil, err
	}
	refName := []byte(remoteBranch)
	refId, err := repo.RefIdOf(ctx, refName)
	if err != nil {
		return nil, err
	}
	result := &GitPushResult{Branch: branch, RemoteBranch: remoteBranch, NewTip: tip}

	// what an earlier attempt left is resolved first; one of this ref's that committed is fetched, so the push is
	// built on it rather than refused as a moved tip
	if result.Resolved, err = self.judgeJournal(ctx); err != nil {
		return nil, err
	}
	if slices.ContainsFunc(result.Resolved, func(resolution *GitJournalResolution) bool {
		return resolution.Attempt.RefId == refId && resolution.Outcome == GitJournalCommitted
	}) {
		if _, err := self.fetch(ctx, []string{remoteBranch}, result.Resolved); err != nil {
			return nil, err
		}
	} else if err := self.journal().settle(result.Resolved); err != nil {
		return nil, err
	}

	states, err := self.readReplayStates()
	if err != nil {
		return nil, err
	}
	if err := self.evs.container.checkPush(ctx, refId, states); err != nil {
		return nil, err
	}
	coreArgs := &EvsGitPublishArgs{Repo: repo, RefName: refName, New: tip, RunTainted: args.RunTainted, AgentId: args.AgentId}
	if kept := states[refId]; kept != nil {
		if kept.StoppedAt != 0 {
			return nil, ErrGitPushRefStopped
		}
		coreArgs.BaseVersion, coreArgs.BaseChain, coreArgs.Old = kept.Passed, kept.Chain, kept.Tip
		coreArgs.Deleted = !kept.Exists && kept.Passed != 0
		// a branch that is made again after a stop writes what the refused versions changed (evs_git_reset.go)
		coreArgs.LastTip, coreArgs.Tainted = kept.LastTip, kept.Tainted
	}
	result.OldTip = coreArgs.Old
	result.Created = coreArgs.Old == nil
	source := newGitPushSource(self.objects)
	if coreArgs.Old != nil {
		if *coreArgs.Old == *tip {
			result.UpToDate = true
			return result, nil
		}
		descends, err := source.reachedBy(ctx, *coreArgs.Old, []EvsGitOid{*tip})
		if err != nil {
			return nil, err
		}
		if !descends && !args.rewrites {
			return nil, &GitPushRejectedError{Branch: branch, RemoteBranch: remoteBranch, Reason: GitPushNonFastForward}
		}
	}
	if coreArgs.Old != nil || coreArgs.Deleted {
		// an overlay's base as the head holds it, which a push that does not create its ref names as the head does
		head, err := repo.readHeadAlone(ctx, refId, true)
		if err != nil {
			return nil, err
		}
		if head.Head != nil {
			coreArgs.Base = head.Head.GetBase()
		}
	}
	state := newGitReplaySourceState(source, states)
	coreArgs.Source, coreArgs.State = source, state
	journal := self.journal()
	publishCtx, err := self.evs.container.publication(ctx, refId, states, coreArgs, journal)
	if err != nil {
		return nil, err
	}
	published, err := EvsGitPublish(publishCtx, coreArgs)
	if err != nil {
		attempted, journalErr := journal.holds(refId)
		if journalErr != nil {
			return nil, errors.Join(err, journalErr)
		}
		_, refused := EvsErrorOf(err)
		switch {
		case errors.Is(err, ErrEvsGitTipMoved):
			// the history holds no attempt of the update and the tip moved: none of them commits, ever
			if err := journal.drop(refId); err != nil {
				return nil, err
			}
			return nil, &GitPushRejectedError{Branch: branch, RemoteBranch: remoteBranch, Reason: GitPushFetchFirst, cause: err}
		case refused || !attempted:
			// evs refused the last attempt, and every earlier one it refused too; or nothing was sent
			if dropErr := journal.drop(refId); dropErr != nil {
				return nil, errors.Join(err, dropErr)
			}
		}
		// any other failure leaves the attempts journaled: their outcome is the next fetch's or push's to resolve
		return nil, err
	}
	// the journal keeps the attempt until the worktree holds what it committed (git_journal.go's answer row)
	result.PushId, result.Version, result.Commits = published.PushId, published.Version, published.Commits
	tracked, err := self.refs.Read(GitRemotePrefix + remoteBranch)
	if err != nil {
		return nil, err
	}
	if !gitOidEqual(tracked, tip) {
		if err := self.refs.Update(GitRemotePrefix+remoteBranch, *tip, tracked); err != nil {
			return nil, err
		}
	}
	if args.SetUpstream {
		if err := self.SetUpstream(branch, GitBranchPrefix+remoteBranch); err != nil {
			return nil, err
		}
	}
	if !refetch {
		return result, journal.drop(refId)
	}
	committed := &GitJournalResolution{
		Attempt: &GitJournalAttempt{RefId: refId, PushId: published.PushId}, Outcome: GitJournalCommitted, Version: published.Version,
	}
	if _, err := self.fetch(ctx, []string{remoteBranch}, []*GitJournalResolution{committed}); err != nil {
		result.RefetchErr = err
	}
	return result, nil
}

// The lines stock git prints for a push to url: `To <url>` and the ref's line, or what a rejection prints with its
// hints, or `Everything up-to-date`.
func GitPushLines(url string, result *GitPushResult, err error) []string {
	rejected := (*GitPushRejectedError)(nil)
	switch {
	case errors.As(err, &rejected):
		lines := []string{
			"To " + url,
			fmt.Sprintf(" ! [rejected]        %s -> %s (%s)", rejected.Branch, rejected.RemoteBranch, rejected.Reason),
			"error: failed to push some refs to '" + url + "'",
		}
		if rejected.Reason == GitPushFetchFirst {
			return append(lines,
				"hint: Updates were rejected because the remote contains work that you do not",
				"hint: have locally. This is usually caused by another repository pushing to",
				"hint: the same ref. If you want to integrate the remote changes, use",
				"hint: 'git pull' before pushing again.",
				"hint: See the 'Note about fast-forwards' in 'git push --help' for details.")
		}
		return append(lines,
			"hint: Updates were rejected because the tip of your current branch is behind",
			"hint: its remote counterpart. If you want to integrate the remote changes,",
			"hint: use 'git pull' before pushing again.",
			"hint: See the 'Note about fast-forwards' in 'git push --help' for details.")
	case err != nil:
		return []string{"error: failed to push some refs to '" + url + "': " + err.Error()}
	case result.UpToDate:
		return []string{"Everything up-to-date"}
	case result.Created:
		return []string{"To " + url, fmt.Sprintf(" * [new branch]      %s -> %s", result.Branch, result.RemoteBranch)}
	}
	return []string{"To " + url, fmt.Sprintf("   %s..%s  %s -> %s", gitShortHex(*result.OldTip), gitShortHex(*result.NewTip), result.Branch, result.RemoteBranch)}
}

// An oid's seven-digit short form, as git abbreviates one by default.
func gitShortHex(oid EvsGitOid) string {
	return oid.String()[:7]
}

// The bundled git's gitPublishSource: the store's objects, and its history walked here against the refs the worktree's
// fetches replayed, each commit read once a push.
type gitPushSource struct {
	store   *GitObjectStore
	commits map[EvsGitOid]gitPushCommit
	// each tip peeled to its commit
	peeled map[EvsGitOid]EvsGitOid
}

// What a push's walks keep of a commit.
type gitPushCommit struct {
	parents []EvsGitOid
	time    int64
}

// A source over the store.
func newGitPushSource(store *GitObjectStore) *gitPushSource {
	return &gitPushSource{store: store, commits: map[EvsGitOid]gitPushCommit{}, peeled: map[EvsGitOid]EvsGitOid{}}
}

// See EvsGitObjectSource.
func (self *gitPushSource) ReadGitObject(ctx context.Context, oid EvsGitOid) (string, []byte, error) {
	return self.store.ReadGitObject(ctx, oid)
}

// Streams a blob to out, its oid checked as it ends, answering its size (EvsGitBlobSource); a promised blob is fetched
// first, as any read of one is (GitObjectStore.CopyBlob).
func (self *gitPushSource) CopyBlob(ctx context.Context, oid EvsGitOid, out io.Writer) (int64, error) {
	return self.store.CopyBlob(ctx, oid, out)
}

// See gitHistorySource.
func (self *gitPushSource) historyCommit(ctx context.Context, oid EvsGitOid) ([]EvsGitOid, int64, error) {
	commit, ok := self.commits[oid]
	if !ok {
		parents, seconds, held, err := self.store.graphHistory(oid)
		if err != nil {
			return nil, 0, err
		}
		commit = gitPushCommit{parents: parents, time: seconds}
		if !held {
			view, err := self.store.ReadCommit(ctx, oid)
			if err != nil {
				return nil, 0, err
			}
			commit = gitPushCommit{parents: view.ParentOids, time: gitHistoryTime(view)}
		}
		self.commits[oid] = commit
	}
	return commit.parents, commit.time, nil
}

// A commit's parents, read once.
func (self *gitPushSource) parentsOf(ctx context.Context, oid EvsGitOid) ([]EvsGitOid, error) {
	parents, _, err := self.historyCommit(ctx, oid)
	return parents, err
}

// The commit a tip names, an annotated tag peeled.
func (self *gitPushSource) peel(ctx context.Context, oid EvsGitOid) (EvsGitOid, error) {
	if peeled, ok := self.peeled[oid]; ok {
		return peeled, nil
	}
	peeled, _, err := evsGitPeel(ctx, self.store, oid)
	if err != nil {
		return EvsGitOid{}, err
	}
	self.peeled[oid] = peeled
	return peeled, nil
}

// The commits tips name, each peeled.
func (self *gitPushSource) peelAll(ctx context.Context, tips []EvsGitOid) ([]EvsGitOid, error) {
	commits := make([]EvsGitOid, len(tips))
	for i, tip := range tips {
		peeled, err := self.peel(ctx, tip)
		if err != nil {
			return nil, err
		}
		commits[i] = peeled
	}
	return commits, nil
}

// Whether commit is one of excl or an ancestor of one (gitPublishSource).
func (self *gitPushSource) reachedBy(ctx context.Context, commit EvsGitOid, excl []EvsGitOid) (bool, error) {
	tips, err := self.peelAll(ctx, excl)
	if err != nil {
		return false, err
	}
	return gitHistoryReached(ctx, self, commit, tips)
}

// The commits commit reaches, it included, that no wall does (rev-list commit --not walls).
func (self *gitPushSource) past(ctx context.Context, commit EvsGitOid, walls []EvsGitOid) (map[EvsGitOid]bool, error) {
	held, err := self.peelAll(ctx, walls)
	if err != nil {
		return nil, err
	}
	past, _, err := gitHistoryApart(ctx, self, []EvsGitOid{commit}, held, false, self.store.settings.HistorySlopCount)
	return past, err
}

// The commits past holds, what peeled reaches past some walls, parents first: a depth-first walk, each commit after
// its parents in their order, so the order is fixed by the graph alone. And the boundary: each parent of one of them
// a wall reaches, in the order the walk meets it.
func (self *gitPushSource) carriedOrder(ctx context.Context, peeled EvsGitOid, past map[EvsGitOid]bool) ([]EvsGitOid, []EvsGitOid, error) {
	if !past[peeled] {
		return []EvsGitOid{}, []EvsGitOid{}, nil
	}
	type frame struct {
		oid  EvsGitOid
		next int
	}
	commits, boundaries := []EvsGitOid{}, []EvsGitOid{}
	visited := map[EvsGitOid]bool{peeled: true}
	bounded := map[EvsGitOid]bool{}
	stack := []frame{{oid: peeled}}
	for 0 < len(stack) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		at := len(stack) - 1
		parents, err := self.parentsOf(ctx, stack[at].oid)
		if err != nil {
			return nil, nil, err
		}
		descended := false
		for stack[at].next < len(parents) {
			parent := parents[stack[at].next]
			stack[at].next += 1
			if !past[parent] {
				if !bounded[parent] {
					bounded[parent] = true
					boundaries = append(boundaries, parent)
				}
				continue
			}
			if !visited[parent] {
				visited[parent] = true
				stack = append(stack, frame{oid: parent})
				descended = true
				break
			}
		}
		if !descended {
			commits = append(commits, stack[at].oid)
			stack = stack[:at]
		}
	}
	return commits, boundaries, nil
}

// What the update of refId to peeled carries over excl (8.2.3: C, S and B), as the local tier's rev-list answers it
// (evs_local_commits.go), first, a tag's proof, named first among its sources where it is not nil.
func (self *gitPushSource) carried(ctx context.Context, refId Id, peeled EvsGitOid, excl []EvsGitOid, state EvsGitSourceState, first *EvsGitSourceRef) (*evsGitCarried, error) {
	refs, err := state.Refs(ctx)
	if err != nil {
		return nil, err
	}
	// what excl and every ref's tip hold: rev-list's --not excl --glob=refs/ur/evs/*
	walls := slices.Clone(excl)
	for _, ref := range refs {
		walls = append(walls, ref.Tip)
	}
	past, err := self.past(ctx, peeled, walls)
	if err != nil {
		return nil, err
	}
	commits, boundaries, err := self.carriedOrder(ctx, peeled, past)
	if err != nil {
		return nil, err
	}
	candidates := boundaries
	if len(commits) == 0 {
		candidates = []EvsGitOid{peeled}
	}
	carried := &evsGitCarried{commits: commits}
	// one source a (ref, version): a proof at a past version and the same ref at its tip are two
	type refVersion struct {
		refId   Id
		version uint64
	}
	named := map[refVersion]bool{}
	if first != nil {
		named[refVersion{refId: first.RefId, version: first.Version}] = true
		carried.sources = append(carried.sources, first)
	}
	for _, candidate := range candidates {
		reached, err := self.reachedBy(ctx, candidate, excl)
		if err != nil {
			return nil, err
		}
		if reached {
			continue
		}
		source, err := self.sourceOf(ctx, refId, candidate, refs)
		if err != nil {
			return nil, err
		}
		if source == nil {
			return nil, fmt.Errorf("%w: commit %x is held by no ref replay holds", ErrEvsGitUpdateInvalid, candidate[:])
		}
		if key := (refVersion{refId: source.RefId, version: source.Version}); !named[key] {
			named[key] = true
			carried.sources = append(carried.sources, source)
		}
	}
	tips := []EvsGitOid{}
	if EvsGitMaxSourceCount < len(carried.sources) {
		carried.sources = carried.sources[:EvsGitMaxSourceCount]
	}
	for _, source := range carried.sources {
		tips = append(tips, source.Tip)
	}
	// C taken again against excl and the sources' tips alone, rev-list's walk for B: past sixteen sources what it
	// gains is carried, and within them it is C
	walls = append(slices.Clone(excl), tips...)
	if past, err = self.past(ctx, peeled, walls); err != nil {
		return nil, err
	}
	if carried.commits, boundaries, err = self.carriedOrder(ctx, peeled, past); err != nil {
		return nil, err
	}
	if carried.blobs, err = self.carriedBlobs(ctx, carried.commits, boundaries); err != nil {
		return nil, err
	}
	return carried, nil
}

// The source a commit is held through: of the refs whose tip reaches it, other than refId, a shared ref before an
// owned one, then the most recently applied, then the lower ref id; nil when none does.
func (self *gitPushSource) sourceOf(ctx context.Context, refId Id, commit EvsGitOid, refs []*EvsGitSourceRef) (*EvsGitSourceRef, error) {
	shared := func(source *EvsGitSourceRef) bool { return source.Kind == protocol.EvsRefKind_EVS_REF_SHARED }
	// the ones to choose first come first, so the walk of the first that reaches it is the last
	ranked := slices.Clone(refs)
	slices.SortStableFunc(ranked, func(a *EvsGitSourceRef, b *EvsGitSourceRef) int {
		switch {
		case shared(a) && !shared(b):
			return -1
		case shared(b) && !shared(a):
			return 1
		}
		return cmp.Compare(b.AppliedOrder, a.AppliedOrder)
	})
	for _, source := range ranked {
		if source.RefId == refId || source.Version == 0 {
			continue
		}
		reached, err := self.reachedBy(ctx, commit, []EvsGitOid{source.Tip})
		if err != nil {
			return nil, err
		}
		if reached {
			return source, nil
		}
	}
	return nil, nil
}

// B (8.2.3): the blobs the trees of commits hold that the trees of the boundary do not, rev-list --objects' answer
// with the boundary's trees marked uninteresting, so a blob the readers hold through a boundary commit is not carried.
func (self *gitPushSource) carriedBlobs(ctx context.Context, commits []EvsGitOid, boundaries []EvsGitOid) (map[EvsGitOid]bool, error) {
	treesOf := func(oids []EvsGitOid) ([]EvsGitOid, error) {
		trees := make([]EvsGitOid, 0, len(oids))
		for _, oid := range oids {
			view, err := self.store.ReadCommit(ctx, oid)
			if err != nil {
				return nil, err
			}
			trees = append(trees, view.TreeOid)
		}
		return trees, nil
	}
	walk := func(roots []EvsGitOid, skip map[EvsGitOid]bool, seen map[EvsGitOid]bool, blobs map[EvsGitOid]bool) error {
		queue := newEvsGitObjectQueue(func(tree EvsGitOid) bool { return seen[tree] || skip[tree] }, roots...)
		for 0 < queue.count() {
			if err := ctx.Err(); err != nil {
				return err
			}
			tree := queue.takeLast()
			seen[tree] = true
			entries, err := self.store.ReadTree(ctx, tree)
			if err != nil {
				return err
			}
			for _, entry := range entries {
				switch entry.CanonMode {
				case EvsGitModeDirectory:
					queue.push(entry.Oid)
				case EvsGitModeGitlink:
				default:
					blobs[entry.Oid] = true
				}
			}
		}
		return nil
	}
	boundaryTrees, err := treesOf(boundaries)
	if err != nil {
		return nil, err
	}
	uninterestingTrees, uninterestingBlobs := map[EvsGitOid]bool{}, map[EvsGitOid]bool{}
	if err := walk(boundaryTrees, nil, uninterestingTrees, uninterestingBlobs); err != nil {
		return nil, err
	}
	commitTrees, err := treesOf(commits)
	if err != nil {
		return nil, err
	}
	blobs := map[EvsGitOid]bool{}
	if err := walk(commitTrees, uninterestingTrees, map[EvsGitOid]bool{}, blobs); err != nil {
		return nil, err
	}
	for oid := range uninterestingBlobs {
		delete(blobs, oid)
	}
	return blobs, nil
}

// The base a new branch whose tip is tip is created over (gitPublishSource; DESIGN-DETAILS 8.2.4), as the local
// tier's base search finds it (evs_local_overlay.go): candidates on the tip's first-parent line within searchCount,
// or for a held device (shared) on every parent line, a line ending at a shared branch's tip, and every branch whose
// tip is the tip or an ancestor of it; the one leaving the fewest commits, ties by evsOverlayBaseBefore.
func (self *gitPushSource) overlayBase(ctx context.Context, refId Id, tip EvsGitOid, state EvsGitSourceState, searchCount int, shared bool) (*EvsGitSourceRef, error) {
	type refVersion struct {
		refId   Id
		version uint64
	}
	takes := func(candidate *EvsGitSourceRef) bool {
		if shared {
			return evsGitSourceSharedBranch(candidate) && candidate.RefId != refId && candidate.Version != 0
		}
		return !candidate.Tag && candidate.RefId != refId && candidate.Version != 0
	}
	candidates := []*EvsGitSourceRef{}
	seen := map[refVersion]bool{}
	add := func(candidate *EvsGitSourceRef) {
		key := refVersion{refId: candidate.RefId, version: candidate.Version}
		if !takes(candidate) || seen[key] {
			return
		}
		seen[key] = true
		candidates = append(candidates, candidate)
	}
	if 0 < searchCount {
		if shared {
			walk := newGitHistoryWalk(self, func(marks gitHistoryMarks) bool { return true })
			if err := walk.mark(ctx, tip, gitHistoryFirst); err != nil {
				return nil, err
			}
			for walked := 0; walked < searchCount && 0 < walk.queue.Len(); walked += 1 {
				node, err := walk.next(ctx)
				if err != nil {
					return nil, err
				}
				found, err := state.TipsOf(ctx, node.oid)
				if err != nil {
					return nil, err
				}
				ended := false
				for _, candidate := range found {
					if takes(candidate) {
						add(candidate)
						ended = true
					}
				}
				if ended {
					continue
				}
				if err := walk.markAll(ctx, node.parents, gitHistoryFirst); err != nil {
					return nil, err
				}
			}
		} else {
			at := tip
			for walked := 0; walked < searchCount; walked += 1 {
				found, err := state.TipsOf(ctx, at)
				if err != nil {
					return nil, err
				}
				branches := 0
				for _, candidate := range found {
					if takes(candidate) {
						add(candidate)
						branches += 1
					}
				}
				if 0 < branches {
					break
				}
				parents, err := self.parentsOf(ctx, at)
				if err != nil {
					return nil, err
				}
				if len(parents) == 0 {
					break
				}
				at = parents[0]
			}
		}
	}
	refs, err := state.Refs(ctx)
	if err != nil {
		return nil, err
	}
	for _, candidate := range refs {
		if !takes(candidate) {
			continue
		}
		peeled, err := self.peel(ctx, candidate.Tip)
		if err != nil {
			return nil, err
		}
		reached, err := self.reachedBy(ctx, peeled, []EvsGitOid{tip})
		if err != nil {
			return nil, err
		}
		if reached {
			add(candidate)
		}
	}
	// the candidate whose tip leaves the fewest commits of tip (rev-list --count tip --not candidate)
	var chosen *EvsGitSourceRef
	chosenCount := 0
	for _, candidate := range candidates {
		past, err := self.past(ctx, tip, []EvsGitOid{candidate.Tip})
		if err != nil {
			return nil, err
		}
		if chosen == nil || len(past) < chosenCount || (len(past) == chosenCount && evsOverlayBaseBefore(candidate, chosen)) {
			chosen, chosenCount = candidate, len(past)
		}
	}
	return chosen, nil
}

// Replay's state as a push reads it (EvsGitSourceState), over the replay states the worktree's fetches kept
// (.git/ur/refs): each ref's tip at the version its tips log gives, every applied version's tip by the commit it peels
// to, and each ref's tip at a version. The bundled git keeps no order of application across refs, so a source's
// AppliedOrder is the version that set its tip, an order within the ref that breaks ties alike on every run; any
// source that holds the commit at the version it names is one every reader takes.
type gitReplaySourceState struct {
	source *gitPushSource
	states map[Id]*EvsGitReplayState
	// each ref with a tip, by ref id
	refs []*EvsGitSourceRef
	// every applied version's tip, by ref id and then version
	moved []*EvsGitSourceRef
	// moved by the commit each peels to, nil until a new branch's base or a tag's proof asks for one
	tips map[EvsGitOid][]*EvsGitSourceRef
}

// The state of the kept replay states, a tag's tips peeled through source when they are asked for.
func newGitReplaySourceState(source *gitPushSource, states map[Id]*EvsGitReplayState) *gitReplaySourceState {
	self := &gitReplaySourceState{source: source, states: states}
	refIds := make([]Id, 0, len(states))
	for refId := range states {
		refIds = append(refIds, refId)
	}
	slices.SortFunc(refIds, Id.Cmp)
	for _, refId := range refIds {
		state := states[refId]
		tag := bytes.HasPrefix(state.Name, []byte(evsGitTagRefPrefix))
		tipVersion := uint64(0)
		for _, moved := range state.Tips {
			if moved.Tip == nil || self.stopped(state, moved.Version) {
				continue
			}
			self.moved = append(self.moved, &EvsGitSourceRef{
				RefId: refId, Kind: state.Kind, Version: moved.Version, Tip: *moved.Tip, AppliedOrder: moved.Version, Tag: tag,
			})
			if state.Tip != nil && *moved.Tip == *state.Tip {
				tipVersion = moved.Version
			}
		}
		if state.Tip != nil && state.Exists && tipVersion != 0 {
			self.refs = append(self.refs, &EvsGitSourceRef{
				RefId: refId, Kind: state.Kind, Version: tipVersion, Tip: *state.Tip, AppliedOrder: tipVersion, Tag: tag,
			})
		}
	}
	return self
}

// Whether a refusal stopped the ref at version, which replay did not apply: within a stopped span, before the DELETE
// that ended it, or past the version it stands stopped at.
func (self *gitReplaySourceState) stopped(state *EvsGitReplayState, version uint64) bool {
	for _, span := range state.Stopped {
		if span[0] <= version && (span[1] == 0 || version < span[1]) {
			return true
		}
	}
	return state.StoppedAt != 0 && state.StoppedAt <= version
}

// See EvsGitSourceState.
func (self *gitReplaySourceState) SourceRef(ctx context.Context, refId Id) (*EvsGitSourceRef, bool, error) {
	for _, ref := range self.refs {
		if ref.RefId == refId {
			return ref, true, nil
		}
	}
	return nil, false, nil
}

// See EvsGitSourceState.
func (self *gitReplaySourceState) Refs(ctx context.Context) ([]*EvsGitSourceRef, error) {
	return slices.Clone(self.refs), nil
}

// See EvsGitSourceState. A branch's tip is a commit, as git holds every branch to, so only a tag's is read to peel it.
func (self *gitReplaySourceState) TipsOf(ctx context.Context, oid EvsGitOid) ([]*EvsGitSourceRef, error) {
	if self.tips == nil {
		tips := map[EvsGitOid][]*EvsGitSourceRef{}
		for _, moved := range self.moved {
			commit := moved.Tip
			if moved.Tag {
				var err error
				if commit, err = self.source.peel(ctx, moved.Tip); err != nil {
					return nil, err
				}
			}
			tips[commit] = append(tips[commit], moved)
		}
		self.tips = tips
	}
	return slices.Clone(self.tips[oid]), nil
}

// See EvsGitSourceState: the tip the last move at or before version left, false for a version past what the worktree
// fetched, one a refusal stopped, or one that left no tip.
func (self *gitReplaySourceState) TipAt(ctx context.Context, refId Id, version uint64) (EvsGitOid, bool, error) {
	state := self.states[refId]
	if state == nil || state.Passed < version || self.stopped(state, version) {
		return EvsGitOid{}, false, nil
	}
	var tip *EvsGitOid
	found := false
	for _, moved := range state.Tips {
		if version < moved.Version {
			break
		}
		tip, found = moved.Tip, true
	}
	if !found || tip == nil {
		return EvsGitOid{}, false, nil
	}
	return *tip, true, nil
}
