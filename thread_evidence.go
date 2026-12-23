//go:build !ios_extension && !sidecar_http

// A scan's findings filed and its evidence applied (DESIGN-COMPUTE §36.9): each close the thread's own, recorded with
// what closed it.
//
//	merged     a branch's thread closes finished on §36.7's merged, (a) reachable, (c) patch ids or (d) the whole
//	           diff's patch id, the text naming the default branch
//	pushed     a default branch's unpushed thread closes once no commit of it is outside the remotes
//	gone       a branch deleted while its commits are found nowhere else makes the thread gone unmerged: counted, until
//	           the person confirms it with Drop or brings it back
//	cleared    what a thread names gone from git with no merge to show for it, uncommitted changes since committed or
//	           discarded, a stash since applied or dropped, a worktree since cleared or removed, a repository that
//	           reads again: closed finished on evidence 12, cleared (QD-1929), its text saying what the scan saw, and
//	           shown under Recently closed as any close on evidence is
//	never      an unverified scan closes nothing; a branch deleted whose commits a ref still holds stays open, a deleted
//	           branch being a hint, never proof

package sidecar

import (
	"context"
	"errors"
	"path/filepath"
	"time"
)

// What one reconcile is.
type ThreadReconcileArgs struct {
	Store HarnessThreads
	Scan  *ThreadScanResult
	// Where the findings came from: a run, a session or a folder.
	Source ThreadSource
	// Whether a finding of key is the check's own, which no one filed (§36.10's found); nil for none.
	Found func(key string) bool
	// False defers filing a new observation without withholding it from the evidence check.
	FileIf func(thread *Thread) bool
}

// What one reconcile came to.
type ThreadReconcileResult struct {
	Filed  []*ThreadFiling
	Closed []*ThreadVersion
	Gone   []*ThreadVersion
}

// Closes what the scan shows done, then files its findings (36.9, 36.10). An error stops at the first write that failed;
// what was written before it stands.
func ThreadReconcile(ctx context.Context, args *ThreadReconcileArgs) (*ThreadReconcileResult, error) {
	result := &ThreadReconcileResult{}
	scan := args.Scan
	settings := args.Store.Settings()
	if scan.Unverified == nil {
		versions, err := args.Store.List(ctx)
		if err != nil && !ThreadVaultUnavailable(err) {
			return nil, err
		}
		findingKeys := map[string]bool{}
		for _, finding := range scan.Findings {
			findingKeys[finding.Key()] = true
		}
		for _, version := range versions {
			thread := version.Thread
			if thread.Kind != ThreadKindWork || !thread.State.Counted() || threadRepositoryKey(thread.Where.Repository) != threadRepositoryKey(scan.Repository) {
				continue
			}
			if findingKeys[thread.Key()] {
				continue
			}
			state, close := threadEvidenceOf(thread, scan)
			if state == 0 {
				continue
			}
			close.AtMillis = args.Store.Now().UnixMilli()
			var changed *ThreadVersion
			if state == ThreadStateGoneUnmerged {
				if thread.State == ThreadStateGoneUnmerged {
					continue
				}
				changed, err = args.Store.Change(ctx, thread.Id, RecordSourceObserved, func(held *Thread) error {
					if !held.State.Counted() || held.State == ThreadStateGoneUnmerged {
						return nil
					}
					copied := *close
					held.State, held.Close = ThreadStateGoneUnmerged, &copied
					held.ActivityMillis = max(held.ActivityMillis, close.AtMillis)
					return nil
				})
				if err == nil {
					result.Gone = append(result.Gone, changed)
				}
			} else {
				changed, err = args.Store.Close(ctx, thread.Id, state, close, RecordSourceObserved)
				if err == nil {
					result.Closed = append(result.Closed, changed)
				}
			}
			if err != nil {
				return result, err
			}
		}
	}
	for _, finding := range scan.Findings {
		thread := finding.Clone()
		thread.Source = args.Source
		if args.FileIf != nil && !args.FileIf(thread) {
			continue
		}
		thread.Found = args.Found != nil && args.Found(thread.Key())
		if thread.Title == "" {
			thread.Title = threadTextCut(filepath.Base(scan.Repository), settings.TitleMaxCharCount)
		}
		filing, err := args.Store.File(ctx, &ThreadFileArgs{Thread: thread, Source: RecordSourceObserved})
		if err != nil {
			return result, err
		}
		result.Filed = append(result.Filed, filing)
	}
	return result, nil
}

// The state a counted work thread the scan no longer finds comes to, and its close; 0 where the scan shows nothing
// that decides it.
func threadEvidenceOf(thread *Thread, scan *ThreadScanResult) (ThreadState, *ThreadClose) {
	evidence := func(kind ThreadEvidence, text string) (ThreadState, *ThreadClose) {
		return ThreadStateFinished, &ThreadClose{By: ThreadCloserEvidence, Evidence: kind, Text: text}
	}
	cleared := func(text string) (ThreadState, *ThreadClose) {
		return evidence(ThreadEvidenceCleared, text)
	}
	where := &thread.Where
	switch thread.What {
	case ThreadWhatPullRequest:
		if held := scan.ClosedPulls[where.PullRequest]; held != nil {
			copied := *held
			if held.Evidence == ThreadEvidenceMergedPullRequest {
				return ThreadStateFinished, &copied
			}
			return ThreadStateGoneUnmerged, &copied
		}
	case ThreadWhatUnreadable:
		return cleared("the repository reads again")
	case ThreadWhatUnpushed, ThreadWhatUnmerged, ThreadWhatChildBranch:
		if where.Branch == "" {
			return 0, nil
		}
		if merged := scan.Merged[where.Branch]; merged != nil {
			copied := *merged
			return ThreadStateFinished, &copied
		}
		if _, stands := scan.Branches[where.Branch]; stands {
			if thread.What == ThreadWhatUnpushed && where.Branch == scan.DefaultBranch {
				return evidence(ThreadEvidencePushed, "pushed")
			}
			if thread.What == ThreadWhatUnpushed && scan.Changes != nil {
				return cleared("its commits are listed as jj changes")
			}
			return 0, nil
		}
		// the branch is gone: its tip decides
		if where.Oid == nil {
			return 0, nil
		}
		tip, read := scan.Tips[*where.Oid]
		switch {
		case !read:
			return 0, nil
		case tip.InDefault:
			return evidence(ThreadEvidenceReachable, "merged into "+scan.DefaultBranch)
		case tip.Referenced:
			return 0, nil
		}
		return ThreadStateGoneUnmerged, &ThreadClose{By: ThreadCloserUnknown, Text: "the branch was deleted with its commits nowhere else"}
	case ThreadWhatUncommitted:
		if clean, read := scan.Worktrees[where.Worktree]; read && clean {
			return cleared("the changes were committed or discarded")
		}
	case ThreadWhatWorktree:
		clean, read := scan.Worktrees[where.Worktree]
		switch {
		case read && clean:
			return cleared("the worktree holds nothing open")
		case !read && where.Worktree != "" && where.Worktree != scan.Repository:
			return cleared("the worktree was removed")
		}
	case ThreadWhatChange:
		return threadChangeEvidenceOf(thread, scan)
	case ThreadWhatStash:
		if where.Oid != nil && !scan.Stashes[*where.Oid] {
			return cleared("the stash was applied or dropped")
		}
	}
	return 0, nil
}

// threadEvidenceOf for a jj repository's work: a change by the refs that reach its commit now, a workspace's files by
// whether jj has recorded them.
func threadChangeEvidenceOf(thread *Thread, scan *ThreadScanResult) (ThreadState, *ThreadClose) {
	where := &thread.Where
	if scan.Changes == nil || scan.Changes[where.Message] {
		return 0, nil
	}
	evidence, text := ThreadEvidenceCleared, "rewritten or abandoned in jj"
	switch {
	case where.Message != "":
		if where.Oid == nil {
			break
		}
		switch tip := scan.Tips[*where.Oid]; {
		case tip.InDefault:
			evidence, text = ThreadEvidenceReachable, "merged into "+scan.DefaultBranch
		case tip.Pushed:
			evidence, text = ThreadEvidencePushed, "pushed"
		}
	case where.Worktree == "":
		text = "the changes are listed one by one"
	default:
		clean, read := scan.Worktrees[where.Worktree]
		if read && !clean {
			return 0, nil
		}
		text = "jj recorded the files"
		if !read {
			text = "the workspace was removed"
		}
	}
	return ThreadStateFinished, &ThreadClose{By: ThreadCloserEvidence, Evidence: evidence, Text: text}
}

// The store's clock's time, for a close's.
func (self *ThreadStore) Now() time.Time {
	return self.clock.Now()
}

// Whether err is a scan's own refusal of a path that holds no repository.
func threadScanNoRepository(err error) bool {
	return errors.Is(err, ErrGitNoRepository)
}
