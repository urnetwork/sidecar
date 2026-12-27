//go:build !ios_extension && !sidecar_http

// A scan's findings filed and its evidence applied (DESIGN-COMPUTE §36.9): each close the thread's own, recorded with
// what closed it.
//
//	merged     a branch's thread closes finished on §36.7's merged, (a) reachable, (b) a pull request the host says
//	           merged, (c) patch ids or (d) the whole diff's patch id, the text naming the commit and the branch it
//	           is in, "merged as 4f2a9c1 into main"
//	pushed     a default branch's unpushed thread closes once no commit of it is outside the remotes
//	gone       a pull request closed unmerged, or a branch deleted, or moved off its commits, while they are found
//	           nowhere else, makes the thread gone unmerged, naming who closed it where the host says: counted, the
//	           person's move, until they confirm it with Drop or bring it back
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
	"strings"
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
	// Says of one finding where it came from and why it was left, where that is not Source's to say (§36.10's children);
	// nil for none.
	Attribute func(thread *Thread)
	// The newest version of each thread as the scan began, nil where nothing else changes threads beside it. A thread
	// changed since is left to the next scan: this one may have looked before the person's Restore or Drop.
	Before map[Id]Id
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
	moved := map[string]bool{}
	if scan.Unverified == nil {
		versions, err := args.Store.List(ctx)
		if err != nil && !ThreadVaultUnavailable(err) {
			return nil, err
		}
		findingKeys := map[string]bool{}
		for _, finding := range scan.Findings {
			findingKeys[finding.Key()] = true
		}
		device := threadDeviceOf(args.Store)
		for _, version := range versions {
			thread := version.Thread
			if before, held := args.Before[thread.Id]; args.Before != nil && (!held || before != version.EntryId) {
				moved[thread.Key()] = true
				continue
			}
			if thread.Kind != ThreadKindWork || !thread.State.Counted() || threadRepositoryKey(thread.Where.Repository) != threadRepositoryKey(scan.Repository) ||
				threadElsewhere(version, device) || scan.Folder && thread.What != ThreadWhatUnreadable {
				continue
			}
			// a pull request the host closed is decided though its branch still stands
			state, close, pull := threadPullEvidenceOf(thread, scan)
			if state == 0 {
				if findingKeys[thread.Key()] {
					continue
				}
				state, close = threadEvidenceOf(thread, scan)
			}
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
					held.WaitsOn = ThreadWaitsOnPerson
					held.Next = "drop it, or bring the work back"
					if pull != "" {
						held.What, held.Where.PullRequest = ThreadWhatPullRequest, pull
					}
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
		if args.Attribute != nil {
			args.Attribute(thread)
		}
		if args.FileIf != nil && !args.FileIf(thread) || moved[thread.Key()] {
			continue
		}
		thread.Found = args.Found != nil && args.Found(thread.Key())
		if thread.Title == "" {
			thread.Title = threadTextCut(filepath.Base(scan.Repository), settings.TitleMaxCharCount)
		}
		filing, err := args.Store.File(ctx, &ThreadFileArgs{Thread: thread, Source: RecordSourceObserved, Container: args.Scan.Container})
		if err != nil {
			return result, err
		}
		result.Filed = append(result.Filed, filing)
	}
	return result, nil
}

// Whether pull, a thread's word for its pull request ("#12", "acme/api#12" or its address), is number at the host's
// repository name.
func threadPullIs(pull string, name string, number string) bool {
	rest, found := strings.CutSuffix(pull, number)
	if !found || number == "" {
		return false
	}
	if rest == "" || rest == "#" {
		return true
	}
	if !strings.HasSuffix(rest, "#") && !strings.HasSuffix(rest, "/") {
		return false
	}
	rest = rest[:len(rest)-1]
	rest = strings.TrimSuffix(strings.TrimSuffix(rest, "/pull"), "/pulls")
	return name != "" && strings.HasSuffix(strings.ToLower("/"+rest), "/"+strings.ToLower(name))
}

// What the host's own word on a pull request makes of a thread, and the pull request it is; 0 where the host closed
// none that the thread names or was filed for.
func threadPullEvidenceOf(thread *Thread, scan *ThreadScanResult) (ThreadState, *ThreadClose, string) {
	where := &thread.Where
	switch thread.What {
	case ThreadWhatPullRequest:
		for id, held := range scan.ClosedPulls {
			if where.PullRequest != id && !threadPullIs(where.PullRequest, scan.hostRepository, threadPullNumber(id)) {
				continue
			}
			copied := *held
			if held.Evidence == ThreadEvidenceMergedPullRequest {
				return ThreadStateFinished, &copied, ""
			}
			return ThreadStateGoneUnmerged, &copied, ""
		}
	case ThreadWhatUnpushed, ThreadWhatUnmerged, ThreadWhatChildBranch:
		// a branch whose pull request came and went between two scans
		if head := scan.closedHeads[where.Branch]; head != nil && thread.State == ThreadStateOpen && where.Oid != nil && *where.Oid == head.tip && scan.Merged[where.Branch] == nil {
			copied := *head.close
			return ThreadStateGoneUnmerged, &copied, head.id
		}
	}
	return 0, nil, ""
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
	case ThreadWhatUnreadable:
		return cleared("the repository reads again")
	case ThreadWhatUnpushed, ThreadWhatUnmerged, ThreadWhatChildBranch, ThreadWhatPullRequest:
		if where.Branch == "" {
			return 0, nil
		}
		if merged := scan.Merged[where.Branch]; merged != nil {
			if where.Oid != nil && merged.Evidence == ThreadEvidenceReachable {
				// the branch may have been moved to where the default branch is, leaving the work this thread names behind
				if tip, read := scan.Tips[*where.Oid]; read && tip.Present && !tip.InDefault && tip.Merged == nil {
					if tip.Referenced {
						return 0, nil
					}
					return ThreadStateGoneUnmerged, &ThreadClose{By: ThreadCloserUnknown, Text: "the branch was moved, its commits nowhere else"}
				}
			}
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
			return ThreadStateFinished, threadReachable(*where.Oid, scan.DefaultBranch)
		case tip.Merged != nil:
			copied := *tip.Merged
			return ThreadStateFinished, &copied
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
