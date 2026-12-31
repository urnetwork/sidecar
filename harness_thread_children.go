//go:build !ios_extension && !sidecar_http

// What a child's end check leaves goes to its parent in its answer, and the root run's check files what is still open
// then, each naming the child (DESIGN-COMPUTE §36.10's children). Until the root's check comes, nothing of it is in the
// person's review: the parent may merge the branch or answer the question first.

package sidecar

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
)

// One child's findings and questions, kept on its root agent.
type harnessChildThreads struct {
	child *harnessAgent
	runId Id
	// each finding as the child's own scan saw it, by repository, and the questions it left
	findings  []*Thread
	questions []*Thread
}

// Starts a prompt's check. A root's prompt takes what its children leave until its check files; a child's next prompt is
// its parent's answer to the questions its last reply ended with.
func (self *harnessAgent) startThreadCheck() {
	self.threadCheck = harnessThreadCheck{}
	self.written.startPrompt()
	self.runMemory(self.run.runId).startPrompt()
	root := self.workEntryAgent()
	root.stateLock.Lock()
	defer root.stateLock.Unlock()
	if root == self {
		root.childThreadsOpen = true
		return
	}
	for _, held := range root.childThreads {
		if held.child == self {
			held.questions = slices.DeleteFunc(held.questions, func(question *Thread) bool { return question.What == ThreadWhatProse })
		}
	}
}

// Where this child's check leaves its threads, or nil where it files them itself: the root's own, one whose root has
// already checked, a parallel attempt, whose work no one but its judge reads, and a scheduled run's.
func (self *harnessAgent) leaveChildThreads() *harnessChildThreads {
	root := self.workEntryAgent()
	if root == self || self.spec.attemptDir != "" || self.run.scheduleRestricted {
		return nil
	}
	root.stateLock.Lock()
	defer root.stateLock.Unlock()
	if !root.childThreadsOpen {
		return nil
	}
	return &harnessChildThreads{child: self, runId: self.run.Id()}
}

// Keeps one child's threads for the root's check; false where that check came first, so the child files them itself.
func (self *harnessAgent) holdChildThreads(left *harnessChildThreads) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.childThreadsOpen {
		return false
	}
	at := slices.IndexFunc(self.childThreads, func(held *harnessChildThreads) bool { return held.child == left.child })
	if at < 0 {
		self.childThreads = append(self.childThreads, left)
		return true
	}
	// an ask the child never answered outlives its next prompt
	for _, question := range self.childThreads[at].questions {
		if !slices.ContainsFunc(left.questions, func(asked *Thread) bool { return asked.Key() == question.Key() }) {
			left.questions = append(left.questions, question)
		}
	}
	self.childThreads[at] = left
	return true
}

// What the children left, for the root's check to file. From here a child that ends files its own.
func (self *harnessAgent) takeChildThreads() []*harnessChildThreads {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	children := self.childThreads
	self.childThreads, self.childThreadsOpen = nil, false
	return children
}

// What the children left so far, by its key: a child's answer accounted for it, so the root's follow-up asks no one again.
func (self *harnessAgent) childThreadKeys() map[string]bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	keys := map[string]bool{}
	for _, child := range self.childThreads {
		for _, thread := range slices.Concat(child.findings, child.questions) {
			keys[thread.Key()] = true
		}
	}
	return keys
}

// One thread as the child's answer names it, and as the root files it: the child's, saying which agent left it.
func (self *harnessChildThreads) thread(thread *Thread, settings *ThreadSettings) *Thread {
	left := thread.Clone()
	left.Source = harnessThreadSourceOf(self.runId, self.child.id, self.child)
	left.Why = threadTextCut("Left by its agent "+self.child.cardName(), settings.WhyMaxCharCount)
	left.Found, left.State = true, ThreadStateOpen
	if left.WaitsOn == 0 {
		left.WaitsOn = ThreadWaitsOnPerson
	}
	if left.Title == "" {
		left.Title = threadTextCut(filepath.Base(left.Where.Repository), settings.TitleMaxCharCount)
	}
	return left
}

// Whether the child's parent has merged the finding's tip since. The child's own copy still shows the branch unmerged.
func (self *harnessChildThreads) merged(finding *Thread) bool {
	if finding.Where.Oid == nil || self.child.parent == nil {
		return false
	}
	parent := self.child.parent
	parent.stateLock.Lock()
	defer parent.stateLock.Unlock()
	for _, tip := range parent.mergedTips {
		if strings.EqualFold(tip, finding.Where.Oid.String()) {
			return true
		}
	}
	return false
}

// Whether the finding was work in the child's own copy alone and is no more: the copy of a closed child goes only once its
// files and commits are on EVS, on the branch its parent merges or on one that a thread of its own names (§36.7).
func (self *harnessChildThreads) saved(finding *Thread) bool {
	return self.child.workspaceSaved.Load() && (finding.What == ThreadWhatUncommitted || finding.What == ThreadWhatUnpushed)
}

// Files what the children left and is still open, and returns its keys. scanned holds the repositories the root's own
// scans covered, whose findings they already filed. A child's own copy is read again, since its parent may have finished
// the work after the child named it; one that cannot be read stands as the child saw it, but for what the child's close
// saved and what its parent merged.
func (self *harnessAgent) fileChildThreads(ctx context.Context, children []*harnessChildThreads, scanned map[string]bool) map[string]bool {
	keys := map[string]bool{}
	store := self.harness.threads.store
	settings := store.Settings()
	known, _ := store.List(ctx)
	for _, child := range children {
		left := map[string][]*Thread{}
		repositories := []string{}
		for _, finding := range child.findings {
			repository := threadRepositoryKey(finding.Where.Repository)
			if _, held := left[repository]; !held {
				repositories = append(repositories, repository)
			}
			left[repository] = append(left[repository], finding)
		}
		pending := slices.Clone(child.questions)
		for _, repository := range repositories {
			if scanned[repository] {
				continue
			}
			named := map[string]bool{}
			for _, finding := range left[repository] {
				named[finding.Key()] = true
			}
			scan := self.threadsScan(ctx, repository, known)
			if scan == nil {
				for _, finding := range left[repository] {
					if !child.saved(finding) && !child.merged(finding) {
						pending = append(pending, finding)
					}
				}
				continue
			}
			_, err := ThreadReconcile(ctx, &ThreadReconcileArgs{
				Store: store, Scan: scan, Found: func(string) bool { return true },
				Attribute: func(thread *Thread) { *thread = *child.thread(thread, settings) },
				FileIf: func(thread *Thread) bool {
					if !named[thread.Key()] || child.merged(thread) {
						return false
					}
					keys[thread.Key()] = true
					return true
				},
			})
			if err != nil {
				self.harness.log.Warningf("[harness]the end check did not file what child %s left in one repository: %v", child.child.id, err)
			}
		}
		for _, thread := range pending {
			keys[thread.Key()] = true
			if _, err := store.File(ctx, &ThreadFileArgs{Thread: thread, Source: RecordSourceObserved}); err != nil {
				self.harness.log.Warningf("[harness]the end check did not file what a child left: %v", err)
			}
		}
	}
	return keys
}
