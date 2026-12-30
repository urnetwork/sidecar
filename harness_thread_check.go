//go:build !ios_extension && !sidecar_http

// The end-of-run check (DESIGN-COMPUTE §36.10, D-THR-10): the Harness's code, never a rule in the prompt alone.
//
//	when      the agent replies without calling a tool and nothing is queued; and the run's end otherwise, stopped,
//	          failed or at its cap, from what the record and the scan show (settle)
//	gathers   the ask_person questions the run's stop left unanswered, and those it ends without that still wait
//	          (harness_question_thread.go); questions in the last message, by the prose check (§36.6's prose, the
//	          bench's list in ThreadSettings.ProseOpenings); the scan of each repository in the run's workspace
//	          (thread_scan.go), an enclave's in its agents' container (thread_scan_container.go)
//	strong    a strong agent with a finding nobody filed gets one follow-up naming what is left, and after its next
//	          reply the Harness files whatever is still unfiled, marked found
//	weak      a weak agent's findings are filed by the Harness at once, marked found, with no follow-up (Q-HARN-33);
//	          so are those of an agent launched with tools that leave out thread_file, which has nothing to file with
//	children  a child's threads go to its parent in its answer, and the root run's check files what is left
//	          (harness_thread_children.go)
//	never     the check never tells the agent to run a git action and never loops: one follow-up at most a prompt; a
//	          repository it cannot read is filed unverified
//	result    agent_end carries leftOpen, the run's threads still counted (§7.6); a run that leaves nothing says
//	          nothing of it

package sidecar

import (
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// The follow-up's custom message type, journaled as the work plan reminder is.
	harnessThreadsCheckType = "ur-harness-threads-check"
	// agent_end's member listing what the run left open.
	harnessThreadsLeftOpenMember = "leftOpen"
)

// The check's state for one prompt.
type harnessThreadCheck struct {
	followUpSent bool
	// how often the end of this prompt was told what is open (harness_run_end.go)
	factsCount int
	// what it was told, each without its turn, and whether its last message was empty then
	told        map[string]bool
	isEmptyTold bool
	asks        []AgentWorkAsk
	// the marks the mentor found wrong, by harnessAskKey: the same mark again answers nothing (harness_ask_check.go)
	refuted map[string]string
	// the marks the mentor read against a result and let stand, by harnessAskKey
	checked map[string]string
	// the questions the reply the follow-up answered held, which its next reply may no longer repeat
	prose    []string
	ran      bool
	leftOpen []*HarnessThreadView
}

// What one check gathered.
type harnessThreadGathered struct {
	scans     []*ThreadScanResult
	questions []*Thread
	// the last message, and whether the run ended with it
	answer string
	ended  bool
	// questions in the last message, by the prose check
	prose []string
	// ask_person questions the run's stop left unanswered
	asked []HarnessQuestionRequest
	// ask_person questions the run ends without, still answerable
	waiting []*harnessQuestionWait
}

// Whether the run's end is read for what it leaves open. Not a measured agent's: its room is removed with all it did,
// the evaluation alone reads its answer, and hundreds of them would each list the person's threads (§41.19).
func (self *harnessAgent) checksThreads() bool {
	return self.harness.threads != nil && !self.template.isMeasured()
}

// At the run's natural end: true where it delivered the one follow-up, so the run takes another turn. It says what is open
// by the run's record (harness_run_end.go), and in a strong harness which threads the agent files itself.
func (self *harnessAgent) threadsEndCheck(ctx context.Context, newMessages *[]*HarnessPiMessage) bool {
	threads := self.harness.threads
	if ctx.Err() != nil {
		return false
	}
	facts := self.endFacts(ctx, *newMessages)
	if !self.checksThreads() {
		return self.tellRunEnd(ctx, facts, nil, newMessages)
	}
	settings := threads.store.Settings()
	checkCtx, cancel := context.WithTimeout(threadRunContext(ctx, settings), settings.EndCheckTimeout)
	defer cancel()
	gathered := self.threadsGather(checkCtx, *newMessages, false)
	if !self.threadCheck.followUpSent && (self.threadCheck.factsCount == 0 || len(facts) != 0) {
		var named []string
		if self.controls.RequireAsks.enabled(!self.weakHarness()) && self.filesThreads() {
			named = self.threadsUnfiled(checkCtx, gathered)
		}
		if self.tellRunEnd(ctx, facts, named, newMessages) {
			if len(named) != 0 {
				self.threadCheck.followUpSent = true
				self.threadCheck.prose = gathered.prose
			}
			return true
		}
	}
	self.threadCheck.leftOpen = self.threadsFile(checkCtx, gathered)
	self.threadCheck.ran = true
	return false
}

// Whether the run's time is up, so that no turn takes its work further unless the person writes again.
func (self *harnessAgent) stoppedAtDeadline() bool {
	self.deadline.lock.Lock()
	defer self.deadline.lock.Unlock()
	return self.deadline.current.Stopped
}

// Whether the agent has thread_file, the call the follow-up asks for.
func (self *harnessAgent) filesThreads() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	_, _, ok := self.toolSet.tool(HarnessToolThreadFile)
	return ok
}

// What agent_end lists: the natural end's check, or for a run that ended otherwise, a check now that files at once.
func (self *harnessAgent) threadsLeftOpen(newMessages []*HarnessPiMessage, end *harnessRunEnd) []*HarnessThreadView {
	threads := self.harness.threads
	if !self.checksThreads() {
		return nil
	}
	switch end.stopReason {
	case HarnessStopEnded:
		if self.threadCheck.ran {
			return self.threadCheck.leftOpen
		}
		if !self.stoppedAtDeadline() {
			return nil
		}
		if self.parent == nil {
			// no turn of the model follows the stop, so nothing merges a child's branch or reads a job's result now
			self.fileParallelThreads()
		}
	}
	settings := threads.store.Settings()
	ctx, cancel := context.WithTimeout(threadRunContext(context.Background(), settings), settings.EndCheckTimeout)
	defer cancel()
	if end.stopReason == HarnessStopBackgrounded {
		// the run goes on elsewhere and checks there: only what its children here left has no one else to file it
		if self.parent == nil {
			self.fileChildThreads(ctx, self.takeChildThreads(), nil)
		}
		return nil
	}
	return self.threadsFile(ctx, self.threadsGather(ctx, newMessages, true))
}

// Keep the first plan's individual requests until each has an answer location or a filing.
// Only plans with a journaled receipt reach this method, so rejected reports mark nothing.
func (self *harnessThreadCheck) planAsks(work *agentWorkRun, settings *AgentWorkSettings) {
	work.stateLock.Lock()
	defer work.stateLock.Unlock()
	if work.current == nil || work.current.intent == nil {
		return
	}
	for _, ask := range work.current.intent.Asks {
		key := harnessAskKey(ask.Text)
		if mark, refuted := self.refuted[key]; refuted && mark == ask.Answered {
			ask.Answered = ""
		}
		at := slices.IndexFunc(self.asks, func(prior AgentWorkAsk) bool { return harnessAskKey(prior.Text) == key })
		if at >= 0 {
			self.asks[at].Answered = ask.Answered
		} else if len(self.asks) < settings.IntentAskCount {
			self.asks = append(self.asks, ask)
		}
	}
}

// The next message from the person in this session answers only the questions its replies put to them. One they finish
// in the review closes with that answer, and one the agent filed without saying it waits for theirs or their drop.
// The journal must have accepted the message first. Child prompts and automatic notes are never answers.
func (self *harnessAgent) threadsNextMessage(ctx context.Context, origin *HarnessOrigin, text string) {
	if self.harness.threads == nil || origin == nil || origin.Kind != HarnessOriginPerson || !self.replied() {
		return
	}
	store := self.harness.threads.store
	checkCtx, cancel := context.WithTimeout(threadRunContext(ctx, store.Settings()), store.Settings().EndCheckTimeout)
	defer cancel()
	versions, err := store.List(checkCtx)
	if err != nil && versions == nil {
		return
	}
	for _, version := range versions {
		thread := version.Thread
		if !thread.State.Counted() || thread.What != ThreadWhatProse || thread.Source.RunId == nil || *thread.Source.RunId != self.run.Id() ||
			self.harness.threads.continuing(thread.Id) || !thread.Found && !self.said(thread.Title) {
			continue
		}
		close := &ThreadClose{By: ThreadCloserPerson, AtMillis: store.Now().UnixMilli(), Evidence: ThreadEvidenceNextMessage, Text: store.Words(thread.Source.RunId, text, store.Settings().WhyMaxCharCount)}
		if _, err := store.Close(checkCtx, thread.Id, ThreadStateFinished, close, RecordSourceObserved); err != nil {
			self.harness.log.Warningf("[harness]the reply could not close an open question: %v", err)
		}
	}
}

// Whether the model has replied in this run, so that it can have asked something in prose. The first message to an agent
// answers nothing, and its reply waits for no read of the vault, which takes minutes where the device is far behind.
func (self *harnessAgent) replied() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.contextNodes, func(node *harnessContextNode) bool {
		switch node.entry.Type() {
		case HarnessPiEntryCompaction, HarnessPiEntryBranchSummary:
			return true
		}
		message := node.entry.Message()
		return message != nil && message.Role() == HarnessPiRoleAssistant
	})
}

// Whether a reply of the run's, as the context still holds it, has text in its words.
func (self *harnessAgent) said(text string) bool {
	text = strings.ToLower(strings.TrimSpace(text))
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.contextNodes, func(node *harnessContextNode) bool {
		message := node.entry.Message()
		return message != nil && message.Role() == HarnessPiRoleAssistant && strings.Contains(strings.ToLower(message.Text()), text)
	})
}

// The questions, the stopped asks and the scans one check reads.
func (self *harnessAgent) threadsGather(ctx context.Context, messages []*HarnessPiMessage, stopped bool) *harnessThreadGathered {
	threads := self.harness.threads
	settings := threads.store.Settings()
	gathered := &harnessThreadGathered{ended: !stopped}
	for at := len(messages) - 1; 0 <= at; at-- {
		if messages[at].Role() == HarnessPiRoleAssistant {
			gathered.answer = messages[at].Text()
			gathered.prose = harnessThreadProseQuestions(gathered.answer, settings)
			break
		}
	}
	// A follow-up may end with a tool call or be interrupted before a second reply.
	for _, sentence := range self.threadCheck.prose {
		if !slices.Contains(gathered.prose, sentence) {
			gathered.prose = append(gathered.prose, sentence)
		}
	}
	source := harnessThreadSourceOf(self.run.Id(), self.id, self)
	for _, sentence := range gathered.prose {
		gathered.questions = append(gathered.questions, &Thread{Kind: ThreadKindQuestion, What: ThreadWhatProse, Source: source,
			Title: threads.store.Words(source.RunId, sentence, settings.TitleMaxCharCount), Next: "answer in a new prompt", Found: true})
	}
	for _, ask := range self.threadCheck.asks {
		if ask.Answered != "" {
			continue
		}
		gathered.questions = append(gathered.questions, &Thread{Kind: ThreadKindQuestion, What: ThreadWhatAsk, Source: source,
			Title: threads.store.Words(source.RunId, ask.Text, settings.TitleMaxCharCount), Where: ThreadWhere{Message: threads.store.Words(source.RunId, ask.Text, settings.WhereMaxCharCount)},
			Next: "answer the request", Found: true})
	}
	if stopped {
		gathered.asked = threads.takeStopped(self.run.Id())
	}
	gathered.waiting = self.harness.questions.waiting(self.id, self.run.Id())
	if self.run.scheduleRestricted {
		// A scheduled question belongs in its run result, never in the person's inbox.
		gathered.questions = nil
		gathered.asked = nil
		gathered.waiting = nil
		gathered.prose = nil
	}
	for _, scan := range self.threadsScans(ctx) {
		if self.filesProgramBranches(ctx) {
			scan.Findings = self.run.schedule.threads.others(scan.Findings)
		}
		gathered.scans = append(gathered.scans, scan)
	}
	return gathered
}

// The scan of each repository in the run's workspace: a local folder's here, an enclave's in the agents' container.
func (self *harnessAgent) threadsScans(ctx context.Context) []*ThreadScanResult {
	if self.profile == HarnessProfileEnclave {
		return self.threadsScanContainer(ctx)
	}
	// the browser's workspace is memory, with no repository on any disk to scan
	workspace := self.workspace
	if workspace == nil || workspace.HostPath() == "" {
		return nil
	}
	store := self.harness.threads.store
	repositories, err := ThreadFindRepositories(ctx, workspace.HostPath(), store.Settings().FolderDepth, store.Settings().Scan)
	if err != nil {
		self.harness.log.Warningf("[harness]the end check found no repositories: %v", err)
		return nil
	}
	known, _ := store.List(ctx)
	scans := []*ThreadScanResult{}
	for _, repository := range repositories {
		if scan := self.threadsScan(ctx, repository, known); scan != nil {
			scans = append(scans, scan)
		}
	}
	// the run's own copies of the network's repositories, which are in no folder that it sees
	copies := harnessCopiesOf(workspace)
	if self.harness.network == nil || len(copies) == 0 {
		return scans
	}
	places := harnessPlacesOf(ctx, self.harness.network, self.harness.clock.Now())
	for _, repoId := range copies {
		scan := self.threadsScan(ctx, filepath.Join(workspace.HostPath(), filepath.FromSlash(harnessCopyFolder(repoId))), known)
		if scan == nil {
			continue
		}
		for _, finding := range scan.Findings {
			finding.Title = threadTextCut(places.Path(repoId, "")+", "+finding.Title, store.Settings().TitleMaxCharCount)
		}
		scans = append(scans, scan)
	}
	return scans
}

// Whether a finding is of the run's own copy of a repository.
func (self *harnessAgent) isOfCopy(finding *Thread) bool {
	workspace := self.workspace
	if workspace == nil || workspace.HostPath() == "" {
		return false
	}
	held, err := filepath.Rel(workspace.HostPath(), finding.Where.Repository)
	return err == nil && harnessInCopies(filepath.ToSlash(held))
}

// One repository's scan against the tips of the threads known of it; nil where there is nothing there to read.
func (self *harnessAgent) threadsScan(ctx context.Context, repository string, known []*ThreadVersion) *ThreadScanResult {
	if self.profile == HarnessProfileEnclave {
		// the container names it, and this daemon opens no path by such a name
		return self.threadsScanContained(ctx, repository, known)
	}
	store := self.harness.threads.store
	tips := []EvsGitOid{}
	for _, version := range known {
		thread := version.Thread
		if thread.State.Counted() && thread.Where.Oid != nil && threadRepositoryKey(thread.Where.Repository) == threadRepositoryKey(repository) {
			tips = append(tips, *thread.Where.Oid)
		}
	}
	runId := self.run.Id()
	scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: repository, Tips: tips, Settings: store.Settings(), Evs: self.threadScanEvs(), Reader: threadRepositoryReader(store), Words: threadScanWords(store, &runId)})
	if err != nil {
		if !threadScanNoRepository(err) {
			self.harness.log.Warningf("[harness]the end check's scan stopped: %v", err)
		}
		return nil
	}
	return scan
}

// A declaration accounts for the same thing only. Two questions from the same run need separate filings.
func (self *harnessAgent) threadsAccounted(ctx context.Context) map[string]bool {
	versions, _ := self.harness.threads.store.List(ctx)
	accounted := map[string]bool{}
	device := threadDeviceOf(self.harness.threads.store)
	for _, version := range versions {
		thread := version.Thread
		if thread.State.Counted() && !thread.Found && !threadElsewhere(version, device) {
			accounted[thread.Key()] = true
		}
	}
	return accounted
}

// The follow-up names only undecided findings. Unverified findings are the Harness's to file.
func (self *harnessAgent) threadsUnfiled(ctx context.Context, gathered *harnessThreadGathered) []string {
	accounted := self.threadsAccounted(ctx)
	left := self.childThreadKeys()
	named := []string{}
	for _, scan := range gathered.scans {
		for _, finding := range scan.Findings {
			if finding.Unverified || accounted[finding.Key()] || left[finding.Key()] {
				continue
			}
			if !self.isOfCopy(finding) {
				named = append(named, harnessThreadNamed(finding))
			} else if !self.run.copiesTold.isTold() {
				// else it stands among the facts (harness_copies_unpushed.go)
				named = append(named, finding.Title)
			}
		}
	}
	prose, asks := 0, 0
	for _, q := range gathered.questions {
		if !accounted[q.Key()] {
			if q.What == ThreadWhatAsk {
				asks++
			} else {
				prose++
			}
		}
	}
	if asks == 1 {
		named = append(named, "1 unanswered ask")
	} else if asks > 1 {
		named = append(named, fmt.Sprintf("%d unanswered asks", asks))
	}
	switch {
	case prose == 1:
		named = append(named, "your last message asks a question")
	case 1 < prose:
		named = append(named, fmt.Sprintf("your last message asks %d questions", prose))
	}
	return named
}

// How the follow-up names one finding.
func harnessThreadNamed(finding *Thread) string {
	where := &finding.Where
	switch finding.What {
	case ThreadWhatUnpushed:
		return fmt.Sprintf("branch %s isn't pushed", harnessShownName(where.Branch))
	case ThreadWhatUnmerged:
		return fmt.Sprintf("branch %s isn't merged", harnessShownName(where.Branch))
	case ThreadWhatUncommitted:
		return fmt.Sprintf("changes in %s aren't committed", harnessShownName(filepath.Base(where.Repository)))
	case ThreadWhatWorktree:
		return fmt.Sprintf("worktree %s holds work", harnessShownName(filepath.Base(where.Worktree)))
	case ThreadWhatChange:
		return fmt.Sprintf("jj work in %s isn't pushed: %s", harnessShownName(filepath.Base(where.Repository)), finding.Title)
	case ThreadWhatStash:
		return fmt.Sprintf("a stash in %s is left", harnessShownName(filepath.Base(where.Repository)))
	}
	return finding.Title
}

// §36.10's follow-up, its example's words.
func harnessThreadsFollowUpText(named []string) string {
	head := fmt.Sprintf("%d things are", len(named))
	if len(named) == 1 {
		head = "1 thing is"
	}
	list := named[0]
	switch {
	case len(named) == 2:
		list = named[0] + ", and " + named[1]
	case 2 < len(named):
		list = strings.Join(named[:len(named)-1], ", ") + ", and " + named[len(named)-1]
	}
	return fmt.Sprintf("Before you finish, %s left open: %s. File each with thread_file and say why it's left. Don't merge, push or delete anything for this.", head, list)
}

// Journals and delivers the follow-up as the Harness's own note, as the work plan reminder is; false where it could
// not be journaled, so the check files instead.
func (self *harnessAgent) deliverThreadsFollowUp(ctx context.Context, text string, newMessages *[]*HarnessPiMessage) bool {
	leaf := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.leafNodeId
	}()
	now := self.harness.clock.Now()
	entry := NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), leaf, now, harnessThreadsCheckType, text, false)
	if err := self.journalWith(ctx, entry, nil, false, ""); err != nil {
		self.harness.log.Warningf("[harness]the end check's follow-up was not journaled: %v", err)
		return false
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.contextNodes = append(self.contextNodes, &harnessContextNode{entry: entry, tokens: self.entryTokens(entry)})
	}()
	self.emitDeliveredMessage(NewHarnessPiCustomMessage(harnessThreadsCheckType, text, false, nil, now.UnixMilli()).journaledAs(entry, false), newMessages)
	return true
}

// Files what the check gathered: each scan reconciled (its evidence closing what it shows done, its findings filed,
// marked found where nothing accounts for them), the last message's questions past the agent's, and the stopped asks;
// then the run's counted threads, for agent_end. A child leaves its own findings and questions to its root's check.
func (self *harnessAgent) threadsFile(ctx context.Context, gathered *harnessThreadGathered) []*HarnessThreadView {
	if left := self.leaveChildThreads(); left != nil {
		views := self.threadsFileLeaving(ctx, gathered, left)
		if self.workEntryAgent().holdChildThreads(left) {
			return views
		}
	}
	return self.threadsFileLeaving(ctx, gathered, nil)
}

// threadsFile, keeping what no one filed yet in left where it is a child's; nil files it all.
func (self *harnessAgent) threadsFileLeaving(ctx context.Context, gathered *harnessThreadGathered, left *harnessChildThreads) []*HarnessThreadView {
	self.fileParkedThreads(ctx)
	threads := self.harness.threads
	settings := threads.store.Settings()
	threads.closeContinued(ctx, self.run.Id(), gathered.ended, gathered.answer)
	accounted := self.threadsAccounted(ctx)
	source := harnessThreadSourceOf(self.run.Id(), self.id, self)
	keys := map[string]bool{}
	views := []*HarnessThreadView{}
	filed := map[string]bool{}
	if left != nil {
		versions, _ := threads.store.List(ctx)
		for _, version := range versions {
			if version.Thread.State.Counted() {
				filed[version.Thread.Key()] = true
			}
		}
	}
	// a thread already in the person's vault keeps its state current; any other waits for the root's check
	leaves := func(thread *Thread, into *[]*Thread) bool {
		if left == nil || filed[thread.Key()] {
			return false
		}
		named := left.thread(thread, settings)
		*into = append(*into, named)
		views = append(views, harnessThreadViewOf(&ThreadVersion{Thread: named, Flagged: self.run.Tainted()}))
		return true
	}
	children := []*harnessChildThreads{}
	leavers := map[string]*harnessChildThreads{}
	scanned := map[string]bool{}
	if self.parent == nil {
		children = self.takeChildThreads()
		for _, child := range children {
			for _, finding := range child.findings {
				leavers[finding.Key()] = child
			}
		}
	}
	for _, scan := range gathered.scans {
		scanned[threadRepositoryKey(scan.Repository)] = true
		for _, finding := range scan.Findings {
			keys[finding.Key()] = true
		}
		_, err := ThreadReconcile(ctx, &ThreadReconcileArgs{
			Store: threads.store, Scan: scan, Source: source,
			Found: func(key string) bool { return !accounted[key] },
			Attribute: func(thread *Thread) {
				if child := leavers[thread.Key()]; child != nil {
					*thread = *child.thread(thread, settings)
				}
			},
			FileIf: func(thread *Thread) bool { return left == nil || !leaves(thread, &left.findings) },
		})
		if err != nil {
			self.harness.log.Warningf("[harness]the end check did not file %s: %v", scan.Repository, err)
		}
	}
	self.fileProgramBranches(ctx)
	for _, thread := range gathered.questions {
		if accounted[thread.Key()] || left != nil && leaves(thread, &left.questions) {
			continue
		}
		keys[thread.Key()] = true
		if _, err := threads.store.File(ctx, &ThreadFileArgs{Thread: thread, Source: RecordSourceObserved}); err != nil {
			self.harness.log.Warningf("[harness]the end check did not file a question: %v", err)
		}
	}
	asked := gathered.asked
	for _, wait := range gathered.waiting {
		asked = append(asked, wait.request)
	}
	for _, request := range asked {
		for at, question := range request.Questions {
			thread := &Thread{
				Kind: ThreadKindQuestion, What: ThreadWhatAsked, Source: source, State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson,
				Title: threads.store.Words(source.RunId, question.Question, settings.TitleMaxCharCount), Next: "answer the question",
				Where: ThreadWhere{Message: harnessQuestionThreadMessage(request.Id, at)},
			}
			if question.Recommended != nil && 0 <= *question.Recommended && *question.Recommended < len(question.Options) {
				thread.DefaultChoice = threads.store.Words(source.RunId, question.Options[*question.Recommended].Label, settings.DefaultMaxCharCount)
			}
			keys[thread.Key()] = true
			if _, err := threads.store.File(ctx, &ThreadFileArgs{Thread: thread, Source: RecordSourceObserved}); err != nil {
				self.harness.log.Warningf("[harness]the end check did not file an unanswered question: %v", err)
			}
		}
	}
	for _, wait := range gathered.waiting {
		self.harness.questions.threadFiled(ctx, wait)
	}
	runId := self.run.Id()
	runs := map[Id]bool{runId: true}
	maps.Copy(keys, self.fileChildThreads(ctx, children, scanned))
	for _, child := range children {
		runs[child.runId] = true
	}
	versions, _ := threads.store.List(ctx)
	for _, version := range versions {
		thread := version.Thread
		if !thread.State.Counted() {
			continue
		}
		if (thread.Source.RunId != nil && runs[*thread.Source.RunId]) || slices.Contains(version.ProblemRunIds, runId) || keys[thread.Key()] {
			views = append(views, harnessThreadViewOf(version))
		}
	}
	return views
}

// §36.6's prose check: the sentences of the last paragraph put to the person, each ending with a question mark and
// opening with one of the bench's openings. Tuned for precision: a sentence it is unsure of is no question.
func harnessThreadProseQuestions(text string, settings *ThreadSettings) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	// Do not mistake quoted examples or code for an offer to the person.
	lines := strings.Split(text, "\n")
	fence := ""
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case fence != "":
			if strings.HasPrefix(trimmed, fence) {
				fence = ""
			}
			lines[i] = " "
		case strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~"):
			fence = trimmed[:3]
			lines[i] = " "
		case strings.HasPrefix(trimmed, ">"):
			lines[i] = " "
		}
	}
	text = strings.Join(lines, "\n")
	paragraphs := []string{}
	for _, paragraph := range strings.Split(text, "\n\n") {
		if strings.TrimSpace(paragraph) != "" {
			paragraphs = append(paragraphs, paragraph)
		}
	}
	if len(paragraphs) == 0 {
		return nil
	}
	last := []rune(strings.TrimSpace(paragraphs[len(paragraphs)-1]))
	if settings.ProseParagraphCharCount < len(last) {
		last = last[len(last)-settings.ProseParagraphCharCount:]
	}
	sentences := []string{}
	start := 0
	for at, r := range last {
		if r != '.' && r != '?' && r != '!' && r != '\n' {
			continue
		}
		if at+1 < len(last) && !unicode.IsSpace(last[at+1]) && last[at+1] != '"' && last[at+1] != '*' {
			continue
		}
		sentences = append(sentences, string(last[start:at+1]))
		start = at + 1
	}
	if start < len(last) {
		sentences = append(sentences, string(last[start:]))
	}
	questions := []string{}
	for _, sentence := range sentences {
		// markdown's emphasis marks are no words
		sentence = strings.TrimSpace(strings.NewReplacer("**", "", "__", "").Replace(sentence))
		if strings.HasPrefix(sentence, "\"") || strings.HasPrefix(sentence, "“") || strings.HasPrefix(sentence, "‘") || strings.HasPrefix(sentence, "'") {
			continue
		}
		if !strings.HasSuffix(strings.TrimRight(sentence, "\"*"), "?") {
			continue
		}
		sentence = strings.TrimLeftFunc(sentence, func(r rune) bool { return !unicode.IsLetter(r) })
		if ThreadProseOpening(sentence, settings) != "" {
			questions = append(questions, sentence)
		}
	}
	return questions
}

// The entry of settings' prose list that sentence opens with, empty for none: what a question the check found was filed
// for, which the bench holds against the ones that were none (§36.17).
func ThreadProseOpening(sentence string, settings *ThreadSettings) string {
	opening := strings.ToLower(sentence)
	for _, candidate := range threadSettingsOr(settings).ProseOpenings {
		// the whole words, whatever follows them: "Which do you prefer, the flag or the setting?"
		rest, ok := strings.CutPrefix(opening, candidate)
		next, _ := utf8.DecodeRuneInString(rest)
		if ok && !unicode.IsLetter(next) && !unicode.IsDigit(next) && next != '\'' && next != '’' {
			return candidate
		}
	}
	return ""
}
