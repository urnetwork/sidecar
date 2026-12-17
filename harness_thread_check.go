//go:build !ios_extension && !sidecar_http

// The end-of-run check (DESIGN-COMPUTE §36.10, D-THR-10): the Harness's code, never a rule in the prompt alone.
//
//	when      the agent replies without calling a tool and nothing is queued; and the run's end otherwise, stopped,
//	          failed or at its cap, from what the record and the scan show (settle)
//	gathers   the ask_person questions the run's stop left unanswered; questions in the last message, by the prose
//	          check (§36.6's prose, the bench's list in ThreadSettings.ProseOpenings); the scan of each repository in
//	          the run's workspace (thread_scan.go)
//	strong    a guided agent with a finding nobody filed gets one follow-up naming what is left, and after its next
//	          reply the Harness files whatever is still unfiled, marked found
//	weak      a lean agent's findings are filed by the Harness at once, marked found, with no follow-up (Q-HARN-33)
//	never     the check never tells the agent to run a git action and never loops: one follow-up at most a prompt; a
//	          repository it cannot read is filed unverified
//	result    agent_end carries leftOpen, the run's threads still counted (§7.6); a run that leaves nothing says
//	          nothing of it
//
// Not built here: the intent note's asks and the reviewer's check (§36.6's asks, checked), the Harness's own leftovers
// (§36.7's harness row), children's threads passed up in their answers, and workspaces pushed to ur/<run>/open before
// their removal: see the track's report.

package sidecar

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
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
	// the questions the reply the follow-up answered held, which its next reply may no longer repeat
	prose    []string
	ran      bool
	leftOpen []*HarnessThreadView
}

// What one check gathered.
type harnessThreadGathered struct {
	scans []*ThreadScanResult
	// questions in the last message, by the prose check
	prose []string
	// ask_person questions the run's stop left unanswered
	asked []HarnessQuestionRequest
}

// At the run's natural end: true where it delivered the strong harness's one follow-up, so the run takes another turn.
func (self *harnessAgent) threadsEndCheck(ctx context.Context, newMessages *[]*HarnessPiMessage) bool {
	threads := self.harness.threads
	if threads == nil || ctx.Err() != nil {
		return false
	}
	settings := threads.store.Settings()
	checkCtx, cancel := context.WithTimeout(ctx, settings.EndCheckTimeout)
	defer cancel()
	gathered := self.threadsGather(checkCtx, *newMessages, false)
	if !self.leanMode() && !self.threadCheck.followUpSent {
		if named := self.threadsUnfiled(checkCtx, gathered); 0 < len(named) {
			if self.deliverThreadsFollowUp(ctx, harnessThreadsFollowUpText(named), newMessages) {
				self.threadCheck.followUpSent = true
				self.threadCheck.prose = gathered.prose
				return true
			}
		}
	}
	for _, sentence := range self.threadCheck.prose {
		if !slices.Contains(gathered.prose, sentence) {
			gathered.prose = append(gathered.prose, sentence)
		}
	}
	self.threadCheck.leftOpen = self.threadsFile(checkCtx, gathered)
	self.threadCheck.ran = true
	return false
}

// What agent_end lists: the natural end's check, or for a run that ended otherwise, a check now that files at once.
func (self *harnessAgent) threadsLeftOpen(newMessages []*HarnessPiMessage, end *harnessRunEnd) []*HarnessThreadView {
	threads := self.harness.threads
	if threads == nil {
		return nil
	}
	switch end.stopReason {
	case HarnessStopEnded:
		if self.threadCheck.ran {
			return self.threadCheck.leftOpen
		}
		return nil
	case HarnessStopBackgrounded:
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), threads.store.Settings().EndCheckTimeout)
	defer cancel()
	return self.threadsFile(ctx, self.threadsGather(ctx, newMessages, true))
}

// The questions, the stopped asks and the scans one check reads.
func (self *harnessAgent) threadsGather(ctx context.Context, messages []*HarnessPiMessage, stopped bool) *harnessThreadGathered {
	threads := self.harness.threads
	settings := threads.store.Settings()
	gathered := &harnessThreadGathered{}
	for at := len(messages) - 1; 0 <= at; at-- {
		if messages[at].Role() == HarnessPiRoleAssistant {
			gathered.prose = harnessThreadProseQuestions(messages[at].Text(), settings)
			break
		}
	}
	if stopped {
		gathered.asked = threads.takeStopped(self.run.Id())
	}
	// the browser's workspace is memory, with no repository on any disk to scan
	workspace := self.workspace
	if workspace == nil || workspace.HostPath() == "" {
		return gathered
	}
	repositories, err := ThreadFindRepositories(ctx, workspace.HostPath(), settings.FolderDepth, settings.Scan)
	if err != nil {
		self.harness.log.Warningf("[harness]the end check found no repositories: %v", err)
		return gathered
	}
	known, _ := threads.store.List(ctx)
	for _, repository := range repositories {
		tips := []EvsGitOid{}
		for _, version := range known {
			thread := version.Thread
			if thread.State.Counted() && thread.Where.Oid != nil && strings.HasPrefix(thread.Where.Repository, repository) {
				tips = append(tips, *thread.Where.Oid)
			}
		}
		scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: repository, Tips: tips, Settings: settings})
		if err != nil {
			if !threadScanNoRepository(err) {
				self.harness.log.Warningf("[harness]the end check's scan stopped: %v", err)
			}
			continue
		}
		gathered.scans = append(gathered.scans, scan)
	}
	return gathered
}

// The keys of counted threads someone accounted for: the agent filed them, or the person did, or an earlier check
// that the agent then filed; and the questions the agent filed in this run.
func (self *harnessAgent) threadsAccounted(ctx context.Context) (map[string]bool, int) {
	versions, _ := self.harness.threads.store.List(ctx)
	accounted := map[string]bool{}
	questions := 0
	runId := self.run.Id()
	for _, version := range versions {
		thread := version.Thread
		if !thread.State.Counted() || thread.Found {
			continue
		}
		accounted[thread.Key()] = true
		if thread.Kind == ThreadKindQuestion && thread.Source.RunId != nil && *thread.Source.RunId == runId {
			questions += 1
		}
	}
	return accounted, questions
}

// What the follow-up names: each finding no counted thread accounts for, and the questions in the last message past
// those the agent filed. An unverified finding is the Harness's to file, never the agent's.
func (self *harnessAgent) threadsUnfiled(ctx context.Context, gathered *harnessThreadGathered) []string {
	accounted, questions := self.threadsAccounted(ctx)
	named := []string{}
	for _, scan := range gathered.scans {
		for _, finding := range scan.Findings {
			if finding.Unverified || accounted[finding.Key()] {
				continue
			}
			named = append(named, harnessThreadNamed(finding))
		}
	}
	switch prose := len(gathered.prose) - questions; {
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
		return fmt.Sprintf("branch %s isn't pushed", where.Branch)
	case ThreadWhatUnmerged:
		return fmt.Sprintf("branch %s isn't merged", where.Branch)
	case ThreadWhatUncommitted:
		return fmt.Sprintf("changes in %s aren't committed", filepath.Base(where.Repository))
	case ThreadWhatWorktree:
		return fmt.Sprintf("worktree %s holds work", filepath.Base(where.Worktree))
	case ThreadWhatStash:
		return fmt.Sprintf("a stash in %s is left", filepath.Base(where.Repository))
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
	self.emitDeliveredMessage(NewHarnessPiCustomMessage(harnessThreadsCheckType, text, false, nil, now.UnixMilli()), newMessages)
	return true
}

// Files what the check gathered: each scan reconciled (its evidence closing what it shows done, its findings filed,
// marked found where nothing accounts for them), the last message's questions past the agent's, and the stopped asks;
// then the run's counted threads, for agent_end.
func (self *harnessAgent) threadsFile(ctx context.Context, gathered *harnessThreadGathered) []*HarnessThreadView {
	threads := self.harness.threads
	settings := threads.store.Settings()
	accounted, questions := self.threadsAccounted(ctx)
	source := harnessThreadSourceOf(self.run.Id(), self.id, self)
	keys := map[string]bool{}
	for _, scan := range gathered.scans {
		for _, finding := range scan.Findings {
			keys[finding.Key()] = true
		}
		_, err := ThreadReconcile(ctx, &ThreadReconcileArgs{
			Store: threads.store, Scan: scan, Source: source,
			Found: func(key string) bool { return !accounted[key] },
		})
		if err != nil {
			self.harness.log.Warningf("[harness]the end check did not file %s: %v", scan.Repository, err)
		}
	}
	for at, sentence := range gathered.prose {
		if at < questions {
			continue
		}
		thread := &Thread{
			Kind: ThreadKindQuestion, What: ThreadWhatProse, Source: source, State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson,
			Title: threadTextCut(sentence, settings.TitleMaxCharCount), Next: "answer in a new prompt", Found: true,
		}
		keys[thread.Key()] = true
		if _, err := threads.store.File(ctx, &ThreadFileArgs{Thread: thread, Source: RecordSourceObserved}); err != nil {
			self.harness.log.Warningf("[harness]the end check did not file a question: %v", err)
		}
	}
	for _, request := range gathered.asked {
		for at, question := range request.Questions {
			thread := &Thread{
				Kind: ThreadKindQuestion, What: ThreadWhatAsked, Source: source, State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson,
				Title: threadTextCut(question.Question, settings.TitleMaxCharCount), Next: "answer the question",
				Where: ThreadWhere{Message: fmt.Sprintf("%s/%d", request.Id, at)},
			}
			if question.Recommended != nil && 0 <= *question.Recommended && *question.Recommended < len(question.Options) {
				thread.DefaultChoice = threadTextCut(question.Options[*question.Recommended].Label, settings.DefaultMaxCharCount)
			}
			keys[thread.Key()] = true
			if _, err := threads.store.File(ctx, &ThreadFileArgs{Thread: thread, Source: RecordSourceObserved}); err != nil {
				self.harness.log.Warningf("[harness]the end check did not file a stopped question: %v", err)
			}
		}
	}
	versions, _ := threads.store.List(ctx)
	runId := self.run.Id()
	views := []*HarnessThreadView{}
	for _, version := range versions {
		thread := version.Thread
		if !thread.State.Counted() {
			continue
		}
		if (thread.Source.RunId != nil && *thread.Source.RunId == runId) || keys[thread.Key()] {
			views = append(views, harnessThreadViewOf(version))
		}
	}
	return views
}

// §36.6's prose check: the sentences of the last paragraph put to the person, each ending with a question mark and
// opening with one of the bench's openings. Tuned for precision: a sentence it is unsure of is no question.
func harnessThreadProseQuestions(text string, settings *ThreadSettings) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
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
		if !strings.HasSuffix(strings.TrimRight(sentence, "\"*"), "?") {
			continue
		}
		opening := strings.ToLower(strings.TrimLeftFunc(sentence, func(r rune) bool { return !unicode.IsLetter(r) }))
		for _, candidate := range settings.ProseOpenings {
			if strings.HasPrefix(opening, candidate+" ") || opening == candidate+"?" {
				questions = append(questions, strings.TrimLeftFunc(sentence, func(r rune) bool { return !unicode.IsLetter(r) }))
				break
			}
		}
	}
	return questions
}
