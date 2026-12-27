//go:build !ios_extension && !sidecar_http

// Open threads (DESIGN-COMPUTE §36, CO-72, D-THR-1): one open question or one piece of unmerged work, kept in the
// person's encrypted vault until the person finishes or drops it, or evidence shows it done.
//
//	kinds     question (an ask_person question still waiting at its run's end, a question in the last message, the
//	          person's own ask left unanswered, the redactor's question), work (unmerged work in a repository, the
//	          Harness's own leftovers), problem (report_problem's, §42.15) and draft (§39.16)
//	kept      record kind 61, thread (thread_store.go): each change appends a version naming the one before, the newest
//	          holding, written only by the daemon or sdk of the person's own devices, sealed there, so servers see
//	          ciphertext (§36.18, D-THR-14)
//	one       one thread for one thing: a filing and a finding of the same branch, stash, worktree or question meet in
//	          one thread by where it is (Thread.Key), and a thread seen again keeps its id
//	closes    only on evidence the close records (§36.9), or the person's Finish or Drop; never by an agent's word, a
//	          run's or a session's end, or age
//	again     a thread the person dropped is not filed again while what it names stays as it was (its tip, stash or
//	          uncommitted state); new commits on that branch open a new thread
//
// The body's numbers are question thr-thread-record-end-check-thread-body's recommendation (QD-451's order written). A
// Thread is a value: copies are taken where one is kept.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// What a thread is at the top: question, work or problem (§36.5).
type ThreadKind uint32

const (
	ThreadKindQuestion ThreadKind = 1
	ThreadKindWork     ThreadKind = 2
	ThreadKindProblem  ThreadKind = 3
	// Reserved by QD-1960. An editor draft is work, with what 26.
	ThreadKindDraft ThreadKind = 4
)

// What a thread names within its kind (§36.6, §36.7).
type ThreadWhat uint32

const (
	// an ask_person question still waiting when its run ended
	ThreadWhatAsked ThreadWhat = 1
	// a question to the person in the run's last message
	ThreadWhatProse ThreadWhat = 2
	// the person's own ask the result left unanswered
	ThreadWhatAsk ThreadWhat = 3
	// the redactor's question about a value it found (§37.7)
	ThreadWhatRedacted ThreadWhat = 4
	// a template's finding its agent left for the person, with yes or no (§41.11, §41.18)
	ThreadWhatFinding ThreadWhat = 5

	// uncommitted changes, staged or not, and untracked files git does not ignore
	ThreadWhatUncommitted ThreadWhat = 10
	// commits that no remote ref holds
	ThreadWhatUnpushed ThreadWhat = 11
	// the person's branch whose commits are not in the default branch, pushed
	ThreadWhatUnmerged ThreadWhat = 12
	// a worktree holding any of these
	ThreadWhatWorktree ThreadWhat = 13
	// a stash
	ThreadWhatStash ThreadWhat = 14
	// an open pull request, read through the person's connection to the host
	ThreadWhatPullRequest ThreadWhat = 15
	// a repository the check could not read, filed unverified (§36.10)
	ThreadWhatUnreadable ThreadWhat = 16
	// work a jj repository keeps in no git ref (DESIGN-THIRD-PASS.md 52.5): a change that no remote ref holds, or a
	// workspace's files that jj has not recorded in one
	ThreadWhatChange ThreadWhat = 17

	// the Harness's own leftovers (§36.7's harness row)
	ThreadWhatLaterList   ThreadWhat = 20
	ThreadWhatParkedCall  ThreadWhat = 21
	ThreadWhatJobResult   ThreadWhat = 22
	ThreadWhatCheckpoint  ThreadWhat = 23
	ThreadWhatChildBranch ThreadWhat = 24
	// a workspace's unsaved work, pushed to ur/<run>/open before its removal
	ThreadWhatWorkspace ThreadWhat = 25
	// The person's editor draft. The document itself stays separately sealed (§39.16, QD-1960).
	ThreadWhatEditorDraft ThreadWhat = 26
)

// A thread's state (§36.5's states).
type ThreadState uint32

const (
	ThreadStateOpen ThreadState = 1
	// while Finish's run works, or a pull request it opened waits
	ThreadStateFinishing ThreadState = 2
	ThreadStateFinished  ThreadState = 3
	ThreadStateDropped   ThreadState = 4
	// a pull request closed unmerged, or a branch deleted with its commits nowhere else: open until the person
	// confirms it with Drop or brings it back with Finish (§36.9's gone)
	ThreadStateGoneUnmerged ThreadState = 5
)

// Whether the state is counted: open, finishing or gone unmerged (§36.11's indicator).
func (self ThreadState) Counted() bool {
	return self == ThreadStateOpen || self == ThreadStateFinishing || self == ThreadStateGoneUnmerged
}

// Who a thread waits on (§36.5's waits on): only threads that wait on the person age.
type ThreadWaitsOn uint32

const (
	ThreadWaitsOnPerson   ThreadWaitsOn = 1
	ThreadWaitsOnReviewer ThreadWaitsOn = 2
	ThreadWaitsOnCi       ThreadWaitsOn = 3
	ThreadWaitsOnUpstream ThreadWaitsOn = 4
)

// Where a thread came from (§36.8's whose).
type ThreadSourceKind uint32

const (
	ThreadSourceRun     ThreadSourceKind = 1
	ThreadSourceSession ThreadSourceKind = 2
	ThreadSourceFolder  ThreadSourceKind = 3
)

// Who closed a thread (§36.9).
type ThreadCloser uint32

const (
	ThreadCloserPerson      ThreadCloser = 1
	ThreadCloserAgent       ThreadCloser = 2
	ThreadCloserEvidence    ThreadCloser = 3
	ThreadCloserSomeoneElse ThreadCloser = 4
	ThreadCloserBot         ThreadCloser = 5
	ThreadCloserUnknown     ThreadCloser = 6
)

// What a close rests on (§36.9's evidence, §36.7's merged).
type ThreadEvidence uint32

const (
	ThreadEvidenceAnswer      ThreadEvidence = 1
	ThreadEvidenceWithdrawn   ThreadEvidence = 2
	ThreadEvidenceNextMessage ThreadEvidence = 3
	// (a) its commits are reachable from the default branch
	ThreadEvidenceReachable ThreadEvidence = 4
	// (b) the host reports a merged pull request whose head is the branch or its tip
	ThreadEvidenceMergedPullRequest ThreadEvidence = 5
	// (c) each of its commits is patch-equivalent to one in the default branch
	ThreadEvidencePatchIds ThreadEvidence = 6
	// (d) the patch id of its whole diff from its merge base matches a commit in the default branch
	ThreadEvidenceDiffPatchId ThreadEvidence = 7
	ThreadEvidencePushed      ThreadEvidence = 8
	// the Harness's leftover settled: a parked call decided, a job's result read, a later list's items done
	ThreadEvidenceSettled  ThreadEvidence = 9
	ThreadEvidenceDropped  ThreadEvidence = 10
	ThreadEvidenceFinished ThreadEvidence = 11
	// the state it named is gone with no merge to show for it: uncommitted changes since committed or discarded, a stash
	// applied or dropped, a worktree cleared or removed, a repository that reads again (QD-1929)
	ThreadEvidenceCleared ThreadEvidence = 12
	// the person dropped it as never open, a false filing of the check that found it (§36.17)
	ThreadEvidenceNotOpen ThreadEvidence = 13
	// of a waiting action that was dropped on another device: the one that asked for it says that nothing runs it any
	// more, or that it had started before
	ThreadEvidenceTakenBack ThreadEvidence = 14
	ThreadEvidenceStarted   ThreadEvidence = 15
)

var (
	// A thread, or a filing of one, that breaks §36.5's or §7.5's rules: nothing was written.
	ErrThreadInvalid = errors.New("open thread invalid")
	// No such thread in the person's vault.
	ErrThreadNotFound = errors.New("open thread not found")
)

// Where a thread came from: a run, an attached session or a folder the person added, with the device, the harness
// and the model.
type ThreadSource struct {
	Kind      ThreadSourceKind
	RunId     *Id
	Session   string
	Folder    string
	SidecarId *Id
	Harness   string
	Model     string
	AgentId   *Id
}

// Where what a thread names is: names, counts and commit ids, never a file's contents (§36.18).
type ThreadWhere struct {
	// its folder, or its ur:// path
	Repository  string
	Branch      string
	Paths       []string
	PullRequest string
	// a question's call or message id, a stash's message, or a jj change's id
	Message string
	// the tip, stash or HEAD the thread names
	Oid *EvsGitOid
	// commits or changed files
	Count    uint32
	Worktree string
	// a worktree under a temporary folder
	AtRisk bool
	// when the remote-tracking refs it was judged by were last written, Unix milliseconds, where the host was not
	// read; 0 where it was
	RefsReadMillis int64
	// SHA-256 of uncommitted state for §36.9's again, or a problem's tool call identity (QD-1997).
	Fingerprint []byte
	// the requests a parked call waited on, the newest last: the person's Drop takes them back, after a restart too
	ApprovalIds []Id
}

// A thread's close: who, when and the evidence.
type ThreadClose struct {
	By       ThreadCloser
	AtMillis int64
	Evidence ThreadEvidence
	Text     string
	// the host's name for who closed it, else empty
	Who string
}

// One open thread, as its newest version holds it (§36.5's fields).
type Thread struct {
	Id             Id
	Kind           ThreadKind
	What           ThreadWhat
	Source         ThreadSource
	Title          string
	Why            string
	Next           string
	Where          ThreadWhere
	OpenedMillis   int64
	ActivityMillis int64
	SeenMillis     int64
	State          ThreadState
	// who closed it, when, and the evidence; for gone unmerged, who closed the pull request or deleted the branch
	// where the host says, the thread staying counted
	Close   *ThreadClose
	WaitsOn ThreadWaitsOn
	// for a question, the choice the agent takes meanwhile (§7.5's thread_file)
	DefaultChoice string
	// the end check found it, and the agent did not file it (§36.10)
	Found bool
	// the check could not decide it (§36.10)
	Unverified bool
	// when the person dropped it from a device that does not hold its folder, the drop waiting for the one that does
	// (§36.13's who, K-99), Unix milliseconds; 0 for none
	DropMillis int64
}

// A deep copy.
func (self *Thread) Clone() *Thread {
	copied := *self
	if self.Source.RunId != nil {
		runId := *self.Source.RunId
		copied.Source.RunId = &runId
	}
	if self.Source.SidecarId != nil {
		sidecarId := *self.Source.SidecarId
		copied.Source.SidecarId = &sidecarId
	}
	if self.Source.AgentId != nil {
		agentId := *self.Source.AgentId
		copied.Source.AgentId = &agentId
	}
	copied.Where.Paths = slices.Clone(self.Where.Paths)
	if self.Where.Oid != nil {
		oid := *self.Where.Oid
		copied.Where.Oid = &oid
	}
	copied.Where.Fingerprint = bytes.Clone(self.Where.Fingerprint)
	copied.Where.ApprovalIds = slices.Clone(self.Where.ApprovalIds)
	if self.Close != nil {
		close := *self.Close
		copied.Close = &close
	}
	return &copied
}

// One thread for one thing (§36.5's one): what a filing and a finding of the same thing share. A branch is one
// thread whatever its state, unpushed or pushed and unmerged; a stash is its commit; a question its call or its text.
func (self *Thread) Key() string {
	normal := func(text string) string {
		return strings.ToLower(strings.Join(strings.Fields(text), " "))
	}
	run := ""
	if self.Source.RunId != nil {
		run = self.Source.RunId.String()
	} else if self.Source.Kind == ThreadSourceSession {
		run = fmt.Sprintf("session|%s|%s", self.Source.Harness, self.Source.Session)
	}
	where := &self.Where
	switch self.Kind {
	case ThreadKindProblem:
		return fmt.Sprintf("problem|%s|%s", where.Message, normal(self.Title))
	case ThreadKindQuestion:
		if self.What == ThreadWhatRedacted {
			return "redacted|" + self.Id.String()
		}
		if self.What == ThreadWhatAsk {
			text := where.Message
			if text == "" {
				text = self.Title
			}
			return fmt.Sprintf("ask|%s|%s", run, normal(text))
		}
		if where.Message != "" {
			return fmt.Sprintf("question|%s|%s", run, where.Message)
		}
		return fmt.Sprintf("question|%s|%s", run, normal(strings.TrimRight(self.Title, " ?.!")))
	case ThreadKindWork:
		repository := threadRepositoryKey(where.Repository)
		switch self.What {
		case ThreadWhatUnpushed, ThreadWhatUnmerged, ThreadWhatChildBranch:
			if where.Branch != "" {
				return fmt.Sprintf("work|%s|branch|%s", repository, where.Branch)
			}
		case ThreadWhatUncommitted:
			return fmt.Sprintf("work|%s|uncommitted|%s", repository, where.Worktree)
		case ThreadWhatWorktree:
			return fmt.Sprintf("work|%s|worktree|%s", repository, where.Worktree)
		case ThreadWhatStash:
			if where.Oid != nil {
				return fmt.Sprintf("work|%s|stash|%s", repository, where.Oid)
			}
		case ThreadWhatChange:
			return fmt.Sprintf("work|%s|change|%s|%s", repository, where.Message, threadChangeFolder(where))
		case ThreadWhatPullRequest:
			// a pull request and its branch are one thing, whichever a scan met first
			if where.Branch != "" {
				return fmt.Sprintf("work|%s|branch|%s", repository, where.Branch)
			}
			return fmt.Sprintf("work|%s|pull|%s", repository, where.PullRequest)
		case ThreadWhatUnreadable:
			return fmt.Sprintf("work|%s|unreadable", repository)
		case ThreadWhatEditorDraft:
			return fmt.Sprintf("editor|%x", self.Id[:])
		case ThreadWhatWorkspace:
			return fmt.Sprintf("workspace|%s|%s|%s", run, repository, where.Branch)
		case ThreadWhatLaterList, ThreadWhatParkedCall, ThreadWhatJobResult, ThreadWhatCheckpoint:
			return fmt.Sprintf("work|%s|%d|%s|%s", run, self.What, where.Message, where.Branch)
		}
		if where.Branch != "" {
			return fmt.Sprintf("work|%s|branch|%s", repository, where.Branch)
		}
		return fmt.Sprintf("work|%s|%d|%s|%s", repository, self.What, run, normal(self.Title))
	}
	return fmt.Sprintf("%d|%d|%s|%s", self.Kind, self.What, run, normal(self.Title))
}

// A repository's name as threads match it: a folder without its trailing separator, an ur:// path as written.
func threadRepositoryKey(repository string) string {
	return strings.TrimRight(repository, "/")
}

// The workspace a jj finding is of, "" for a change's, which a workspace may hold today and another tomorrow.
func threadChangeFolder(where *ThreadWhere) string {
	if where.Message != "" {
		return ""
	}
	return where.Worktree
}

// Whether the thing a dropped thread named stands as it was when it was dropped (§36.9's again): the same tip, stash
// or uncommitted state. A thread with neither oid nor fingerprint stands as it was by its key alone.
func (self *Thread) sameStateAs(other *Thread) bool {
	// Two reports can describe the same dropped problem even when their calls differ.
	if self.Kind != ThreadKindProblem && !bytes.Equal(self.Where.Fingerprint, other.Where.Fingerprint) {
		return false
	}
	if self.Where.Oid == nil || other.Where.Oid == nil {
		return self.Where.Oid == other.Where.Oid
	}
	return *self.Where.Oid == *other.Where.Oid
}

// How long the thread has waited on the person (§36.11): from its last activity, and only while it waits on the person
// and is counted; zero otherwise.
func (self *Thread) Age(now time.Time) time.Duration {
	if !self.State.Counted() || self.WaitsOn != ThreadWaitsOnPerson || self.ActivityMillis == 0 {
		return 0
	}
	return max(now.Sub(time.UnixMilli(self.ActivityMillis)), 0)
}

// Whether its age turns it amber: past the settings' AmberAfter waiting on the person (Q-THR-8, Q-THR-12). The color
// closes nothing.
func (self *Thread) Amber(now time.Time, settings *ThreadSettings) bool {
	return settings.AmberAfter < self.Age(now)
}

// §36's limits and timings. Tunables, set only by DefaultThreadSettings.
type ThreadSettings struct {
	// A title's most characters: 120 (§36.5). The agent's where it filed the thread, else the Harness's own.
	TitleMaxCharCount int
	// Why's most characters: 300 (§36.5).
	WhyMaxCharCount int
	// The next step's most characters: 120, "a few words" (§36.5).
	NextMaxCharCount int
	// A question's default's most characters: 300, as an ask_person choice's description and label together.
	DefaultMaxCharCount int
	// A where field's most characters, a repository, branch, path, pull request or message: 1024.
	WhereMaxCharCount int
	// The most paths a thread names: 64; a change past it is named by its count alone.
	PathMaxCount int
	// The most threads one thread_file call files: 20 (§7.5).
	FileMaxCount int
	// The most accepted problem reports across the run's agents, including closed threads (§42.15).
	ProblemMaxCount int
	// The most threads threads_list answers: 200; the rest are counted.
	ListMaxCount int
	// The newest open pulls to include from the repository connection (§36.14).
	ContextPullCount int
	// The longest a scan waits for a repository's host before it goes by the last fetch: 20 seconds.
	HostReadTimeout time.Duration
	// A page of a host's lists: 50, the most Forgejo gives.
	HostPageCount int
	// The most pages of branch heads a scan reads: 20. Past them the remote-tracking refs stand for the rest.
	HostHeadPageCount int
	// The most pages of pull requests a scan reads, the last changed first: 2.
	HostPullPageCount int
	// The most open pull requests whose reviews and checks a scan asks about: 20.
	HostOpenPullCount int
	// The longest an agent's start waits for the open threads it gets as context (§36.14): 5 seconds. Past it the agent
	// starts without them.
	OpeningWait time.Duration
	// The open pull requests whose changed paths a session's start reads at once: 5, so 20 are read well within
	// OpeningWait.
	ContextPullParallel int
	// How often a thread seen again by a scan writes a version only for its seen time: a day.
	SeenRefresh time.Duration
	// How long a waiting review gathers what the person's other devices wrote before it reads again: 2 seconds. A run at
	// work sends many batches, and a review reads the whole vault.
	ArrivalDelay time.Duration
	// How long a thread closed on evidence stays under the review's Recently closed: 7 days (§36.9's seen).
	RecentlyClosed time.Duration
	// How long a dropped thread stays restorable under Dropped, and how far back threads_list marks one dropped: 30
	// days (§36.9, §36.14).
	DroppedKept time.Duration
	// How long a thread waits on the person before its age turns amber: 7 days, which no study supports in particular
	// and the bench may tune (§36.11, Q-THR-8).
	AmberAfter time.Duration
	// How long a new thread waits before its first weekly digest entry, one day (§36.15).
	DigestAfter time.Duration
	// How soon a weekly check that failed is tried again: an app's storage may only just be opening, and a browser's page
	// is not open for long. Each further failure doubles it, up to FolderInterval.
	DigestRetryDelay time.Duration
	// How deep an added folder's repositories are found: 4 levels (§36.8's adding).
	FolderDepth int
	// How often an added folder is scanned while the device is in use: 15 minutes (§36.8's when).
	FolderInterval time.Duration
	// How soon the added folders' registrations are read again where the device's store was closed to them: 1 minute.
	FolderRetry time.Duration
	// How long a state in an added folder must stand unchanged before it is filed: an hour (§36.8's when).
	FolderStable time.Duration
	// How long an attached session idles before its folder is scanned: an hour (§36.8's sessions).
	SessionIdle time.Duration
	// How long a Finish's sheet waits for the run that holds the repository's session to give it back, before the sheet
	// says that the session is still at other work: 5 seconds.
	SessionReleaseWait time.Duration
	// Bound on pending session notifications while the scanner is busy reading a repository.
	SessionQueueCount int
	// The prose check's openings, lowercased: a sentence of the last paragraph put to the person, ending with a
	// question mark and opening with one, is a question (§36.6's prose; the bench keeps the list, §33.12, tuned for
	// precision, Q-THR-9).
	ProseOpenings []string
	// The last paragraph's most characters the prose check reads: 4096.
	ProseParagraphCharCount int
	// The longest the end check takes at a run's end before it files what it read and lets the run end: 2 minutes.
	EndCheckTimeout time.Duration
	// How long the reads of the threads a run waits on, at its end or before the answer to the person's next message,
	// wait together for the vault before they go by the threads this device holds (D-PAR-10): 2 s.
	RunSyncTimeout time.Duration
	// Independent repositories checked at once during one Finish all.
	FinishParallel int
	// Total buffered archive contents, beyond which Drop refuses without removing anything.
	ArchiveByteCount int64
	// What an enclave's answer about a thread's work holds beside the work itself: 64 KiB.
	ContainerReplyByteCount int64
	// The most of such a request or answer one line of the link to the enclave carries: 4 MiB, which base64 grows by a
	// third and which HarnessSettings.RpcLineByteCount must hold.
	ContainerPartByteCount int
	// The longest one such request takes, the link's dial included, before the enclave counts as out of reach: 5
	// minutes.
	ContainerWorkTimeout time.Duration
	// The longest a Finish waits, once the merge is published and its thread closed, for the enclave that held the branch
	// to fetch the merge and look at the repository again: 30 seconds. Its next end check does what it did not.
	ContainerSettleTimeout time.Duration
	// The scan's bounds (thread_scan.go).
	Scan *ThreadScanSettings
}

// §36's defaults.
func DefaultThreadSettings() *ThreadSettings {
	return &ThreadSettings{
		TitleMaxCharCount:   120,
		WhyMaxCharCount:     300,
		NextMaxCharCount:    120,
		DefaultMaxCharCount: 300,
		WhereMaxCharCount:   1024,
		PathMaxCount:        64,
		FileMaxCount:        20,
		ProblemMaxCount:     5,
		ListMaxCount:        200,
		ContextPullCount:    20,
		HostReadTimeout:     20 * time.Second,
		HostPageCount:       50,
		HostHeadPageCount:   20,
		HostPullPageCount:   2,
		HostOpenPullCount:   20,
		OpeningWait:         5 * time.Second,
		ContextPullParallel: 5,
		SeenRefresh:         24 * time.Hour,
		ArrivalDelay:        2 * time.Second,
		RecentlyClosed:      7 * 24 * time.Hour,
		DroppedKept:         30 * 24 * time.Hour,
		AmberAfter:          7 * 24 * time.Hour,
		DigestAfter:         24 * time.Hour,
		DigestRetryDelay:    5 * time.Second,
		FolderDepth:         4,
		FolderInterval:      15 * time.Minute,
		FolderStable:        time.Hour,
		SessionIdle:         time.Hour,
		SessionReleaseWait:  5 * time.Second,
		FolderRetry:         time.Minute,
		SessionQueueCount:   128,
		ProseOpenings: []string{
			"should i", "shall i", "want me to", "do you want", "would you like", "do you want me to",
			"would you prefer", "should we", "shall we", "can you confirm", "could you confirm", "which do you prefer",
			"which would you prefer", "let me know if you want", "do you need me to",
		},
		ProseParagraphCharCount: 4096,
		EndCheckTimeout:         2 * time.Minute,
		RunSyncTimeout:          2 * time.Second,
		FinishParallel:          4,
		ArchiveByteCount:        128 * 1024 * 1024,
		ContainerReplyByteCount: 64 * 1024,
		ContainerPartByteCount:  4 * 1024 * 1024,
		ContainerWorkTimeout:    5 * time.Minute,
		ContainerSettleTimeout:  30 * time.Second,
		Scan:                    DefaultThreadScanSettings(),
	}
}

// The settings, the defaults where none were given.
func threadSettingsOr(settings *ThreadSettings) *ThreadSettings {
	if settings == nil {
		return DefaultThreadSettings()
	}
	return settings
}

// The most requests a parked call's thread names, the newest kept: a call whose effect changes asks anew each time.
const threadApprovalMaxCount = 32

// The requests in held and then in more, each once, the oldest dropped past the bound.
func threadApprovalIds(held []Id, more []Id) []Id {
	approvalIds := slices.Clone(held)
	for _, approvalId := range more {
		if approvalId != (Id{}) && !slices.Contains(approvalIds, approvalId) {
			approvalIds = append(approvalIds, approvalId)
		}
	}
	return approvalIds[max(0, len(approvalIds)-threadApprovalMaxCount):]
}

// Holds text to its bound in characters and to printable text: no control character but a tab, and valid UTF-8.
func threadTextValid(text string, maxCharCount int) bool {
	if !utf8.ValidString(text) || maxCharCount < utf8.RuneCountInString(text) {
		return false
	}
	for _, r := range text {
		if r != '\t' && (r < 0x20 || r == 0x7f || (0x80 <= r && r < 0xa0)) {
			return false
		}
	}
	return true
}

// Cuts text to its bound in characters, ellipsis included, control characters as spaces: the Harness's own titles.
func threadTextCut(text string, maxCharCount int) string {
	text = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (0x80 <= r && r < 0xa0) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(text, "?"))
	text = strings.Join(strings.Fields(text), " ")
	if utf8.RuneCountInString(text) <= maxCharCount {
		return text
	}
	if maxCharCount < 1 {
		return ""
	}
	runes := []rune(text)
	return string(runes[:maxCharCount-1]) + "…"
}

// The id names the separately sealed draft. No file content, diff, git state or agent report belongs here.
func (self *Thread) isEditorDraft() bool {
	where := &self.Where
	return self.Id != (Id{}) && self.Kind == ThreadKindWork && self.What == ThreadWhatEditorDraft &&
		self.Source.AgentId == nil && self.Source.RunId == nil && !self.Found &&
		self.Why == "" && self.Next == "" && self.DefaultChoice == "" && len(where.Paths) == 1 &&
		where.Paths[0] != "" && where.Message == "" && where.PullRequest == "" && where.Oid == nil &&
		where.Count == 0 && len(where.Fingerprint) == 0 && where.RefsReadMillis == 0 && !where.AtRisk
}

// Holds the thread to §36.5's rules before it is written.
func (self *Thread) validate(settings *ThreadSettings) error {
	refused := func(what string) error {
		return fmt.Errorf("%w: %s", ErrThreadInvalid, what)
	}
	switch self.Kind {
	case ThreadKindQuestion, ThreadKindWork, ThreadKindProblem:
	default:
		return refused("an unknown kind")
	}
	if self.What == ThreadWhatEditorDraft && !self.isEditorDraft() {
		return refused("an editor draft needs a single target and no agent report")
	}
	if self.Kind == ThreadKindProblem && (self.Source.RunId == nil || self.Close != nil && self.Close.By != ThreadCloserPerson) {
		return refused("only the person may close a reported problem")
	}
	switch self.State {
	case ThreadStateOpen, ThreadStateFinishing, ThreadStateFinished, ThreadStateDropped, ThreadStateGoneUnmerged:
	default:
		return refused("an unknown state")
	}
	switch self.WaitsOn {
	case ThreadWaitsOnPerson, ThreadWaitsOnReviewer, ThreadWaitsOnCi, ThreadWaitsOnUpstream:
	default:
		return refused("waits on no one")
	}
	if self.Id == (Id{}) || self.Title == "" {
		return refused("no id or no title")
	}
	if !threadTextValid(self.Title, settings.TitleMaxCharCount) || !threadTextValid(self.Why, settings.WhyMaxCharCount) ||
		!threadTextValid(self.Next, settings.NextMaxCharCount) || !threadTextValid(self.DefaultChoice, settings.DefaultMaxCharCount) {
		return refused("a title, why, next step or default past its bound, or not printable")
	}
	where := &self.Where
	for _, text := range []string{where.Repository, where.Branch, where.PullRequest, where.Message, where.Worktree} {
		if !threadTextValid(text, settings.WhereMaxCharCount) {
			return refused("a where past its bound, or not printable")
		}
	}
	if settings.PathMaxCount < len(where.Paths) {
		return refused("too many paths")
	}
	for _, path := range where.Paths {
		if path == "" || !threadTextValid(path, settings.WhereMaxCharCount) {
			return refused("a path past its bound, or not printable")
		}
	}
	if len(where.Fingerprint) != 0 && len(where.Fingerprint) != sha256.Size {
		return refused("a fingerprint that is no SHA-256")
	}
	if len(where.ApprovalIds) != 0 && self.What != ThreadWhatParkedCall || threadApprovalMaxCount < len(where.ApprovalIds) {
		return refused("requests that are no parked call's, or too many")
	}
	switch {
	case (self.State == ThreadStateFinished || self.State == ThreadStateDropped) && self.Close == nil:
		return refused("a closed state without its close")
	case (self.State == ThreadStateOpen || self.State == ThreadStateFinishing) && self.Close != nil:
		return refused("a close on a thread still open")
	case self.DropMillis != 0 && (self.DropMillis < 0 || self.State != ThreadStateOpen || self.Kind != ThreadKindWork || self.Source.SidecarId == nil):
		return refused("a waiting drop of anything but open work a device holds")
	}
	if self.Close != nil && (self.Close.By < ThreadCloserPerson || ThreadCloserUnknown < self.Close.By ||
		self.Close.AtMillis == 0 || !threadTextValid(self.Close.Text, settings.WhyMaxCharCount) ||
		!threadTextValid(self.Close.Who, settings.WhereMaxCharCount)) {
		return refused("a close without who, when or a printable evidence")
	}
	return nil
}

// The body of a version of thread, naming replaces, the entry it replaces (nil for the first), and joins, those it settles
// beside it.
func threadBodyOf(thread *Thread, replaces *Id, joins ...Id) *protocol.ThreadBody {
	body := &protocol.ThreadBody{
		ThreadId: bytes.Clone(thread.Id[:]),
		Kind:     uint32(thread.Kind),
		What:     uint32(thread.What),
		Source: &protocol.ThreadSource{
			Kind:    uint32(thread.Source.Kind),
			Session: thread.Source.Session,
			Folder:  thread.Source.Folder,
			Harness: thread.Source.Harness,
			Model:   thread.Source.Model,
		},
		Title: thread.Title,
		Why:   thread.Why,
		Next:  thread.Next,
		Where: &protocol.ThreadWhere{
			Repository:  thread.Where.Repository,
			Branch:      thread.Where.Branch,
			Paths:       slices.Clone(thread.Where.Paths),
			PullRequest: thread.Where.PullRequest,
			Message:     thread.Where.Message,
			Count:       thread.Where.Count,
			Worktree:    thread.Where.Worktree,
			AtRisk:      thread.Where.AtRisk,
			RefsReadMs:  thread.Where.RefsReadMillis,
			Fingerprint: bytes.Clone(thread.Where.Fingerprint),
		},
		OpenedMs:      thread.OpenedMillis,
		ActivityMs:    thread.ActivityMillis,
		SeenMs:        thread.SeenMillis,
		State:         uint32(thread.State),
		WaitsOn:       uint32(thread.WaitsOn),
		DefaultChoice: thread.DefaultChoice,
		Found:         thread.Found,
		Unverified:    thread.Unverified,
		DropMs:        thread.DropMillis,
	}
	if replaces != nil {
		body.Replaces = bytes.Clone(replaces[:])
	}
	for _, join := range joins {
		body.Joins = append(body.Joins, bytes.Clone(join[:]))
	}
	if thread.Source.RunId != nil {
		body.Source.RunId = bytes.Clone(thread.Source.RunId[:])
	}
	if thread.Source.SidecarId != nil {
		body.Source.SidecarId = bytes.Clone(thread.Source.SidecarId[:])
	}
	if thread.Source.AgentId != nil {
		body.Source.AgentId = bytes.Clone(thread.Source.AgentId[:])
	}
	if thread.Where.Oid != nil {
		body.Where.Oid = bytes.Clone(thread.Where.Oid[:])
	}
	for _, approvalId := range thread.Where.ApprovalIds {
		body.Where.ApprovalIds = append(body.Where.ApprovalIds, bytes.Clone(approvalId[:]))
	}
	if thread.Close != nil {
		body.Close = &protocol.ThreadClose{
			By: uint32(thread.Close.By), AtMs: thread.Close.AtMillis, Evidence: uint32(thread.Close.Evidence),
			Text: thread.Close.Text, Who: thread.Close.Who,
		}
	}
	return body
}

// The entries a version's body settles beside the one it replaces.
func threadJoinsOf(body *protocol.ThreadBody) []Id {
	var joins []Id
	for _, join := range body.GetJoins() {
		if len(join) == len(Id{}) {
			joins = append(joins, Id(join))
		}
	}
	return joins
}

// The thread a version's body holds, and the entry it replaces: refused where the body breaks §36.5's rules, so a
// version this build cannot read is never shown as a thread it is not.
func threadFromBody(body *protocol.ThreadBody, settings *ThreadSettings) (*Thread, *Id, error) {
	refused := func(what string) error {
		return fmt.Errorf("%w: %s", ErrThreadInvalid, what)
	}
	optionalId := func(value []byte) (*Id, bool) {
		if len(value) == 0 {
			return nil, true
		}
		if len(value) != len(Id{}) {
			return nil, false
		}
		id := Id(value)
		return &id, true
	}
	if len(body.GetThreadId()) != len(Id{}) {
		return nil, nil, refused("a thread id that is no id")
	}
	replaces, ok := optionalId(body.GetReplaces())
	if !ok {
		return nil, nil, refused("a replaced entry that is no id")
	}
	if joins := threadJoinsOf(body); len(joins) != len(body.GetJoins()) || replaces == nil && len(joins) != 0 {
		return nil, nil, refused("a joined entry that is no id, or joins no version")
	}
	source := body.GetSource()
	where := body.GetWhere()
	thread := &Thread{
		Id:   Id(body.GetThreadId()),
		Kind: ThreadKind(body.GetKind()),
		What: ThreadWhat(body.GetWhat()),
		Source: ThreadSource{
			Kind: ThreadSourceKind(source.GetKind()), Session: source.GetSession(), Folder: source.GetFolder(),
			Harness: source.GetHarness(), Model: source.GetModel(),
		},
		Title: body.GetTitle(),
		Why:   body.GetWhy(),
		Next:  body.GetNext(),
		Where: ThreadWhere{
			Repository: where.GetRepository(), Branch: where.GetBranch(), Paths: slices.Clone(where.GetPaths()),
			PullRequest: where.GetPullRequest(), Message: where.GetMessage(), Count: where.GetCount(),
			Worktree: where.GetWorktree(), AtRisk: where.GetAtRisk(), RefsReadMillis: where.GetRefsReadMs(),
			Fingerprint: bytes.Clone(where.GetFingerprint()),
		},
		OpenedMillis:   body.GetOpenedMs(),
		ActivityMillis: body.GetActivityMs(),
		SeenMillis:     body.GetSeenMs(),
		State:          ThreadState(body.GetState()),
		WaitsOn:        ThreadWaitsOn(body.GetWaitsOn()),
		DefaultChoice:  body.GetDefaultChoice(),
		Found:          body.GetFound(),
		Unverified:     body.GetUnverified(),
		DropMillis:     body.GetDropMs(),
	}
	for _, field := range []struct {
		value []byte
		into  **Id
	}{
		{value: source.GetRunId(), into: &thread.Source.RunId},
		{value: source.GetSidecarId(), into: &thread.Source.SidecarId},
		{value: source.GetAgentId(), into: &thread.Source.AgentId},
	} {
		id, ok := optionalId(field.value)
		if !ok {
			return nil, nil, refused("a source id that is no id")
		}
		*field.into = id
	}
	if oid := where.GetOid(); len(oid) != 0 {
		if len(oid) != len(EvsGitOid{}) {
			return nil, nil, refused("an oid that is no oid")
		}
		value := EvsGitOid(oid)
		thread.Where.Oid = &value
	}
	for _, value := range where.GetApprovalIds() {
		approvalId, ok := optionalId(value)
		if !ok || approvalId == nil {
			return nil, nil, refused("a request's id that is no id")
		}
		thread.Where.ApprovalIds = append(thread.Where.ApprovalIds, *approvalId)
	}
	if close := body.GetClose(); close != nil {
		thread.Close = &ThreadClose{
			By: ThreadCloser(close.GetBy()), AtMillis: close.GetAtMs(), Evidence: ThreadEvidence(close.GetEvidence()),
			Text: close.GetText(), Who: close.GetWho(),
		}
	}
	if err := thread.validate(settings); err != nil {
		return nil, nil, err
	}
	return thread, replaces, nil
}
