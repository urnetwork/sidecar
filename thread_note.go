//go:build !ios_extension && !sidecar_http

// What a Finish, Drop or Restore preview says beyond its plan, its losses and its answers, as facts an app puts in the
// person's own words (DESIGN-UI.md's T36 and T37). Lines says the same in English for the terminal.
package sidecar

import (
	"fmt"
	"time"
)

const (
	// the run goes on with Text
	ThreadNoteContinue = "continue_run"
	// a question's default, Text, is in effect already
	ThreadNoteDefaultStands = "default_stands"
	// the question is dropped and its run does not go on; it can be restored for Count days
	ThreadNoteQuestionDropped = "question_dropped"
	// the problem is marked fixed for the Count runs that reported it
	ThreadNoteFixed = "fixed"
	// it is open again
	ThreadNoteReopened = "reopened"
	// it is open again, and its pull request stays as it is on its host
	ThreadNoteReopenedPull = "reopened_pull"
	// only the thread is dropped, no branch or file, or nothing of them is left; it can be restored for Count days
	ThreadNotePullDropped = "pull_dropped"
	// only the thread is dropped, and the work stays in jj; it can be restored for Count days
	ThreadNoteChangeDropped = "change_dropped"
	// the action is dropped and its request taken back: no later approval runs it, and nothing restores it
	ThreadNoteActionDropped = "action_dropped"
	// the pull request stays open and is closed on its host
	ThreadNotePullOpen = "pull_open"
	// the pull request, Text, stays open
	ThreadNotePullLeft = "pull_left"
	// closing the pull request, Text, is asked separately after the drop, and a restore cannot reopen it
	ThreadNotePullCloses = "pull_closes"
	// the drop waits for the device Text, whose own review comes first
	ThreadNoteDropWaits = "drop_waits"
	// everything but ignored files is archived first, for Count days, and only the device Text can restore it
	ThreadNoteArchived = "archived"
	// it is restored on the device Text, over no other work
	ThreadNoteRestores = "restores"
	// the archive takes Count bytes
	ThreadNoteArchiveBytes = "archive_bytes"
	// the repository is too large to archive whole: a restore needs the repository beside the archive
	ThreadNoteArchivePartial = "archive_partial"
	// a restore puts it back in the enclave Text, and only until that enclave is stopped
	ThreadNoteEnclaveEnds = "enclave_ends"
	// of many finished at once, this work, Text, stays open: its own review says why
	ThreadNoteStaysOpen = "stays_open"
	// the repository, Text, finishes without asking
	ThreadNoteStanding = "standing"
)

// Why a preview cannot be confirmed as it stands.
const (
	// no answer is chosen or typed yet
	ThreadBlockedAnswer = "answer"
	// its run is not open here
	ThreadBlockedNoSession = "no_session"
	// its run is not open here, or is at work
	ThreadBlockedRunBusy = "run_busy"
	// no harness with sidecar is open on the device Text, which holds the repository; "" where that device has no name here
	ThreadBlockedOpenHarness = "open_harness"
	// merge into the branch Text, or open a pull request
	ThreadBlockedPractice = "practice"
	// the request itself is decided first, ThreadPreview.Approval
	ThreadBlockedApproval = "approval"
	// it is on its way back, and the device Text goes on with it by itself
	ThreadBlockedReturning = "returning"
	// the enclave that holds it, Text, can't be reached
	ThreadBlockedEnclave = "enclave"
	// only the device Text restores it, which dropped it and holds its archive's key
	ThreadBlockedOtherDevice = "other_device"
	// its changes are on no branch of their own in the folder Text, so nothing can be merged yet
	ThreadBlockedNeedsBranch = "needs_branch"
	// this device can't publish it to the network, so the agent that left it in Text, in its own folder, merges it there
	ThreadBlockedAgentFolder = "agent_folder"
	// it changed since it was found, and its own review says how
	ThreadBlockedChanged = "changed"
	// its repository can't be read here now
	ThreadBlockedUnreadable = "unreadable"
	// other work is merged into the branch Text first
	ThreadBlockedOtherFirst = "other_first"
)

// One fact of a preview. Text is a name or words of others, never a sentence of ours.
type ThreadNote struct {
	Id    string `json:"id"`
	Text  string `json:"text,omitempty"`
	Count int64  `json:"count,omitempty"`
}

// Why a preview waits, and what for.
type ThreadBlock struct {
	Id   string `json:"id"`
	Text string `json:"text,omitempty"`
}

// The whole days a dropped thread is kept, for a note.
func threadKeptDays(kept time.Duration) int64 {
	return int64(kept / (24 * time.Hour))
}

// Says a fact once for the apps and once for the terminal.
func (self *ThreadPreview) note(note ThreadNote, lines ...string) {
	self.Notes = append(self.Notes, note)
	self.Lines = append(self.Lines, lines...)
}

// Holds the preview until what blocks it is settled.
func (self *ThreadPreview) block(id string, text string, words string) {
	self.BlockedBy = &ThreadBlock{Id: id, Text: text}
	self.Blocked = words
}

// See ThreadNoteFixed.
func (self *ThreadPreview) noteFixed(runCount int) {
	self.note(ThreadNote{Id: ThreadNoteFixed, Count: int64(runCount)}, fmt.Sprintf("Mark fixed for %d reporting runs", runCount))
}

// A changed file's state by name, for ThreadDropFile.Change. "ignored" is the other one: a file that no archive keeps.
func threadDropChange(state string) string {
	switch state {
	case "Untracked":
		return "untracked"
	case "Staged":
		return "staged"
	case "Unstaged":
		return "unstaged"
	case "Staged and unstaged":
		return "staged_unstaged"
	}
	return ""
}
