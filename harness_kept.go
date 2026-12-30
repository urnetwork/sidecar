//go:build !ios_extension && !sidecar_http

// The folders of sessions on this device that stay because work in them isn't saved, for "Left open" (DESIGN-COMPUTE §7.5;
// DESIGN-THIRD-PASS.md entry 6, §57; owner decisions 1169, 1177). Nothing removes one but the save of what is in it, or
// the person, who is told what goes with it.
//
//	list    each folder with its session, the time, and what of each repository isn't saved. It is of this device alone:
//	        no other one has the folder or can do anything about it
//	saves   what belongs into a repository of URnetwork is saved by the device itself, on the run's own branch, as soon
//	        as it can be: after a start, when the person looks, and again and again in between. Then the folder goes
//	push    commits of a repository on an outside host leave only by the person's yes, to the same card an agent's push
//	        has (kind 34, §57.8). Here it is the person who asks, so their yes on this device is the approval: the page is
//	        made from the host's refs, and the push is held to what they saw, as an agent's is. Only commits are sent. Where
//	        the host's branch has moved, they go there under another name, and nothing on the host is replaced
//	delete  takes the folder with everything in it, by an act the person confirmed on this device
//	count   how many there are, for Bot's indicator (T1; owner decision 1273). Where none was found and something that
//	        may be one couldn't be read, the list and the count are an error, never none: the person may wipe the device
//	        on their word
//
// The browser keeps nothing: its workspaces are memory.

package sidecar

import (
	"errors"
	"time"
)

// What can become of a kept repository's work.
const (
	// The device saves it by itself as soon as it can.
	HarnessKeptSaves = "saves"
	// The person may push it to its host.
	HarnessKeptPushes = "pushes"
	// It stays here until the person deletes it, or takes it elsewhere themselves.
	HarnessKeptStays = "stays"
)

var (
	// There is no such folder, or it is no longer kept.
	ErrHarnessKeptNotFound = errors.New("harness: nothing is kept under that name")
	// It is being saved, pushed or deleted.
	ErrHarnessKeptBusy = errors.New("harness: this folder is in use")
	// The repository isn't on the person's list of outside repositories.
	ErrHarnessKeptNotListed = errors.New("harness: this repository isn't on your list")
	// There is no commit in it that a push could send.
	ErrHarnessKeptNothing = errors.New("harness: there is nothing here to push")
	// What the push would do isn't what the person saw.
	ErrHarnessKeptChanged = errors.New("harness: the push has changed since it was shown")
	// Whether anything is kept can't be told. Without the reason, which may hold a path (I-13).
	ErrHarnessKeptUnread = errors.New("harness: the folders of sessions on this device can't be read")
)

// The codes of what a kept folder's acts refuse, besides those of git hosts (GitHostRefusal).
const (
	HarnessKeptCodeNotFound  = "not_found"
	HarnessKeptCodeBusy      = "busy"
	HarnessKeptCodeNotListed = "not_listed"
	HarnessKeptCodeNothing   = "nothing"
	HarnessKeptCodeChanged   = "changed"
	HarnessKeptCodeRefused   = "refused"
	HarnessKeptCodeUncertain = "uncertain"
)

// The first that matches an error. What a host says is an outsider's text, so it isn't in the sentence.
var harnessKeptRefusals = []gitRefusal{
	{err: ErrSidecarActMode, code: GitHostCodeUnconfirmed, message: "Only you can do this, not an agent."},
	{err: ErrHarnessKeptNotFound, code: HarnessKeptCodeNotFound, message: "This is no longer here."},
	{err: ErrHarnessKeptBusy, code: HarnessKeptCodeBusy, message: "This is in use right now. Try again in a moment."},
	{err: ErrHarnessKeptNotListed, code: HarnessKeptCodeNotListed, message: "This repository isn't on your list. Add it under Git and sign-ins first."},
	{err: ErrHarnessKeptNothing, code: HarnessKeptCodeNothing, message: "There is no commit here to push."},
	{err: ErrHarnessKeptChanged, code: HarnessKeptCodeChanged, message: "The host has changed since this was shown. Look at the push again."},
	{err: ErrGitHostRefused, code: HarnessKeptCodeRefused, message: "The host refused the push."},
	{err: ErrGitHostPushUncertain, code: HarnessKeptCodeUncertain, message: "The connection ended before the host answered. Push again to see whether it arrived."},
}

// err as a refusal of a kept folder's act, nil for one that is none.
func HarnessKeptRefusalOf(err error) *GitHostRefusal {
	if refusal := gitRefusalOf(harnessKeptRefusals, err); refusal != nil {
		return refusal
	}
	return GitHostRefusalOf(err)
}

// What this device keeps of sessions whose work isn't saved.
type HarnessKept struct {
	// The newest first.
	Folders []*HarnessKeptFolder `json:"folders"`
	// Whether the disk they are on has little room left. Nothing is removed for it.
	DiskLow bool `json:"disk_low,omitempty"`
}

// One session's folder.
type HarnessKeptFolder struct {
	// Its name on this device, for the acts, and where it stands, which helps a person on a computer alone.
	Id   string `json:"id"`
	Path string `json:"path"`
	// The session that left it, the zero ids and "" where that isn't known.
	RunId   Id     `json:"run_id"`
	AgentId Id     `json:"agent_id"`
	Name    string `json:"name"`
	KeptMs  int64  `json:"kept_ms"`
	// Whether it is from a network this device is no longer in, or not as the device it was: nothing of it can be saved
	// or pushed.
	Former bool `json:"former,omitempty"`
	// Whether something in it couldn't be read, so that there may be more than Repositories says.
	Unread bool `json:"unread,omitempty"`
	// Whether it is being saved, pushed or deleted now.
	Busy bool `json:"busy,omitempty"`
	// Those with work that isn't saved.
	Repositories []*HarnessKeptRepository `json:"repositories"`
}

// One repository in a folder.
type HarnessKeptRepository struct {
	// Its place in the folder, for a push, "." for the folder itself, or the folder of /evs that it is a run's own copy of.
	Directory string `json:"directory"`
	// The repository it is a clone of, as its remote names it, "" for one of its own; and the outside host, "" for a
	// repository in URnetwork.
	Remote string `json:"remote"`
	Host   string `json:"host"`
	// What isn't saved.
	CommitCount int `json:"commit_count"`
	FileCount   int `json:"file_count"`
	// HarnessKeptSaves, HarnessKeptPushes or HarnessKeptStays.
	Way string `json:"way"`
}

// The push of a kept repository's commits, for the person to look at.
type HarnessKeptPush struct {
	// What SendKeptPush is told, so that it sends this and nothing else.
	Digest string `json:"digest"`
	// The card, as an agent's push has it. Nil where the host has every commit already: there was nothing to ask.
	Page *ApprovalPage `json:"page"`
	// Whether the folder went, once everything in it was saved.
	Removed bool `json:"removed,omitempty"`
}

// How the device saves later what it couldn't as a session ended.
type HarnessKeptSettings struct {
	// The wait after a try that failed, doubled with each one after it.
	RetryFirst time.Duration
	RetryMax   time.Duration
	// The most one folder's try, or a push, may take.
	ActTimeout time.Duration
	// Less free space than this is little.
	DiskLowByteCount int64
}

// The settings used when none are given.
func DefaultHarnessKeptSettings() *HarnessKeptSettings {
	return &HarnessKeptSettings{RetryFirst: time.Minute, RetryMax: time.Hour, ActTimeout: 5 * time.Minute, DiskLowByteCount: 1024 * 1024 * 1024}
}

// The given settings, or the defaults when nil.
func harnessKeptSettingsOr(settings *HarnessKeptSettings) *HarnessKeptSettings {
	if settings == nil {
		return DefaultHarnessKeptSettings()
	}
	return settings
}

// The daemon's methods for them, private to the network's person, for ur and the desktop apps.
const (
	DaemonMethodKeptList = "kept.list"
	// How many kept.list has, without a look into them, so it can be asked often.
	DaemonMethodKeptCount  = "kept.count"
	DaemonMethodKeptDelete = "kept.delete"
	// Reads what a push would do, and does it.
	DaemonMethodKeptPush = "kept.push"
	DaemonMethodKeptSend = "kept.send"
)

// kept.*'s params: the folder's id, a push's repository in it, and the digest of what the person saw.
type DaemonKeptParams struct {
	Network   string `json:"network,omitempty"`
	Id        string `json:"id,omitempty"`
	Directory string `json:"directory,omitempty"`
	Digest    string `json:"digest,omitempty"`
}

// Every method's answer: the refusal, or what was asked for.
type DaemonKeptReply struct {
	Refusal *GitHostRefusal  `json:"refusal,omitempty"`
	Kept    *HarnessKept     `json:"kept,omitempty"`
	Push    *HarnessKeptPush `json:"push,omitempty"`
	// kept.count's.
	Count int `json:"count,omitempty"`
}
