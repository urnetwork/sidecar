//go:build !ios_extension && !sidecar_http

// The worktree's push journal (DESIGN-COMPUTE §13.4's push row; DESIGN-DETAILS 8.2.8's journal, which the local tier
// keeps per ref; GIT-M13-03): .git/ur/journal records every attempt of a push before its statement's first POST, and
// records intent, never truth. An outcome is read from the ref's history and nowhere else:
//
//	record    each attempt's push id, statement hash, base version and chain, old and new tips and time, written
//	          atomically and fsynced before the POST, so a kill between the POST and its answer leaves it here
//	answer    the push's own answer resolves its attempts. Refused by evs, they are dropped. Committed, they stay until the
//	          fetch after the push has the worktree's replay state past them, so where a kill, a full disk or a lost link
//	          comes between, the next push fetches its own commit first and isn't refused for a tip it doesn't know
//	resolve   the next fetch or push resolves what an answer did not (GitRepository.judgeJournal): the head read
//	          fresh; an attempt's push id at its base + 1, walked from its base chain, is committed (another statement
//	          hash under it alarms); the head past its base with another push there is dead, since the tip CAS lets it
//	          commit never; a head still at its base is pending, which status names, until the statement's own time
//	          bound (§11.8's 10 minutes, 30 for one in parts) and the client's JournalResolveMargin have passed and a
//	          head read after that still shows none, which is dead. An attempt whose base an import or a site loss took
//	          (EvsRepo.baseLost) is dead at once, as in the local tier: no history holds it
//
// Nothing is ever sent again from the journal: an attempt in the history committed, one the head has passed never
// will, and one that is neither can land only until its time bound. A wrong dead moves no ref: a late attempt that
// commits is a version like any other, which the next fetch replays.
//
// The file is JSON, oids, chains and ids in hex, as the worktree's other state is (.git/ur/refs). A GitRepository is
// one command's: not safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The journal's file, and its format's version.
const (
	gitJournalName    = ".git/ur/journal"
	gitJournalVersion = 1
)

// A journal that does not read: refused, never repaired.
var ErrGitJournalInvalid = errors.New("git: .git/ur/journal does not read")

// One attempt as the journal keeps it.
type GitJournalAttempt struct {
	RefId Id
	// The ref's name bytes as evs names it.
	RefName         []byte
	PushId          Id
	StatementSha256 [32]byte
	BaseVersion     uint64
	BaseChain       [32]byte
	// The update's tips: nil for none.
	Old *EvsGitOid
	New *EvsGitOid
	// The statement's time_ms, and whether it seals in parts.
	TimeMs int64
	Parts  bool
}

// What resolve found of an attempt.
type GitJournalOutcome int

const (
	// Neither in the history nor passed: its outcome is not known yet.
	GitJournalPending GitJournalOutcome = iota
	// In the ref's history, at Version.
	GitJournalCommitted
	// The head passed its base with another push, or its base went with a history evs lost: it commits never.
	GitJournalDead
)

// One attempt resolved.
type GitJournalResolution struct {
	Attempt *GitJournalAttempt
	Outcome GitJournalOutcome
	// The version it committed at, 0 unless committed.
	Version uint64
}

// The file's form of an attempt.
type gitJournalAttemptFile struct {
	RefId           string `json:"ref_id"`
	RefName         string `json:"ref_name"`
	PushId          string `json:"push_id"`
	StatementSha256 string `json:"statement_sha256"`
	BaseVersion     uint64 `json:"base_version"`
	BaseChain       string `json:"base_chain"`
	Old             string `json:"old,omitempty"`
	New             string `json:"new,omitempty"`
	TimeMs          int64  `json:"time_ms"`
	Parts           bool   `json:"parts,omitempty"`
}

// The file.
type gitJournalFile struct {
	Version  int                     `json:"version"`
	Attempts []gitJournalAttemptFile `json:"attempts,omitempty"`
}

// The worktree's journal.
type gitPushJournal struct {
	fileSystem GitFileSystem
	settings   *GitSettings
}

// The repository's journal.
func (self *GitRepository) journal() *gitPushJournal {
	return &gitPushJournal{fileSystem: self.fileSystem, settings: self.settings}
}

// Every attempt the journal holds, oldest first: none where no file stands.
func (self *gitPushJournal) read() ([]*GitJournalAttempt, error) {
	content, err := gitReadFile(self.fileSystem, gitJournalName, self.settings.JournalByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return []*GitJournalAttempt{}, nil
	}
	if err != nil {
		return nil, err
	}
	file := &gitJournalFile{}
	if err := json.Unmarshal(content, file); err != nil || file.Version != gitJournalVersion {
		return nil, ErrGitJournalInvalid
	}
	attempts := make([]*GitJournalAttempt, 0, len(file.Attempts))
	for _, held := range file.Attempts {
		attempt, err := gitParseJournalAttempt(&held)
		if err != nil {
			return nil, err
		}
		attempts = append(attempts, attempt)
	}
	return attempts, nil
}

// An attempt from its file form, refusing any field that does not read.
func gitParseJournalAttempt(held *gitJournalAttemptFile) (*GitJournalAttempt, error) {
	refused := fmt.Errorf("%w: an attempt that does not read", ErrGitJournalInvalid)
	refId, err := ParseId(held.RefId)
	if err != nil {
		return nil, refused
	}
	pushId, err := ParseId(held.PushId)
	if err != nil {
		return nil, refused
	}
	refName, err := hex.DecodeString(held.RefName)
	if err != nil {
		return nil, refused
	}
	digest, err := hex.DecodeString(held.StatementSha256)
	if err != nil || len(digest) != 32 {
		return nil, refused
	}
	chain, err := hex.DecodeString(held.BaseChain)
	if err != nil || len(chain) != 32 {
		return nil, refused
	}
	attempt := &GitJournalAttempt{
		RefId: refId, RefName: refName, PushId: pushId, StatementSha256: [32]byte(digest), BaseVersion: held.BaseVersion,
		BaseChain: [32]byte(chain), TimeMs: held.TimeMs, Parts: held.Parts,
	}
	if attempt.Old, err = gitOidFromHex(held.Old); err != nil {
		return nil, refused
	}
	if attempt.New, err = gitOidFromHex(held.New); err != nil {
		return nil, refused
	}
	return attempt, nil
}

// Writes attempts whole, fsynced; no file where none is left.
func (self *gitPushJournal) write(attempts []*GitJournalAttempt) error {
	if len(attempts) == 0 {
		if err := self.fileSystem.Remove(gitJournalName); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	file := &gitJournalFile{Version: gitJournalVersion}
	for _, attempt := range attempts {
		file.Attempts = append(file.Attempts, gitJournalAttemptFile{
			RefId: attempt.RefId.String(), RefName: hex.EncodeToString(attempt.RefName), PushId: attempt.PushId.String(),
			StatementSha256: hex.EncodeToString(attempt.StatementSha256[:]), BaseVersion: attempt.BaseVersion,
			BaseChain: hex.EncodeToString(attempt.BaseChain[:]), Old: gitOidHex(attempt.Old), New: gitOidHex(attempt.New),
			TimeMs: attempt.TimeMs, Parts: attempt.Parts,
		})
	}
	content, err := json.Marshal(file)
	if err != nil {
		return err
	}
	return gitWriteFileAtomic(self.fileSystem, gitUrDirectory, gitJournalName, content, 0o644, true)
}

// Records an attempt before its first POST, fsynced: the publish's OnAttempt.
func (self *gitPushJournal) record(refId Id, refName []byte, attempt *EvsGitPublishAttempt) error {
	attempts, err := self.read()
	if err != nil {
		return err
	}
	attempts = append(attempts, &GitJournalAttempt{
		RefId: refId, RefName: refName, PushId: attempt.PushId, StatementSha256: attempt.StatementSha256,
		BaseVersion: attempt.BaseVersion, BaseChain: attempt.BaseChain, Old: attempt.Old, New: attempt.New,
		TimeMs: attempt.TimeMs, Parts: attempt.Parts,
	})
	if err := self.write(attempts); err != nil {
		return err
	}
	testHookBarrier("git.journal_recorded", attempt.PushId.String())
	return nil
}

// Whether the journal holds an attempt of the ref.
func (self *gitPushJournal) holds(refId Id) (bool, error) {
	attempts, err := self.read()
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(attempts, func(attempt *GitJournalAttempt) bool { return attempt.RefId == refId }), nil
}

// Drops every attempt of the ref: its update is resolved.
func (self *gitPushJournal) drop(refId Id) error {
	attempts, err := self.read()
	if err != nil {
		return err
	}
	kept := slices.DeleteFunc(attempts, func(attempt *GitJournalAttempt) bool { return attempt.RefId == refId })
	return self.write(kept)
}

// The attempts whose outcome is not known yet, as status names them: what the last resolve left, oldest first.
func (self *GitRepository) PendingPushes() ([]*GitJournalAttempt, error) {
	return self.journal().read()
}

// Drops the attempts resolutions found dead, and every attempt of a ref one of whose attempts they found committed.
func (self *gitPushJournal) settle(resolutions []*GitJournalResolution) error {
	if len(resolutions) == 0 {
		return nil
	}
	attempts, err := self.read()
	if err != nil {
		return err
	}
	kept := []*GitJournalAttempt{}
	for _, attempt := range attempts {
		if !slices.ContainsFunc(resolutions, func(resolution *GitJournalResolution) bool {
			if resolution.Outcome == GitJournalCommitted {
				return resolution.Attempt.RefId == attempt.RefId
			}
			return resolution.Outcome == GitJournalDead && resolution.Attempt.PushId == attempt.PushId
		}) {
			kept = append(kept, attempt)
		}
	}
	if len(kept) == len(attempts) {
		return nil
	}
	return self.write(kept)
}

// Judges the journal's attempts and drops the committed and the dead, for a push no fetch follows.
func (self *GitRepository) resolveJournal(ctx context.Context) ([]*GitJournalResolution, error) {
	resolutions, err := self.judgeJournal(ctx)
	if err != nil {
		return nil, err
	}
	return resolutions, self.journal().settle(resolutions)
}

// Resolves every attempt the journal holds against the remote's history (see the file header's resolve row) and answers
// what it found; nothing for an empty journal. The caller settles them, once the worktree holds what it takes of a
// committed one.
func (self *GitRepository) judgeJournal(ctx context.Context) ([]*GitJournalResolution, error) {
	attempts, err := self.journal().read()
	if err != nil || len(attempts) == 0 {
		return nil, err
	}
	_, repo, err := self.connected()
	if err != nil {
		return nil, err
	}
	client := repo.client
	heads := map[Id]*EvsVerifiedHead{}
	resolutions := []*GitJournalResolution{}
	for _, attempt := range attempts {
		head := heads[attempt.RefId]
		if head == nil {
			if head, err = repo.readHeadAlone(ctx, attempt.RefId, true); err != nil {
				return nil, err
			}
			if err := self.evs.container.checkHead(ctx, head); err != nil {
				return nil, err
			}
			heads[attempt.RefId] = head
		}
		resolution, err := self.judgeAttempt(ctx, repo, head, attempt, client.clock.Now())
		if err != nil {
			return nil, err
		}
		resolutions = append(resolutions, resolution)
	}
	// a ref one of whose attempts committed is resolved whole, its other attempts dead by the tip CAS
	settled := map[Id]bool{}
	for _, resolution := range resolutions {
		if resolution.Outcome == GitJournalCommitted {
			settled[resolution.Attempt.RefId] = true
		}
	}
	for _, resolution := range resolutions {
		if resolution.Outcome == GitJournalPending && settled[resolution.Attempt.RefId] {
			resolution.Outcome = GitJournalDead
		}
	}
	return resolutions, nil
}

// One attempt against the verified head: a git-mode push on base b commits only at b + 1 (TIP), so the statement at
// b + 1, walked from the attempt's base chain, says whether it did, and one whose base evs lost never did.
func (self *GitRepository) judgeAttempt(ctx context.Context, repo *EvsRepo, head *EvsVerifiedHead, attempt *GitJournalAttempt, now time.Time) (*GitJournalResolution, error) {
	resolution := &GitJournalResolution{Attempt: attempt, Outcome: GitJournalPending}
	client := repo.client
	version := attempt.BaseVersion + 1
	var statements []*protocol.EvsReadStatement
	if attempt.BaseVersion < head.Version {
		var err error
		if statements, err = client.readLog(ctx, repo.repoId, attempt.RefId, version, version); err != nil {
			return nil, err
		}
	}
	lost, err := repo.baseLost(ctx, head, attempt.BaseVersion, attempt.BaseChain, statements)
	if err != nil {
		return nil, err
	}
	if lost {
		resolution.Outcome = GitJournalDead
		return resolution, nil
	}
	if head.Version <= attempt.BaseVersion {
		bound := self.settings.PushPostBound
		if attempt.Parts {
			bound = self.settings.PushSealBound
		}
		if now.After(time.UnixMilli(attempt.TimeMs).Add(bound + client.settings.JournalResolveMargin)) {
			// this head was read after the bound passed, and shows none
			resolution.Outcome = GitJournalDead
		}
		return resolution, nil
	}
	walked, err := client.verifier.walk(ctx, repo.repoId, attempt.RefId, attempt.BaseVersion, attempt.BaseChain, statements, version)
	if err != nil {
		return nil, err
	}
	statement := walked[0].Statement
	if Id(statement.Push.GetPushId()) != attempt.PushId {
		resolution.Outcome = GitJournalDead
		return resolution, nil
	}
	if statement.Sha256 != attempt.StatementSha256 {
		// a statement under this worktree's push id that is not the one it journaled: one push id signed twice
		client.alarm(repo.repoId, attempt.RefId, SidecarEvsAlarmTamper, "", nil)
	}
	resolution.Outcome, resolution.Version = GitJournalCommitted, version
	return resolution, nil
}
