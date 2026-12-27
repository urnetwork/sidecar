// A version that a re-seed brought back without its content, as a reader takes it (DESIGN §11.9's reply row, §11.13's
// re-seed row; owner decision 1612): after a site loss a store may hold a version's signed statement and no content of
// it, since no device that sent the history held it (evs_reseed_lost.go). evs says so with a state of its own
// (evsservice/read_absent.go), so nobody takes such a version for a dropped or a replaced one:
//
//	provisional  the ref's re-seed is not over: what explains the version, or its content, may still come
//	lost         it is over, and nothing did
//
// Both are evs's word, unsigned, as a missing object is; everything else of the version is verified as any version's:
// its entry version, or, where that came back as zeros, the change its statement signed. So listings, settings and
// History go on, with the state beside the version. A read of its content answers ErrEvsContentLost, an
// ErrEvsObjectMissing too, which its reader takes for content that never comes, or ErrEvsContentProvisional, which is
// none, so a mail, a deposit or an import that waits on it waits. A lost one raises the missing-segment alarm, since a
// store that calls held content lost is what that alarm is for. A write over either starts again from a whole file
// (evs_plan_erased.go).
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// The content of a version was lost with the store that held it, and no device that sent its history back held it.
	ErrEvsContentLost = fmt.Errorf("evs: content lost with the store that held it: %w", ErrEvsObjectMissing)
	// The content of a version has not come back yet, its history still returning to a store that lost it.
	ErrEvsContentProvisional = errors.New("evs: content not back yet, the history still returning")
)

// History's states of a version that came back without its content.
const (
	EvsVersionStateLost        = "lost"
	EvsVersionStateProvisional = "provisional"
)

// What evs says of a version that came back without its content.
type EvsLackingState struct {
	// The ref's re-seed is not over, so the content may still come.
	Provisional bool
	// The entry version came back as zeros, so the verified path's Entry holds only its number and push.
	Withheld bool
}

// The state History shows, "" for nil.
func (self *EvsLackingState) Name() string {
	switch {
	case self == nil:
		return ""
	case self.Provisional:
		return EvsVersionStateProvisional
	}
	return EvsVersionStateLost
}

// The state a path's reply gives a version that came back without its content, nil for any other state.
func evsLackingStateOf(reply *protocol.EvsReadPathReply) *EvsLackingState {
	withheld := reply.GetVersion() != nil && len(reply.GetVersion().GetEntryVersion()) == 0 && !reply.GetVersion().GetElided()
	switch reply.GetState() {
	case protocol.EvsReadPathState_EVS_READ_PATH_PROVISIONAL:
		return &EvsLackingState{Provisional: true, Withheld: withheld}
	case protocol.EvsReadPathState_EVS_READ_PATH_LOST:
		return &EvsLackingState{Withheld: withheld}
	}
	return nil
}

// Whether err says that a re-seed brought the version back without its content.
func evsContentLacking(err error) bool {
	return errors.Is(err, ErrEvsContentLost) || errors.Is(err, ErrEvsContentProvisional)
}

// What a read of the content comes to: see the file header. Never nil.
func (self *EvsRepo) lackingError(result *evsReadResult, verified *EvsVerifiedPath) error {
	if verified.Lacking.Provisional {
		return fmt.Errorf("%w: version %d", ErrEvsContentProvisional, verified.Entry.GetVersion())
	}
	path := ""
	if read := result.pathOf(verified); read != nil {
		path = read.path
	}
	self.client.alarm(self.repoId, result.refId, SidecarEvsAlarmMissingSegment, path, nil)
	return fmt.Errorf("%w: version %d", ErrEvsContentLost, verified.Entry.GetVersion())
}

// Verifies a version whose entry version evs withheld, for the change its statement signed: the path's own change,
// writing one, with the number that the statement alone gives it, which asked, the number a read names, bounds; 0 for
// the newest. The verified entry stands for its number and push alone, which History lists, and nothing of it is read.
func (self *EvsVerifier) verifyWithheldVersion(ctx context.Context, head *EvsVerifiedHead, epochs *EvsPathEpochs, reply *protocol.EvsReadPathReply, asked uint64, verified *EvsVerifiedPath) error {
	version := reply.GetVersion()
	statement, err := self.statementAt(ctx, head, version.GetCommitVersion(), version.GetPushId(), reply.GetStatement())
	if err != nil {
		return err
	}
	versionPath, epoch, err := evsTokenPathOfStatement(epochs, statement)
	if err != nil {
		return err
	}
	change, changedPath, err := evsChangeOf(statement, versionPath, reply.GetProof(), false)
	if err != nil {
		return err
	}
	number := evsElidedVersion(statement, &EvsCheckedChange{Change: change})
	if !changedPath.Equal(versionPath) || len(change.GetEntrySha256()) == 0 || (asked != 0 && asked < number) {
		return fmt.Errorf("%w: a withheld version's change does not write the path's version", ErrEvsEntryRefused)
	}
	verified.Statement, verified.CommitVersion, verified.Change, verified.ChangePath = statement, version.GetCommitVersion(), change, changedPath
	verified.Floor = evsLowerFloor(verified.Floor, epoch)
	verified.Entry = &protocol.EvsEntryVersion{
		Version: number, PushId: version.GetPushId(), Kind: uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE),
	}
	return nil
}
