//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The local tier's publish (DESIGN-DETAILS 8.2.5): EvsLocalPublish, which the receive path, an owned ref's queue and
// an import call, each holding the ref's publish lock and having read old and the base version b under its apply lock
// (8.2.9). It runs the publish's core (EvsGitPublish, evs_git_publish.go) over the mount: its bare repository read
// through one `git cat-file --batch` (EvsLocalObjects), and the carried set, the descent check and the base search
// by the system git's rev-list (evs_local_commits.go, evs_local_overlay.go). The core was lifted out of this file for
// the bundled git (GIT-M13-03), unchanged, so what the local tier sends does not change by a byte.
//
// Desktop legs only. Safe for concurrent use as its arguments are; the caller's publish lock makes one device's
// pushes to one ref take turns.

package sidecar

import (
	"context"
	"crypto/sha256"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// What EvsLocalPublish publishes.
type EvsLocalPublishArgs struct {
	// The mount whose bare repository holds the update's objects, and the evs repo it serves.
	Mount *EvsLocalRepo
	Repo  *EvsRepo
	// The ref's name bytes as evs names it: a branch's short name, a tag's refs/tags/<name>.
	RefName []byte
	// The ref's value before, as replay applied it, nil for none (never created, or deleted), and after, nil for a
	// DELETE: a commit, or an annotated tag's oid.
	Old *EvsGitOid
	New *EvsGitOid
	// The version replay applied, whose tip is Old, and its chain C_b: the push's base, which a moved head's versions
	// are walked from.
	BaseVersion uint64
	BaseChain   [sha256.Size]byte
	// The ref was deleted at BaseVersion, so the push re-creates it; LastTip is its last tip, whose tree the
	// re-creating push states its net change against (8.2.4's branch row), nil for one deleted with no tip.
	Deleted bool
	LastTip *EvsGitOid
	// The ref's tainted token paths (EvsGitRef.Tainted), read under the apply lock with Old and BaseVersion: the
	// token paths a version stopped at, and those after it until the DELETE, changed (8.5), each with whether the last
	// of those changes removed it. A branch's re-creating push writes or removes each beside its net change, save one
	// last removed that the new tree lacks, where it states nothing (PlanGitUpdate's tainted row; QD-826); a DELETE
	// and a tag ref, which hold no change, take none, and any other update of a ref holding them is refused. Nil for
	// none.
	Tainted []EvsTaintedPath
	// An overlay's base as replay holds it from the head (EvsGitRef.base), for a push that does not create its ref or
	// re-creates it after a DELETE; a new branch's is chosen here by the base search (evs_local_overlay.go), nil for
	// none.
	Base *protocol.EvsOverlay
	// The writing run's tainted bit and the agent the push is made for, which its sealed provenance carries
	// (EvsGitPlanArgs.RunTainted, AgentId): WriteAtTip's, false and nil for a git client's push, which no run binds.
	RunTainted bool
	AgentId    *Id
	// An import's push: every carried commit is listed by an EvsImport this sidecar signs, as a repo admin, over the
	// push's own commits (8.2.6), held to git's graph alone.
	Import bool
	// Replay's state: the refs whose tips a push may name as sources (EVS1-M2-35's EvsGitRef and tips log).
	State EvsGitSourceState
	// Whether a client is this sidecar's, whose commits a push may carry as new (owner decision 81): nil takes this
	// client alone.
	OwnClient func(clientId Id) bool
	// Called with each attempt before its statement's first POST, its segments uploaded: what the receive path, the
	// queue and the import journal SENT (DESIGN-DETAILS 8.2.8). An error stops the publish with nothing posted. Nil
	// for none.
	OnAttempt func(attempt *EvsGitPublishAttempt) error
}

// What a committed local publish did: the core's result.
type EvsLocalPublishResult = EvsGitPublishResult

// Publishes one git ref update as one evs push over the mount: see the file header.
func EvsLocalPublish(ctx context.Context, args *EvsLocalPublishArgs) (*EvsLocalPublishResult, error) {
	repo, mount := args.Repo, args.Mount
	if repo == nil || mount == nil || repo.repoId != mount.RepoId {
		return nil, fmt.Errorf("%w: a publish with no mount, or another repo's", ErrEvsWriteInvalid)
	}
	coreArgs := &EvsGitPublishArgs{
		Repo: repo, RefName: args.RefName, Old: args.Old, New: args.New, BaseVersion: args.BaseVersion,
		BaseChain: args.BaseChain, Deleted: args.Deleted, LastTip: args.LastTip, Tainted: args.Tainted, Base: args.Base,
		RunTainted: args.RunTainted, AgentId: args.AgentId, Import: args.Import, State: args.State,
		OwnClient: args.OwnClient, OnAttempt: args.OnAttempt,
	}
	// the cat-file process starts once the update's own checks pass, as before the core was lifted
	return evsGitPublish(ctx, coreArgs, func(ctx context.Context) (gitPublishSource, func(), error) {
		objects, err := mount.Objects(ctx)
		if err != nil {
			return nil, nil, err
		}
		source := &evsLocalPublishSource{EvsLocalObjects: objects, mount: mount}
		coreArgs.Source = source
		return source, func() { objects.Close() }, nil
	})
}

// The local tier's gitPublishSource: the mount's objects through cat-file, and its history by rev-list.
type evsLocalPublishSource struct {
	*EvsLocalObjects
	mount *EvsLocalRepo
}

// Whether commit is one of excl or an ancestor of one, by rev-list.
func (self *evsLocalPublishSource) reachedBy(ctx context.Context, commit EvsGitOid, excl []EvsGitOid) (bool, error) {
	return self.mount.reachedBy(ctx, commit, excl)
}

// C, S and B by rev-list (evs_local_commits.go).
func (self *evsLocalPublishSource) carried(ctx context.Context, refId Id, peeled EvsGitOid, excl []EvsGitOid, state EvsGitSourceState, first *EvsGitSourceRef) (*evsGitCarried, error) {
	return self.mount.carried(ctx, refId, peeled, excl, state, first)
}

// The base search by rev-list (evs_local_overlay.go), a held device's over shared branches on every parent line.
func (self *evsLocalPublishSource) overlayBase(ctx context.Context, refId Id, tip EvsGitOid, state EvsGitSourceState, searchCount int, shared bool) (*EvsGitSourceRef, error) {
	if shared {
		return self.mount.overlayBaseShared(ctx, refId, tip, state, searchCount)
	}
	return self.mount.overlayBase(ctx, refId, tip, state, searchCount)
}
