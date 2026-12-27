//go:build !ios_extension

// What a git ref update carries (DESIGN-DETAILS 8.2.3), the half every publisher shares: replay's state as a publish
// reads it (EvsGitSourceState), the carried set's shape (C, S and B, which the source computes: the local tier by git
// rev-list over its mount, evs_local_commits.go, the bundled git by walking its store, git_push.go), a held device's
// tag proof, and each carried commit sealed and held to 8.2.3's rule.
//
// Every commit of C that no EvsImport covers is new, and held to 8.2.3's rule before anything is sent: its object
// canonical (EvsGitCommitDecode), its committer a strict ident whose email is a client of this sidecar
// (<client_id>@ur.invalid, owner decision 81), and every tree it brings canonical, so it carries no raw tree. A refusal
// names the commit and never its bytes (I-13).
//
// On every leg but the forwarding role's. Safe for concurrent use as the sources and the state are.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// An update whose carried history breaks 8.2.3's rule, or more than a push can name: refused before any evs write.
var ErrEvsGitUpdateInvalid = errors.New("evs: a git update its push cannot carry")

// One ref a push may name as a source, or an overlay take as its base, as replay holds it.
type EvsGitSourceRef struct {
	RefId Id
	Kind  protocol.EvsRefKind
	// The version replay's tips log gives the ref's refs/ur/evs/ tip, and that tip.
	Version uint64
	Tip     EvsGitOid
	// When replay applied that version, in the order it applied versions: the higher, the more recent.
	AppliedOrder uint64
	// A tag ref, which is never a base (DESIGN-DETAILS 8.2.4).
	Tag bool
}

// What publish reads of replay's state (EVS1-M2-35's EvsGitRef, tips log and tip index).
type EvsGitSourceState interface {
	// The ref whose refs/ur/evs/ tip it is, at the version its tips log gives: ok false for a ref replay holds no tip
	// of, which is no source.
	SourceRef(ctx context.Context, refId Id) (*EvsGitSourceRef, bool, error)
	// Every git-mode ref replay holds a tip of, at the version it applied: the base search's other branches.
	Refs(ctx context.Context) ([]*EvsGitSourceRef, error)
	// Every ref version whose tip was oid, from the tip index: none for a commit no applied version had as its tip.
	TipsOf(ctx context.Context, oid EvsGitOid) ([]*EvsGitSourceRef, error)
	// The ref's tip at version, from its tips log: false for a version replay has not applied or that left no tip.
	TipAt(ctx context.Context, refId Id, version uint64) (EvsGitOid, bool, error)
}

// What an update carries.
type evsGitCarried struct {
	// C, parents first.
	commits []EvsGitOid
	// S, at most EvsGitMaxSourceCount.
	sources []*EvsGitSourceRef
	// B.
	blobs map[EvsGitOid]bool
}

// A held device's tag's proof (see the file header's proof row): nil where the commit is no shared branch's tip, now
// or before, as far as this device has replayed, and the tag is then measured from nothing.
func evsGitTagProof(ctx context.Context, state EvsGitSourceState, peeled EvsGitOid) (*EvsGitSourceRef, error) {
	rows, err := state.TipsOf(ctx, peeled)
	if err != nil {
		return nil, err
	}
	var chosen *EvsGitSourceRef
	chosenNow := false
	for _, row := range rows {
		if !evsGitSourceSharedBranch(row) || row.Version == 0 {
			continue
		}
		current, held, err := state.SourceRef(ctx, row.RefId)
		if err != nil {
			return nil, err
		}
		now := held && current.Tip == peeled
		better := chosen == nil || (now && !chosenNow)
		if !better && now == chosenNow {
			order := bytes.Compare(row.RefId[:], chosen.RefId[:])
			better = order < 0 || (order == 0 && chosen.Version < row.Version)
		}
		if better {
			chosen, chosenNow = row, now
		}
	}
	return chosen, nil
}

// A carried commit sealed (8.2.2's commits, changes and trees rows): its object, its changes against its first
// parent's tree by the tree reader, and the trees of it that do not rebuild from names, modes and oids.
func evsGitSealCommit(ctx context.Context, objects EvsGitObjectSource, oid EvsGitOid) (*protocol.EvsSealedCommit, []EvsGitOid, error) {
	kind, object, err := objects.ReadGitObject(ctx, oid)
	if err != nil {
		return nil, nil, err
	}
	if kind != evsGitCommitKind {
		return nil, nil, fmt.Errorf("%w: object %x is a %s, not a commit", ErrEvsGitUpdateInvalid, oid[:], kind)
	}
	treeOid, parentOids, err := EvsGitCommitGraph(object)
	if err != nil {
		return nil, nil, fmt.Errorf("commit %x: %w", oid[:], err)
	}
	var parentTree *EvsGitOid
	if 0 < len(parentOids) {
		_, parentObject, err := objects.ReadGitObject(ctx, parentOids[0])
		if err != nil {
			return nil, nil, err
		}
		parentTreeOid, _, err := EvsGitCommitGraph(parentObject)
		if err != nil {
			return nil, nil, fmt.Errorf("commit %x: %w", parentOids[0][:], err)
		}
		parentTree = &parentTreeOid
	}
	changes, raw, err := EvsGitCommitChanges(ctx, objects, parentTree, treeOid)
	if errors.Is(err, ErrEvsGitTreeTooLarge) {
		return nil, nil, fmt.Errorf("%w: commit %x: %w", ErrEvsGitUpdateInvalid, oid[:], err)
	}
	if err != nil {
		return nil, nil, err
	}
	return &protocol.EvsSealedCommit{Object: object, Changes: changes, Trees: raw}, parentOids, nil
}

// 8.2.3's rule for a new commit, one no EvsImport covers: its object canonical, its committer a strict ident whose
// email is <client_id>@ur.invalid for a client own takes, a client of this sidecar, and every tree it brings canonical,
// so it carries no raw tree.
func evsGitCheckNewCommit(oid EvsGitOid, sealed *protocol.EvsSealedCommit, own func(clientId Id) bool) error {
	decoded, err := EvsGitCommitDecode(sealed.GetObject())
	if err != nil {
		return fmt.Errorf("%w: new commit %x is not canonical", ErrEvsGitUpdateInvalid, oid[:])
	}
	committer, err := EvsGitIdentDecode(decoded.Committer)
	if err != nil {
		return fmt.Errorf("%w: new commit %x's committer is not a strict ident", ErrEvsGitUpdateInvalid, oid[:])
	}
	clientId, err := ParseSidecarCommitterEmail(string(committer.Email))
	if err != nil || !own(clientId) {
		return fmt.Errorf("%w: new commit %x's committer is no client of this sidecar", ErrEvsGitUpdateInvalid, oid[:])
	}
	if 0 < len(sealed.GetTrees()) {
		return fmt.Errorf("%w: new commit %x brings a tree that is not canonical", ErrEvsGitUpdateInvalid, oid[:])
	}
	return nil
}

// Whether a source row is a shared branch: a ref of kind shared that is no tag ref (8.2.4).
func evsGitSourceSharedBranch(source *EvsGitSourceRef) bool {
	return source.Kind == protocol.EvsRefKind_EVS_REF_SHARED && !source.Tag
}

// The tie order of two candidates leaving as many commits: a shared ref before an owned one, then the lower ref id,
// then the lower version.
func evsOverlayBaseBefore(a *EvsGitSourceRef, b *EvsGitSourceRef) bool {
	aShared, bShared := a.Kind == protocol.EvsRefKind_EVS_REF_SHARED, b.Kind == protocol.EvsRefKind_EVS_REF_SHARED
	if aShared != bShared {
		return aShared
	}
	if order := bytes.Compare(a.RefId[:], b.RefId[:]); order != 0 {
		return order < 0
	}
	return a.Version < b.Version
}
