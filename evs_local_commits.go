//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// What a git ref update carries (DESIGN-DETAILS 8.2.3), read from a mount's bare repository: the local tier's half of
// gitPublishSource's carried and reachedBy, by the system git's rev-list:
//
//	excl      old, when the ref has a tip, and an overlay's base tip at its base version
//	carried   C: what peel(new) reaches that excl and every refs/ur/evs/ tip do not, parents first, by
//	          git rev-list --topo-order --reverse --boundary peel(new) --not excl --glob=refs/ur/evs/*
//	sources   for each boundary commit excl does not reach, in C's order, and for peel(new) when C is empty and excl
//	          does not reach it: the ref whose refs/ur/evs/ tip reaches it, a shared ref before an owned one, then the
//	          most recently applied, the update's own ref never; each with the version replay's tips log gives its
//	          tip. At most 16: past that C is taken again against excl and the sixteen's tips alone, and what it
//	          gains is carried, and must then be this sidecar's own
//	blobs     B: every blob git rev-list --objects peel(new) --not excl tips(S) lists, which the readers do not hold
//	proof     under a general repo's prefix rules, a held device's tag names its proof first among S (8.2.4, QD-801;
//	          evsGitTagProof), counted among the 16
//
// Each commit of C is sealed and held to 8.2.3's rule by the publish's core (evs_git_publish_carried.go). Replay's
// state, which the sync engine keeps (EVS1-M2-35's EvsGitRef and tips log), comes through EvsGitSourceState.
//
// Desktop legs only. Safe for concurrent use as the mount and the state are.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The ref prefix in a mount's bare repository at which the daemon keeps each ref's tip as evs holds it (8.2.2).
const evsLocalEvsRefPrefix = evsLocalDaemonRefPrefix + "/evs/"

// The hex of oids, for git's arguments.
func evsGitOidHexes(oids []EvsGitOid) []string {
	hexes := make([]string, len(oids))
	for i, oid := range oids {
		hexes[i] = hex.EncodeToString(oid[:])
	}
	return hexes
}

// What the update of refId to peeled carries over excl (see the file header), first, a tag's proof, named first among
// its sources where it is not nil.
func (self *EvsLocalRepo) carried(ctx context.Context, refId Id, peeled EvsGitOid, excl []EvsGitOid, state EvsGitSourceState, first *EvsGitSourceRef) (*evsGitCarried, error) {
	commits, boundaries, err := self.revList(ctx, peeled, excl, true)
	if err != nil {
		return nil, err
	}
	candidates := boundaries
	if len(commits) == 0 {
		candidates = []EvsGitOid{peeled}
	}
	carried := &evsGitCarried{commits: commits}
	// one source a (ref, version): a proof at a past version and the same ref at its tip are two
	type refVersion struct {
		refId   Id
		version uint64
	}
	named := map[refVersion]bool{}
	if first != nil {
		named[refVersion{refId: first.RefId, version: first.Version}] = true
		carried.sources = append(carried.sources, first)
	}
	for _, candidate := range candidates {
		reached, err := self.reachedBy(ctx, candidate, excl)
		if err != nil {
			return nil, err
		}
		if reached {
			continue
		}
		source, err := self.sourceOf(ctx, refId, candidate, state)
		if err != nil {
			return nil, err
		}
		if source == nil {
			return nil, fmt.Errorf("%w: commit %x is held by no ref replay holds", ErrEvsGitUpdateInvalid, candidate[:])
		}
		if key := (refVersion{refId: source.RefId, version: source.Version}); !named[key] {
			named[key] = true
			carried.sources = append(carried.sources, source)
		}
	}
	tips := []EvsGitOid{}
	if EvsGitMaxSourceCount < len(carried.sources) {
		// C taken again against excl and the first sixteen's tips alone: what it gains is carried
		carried.sources = carried.sources[:EvsGitMaxSourceCount]
		for _, source := range carried.sources {
			tips = append(tips, source.Tip)
		}
		carried.commits, _, err = self.revList(ctx, peeled, append(slices.Clone(excl), tips...), false)
		if err != nil {
			return nil, err
		}
	} else {
		for _, source := range carried.sources {
			tips = append(tips, source.Tip)
		}
	}
	blobs, err := self.revListBlobs(ctx, peeled, append(slices.Clone(excl), tips...))
	if err != nil {
		return nil, err
	}
	carried.blobs = blobs
	return carried, nil
}

// rev-list --topo-order --reverse of peeled --not excl, and every refs/ur/evs/ tip when glob: the commits, and the
// boundary ones when boundary.
func (self *EvsLocalRepo) revList(ctx context.Context, peeled EvsGitOid, excl []EvsGitOid, glob bool) ([]EvsGitOid, []EvsGitOid, error) {
	args := []string{"rev-list", "--topo-order", "--reverse"}
	if glob {
		args = append(args, "--boundary")
	}
	args = append(args, hex.EncodeToString(peeled[:]), "--not")
	args = append(args, evsGitOidHexes(excl)...)
	if glob {
		args = append(args, "--glob="+evsLocalEvsRefPrefix+"*")
	}
	out, err := self.Git(ctx, args...)
	if err != nil {
		return nil, nil, err
	}
	commits, boundaries := []EvsGitOid{}, []EvsGitOid{}
	for _, line := range strings.Fields(string(out)) {
		boundary := strings.HasPrefix(line, "-")
		oid, err := evsGitOidDecodeHex([]byte(strings.TrimPrefix(line, "-")))
		if err != nil {
			return nil, nil, fmt.Errorf("%w: rev-list answered no oid", ErrEvsGitFailed)
		}
		if boundary {
			boundaries = append(boundaries, oid)
		} else {
			commits = append(commits, oid)
		}
	}
	return commits, boundaries, nil
}

// Whether commit is excl or an ancestor of one of them.
func (self *EvsLocalRepo) reachedBy(ctx context.Context, commit EvsGitOid, excl []EvsGitOid) (bool, error) {
	if len(excl) == 0 {
		return false, nil
	}
	args := append([]string{"rev-list", "-n", "1", hex.EncodeToString(commit[:]), "--not"}, evsGitOidHexes(excl)...)
	out, err := self.Git(ctx, args...)
	if err != nil {
		return false, err
	}
	return len(bytes.TrimSpace(out)) == 0, nil
}

// The source a commit is held through: of the refs whose refs/ur/evs/ tip reaches it, other than refId, a shared ref
// before an owned one, then the most recently applied; nil when none does.
func (self *EvsLocalRepo) sourceOf(ctx context.Context, refId Id, commit EvsGitOid, state EvsGitSourceState) (*EvsGitSourceRef, error) {
	out, err := self.Git(ctx, "for-each-ref", "--format=%(refname)", "--contains", hex.EncodeToString(commit[:]), evsLocalEvsRefPrefix)
	if err != nil {
		return nil, err
	}
	var chosen *EvsGitSourceRef
	for _, line := range strings.Fields(string(out)) {
		idText, ok := strings.CutPrefix(line, evsLocalEvsRefPrefix)
		if !ok {
			continue
		}
		decoded, err := hex.DecodeString(idText)
		if err != nil || len(decoded) != 16 || Id(decoded) == refId {
			continue
		}
		source, held, err := state.SourceRef(ctx, Id(decoded))
		if err != nil {
			return nil, err
		}
		if !held || source.Version == 0 {
			continue
		}
		shared := source.Kind == protocol.EvsRefKind_EVS_REF_SHARED
		switch {
		case chosen == nil:
			chosen = source
		case shared != (chosen.Kind == protocol.EvsRefKind_EVS_REF_SHARED):
			if shared {
				chosen = source
			}
		case chosen.AppliedOrder < source.AppliedOrder:
			chosen = source
		}
	}
	return chosen, nil
}

// The blobs peeled reaches that excl does not: git rev-list --objects with git's blob filter, which still prints the
// walk's commits, less those commits.
func (self *EvsLocalRepo) revListBlobs(ctx context.Context, peeled EvsGitOid, excl []EvsGitOid) (map[EvsGitOid]bool, error) {
	walk := append([]string{hex.EncodeToString(peeled[:]), "--not"}, evsGitOidHexes(excl)...)
	commitsOut, err := self.Git(ctx, append([]string{"rev-list"}, walk...)...)
	if err != nil {
		return nil, err
	}
	commits := map[string]bool{}
	for _, line := range strings.Fields(string(commitsOut)) {
		commits[line] = true
	}
	out, err := self.Git(ctx, append([]string{"rev-list", "--objects", "--no-object-names", "--filter=object:type=blob"}, walk...)...)
	if err != nil {
		return nil, err
	}
	blobs := map[EvsGitOid]bool{}
	for _, line := range strings.Fields(string(out)) {
		if commits[line] {
			continue
		}
		oid, err := evsGitOidDecodeHex([]byte(line))
		if err != nil {
			return nil, fmt.Errorf("%w: rev-list answered no oid", ErrEvsGitFailed)
		}
		blobs[oid] = true
	}
	return blobs, nil
}
