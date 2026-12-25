//go:build !ios_extension

// The refs `ur evs export` writes (§11.12's export row): those its caller names, or with none named main first and then
// every other branch and tag the repo holds, by name, so an export with no --ref is the whole repo and not its main
// alone. What it leaves out it says, in EvsExportResult.LeftOut, since a person who drops a repo after exporting it has
// nothing else to go by:
//
//	derived    ur/index and ur/lfs, which export never writes (§11.11, §11.14)
//	record     a log of the agents' record or its merge stream, which RECORD.md section 9 has a person export with who,
//	           confirm and receipt rows of its own; one a caller names is exported
//	helper     an unfinished import's helper ref, which goes when the import ends (DESIGN-DETAILS 8.2.6)
//	unnamed    a ref whose name does not open with the keys this device holds or stands nowhere in the store, and a ref
//	           of files under a name git has no ref of
//	nothing    a named ref with no version, or one deleted
//
// Deposit refs and the erasure ref carry no name and no file of the person's, so they are not spoken of.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// One ref an export did not write, and why, in words a person reads.
type EvsExportLeftOut struct {
	// Its git name, refs/heads/<b> or refs/tags/<t>; its ref id's hex where no key opens its name.
	GitRef string
	Reason string
}

// Whether git takes a full ref name (git check-ref-format's rules): one it does not would be a line git misreads in
// packed-refs.
func evsExportGitTakes(gitRef string) bool {
	if strings.Contains(gitRef, "..") || strings.Contains(gitRef, "@{") || strings.HasSuffix(gitRef, ".") {
		return false
	}
	if strings.ContainsFunc(gitRef, func(letter rune) bool {
		return letter <= ' ' || letter == 0x7f || strings.ContainsRune("~^:?*[\\", letter)
	}) {
		return false
	}
	for component := range strings.SplitSeq(gitRef, "/") {
		if component == "" || strings.HasPrefix(component, ".") || strings.HasSuffix(component, ".lock") {
			return false
		}
	}
	return true
}

// Why a ref is left out: empty for one to write, and for one its caller named, unless it is derived.
func evsExportLeftOutReason(refName []byte, named bool) string {
	for _, skip := range evsExportSkippedRefNames {
		if bytes.Equal(refName, skip) {
			return "derived from the repo's files, so nothing is lost"
		}
	}
	if named {
		return ""
	}
	if _, _, _, helper := ParseEvsImportHelperRefName(refName); helper {
		return "a helper of an import that has not finished"
	}
	if ownerId, owned := EvsOwnedRefOwner(refName); owned && bytes.Equal(refName, RecordStreamRefName(ownerId)) {
		return "a log of the agents' record, which ur record export writes"
	}
	if _, _, merge := recordMergeStreamOf(refName); merge {
		return "a log of the agents' record, which ur record export writes"
	}
	if !evsExportGitTakes(EvsGitRefOfName(refName)) {
		return "git has no ref of that name"
	}
	return ""
}

// The refs an export with none named writes, in order, and those it leaves out: see the file header.
func (self *EvsRepo) exportRefNames(ctx context.Context) ([][]byte, []*EvsExportLeftOut, error) {
	reply, _, err := self.listRefHeads(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	keys := newEvsReadKeys(self)
	mainId, err := self.resolveRefId(ctx, EvsMainRefName, nil)
	if err != nil {
		return nil, nil, err
	}
	refNames := [][]byte{}
	unnamed := []*EvsExportLeftOut{}
	for _, head := range reply.GetRefs() {
		refId, err := IdFromBytes(head.GetRefId())
		if err != nil {
			return nil, nil, fmt.Errorf("%w: a listed ref's id", ErrEvsReplyInvalid)
		}
		kind := head.GetRefKind()
		if refId == mainId || head.GetDeleted() || kind != protocol.EvsRefKind_EVS_REF_SHARED && kind != protocol.EvsRefKind_EVS_REF_OWNED {
			continue
		}
		refName, err := self.listedRefName(ctx, keys, refId, head)
		if err != nil {
			return nil, nil, err
		}
		if refName == nil {
			reason := "its name does not open with the keys this device holds"
			if len(head.GetSealedRefName()) == 0 {
				reason = "the store holds no name of it, so export it with --ref and its name"
			}
			unnamed = append(unnamed, &EvsExportLeftOut{GitRef: "ref " + refId.String(), Reason: reason})
			continue
		}
		refNames = append(refNames, refName)
	}
	slices.SortFunc(refNames, bytes.Compare)
	leftOut := []*EvsExportLeftOut{}
	refNames = slices.DeleteFunc(refNames, func(refName []byte) bool {
		reason := evsExportLeftOutReason(refName, false)
		if reason != "" {
			leftOut = append(leftOut, &EvsExportLeftOut{GitRef: EvsGitRefOfName(refName), Reason: reason})
		}
		return reason != ""
	})
	slices.SortFunc(unnamed, func(a *EvsExportLeftOut, b *EvsExportLeftOut) int { return strings.Compare(a.GitRef, b.GitRef) })
	return append([][]byte{EvsMainRefName}, refNames...), append(leftOut, unnamed...), nil
}

// The name a listed ref's head seals, under the generation of the push that made the ref: the head's own until the
// repo's key rotates, and an older one after that, a later one than its first version's where the ref was deleted and
// made again. nil for one that opens under none of them, and for a head that seals no name, as a ref of files made by its
// first write has none.
func (self *EvsRepo) listedRefName(ctx context.Context, keys *evsReadKeys, refId Id, head *protocol.EvsHeadSummary) ([]byte, error) {
	if len(head.GetSealedRefName()) == 0 {
		return nil, nil
	}
	for generation := head.GetGeneration(); 0 < generation; generation -= 1 {
		manifest, err := keys.manifest(ctx, generation)
		if errors.Is(err, ErrGkmKeyMissing) && generation < head.GetGeneration() {
			// this device's keys reach no further down
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		refName, err := EvsOpenRefName(manifest, refId, head.GetSealedRefName())
		if !errors.Is(err, ErrEvsSealInvalid) {
			return refName, err
		}
	}
	return nil, nil
}
