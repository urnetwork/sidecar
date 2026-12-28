//go:build !ios_extension && !sidecar_http

// A repository as one file: git's bundle (gitformat-bundle, version 2), which `git clone <file>` and `git fetch` read.
// It holds the branches and tags named, each with its whole history as Export rebuilds it (evs_export.go), an erased
// version as its stub, and the objects that they reach. The statements' notes stay out: they are for a check of the
// history, which `ur evs export` keeps.
//
//	head     the branch a clone checks out: main, else the first by name. git takes it from the ref whose tip is
//	         HEAD's, so main stands before the other branches
//	objects  walked from the tips, so what a deleted branch or a refused version left isn't in it
//	memory   the scratch repository's places (evs_export_scratch.go) and the packing's window (git_pack_write.go)
//
// Safe for concurrent use with other calls.

package sidecar

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The first line of a version 2 bundle.
const evsGitBundleSignature = "# v2 git bundle\n"

// What ExportBundle takes.
type EvsExportBundleArgs struct {
	// The refs' name bytes, main and any other. One that is deleted, or has no version that stands, is left out.
	RefNames [][]byte
	// How the pack is made; nil is DefaultGitSettings.
	Settings *GitSettings
}

// What a bundle holds.
type EvsExportBundleResult struct {
	Refs []*EvsExportedRef
	// The objects of its pack. With 0 nothing was written: git takes no bundle of nothing.
	ObjectCount int
}

// Writes the refs named to out as one git bundle: see the file header. An export that begins again, as Export's does,
// has written nothing to out yet. What a failure leaves in out is the caller's to drop.
func (self *EvsRepo) ExportBundle(ctx context.Context, args *EvsExportBundleArgs, out io.Writer) (*EvsExportBundleResult, error) {
	if err := self.checkListenersGenericView(); err != nil {
		return nil, err
	}
	if err := self.admitContent(ctx, evsContentRead, ""); err != nil {
		return nil, err
	}
	if guard := evsContentGuardOf(ctx); guard != nil {
		// a bundle is every version of every path, whoever pushed each
		if err := guard.taintContent(ctx); err != nil {
			return nil, err
		}
	}
	files, exported, err := self.exportScratch(ctx, args.RefNames)
	for staleCount := 0; errors.Is(err, errEvsRoundStale) && staleCount < self.client.settings.ReadStaleRetryCount; staleCount += 1 {
		files, exported, err = self.exportScratch(ctx, args.RefNames)
	}
	if err != nil {
		return nil, err
	}
	defer files.close()
	writer := &evsGitObjectWriter{files: files}
	settings := args.Settings
	if settings == nil {
		settings = DefaultGitSettings()
	}
	inputs, err := evsGitBundleInputs(ctx, files, writer)
	if err != nil {
		return nil, err
	}
	result := &EvsExportBundleResult{Refs: exported.Refs, ObjectCount: len(inputs)}
	if len(inputs) == 0 {
		return result, nil
	}
	buffered := bufio.NewWriter(out)
	if err := evsGitWriteBundleHeader(buffered, files.refs); err != nil {
		return nil, err
	}
	builder := &gitPackBuilder{
		settings: settings,
		read: func(ctx context.Context, oid EvsGitOid) (*gitPackedObject, error) {
			kind, content, err := writer.ReadGitObject(ctx, oid)
			if err != nil {
				return nil, err
			}
			return &gitPackedObject{kind: kind, content: content}, nil
		},
		open: writer.openPacked,
	}
	if _, _, err := builder.build(ctx, inputs, buffered); err != nil {
		return nil, err
	}
	return result, buffered.Flush()
}

// Rebuilds the refs named into scratch files of their own, which the caller closes. An error leaves none.
func (self *EvsRepo) exportScratch(ctx context.Context, refNames [][]byte) (*evsGitScratchFiles, *EvsExportResult, error) {
	files, err := newEvsGitScratchFiles(self.client.args.Store)
	if err != nil {
		return nil, nil, err
	}
	exported, _, err := self.exportRefs(ctx, &evsGitObjectWriter{files: files}, refNames)
	if err != nil {
		files.close()
		return nil, nil, err
	}
	return files, exported, nil
}

// An object's content as a stream, for a pack, which holds it to its size. Its oid was held when it was written.
func (self *evsGitObjectWriter) openPacked(ctx context.Context, oid EvsGitOid) (*gitPackStream, error) {
	file, err := self.files.open(oid)
	if err != nil {
		return nil, err
	}
	decompressor, err := zlib.NewReader(file)
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("%w: a loose object that does not inflate", ErrEvsExport)
	}
	inflated := bufio.NewReader(decompressor)
	if _, err := inflated.ReadSlice(0); err != nil {
		decompressor.Close()
		file.Close()
		return nil, fmt.Errorf("%w: a loose object that does not inflate", ErrEvsExport)
	}
	return &gitPackStream{Reader: inflated, Closer: file}, nil
}

// The bundle's refs, HEAD first, then its branch, then the others by name; a blank line ends them.
func evsGitWriteBundleHeader(out io.Writer, refs map[string]EvsGitOid) error {
	names := []string{}
	for name := range refs {
		names = append(names, name)
	}
	main := EvsGitRefOfName(EvsMainRefName)
	slices.SortFunc(names, func(a string, b string) int {
		if (a == main) != (b == main) {
			if a == main {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	lines := strings.Builder{}
	lines.WriteString(evsGitBundleSignature)
	if head := slices.IndexFunc(names, func(name string) bool { return strings.HasPrefix(name, evsGitBranchPrefix) }); 0 <= head {
		oid := refs[names[head]]
		fmt.Fprintf(&lines, "%s HEAD\n", hex.EncodeToString(oid[:]))
	}
	for _, name := range names {
		oid := refs[name]
		fmt.Fprintf(&lines, "%s %s\n", hex.EncodeToString(oid[:]), name)
	}
	lines.WriteString("\n")
	_, err := io.WriteString(out, lines.String())
	return err
}

// What the refs reach, each object once, a tree's and a blob's name hash from the first tree that names it.
func evsGitBundleInputs(ctx context.Context, files *evsGitScratchFiles, writer *evsGitObjectWriter) ([]*gitPackInput, error) {
	seen := map[EvsGitOid]bool{}
	inputs := []*gitPackInput{}
	// the commits, trees and tags still to read
	waiting := newEvsGitObjectQueue(func(oid EvsGitOid) bool { return seen[oid] })
	add := func(oid EvsGitOid, nameHash uint32) error {
		if seen[oid] {
			return nil
		}
		place, ok := files.places[oid]
		if !ok {
			return fmt.Errorf("%w: a history that names an object it doesn't hold", ErrEvsExport)
		}
		if place.packType != evsGitPackBlob {
			waiting.push(oid)
		}
		seen[oid] = true
		inputs = append(inputs, &gitPackInput{oid: oid, packType: place.packType, size: place.size, nameHash: nameHash})
		return nil
	}
	for _, oid := range files.refs {
		if err := add(oid, 0); err != nil {
			return nil, err
		}
	}
	for 0 < waiting.count() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		oid := waiting.takeLast()
		_, content, err := writer.ReadGitObject(ctx, oid)
		if err != nil {
			return nil, err
		}
		switch files.places[oid].packType {
		case evsGitPackCommit:
			treeOid, parentOids, err := EvsGitCommitGraph(content)
			if err != nil {
				return nil, err
			}
			for _, oid := range append([]EvsGitOid{treeOid}, parentOids...) {
				if err := add(oid, 0); err != nil {
					return nil, err
				}
			}
		case evsGitPackTree:
			entries, err := EvsGitTreeRead(content)
			if err != nil {
				return nil, err
			}
			for _, entry := range entries {
				if EvsGitCanonMode(entry.Mode) == EvsGitModeGitlink {
					// another repository's commit, which is not this one's to hold
					continue
				}
				if err := add(entry.Oid, gitPackNameHash(entry.Name)); err != nil {
					return nil, err
				}
			}
		case evsGitPackTag:
			tag, err := EvsGitTagDecode(content)
			if err != nil {
				return nil, err
			}
			if err := add(tag.ObjectOid, 0); err != nil {
				return nil, err
			}
		}
	}
	// the refs come in a map's order
	slices.SortFunc(inputs, func(a *gitPackInput, b *gitPackInput) int { return bytes.Compare(a.oid[:], b.oid[:]) })
	return inputs, nil
}

// The refs of a repo as a whole copy of it takes them.
type evsStandingRefs struct {
	// The shared branches and tags that stand, main first, the others by name, without the search index's and the large
	// files' own.
	Refs []*evsStandingRef
	// The large files' own ref, nil where nothing was stored there.
	Lfs *protocol.EvsHeadSummary
	// Those whose name doesn't open on this device.
	UnreadCount int
	// Single devices' own refs, whose work may not be on a shared one.
	OwnedCount int
	// How many erasures the repo has had.
	ErasureVersion uint64
}

// One ref, by its name bytes.
type evsStandingRef struct {
	Name []byte
	Head *protocol.EvsHeadSummary
}

// The names alone, as ExportBundle takes them.
func (self *evsStandingRefs) names() [][]byte {
	names := [][]byte{}
	for _, ref := range self.Refs {
		names = append(names, ref.Name)
	}
	return names
}

// The refs that stand now.
func (self *EvsRepo) standingRefs(ctx context.Context) (*evsStandingRefs, error) {
	listing, err := self.ListRefs(ctx, nil)
	if err != nil {
		return nil, err
	}
	mainId, err := self.resolveRefId(ctx, EvsMainRefName, nil)
	if err != nil {
		return nil, err
	}
	standing := &evsStandingRefs{}
	var main *evsStandingRef
	keys := newEvsReadKeys(self)
	for _, head := range listing.Refs {
		if head.GetRefKind() == protocol.EvsRefKind_EVS_REF_ERASURE {
			standing.ErasureVersion = max(standing.ErasureVersion, head.GetVersion())
			continue
		}
		refId, err := IdFromBytes(head.GetRefId())
		if err != nil || head.GetDeleted() {
			continue
		}
		if head.GetRefKind() == protocol.EvsRefKind_EVS_REF_OWNED {
			standing.OwnedCount += 1
			continue
		}
		if head.GetRefKind() != protocol.EvsRefKind_EVS_REF_SHARED {
			continue
		}
		if refId == mainId {
			main = &evsStandingRef{Name: EvsMainRefName, Head: head}
			continue
		}
		refName, err := self.listedRefName(ctx, keys, refId, head)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		switch {
		case err != nil || refName == nil:
			standing.UnreadCount += 1
		case bytes.Equal(refName, EvsLfsRefName):
			standing.Lfs = head
		case !slices.ContainsFunc(evsExportSkippedRefNames, func(skip []byte) bool { return bytes.Equal(refName, skip) }):
			standing.Refs = append(standing.Refs, &evsStandingRef{Name: refName, Head: head})
		}
	}
	slices.SortFunc(standing.Refs, func(a *evsStandingRef, b *evsStandingRef) int { return bytes.Compare(a.Name, b.Name) })
	if main != nil {
		standing.Refs = append([]*evsStandingRef{main}, standing.Refs...)
	}
	return standing, nil
}
