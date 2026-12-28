// The versionless write planner (§11.7's Versionless rows; R-EVS-7, R-EVS-14, R-EVS-20, D-EVS-35, D-EVS-36, D-EVS-38,
// D-EVS-40, I-EVS-10, FI-17, FS-64, FS-67, FS-68; EVS2-M10-15): the chain of a file version whose versioning, as
// EvsVersioningFor chose it (evs_versioning.go), is 1 or 2, or whose path's previous version's was, so the planner
// never picks a setting of its own.
//
//	content   one checkpoint record, or 4 MiB chunk records above 8 MiB, never a diff or an inline record, so
//	          checkpoint rules (1) to (3) do not apply; rule (4), a REMOVE generation newer than the key, makes the
//	          next write re-encrypt every chunk; content_sha256, the whole plaintext's SHA-256, joins its sealed fields
//	kinds     kind 5 for what this push writes and for unchanged chunks its path's previous version named as kind 5;
//	          kind 1 for chunks that version named as kind 1 (versioning just turned off; never purged); a staged
//	          locator is never kept, a later version re-staging its bytes
//	staged    a record whose kind-5 segment pads to at most 16 KiB stages in the push (EvsPlannedLink.Staged); a
//	          larger one uploads under a header naming the push, which the sender seals (EVS2-M10-16)
//	keys      a general repo's kind-5 segment carries its key in its sealed header; a slot-keyed repo keeps a
//	          versionless path's one key in a slot only that path's versions name, reused by each next version
//	          (EvsPlannedPath.ReuseSlotKey) until rule (4), a CLOSURE or a rekey draws a fresh one in a new slot, so an
//	          overwrite writes no slot; never a slot that a versioned version names, so the first content written after
//	          versioning went off draws a fresh one, and the next once the path cites no versioned content any more
//	          (EvsCitesVersionedContent)
//	off, on   the transitions are evs_plan_transition.go's
//
//	touch     the git-lfs store's (EvsPathWrite.Touch; EVS2-M10-24): a new version citing the standing chain as it
//	          stands, its sealed fields again, nothing read or uploaded; under a lock it writes 0 and adopts the
//	          kind-5 segments as kind 1 (the on row)
//
// ur/lfs objects never stage (plan-EVS2-small-readings#8), so a touch can always cite them. Not built, failing closed:
// a rename, as the format-1 planner builds none (evs_plan.go's header), so a versionless rename's citation of the
// removed path's unstaged kind-5 chain waits for it; a copy re-uploads, which a write does anyway; a touch in a
// slot-keyed repo, which needs the chain's slot keys opened, is refused (ur/lfs lives in general repos).
//
// On every leg but ios_extension. Not safe for concurrent use: one plan at a time per write.

package sidecar

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether a version's chain is format 2's: it is versionless, or its path's previous version was.
func evsPlanIsFormat2(write *EvsPathWrite, verified *EvsVerifiedPath) bool {
	if write.Versioning != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT) {
		return true
	}
	return verified != nil && verified.Entry != nil && verified.Entry.GetVersioning() != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT)
}

// The SHA-256 of content's whole plaintext, read through one chunk of a blob at a time (R-EVS-14).
func evsContentSha256(content EvsGitDeltaSource) ([]byte, error) {
	digest := sha256.New()
	reader := NewBlobReader(content)
	defer reader.Close()
	if _, err := io.Copy(digest, reader); err != nil {
		return nil, err
	}
	return digest.Sum(nil), nil
}

// Whether a checkpoint of size bytes, its record in a kind-5 segment, pads to at most 16 KiB and so stages: in a
// general repo past the header and the key block, in a slot-keyed one past the header alone.
func evsPlanStages(size uint64, slotKeyed bool) bool {
	offset := uint64(evsKind5KeyedRecordOffset)
	if slotKeyed {
		offset = EvsKind5SegmentHeaderByteCount
	}
	return EvsPadme(offset+EvsRecordByteCount(size)) <= EvsStagedSegmentMaxByteCount
}

// A format-2 version's chain (see the file header): its setting, content_sha256, and its records and kept locators
// by evsPlanFormat2Links' rules, with what the path's previous version and the chain's key give.
func (self *EvsRepo) planFormat2Chain(ctx context.Context, plan *EvsWritePlan, planned *EvsPlannedPath, write *EvsPathWrite, verified *EvsVerifiedPath, previous *EvsChainState, previousContent *Blob, previousKeys *evsChainKeys, previousFields *protocol.EvsSealedFields, oid EvsGitOid) error {
	content := write.Content
	size := uint64(content.Size())
	planned.Versioning = write.Versioning
	removeSince := false
	if previous != nil {
		var err error
		removeSince, err = evsRemoveGenerationSince(ctx, self.client.args.Gkm, self.repoId, previous.KeyGeneration, plan.Generation)
		if err != nil {
			return err
		}
	}
	if planned.Versioning != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT) {
		contentSha256, err := evsContentSha256(content)
		if err != nil {
			return err
		}
		planned.Fields.ContentSha256 = contentSha256
	}
	args := &EvsPlanFormat2Args{
		Versioning: planned.Versioning, Size: size, Oid: oid, Content: content, SlotKeyed: plan.slotKeyed,
		RewriteAll: write.ForceCheckpoint || removeSince, NoStaging: evsIsLfsWrite(write),
	}
	if previous != nil && verified != nil && verified.Entry != nil {
		args.Previous = previous
		args.PreviousVersioning = verified.Entry.GetVersioning()
		args.PreviousChain = verified.Entry.GetChain()
		args.PreviousContent = previousContent
		args.Unchanged = previous.Size == size && previousFields != nil && string(previousFields.GetGitOid()) == string(oid[:])
	}
	links, reason, err := EvsPlanFormat2Links(args)
	if err != nil {
		return err
	}
	planned.Checkpoint = reason
	planned.Chain = links
	// a versionless version never rides inline; a versioned one over versionless content takes the inline rule, so
	// staged content becomes inline again (§11.7's on row)
	planned.Inline = false
	if planned.Versioning == uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT) && len(links) == 1 && links[0].Record != nil &&
		links[0].Record.Kind == protocol.EvsRecordKind_EVS_RECORD_CHECKPOINT {
		planned.Inline = !plan.slotKeyed && EvsPadme(EvsWrappedKeyByteCount+EvsRecordByteCount(size)) <= EvsInlineMaxByteCount
	}
	if plan.slotKeyed {
		for _, link := range links {
			if link.Kept == nil {
				continue
			}
			if previousKeys == nil {
				return fmt.Errorf("%w: a kept locator of a chain whose keys the plan did not open", ErrEvsWriteInvalid)
			}
			slotId, ok := previousKeys.slotOf(link.Kept)
			if !ok {
				return fmt.Errorf("%w: a kept locator under no slot key", ErrEvsWriteInvalid)
			}
			planned.keptSlotIds = append(planned.keptSlotIds, slotId)
		}
		// a versionless path's one key, reused by each next version until rule (4), a CLOSURE or a rekey, or until the
		// last versioned content goes, with which the path's slots stay
		if planned.Versioning != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT) && args.PreviousVersioning != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT) &&
			!args.RewriteAll && previousKeys != nil && previousKeys.versionless != nil &&
			(!EvsCitesVersionedContent(verified.Entry) || evsPlanCitesKind1(links)) {
			planned.chainKey = previousKeys.versionless
			planned.ReuseSlotKey = true
		}
	}
	return nil
}

// Whether a version is versionless: versioning 1 or 2.
func evsVersionless(entry *protocol.EvsEntryVersion) bool {
	return entry.GetVersioning() != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT)
}

// Whether a versionless version cites content of a versioned one, by a kind-1 locator: written while versioning was on, or
// adopted when it came on again, and never purged (§11.7's content row). A versioned version may name its slots too, since
// the citation rule lets a versionless version take such a slot only with a kind-1 locator beside it. So whoever lists what
// a replaced version leaves keeps the slots of one that cites such content (I-EVS-9): which of them holds a versioned
// version's key cannot be told from the version. False for a versioned version, which leaves nothing.
func EvsCitesVersionedContent(entry *protocol.EvsEntryVersion) bool {
	if !evsVersionless(entry) {
		return false
	}
	for _, locator := range entry.GetChain() {
		if protocol.EvsLocatorKind(locator.GetKind()) == protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT {
			return true
		}
	}
	return false
}

// Whether a planned chain has a kind-1 locator.
func evsPlanCitesKind1(links []*EvsPlannedLink) bool {
	return slices.ContainsFunc(links, func(link *EvsPlannedLink) bool {
		return link.Kind == protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT
	})
}

// A touch's version (EvsPathWrite.Touch): the standing version's chain cited as it stands and its sealed fields again,
// read and uploaded nowhere, under the setting the write's options decide on this read of the path. A chain holding a
// staged or inline record, which only its own version cites, and a slot-keyed repo are refused.
func (self *EvsRepo) planTouch(ctx context.Context, plan *EvsWritePlan, result *evsReadResult, planned *EvsPlannedPath, write *EvsPathWrite, verified *EvsVerifiedPath) error {
	if plan.slotKeyed {
		return fmt.Errorf("%w: a touch in a slot-keyed repo", ErrEvsWriteInvalid)
	}
	if verified.Lacking != nil {
		// a version without its content cites nothing worth keeping (evs_read_lacking.go)
		return self.lackingError(result, verified)
	}
	manifest, err := result.keys.manifest(ctx, verified.Statement.Push.GetGeneration())
	if err != nil {
		return err
	}
	fields, err := EvsOpenFieldsFormat2(manifest, verified.Entry.GetSealedFields(), verified.Entry.GetVersioning())
	if err != nil {
		return err
	}
	planned.Fields = proto.Clone(fields).(*protocol.EvsSealedFields)
	versioning := write.Versioning
	if write.Options != nil {
		if versioning, err = write.Options.writeVersioning(self, plan, write, verified); err != nil {
			return err
		}
	}
	planned.Versioning = versioning
	versionless := versioning != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT)
	if versionless && len(planned.Fields.GetContentSha256()) == 0 {
		// a versionless version carries content_sha256, which a versioned base's sealed fields lack
		return fmt.Errorf("%w: a versionless touch of a version with no content_sha256", ErrEvsWriteInvalid)
	}
	if !versionless {
		planned.Fields.ContentSha256 = nil
	}
	for _, locator := range verified.Entry.GetChain() {
		kind := protocol.EvsLocatorKind(locator.GetKind())
		switch {
		case locator.GetStaged() || kind == protocol.EvsLocatorKind_EVS_LOCATOR_INLINE:
			return fmt.Errorf("%w: a touch cites no staged or inline record", ErrEvsWriteInvalid)
		case !versionless && kind == protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT:
			// written 0 under a lock: the on row adopts the kind-5 segment as kind 1, kept for good
			planned.Chain = append(planned.Chain, &EvsPlannedLink{Kept: locator, Kind: protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT})
		default:
			planned.Chain = append(planned.Chain, &EvsPlannedLink{Kept: locator, Kind: kind})
		}
	}
	if len(planned.Chain) == 0 && planned.Fields.GetSize() != 0 {
		return fmt.Errorf("%w: a touch of a version with no chain", ErrEvsWriteInvalid)
	}
	planned.Checkpoint = EvsCheckpointNone
	planned.Inline = false
	return nil
}
