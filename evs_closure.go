//go:build !ios_extension

// CLOSURE, an erasure's re-checkpoint (§11.12's closure and rekey rows; EVS1-M2-30): before the keys of a derived chain
// go, the erasing device writes each file holding the entry again without it, as a whole checkpoint under a fresh
// object key, by a CLOSURE push (flag 128, admin) on the file's own ref, whose payload lists the old chains' keys,
// which erased_sha256 binds, for the ERASE that follows (evs_erase.go), and whose sealed metadata carries its
// erasure's id as its erasure note, the id's 16 bytes and nothing more (§11.12's rekey row; QD-682; EVS-FORMAT.md's
// erasure notes), so a device resuming the erasure finds the CLOSUREs of it that no ERASE followed (ReadClosures).
//
// It goes through Write's planner with every path forced to a checkpoint, so it follows DESIGN-DETAILS 9.2.5: its paths
// stand and have floors, and one refused 412 PATH_EPOCH is re-tokenized with its segments, receipts and slot ids kept,
// so the closure upload is charged once and needs no second wait for its allowance. evs takes one only if each
// change replaces a committed file version and each new chain's record lengths sum to at most Padmé of the replaced
// chain's; else 409 with the paths, which goes back to the caller, as a duplicate CLOSURE's 409 does, which the
// caller's reconcile counts done.
//
// In a record-class repo the new chain's key goes in a new slot, which the CLOSURE introduces, and the old chain's
// slot key is what its erased list names (evs_plan.go's slot-keyed chains).
//
// A versionless file (§11.12's versionless row; EVS2-M10-12) is rewritten in place: the write keeps its path's
// setting, and its forced checkpoint re-encrypts every chunk under a fresh key, in a slot-keyed repo in a new slot
// rather than the path's one key, which the list names with the key of every slot a stored version of the file names
// (EvsRepo.SlotKeysOf). A rewrite within 16 KiB stages in the CLOSURE, which evs counts as an inline record. The purge
// deletes the old ciphertext and slot a minute after the CLOSURE commits. In a general repo a versionless segment's
// key rides its header, so it goes only with the segment, at that purge.
//
// Not built here, and failing closed: ?closure=1 uploads at the storage limit; and reading a CLOSURE that went in
// parts, whose note ReadClosures does not reach.
//
// On desktop and mobile legs. Safe for concurrent use.

package sidecar

import (
	"context"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// What Closure re-checkpoints.
type EvsClosureArgs struct {
	// The erasure it belongs to (§11.12's rekey row), which its sealed note names. Required.
	ErasureId Id
	// The ref's name bytes: nil for main.
	RefName []byte
	// Each file written again without the entry: its new content, the entry gone.
	Writes []*EvsPathWrite
	// The replaced chains' keys, which the ERASE after it lists.
	Erased []*EvsErasedKey
}

// One committed CLOSURE as ReadClosures reads it.
type EvsClosure struct {
	Version         uint64
	PushId          Id
	Time            time.Time
	EraserSidecarId Id
	ErasureId       Id
	// The replaced chains' keys, which the ERASE that follows it lists.
	Keys []*EvsErasedKey
	// Neither the state at its pin nor its signer's right today judges it (evs_erase_judged.go): no device destroys the
	// chains it replaced.
	Unchecked bool
}

// What a push carries beyond its plan's changes: its flags, its erased list, the scope it goes under, and its
// erasure note.
type evsPushExtras struct {
	flags       uint32
	erased      []*EvsErasedKey
	scope       string
	erasureNote []byte
	// An existing owner-bound secret repo's exact base, for device-seal upkeep.
	secretHead *evsSecretWriteHead
	// an index push's: the head's index_epoch it names, which every index push but a CLOSURE carries, and the signed
	// time its builder took first (§11.14's epoch row, DESIGN-DETAILS 1.2.7; SEARCH-M10-13's store over EvsRepo)
	indexEpoch   uint64
	signedTimeMs int64
	// the one head the push may follow, 0 for any (evs_index_store_evs.go's exact push)
	exactVersion uint64
	// a DROP's: the body and lists each statement of it carries (evs_drop_push.go; EVS2-M10-21)
	drop *evsDropSpec
}

// Commits a CLOSURE: see the file header.
func (self *EvsRepo) Closure(ctx context.Context, args *EvsClosureArgs) (*EvsWritePathsResult, error) {
	if args == nil || len(args.Writes) == 0 {
		return nil, fmt.Errorf("%w: a CLOSURE of nothing", ErrEvsWriteInvalid)
	}
	if args.ErasureId == (Id{}) {
		// its sealed note names its erasure, which a resume finds it by (§11.12's reconcile row)
		return nil, fmt.Errorf("%w: a CLOSURE of no erasure", ErrEvsWriteInvalid)
	}
	writes := []*EvsPathWrite{}
	for _, write := range args.Writes {
		if write.Remove || write.Content == nil {
			return nil, fmt.Errorf("%w: a CLOSURE replaces a file version, never removes one", ErrEvsWriteInvalid)
		}
		forced := *write
		forced.ForceCheckpoint = true
		if forced.Options == nil && forced.Versioning == uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT) {
			// a re-checkpoint changes no setting: a versionless file stays versionless, rewritten in place
			forced.Options = &EvsWriteOptions{}
		}
		writes = append(writes, &forced)
	}
	return self.writePaths(ctx, &EvsWritePathsArgs{RefName: args.RefName, Writes: writes}, &evsPushExtras{
		flags: uint32(protocol.EvsPushFlag_EVS_PUSH_CLOSURE), erased: args.Erased, scope: evsScopeAdmin,
		erasureNote: EvsClosureNote(args.ErasureId),
	})
}

// The committed CLOSUREs of a ref after afterVersion, oldest first, each with its erasure's id from its sealed note
// and the keys its payload lists: what a device resuming an erasure reads to find a CLOSURE no ERASE followed
// (§11.12's reconcile row). refName nil is main. A CLOSURE whose note does not open to an erasure id refuses the read.
func (self *EvsRepo) ReadClosures(ctx context.Context, refName []byte, afterVersion uint64) ([]*EvsClosure, error) {
	refId, err := self.resolveRefId(ctx, refName, nil)
	if err != nil {
		return nil, err
	}
	head, err := self.readHeadAlone(ctx, refId, true)
	if err != nil || head.Version == 0 {
		return nil, err
	}
	walked, err := self.client.verifier.walkToHead(ctx, head)
	if err != nil {
		return nil, err
	}
	newest, err := self.client.verifier.config()
	if err != nil {
		return nil, err
	}
	movedThrough := uint64(0)
	if boundary := self.client.MovedBoundary(self.repoId, refId); boundary != nil {
		movedThrough = boundary.Version
	}
	closures := []*EvsClosure{}
	for _, statement := range walked {
		push := statement.Statement.Push
		if statement.Version <= afterVersion || push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_CLOSURE) == 0 {
			continue
		}
		checked, note, err := self.erasureNoteOf(ctx, head, statement)
		if err != nil {
			return nil, err
		}
		erasureId, err := ParseEvsClosureNote(note)
		if err != nil {
			return nil, err
		}
		pushId, _ := IdFromBytes(push.GetPushId())
		signerId, _ := IdFromBytes(push.GetSignerSidecarId())
		judged := statement.Version <= movedThrough
		if !judged {
			if judged, err = evsAdminJudged(newest, self.repoId, signerId, push.GetAuth(), false); err != nil {
				return nil, err
			}
		}
		closures = append(closures, &EvsClosure{
			Version: statement.Version, PushId: pushId, Time: evsTime(push.GetTimeMs()), EraserSidecarId: signerId,
			ErasureId: erasureId, Keys: checked.Erased, Unchecked: !judged,
		})
	}
	return closures, nil
}
