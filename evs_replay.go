// What a reader checks across a ref's statements, beyond each one's signature and ref rules (§11.8's replay row,
// §11.7's mode and versions rows, I-16): rules a head reader applies to every walk, and the per-path version rules a
// replaying reader applies once it holds each push's entry versions.
//
// Every walk: a git-mode ref commits only on its tip, so each push's base_version is the version before it and its
// base_chain C there (TIP); a file-mode push is based at most 63 versions back (the 64-version bound) on a chain the
// walk holds. An exact-head file-mode push must name the immediately preceding version and its chain.
// The ref's kind, mode and owner never change; the authorization and generation pins never fall, and an
// equal version carries an equal chain or commitment; the path epoch never falls, and only a PATH_EPOCH push moves it.
//
// With entry versions (EvsReplayPaths): a write's version is its base entry version + 1 and its base the path's
// newest; a creation's is max(b, m) + 1, b the push's base version and m the path's newest removal, so a path's
// versions never restart (I-EVS-8); a removal is one past the path's last; every entry names its own push. A replay
// that starts above version 0 cannot see a removal before it, and holds a creation only to at least b + 1. Removals
// of a directory reach its children through their own markers, which evs folds, so a child's m here is its own.
//
// A git-mode ref (NewEvsReplayPathsOfMode) holds a creation to exactly its effective base + 1, b under TIP plus, on an
// overlay, the versions its chain names (WithOverlayOffset), and takes a creation over a standing path of the other
// kind (DESIGN-DETAILS 8.2.2's kinds and versions rows).
//
// A failure raises evs_alarm version_rule, and the walk is refused.
//
// Format 2 (ApplyFormat2, evs_verify_format2.go; EVS2-M10-17) adds §11.7's setting and refused rows over each new
// version and the citation rule over the push's new versions (I-EVS-10), each version's base the entry this replay
// holds for its path.
//
// On every leg. EvsReplayPaths is not safe for concurrent use; the functions are.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// An exact-head push can appear only at the version immediately after its signed base, including on a gap read.
func evsCheckExactHeadVersion(push *protocol.EvsPush, version uint64) error {
	if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_EXACT_HEAD) != 0 && (version == 0 || push.GetBaseVersion() != version-1) {
		return fmt.Errorf("%w: an exact-head push at version %d based at %d", ErrEvsChainBroken, version, push.GetBaseVersion())
	}
	return nil
}

// The rules every walk holds, from the chain at fromVersion on.
func evsCheckWalkRules(walked []*EvsVerifiedStatement, fromVersion uint64, fromChain [sha256.Size]byte) error {
	return evsCheckWalkRulesMoved(walked, fromVersion, fromChain, nil, nil)
}

// What a reader's walk that starts past a ref's first statement knows of the ones before it, from its own walk of them,
// so that its first statements take the checks a walk from C_0 gives them. Not changed once a walk is read with it.
type evsWalkBefore struct {
	// the last push before the walk's start, as evsWalkPushOf keeps it
	push *protocol.EvsPush
	// C at the versions up to the walk's start, the start's last, as far down as a push after it may be based
	chains [][sha256.Size]byte
}

// Drops every chain no push after the start may be based on.
func (self *evsWalkBefore) trim() {
	if lag := int(DefaultEvsFormatSettings().FileBaseMaxLag) + 1; lag < len(self.chains) {
		self.chains = slices.Clone(self.chains[len(self.chains)-lag:])
	}
}

// C at version of a walk that starts at fromVersion, false where none is kept. False of nil.
func (self *evsWalkBefore) chainAt(fromVersion uint64, version uint64) ([sha256.Size]byte, bool) {
	if self == nil || fromVersion < version || uint64(len(self.chains)) <= fromVersion-version {
		return [sha256.Size]byte{}, false
	}
	return self.chains[uint64(len(self.chains))-1-(fromVersion-version)], true
}

// The fields of push that evsCheckWalkStep holds the next one to, and none of its changes.
func evsWalkPushOf(push *protocol.EvsPush) *protocol.EvsPush {
	return &protocol.EvsPush{
		RefMode: push.GetRefMode(), RefKind: push.GetRefKind(), OwnerSidecarId: push.GetOwnerSidecarId(), Auth: push.GetAuth(),
		Generation: push.GetGeneration(), GroupId: push.GetGroupId(), GenerationCommitment: push.GetGenerationCommitment(),
		PathEpoch: push.GetPathEpoch(),
	}
}

// A signed moved prefix and the first link after it can contain pins from older independent logs. The ref's
// base chain, kind, owner, generation and path epoch still check throughout the walk. before is what the reader's own
// walk of the statements up to fromVersion left, nil for a walk that knows none of them.
func evsCheckWalkRulesMoved(walked []*EvsVerifiedStatement, fromVersion uint64, fromChain [sha256.Size]byte, boundary *EvsMovedBoundary, before *evsWalkBefore) error {
	chainAt := func(version uint64) ([sha256.Size]byte, bool) {
		if version == fromVersion {
			return fromChain, true
		}
		if version < fromVersion {
			return before.chainAt(fromVersion, version)
		}
		if fromVersion+uint64(len(walked)) < version {
			return [sha256.Size]byte{}, false
		}
		return walked[version-fromVersion-1].Chain, true
	}
	var previous *protocol.EvsPush
	if before != nil {
		previous = before.push
	}
	for _, statement := range walked {
		waiveAuth := boundary != nil && statement.Version-1 <= boundary.Version
		if err := evsCheckWalkStep(previous, statement, waiveAuth, chainAt); err != nil {
			return err
		}
		previous = statement.Statement.Push
	}
	return nil
}

// Checks one link using the chain at its signed base and the preceding push, including across a page boundary.
func evsCheckWalkStep(previous *protocol.EvsPush, statement *EvsVerifiedStatement, waiveAuth bool, chainAt func(uint64) ([sha256.Size]byte, bool)) error {
	push := statement.Statement.Push
	version := statement.Version
	base := push.GetBaseVersion()
	if version <= base {
		return fmt.Errorf("%w: a push at version %d based at %d", ErrEvsChainBroken, version, base)
	}
	switch protocol.EvsRefMode(push.GetRefMode()) {
	case protocol.EvsRefMode_EVS_REF_GIT:
		if base != version-1 {
			return fmt.Errorf("%w: a git-mode push off the tip", ErrEvsChainBroken)
		}
	case protocol.EvsRefMode_EVS_REF_FILE:
		if err := evsCheckExactHeadVersion(push, version); err != nil {
			return err
		}
		if DefaultEvsFormatSettings().FileBaseMaxLag < version-1-base {
			return fmt.Errorf("%w: a file-mode push past the 64-version bound", ErrEvsChainBroken)
		}
	default:
		return fmt.Errorf("%w: ref mode %d", ErrEvsChainBroken, push.GetRefMode())
	}
	if baseChain, ok := chainAt(base); ok {
		firstWithoutChain := base == 0 && len(push.GetBaseChain()) == 0 && push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_EXACT_HEAD) == 0
		if !firstWithoutChain && !bytes.Equal(push.GetBaseChain(), baseChain[:]) {
			return fmt.Errorf("%w: a push based on a chain the ref never held", ErrEvsChainBroken)
		}
	}
	if previous == nil {
		return nil
	}
	if push.GetRefMode() != previous.GetRefMode() || push.GetRefKind() != previous.GetRefKind() ||
		!bytes.Equal(push.GetOwnerSidecarId(), previous.GetOwnerSidecarId()) {
		return fmt.Errorf("%w: a ref whose kind, mode or owner changed", ErrEvsChainBroken)
	}
	if waiveAuth {
		previous = &protocol.EvsPush{
			Auth: push.GetAuth(), Generation: previous.GetGeneration(), GroupId: previous.GetGroupId(),
			GenerationCommitment: previous.GetGenerationCommitment(), PathEpoch: previous.GetPathEpoch(),
		}
	}
	return evsCheckPinsRise(previous, push)
}

// The pins and the path epoch from one committed push to the next never fall (§11.8's fence row, §11.6).
func evsCheckPinsRise(previous *protocol.EvsPush, push *protocol.EvsPush) error {
	switch {
	case push.GetAuth().GetVersion() < previous.GetAuth().GetVersion():
		return fmt.Errorf("%w: an authorization pin fell", ErrEvsChainBroken)
	case push.GetAuth().GetVersion() == previous.GetAuth().GetVersion() &&
		!bytes.Equal(push.GetAuth().GetChain(), previous.GetAuth().GetChain()):
		return fmt.Errorf("%w: one authorization version under two chains", ErrEvsChainBroken)
	case push.GetGeneration() < previous.GetGeneration():
		return fmt.Errorf("%w: a generation pin fell", ErrEvsChainBroken)
	case push.GetGeneration() == previous.GetGeneration() &&
		(!bytes.Equal(push.GetGroupId(), previous.GetGroupId()) ||
			!bytes.Equal(push.GetGenerationCommitment(), previous.GetGenerationCommitment())):
		return fmt.Errorf("%w: one generation under two commitments", ErrEvsChainBroken)
	case push.GetPathEpoch() < previous.GetPathEpoch():
		return fmt.Errorf("%w: a path epoch fell", ErrEvsChainBroken)
	case push.GetPathEpoch() != previous.GetPathEpoch() && push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) == 0:
		return fmt.Errorf("%w: a path epoch moved without a PATH_EPOCH push", ErrEvsChainBroken)
	}
	return nil
}

// One path's state in a replay.
type evsReplayPath struct {
	// its newest version, a removal's included
	version uint64
	removed bool
	// a directory's entry, else a file's
	directory bool
	// its newest version's entry, nil for a removal: the base format 2's citation rule reads (ApplyFormat2)
	entry *protocol.EvsEntryVersion
}

// The per-path version rules of a replaying reader over one ref, fed each committed push with its entry versions in
// order.
type EvsReplayPaths struct {
	// the replay started at version 0, so every removal is in view
	complete bool
	// a git-mode ref (DESIGN-DETAILS 8.2.2's kinds and versions rows): TIP makes every push's effective base its own
	// base b, so a creation is at exactly b + 1 whatever the replay saw before it, and a creation of the other kind
	// over a standing path is a path changing kind, not a conflict
	gitMode bool
	// what a git-mode overlay's chain adds to each push's base (WithOverlayOffset)
	overlayOffset uint64
	paths         map[string]*evsReplayPath
}

// The replay of a git-mode overlay, whose effective base is each push's base plus offset, the versions its overlay
// chain names (DESIGN-DETAILS 8.2.2's versions row; evsservice.EffectiveBaseVersion).
func (self *EvsReplayPaths) WithOverlayOffset(offset uint64) *EvsReplayPaths {
	self.overlayOffset = offset
	return self
}

// A replay of a file-mode ref's statements after fromVersion.
func NewEvsReplayPaths(fromVersion uint64) *EvsReplayPaths {
	return NewEvsReplayPathsOfMode(fromVersion, protocol.EvsRefMode_EVS_REF_FILE)
}

// A replay of the statements after fromVersion of a ref of mode: a git-mode ref takes 8.2.2's kinds and versions rows.
func NewEvsReplayPathsOfMode(fromVersion uint64, mode protocol.EvsRefMode) *EvsReplayPaths {
	return &EvsReplayPaths{
		complete: fromVersion == 0, gitMode: mode == protocol.EvsRefMode_EVS_REF_GIT, paths: map[string]*evsReplayPath{},
	}
}

// Applies one verified push with the entry versions its changes name, by their entry_sha256: holds each change to
// §11.7's versions row and path-level CAS where the replay holds the path. entries maps a change's token path key
// to its EvsEntryVersion bytes; a removal has none.
func (self *EvsReplayPaths) Apply(statement *EvsVerifiedStatement, changes []*EvsCheckedChange, entries map[string][]byte) error {
	push := statement.Statement.Push
	for _, change := range changes {
		key := change.TokenPath.KeyString()
		held := self.paths[key]
		baseEntryVersion := change.Change.GetBaseEntryVersion()
		entryBytes, writes := entries[key]
		if writes != (len(change.Change.GetEntrySha256()) != 0) {
			return fmt.Errorf("%w: a change whose entry is missing or unasked", ErrEvsEntryRefused)
		}
		var version uint64
		var written *protocol.EvsEntryVersion
		directory := false
		if writes {
			directory = evsEntryVersionIsDirectory(entryBytes)
			digest := sha256.Sum256(entryBytes)
			if !bytes.Equal(digest[:], change.Change.GetEntrySha256()) {
				return fmt.Errorf("%w: an entry that does not hash to its change", ErrEvsEntryRefused)
			}
			entry := &protocol.EvsEntryVersion{}
			if err := proto.Unmarshal(entryBytes, entry); err != nil {
				return fmt.Errorf("%w: an entry that does not parse", ErrEvsEntryRefused)
			}
			if !bytes.Equal(entry.GetPushId(), push.GetPushId()) || entry.GetBaseVersion() != push.GetBaseVersion() {
				return fmt.Errorf("%w: an entry of another push", ErrEvsEntryRefused)
			}
			version = entry.GetVersion()
			written = entry
		} else {
			version = baseEntryVersion + 1
		}
		if baseEntryVersion != 0 {
			if writes && version != baseEntryVersion+1 {
				return fmt.Errorf("%w: a write not at its base + 1", ErrEvsVersionRule)
			}
			if held != nil && (held.removed || held.version != baseEntryVersion) {
				return fmt.Errorf("%w: a write based on a version that was not the path's newest", ErrEvsVersionRule)
			}
		} else {
			if !writes {
				return fmt.Errorf("%w: a removal of an absent path", ErrEvsVersionRule)
			}
			if held != nil && !held.removed && (!self.gitMode || held.directory == directory) {
				return fmt.Errorf("%w: a creation of a path that stands", ErrEvsVersionRule)
			}
			standing := uint64(0)
			if held != nil {
				standing = held.version
			}
			least := max(push.GetBaseVersion(), standing) + 1
			if self.gitMode {
				// every earlier version is at most the effective base, b and the overlay chain's versions, so TIP makes
				// max(b, m) + 1 exactly that + 1
				if version != push.GetBaseVersion()+self.overlayOffset+1 {
					return fmt.Errorf("%w: a git-mode creation not at its effective base + 1", ErrEvsVersionRule)
				}
			} else if version < least || (self.complete && version != least) {
				return fmt.Errorf("%w: a creation not at max(b, m) + 1", ErrEvsVersionRule)
			}
		}
		self.paths[key] = &evsReplayPath{version: version, removed: !writes, directory: directory, entry: written}
	}
	return nil
}
