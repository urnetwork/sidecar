// A merged repo's boundary per ref (§11.6's EvsMoved, §11.13.1's boundary row, D-EVS-82; owner decision 816).
//
//	sign     at a merge's cut-over the driver, a repo admin in the destination, signs per ref an EvsMoved naming the
//	         moved head as the source held it, v and C_v, the migration's id and the SHA-256 of the source store's
//	         Signed Genesis (SIGNED_EVS_MOVED, purpose evs-moved); the destination keeps it at reseed/<repo>/<ref> and
//	         serves it with the head as it serves an EvsReseed (EVS_READ_OBJECT_RESEED)
//	accept   a reader takes a served EvsMoved only from a repo admin of the repo at its newest state, for this repo and
//	         ref, its signature checked; once taken the ref's boundary stands on the client (EvsClient.MovedBoundary),
//	         and the walk takes the history at or below it as storage_migrate_boundary.go says
//	whole    a whole move needs none: its pins lie in the log it carries (D-EVS-82)
//
// DESIGN.md says the signer is "a repo admin judged at the EvsMoved's own pin", but EvsMoved's body carries no auth
// pin (§11.6's message), so the reader judges it at its newest state, as AcceptReseed judges an EvsReseed.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"weak"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The purpose a Signed EvsMoved is signed under (§6.11).
const evsMovedPurpose = "evs-moved"

// A merged ref's boundary as a reader verified it.
type EvsMovedBoundary struct {
	RepoId Id
	RefId  Id
	// The moved head: v and C_v as the source held them.
	Version             uint64
	Chain               [sha256.Size]byte
	MigrationId         Id
	SourceGenesisSha256 []byte
	// The repo admin in the destination that signed it, who vouches for the history at or below it.
	SignerId Id
	// The Signed EvsMoved, byte for byte.
	Signed []byte
}

// What the driver signs at a ref's cut-over.
type EvsMovedArgs struct {
	RepoId              Id
	RefId               Id
	Version             uint64
	Chain               [sha256.Size]byte
	MigrationId         Id
	SourceGenesisSha256 []byte
}

// The EvsMoved body of args.
func NewEvsMovedBody(args *EvsMovedArgs) ([]byte, error) {
	if args == nil || args.RepoId == (Id{}) || args.RefId == (Id{}) || args.MigrationId == (Id{}) || args.Version == 0 {
		return nil, fmt.Errorf("%w: an EvsMoved needs its repo, ref, head and migration", ErrEvsStatementRefused)
	}
	if len(args.SourceGenesisSha256) != sha256.Size {
		return nil, fmt.Errorf("%w: an EvsMoved needs the source Genesis's SHA-256", ErrEvsStatementRefused)
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsMoved{
		RepoId:              args.RepoId.Bytes(),
		RefId:               args.RefId.Bytes(),
		Version:             args.Version,
		Chain:               bytes.Clone(args.Chain[:]),
		MigrationId:         args.MigrationId.Bytes(),
		SourceGenesisSha256: bytes.Clone(args.SourceGenesisSha256),
	})
}

// A signer of statements: Sidecar.Sign, or a test's.
type EvsMovedSign func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error)

// The Signed EvsMoved of args, by sign (the driver's identity key), as evs keeps it at reseed/<repo>/<ref>.
func SignEvsMoved(sign EvsMovedSign, args *EvsMovedArgs) ([]byte, error) {
	body, err := NewEvsMovedBody(args)
	if err != nil {
		return nil, err
	}
	signed, err := sign(evsMovedPurpose, bridge.SignedType_SIGNED_EVS_MOVED, body, nil)
	if err != nil {
		return nil, err
	}
	return proto.Marshal(signed)
}

// This Sidecar's Signed EvsMoved of args.
func (self *Sidecar) SignEvsMoved(args *EvsMovedArgs) ([]byte, error) {
	return SignEvsMoved(self.Sign, args)
}

// Whether signedBytes parse as a Signed EvsMoved, which a read reply's reseed frame may carry in place of an EvsReseed.
func evsSignedIsMoved(signedBytes []byte) bool {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return false
	}
	return signed.GetType() == uint32(bridge.SignedType_SIGNED_EVS_MOVED)
}

// The fields of a Signed EvsMoved, unverified.
func parseEvsMoved(signedBytes []byte) (*bridge.Signed, *EvsMovedBoundary, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return nil, nil, fmt.Errorf("%w: an EvsMoved that does not parse", ErrEvsStatementRefused)
	}
	moved := &protocol.EvsMoved{}
	if err := proto.Unmarshal(signed.GetBody(), moved); err != nil {
		return nil, nil, fmt.Errorf("%w: an EvsMoved body that does not parse", ErrEvsStatementRefused)
	}
	repoId, err1 := IdFromBytes(moved.GetRepoId())
	refId, err2 := IdFromBytes(moved.GetRefId())
	migrationId, err3 := IdFromBytes(moved.GetMigrationId())
	signerId, err4 := IdFromBytes(signed.GetSignerId())
	chain, err5 := EvsChainFromBytes(moved.GetChain())
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil || moved.GetVersion() == 0 || len(moved.GetSourceGenesisSha256()) != sha256.Size {
		return nil, nil, fmt.Errorf("%w: an EvsMoved out of shape", ErrEvsStatementRefused)
	}
	return signed, &EvsMovedBoundary{
		RepoId: repoId, RefId: refId, Version: moved.GetVersion(), Chain: chain, MigrationId: migrationId,
		SourceGenesisSha256: bytes.Clone(moved.GetSourceGenesisSha256()), SignerId: signerId, Signed: bytes.Clone(signedBytes),
	}, nil
}

// Checks a Signed EvsMoved against state: for repoId and refId, by one of the repo's admins there, its signature by
// that admin's identity key. The boundary it names, or ErrEvsStatementRefused.
func VerifyEvsMoved(state GkmAuthView, signedBytes []byte, repoId Id, refId Id) (*EvsMovedBoundary, error) {
	signed, boundary, err := parseEvsMoved(signedBytes)
	if err != nil {
		return nil, err
	}
	if boundary.RepoId != repoId || boundary.RefId != refId {
		return nil, fmt.Errorf("%w: an EvsMoved of another repo or ref", ErrEvsStatementRefused)
	}
	repo := state.Repo(repoId)
	if repo == nil || !evsRepoAdmin(state, repo, boundary.SignerId) {
		return nil, fmt.Errorf("%w: an EvsMoved by a non-admin", ErrEvsStatementRefused)
	}
	if err := bridge.VerifySigned(signed, evsMovedPurpose, bridge.SignedType_SIGNED_EVS_MOVED, bridge.SignedKeyAlgEd25519, state.IdentityKey(boundary.SignerId)); err != nil {
		return nil, fmt.Errorf("%w: an EvsMoved's signature: %w", ErrEvsStatementRefused, err)
	}
	return boundary, nil
}

// Checks a served Signed EvsMoved at the reader's newest state (VerifyEvsMoved) and keeps its boundary on the client,
// where the walk finds it. A boundary already kept with another head is never replaced: the merge's history has one
// boundary per ref.
func (self *EvsVerifier) AcceptMoved(signedBytes []byte, repoId Id, refId Id) (*EvsMovedBoundary, error) {
	state, err := self.config()
	if err != nil {
		return nil, err
	}
	boundary, err := VerifyEvsMoved(state, signedBytes, repoId, refId)
	if err != nil {
		return nil, err
	}
	return self.client.keepMovedBoundary(boundary)
}

// The ref's verified boundary, nil for a ref no merge moved.
func (self *EvsClient) MovedBoundary(repoId Id, refId Id) *EvsMovedBoundary {
	key := weak.Make(self)
	evsMovedBoundariesLock.Lock()
	defer evsMovedBoundariesLock.Unlock()
	return evsMovedBoundaries[key][evsMovedRef{repoId, refId}]
}

func (self *EvsClient) keepMovedBoundary(boundary *EvsMovedBoundary) (*EvsMovedBoundary, error) {
	key := weak.Make(self)
	evsMovedBoundariesLock.Lock()
	defer evsMovedBoundariesLock.Unlock()
	refs, ok := evsMovedBoundaries[key]
	if !ok {
		refs = map[evsMovedRef]*EvsMovedBoundary{}
		evsMovedBoundaries[key] = refs
		runtime.AddCleanup(self, func(key weak.Pointer[EvsClient]) {
			evsMovedBoundariesLock.Lock()
			delete(evsMovedBoundaries, key)
			evsMovedBoundariesLock.Unlock()
		}, key)
	}
	ref := evsMovedRef{boundary.RepoId, boundary.RefId}
	if kept := refs[ref]; kept != nil {
		if kept.Version != boundary.Version || kept.Chain != boundary.Chain {
			return nil, fmt.Errorf("%w: a second EvsMoved of the ref with another head", ErrEvsStatementRefused)
		}
		return kept, nil
	}
	refs[ref] = boundary
	return boundary, nil
}

type evsMovedRef struct {
	repoId Id
	refId  Id
}

// Each EvsClient's boundaries, kept beside it as the migration engine is beside its Sidecar, so EvsClient's struct is
// unchanged.
var (
	evsMovedBoundariesLock sync.Mutex
	evsMovedBoundaries     = map[weak.Pointer[EvsClient]]map[evsMovedRef]*EvsMovedBoundary{}
)
