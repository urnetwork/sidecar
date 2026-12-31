// A merged repo's boundary per ref (§11.6's EvsMoved, §11.13.1's boundary row, D-EVS-82; owner decision 816).
//
//	sign     at a merge's cut-over the driver, a repo admin in the destination, signs per ref an EvsMoved naming the
//	         moved head as the source held it, v and C_v, the migration's id and the SHA-256 of the source store's
//	         Signed Genesis, with its destination authorization pin (SIGNED_EVS_MOVED, purpose evs-moved); the destination keeps it at reseed/<repo>/<ref> and
//	         serves it with the head as it serves an EvsReseed (EVS_READ_OBJECT_RESEED)
//	file     EvsRepo.FileMoved is that act for a repo: after the copy's final round, each ref's head in the mover's
//	         mirror is the moved head, signed and sent alone through POST .../migrate (EvsMigrateRequest.moved) while
//	         the destination's repo/ still reads arriving, since activation needs every ref's EvsMoved
//	accept   a reader takes a served EvsMoved only from a repo admin of the repo at its signed destination pin, for this repo and
//	         ref, its signature checked, at every read of a head, before anything walks it (evs_read.go's
//	         acceptMovedServed); once taken the ref's boundary stands on the client's verifier, in memory
//	         (EvsClient.MovedBoundary), and the walk takes the history at or below it as storage_migrate_boundary.go
//	         says. A walk that comes before any read of the head since the start asks for it (askMoved)
//	whole    a whole move needs none: its pins lie in the log it carries (D-EVS-82)
//
//	later    a signer that is no admin any more, and a pin that the reader no longer retains, as every one is to a device
//	         that joined at a later base: then the log's merge entry of the source store judges, by the exact ref and head
//	         that refs_proof leads to (evs_moved_refs.go; decision 1439). So a person's files outlive the device that
//	         brought them, and that device can add nothing. Where the log has no entry for the source, only a signer that
//	         is an admin still counts, since it could sign the same today
//	again    a boundary that another repo admin signed again (evs_moved_again.go) counts while that admin stands, and past
//	         retention only over what the entry names too, where the log has one
//
// A legacy EvsMoved without a signed pin is still judged at the newest state.
//
// The migrate route verifies the driver's boundary against the destination's staged head and migration.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The purpose a Signed EvsMoved is signed under (§6.11).
const evsMovedPurpose = "evs-moved"

// The authorization log's effective EVS-admin judgment at the historical state's own time.
type evsMovedAdminView interface {
	EvsAdminAtPin(repoId Id, sidecarId Id) (bool, error)
}

// Whether the signed destination position lets sidecarId administer repoId, including its kind and consent rules.
func (self *ConfigState) EvsAdminAtPin(repoId Id, sidecarId Id) (bool, error) {
	acl, err := self.Acl()
	if err != nil {
		return false, err
	}
	access := acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, time.UnixMilli(self.TimeMs()))
	return access.Rights.Has(AclEvsAdmin), nil
}

// A merged ref's boundary as a reader verified it.
type EvsMovedBoundary struct {
	RepoId Id
	RefId  Id
	// The moved head: v and C_v as the source held them.
	Version             uint64
	Chain               [sha256.Size]byte
	MigrationId         Id
	SourceGenesisSha256 []byte
	// The destination authorization position signed by the driver. Nil in earlier boundaries.
	Auth *bridge.AuthPin
	// The way from this ref and head to the root over the repo's moved refs (EvsMovedRefs). Nil in earlier boundaries.
	RefsProof *protocol.EvsMerkleProof
	// The repo admin in the destination that signed it, who vouches for the history at or below it.
	SignerId Id
	// The Signed EvsMoved, byte for byte.
	Signed []byte
	// what this reader proved of the history at or below it (storage_migrate_boundary.go), set once it is kept
	vouch *evsMovedVouch
}

// What the driver signs at a ref's cut-over.
type EvsMovedArgs struct {
	RepoId              Id
	RefId               Id
	Version             uint64
	Chain               [sha256.Size]byte
	MigrationId         Id
	SourceGenesisSha256 []byte
	Auth                *bridge.AuthPin
	RefsProof           *protocol.EvsMerkleProof
}

// The EvsMoved body of args.
func NewEvsMovedBody(args *EvsMovedArgs) ([]byte, error) {
	if args == nil || args.RepoId == (Id{}) || args.RefId == (Id{}) || args.MigrationId == (Id{}) || args.Version == 0 {
		return nil, fmt.Errorf("%w: an EvsMoved needs its repo, ref, head and migration", ErrEvsStatementRefused)
	}
	if len(args.SourceGenesisSha256) != sha256.Size {
		return nil, fmt.Errorf("%w: an EvsMoved needs the source Genesis's SHA-256", ErrEvsStatementRefused)
	}
	if args.Auth != nil && len(args.Auth.GetChain()) != sha256.Size {
		return nil, fmt.Errorf("%w: an EvsMoved's destination authorization pin", ErrEvsStatementRefused)
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsMoved{
		RepoId:              args.RepoId.Bytes(),
		RefId:               args.RefId.Bytes(),
		Version:             args.Version,
		Chain:               bytes.Clone(args.Chain[:]),
		MigrationId:         args.MigrationId.Bytes(),
		SourceGenesisSha256: bytes.Clone(args.SourceGenesisSha256),
		Auth:                args.Auth,
		RefsProof:           args.RefsProof,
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
	if sign == nil {
		return nil, fmt.Errorf("%w: no signer", ErrEvsStatementRefused)
	}
	signed, err := sign(evsMovedPurpose, bridge.SignedType_SIGNED_EVS_MOVED, body, nil)
	if err != nil {
		return nil, err
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(signed)
}

// This Sidecar's Signed EvsMoved of args.
func (self *Sidecar) SignEvsMoved(args *EvsMovedArgs) ([]byte, error) {
	return SignEvsMoved(self.Sign, args)
}

// The destination answered an EvsMoved's filing at another head than the one signed: it holds another history of the
// ref than the one the mover's mirror ends at.
var ErrEvsMovedHead = errors.New("evs: an EvsMoved filed at another head")

// What the driver files at a merged repo's cut-over (EvsRepo.FileMoved).
type EvsMovedFileArgs struct {
	// The migration the destination placed the repo arriving under.
	MigrationId Id
	// SHA-256 of the source store's Signed Genesis.
	SourceGenesisSha256 []byte
	// The mirror the copy's final round sent, read after the source's repo/ turned moving, so each ref's head there
	// is the moved head. Nil is this client's own mirror of the repo.
	Mirror *EvsMirrorStore
}

// One ref's EvsMoved as the driver signed and filed it.
type EvsMovedFiled struct {
	RefId Id
	// The moved head the EvsMoved names: v and C_v as the mirror holds them.
	Version uint64
	Chain   [sha256.Size]byte
	// The Signed EvsMoved, byte for byte as it was sent.
	Signed []byte
	// Why the destination did not take it; nil when it did.
	Refused error
	// The versions the ref holds without their content with nothing to explain it, as the destination answered: what its
	// source had lost before (evs_reseed_lost.go).
	Lost      []*EvsReseedLost
	LostCount uint64
}

// Whether every ref's EvsMoved was taken.
func EvsMovedAllFiled(filed []*EvsMovedFiled) bool {
	return !slices.ContainsFunc(filed, func(ref *EvsMovedFiled) bool { return ref.Refused != nil })
}

// The cut-over's EvsMoved of every ref of the repo (see the file header's file row): self is the destination's repo,
// arriving under args.MigrationId, and this client's signer one of its admins there. Each ref the mirror holds a
// version of, the erasure ref among them, is signed over the mirror's head of it and sent alone through POST
// .../migrate, in ref order, the erasure ref first as the copy sends it. A ref the destination already keeps the same
// boundary for answers as the first filing did, so a run killed between two refs files the rest when run again. An
// error is the mirror's, the signer's or the context's, with the refs before it filed; what the destination refused is
// each ref's Refused, and the refs after it are still tried.
func (self *EvsRepo) FileMoved(ctx context.Context, args *EvsMovedFileArgs) ([]*EvsMovedFiled, error) {
	if args == nil || args.MigrationId == (Id{}) || len(args.SourceGenesisSha256) != sha256.Size {
		return nil, fmt.Errorf("%w: an EvsMoved needs its migration and the source Genesis's SHA-256", ErrEvsStatementRefused)
	}
	store := args.Mirror
	if store == nil {
		var err error
		if store, err = self.client.Mirror(self.repoId); err != nil {
			return nil, err
		}
	}
	if store.RepoId() != self.repoId {
		return nil, fmt.Errorf("%w: a mirror of another repo", ErrEvsStatementRefused)
	}
	auth, err := self.movedFilingPin()
	if err != nil {
		return nil, err
	}
	refs, err := store.Refs()
	if err != nil {
		return nil, err
	}
	erasureRefId := EvsErasureRefId(self.repoId)
	slices.SortFunc(refs, func(a *EvsMirrorRef, b *EvsMirrorRef) int {
		if (a.RefId == erasureRefId) != (b.RefId == erasureRefId) {
			if a.RefId == erasureRefId {
				return -1
			}
			return 1
		}
		return a.RefId.Cmp(b.RefId)
	})
	byId := slices.SortedFunc(slices.Values(refs), func(a *EvsMirrorRef, b *EvsMirrorRef) int { return a.RefId.Cmp(b.RefId) })
	moved := NewEvsMovedRefs(self.repoId)
	for _, ref := range byId {
		moved.Add(ref.RefId, ref.Version, ref.Chain)
	}
	filed := []*EvsMovedFiled{}
	for _, ref := range refs {
		if ref.Version == 0 {
			// a ref the mirror holds no version of moved no history: nothing to vouch for
			continue
		}
		if err := ctx.Err(); err != nil {
			return filed, err
		}
		entry, err := self.signMovedRef(args, auth, moved, ref)
		if err != nil {
			return filed, err
		}
		filed = append(filed, entry)
		entry.Refused = self.fileMoved(ctx, entry)
		if err := ctx.Err(); err != nil {
			return filed, err
		}
	}
	return filed, nil
}

// The verified destination authorization position included in each signed witness.
func (self *EvsRepo) movedFilingPin() (*bridge.AuthPin, error) {
	state, err := self.client.verifier.config()
	if err != nil {
		return nil, err
	}
	auth := state.Pin()
	if auth == nil || len(auth.GetChain()) != sha256.Size {
		return nil, fmt.Errorf("%w: the destination's verified authorization pin", ErrEvsNoConfig)
	}
	return auth, nil
}

// Signs one ref's exact verified head, one of refs, for filing in the destination.
func (self *EvsRepo) signMovedRef(args *EvsMovedFileArgs, auth *bridge.AuthPin, refs *EvsMovedRefs, ref *EvsMirrorRef) (*EvsMovedFiled, error) {
	proof, ok := refs.Proof(ref.RefId)
	if !ok {
		return nil, fmt.Errorf("%w: ref %s isn't among the refs that move", ErrEvsStatementRefused, ref.RefId)
	}
	signed, err := SignEvsMoved(EvsMovedSign(self.client.args.Sign), &EvsMovedArgs{
		RepoId: self.repoId, RefId: ref.RefId, Version: ref.Version, Chain: ref.Chain,
		MigrationId: args.MigrationId, SourceGenesisSha256: args.SourceGenesisSha256, Auth: auth, RefsProof: proof,
	})
	if err != nil {
		return nil, err
	}
	return &EvsMovedFiled{RefId: ref.RefId, Version: ref.Version, Chain: ref.Chain, Signed: signed}, nil
}

// One ref's Signed EvsMoved, alone in a migrate call, the same bytes again after a 429 or a 503 that refuses nothing:
// evs keeps the boundary create-once, so equal bytes sent twice are one filing. A 200 that names a head other than the
// one signed is refused: the destination holds another history.
func (self *EvsRepo) fileMoved(ctx context.Context, entry *EvsMovedFiled) error {
	call := &evsCall{
		route:  "POST /evs/v1/repos/{repo_id}/migrate",
		method: http.MethodPost,
		path:   "/evs/v1/repos/" + evsUrlId(self.repoId) + "/migrate",
		repoId: self.repoId,
		role:   evsScopeAdmin,
		body:   &protocol.EvsMigrateRequest{Moved: entry.Signed},
		retry:  true,
	}
	reply := &protocol.EvsPushReply{}
	if err := self.client.http.callMessage(ctx, call, reply); err != nil {
		return err
	}
	if version := reply.GetVersion(); version != entry.Version {
		return fmt.Errorf("%w: at %d, signed over %d", ErrEvsMovedHead, version, entry.Version)
	}
	return self.takeMovedLosses(ctx, entry, reply)
}

// Whether signedBytes carry the Signed EvsMoved type, which a read's reseed frame may carry in place of an EvsReseed.
func EvsSignedIsMoved(signedBytes []byte) bool {
	if len(signedBytes) == 0 {
		return false
	}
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
	auth := moved.GetAuth()
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil || moved.GetVersion() == 0 ||
		len(moved.GetSourceGenesisSha256()) != sha256.Size || auth != nil && len(auth.GetChain()) != sha256.Size {
		return nil, nil, fmt.Errorf("%w: an EvsMoved out of shape", ErrEvsStatementRefused)
	}
	return signed, &EvsMovedBoundary{
		RepoId: repoId, RefId: refId, Version: moved.GetVersion(), Chain: chain, MigrationId: migrationId,
		SourceGenesisSha256: bytes.Clone(moved.GetSourceGenesisSha256()), Auth: auth, RefsProof: moved.GetRefsProof(),
		SignerId: signerId, Signed: bytes.Clone(signedBytes),
	}, nil
}

// Checks a Signed EvsMoved against state: for repoId and refId, by one of the repo's admins there, its signature by
// that admin's identity key. The boundary it names, or ErrEvsStatementRefused.
func VerifyEvsMoved(state GkmAuthView, signedBytes []byte, repoId Id, refId Id) (*EvsMovedBoundary, error) {
	boundary, err := VerifyEvsMovedInRepo(state, signedBytes, repoId)
	if err != nil {
		return nil, err
	}
	if boundary.RefId != refId {
		return nil, fmt.Errorf("%w: an EvsMoved of another ref", ErrEvsStatementRefused)
	}
	return boundary, nil
}

// Verifies a repo admin's Signed EvsMoved for repoId, when the signed body is the route's source of the ref id.
func VerifyEvsMovedInRepo(state GkmAuthView, signedBytes []byte, repoId Id) (*EvsMovedBoundary, error) {
	signed, boundary, err := parseEvsMoved(signedBytes)
	if err != nil {
		return nil, err
	}
	if boundary.RepoId != repoId {
		return nil, fmt.Errorf("%w: an EvsMoved of another repo", ErrEvsStatementRefused)
	}
	if state == nil {
		return nil, fmt.Errorf("%w: an EvsMoved with no destination state", ErrEvsNoConfig)
	}
	if boundary.Auth != nil {
		at, err := state.At(boundary.Auth)
		if errors.Is(err, ErrGkmAuthNotRetained) {
			return verifyEvsMovedPastRetention(state, signed, boundary, err)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: an EvsMoved's destination authorization: %w", ErrEvsStatementRefused, err)
		}
		if at == nil || at.Pin().GetVersion() != boundary.Auth.GetVersion() ||
			!bytes.Equal(at.Pin().GetChain(), boundary.Auth.GetChain()) {
			return nil, fmt.Errorf("%w: an EvsMoved's destination authorization: %w", ErrEvsStatementRefused, ErrGkmAuthOffChain)
		}
		authority, ok := at.(evsMovedAdminView)
		if !ok {
			return nil, fmt.Errorf("%w: the EvsMoved's destination policy at its pin", ErrEvsNoConfig)
		}
		admin, err := authority.EvsAdminAtPin(repoId, boundary.SignerId)
		if err != nil {
			return nil, fmt.Errorf("%w: the EvsMoved's destination policy at its pin: %w", ErrEvsNoConfig, err)
		}
		if !admin {
			return nil, fmt.Errorf("%w: an EvsMoved by a non-admin at its pin", ErrEvsStatementRefused)
		}
		if err := checkEvsMovedSignerNow(state, boundary, true); err != nil {
			return nil, err
		}
		state = at
	} else if !EvsRepoAdminIn(state, repoId, boundary.SignerId) || !EvsRepoAdminStands(state, repoId, boundary.SignerId) {
		return nil, fmt.Errorf("%w: an EvsMoved by a non-admin", ErrEvsStatementRefused)
	}
	if err := bridge.VerifySigned(signed, evsMovedPurpose, bridge.SignedType_SIGNED_EVS_MOVED, bridge.SignedKeyAlgSigning, state.IdentityKey(boundary.SignerId)); err != nil {
		return nil, fmt.Errorf("%w: an EvsMoved's signature: %w", ErrEvsStatementRefused, err)
	}
	return boundary, nil
}

// Whether a boundary whose signer had the right at its pin still counts. retained is whether state holds that pin's state.
// A signer that is an admin of the repo still could sign the same today. For any other, which could sign under a date before
// its removal, and past retention, the merge entry of the store that the boundary names judges by the exact content
// (decision 1439). A boundary that needs an entry and has none is refused.
func checkEvsMovedSignerNow(state GkmAuthView, boundary *EvsMovedBoundary, retained bool) error {
	entry, given := hostedMergeEntryIn(state, [sha256.Size]byte(boundary.SourceGenesisSha256))
	giverId := boundary.SignerId
	if retained || !given || !entry.GivesOver(boundary.SignerId) {
		admin, err := evsAdminStands(state, boundary.RepoId, boundary.SignerId)
		switch {
		case err != nil:
			return fmt.Errorf("%w: the EvsMoved's destination policy: %w", ErrEvsNoConfig, err)
		case admin && (retained || !given):
			return nil
		case !given:
			return fmt.Errorf("%w: an EvsMoved by a signer that is no admin any more: %w", ErrEvsStatementRefused, errMergeEntryVouchesNot)
		case admin:
			// signed again (evs_moved_again.go): held to what the store's own device brought
			giverId = entry.SidecarId
		}
	}
	return checkEvsMovedByEntry(state, entry, boundary, giverId)
}

// Whether the log's merge entry names this very ref and head as what giverId's move brought (evs_moved_refs.go).
func checkEvsMovedByEntry(state GkmAuthView, entry ConfigHostedMerge, boundary *EvsMovedBoundary, giverId Id) error {
	brought, err := hostedMergeBrought(state, entry, boundary.RepoId, giverId, boundary.MigrationId)
	if err != nil {
		return fmt.Errorf("%w: an EvsMoved: %w", ErrEvsStatementRefused, err)
	}
	if !boundary.amongRefs(brought.RefsSha256) {
		return fmt.Errorf("%w: an EvsMoved: %w: another ref or head", ErrEvsStatementRefused, errMergeEntryVouchesNot)
	}
	return nil
}

// Whether sidecarId administers repoId in state, standing there now.
func evsAdminStands(state GkmAuthView, repoId Id, sidecarId Id) (bool, error) {
	row := state.SidecarRow(sidecarId)
	if row == nil || row.GetRevokedAt() != 0 || row.GetParkedAt() != 0 {
		return false, nil
	}
	if view, ok := state.(evsMovedAdminView); ok {
		return view.EvsAdminAtPin(repoId, sidecarId)
	}
	return EvsRepoAdminIn(state, repoId, sidecarId), nil
}

// An EvsMoved signed at a pin before what state retains (notRetained; the file header's later row). In each case its
// signer is one that this log had admitted at that pin.
func verifyEvsMovedPastRetention(state GkmAuthView, signed *bridge.Signed, boundary *EvsMovedBoundary, notRetained error) (*EvsMovedBoundary, error) {
	if err := checkEvsMovedSignerNow(state, boundary, false); err != nil {
		return nil, fmt.Errorf("%w: %w", err, notRetained)
	}
	identityKey, err := evsUnjudgedSignerKey(state, boundary.SignerId, boundary.Auth)
	if err != nil {
		return nil, err
	}
	if err := bridge.VerifySigned(signed, evsMovedPurpose, bridge.SignedType_SIGNED_EVS_MOVED, bridge.SignedKeyAlgSigning, identityKey); err != nil {
		return nil, fmt.Errorf("%w: an EvsMoved's signature: %w", ErrEvsStatementRefused, err)
	}
	return boundary, nil
}

// Checks a served Signed EvsMoved against the reader's verified authorization log and keeps its boundary on the client,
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
	if self.moved == nil {
		return nil, fmt.Errorf("%w: a verifier that keeps no boundary", ErrEvsStatementRefused)
	}
	return self.moved.keep(boundary)
}

// The ref's verified boundary, nil for a ref no merge moved.
func (self *EvsClient) MovedBoundary(repoId Id, refId Id) *EvsMovedBoundary {
	if self.verifier == nil || self.verifier.moved == nil {
		return nil
	}
	return self.verifier.moved.boundary(repoId, refId)
}

// The verified boundaries of one EvsClient's refs, which its verifiers share (EvsVerifier.moved). They are kept in
// memory alone: evs serves a merged ref's EvsMoved with its head, so after a restart the first read of the head takes it
// again, and a walk that comes before one asks for it (EvsVerifier.askMoved).
type evsMovedBoundaries struct {
	stateLock sync.Mutex
	refs      map[evsMovedRef]*EvsMovedBoundary
}

// One ref of one repo: what a boundary is kept by.
type evsMovedRef struct {
	repoId Id
	refId  Id
}

// A client's boundaries, none kept yet.
func newEvsMovedBoundaries() *evsMovedBoundaries {
	return &evsMovedBoundaries{refs: map[evsMovedRef]*EvsMovedBoundary{}}
}

// The boundary kept for the ref, nil for none.
func (self *evsMovedBoundaries) boundary(repoId Id, refId Id) *EvsMovedBoundary {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refs[evsMovedRef{repoId: repoId, refId: refId}]
}

// Keeps boundary, or answers the one already kept for its ref: a second one with another head is refused, since a
// merge's history has one boundary per ref. One of the same head that another repo admin signed again (§11.13.1's vouch
// row) takes its place with all that was proved of the history, so that later reads find the bytes served kept.
func (self *evsMovedBoundaries) keep(boundary *EvsMovedBoundary) (*EvsMovedBoundary, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ref := evsMovedRef{repoId: boundary.RepoId, refId: boundary.RefId}
	if kept := self.refs[ref]; kept != nil {
		if kept.Version != boundary.Version || kept.Chain != boundary.Chain {
			return nil, fmt.Errorf("%w: a second EvsMoved of the ref with another head", ErrEvsStatementRefused)
		}
		if bytes.Equal(kept.Signed, boundary.Signed) {
			return kept, nil
		}
		boundary.vouch = kept.vouch
		self.refs[ref] = boundary
		return boundary, nil
	}
	boundary.vouch = &evsMovedVouch{}
	self.refs[ref] = boundary
	return boundary, nil
}
