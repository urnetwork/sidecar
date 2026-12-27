// A merged repo's EvsMoved signed again by another repo admin (§11.13.1's vouch row; I-EVS's boundary row in 11.9). A
// reader takes a merged history on the word of the repo admin who signed each ref's EvsMoved: at the pin that names
// where it still retains that pin, and after a start past a newer base only while the signer is one now. So before the
// device that moved a repo in is removed, or stops administering it, another repo admin's device signs the same boundary
// at a pin of its own, and where the removal could not wait, at once after.
//
//	owed     a ref's EvsMoved whose signer is leaving, or is no standing repo admin in the newest state
//	proof    this device vouches only for a boundary it can itself take:
//	           taken     the reader's own rule takes the EvsMoved now, or took it since this start (MovedBoundary)
//	           retained  its pin lies before what this device retains, and its signer was a repo admin at the oldest
//	                     state it does retain: a device that starts at a base from before the removal
//	           read      this device's own pin of the ref, which it raised over a history it verified, lies on the chain
//	                     that goes on from the moved head: a device that read the repo before the removal
//	sign     the held boundary's ref, head, migration, source Genesis and refs_proof, with this device's newest pin, sent
//	         alone through POST .../migrate, which evs takes from that repo admin alone (evsservice's
//	         migrate_moved_again.go). Without the proof the log's merge entry would answer for it no more once a base folds
//	         that pin (evs_moved_statement.go's again row)
//	admin    a device that is no repo admin yet and that §8.8 lets add itself files its own RepoAdmin{add} first
//	vault    a vault merged into another of its member's has no ref of its own to sign for: its entries stand in a merge
//	         stream, which the record looks at and vouches for beside these (evsMovedRecords)
//
// A device administers a repo by its row there or by the network's policy, and either vouches alike: both are asked with
// EvsAdminAtPin, at the EvsMoved's pin or in the newest state. Nothing here changes what a reader takes, and a device that could not sign a move into the repo now signs none.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// This device holds no proof of the merged history the EvsMoved closes, so it signs none again.
	ErrEvsMovedUnproven = errors.New("evs: nothing this device verified proves the merged history")
	// This device may not sign for the repo: it is no repo admin there and may not make itself one.
	ErrEvsMovedNotAdmin = errors.New("evs: this device may not sign for what was moved into the repo")
	// The repo is on its way into the store, so its move signs for it.
	ErrEvsMovedNotActive = errors.New("evs: the repo is not active in the store")
	// The store takes no EvsMoved again, an older one.
	ErrEvsMovedAgainUnsupported = errors.New("evs: the store takes no EvsMoved again")
	// The server did not answer for another ref or repo, so it was not asked about this one.
	errEvsMovedAway = fmt.Errorf("evs: not asked, since an answer before it did not come: %w", context.DeadlineExceeded)
)

// One merged ref whose EvsMoved another repo admin has to sign again.
type EvsMovedOwed struct {
	RefId   Id
	Version uint64
	// Who signed the one the store holds.
	SignerId Id
	// Why it is owed still after this device tried; nil once it signed it again.
	Err error

	boundary *EvsMovedBoundary
	// a look shows a ref whose signer stands too
	owed bool
	// signs for a merge stream of the record's at auth, which no route of evs's takes; nil for a ref a merge moved
	vouch func(ctx context.Context, auth *bridge.AuthPin) error
}

// The signer of a Signed EvsMoved, unverified.
func EvsMovedSignerId(signedBytes []byte) (Id, error) {
	_, boundary, err := parseEvsMoved(signedBytes)
	if err != nil {
		return Id{}, err
	}
	return boundary.SignerId, nil
}

// Whether sidecarId administers the repo in state and its device stands there: who could sign a move into it now.
// EvsRepoAdminIn asks the repo's rows alone, which a revoked device's outlives.
func EvsRepoAdminStands(state GkmAuthView, repoId Id, sidecarId Id) bool {
	authority, ok := state.(evsMovedAdminView)
	if !ok {
		return false
	}
	admin, err := authority.EvsAdminAtPin(repoId, sidecarId)
	return err == nil && admin
}

// The record's part for a vault others of its member's were merged into (record_merge_vouch.go), whose history stands on
// the EvsMoved in each merge stream.
type evsMovedRecords interface {
	// Who stands for each closed merge stream of the repo, and those for which nobody does once leavingIds are gone.
	lookMergedStreams(ctx context.Context, repoId Id, leavingIds []Id) (signerIds []Id, owed []*EvsMovedOwed, err error)
}

// What one look at a repo's merged refs found.
type evsMovedLook struct {
	// Whether a merge made the repo, or a whole move of a merged one.
	merged bool
	// Whether the repo is a vault, into which another may be merged at any time.
	vault bool
	// The record's streams are not bound here yet, so a later look has to ask for them.
	unbound bool
	// Who signed the EvsMoved of each merged ref, whether or not it is owed.
	signerIds []Id
	owed      []*EvsMovedOwed
}

// The merged refs of the repo whose EvsMoved is owed: signed by one of leavingIds, or by a device that stands as no repo
// admin now. Each has its proof looked for, Err naming what is missing. None for a repo no merge made, which costs one
// call; a vault's merge streams are looked at whatever made it.
func (self *EvsRepo) MovedOwed(ctx context.Context, leavingIds []Id) ([]*EvsMovedOwed, error) {
	look, err := self.lookMoved(ctx, leavingIds)
	if err != nil {
		return nil, err
	}
	return look.owed, nil
}

// Runs one step of a look or a signing within MovedAgainWait: a store that does not answer ends it, where a repo of many
// refs takes as long as its store needs for all of them.
func (self *EvsRepo) movedStep(ctx context.Context, step func(ctx context.Context) error) error {
	stepCtx, cancel := context.WithTimeout(ctx, self.client.settings.MovedAgainWait)
	defer cancel()
	err := step(stepCtx)
	if err != nil && stepCtx.Err() != nil && !errors.Is(err, stepCtx.Err()) {
		return fmt.Errorf("%w: %w", stepCtx.Err(), err)
	}
	return err
}

// MovedOwed with who signed every ref's.
func (self *EvsRepo) lookMoved(ctx context.Context, leavingIds []Id) (*evsMovedLook, error) {
	state, err := self.client.verifier.config()
	if err != nil {
		return nil, err
	}
	path := "/evs/v1/repos/" + evsUrlId(self.repoId)
	repo := &protocol.EvsRepoObject{}
	if err := self.movedStep(ctx, func(ctx context.Context) error {
		return self.client.http.callMessage(ctx, &evsCall{
			route: "GET /evs/v1/repos/{repo_id}", method: http.MethodGet, path: path, repoId: self.repoId, role: evsScopeRead, retry: true,
		}, repo)
	}); err != nil {
		return nil, err
	}
	if repo.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		return nil, ErrEvsMovedNotActive
	}
	// every merge carries its keys' floor, and so does a whole move of a merged repo
	look := &evsMovedLook{merged: repo.GetMovedGkmFloor() != 0, vault: repo.GetKind() == protocol.RepoKind_REPO_KIND_VAULT}
	if look.merged {
		if err := self.lookMovedRefs(ctx, state, leavingIds, look); err != nil {
			return nil, err
		}
	}
	if !look.vault {
		return look, nil
	}
	records := self.client.movedAgain.boundRecords()
	if records == nil {
		look.unbound = true
		return look, nil
	}
	err = self.movedStep(ctx, func(ctx context.Context) error {
		signerIds, owed, err := records.lookMergedStreams(ctx, self.repoId, leavingIds)
		look.signerIds, look.owed = append(look.signerIds, signerIds...), append(look.owed, owed...)
		return err
	})
	if err != nil {
		return nil, err
	}
	return look, nil
}

// Adds to look the refs a merge moved into the repo.
func (self *EvsRepo) lookMovedRefs(ctx context.Context, state GkmAuthView, leavingIds []Id, look *evsMovedLook) error {
	refs := &protocol.EvsRefsReply{}
	path := "/evs/v1/repos/" + evsUrlId(self.repoId) + "/refs"
	if err := self.movedStep(ctx, func(ctx context.Context) error {
		return self.client.http.callMessage(ctx, &evsCall{
			route: "GET /evs/v1/repos/{repo_id}/refs", method: http.MethodGet, path: path, repoId: self.repoId, role: evsScopeRead, retry: true,
		}, refs)
	}); err != nil {
		return err
	}
	refIds := []Id{}
	for _, ref := range refs.GetRefs() {
		if refId, err := IdFromBytes(ref.GetRefId()); err == nil && ref.GetVersion() != 0 {
			refIds = append(refIds, refId)
		}
	}
	// what each ref shows, nil for one no merge moved
	shown := make([]*EvsMovedOwed, len(refIds))
	errs := make([]error, len(refIds))
	evsMovedEach(len(refIds), self.client.settings.MovedAgainParallelCount, func(i int) bool {
		shown[i], errs[i] = self.lookMovedRef(ctx, state, refIds[i], leavingIds)
		return errs[i] == nil
	})
	for i, ref := range shown {
		switch {
		case errs[i] != nil:
			return errs[i]
		case ref != nil:
			look.signerIds = append(look.signerIds, ref.SignerId)
			if ref.owed {
				look.owed = append(look.owed, ref)
			}
		}
	}
	return nil
}

// The ref as the store shows it, owed where its signer leaves or stands no more, with its proof looked for; nil for one
// that no merge moved.
func (self *EvsRepo) lookMovedRef(ctx context.Context, state GkmAuthView, refId Id, leavingIds []Id) (*EvsMovedOwed, error) {
	var served []byte
	if err := self.movedStep(ctx, func(ctx context.Context) error {
		var err error
		served, err = self.servedMoved(ctx, refId)
		return err
	}); err != nil || len(served) == 0 {
		return nil, err
	}
	_, boundary, err := parseEvsMoved(served)
	if err != nil || boundary.RepoId != self.repoId || boundary.RefId != refId {
		return nil, nil
	}
	ref := &EvsMovedOwed{RefId: refId, Version: boundary.Version, SignerId: boundary.SignerId, boundary: boundary}
	if slices.Contains(leavingIds, boundary.SignerId) || !EvsRepoAdminStands(state, self.repoId, boundary.SignerId) {
		ref.owed, ref.Err = true, self.proveMoved(ctx, state, boundary)
	}
	return ref, nil
}

// The Signed EvsMoved the store serves with the ref's head, nil for none: a read above every version, which sends no
// statement or object. The reader's own rule keeps it where it takes it (acceptMovedServed).
func (self *EvsRepo) servedMoved(ctx context.Context, refId Id) ([]byte, error) {
	reply, objects, err := self.client.postRead(ctx, self.repoId, &protocol.EvsReadRequest{
		RefId: refId.Bytes(), PinVersion: math.MaxUint64 - 1, Fresh: true,
	})
	if err != nil {
		return nil, err
	}
	objects.close()
	return reply.movedServed, nil
}

// What lets this device vouch for boundary (the file header's proof row), nil once one of them does.
func (self *EvsRepo) proveMoved(ctx context.Context, state GkmAuthView, boundary *EvsMovedBoundary) error {
	if kept := self.client.MovedBoundary(self.repoId, boundary.RefId); kept != nil {
		if kept.Version != boundary.Version || kept.Chain != boundary.Chain {
			return fmt.Errorf("%w: another boundary than the one this device took", ErrEvsMovedUnproven)
		}
		return nil
	}
	if retained, ok := state.(interface{ OldestRetained() *ConfigState }); ok {
		_, err := VerifyEvsMoved(state, boundary.Signed, self.repoId, boundary.RefId)
		if oldest := retained.OldestRetained(); errors.Is(err, ErrGkmAuthNotRetained) && oldest != nil {
			if _, err := VerifyEvsMoved(oldest, boundary.Signed, self.repoId, boundary.RefId); err == nil {
				return nil
			}
		}
	}
	return self.proveMovedByPin(ctx, boundary)
}

// Whether this device's own pin of the ref lies on the chain that goes on from the moved head: every version at or below
// a pin was verified when it was raised, the merged ones with it, whatever the EvsMoved is worth now.
func (self *EvsRepo) proveMovedByPin(ctx context.Context, boundary *EvsMovedBoundary) error {
	pin, held, err := self.client.pins.Pin(self.repoId, boundary.RefId)
	if err != nil {
		return err
	}
	if !held || pin.Version < boundary.Version {
		return ErrEvsMovedUnproven
	}
	version, chain := boundary.Version, boundary.Chain
	for version < pin.Version {
		var page *protocol.EvsLogReply
		if err := self.movedStep(ctx, func(ctx context.Context) error {
			var err error
			page, _, err = self.client.http.logPage(ctx, self.repoId, boundary.RefId, version, evsLogPageLimits{through: pin.Version})
			return err
		}); err != nil {
			return err
		}
		before := version
		for _, read := range page.GetStatements() {
			if read.GetVersion() <= version {
				continue
			}
			if read.GetVersion() != version+1 || pin.Version < read.GetVersion() {
				break
			}
			statement, err := parseEvsStatementForChain(read.GetStatement())
			if err != nil {
				return fmt.Errorf("%w: %w", ErrEvsMovedUnproven, err)
			}
			pushId, err := IdFromBytes(statement.Push.GetPushId())
			if err != nil {
				return fmt.Errorf("%w: %w", ErrEvsMovedUnproven, err)
			}
			version, chain = read.GetVersion(), EvsChainNext(chain, pushId, statement.Sha256)
		}
		if version == before {
			return fmt.Errorf("%w: a gap in the log above the moved head", ErrEvsMovedUnproven)
		}
	}
	if chain != pin.Chain {
		return fmt.Errorf("%w: this device's pin is off the moved head's chain", ErrEvsMovedUnproven)
	}
	return nil
}

// A statement of either format, parsed for the push id and hash its version's chain value takes.
func parseEvsStatementForChain(statementBytes []byte) (*EvsStatement, error) {
	statement, err := ParseEvsStatement(statementBytes)
	if errors.Is(err, ErrEvsFormatUnsupported) {
		return ParseEvsStatementFormat2(statementBytes)
	}
	return statement, err
}

// Signs each owed ref's boundary again at this device's newest pin and files it, each ref's Err saying what came of it.
// A store that does not answer for one is asked for no other. The error is one that ends the whole repo: the context's, or
// that this device may not sign for it at all.
func (self *EvsRepo) SignMovedAgain(ctx context.Context, owed []*EvsMovedOwed) error {
	proven := slices.DeleteFunc(slices.Clone(owed), func(ref *EvsMovedOwed) bool { return ref.Err != nil })
	if len(proven) == 0 {
		return nil
	}
	identity := self.client.args.Identity()
	state, err := self.client.verifier.config()
	if err != nil {
		return err
	}
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	if !EvsRepoAdminStands(state, self.repoId, identity.SidecarId) {
		file := self.client.args.fileMovedAdmin
		if file == nil {
			file = self.statements()
		}
		config, ok := state.(*ConfigState)
		if !ok || !config.movedAdminMayAdd(self.repoId, identity.SidecarId) || file == nil {
			return ErrEvsMovedNotAdmin
		}
		if err := self.movedStep(ctx, func(ctx context.Context) error {
			return file(ctx, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
				RepoId: self.repoId.Bytes(), SidecarId: identity.SidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
			})
		}); err != nil {
			return fmt.Errorf("evs: RepoAdmin: %w", err)
		}
		if state, err = self.client.verifier.config(); err != nil {
			return err
		}
	}
	for _, ref := range proven {
		// one that is not come to
		ref.Err = errEvsMovedAway
	}
	auth := state.Pin()
	evsMovedEach(len(proven), self.client.settings.MovedAgainParallelCount, func(i int) bool {
		ref := proven[i]
		ref.Err = self.movedStep(ctx, func(ctx context.Context) error {
			if ref.vouch != nil {
				return ref.vouch(ctx, auth)
			}
			return self.signMovedAgain(ctx, auth, ref.boundary)
		})
		return !errors.Is(ref.Err, context.DeadlineExceeded) && ctx.Err() == nil
	})
	return ctx.Err()
}

// signMovedRef of a boundary the store holds already, filed and kept as this reader's own.
func (self *EvsRepo) signMovedAgain(ctx context.Context, auth *bridge.AuthPin, boundary *EvsMovedBoundary) error {
	signed, err := SignEvsMoved(EvsMovedSign(self.client.args.Sign), &EvsMovedArgs{
		RepoId: self.repoId, RefId: boundary.RefId, Version: boundary.Version, Chain: boundary.Chain,
		MigrationId: boundary.MigrationId, SourceGenesisSha256: boundary.SourceGenesisSha256, Auth: auth, RefsProof: boundary.RefsProof,
	})
	if err != nil {
		return err
	}
	// neither api's gate nor evs's may hold this device's RepoAdmin yet
	err = self.callFreshAdmin(ctx, &evsCall{
		route: "POST /evs/v1/repos/{repo_id}/migrate", method: http.MethodPost, path: "/evs/v1/repos/" + evsUrlId(self.repoId) + "/migrate",
		repoId: self.repoId, role: evsScopeAdmin, body: &protocol.EvsMigrateRequest{Moved: signed}, retry: true,
	}, func(err error) bool {
		return IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE) ||
			errors.Is(err, errEvsNoServiceToken) && sidecarServiceTokenRefusalOf(err).scopeRefused
	})
	unsupported := IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
	if err != nil && !unsupported {
		return err
	}
	// what the store serves now says whether it stands: another repo admin's in place of this one too, as two that sign
	// at once leave one of the two
	served, err := self.servedMoved(ctx, boundary.RefId)
	if err != nil {
		return err
	}
	signerId, err := EvsMovedSignerId(served)
	switch {
	case err != nil:
		return err
	case signerId != boundary.SignerId:
		return nil
	case unsupported:
		return ErrEvsMovedAgainUnsupported
	}
	return fmt.Errorf("%w: the store still serves the EvsMoved of %s", ErrEvsStatementRefused, signerId)
}
