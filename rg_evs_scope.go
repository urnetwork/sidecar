//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// A native search binds the reader identity, authorization and EVS pin
// for every directory and result. The pin store's lease spans the walk.
package sidecar

import (
	"context"
	"crypto/sha256"

	"github.com/urnetwork/sidecar/protocol"
)

// Epoch changes can leave the same logical path and even version visible
// under a different grant. Recheck the authenticated chain as well.
type rgEvsAuthority struct {
	networkId   Id
	sidecarId   Id
	clientId    Id
	generation  int64
	authVersion uint64
	authChain   [sha256.Size]byte
}

// The configuration must still authorize the identity using this reader.
func rgEvsAuthorityOf(repo *EvsRepo) (rgEvsAuthority, error) {
	if repo == nil || repo.client == nil || repo.client.args.Identity == nil {
		return rgEvsAuthority{}, errHarnessDesignNotAllowed
	}
	identity := repo.client.args.Identity()
	if identity == nil || identity.SidecarId == (Id{}) || identity.NetworkId == (Id{}) || identity.NetworkId != repo.client.NetworkId() {
		return rgEvsAuthority{}, errHarnessDesignNotAllowed
	}
	state, err := repo.client.verifier.config()
	if err != nil {
		return rgEvsAuthority{}, err
	}
	pin := state.Pin()
	if pin == nil || pin.GetVersion() == 0 || len(pin.GetChain()) != sha256.Size {
		return rgEvsAuthority{}, errHarnessDesignNotAllowed
	}
	return rgEvsAuthority{networkId: identity.NetworkId, sidecarId: identity.SidecarId, clientId: identity.ClientId, generation: identity.Generation, authVersion: pin.GetVersion(), authChain: [sha256.Size]byte(pin.GetChain())}, nil
}

// The lease is released by the root directory, never by its descendants.
type rgEvsFrame struct {
	repo      *EvsRepo
	authority rgEvsAuthority
	pin       *EvsPin
	reseeds   uint64
	release   func()
}

// Establish the scope before the first network lookup. A private vault
// permits ordinary shared files only, never record streams or a raw log.
func (self *rgEvsRef) bindFrame(ctx context.Context) error {
	repo, ok := self.repo.Reader.(*EvsRepo)
	if !ok {
		return nil
	}
	auth, err := rgEvsAuthorityOf(repo)
	if err != nil {
		return err
	}
	row, err := repo.repoRow()
	if err != nil {
		return err
	}
	switch row.GetKind() {
	case protocol.RepoKind_REPO_KIND_GENERAL:
		if AclRepoIsInbox(row) {
			return errHarnessDesignNotAllowed
		}
	case protocol.RepoKind_REPO_KIND_VAULT:
		if !self.repo.Private || self.filesOnly {
			return errHarnessDesignNotAllowed
		}
		refId, err := repo.resolveRefId(ctx, self.ref, nil)
		if err != nil {
			return err
		}
		head, err := repo.readHeadAlone(ctx, refId, true)
		if err != nil {
			return err
		}
		if head == nil || head.Head == nil || !head.pinned || head.Gap || head.RefId != refId || head.RepoId != repo.repoId || head.Head.GetDeleted() || head.Head.GetBase() != nil || head.Head.GetRefMode() != protocol.EvsRefMode_EVS_REF_FILE || head.Head.GetRefKind() != protocol.EvsRefKind_EVS_REF_SHARED {
			return errHarnessDesignNotAllowed
		}
		self.refId, self.head = head.RefId, head.Version
	default:
		return errHarnessDesignNotAllowed
	}
	self.frame = &rgEvsFrame{repo: repo, authority: auth}
	return nil
}

// Pin the version or reject a crossing update. The digest and reseed
// counter distinguish a different history with a reused version number.
func (self *rgEvsRef) retainFrame() error {
	frame := self.frame
	if frame == nil {
		return nil
	}
	pins := frame.repo.client.pins
	id := frame.repo.repoId
	frame.release = pins.beginRead(id, self.refId)
	frame.reseeds = pins.reseedCount(id, self.refId)
	return self.checkFrame()
}

// This is checked before receiving file data and again before delivery.
func (self *rgEvsRef) checkFrame() error {
	frame := self.frame
	if frame == nil {
		return nil
	}
	auth, err := rgEvsAuthorityOf(frame.repo)
	if err != nil {
		return errHarnessDesignNotAllowed
	}
	if auth != frame.authority {
		// the configuration moved, which may have changed what this device may read: a new search asks it again
		return ErrSearchCursorExpired
	}
	pins := frame.repo.client.pins
	id := frame.repo.repoId
	pin, ok, err := pins.Pin(id, self.refId)
	if err != nil {
		return err
	}
	if !ok || pin == nil || pin.Version != self.head || frame.pin != nil && frame.pin.Chain != pin.Chain || pins.reseedCount(id, self.refId) != frame.reseeds {
		return ErrSearchCursorExpired
	}
	frame.pin = pin
	return nil
}

// An online version has a sealed provenance receipt before the first
// body object. Offline reads still apply the same mark at delivery.
type rgEvsGuardedBuffer struct {
	harnessLimitedBuffer
	ref      *rgEvsRef
	path     string
	admitted bool
}

// The inclusion flag has already tainted the run before opening a root.
// A withheld file may only be examined for the anonymous match count.
func (self *rgEvsGuardedBuffer) admitEvsContent(ctx context.Context, info *EvsFileInfo) error {
	ref := self.ref
	if info == nil || info.RefId != ref.refId || info.HeadVersion != ref.head || !ref.repo.Allow(string(ref.ref), self.path) {
		return ErrSearchCursorExpired
	}
	if err := ref.checkFrame(); err != nil {
		return err
	}
	if err := ref.mark(ctx, info); err != nil {
		return err
	}
	self.admitted = true
	return nil
}
