//go:build sidecar_testhooks && !ios_extension && !js

package sidecar

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
)

// SearchTestEvsCut is the verified CUT set read from a real EVS index head.
type SearchTestEvsCut struct {
	RefVersion uint64
	Set        *protocol.IndexErasureSet
	Commit     uint64
	Signer     Id
	Masks      bool
}

// ReadSearchTestEvsCut checks the native index view's mask for one committed
// document version. The physical entries remain readable until the CLOSURE.
func ReadSearchTestEvsCut(ctx context.Context, repo *EvsRepo, key [indexIdByteCount]byte, version uint64, isAdmin func(Id) bool) (*SearchTestEvsCut, error) {
	store := newIndexEvsStore(repo, nil, false)
	refId, err := store.refId(ctx)
	if err != nil {
		return nil, err
	}
	kind, err := repo.repoKind()
	if err != nil {
		return nil, err
	}
	view, err := indexLoadView(ctx, &indexViewArgs{
		store: store, repoId: repo.repoId, refId: refId, repoKind: kind,
		isAdmin:  func(file *indexFileVersion) bool { return isAdmin(file.signerSidecarId) },
		settings: DefaultIndexFormatSettings(),
	})
	if err != nil {
		return nil, err
	}
	if view.erasureSetUnreadable {
		return nil, errors.New("the native view could not verify the CUT set")
	}
	observed := &SearchTestEvsCut{RefVersion: view.head.version}
	if view.erasureSet != nil {
		observed.Set = view.erasureSet
		observed.Commit = view.erasureSetFile.commitVersion
		observed.Signer = view.erasureSetFile.signerSidecarId
		observed.Masks = view.erased(key, version)
	}
	return observed, nil
}
