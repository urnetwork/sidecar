//go:build !sidecar_http && !ios_extension

// The filing of the repos a left device's own island starts with, where a device files at all: a browser's worker has none.
package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device files no repo unasked where the store in use is no island it holds (DESIGN 11.13.1's move row).
func TestLeftRepoFiledOnlyOnTheDevicesOwnIsland(t *testing.T) {
	sidecar, _, _ := newActTestSidecar(t)
	if sidecar.storageJoinHoldsIsland() {
		t.Fatal("the store in use is this device's island already")
	}
	create := &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL}
	if err := sidecar.fileLeftRepo(t.Context(), bridge.SignedType_SIGNED_REPO_CREATE, create); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("a repo is filed unasked on another's store: %v", err)
	}
}
