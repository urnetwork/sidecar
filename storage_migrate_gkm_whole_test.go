//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar_test

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestStorageMigrateKeysWholeSnapshotCopiesOnlyRepoObjectsInOrder(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	backend := newStorageExportTestBackend(t, clock, nil)
	repoId, groupId, memberId, networkId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	formKey := fmt.Sprintf("gkm/repo/%s/%020d", sidecar.EvsKeyId(repoId), 1)
	ownerKey := sidecar.GkmGroupOwnerPath(groupId)
	generationKey := sidecar.GkmGenerationPath(groupId, 1)
	recoveryKey := fmt.Sprintf("gkm/recovery/%s/%s/%020d/0123456789abcdef/fedcba9876543210",
		sidecar.EvsKeyId(memberId), sidecar.EvsKeyId(groupId), 1)
	marshal := func(message proto.Message) []byte {
		t.Helper()
		raw, err := proto.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	storageExportTestPut(t, backend, formKey, marshal(&bridge.Signed{
		Type: uint32(bridge.SignedType_SIGNED_GROUP_FORM),
		Body: marshal(&protocol.GroupForm{RepoId: repoId.Bytes(), GroupId: groupId.Bytes(), Generation: 1}),
	}))
	storageExportTestPut(t, backend, ownerKey, marshal(&protocol.GkmGroupOwner{RepoId: repoId.Bytes(), NetworkId: networkId.Bytes()}))
	storageExportTestPut(t, backend, generationKey, []byte("sealed generation"))
	storageExportTestPut(t, backend, recoveryKey, []byte("sealed recovery wrap"))
	storageExportTestPut(t, backend, "gkm/rk/"+sidecar.EvsKeyId(sidecar.NewId()), []byte("per-device reader key"))
	storageExportTestPut(t, backend, "gkm/"+sidecar.EvsKeyId(sidecar.NewId())+"/unrelated", []byte("another group"))
	hold, err := backend.HoldExport(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Release()
	if err := sidecar.VisitStorageGkmRepoObjects(ctx, hold, repoId, nil); err != nil {
		t.Fatal(err)
	}
	var keys []string
	if err := sidecar.VisitStorageGkmRepoObjects(ctx, hold, repoId, func(object *sidecar.StorageObject) error {
		keys = append(keys, object.Key)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(keys, []string{formKey, ownerKey, generationKey, recoveryKey}) {
		t.Fatalf("the copy received %v", keys)
	}
	hold.Release()
	storageExportTestDelete(t, backend, generationKey)
	incomplete, err := backend.HoldExport(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer incomplete.Release()
	if err := sidecar.VisitStorageGkmRepoObjects(ctx, incomplete, repoId, nil); !errors.Is(err, sidecar.ErrStorageMigrationIncomplete) {
		t.Fatalf("a snapshot without its generation: %v", err)
	}
}
