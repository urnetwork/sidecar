//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

// The vault a person's drafts are kept in, made as they open the first file to edit (file_draft_vault.go).

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Opening a file to edit files the vault of a person who has none, on the device they opened it on: where the filing is
// refused the editor says why besides that there is no vault, and once it goes through the drafts stand in the vault it
// made, which a second open finds.
func TestFileEditorMakesTheVaultItsDraftsNeed(t *testing.T) {
	net := newTestConfigNet(t)
	core, replica, _ := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{}, net, net.ownerMemberId, net.owner)
	now := time.UnixMilli(net.log.State().TimeMs())
	core.clock = &testConfigClock{now: now}
	core.records = sidecarRecords{networkId: &net.networkId, record: &SidecarRecord{writer: &recordWriter{
		sidecarId: net.owner.sidecarId, identityPublicKey: net.owner.publicKey(), settings: defaultSidecarRecordSettings(), clock: core.clock,
		authFunc: func() RecordAuthView { return newConfigRecordAuth(net.log.State(), now) },
	}}}
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(sidecarModelsComponentName, newSidecarModels, nil),
	}))
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusOK)
	}), newEvsTestStore(t))
	refused, filed := errors.New("the log is away"), []Id{}
	away := true
	test.client.args.FileStatement = func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
		if away {
			return refused
		}
		create := proto.Clone(body).(*protocol.RepoCreate)
		create.Header = net.header()
		net.mustPost(net.owner, signedType, create)
		filed = append(filed, Id(create.GetRepoId()))
		return nil
	}
	replica.evs = test.client
	if core.EvsClient() != test.client {
		t.Fatal("the fixture's device has no evs client")
	}
	// a file of a folder the person added
	unlockTestFileDevice(t, core)
	workspace := newTestFileNames(t, "notes.md")
	workspace.names.setDevice(net.owner.sidecarId)
	root, anchor, err := fileFolderDirectory(workspace.HostPath())
	if err != nil {
		t.Fatal(err)
	}
	folder := &fileFolder{root: filepath.ToSlash(root), anchor: anchor, deviceId: net.owner.sidecarId, names: &workspace.names, ready: true}
	if _, err := core.folderSet().register(folder.root, folder); err != nil {
		t.Fatal(err)
	}
	if opened, err := core.FileOpen(t.Context(), FileOpenArgs{Path: folder.root + "/notes.md"}); opened != nil || !errors.Is(err, ErrThreadVaultUnavailable) || !errors.Is(err, refused) {
		t.Fatalf("an open whose vault could not be filed: %+v, %v", opened, err)
	}
	away = false
	for range 2 {
		drafts, err := core.makePersonDrafts(t.Context(), DefaultFileEditorSettings())
		if err != nil {
			t.Fatal(err)
		}
		if len(filed) != 1 || drafts.vault != filed[0] || drafts.device != net.owner.sidecarId {
			t.Fatalf("the drafts stand in %s on %s, the vaults filed are %v", drafts.vault, drafts.device, filed)
		}
	}
}
