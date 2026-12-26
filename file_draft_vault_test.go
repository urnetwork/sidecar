//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

// The vault a person's drafts are kept in, made as they open the first file to edit (file_draft_vault.go).

import (
	"bytes"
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

// Threads each filed by a write of the vault, as the record's own are.
type testFileDraftThreads struct {
	HarnessThreads
	write func(ctx context.Context) error
}

func (self *testFileDraftThreads) File(ctx context.Context, args *ThreadFileArgs) (*ThreadFiling, error) {
	return nil, self.write(ctx)
}

func (self *testFileDraftThreads) Settings() *ThreadSettings {
	return DefaultThreadSettings()
}

func (self *testFileDraftThreads) Now() time.Time {
	return time.Unix(978307200, 0)
}

// The editor keeps on the device what it could not write, and says that it waits for the store. So a store that is away
// is the answer to each of its writes, a save, a draft's checkpoint and the draft's thread, after as many tries as a
// read has: none of them holds the person for a push's.
func TestFileEditorsWritesAnswerAStoreThatIsAway(t *testing.T) {
	net := newTestConfigNet(t)
	repoId := testConfigId("edited repo")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	core, replica, _ := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{}, net, net.ownerMemberId, net.owner)
	now := time.UnixMilli(net.log.State().TimeMs())
	core.clock = &testConfigClock{now: now}
	core.records = sidecarRecords{networkId: &net.networkId, record: &SidecarRecord{writer: &recordWriter{
		sidecarId: net.owner.sidecarId, identityPublicKey: net.owner.publicKey(), settings: defaultSidecarRecordSettings(), clock: core.clock,
		authFunc: func() RecordAuthView { return newConfigRecordAuth(net.log.State(), now) },
	}}}
	threads := &testFileDraftThreads{}
	component := &sidecarHarness{harness: &Harness{threads: &harnessThreads{store: threads}}}
	component.addOnce.Do(func() {})
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(sidecarModelsComponentName, newSidecarModels, nil),
		newSidecarComputeRegistration(harnessComponentName, func(*Sidecar) (*sidecarHarness, error) { return component, nil }, nil),
	}))
	away, asked := false, []string{}
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !away {
			writer.WriteHeader(http.StatusOK)
			return
		}
		asked = append(asked, request.Method+" "+request.URL.Path)
		writer.WriteHeader(http.StatusServiceUnavailable)
	}), newEvsTestStore(t))
	client := test.client
	client.args.NetworkId, client.args.Identity, client.args.Sign = net.networkId, core.Identity, core.Sign
	client.args.Config = func() GkmAuthView { return net.log.State() }
	client.args.FileStatement = func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
		create := proto.Clone(body).(*protocol.RepoCreate)
		create.Header = net.header()
		net.mustPost(net.owner, signedType, create)
		return nil
	}
	replica.evs = client
	unlockTestFileDevice(t, core)
	settings := DefaultFileEditorSettings()
	drafts, err := core.makePersonDrafts(t.Context(), settings)
	if err != nil {
		t.Fatal(err)
	}
	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	engine := NewAclEngine(net.owner.sidecarId, nil, nil, nil)
	if err := engine.Install(acl, nil); err != nil {
		t.Fatal(err)
	}
	replica.follower.aclEngine = engine
	// the vault's group was formed as it was made; from here on both repos have the keys a write takes
	client.args.Gkm = newEvsTestWriteGkm()
	threads.write = func(ctx context.Context) error {
		_, err := client.Repo(drafts.vault).WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{{Path: "thread", Content: bytes.NewReader([]byte("a thread"))}}})
		return err
	}
	const remote, name = "ur://acme/app", "notes.md"
	target := &fileEvsTarget{sidecar: core, settings: settings, device: net.owner.sidecarId, repoId: repoId, remote: remote}

	away = true
	for _, write := range []struct {
		name string
		run  func() error
	}{
		{name: "a save", run: func() error {
			_, err := target.save(t.Context(), &fileEditorVersion{path: remote + "/" + name}, []byte("the person's"))
			return err
		}},
		{name: "a draft's checkpoint", run: func() error {
			_, err := drafts.replace(t.Context(), NewId(), 0, bytes.NewReader([]byte("the draft")))
			return err
		}},
		{name: "a draft's thread", run: func() error {
			return drafts.file(t.Context(), NewId(), name)
		}},
	} {
		asked = nil
		if err := write.run(); !errors.Is(err, ErrFileHostAway) {
			t.Errorf("%s with the store away: %v", write.name, err)
		}
		if want := client.settings.ReadRetryCount + 1; len(asked) != want {
			t.Errorf("%s asked the store that is away %d times, want %d: %q", write.name, len(asked), want, asked)
		}
	}
}
