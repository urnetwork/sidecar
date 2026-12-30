//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// A computer in the person's own cloud becomes the network's store only once what the devices hold can move into it (owner
// decision 1481).

package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// As an app asks its daemon, whose own engine brings the files over: a cloud is listed as one that takes the store. With an
// engine that can't, none is, and a create that asks for it all the same is refused before anything is written, invited or
// made. The same computer without the store goes on.
func TestDaemonCloudOffersNoStoreWhileFilesCannotFollow(t *testing.T) {
	world := newTestCloudDaemonWorld(t)
	offered := func() bool {
		t.Helper()
		clouds := []*CloudOffer{}
		if rpcErr := world.call(t, DaemonModeControl, DaemonMethodCloudClouds, &DaemonCloudStackParams{}, false, &clouds); rpcErr != nil || len(clouds) != 1 {
			t.Fatalf("cloud.clouds: %+v, %+v", clouds, rpcErr)
		}
		return clouds[0].Store
	}
	if !offered() {
		t.Fatal("a computer in the cloud isn't offered as the network's store, though the files can follow")
	}
	installTestStorageNoMerge(t, world.sidecar)
	if offered() {
		t.Fatal("a computer in the cloud is offered as the network's store")
	}
	params := &DaemonCloudCreateParams{CloudCreateParams: *testCloudCreateParams()}
	params.Store = true
	rpcErr := world.call(t, DaemonModeControl, DaemonMethodCloudCreate, params, true, nil)
	if rpcErr == nil || !strings.HasPrefix(rpcErr.Message, CloudCodeNotOffered+":") {
		t.Fatalf("a create with the store: %+v", rpcErr)
	}
	stacks, err := world.wizard.Stacks(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(stacks) != 0 || world.minter.count() != 0 || world.adapter.count("create") != 0 {
		t.Fatalf("the refused create left %d records, %d invites and %d computers", len(stacks), world.minter.count(), world.adapter.count("create"))
	}
	params.Store = false
	created := &CloudCreateResult{}
	if rpcErr := world.call(t, DaemonModeControl, DaemonMethodCloudCreate, params, true, created); rpcErr != nil {
		t.Fatalf("a create without the store: %+v", rpcErr)
	}
	if created.Record == nil || created.Record.Store || world.adapter.count("create") != 1 {
		t.Fatalf("the create without the store: %+v", created.Record)
	}
}

// Once the files can follow, the store is offered and made as before. A making that was begun so isn't gone on with once
// they can't, as long as this device was told of nothing that the cloud has made. It stays listed as unfinished, and can be
// deleted.
func TestCloudOffersTheStoreOnceFilesCanFollow(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	offered := func(want bool) {
		t.Helper()
		for _, cloud := range world.wizard.Clouds() {
			if cloud.Store != want {
				t.Errorf("%s takes the store: %t", cloud.Cloud, cloud.Store)
			}
		}
	}
	offered(false)
	world.network.takesStore = true
	offered(true)
	params := testCloudCreateParams()
	params.Store = true
	for _, kind := range []string{CloudKindIndexerEnclave, CloudKindAgentsEnclave} {
		if err := world.wizard.checkStore(kind, true); CloudErrorCode(err) != CloudCodeNotOffered {
			t.Errorf("%s holds the store: %v", kind, err)
		}
	}
	world.adapter.failOnce["create"] = errors.New("a synthetic transient failure")
	if _, err := world.wizard.Create(t.Context(), params); err == nil {
		t.Fatal("the failure was lost")
	}
	stackId := world.onlyStackId(t)
	if !world.record(t, stackId).Store {
		t.Fatal("the record doesn't name the store")
	}
	resume := &CloudCreateParams{StackId: &stackId}
	world.network.takesStore = false
	if _, err := world.wizard.Create(t.Context(), resume); CloudErrorCode(err) != CloudCodeNotOffered || world.adapter.count("create") != 1 {
		t.Fatalf("the making went on: %v", err)
	}
	world.network.takesStore = true
	if _, err := world.wizard.Create(t.Context(), resume); err != nil || world.adapter.count("create") != 2 {
		t.Fatalf("the making didn't go on: %v", err)
	}
}

// A Sidecar's own answer is that of the engine that would move the files: the one it makes itself brings them over, and one
// that can't opens nothing.
func TestSidecarCloudTakesStoreAsItsEngineBringsFiles(t *testing.T) {
	net := newTestConfigNet(t)
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, net.owner.sidecarId)
	if sidecar.StorageMigrations() == nil || !sidecar.cloudTakesStore() {
		t.Fatal("the Sidecar's own engine brings no files over")
	}
	installTestStorageNoMerge(t, sidecar)
	if sidecar.cloudTakesStore() {
		t.Fatal("an engine that brings no files over opens the store")
	}
	engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{
		Store: newTestMemoryStore(),
		Client: func(ctx context.Context, ref StorageStoreRef) (*EvsClient, error) {
			return nil, ErrStorageStoreUnreachable
		},
		MergeAccess: func(ctx context.Context, source StorageStoreRef, destination StorageStoreRef, sourceNeeded bool) (*StorageMigrationMergeAccess, error) {
			return nil, ErrStorageStoreUnreachable
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	installDaemonStorageMigrateEngine(t, sidecar, engine)
	if !sidecar.cloudTakesStore() {
		t.Fatal("an engine that brings files over opens nothing")
	}
}
