//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

// The log over a store handle's transport (storage_log_client.go; FS-128's island: the log sequenced by the device's
// own service): the client reads the same projection the sequencer serves, posts a statement and gets its entry, and
// carries a refusal as a *SidecarApiError with the routes' code, never sending a credential.
package sidecar_test

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The log routes as a transport, every request carrying peer, recording what headers came.
type storageLogClientTestTransport struct {
	routes *sidecar.ConfigLogRoutes
	peer   *sidecar.StoragePeer

	stateLock sync.Mutex
	headers   []http.Header
}

func (self *storageLogClientTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	self.headers = append(self.headers, request.Header.Clone())
	self.stateLock.Unlock()
	recorder := httptest.NewRecorder()
	self.routes.ServeHTTP(recorder, request.WithContext(sidecar.WithStoragePeer(request.Context(), self.peer)))
	return recorder.Result(), nil
}

func TestStorageLogClientReadsPostsAndRefusesWithNoCredential(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	cluster, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := sidecartest.NewConfigLogAdoptFixture(ctx, cluster, sidecartest.NewConfigLogFixtureSequencer)
	if err != nil {
		t.Fatal(err)
	}
	world := fixture.World
	core := sidecartest.NewConfigLogFixtureSequencer(world.Clock(), cluster, &sidecartest.ConfigLogMemoryControl{}, nil)
	routes := sidecar.NewConfigLogRoutes(core, world.NetworkId(), nil)
	transport := &storageLogClientTestTransport{routes: routes, peer: &sidecar.StoragePeer{
		NetworkId: world.NetworkId(), SidecarId: world.OwnerSidecarId(), InProcess: true,
	}}
	client := sidecar.NewStorageLogClient(sidecar.StorageServiceUrl, transport, nil)

	projection, err := client.ReadConfigProjection(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := fixture.Projection
	if !bytes.Equal(projection.SignedGenesis, want.SignedGenesis) || len(projection.Entries) != len(want.Entries) ||
		projection.Tip.GetVersion() != want.Tip.GetVersion() || !bytes.Equal(projection.Tip.GetChain(), want.Tip.GetChain()) {
		t.Fatalf("read %d entries to %v, the sequencer holds %d to %v", len(projection.Entries), projection.Tip, len(want.Entries), want.Tip)
	}

	// a statement posts, and its entry is the tip a read then gives
	pin, err := client.PostConfigDelta(ctx, world.MemberAdmit())
	if err != nil {
		t.Fatal(err)
	}
	after, err := client.ReadConfigProjection(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if pin.GetVersion() == 0 || pin.GetVersion() < want.Tip.GetVersion() || after.Tip.GetVersion() != pin.GetVersion() ||
		!bytes.Equal(after.Tip.GetChain(), pin.GetChain()) {
		t.Fatalf("the statement answered %v, the log's tip is %v", pin, after.Tip)
	}

	// a caller the log does not admit is refused with the routes' code
	transport.peer = &sidecar.StoragePeer{NetworkId: world.NetworkId(), SidecarId: sidecar.NewId(), InProcess: true}
	_, err = client.PostConfigDelta(ctx, []byte("x"))
	apiErr := &sidecar.SidecarApiError{}
	if !errors.As(err, &apiErr) || apiErr.Status/100 != 4 || apiErr.Code == "" {
		t.Fatalf("an unadmitted caller: %v", err)
	}

	transport.stateLock.Lock()
	defer transport.stateLock.Unlock()
	for _, header := range transport.headers {
		if header.Get("Authorization") != "" || header.Get("DPoP") != "" || header.Get("Cookie") != "" {
			t.Fatalf("a credential went to the store: %v", header)
		}
	}
	if len(transport.headers) != 4 {
		t.Fatalf("%d requests, not 4", len(transport.headers))
	}
}
