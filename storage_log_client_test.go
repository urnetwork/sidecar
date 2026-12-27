//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

// The log over a store handle's transport (storage_log_client.go; FS-128's island: the log sequenced by the device's
// own service): the client reads the same projection the sequencer serves, posts a statement and gets its entry,
// publishes a base and posts a site loss's re-seed upload as the routes take them, and carries a refusal as a
// *SidecarApiError with the routes' code, never sending a credential.
package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

type storageLogRefusalTransport func(*http.Request) (*http.Response, error)

func (self storageLogRefusalTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return self(request)
}

func TestStorageLogClientBoundsMovedRefusal(t *testing.T) {
	holder := sidecar.NewId()
	reply := `{"code":"local_store_moved","holder":"` + holder.String() + `"}`
	settings := sidecar.DefaultStorageLogClientSettings()
	settings.RefusalMaxByteCount = int64(len(reply))
	for _, test := range []struct {
		name    string
		padding string
		moved   bool
	}{
		{name: "exact limit", moved: true},
		{name: "complete prefix in oversized reply", padding: strings.Repeat(" ", 128)},
	} {
		func(t *testing.T) {
			body := strings.NewReader(reply + test.padding)
			transport := storageLogRefusalTransport(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusConflict,
					Header:     http.Header{"Retry-After": {"2"}},
					Body:       io.NopCloser(body),
				}, nil
			})
			client := sidecar.NewStorageLogClient(sidecar.StorageServiceUrl, transport, settings)
			_, err := client.ReadConfigProjection(t.Context(), 0)
			var apiErr *sidecar.SidecarApiError
			if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.RetryAfterMs != 2000 {
				t.Fatalf("expected status and retry hint, got %v", err)
			}
			var moved *sidecar.StorageLogMovedError
			if errors.As(err, &moved) != test.moved {
				t.Fatalf("expected typed move %t, got %v", test.moved, err)
			}
			if test.moved {
				if moved.Holder != holder {
					t.Fatalf("wrong destination: %v", moved.Holder)
				}
			} else if apiErr.Code != "" || body.Len() != len(test.padding)-1 {
				t.Fatalf("oversized reply leaked code %q or consumed %d excess bytes", apiErr.Code, len(test.padding)-body.Len())
			}
			body.Reset(reply + test.padding)
			_, err = client.PostConfigProjection(t.Context(), &sidecar.ConfigBasePublish{
				SignedHeader: []byte("header"),
				Rows:         []byte("row"),
			})
			if errors.Is(err, sidecar.ErrConfigTipMoved) || errors.As(err, &moved) != test.moved ||
				errors.Is(err, sidecar.ErrSidecarApiReply) == test.moved {
				t.Fatalf("projection misclassified the conflict: %v", err)
			}
		}(t)
	}
}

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

// Holds that no request transport carried held a credential, and that it carried count.
func storageLogClientTestNoCredential(t *testing.T, transport *storageLogClientTestTransport, count int) {
	t.Helper()
	transport.stateLock.Lock()
	defer transport.stateLock.Unlock()
	for _, header := range transport.headers {
		if header.Get("Authorization") != "" || header.Get("DPoP") != "" || header.Get("Cookie") != "" {
			t.Fatalf("a credential went to the store: %v", header)
		}
	}
	if len(transport.headers) != count {
		t.Fatalf("%d requests, not %d", len(transport.headers), count)
	}
}

// POST /network/config/projection over the transport, with no credential: on an empty store another sidecar in process
// may not bootstrap the log, its 403 read as ErrConfigRefused with the routes' code, and the Genesis owner's own sidecar
// in process lands base 1, which a second post of the same base answers with the same pin and a read then serves.
func TestStorageLogClientPublishesABaseWithNoCredential(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	cluster, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	world := sidecartest.NewConfigLogSuiteWorld(ctx, cluster)
	core := sidecartest.NewConfigLogFixtureSequencer(world.Clock(), cluster, &sidecartest.ConfigLogMemoryControl{}, nil)
	routes := sidecar.NewConfigLogRoutes(core, world.NetworkId(), nil)
	transport := &storageLogClientTestTransport{routes: routes, peer: &sidecar.StoragePeer{
		NetworkId: world.NetworkId(), SidecarId: sidecar.NewId(), InProcess: true,
	}}
	client := sidecar.NewStorageLogClient(sidecar.StorageServiceUrl, transport, nil)
	header, rows, genesis, pushes := world.BaseOne()
	base := &sidecar.ConfigBasePublish{SignedHeader: header, Rows: rows, Genesis: genesis, ConfigPushes: pushes}

	_, err = client.PublishConfigBase(ctx, base)
	apiErr := &sidecar.SidecarApiError{}
	if !errors.Is(err, sidecar.ErrConfigRefused) || !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden ||
		apiErr.Code != "config_unadmitted" {
		t.Fatalf("another sidecar's base 1: %v", err)
	}
	if tip, err := core.Tip(ctx, world.NetworkId()); err != nil || tip != nil {
		t.Fatalf("the refused base left a tip: %v %v", tip, err)
	}

	transport.peer = &sidecar.StoragePeer{NetworkId: world.NetworkId(), SidecarId: world.OwnerSidecarId(), InProcess: true}
	pin, err := client.PublishConfigBase(ctx, base)
	if err != nil || pin.GetVersion() != 1 {
		t.Fatalf("the owner's base 1: %v %v", pin, err)
	}
	again, err := client.PostConfigProjection(ctx, base)
	if err != nil || again.GetVersion() != pin.GetVersion() || !bytes.Equal(again.GetChain(), pin.GetChain()) {
		t.Fatalf("the same base again answered %v, %v, not %v", again, err, pin)
	}
	read, err := client.ReadConfigProjection(ctx, 0)
	if err != nil || !bytes.Equal(read.SignedGenesis, genesis) || read.Tip.GetVersion() != pin.GetVersion() ||
		!bytes.Equal(read.Tip.GetChain(), pin.GetChain()) {
		t.Fatalf("the log after base 1: %v, %v", read, err)
	}
	storageLogClientTestNoCredential(t, transport, 4)
}

// POST /network/config/reseed over the transport, with no credential (§7.9's site loss, the upload a device makes to a
// store it holds): a holder that must restore refuses an append with 409 restore_required, the owner's upload restores
// the pinned run, the same upload again answers the same, and the log then continues past it.
func TestStorageLogClientPostsAReseedWithNoCredential(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	source, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := sidecartest.NewConfigLogAdoptFixture(ctx, source, sidecartest.NewConfigLogFixtureSequencer)
	if err != nil {
		t.Fatal(err)
	}
	destination, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	read := fixture.Projection
	prefix, err := sidecar.VerifyConfigHandoff(read.SignedGenesis, read.Entries[:1], read.Rows, fixture.Pushes)
	if err != nil {
		t.Fatal(err)
	}
	id := fixture.World.NetworkId()
	holder := sidecartest.NewConfigLogFixtureSequencer(fixture.World.Clock(), destination, &sidecartest.ConfigLogMemoryControl{}, nil)
	if err := holder.WriteRun(ctx, id, prefix); err != nil {
		t.Fatal(err)
	}
	if err := holder.RequireRestore(ctx, id, read.Tip); err != nil {
		t.Fatal(err)
	}
	transport := &storageLogClientTestTransport{routes: sidecar.NewConfigLogRoutes(holder, id, configLogTestHolder(fixture.World.OwnerSidecarId())), peer: &sidecar.StoragePeer{
		NetworkId: id, SidecarId: fixture.World.OwnerSidecarId(), InProcess: true,
	}}
	client := sidecar.NewStorageLogClient(sidecar.StorageServiceUrl, transport, nil)

	_, err = client.PostConfigDelta(ctx, fixture.World.MemberAdmit())
	apiErr := &sidecar.SidecarApiError{}
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "restore_required" {
		t.Fatalf("the holder that must restore took an append: %v", err)
	}
	for range 2 {
		answer, err := client.PostConfigReseed(ctx, fixture.RestoreUpload().Upload)
		if err != nil || answer == nil || !answer.Written || answer.Tip.GetVersion() != read.Tip.GetVersion() ||
			!bytes.Equal(answer.Tip.GetChain(), read.Tip.GetChain()) {
			t.Fatalf("the reseed answered %v, %v, not the pinned run to %v", answer, err, read.Tip)
		}
	}
	pin, err := client.PostConfigDelta(ctx, fixture.World.MemberAdmit())
	if err != nil || pin.GetVersion() != read.Tip.GetVersion()+1 {
		t.Fatalf("the restored log did not continue past the run: %v %v", pin, err)
	}
	storageLogClientTestNoCredential(t, transport, 4)
}

// A look-up out of reach, as a holder that is offline.
type testSequencerKeysUnreachable struct{}

// The store cannot be reached.
func (self testSequencerKeysUnreachable) GetSigningKey(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	return nil, sidecar.ErrStorageStoreUnreachable
}

// A Community network's reader that starts at a base, as an app opened again does, holds a device's row and only the
// hash of its key (HOME-10): the holder of the log answers the key by its hash, over the store's own stream, and the
// reader takes the device's statement. While the holder is out of reach the reader gives no verdict: it stays at the
// base, forks from nobody and takes the entry at a later try. A reader with nowhere to ask refuses the signer.
func TestStorageLogAnswersTheKeysRowsNameByHash(t *testing.T) {
	ctx := t.Context()
	cluster, err := sidecartest.NewFakeBlobs(sidecartest.NewFakeClock(sidecartest.DefaultClockStart()), nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	world := sidecartest.NewConfigLogSuiteWorld(ctx, cluster)
	id := world.NetworkId()
	core := sidecartest.NewConfigLogFixtureSequencer(world.Clock(), cluster, &sidecartest.ConfigLogMemoryControl{}, nil)
	sequencer := sidecartest.ConfigSequencerAdmission{Core: core}
	if err := world.Start(sequencer); err != nil {
		t.Fatal(err)
	}
	deviceKey, deviceId := bridge.TestSigningKey("rows keys from a holder"), sidecar.NewId()
	pin, err := core.AppendStatement(ctx, id, world.SignAsOwner(bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		Header: world.Header(), NetworkId: id.Bytes(), SidecarId: deviceId.Bytes(),
		IdentityPublicKey: deviceKey.PublicKey(), IdentityAlg: "mldsa65-ed25519", MemberId: world.OwnerMemberId().Bytes(),
	}))
	if err != nil {
		t.Fatal(err)
	}
	world.SetTip(pin)
	state, err := core.State(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := proto.MarshalOptions{Deterministic: true}.Marshal(state.Rows())
	if err != nil {
		t.Fatal(err)
	}
	base, err := world.PostFold(sequencer, rows)
	if err != nil {
		t.Fatal(err)
	}
	if pin, err = core.AppendStatement(ctx, id, testSequencerKeysRepoCreate(t, world, deviceId, deviceKey)); err != nil {
		t.Fatal(err)
	}

	transport := &storageLogClientTestTransport{routes: sidecar.NewConfigLogRoutes(core, id, nil), peer: &sidecar.StoragePeer{
		NetworkId: id, ClientId: sidecar.NewId(), SidecarId: deviceId, IdentityPublicKey: deviceKey.PublicKey(), Class: sidecar.StoragePeerAdmitted,
	}}
	client := sidecar.NewStorageLogClient(sidecar.StorageServiceUrl, transport, nil)
	keyHash := bridge.SigningKeyHash(deviceKey.PublicKey())
	if publicKey, err := client.GetSigningKey(ctx, keyHash); err != nil || !bytes.Equal(publicKey, deviceKey.PublicKey()) {
		t.Fatalf("the holder's answer for a key its log admitted: %d bytes, %v", len(publicKey), err)
	}
	unknown := bridge.SigningKeyHash(bridge.TestSigningKey("a key of no network").PublicKey())
	if _, err := client.GetSigningKey(ctx, unknown); !errors.Is(err, sidecar.ErrSigningKeyUnknown) {
		t.Errorf("a key the log never named: %v", err)
	}
	transport.peer.NetworkId = sidecar.NewId()
	if _, err := client.GetSigningKey(ctx, keyHash); err == nil || errors.Is(err, sidecar.ErrSigningKeyUnknown) {
		t.Errorf("another network's client asked: %v", err)
	}
	transport.peer.NetworkId = id

	projection, err := client.ReadConfigProjection(ctx, base.GetVersion()-1)
	if err != nil || len(projection.Entries) != 2 {
		t.Fatalf("the base and the entry after it: %v, %v", projection, err)
	}
	reader := func(api sidecar.SigningKeyFetcher) *sidecar.ConfigLog {
		t.Helper()
		settings := sidecar.DefaultConfigLogSettings()
		settings.Log = sidecar.NewNoopLogger()
		if settings.SigningKeys, err = sidecar.NewSigningKeyStore(&sidecar.SigningKeyStoreArgs{Api: api}); err != nil {
			t.Fatal(err)
		}
		log, err := sidecar.RestoreConfigLogRowsOnly(settings, &sidecar.ConfigRetained{
			SignedGenesis: world.SignedGenesis(), Entries: projection.Entries[:1], Rows: map[[sha256.Size]byte][]byte{sha256.Sum256(rows): rows},
		}, nil, nil)
		if err != nil {
			t.Fatalf("a start at the base: %v", err)
		}
		return log
	}

	if verdict, err := reader(client).Apply(projection.Entries[1], nil); err != nil || !verdict.Accepted() || verdict.Pin.GetVersion() != pin.GetVersion() {
		t.Errorf("the device's statement with its key asked of the holder: %+v, %v", verdict, err)
	}

	away := &testSequencerKeysAway{next: testSequencerKeysUnreachable{}}
	waiting := reader(away)
	if _, err := waiting.Apply(projection.Entries[1], nil); !errors.Is(err, sidecar.ErrConfigSignerKeyWaits) || errors.Is(err, sidecar.ErrConfigRefused) {
		t.Errorf("the device's statement while the holder is out of reach: %v", err)
	}
	if fork := waiting.Fork(); fork != nil || waiting.Pin().GetVersion() != base.GetVersion() {
		t.Errorf("the reader that waits for a key stands at %d, not the base's %d: %v", waiting.Pin().GetVersion(), base.GetVersion(), fork)
	}
	away.next = client
	if verdict, err := waiting.Apply(projection.Entries[1], nil); err != nil || !verdict.Accepted() {
		t.Errorf("the same entry once the holder answers: %+v, %v", verdict, err)
	}

	if verdict, err := reader(nil).Apply(projection.Entries[1], nil); err != nil || !errors.Is(verdict.Refusal, sidecar.ErrConfigSigner) {
		t.Errorf("a reader with nowhere to ask for the key: %+v, %v", verdict, err)
	}
}

// A look-up that goes to next.
type testSequencerKeysAway struct {
	next sidecar.SigningKeyFetcher
}

// The next look-up's answer.
func (self *testSequencerKeysAway) GetSigningKey(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	return self.next.GetSigningKey(ctx, keyHash)
}
