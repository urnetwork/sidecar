//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A ResponseWriter that keeps nothing it is sent, as a socket would not, so
// a working-set measure counts only what the route itself holds.
type configLogDiscardWriter struct {
	header http.Header
	status int
	count  int64
}

func (self *configLogDiscardWriter) Header() http.Header {
	if self.header == nil {
		self.header = http.Header{}
	}
	return self.header
}

func (self *configLogDiscardWriter) Write(p []byte) (int, error) {
	if self.status == 0 {
		self.status = http.StatusOK
	}
	self.count += int64(len(p))
	return len(p), nil
}

func (self *configLogDiscardWriter) WriteHeader(status int) {
	self.status = status
}

// Rows of the owner's first device and member, padded with members until
// they pass byteCount: a base whose rows are past §11.15's 1 MiB object bound.
func configLogLargeRows(t *testing.T, world *sidecartest.ConfigLogSuiteWorld, byteCount int) []byte {
	t.Helper()
	genesisChain := bridge.GenesisChain(world.SignedGenesis())
	// the row holds the Genesis key's hash (D-TEAM-44)
	identityKeySha256 := bridge.SigningKeyHash(world.OwnerIdentityPublicKey())
	rows := &bridge.ProjectionRows{
		Members: []*bridge.MemberRow{{MemberId: world.OwnerMemberId().Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_OWNER}},
		Sidecars: []*bridge.SidecarRow{{
			SidecarId:         world.OwnerSidecarId().Bytes(),
			AdmissionSigners:  [][]byte{world.OwnerSidecarId().Bytes()},
			IdentityKeySha256: identityKeySha256[:],
			IdentityAlg:       "mldsa65-ed25519",
			MemberId:          world.OwnerMemberId().Bytes(),
			AdmissionSha256:   genesisChain[:],
		}},
	}
	for proto.Size(rows) < byteCount {
		for range 1024 {
			recovery := sha256.Sum256(sidecar.NewId().Bytes())
			rows.Members = append(rows.Members, &bridge.MemberRow{
				MemberId: sidecar.NewId().Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, RecoveryKeySha256: recovery[:],
			})
		}
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// §11.15 at a holder: the log's read route streams each entry and each base's
// rows from Blobs through one copy buffer, so a page whose rows are several
// MiB grows the heap by less than one 1 MiB object. The control is the
// whole-read path the route served before (ReadConfigProjection, which the
// in-process client keeps): it holds the rows whole, so the same measure
// sees them, which shows the probe would fail the old route.
func TestConfigSequencerRoutesStreamRowsWithinTheWorkingSet(t *testing.T) {
	if sidecar.EvsTestHeapProbeInChild(t) {
		return
	}
	configLogRouteWorkingSet(t, "streamed")
}

func TestConfigSequencerWholeReadControlHoldsTheRows(t *testing.T) {
	if sidecar.EvsTestHeapProbeInChild(t) {
		return
	}
	configLogRouteWorkingSet(t, "whole-read-control")
}

func configLogRouteWorkingSet(t *testing.T, name string) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	cluster, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	world := sidecartest.NewConfigLogSuiteWorld(ctx, cluster)
	id := world.NetworkId()
	core := sidecartest.NewConfigLogFixtureSequencer(world.Clock(), cluster, nil, nil)
	if err := world.Start(sidecartest.ConfigSequencerAdmission{Core: core}); err != nil {
		t.Fatal(err)
	}
	const rowsByteCount = 3 * 1024 * 1024
	rows := configLogLargeRows(t, world, rowsByteCount)
	for range 64 {
		if _, err := world.PostMemberAdmit(sidecartest.ConfigSequencerAdmission{Core: core}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := world.PostFold(sidecartest.ConfigSequencerAdmission{Core: core}, rows); err != nil {
		t.Fatal(err)
	}
	if _, err := world.PostMemberAdmit(sidecartest.ConfigSequencerAdmission{Core: core}); err != nil {
		t.Fatal(err)
	}
	// FakeBlobs copies an object on each Get, which a store's socket does
	// not: the rows are served from the one copy the test keeps, so the
	// measure sees only what the read holds
	rowsSha256 := sha256.Sum256(rows)
	shared := configLogSharedCluster{BlobCluster: cluster, key: sidecar.ConfigRowsKey(id, rowsSha256[:]), body: rows}
	core = sidecartest.NewConfigLogFixtureSequencer(world.Clock(), shared, nil, nil)
	routes := sidecar.NewConfigLogRoutes(core, id, nil)
	owner := sidecar.ConfigLogCaller{SidecarId: world.OwnerSidecarId(), IdentityPublicKey: world.OwnerIdentityPublicKey()}
	peer := &sidecar.StoragePeer{
		NetworkId: id, ClientId: sidecar.NewId(), SidecarId: owner.SidecarId,
		IdentityPublicKey: owner.IdentityPublicKey, Class: sidecar.StoragePeerAdmitted,
	}
	// the verifier is warm before the measure: its state is the network's,
	// held whatever a read does
	if state, err := core.State(ctx, id); err != nil || state == nil {
		t.Fatal(err)
	}
	// and so is what a whole read leaves behind: the first read after the
	// state let go of about the rows' size in some runs (6 of 20,
	// 2026-12-14), which under the baseline hid the control's rows, so one
	// whole read comes first and is garbage by the measure's baseline
	if warm, err := routes.ReadConfigProjection(ctx, owner, 0); err != nil || warm == nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(sidecar.WithStoragePeer(ctx, peer), http.MethodGet, "/network/config/projection", nil)
	var sent int64
	var held *sidecar.ConfigProjection
	read := func() {
		switch name {
		case "streamed":
			response := &configLogDiscardWriter{}
			routes.ServeHTTP(response, request)
			if response.status != http.StatusOK {
				t.Errorf("the streamed read answered %d", response.status)
			}
			sent = response.count
		case "whole-read-control":
			held, err = routes.ReadConfigProjection(ctx, owner, 0)
			if err != nil {
				t.Error(err)
			}
		}
	}
	growth := sidecar.EvsTestHeapGrowthWhile(t, read)
	// the control again, up to twice: the world can still let go of about the
	// rows' size while the read runs, which under the baseline hides the rows
	// (1 of 20 runs after the warm read, 2026-12-14); a measure that sees them
	// shows the probe catches the old route
	for attempt := 1; name == "whole-read-control" && growth < rowsByteCount && attempt < 3; attempt++ {
		t.Logf("the whole-read control's measure %d saw %d bytes, measuring again", attempt, growth)
		held = nil
		growth = sidecar.EvsTestHeapGrowthWhile(t, read)
	}
	switch name {
	case "streamed":
		if sent < rowsByteCount {
			t.Fatalf("the streamed read sent %d bytes, short of the rows", sent)
		}
		if 1024*1024 <= growth {
			t.Fatalf("the streamed read grew the working set by %d bytes", growth)
		}
	case "whole-read-control":
		runtime.KeepAlive(held)
		if held == nil || len(held.Rows) == 0 || growth < rowsByteCount {
			t.Fatalf("the whole-read control held %d bytes, so the probe would not catch the old route", growth)
		}
	}
	runtime.KeepAlive(shared)
	t.Logf("%s grew the heap by %d bytes", name, growth)
}

type configLogSharedCluster struct {
	sidecar.BlobCluster
	key  string
	body []byte
}

func (self configLogSharedCluster) Get(ctx context.Context, key string) (*sidecar.BlobObject, error) {
	if key != self.key {
		return self.BlobCluster.Get(ctx, key)
	}
	return &sidecar.BlobObject{
		BlobInfo: sidecar.BlobInfo{Key: key, ByteCount: int64(len(self.body))},
		Body:     io.NopCloser(bytes.NewReader(self.body)),
	}, nil
}
