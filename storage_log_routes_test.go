//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestConfigSequencerRoutesBindThePeer(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	cluster, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	world := sidecartest.NewConfigLogSuiteWorld(ctx, cluster)
	id := world.NetworkId()
	core := sidecartest.NewConfigLogFixtureSequencer(world.Clock(), cluster, &sidecartest.ConfigLogMemoryControl{}, nil)
	routes := sidecar.NewConfigLogRoutes(core, id, nil)
	owner := sidecar.ConfigLogCaller{SidecarId: world.OwnerSidecarId(), IdentityPublicKey: world.OwnerIdentityPublicKey()}
	client := sidecar.NewConfigSequencerClient(routes, sidecar.ConfigLogCaller{SidecarId: owner.SidecarId})
	header, rows, genesis, pushes := world.BaseOne()
	base := &sidecar.ConfigBasePublish{SignedHeader: header, Rows: rows, Genesis: genesis, ConfigPushes: pushes}
	wire, err := json.Marshal(map[string]any{
		"signed_header": header, "rows": rows, "genesis": genesis, "config_pushes": pushes,
	})
	if err != nil {
		t.Fatal(err)
	}
	proposedOwner := &sidecar.StoragePeer{
		NetworkId: id, ClientId: sidecar.NewId(), SidecarId: owner.SidecarId,
		IdentityPublicKey: owner.IdentityPublicKey, Class: sidecar.StoragePeerUnadmitted,
	}
	publish := func() *httptest.ResponseRecorder {
		request := httptest.NewRequestWithContext(sidecar.WithStoragePeer(ctx, proposedOwner), http.MethodPost, "/network/config/projection", bytes.NewReader(wire))
		response := httptest.NewRecorder()
		routes.ServeHTTP(response, request)
		return response
	}
	if response := publish(); response.Code != http.StatusForbidden {
		t.Fatalf("a remote peer bootstrapped its own proposed Genesis: %d %s", response.Code, response.Body)
	}
	if pin, err := core.Tip(ctx, id); err != nil || pin != nil {
		t.Fatalf("the refused proposal left a tip: %v %v", pin, err)
	}

	wrongKey := bridge.TestSigningKey("storage log different owner").PublicKey()
	badCaller := sidecar.ConfigLogCaller{SidecarId: owner.SidecarId, IdentityPublicKey: wrongKey}
	if _, err := routes.PostConfigProjection(ctx, badCaller, base); !errors.Is(err, sidecar.ErrStoragePeerRefused) {
		t.Fatalf("base 1 accepted a different identity key: %v", err)
	}
	projectionRows := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(rows, projectionRows); err != nil {
		t.Fatal(err)
	}
	projectionRows.Settings = &bridge.ProjectionSettings{AuthFeatures: uint32(1) << 31}
	badRows, err := proto.MarshalOptions{Deterministic: true}.Marshal(projectionRows)
	if err != nil {
		t.Fatal(err)
	}
	signedHeader := &bridge.Signed{}
	if err := proto.Unmarshal(header, signedHeader); err != nil {
		t.Fatal(err)
	}
	unsupported := &bridge.ProjectionHeader{}
	if err := proto.Unmarshal(signedHeader.GetBody(), unsupported); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(badRows)
	unsupported.RowsSha256 = digest[:]
	unsupported.RowsByteCount = uint32(len(badRows))
	expectUnsupported := func(pin *bridge.AuthPin) {
		t.Helper()
		requestBody := map[string]any{"rows": badRows}
		if pin == nil {
			requestBody["genesis"] = genesis
			requestBody["config_pushes"] = pushes
		} else {
			unsupported.Version = pin.GetVersion() + 1
			unsupported.FoldedThrough = pin.GetVersion()
			unsupported.PrevChain = pin.GetChain()
		}
		requestBody["signed_header"] = world.SignAsOwner(bridge.SignedType_SIGNED_PROJECTION_HEADER, unsupported)
		wire, err := json.Marshal(requestBody)
		if err != nil {
			t.Fatal(err)
		}
		local := *proposedOwner
		local.InProcess = true
		request := httptest.NewRequestWithContext(sidecar.WithStoragePeer(ctx, &local), http.MethodPost, "/network/config/projection", bytes.NewReader(wire))
		response := httptest.NewRecorder()
		routes.ServeHTTP(response, request)
		var reply struct {
			Code string          `json:"code"`
			Tip  json.RawMessage `json:"tip"`
		}
		if response.Code != http.StatusForbidden || json.Unmarshal(response.Body.Bytes(), &reply) != nil || reply.Code != "feature_unsupported" {
			t.Fatalf("unsupported authority feature returned %d %s", response.Code, response.Body)
		}
		if pin == nil && reply.Tip != nil {
			t.Fatalf("a refused first base returned a tip: %s", response.Body)
		}
		if pin != nil {
			var current configLogTestWirePin
			if json.Unmarshal(reply.Tip, &current) != nil || current.N != pin.GetVersion() || !bytes.Equal(current.Chain, pin.GetChain()) {
				t.Fatalf("a refused later base returned the wrong tip: %s", response.Body)
			}
		}
		if held, err := core.Tip(ctx, id); err != nil || !proto.Equal(held, pin) {
			t.Fatalf("the feature refusal changed the durable tip: %v %v", held, err)
		}
	}
	expectUnsupported(nil)
	pin, err := client.PublishConfigBase(ctx, base)
	if err != nil || pin.GetVersion() != 1 {
		t.Fatalf("the local owner's base did not land: %v %v", pin, err)
	}
	proposedOwner.Class = sidecar.StoragePeerAdmitted
	if response := publish(); response.Code != http.StatusOK {
		t.Fatalf("the owner could not retry its committed base: %d %s", response.Code, response.Body)
	}
	expectUnsupported(pin)
	world.SetTip(pin)

	joinKey := bridge.TestSigningKey("storage log joiner").PublicKey()
	joiner := sidecar.ConfigLogCaller{SidecarId: sidecar.NewId(), IdentityPublicKey: joinKey}
	peer := &sidecar.StoragePeer{
		NetworkId: id, ClientId: sidecar.NewId(), SidecarId: joiner.SidecarId,
		IdentityPublicKey: joinKey, Class: sidecar.StoragePeerUnadmitted,
	}
	read := func(peer *sidecar.StoragePeer, after string) *httptest.ResponseRecorder {
		request := httptest.NewRequestWithContext(sidecar.WithStoragePeer(ctx, peer), http.MethodGet, "/network/config/projection"+after, nil)
		recorder := httptest.NewRecorder()
		routes.ServeHTTP(recorder, request)
		return recorder
	}
	if got := read(nil, ""); got.Code != http.StatusForbidden {
		t.Fatalf("a request without a stream peer returned %d", got.Code)
	}
	paired := *peer
	paired.Class = sidecar.StoragePeerPaired
	if got := read(&paired, ""); got.Code != http.StatusForbidden {
		t.Fatalf("a paired peer read the log with status %d", got.Code)
	}
	unadmitted := read(peer, "")
	var page struct {
		Genesis []byte   `json:"genesis"`
		Entries [][]byte `json:"entries"`
		Rows    [][]byte `json:"rows"`
		Tip     struct {
			N     uint64 `json:"n"`
			Chain []byte `json:"chain"`
		} `json:"tip"`
		More bool `json:"more"`
	}
	if unadmitted.Code != http.StatusOK || json.Unmarshal(unadmitted.Body.Bytes(), &page) != nil ||
		!bytes.Equal(page.Genesis, genesis) || len(page.Entries) != 1 || len(page.Rows) != 1 ||
		!bytes.Equal(page.Rows[0], rows) || page.Tip.N != 1 || !bytes.Equal(page.Tip.Chain, pin.GetChain()) || page.More {
		t.Fatalf("pre-admission read returned %d %s", unadmitted.Code, unadmitted.Body)
	}
	quiet := read(peer, "?after=1")
	page.Entries, page.Rows, page.Genesis = nil, nil, nil
	page.Tip.N, page.Tip.Chain = 0, nil
	if quiet.Code != http.StatusOK || json.Unmarshal(quiet.Body.Bytes(), &page) != nil || page.More || len(page.Entries) != 0 ||
		len(page.Rows) != 0 || page.Tip.N != pin.GetVersion() || !bytes.Equal(page.Tip.Chain, pin.GetChain()) {
		t.Fatalf("an empty terminal page did not acknowledge the verified tip: %d %s", quiet.Code, quiet.Body)
	}
	if got := read(peer, "?after=no-position"); got.Code != http.StatusBadRequest {
		t.Fatalf("an invalid page cursor returned %d", got.Code)
	}

	if _, err := routes.PostConfigDelta(ctx, joiner, world.MemberAdmit()); !errors.Is(err, sidecar.ErrStoragePeerRefused) {
		t.Fatalf("an unadmitted peer posted another member's statement: %v", err)
	}
	admit := world.SignAsOwner(bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		Header: world.Header(), NetworkId: id.Bytes(), SidecarId: joiner.SidecarId.Bytes(),
		IdentityPublicKey: joinKey, IdentityAlg: "mldsa65-ed25519", MemberId: world.OwnerMemberId().Bytes(),
	})
	mismatch := sidecar.ConfigLogCaller{SidecarId: joiner.SidecarId, IdentityPublicKey: badCaller.IdentityPublicKey}
	if _, err := routes.PostConfigDelta(ctx, mismatch, admit); !errors.Is(err, sidecar.ErrStoragePeerRefused) {
		t.Fatalf("an admission filed under a different key gave %v", err)
	}
	pin, err = routes.PostConfigDelta(ctx, joiner, admit)
	if err != nil || pin.GetVersion() != 2 {
		t.Fatalf("an unadmitted peer's own admission did not land: %v %v", pin, err)
	}
	world.SetTip(pin)
	if _, err := routes.ReadConfigProjection(ctx, joiner, 1); err != nil {
		t.Fatalf("the admitted peer could not read its own admission: %v", err)
	}
	if _, err := routes.ReadConfigProjection(ctx, mismatch, 0); !errors.Is(err, sidecar.ErrStoragePeerRefused) {
		t.Fatalf("an admission let a different peer key through: %v", err)
	}
	revocation := world.SignAsOwner(bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: world.Header(), SidecarId: joiner.SidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	})
	if _, err := client.PostConfigDelta(ctx, revocation); err != nil {
		t.Fatal(err)
	}
	if got := read(peer, ""); got.Code != http.StatusForbidden {
		t.Fatalf("the revoked peer read the log with status %d", got.Code)
	}
}

func TestConfigSequencerRoutesNameTheMovedHolder(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	cluster, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	id, holderId := sidecar.NewId(), sidecar.NewId()
	core := sidecartest.NewConfigLogFixtureSequencer(clock, cluster, nil, &sidecar.ConfigSequencerHooks{
		Moved: func(sidecar.Id) (sidecar.Id, bool) { return holderId, true },
	})
	routes := sidecar.NewConfigLogRoutes(core, id, nil)
	peer := &sidecar.StoragePeer{NetworkId: id, SidecarId: sidecar.NewId(), InProcess: true}
	request := httptest.NewRequestWithContext(sidecar.WithStoragePeer(ctx, peer), http.MethodPost, "/network/config/delta", bytes.NewBufferString(`{"signed":"eA=="}`))
	recorder := httptest.NewRecorder()
	routes.ServeHTTP(recorder, request)
	var body struct {
		Code   string `json:"code"`
		Holder string `json:"holder"`
	}
	if recorder.Code != http.StatusConflict || json.Unmarshal(recorder.Body.Bytes(), &body) != nil ||
		body.Code != "local_store_moved" || body.Holder != holderId.String() {
		t.Fatalf("the old holder returned %d %s", recorder.Code, recorder.Body)
	}
}

func TestConfigSequencerClientRestoresThePinnedRun(t *testing.T) {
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
	client := sidecar.NewConfigSequencerClient(sidecar.NewConfigLogRoutes(holder, id, configLogTestHolder(fixture.World.OwnerSidecarId())), sidecar.ConfigLogCaller{
		SidecarId: fixture.World.OwnerSidecarId(),
	})
	if _, err := client.PostConfigDelta(ctx, fixture.World.MemberAdmit()); !errors.Is(err, sidecar.ErrConfigRestoreRequired) {
		t.Fatalf("the stale holder accepted an append: %v", err)
	}
	for range 2 {
		answer, err := client.PostConfigReseed(ctx, fixture.RestoreUpload().Upload)
		if err != nil || answer == nil || !answer.Written || !proto.Equal(read.Tip, answer.Tip) {
			t.Fatalf("reseed did not confirm the same pinned run: %v %v", answer, err)
		}
	}
	pin, err := client.PostConfigDelta(ctx, fixture.World.MemberAdmit())
	if err != nil || pin.GetVersion() != read.Tip.GetVersion()+1 {
		t.Fatalf("the restored holder did not continue the same log: %v %v", pin, err)
	}
}

func TestConfigSequencerRoutesRestoreFullAndPinsOnlyWitnesses(t *testing.T) {
	ctx := t.Context()
	witnesses := newConfigAdoptWitnesses(t)
	world := witnesses.world
	id := world.NetworkId()
	target, err := sidecartest.NewFakeBlobs(world.Clock(), nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	core := sidecartest.NewConfigLogFixtureSequencer(world.Clock(), target, &sidecartest.ConfigLogMemoryControl{}, nil)
	if err := core.RequireRestore(ctx, id, witnesses.projection.Tip); err != nil {
		t.Fatal(err)
	}
	routes := sidecar.NewConfigLogRoutes(core, id, configLogTestHolder(world.OwnerSidecarId()))
	owner := sidecar.NewConfigSequencerClient(routes, sidecar.ConfigLogCaller{SidecarId: world.OwnerSidecarId()})
	phone := &sidecar.StoragePeer{
		NetworkId: id, ClientId: sidecar.NewId(), SidecarId: witnesses.phoneId,
		IdentityPublicKey: witnesses.phoneKey, Class: sidecar.StoragePeerUnadmitted,
	}
	postPins := func(peer *sidecar.StoragePeer, genesis []byte, pins []*bridge.AuthPin) *httptest.ResponseRecorder {
		return postConfigLogTestPins(t, routes, peer, genesis, pins)
	}
	expectStatus := func(got *httptest.ResponseRecorder, want int) {
		t.Helper()
		if got.Code != want {
			t.Fatalf("reseed responded %d, want %d: %s", got.Code, want, got.Body)
		}
	}
	genesis := witnesses.full.SignedGenesis
	expectStatus(postPins(phone, genesis, witnesses.pins), http.StatusForbidden)
	answer, err := owner.PostConfigReseed(ctx, witnesses.full)
	if err != nil || answer == nil || answer.Written {
		t.Fatalf("one member completed the two-member restore: %v %v", answer, err)
	}
	wrongPeer := *phone
	wrongPeer.IdentityPublicKey = world.OwnerIdentityPublicKey()
	expectStatus(postPins(&wrongPeer, genesis, witnesses.pins), http.StatusForbidden)
	expectStatus(postPins(phone, []byte("another Genesis"), witnesses.pins), http.StatusForbidden)
	wrongPin := proto.Clone(witnesses.projection.Tip).(*bridge.AuthPin)
	wrongPin.Chain[0] ^= 1
	expectStatus(postPins(phone, genesis, []*bridge.AuthPin{wrongPin}), http.StatusOK)
	if tip, err := core.Tip(ctx, id); err != nil || tip != nil {
		t.Fatalf("an unsupported pin published a log: %v %v", tip, err)
	}
	result := postPins(phone, genesis, witnesses.pins)
	expectStatus(result, http.StatusOK)
	var reply struct {
		Written bool `json:"written"`
	}
	if err := json.Unmarshal(result.Body.Bytes(), &reply); err != nil || !reply.Written {
		t.Fatalf("two types of witnesses did not complete restore: %s", result.Body)
	}
	if tip, err := core.Tip(ctx, id); err != nil || !proto.Equal(tip, witnesses.projection.Tip) {
		t.Fatalf("the restored tip did not match the witnessed run: %v %v", tip, err)
	}
}

type configLogTestWirePin struct {
	N     uint64 `json:"n"`
	Chain []byte `json:"chain"`
}

func postConfigLogTestPins(t *testing.T, routes *sidecar.ConfigLogRoutes, peer *sidecar.StoragePeer, genesis []byte, pins []*bridge.AuthPin) *httptest.ResponseRecorder {
	t.Helper()
	wirePins := make([]configLogTestWirePin, 0, len(pins))
	for _, pin := range pins {
		wirePins = append(wirePins, configLogTestWirePin{N: pin.GetVersion(), Chain: pin.GetChain()})
	}
	body, err := json.Marshal(map[string]any{"genesis": genesis, "pins": wirePins})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(sidecar.WithStoragePeer(t.Context(), peer), http.MethodPost, "/network/config/reseed", bytes.NewReader(body))
	recorder := httptest.NewRecorder()
	routes.ServeHTTP(recorder, request)
	return recorder
}

func TestConfigSequencerRoutesRestoreUsesNewerStanding(t *testing.T) {
	cases := []struct {
		name   string
		lifted bool
	}{
		{"suspension lifted after export", true},
		{"phone suspended after export", false},
	}
	for _, scenario := range cases {
		func(t *testing.T) {
			ctx := t.Context()
			witnesses := newConfigAdoptWitnesses(t)
			world := witnesses.world
			id := world.NetworkId()
			phone := &sidecar.StoragePeer{
				NetworkId: id, ClientId: sidecar.NewId(), SidecarId: witnesses.phoneId,
				IdentityPublicKey: witnesses.phoneKey, Class: sidecar.StoragePeerAdmitted,
			}
			suspension := sidecar.NewId()
			suspend := func() {
				witnesses.post(t, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
					Header: world.Header(), Subject: phone.SidecarId.Bytes(), SuspendId: suspension.Bytes(),
				})
			}
			var standingPhone *sidecar.StoragePeer
			if scenario.lifted {
				suspend()
			} else {
				memberId := sidecar.NewId()
				witnesses.post(t, bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{
					Header: world.Header(), MemberId: memberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER,
				})
				deviceId, key := witnesses.admit(t, memberId)
				standingPhone = &sidecar.StoragePeer{
					NetworkId: id, ClientId: sidecar.NewId(), SidecarId: deviceId,
					IdentityPublicKey: key, Class: sidecar.StoragePeerAdmitted,
				}
			}
			witnesses.capture(t)
			exported := witnesses.projection
			exportRun, err := sidecar.VerifyConfigHandoff(exported.SignedGenesis, exported.Entries, exported.Rows, witnesses.full.ConfigPushes)
			if err != nil {
				t.Fatal(err)
			}
			target, err := sidecartest.NewFakeBlobs(world.Clock(), nil, nil, nil).FirstCluster()
			if err != nil {
				t.Fatal(err)
			}
			holder := sidecartest.NewConfigLogFixtureSequencer(world.Clock(), target, &sidecartest.ConfigLogMemoryControl{}, nil)
			if err := holder.WriteRun(ctx, id, exportRun); err != nil {
				t.Fatal(err)
			}
			if state, err := holder.State(ctx, id); err != nil || state == nil || state.Suspended(phone.SidecarId) != scenario.lifted {
				t.Fatalf("the exported suspension state was not restored: %v", err)
			}
			if scenario.lifted {
				witnesses.post(t, bridge.SignedType_SIGNED_UNSUSPEND, &bridge.Unsuspend{
					Header: world.Header(), Subject: phone.SidecarId.Bytes(), SuspendId: suspension.Bytes(),
				})
			} else {
				suspend()
			}
			witnesses.capture(t)
			live := witnesses.projection
			if state, err := witnesses.core.State(ctx, id); err != nil || state == nil || state.Suspended(phone.SidecarId) == scenario.lifted {
				t.Fatalf("the tail did not change suspension: %v", err)
			}
			routes := sidecar.NewConfigLogRoutes(holder, id, configLogTestHolder(world.OwnerSidecarId()))
			owner := sidecar.NewConfigSequencerClient(routes, sidecar.ConfigLogCaller{SidecarId: world.OwnerSidecarId()})
			postPins := func(peer *sidecar.StoragePeer) *httptest.ResponseRecorder {
				return postConfigLogTestPins(t, routes, peer, live.SignedGenesis, witnesses.pins)
			}
			expectReseed := func(got *httptest.ResponseRecorder, written bool) {
				t.Helper()
				var reply struct {
					Written bool `json:"written"`
				}
				if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &reply) != nil || reply.Written != written {
					t.Fatalf("reseed responded %d %s, want written=%t", got.Code, got.Body, written)
				}
			}
			if !scenario.lifted {
				// Its pins arrive while the holder still knows the export's standing.
				if err := holder.RequireRestore(ctx, id, exported.Tip); err != nil {
					t.Fatal(err)
				}
				expectReseed(postPins(phone), false)
			}
			if err := holder.RequireRestore(ctx, id, live.Tip); err != nil {
				t.Fatal(err)
			}
			answer, err := owner.PostConfigReseed(ctx, witnesses.full)
			if err != nil || answer == nil || answer.Written {
				t.Fatalf("the full upload alone completed restore: %v %v", answer, err)
			}
			if tip, err := holder.Tip(ctx, id); err != nil || !proto.Equal(tip, exported.Tip) {
				t.Fatalf("restore advanced before an eligible second witness: %v %v", tip, err)
			}
			if scenario.lifted {
				expectReseed(postPins(phone), true)
			} else {
				if refused := postPins(phone); refused.Code != http.StatusForbidden {
					t.Fatalf("the suspended phone's retry was accepted: %d %s", refused.Code, refused.Body)
				}
				uploads := []sidecar.ConfigAdoptUpload{
					{SidecarId: world.OwnerSidecarId(), Upload: witnesses.full},
					{SidecarId: phone.SidecarId, Upload: &sidecar.ConfigReseedUpload{SignedGenesis: live.SignedGenesis, Pins: witnesses.pins}},
				}
				if _, err := sidecar.AdoptConfigUploads(live.Tip, uploads); !errors.Is(err, sidecar.ErrConfigAdoptNoRun) {
					t.Fatalf("the adoption verifier counted the suspended member: %v", err)
				}
				expectReseed(postPins(standingPhone), true)
			}
			if tip, err := holder.Tip(ctx, id); err != nil || !proto.Equal(tip, live.Tip) {
				t.Fatalf("the eligible witnesses did not restore the latest tip: %v %v", tip, err)
			}
		}(t)
	}
}

// The default route settings of a store that device holds.
func configLogTestHolder(holderId sidecar.Id) *sidecar.ConfigLogRouteSettings {
	settings := sidecar.DefaultConfigLogRouteSettings()
	settings.HolderId = func() sidecar.Id { return holderId }
	return settings
}
