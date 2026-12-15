//go:build sidecar_testhooks

// FS-139 at T2 (§8.9, §8.10; D-ACL-26; owner decision 816): gates on Community check membership alone.
//
// One signed log, the store's, in two twins: on Community api holds none of it (FakeApi.SetLocalStore) and the
// device's store does; on Pro api sequences it. Each twin's gate is the process's AclGateCache over what api answers,
// read through AclGateView as sockets, dns, certs, tlsedge, mxedge and smtpedge read it.
//
//	Fs139Community   X, a client of the network the store's policy does not admit, passes every gate method on
//	                 membership alone (AclReasonLocalStore), and Y's AclEngine, the store's verified state, refuses it;
//	                 then the owner's device revokes R with a Signed SidecarRevoke at api's remove-client, which turns
//	                 R's identity revoked and removes R's client at once, its token authenticating nowhere after
//	Fs139Pro         the twin: the same log at api, so the gate itself refuses X, as Y's engine does
//
// Only the default case runs here; the flows case (M4-out) and the sockets case (M5-out) wait on connect's contract
// gate and storage-sockets-gate, and exhaustive schedules on the review phase. The source the gates read stands in
// for AclGateApiSource over server's internal route: it answers ErrAclGateLocalStore on api's marker and the tier fact
// both, as AclGateApiSource does (acl_gate_api_source.go, tested there against a 409).

package fault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs139 = Register("FS-139", "", []Tier{TierT2}, Twin(Fs139Pro, Fs139Community))

// One twin: the store's log, an api, the gate over it, and the store's own verified state, Y's.
type fs139World struct {
	community bool
	signer    *sidecartest.ConfigLogSuiteWorld
	api       *sidecartest.FakeApi
	cache     *sidecar.AclGateCache
	loads     chan error
	view      *sidecar.AclGateView
	// the store's verified state, which every honest device and the holder evaluate (AclEngine)
	store *sidecar.AclState
	// X: a client of the network the store does not admit
	x         sidecar.Id
	xClientId sidecar.Id
}

// The gate's source over the fake api, as AclGateApiSource reads server's internal route: api's local_store marker,
// confirmed by the tier fact, is ErrAclGateLocalStore.
type fs139Source struct {
	api       *sidecartest.FakeApi
	community bool
}

func (self *fs139Source) local(networkId sidecar.Id) error {
	if !self.api.LocalStore(networkId) {
		return nil
	}
	if !self.community {
		return errors.New("a local_store marker for a network whose tier is not Community")
	}
	return sidecar.ErrAclGateLocalStore
}

func (self *fs139Source) Genesis(ctx context.Context, networkId sidecar.Id) ([]byte, error) {
	if err := self.local(networkId); err != nil {
		return nil, err
	}
	projection, err := self.api.ReadProjection(ctx, networkId, 0, false)
	if err != nil {
		return nil, err
	}
	return projection.SignedGenesis, nil
}

func (self *fs139Source) Entries(ctx context.Context, networkId sidecar.Id, after *bridge.AuthPin) ([][]byte, error) {
	if err := self.local(networkId); err != nil {
		return nil, err
	}
	position := after.GetVersion()
	entries := [][]byte{}
	for {
		projection, err := self.api.ReadProjection(ctx, networkId, position, false)
		if err != nil {
			return nil, err
		}
		entries = append(entries, projection.Entries...)
		if !projection.More || projection.Tip == nil || projection.Tip.GetVersion() <= position {
			return entries, nil
		}
		position = projection.Tip.GetVersion()
	}
}

func (self *fs139Source) Rows(ctx context.Context, networkId sidecar.Id, rowsSha256 []byte) ([]byte, error) {
	projection, err := self.api.ReadProjection(ctx, networkId, 0, true)
	if err != nil {
		return nil, err
	}
	var key [sha256.Size]byte
	copy(key[:], rowsSha256)
	rows, found := projection.Rows[key]
	if !found {
		return nil, sidecar.ErrBlobNotFound
	}
	return rows, nil
}

// Every network in good standing and verified: the halts are the view's to read, and none is set here.
type fs139Abuse struct{}

func (fs139Abuse) Standing(connect.Id) (sidecar.AbuseStanding, bool) {
	return sidecar.AbuseStandingStandard, true
}

func (fs139Abuse) Verified(connect.Id) (bool, bool) {
	return true, true
}

// The twin's setup: the store's log signed; on Pro sequenced at api, on Community sequenced on a store of its own,
// api marked local; the gate over api, loaded or local.
func (self *fs139World) setup(ctx context.Context, net *Net) error {
	hosted, err := net.Host().Blobs.FirstCluster()
	if err != nil {
		return err
	}
	self.signer = sidecartest.NewConfigLogReplayWorld(net.Context(), hosted)
	networkId := self.signer.NetworkId()
	self.api = sidecartest.NewFakeApi(net.Context(), self.signer.Clock(), nil, nil, hosted, nil)

	// the store's own log, which Y verifies: on Pro the api's, on Community a sequencer of the holder's
	stateApi := self.api
	if self.community {
		holderCluster, err := sidecartest.NewFakeBlobs(self.signer.Clock(), nil, nil, nil).FirstCluster()
		if err != nil {
			return err
		}
		stateApi = sidecartest.NewFakeApi(net.Context(), self.signer.Clock(), nil, nil, holderCluster, nil)
	}
	if err := self.signer.Start(stateApi); err != nil {
		return fmt.Errorf("the store's base: %w", err)
	}
	storeSource := &fs139Source{api: stateApi}
	storeCache, storeLoads := fs139Cache(net, storeSource)
	storeCache.Changed(networkId)
	if err := fs139Wait(storeLoads); err != nil {
		return fmt.Errorf("Y's state: %w", err)
	}
	snapshot, status := storeCache.State(networkId)
	if status != sidecar.AclGateLoaded {
		return fmt.Errorf("Y's state did not load: %d", status)
	}
	self.store = snapshot.Acl
	storeCache.CloseAndWait()

	if self.community {
		self.api.SetLocalStore(networkId, true)
	}
	self.cache, self.loads = fs139Cache(net, &fs139Source{api: self.api, community: self.community})
	context.AfterFunc(net.Context(), self.cache.Close)
	self.cache.Changed(networkId)
	if err := fs139Wait(self.loads); err != nil {
		return fmt.Errorf("the gate's load: %w", err)
	}
	want := sidecar.AclGateLoaded
	if self.community {
		want = sidecar.AclGateLocalStore
	}
	if _, status := self.cache.State(networkId); status != want {
		return fmt.Errorf("the gate holds status %d, want %d", status, want)
	}
	self.view = sidecar.NewAclGateView(self.cache, fs139Abuse{}, nil)

	// X: a client of the network at api, which the store's policy never admitted
	self.x = sidecar.NewId()
	self.xClientId, _ = self.api.AddSidecarClient(networkId, self.x, sidecartest.TestSigningKey("fs139 x").PublicKey())
	return nil
}

// A gate cache on the net's clock, polling never, its loads reported on the channel.
func fs139Cache(net *Net, source sidecar.AclGateSource) (*sidecar.AclGateCache, chan error) {
	settings := sidecar.DefaultAclGateSettings()
	settings.PollInterval = 0
	settings.FailureBackoff = 0
	settings.Log = sidecar.NewNoopLogger()
	loads := make(chan error, 16)
	settings.OnLoad = func(_ sidecar.Id, _ *bridge.AuthPin, err error) { loads <- err }
	return sidecar.NewAclGateCache(net.Context(), source, nil, settings), loads
}

// The next load's error, failing after a real-time bound only a broken cache reaches, lengthened by the process's time
// factor so a loaded machine does not fail it (QD-1673).
func fs139Wait(loads chan error) error {
	select {
	case err := <-loads:
		return err
	case <-time.After(sidecartest.Scaled(30 * time.Second)):
		return errors.New("no load finished")
	}
}

// Every gate method's answer for X, by name.
func (self *fs139World) gateDecisions(now time.Time) map[string]sidecar.AclDecision {
	networkId := self.signer.NetworkId()
	x := sidecar.AclSidecarSubject(self.x)
	grant := func() sidecar.AclDecision {
		_, decision := self.view.PublishGrant(networkId, x, "tls/443/x-site", 0, now)
		return decision
	}()
	return map[string]sidecar.AclDecision{
		"listen":        self.view.MayListen(networkId, x, sidecar.AclSocketName{PublicName: "tls/443/x-site"}, now),
		"dial socket":   self.view.MayDialSocket(networkId, x, []byte("a token path"), now),
		"publish":       self.view.MayPublish(networkId, x, "tls/443/x-site", 0, now),
		"publish grant": grant,
		"dns admin":     self.view.MayAdminDns(networkId, x, "x-site", now),
		"receive":       self.view.MayReceive(networkId, x, sidecar.AclScope{}, now),
		"send mail":     self.view.MaySendMail(networkId, x, now),
	}
}

// Y's AclEngine on the store's state refuses X's dial whatever the gates said.
func (self *fs139World) storeRefuses(now time.Time) error {
	x := sidecar.AclSidecarSubject(self.x)
	if decision := self.store.MayDialSocket(x, []byte("a token path"), now); decision.Allowed {
		return errors.New("Y's AclEngine passed X, which the store's policy does not admit")
	}
	if decision := self.store.MayListen(x, sidecar.AclSocketName{PublicName: "tls/443/x-site"}, now); decision.Allowed {
		return errors.New("Y's AclEngine passed X's listen")
	}
	return nil
}

// Check custody behind the marker after every step, including R's revocation. X stays a client in
// both twins. Only a gate with the store's verified policy should refuse X's dial as Y does.
func (self *fs139World) gateCustody() Invariant {
	return NewInvariant("FS-139 gate policy follows log custody", func(ctx context.Context, _ *Oracle) error {
		if self.signer == nil || self.api == nil || self.cache == nil || self.view == nil || self.store == nil {
			return errors.New("the gate or Y's verified state is missing")
		}
		networkId := self.signer.NetworkId()
		if status, _, ok := self.api.SidecarIdentity(self.x); !ok || status != "active" || self.api.ClientRemoved(self.xClientId) {
			return errors.New("X is no longer an active client")
		}
		if self.api.LocalStore(networkId) != self.community {
			return errors.New("api's local_store marker disagrees with the tier")
		}
		projection, err := self.api.ReadProjection(ctx, networkId, 0, true)
		if err != nil {
			return fmt.Errorf("reading api's projection: %w", err)
		}
		snapshot, status := self.cache.State(networkId)
		if self.community {
			if len(projection.SignedGenesis) != 0 || len(projection.Entries) != 0 || len(projection.Rows) != 0 || projection.Tip != nil || projection.More {
				return errors.New("api holds a Community projection")
			}
			if status != sidecar.AclGateLocalStore || snapshot != nil {
				return fmt.Errorf("the Community gate lost its local-store status (%d)", status)
			}
		} else {
			if status != sidecar.AclGateLoaded || snapshot == nil || snapshot.Acl == nil {
				return fmt.Errorf("the Pro gate lost its verified state (%d)", status)
			}
			if !bytes.Equal(projection.SignedGenesis, self.signer.SignedGenesis()) || len(projection.Rows) == 0 || projection.More ||
				projection.Tip == nil || !proto.Equal(projection.Tip, snapshot.Pin) || !proto.Equal(projection.Tip, self.store.Pin()) {
				return errors.New("api, the Pro gate and Y disagree on the signed log")
			}
		}
		now := self.signer.Clock().Now()
		x := sidecar.AclSidecarSubject(self.x)
		path := []byte("a token path")
		store := self.store.MayDialSocket(x, path, now)
		if store.Allowed {
			return errors.New("Y's policy admitted X's dial")
		}
		gate := self.view.MayDialSocket(networkId, x, path, now)
		if self.community {
			if !gate.Allowed || gate.Reason != sidecar.AclReasonLocalStore {
				return fmt.Errorf("the Community gate did not pass X on membership (%s)", gate.Reason)
			}
		} else if gate.Allowed || gate.Reason != store.Reason {
			return fmt.Errorf("the Pro gate answered %s for X's dial, Y refused it for %s", gate.Reason, store.Reason)
		}
		return nil
	})
}

// See the file header.
func Fs139Community(_ *Net) *Schedule {
	world := &fs139World{community: true}
	return &Schedule{
		Id:    "FS-139",
		Tiers: []Tier{TierT2},
		Check: []Invariant{world.gateCustody()},
		Steps: []*Step{
			{Actor: "setup", Action: world.setup},
			{Actor: "gates", Action: func(_ context.Context, _ *Net) error {
				now := world.signer.Clock().Now()
				for name, decision := range world.gateDecisions(now) {
					if !decision.Allowed || decision.Reason != sidecar.AclReasonLocalStore {
						return fmt.Errorf("the Community gate's %s refused X on membership: %s", name, decision.Reason)
					}
				}
				return world.storeRefuses(now)
			}},
			{Actor: "revoker", Action: world.revoke},
		},
	}
}

// See the file header.
func Fs139Pro(_ *Net) *Schedule {
	world := &fs139World{}
	return &Schedule{
		Id:      "FS-139",
		Tiers:   []Tier{TierT2},
		Refuses: "the Pro twin's gates refusing X, whom the store's policy does not admit",
		Check:   []Invariant{world.gateCustody()},
		Steps: []*Step{
			{Actor: "setup", Action: world.setup},
			{Actor: "gates", Action: func(_ context.Context, _ *Net) error {
				now := world.signer.Clock().Now()
				for name, decision := range world.gateDecisions(now) {
					if decision.Allowed {
						return fmt.Errorf("the Pro gate's %s passed X (%s)", name, decision.Reason)
					}
				}
				return world.storeRefuses(now)
			}},
		},
	}
}

// The owner's device revokes R, a device of the network with a client at api, with a Signed SidecarRevoke at
// remove-client: R's identity turns revoked and its client is removed at once (owner decision 816's answer 15).
func (self *fs139World) revoke(ctx context.Context, _ *Net) error {
	networkId := self.signer.NetworkId()
	_, ownerToken := self.api.AddSidecarClient(networkId, self.signer.OwnerSidecarId(), self.signer.OwnerIdentityPublicKey())
	r := sidecar.NewId()
	rClientId, rToken := self.api.AddSidecarClient(networkId, r, sidecartest.TestSigningKey("fs139 r").PublicKey())
	post := func(token string, body any) (int, map[string]any, error) {
		bodyBytes, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		request := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://api.example/network/remove-client", bytes.NewReader(bodyBytes))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		self.api.ServeHTTP(recorder, request)
		answer := map[string]any{}
		_ = json.Unmarshal(recorder.Body.Bytes(), &answer)
		return recorder.Code, answer, nil
	}
	revokeOf := func(reason bridge.SidecarRevokeReason) []byte {
		return self.signer.SignAsOwner(bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
			Header: self.signer.Header(), SidecarId: r.Bytes(), Reason: reason,
		})
	}

	// an unpairing leaves R a client
	status, answer, err := post(ownerToken, map[string]any{"signed": revokeOf(bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED)})
	if err != nil {
		return err
	}
	if status != http.StatusOK || answer["error"] == nil || self.api.ClientRemoved(rClientId) {
		return fmt.Errorf("an unpairing removed R's client: %d %v", status, answer)
	}
	// R cannot sign its own removal's form as another device's: a statement signed by the owner, posted by R, is refused
	status, answer, err = post(rToken, map[string]any{"signed": revokeOf(bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED)})
	if err != nil {
		return err
	}
	if answer["error"] == nil || self.api.ClientRemoved(rClientId) {
		return fmt.Errorf("a removal signed by another than its caller landed: %d %v", status, answer)
	}

	status, answer, err = post(ownerToken, map[string]any{"signed": revokeOf(bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED)})
	if err != nil {
		return err
	}
	if status != http.StatusOK || answer["error"] != nil {
		return fmt.Errorf("the revocation's removal was refused: %d %v", status, answer)
	}
	if !self.api.ClientRemoved(rClientId) {
		return errors.New("the revocation did not remove R's client at api")
	}
	if identityStatus, _, _ := self.api.SidecarIdentity(r); identityStatus != "revoked" {
		return fmt.Errorf("R's identity is %q after its revocation", identityStatus)
	}
	// R's token authenticates nowhere: its own removal call answers 401
	if status, _, err := post(rToken, map[string]any{"client_id": rClientId}); err != nil || status != http.StatusUnauthorized {
		return fmt.Errorf("R's token still authenticates: %d %v", status, err)
	}
	return nil
}
