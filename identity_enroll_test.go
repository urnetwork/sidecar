//go:build !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"
)

// The connect id of an id, as a client's settings carry it.
func connectIdOf(id Id) connect.Id {
	return connect.Id(id)
}

// api's enrollment routes in memory: enroll mints a client of networkId, bind verifies the binding's signatures and
// generation, and remove-client records what it removed. What a test sets changes the answers.
type testEnrollApi struct {
	t         *testing.T
	networkId Id

	stateLock sync.Mutex
	// answers
	adminRefused bool
	// the network's name in the token
	networkName   string
	removeRefusal *testApiRefusal
	// remove-client answers 200 with this error
	removeError map[string]string
	// remove-client answers 503 to this bearer alone, empty for none
	removeRefusedBearer string
	// remove-client answers this bearer once removeHeld is closed, or its request has ended
	removeHeldBearer string
	removeHeld       chan struct{}
	enrollRefusal    *testApiRefusal
	bindRefusal      *testApiRefusal
	// the membership the enrolled client's token names, nil for a personal network's
	memberId *Id
	onBind   func()
	// runs as remove-client answers a removal by id, with the client it removed
	onRemoved     func(clientId Id)
	generationsBy map[Id]int64
	bindingsBy    map[Id][]byte
	loseBindReply bool
	// enroll mints its client and its next answer is lost, and the client each client_public_key enrolled, which api
	// answers to the same request again
	loseEnrollReply bool
	enrolledBy      map[string]Id
	// GET /sidecar/identity/<sidecar_id> answers with the newest binding instead of a 404
	identities bool
	// POST /network/config/delta's next answers, "ok", "lost", "refused" or "restoring", the 409 of a log being restored,
	// ok when they run out; and its posts
	deltaAnswers []string
	deltaPosts   [][]byte
	// GET /network/config/projection's answer; nil refuses it
	projection *sidecarConfigProjectionReply
	// the token POST /network/enroll answers for a new client; nil for testMemberTokenOf's
	mint func(clientId Id) string
	// GET /network/config/projection's answer to a bearer while projection is nil; nil for a 404
	onProjection func(bearer string) (*http.Response, error)
	// GET /network/config/projection's log and the log POST /network/config/delta appends to, nil for a network that has
	// none (identity_bundle_test.go)
	log *testEnrollLog
	// the close capability of an ephemeral key's client, empty for any other key's
	closeCapability string
	// what it saw
	paths    []string
	bodies   [][]byte
	bearers  []string
	clients  []Id
	removed  []Id
	removers []string
	// the signed removals of the caller's own client: nothing takes that client's token after one
	signedRemovals [][]byte
	// a signed removal is refused in its 200, as one api's rows do not admit
	signedRemovalRefused bool
	// a signed removal is applied and its answer lost
	signedRemovalLost bool
	// GET /auth/refresh answers with the token it came with, as for a client that stands
	refreshes bool
	// GET /auth/refresh answers 200 with this error
	refreshError map[string]string
	goneBearers  map[string]bool
	// the bearers of GET /sidecar/limits, which every generation's storage component asks on its own (QD-1887): no
	// act's request, so kept apart from paths, and answered 404
	limitsBearers []string
}

// A refusal: its status and coded body.
type testApiRefusal struct {
	status int
	code   string
}

func newTestEnrollApi(t *testing.T) *testEnrollApi {
	return &testEnrollApi{t: t, networkId: NewId(), adminRefused: true, generationsBy: map[Id]int64{}, bindingsBy: map[Id][]byte{}, enrolledBy: map[string]Id{}}
}

// A JSON answer.
func testApiAnswer(status int, value any) (*http.Response, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}, nil
}

func (self *testEnrollApi) RoundTrip(request *http.Request) (*http.Response, error) {
	var body []byte
	if request.Body != nil {
		body, _ = io.ReadAll(request.Body)
		request.Body.Close()
	}
	bearer := strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer ")
	held := func() chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if request.URL.Path == "/network/remove-client" && self.removeHeldBearer != "" && bearer == self.removeHeldBearer {
			return self.removeHeld
		}
		return nil
	}()
	if held != nil {
		select {
		case <-held:
		case <-request.Context().Done():
			return nil, request.Context().Err()
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if request.Method == http.MethodGet && request.URL.Path == "/sidecar/limits" {
		self.limitsBearers = append(self.limitsBearers, bearer)
		return testApiAnswer(http.StatusNotFound, map[string]string{"error": "not found"})
	}
	self.paths = append(self.paths, request.URL.Path)
	self.bodies = append(self.bodies, body)
	self.bearers = append(self.bearers, bearer)
	if self.goneBearers[bearer] {
		return testApiAnswer(http.StatusUnauthorized, map[string]string{"error": "Not authorized."})
	}
	switch request.URL.Path {
	case "/network/enroll":
		if self.enrollRefusal != nil {
			return testApiAnswer(self.enrollRefusal.status, map[string]string{"error": "synthetic refusal", "code": self.enrollRefusal.code})
		}
		wire := &sidecarEnrollWire{}
		if err := json.Unmarshal(body, wire); err != nil {
			return testApiAnswer(http.StatusBadRequest, map[string]string{"error": "bad", "code": "bad_request"})
		}
		clientId, enrolled := self.enrolledBy[string(wire.ClientPublicKey)]
		if !enrolled {
			clientId = NewId()
			self.clients = append(self.clients, clientId)
			self.enrolledBy[string(wire.ClientPublicKey)] = clientId
		}
		if self.loseEnrollReply {
			self.loseEnrollReply = false
			return nil, errors.New("the enrollment's reply was lost")
		}
		byJwt := testMemberTokenOf(self.networkId, clientId, self.memberId)
		if self.mint != nil {
			byJwt = self.mint(clientId)
		} else if self.networkName != "" {
			now := time.Now()
			byJwt = testClientJwt(fmt.Sprintf(`{"jti":%q,"iat":%d,"exp":%d,"network_id":%q,"client_id":%q,"device_id":%q,"network_name":%q}`,
				NewId().String(), now.Unix(), now.Add(7*24*time.Hour).Unix(), self.networkId, clientId, NewId(), self.networkName))
		}
		return testApiAnswer(http.StatusOK, map[string]any{
			"by_client_jwt":  byJwt,
			"client_id":      clientId,
			"approval_state": "approved",
			"admin_refused":  self.adminRefused,
			"close":          self.closeCapability,
		})
	case "/sidecar/bind":
		if self.onBind != nil {
			self.onBind()
		}
		if self.bindRefusal != nil {
			return testApiAnswer(self.bindRefusal.status, map[string]string{"error": "synthetic refusal", "code": self.bindRefusal.code})
		}
		wire := &struct {
			Binding []byte `json:"binding"`
		}{}
		if err := json.Unmarshal(body, wire); err != nil {
			return testApiAnswer(http.StatusBadRequest, map[string]string{"error": "bad", "code": "binding_invalid"})
		}
		binding, err := VerifySidecarIdentityBinding(wire.Binding)
		if err != nil || binding.NetworkId != self.networkId {
			return testApiAnswer(http.StatusBadRequest, map[string]string{"error": "bad", "code": "binding_invalid"})
		}
		if bytes.Equal(wire.Binding, self.bindingsBy[binding.SidecarId]) {
			return testApiAnswer(http.StatusOK, map[string]int64{"generation": binding.Generation})
		}
		if binding.Generation != self.generationsBy[binding.SidecarId]+1 {
			return testApiAnswer(http.StatusConflict, map[string]string{"error": "bad", "code": "generation_conflict"})
		}
		self.generationsBy[binding.SidecarId] = binding.Generation
		self.bindingsBy[binding.SidecarId] = bytes.Clone(wire.Binding)
		if self.loseBindReply {
			self.loseBindReply = false
			return nil, errors.New("the committed bind reply was lost")
		}
		return testApiAnswer(http.StatusOK, map[string]int64{"generation": binding.Generation})
	case "/network/config/projection":
		if self.log != nil {
			return self.log.projection(request.URL.Query().Get("after"))
		}
		if request.Method == http.MethodGet && self.projection != nil {
			return testApiAnswer(http.StatusOK, self.projection)
		}
		if self.onProjection != nil {
			return self.onProjection(bearer)
		}
	case "/network/config/delta":
		wire := &sidecarConfigDeltaWire{}
		if err := json.Unmarshal(body, wire); err != nil {
			return testApiAnswer(http.StatusBadRequest, map[string]string{"error": "bad", "code": "bad_request"})
		}
		self.deltaPosts = append(self.deltaPosts, wire.Signed)
		answer := "ok"
		if 0 < len(self.deltaAnswers) {
			answer = self.deltaAnswers[0]
			self.deltaAnswers = self.deltaAnswers[1:]
		}
		switch answer {
		case "lost":
			return nil, errors.New("the answer was lost")
		case "refused":
			return testApiAnswer(http.StatusForbidden, map[string]string{"error": "refused at the tip", "code": "config_refused"})
		case "restoring":
			return testApiAnswer(http.StatusConflict, map[string]string{"error": "the log is restored first", "code": "restore_required"})
		}
		if self.log != nil {
			return self.log.append(wire.Signed)
		}
		chain := make([]byte, 32)
		chain[0] = byte(len(self.deltaPosts))
		return testApiAnswer(http.StatusOK, map[string]any{"n": 100 + len(self.deltaPosts), "chain": chain})
	case "/auth/refresh":
		if self.refreshError != nil {
			return testApiAnswer(http.StatusOK, map[string]any{"error": self.refreshError})
		}
		if self.refreshes {
			return testApiAnswer(http.StatusOK, map[string]string{"by_jwt": bearer})
		}
	case "/network/remove-client":
		if self.removeRefusal != nil {
			return testApiAnswer(self.removeRefusal.status, map[string]string{"error": "synthetic refusal", "code": self.removeRefusal.code})
		}
		if self.removeError != nil {
			return testApiAnswer(http.StatusOK, map[string]any{"error": self.removeError})
		}
		if self.removeRefusedBearer != "" && bearer == self.removeRefusedBearer {
			return testApiAnswer(http.StatusServiceUnavailable, map[string]string{"error": "synthetic refusal", "code": "unavailable"})
		}
		wire := &struct {
			ClientId Id     `json:"client_id"`
			Signed   []byte `json:"signed"`
		}{}
		json.Unmarshal(body, wire)
		if len(wire.Signed) != 0 {
			self.signedRemovals = append(self.signedRemovals, wire.Signed)
			if self.signedRemovalRefused {
				return testApiAnswer(http.StatusOK, map[string]any{"error": map[string]string{"message": "Invalid client."}})
			}
			if self.goneBearers == nil {
				self.goneBearers = map[string]bool{}
			}
			self.goneBearers[bearer] = true
			if self.signedRemovalLost {
				return nil, errors.New("the answer was lost")
			}
			return testApiAnswer(http.StatusOK, map[string]any{})
		}
		self.removed = append(self.removed, wire.ClientId)
		self.removers = append(self.removers, bearer)
		if self.onRemoved != nil {
			self.onRemoved(wire.ClientId)
		}
		return testApiAnswer(http.StatusOK, map[string]any{})
	}
	if name, ok := strings.CutPrefix(request.URL.Path, "/sidecar/identity/"); ok && self.identities {
		sidecarId, err := ParseId(name)
		if err != nil {
			return testApiAnswer(http.StatusBadRequest, map[string]string{"error": "bad", "code": "bad_request"})
		}
		if binding, err := VerifySidecarIdentityBinding(self.bindingsBy[sidecarId]); err == nil {
			return testApiAnswer(http.StatusOK, map[string]any{
				"sidecar_id":          sidecarId,
				"identity_public_key": binding.IdentityPublicKey,
				"identity_alg":        "mldsa65-ed25519",
				"status":              "active",
				"binding":             self.bindingsBy[sidecarId],
			})
		}
	}
	return testApiAnswer(http.StatusNotFound, map[string]string{"error": "not found"})
}

// The clients remove-client removed by id, in order.
func (self *testEnrollApi) removedSoFar() []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.removed)
}

// Leaves each removal that byJwt asks for from now on without an answer, until its request ends.
func (self *testEnrollApi) hangRemovalsOf(byJwt string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.removeHeldBearer, self.removeHeld = byJwt, make(chan struct{})
}

// The paths requested, in order.
func (self *testEnrollApi) requestedPaths() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]string{}, self.paths...)
}

// Every byte any request carried: bodies, bearers and paths.
func (self *testEnrollApi) everythingSent() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var sent strings.Builder
	for i := range self.paths {
		sent.WriteString(self.paths[i])
		sent.WriteString(self.bearers[i])
		sent.Write(self.bodies[i])
	}
	for _, bearer := range self.limitsBearers {
		sent.WriteString("/sidecar/limits")
		sent.WriteString(bearer)
	}
	return sent.String()
}

// One enrollment's world: an open instance, a running unenrolled Sidecar whose api is the fake, and its platform.
type testEnrollWorld struct {
	instance *SidecarInstance
	backend  SidecarStoreBackend
	api      *testEnrollApi
	platform *testSidecarPlatform
	sidecar  *Sidecar
	log      *testLineLogger
}

// A logout whose caller waits timeout for it, as a daemon's call does.
func (self *testEnrollWorld) logoutWithin(t *testing.T, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	return self.sidecar.Logout(ctx)
}

func newTestEnrollWorld(t *testing.T) *testEnrollWorld {
	t.Helper()
	backend := NewSidecarMemoryBackend()
	return newTestEnrollWorldOn(t, backend)
}

func newTestEnrollWorldOn(t *testing.T, backend SidecarStoreBackend) *testEnrollWorld {
	t.Helper()
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	world := &testEnrollWorld{
		instance: instance,
		backend:  backend,
		api:      newTestEnrollApi(t),
		platform: newTestSidecarPlatform(),
		log:      &testLineLogger{},
	}
	settings := testSidecarSettings(world.platform)
	settings.Log = world.log
	world.sidecar = newTestRunningSidecar(t, instance, nil, settings)
	world.sidecar.sidecarApi.setTransport(world.api)
	world.sidecar.hostStores = func(bool) []SidecarHostCredentialStore { return nil }
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 0))
	return world
}

// Starts the device again on its files with settings and transport, nil for the world's api.
func (self *testEnrollWorld) startAgain(t *testing.T, settings *SidecarSettings, transport http.RoundTripper) {
	t.Helper()
	self.startAgainLocked(t, settings, transport)
	if err := self.instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
}

// startAgain up to the unlock of the keychain, which the caller makes.
func (self *testEnrollWorld) startAgainLocked(t *testing.T, settings *SidecarSettings, transport http.RoundTripper) {
	t.Helper()
	if err := self.sidecar.CloseAndWait(t.Context()); err != nil {
		t.Fatal(err)
	}
	self.instance.Close()
	self.instance = newInstanceOn(t, self.backend, newFakeKeyStore())
	self.sidecar = newTestRunningSidecar(t, self.instance, &self.api.networkId, settings)
	if transport == nil {
		transport = self.api
	}
	self.sidecar.sidecarApi.setTransport(transport)
}

// An enrollment with a plain auth key.
func (self *testEnrollWorld) enroll(ctx context.Context) error {
	return self.sidecar.Enroll(ctx, &SidecarEnrollCredential{AuthKey: testAuthKeyBearer()})
}

// Restart after the API has committed generation two but the reply failed in transit. Both enrollment modes
// must recover the same keys, client and signed bytes without another mint.
func TestReopenReplaysTheCommittedIdentityBinding(t *testing.T) {
	ctx := context.Background()
	for _, pair := range []bool{true, false} {
		world := newTestEnrollWorld(t)
		var err error
		if pair {
			err = world.enroll(ctx)
		} else {
			err = world.sidecar.Pair(ctx, testPairChildToken(world.api.networkId, NewId(), true))
		}
		if err != nil {
			t.Fatal(err)
		}
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
		original := world.sidecar.Identity()
		world.api.stateLock.Lock()
		world.api.loseBindReply = true
		world.api.stateLock.Unlock()
		if pair {
			err = world.sidecar.Pair(ctx, testPairChildToken(world.api.networkId, NewId(), true))
		} else {
			err = world.enroll(ctx)
		}
		if !errors.Is(err, ErrSidecarBindingPending) {
			t.Fatalf("lost reply for pair=%t: %v", pair, err)
		}
		if err := world.sidecar.CloseAndWait(ctx); err != nil {
			t.Fatal(err)
		}
		world.instance.Close()
		instance := newInstanceOn(t, world.backend, newFakeKeyStore())
		running := newTestRunningSidecar(t, instance, &world.api.networkId, testSidecarSettings(newTestSidecarPlatform()))
		running.sidecarApi.setTransport(world.api)
		if err := instance.Unlock(testPass); err != nil {
			t.Fatal(err)
		}
		awaitSidecarStatus(t, running, atStatus(SidecarStateOffline, 2))
		restored := running.Identity()
		if restored.SidecarId != original.SidecarId || !bytes.Equal(restored.IdentityPublicKey, original.IdentityPublicKey) ||
			restored.ClientId == original.ClientId || running.Paired() != pair {
			t.Fatalf("recovered binding for pair=%t: %+v", pair, restored)
		}
		world.api.stateLock.Lock()
		removed := slices.Clone(world.api.removed)
		created := len(world.api.clients)
		world.api.stateLock.Unlock()
		if created != 1 || !slices.Equal(removed, []Id{original.ClientId}) {
			t.Fatalf("recovery minted %d clients and removed %v", created, removed)
		}
	}
}

// What an invite's link vouches for, made when the log of network stood at version.
func testEnrollAnchor(network string, version uint64) *SidecarEnrollAnchor {
	genesis, head := sha256.Sum256([]byte(network)), sha256.Sum256([]byte(network+" at its head"))
	return &SidecarEnrollAnchor{GenesisSha256: genesis[:], HeadVersion: version, HeadChain: head[:]}
}

// A wrong link's anchor goes with the sign-out, so a new sign-in with the right link stands.
func TestLogoutForgetsAWrongLinksAnchor(t *testing.T) {
	ctx := context.Background()
	world := newTestEnrollWorld(t)
	world.platform.connected.Set(true)
	for _, network := range []string{"another network", "the network"} {
		want := testEnrollAnchor(network, 3)
		if err := world.sidecar.Enroll(ctx, &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), Anchor: want}); err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
		if anchor, err := world.sidecar.Anchor(); err != nil || !bytes.Equal(anchor.GenesisSha256, want.GenesisSha256) {
			t.Fatalf("%s: the anchor %+v, %v", network, anchor, err)
		}
		world.installAuthority(t, nil)
		if err := world.sidecar.Logout(ctx); err != nil {
			t.Fatal(err)
		}
		awaitSidecarStatus(t, world.sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateUnenrolled })
	}
}

// Each restored network stays inactive across restarts until its own replacement binds.
func TestRestoreReplacesOneRecordedClientAtATime(t *testing.T) {
	ctx := context.Background()
	backend, keyStore := NewSidecarMemoryBackend(), newFakeKeyStore()
	open := func(machine string) *SidecarInstance {
		instance := openOnMachine(t, backend, keyStore, []byte(machine))
		if err := instance.Unlock(testPass); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(instance.Close)
		return instance
	}
	start := func(instance *SidecarInstance, api *testEnrollApi, networkId *Id) *Sidecar {
		running := newTestRunningSidecar(t, instance, networkId, testSidecarSettings(newTestSidecarPlatform()))
		running.sidecarApi.setTransport(api)
		running.hostStores = func(bool) []SidecarHostCredentialStore { return nil }
		return running
	}
	apis := []*testEnrollApi{newTestEnrollApi(t), newTestEnrollApi(t)}
	original := open("first synthetic machine")
	ids := []Id{}
	for i, api := range apis {
		running := start(original, api, nil)
		awaitSidecarStatus(t, running, atStatus(SidecarStateUnenrolled, 0))
		if err := running.Enroll(ctx, &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), Anchor: testEnrollAnchor("the network", 3)}); err != nil {
			t.Fatal(err)
		}
		awaitSidecarStatus(t, running, atStatus(SidecarStateOffline, 1))
		ids = append(ids, running.Identity().SidecarId)
		if i == 1 {
			api.stateLock.Lock()
			api.loseBindReply = true
			api.stateLock.Unlock()
			if err := running.Pair(ctx, testPairChildToken(api.networkId, NewId(), true)); !errors.Is(err, ErrSidecarBindingPending) {
				t.Fatalf("lost reply on the original machine: %v", err)
			}
		}
		if err := running.CloseAndWait(ctx); err != nil {
			t.Fatal(err)
		}
	}
	original.Close()

	for i, api := range apis {
		restored := open("second synthetic machine")
		running := start(restored, api, &api.networkId)
		awaitSidecarStatus(t, running, atStatus(SidecarStateUnenrolled, 0))
		if running.Identity() != nil || running.runningGeneration() != nil || running.BoundGeneration() != 1 {
			t.Fatal("the copied client started or lost its previous binding")
		}
		if err := running.Enroll(ctx, &SidecarEnrollCredential{AuthKey: testAuthKeyBearer()}); !errors.Is(err, ErrSidecarRestored) {
			t.Fatalf("enrollment without replacement: %v", err)
		}
		// a later invite's anchor is held to the recorded one, which stays
		if err := running.Enroll(ctx, &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), Replace: true, Anchor: testEnrollAnchor("another network", 9)}); !errors.Is(err, ErrSidecarAnchorMismatch) {
			t.Fatalf("another network's anchor: %v", err)
		}
		if err := running.Enroll(ctx, &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), Replace: true, Anchor: testEnrollAnchor("the network", 9)}); err != nil {
			t.Fatal(err)
		}
		if anchor, err := running.Anchor(); err != nil || anchor.Source != SidecarAnchorInvite || anchor.Head.GetVersion() != 3 {
			t.Fatalf("the anchor after the replacement: %+v, %v", anchor, err)
		}
		// The second source host already posted generation 2 before its backup was restored.
		awaitSidecarStatus(t, running, atStatus(SidecarStateOffline, int64(2+i)))
		if running.Identity().SidecarId != ids[i] || restored.Restored() != (i == 0) {
			t.Fatal("replacement changed identity or activated another network")
		}
		if err := running.CloseAndWait(ctx); err != nil {
			t.Fatal(err)
		}
		restored.Close()
	}
}

// A daemon starts a network's mail as its enrollment returns, when only the keychain names the identity: mail takes that
// one. Here the run loop has ended, so it never installs it. A restored copy's identity stays unused.
func TestMailStartsBeforeTheRunLoopHoldsTheEnrollment(t *testing.T) {
	world := newTestEnrollWorld(t)
	ctx := context.Background()
	if err := world.enroll(ctx); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	enrolled := world.sidecar.Identity()
	if err := world.sidecar.CloseAndWait(ctx); err != nil {
		t.Fatal(err)
	}
	world.sidecar.setIdentity(nil, nil)
	if world.sidecar.Identity() != nil || world.sidecar.BoundGeneration() != 1 {
		t.Fatal("the sidecar is not as an enrollment leaves it")
	}
	client, err := world.sidecar.Mail()
	if err != nil {
		t.Fatalf("mail right after the enrollment: %v", err)
	}
	if client.sidecarId != enrolled.SidecarId || client.networkId != enrolled.NetworkId {
		t.Errorf("mail works as %s in %s", client.sidecarId, client.networkId)
	}
}

// An enrollment starts the new client's generation: the request sends the bearer with both marks and no egress,
// the binding names the new client at generation 1, and the keychain and sidecar.json hold the result.
func TestEnrollRunsTheNewGeneration(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	opened := world.platform.awaitOpened(t, 1)
	identity := world.sidecar.currentIdentity()
	if identity == nil || identity.NetworkId != world.api.networkId || opened.args.ClientId != connectIdOf(identity.ClientId) {
		t.Fatalf("identity %+v, client %s", identity, opened.args.ClientId)
	}
	// The new generation's push client asks for a resync on its own (§6.8), so its /sidecar/sync/
	// requests may or may not have come yet. They are not enrollment's.
	paths := slices.DeleteFunc(world.api.requestedPaths(), func(path string) bool {
		return strings.HasPrefix(path, "/sidecar/sync/")
	})
	if strings.Join(paths, " ") != "/network/enroll /sidecar/bind" {
		t.Errorf("requests %v", paths)
	}
	enrollBody := map[string]any{}
	json.Unmarshal(world.api.bodies[0], &enrollBody)
	if enrollBody["admin_refused"] != true || enrollBody["strict_exp"] != true || enrollBody["declares_no_egress"] != true ||
		enrollBody["auth_key"] != testAuthKeyBearer() {
		t.Errorf("enroll body %v", enrollBody)
	}
	records := world.instance.Networks()
	if len(records) != 1 || records[0].NetworkId != world.api.networkId || records[0].SidecarId != identity.SidecarId ||
		records[0].ClientId != identity.ClientId {
		t.Errorf("sidecar.json records %+v", records)
	}
	secrets := world.instance.secrets(world.api.networkId, sidecarCoreSecretsNamespace)
	readerKey, err := secrets.Get(sidecarReaderKeyRecordName)
	if err != nil || len(readerKey) != 32 {
		t.Errorf("the first ReaderKey: %v", err)
	}
}

// D-CORE-7, §22.5: without admin_refused in the reply, nothing is kept, no binding is posted, and the new client is
// removed with its own token.
func TestEnrollFailsClosedWithoutAdminRefused(t *testing.T) {
	world := newTestEnrollWorld(t)
	world.api.adminRefused = false
	before := backendSnapshot(t, world.backend)
	err := world.enroll(context.Background())
	if !errors.Is(err, ErrSidecarEnrollNotAdminRefused) {
		t.Fatalf("%v", err)
	}
	if after := backendSnapshot(t, world.backend); !snapshotsEqual(before, after) {
		t.Error("a refused enrollment left something on disk")
	}
	if paths := world.api.requestedPaths(); strings.Join(paths, " ") != "/network/enroll /network/remove-client" {
		t.Errorf("requests %v", paths)
	}
	if len(world.api.removed) != 1 || world.api.removed[0] != world.api.clients[0] {
		t.Error("the new client was not the one removed")
	}
	if world.sidecar.Status().State != SidecarStateUnenrolled || len(world.platform.openedClients()) != 0 {
		t.Error("the refused enrollment started a client")
	}
}

// Two snapshots hold the same files and bytes.
func snapshotsEqual(a map[string][]byte, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for name, content := range a {
		if !bytes.Equal(content, b[name]) {
			return false
		}
	}
	return true
}

// A urn_ API key never enrolls, and nothing is sent (D-CORE-7).
func TestEnrollRefusesUrnKey(t *testing.T) {
	world := newTestEnrollWorld(t)
	err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: "urn_synthetic0000000000000000"})
	if !errors.Is(err, ErrAuthKeyIsApiKey) {
		t.Fatalf("%v", err)
	}
	if paths := world.api.requestedPaths(); len(paths) != 0 {
		t.Errorf("sent %v", paths)
	}
}

// A pre-approved key's bundle that does not admit the device leaves none of itself in a request, a log or the error: not
// the text, nor either seed as raw, hex or base64 bytes. Here the network's log is not the one the bundle names. Beside
// another bundle or an invite's anchor nothing is sent at all.
func TestBundleNeverSent(t *testing.T) {
	world := newTestEnrollWorld(t)
	world.api.log = newTestEnrollLog(t, world.api.networkId)
	bundleText := encodeTestBundle(t, testBundleMessage())
	for _, credential := range []*SidecarEnrollCredential{
		{AuthKey: testAuthKeyBearer() + "#" + bundleText, Bundle: testAuthKeyBundle()},
		{AuthKey: testAuthKeyBearer() + "#" + bundleText, Anchor: &SidecarEnrollAnchor{GenesisSha256: testAuthKeyBundle().GenesisSha256}},
	} {
		if err := world.sidecar.Enroll(context.Background(), credential); !errors.Is(err, ErrSidecarEnrollBundle) {
			t.Fatalf("%v", err)
		}
	}
	if paths := world.api.requestedPaths(); len(paths) != 0 {
		t.Errorf("sent %v", paths)
	}
	err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testAuthKeyBearer() + "#" + bundleText})
	if !errors.Is(err, ErrSidecarAnchorMismatch) {
		t.Fatalf("%v", err)
	}
	err2 := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), Bundle: testAuthKeyBundle()})
	if !errors.Is(err2, ErrSidecarAnchorMismatch) {
		t.Fatalf("%v", err2)
	}
	bundle := testAuthKeyBundle()
	everything := world.api.everythingSent() + world.log.text() + err.Error() + err2.Error()
	for _, needle := range []string{
		bundleText,
		string(bundle.DelegationSigningSeed), hex.EncodeToString(bundle.DelegationSigningSeed),
		base64.StdEncoding.EncodeToString(bundle.DelegationSigningSeed), base64.RawURLEncoding.EncodeToString(bundle.DelegationSigningSeed),
		string(bundle.DelegationReaderSeed), hex.EncodeToString(bundle.DelegationReaderSeed),
		base64.StdEncoding.EncodeToString(bundle.DelegationReaderSeed), base64.RawURLEncoding.EncodeToString(bundle.DelegationReaderSeed),
	} {
		if strings.Contains(everything, needle) {
			t.Errorf("found a bundle's bytes")
		}
	}
}

// The keychain gets nothing until api has recorded the binding: the bind handler finds no identity, and a refused
// bind leaves nothing on disk and removes the client.
func TestKeychainPersistedOnlyAfterBind(t *testing.T) {
	world := newTestEnrollWorld(t)
	before := backendSnapshot(t, world.backend)
	sawIdentity := false
	world.api.onBind = func() {
		if after := backendSnapshot(t, world.backend); !snapshotsEqual(before, after) {
			sawIdentity = true
		}
	}
	world.api.bindRefusal = &testApiRefusal{status: http.StatusConflict, code: SidecarApiCodeClientBound}
	err := world.enroll(context.Background())
	var apiErr *SidecarApiError
	if !errors.As(err, &apiErr) || apiErr.Code != SidecarApiCodeClientBound {
		t.Fatalf("%v", err)
	}
	if sawIdentity {
		t.Error("something was written before the binding was recorded")
	}
	if after := backendSnapshot(t, world.backend); !snapshotsEqual(before, after) {
		t.Error("a refused bind left something on disk")
	}
	if len(world.api.removed) != 1 {
		t.Error("the client of a refused bind was not removed")
	}

	world.api.bindRefusal = nil
	if err := world.enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sawIdentity {
		t.Error("the keychain was written before the binding was recorded")
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
}

// After a refusal, enrolling again keeps the sidecar_id and identity key and binds generation 2 on a new client and
// ClientKey, and the old client is removed with its own token.
func TestReenrollKeepsSidecarId(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	world.platform.connected.Set(true)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
	first := world.sidecar.currentIdentity()
	firstClient := world.platform.awaitOpened(t, 1)
	if err := world.enroll(context.Background()); !errors.Is(err, ErrSidecarEnrolled) {
		t.Fatalf("an enrolled sidecar enrolled again: %v", err)
	}
	world.sidecar.runningGeneration().tokenManager.Load().end(SidecarReasonRefused)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 1))
	<-firstClient.closed

	if err := world.enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 2))
	second := world.sidecar.currentIdentity()
	if second.SidecarId != first.SidecarId || !bytes.Equal(second.IdentityPublicKey, first.IdentityPublicKey) {
		t.Error("re-enrollment changed the identity")
	}
	if second.ClientId == first.ClientId || bytes.Equal(second.ClientPublicKey, first.ClientPublicKey) {
		t.Error("re-enrollment kept the client or its key")
	}
	if second.Generation != 2 {
		t.Errorf("generation %d", second.Generation)
	}
	secondClient := world.platform.awaitOpened(t, 2)
	if secondClient.args.ClientId != connectIdOf(second.ClientId) {
		t.Error("the new generation's client is not the new client")
	}
	if len(world.api.removed) != 1 || world.api.removed[0] != first.ClientId {
		t.Fatalf("removed %v, want the first client", world.api.removed)
	}
	if removerNetwork, removerClient, ok := sidecarJwtClient(world.api.removers[0]); !ok ||
		removerNetwork != first.NetworkId || removerClient != first.ClientId {
		t.Error("the old client was not removed with its own token")
	}
}

// A re-enrollment whose removal of the old client api leaves unanswered keeps that removal, with the old client's own
// token, until api answers it: it holds neither the new generation nor a queued write, and a refusal of the old token
// ends it.
func TestReenrollRemovesTheOldClientOnceApiAnswers(t *testing.T) {
	for _, answer := range []*testApiRefusal{nil, {status: http.StatusUnauthorized, code: "unauthorized"}} {
		world := newTestEnrollWorld(t)
		refuse := func(refusal *testApiRefusal) {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			world.api.removeRefusal = refusal
		}
		if err := world.enroll(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.platform.connected.Set(true)
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
		first := world.sidecar.currentIdentity()
		firstClient := world.platform.awaitOpened(t, 1)
		world.sidecar.runningGeneration().tokenManager.Load().end(SidecarReasonRefused)
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 1))
		<-firstClient.closed

		refuse(&testApiRefusal{status: http.StatusServiceUnavailable, code: "unavailable"})
		if err := world.enroll(t.Context()); err != nil {
			t.Fatal(err)
		}
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 2))
		asked := func() int {
			return len(slices.DeleteFunc(world.api.requestedPaths(), func(path string) bool { return path != "/network/remove-client" }))
		}
		<-world.sidecar.runningGeneration().replacedDone
		before := asked()
		if err := world.sidecar.postQueuedRevocations(t.Context()); err != nil || asked() != before {
			t.Fatalf("a queued write waited for the old client's removal, asked %d times: %v", asked()-before, err)
		}
		if names, err := world.sidecar.currentCoreSecrets().List(sidecarPendingRemovePrefix); err != nil || len(names) != 0 {
			t.Fatalf("a build that knows no replaced client reads %q as statements' removals: %v", names, err)
		}
		removes, err := world.sidecar.pendingReplacedRemoves()
		if err != nil || len(removes) != 1 || removes[0].id != first.ClientId.String() {
			t.Fatalf("%d removals kept while api answers none: %v", len(removes), err)
		}
		if network, client, ok := sidecarJwtClient(removes[0].replacedByJwt); !ok || network != first.NetworkId || client != first.ClientId {
			t.Fatal("the kept removal does not hold the old client's own token")
		}

		refuse(answer)
		if left, err := world.sidecar.postPendingRemoves(t.Context()); err != nil || left != 0 {
			t.Fatalf("%d removals stay once api answers: %v", left, err)
		}
		if removes, err := world.sidecar.pendingReplacedRemoves(); err != nil || len(removes) != 0 {
			t.Fatalf("%d removals kept once api answered: %v", len(removes), err)
		}
		removed := func() []Id {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			return slices.Clone(world.api.removed)
		}()
		if answer == nil && !slices.Equal(removed, []Id{first.ClientId}) || answer != nil && len(removed) != 0 {
			t.Fatalf("removed %v, want the first client %s once api takes it", removed, first.ClientId)
		}
	}
}

// An api that takes its time over the removal of a replaced client holds up nothing of a generation's start: what was
// pending goes to the log meanwhile, and the removal ends once api answers.
func TestGenerationStartGoesOnBesideAReplacedClientsRemoval(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.platform.connected.Set(true)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
	<-world.sidecar.runningGeneration().pendingDone
	identity := world.sidecar.currentIdentity()
	world.installAuthority(t, testAdmissionRow(identity.SidecarId, 0))
	world.api.setDeltaAnswers("lost")
	if err := world.sidecar.Logout(t.Context()); !errors.Is(err, ErrSidecarLogoutPending) {
		t.Fatalf("a logout whose post's answer is lost: %v", err)
	}
	replacedId := NewId()
	replaced := &sidecarPendingRemove{id: replacedId.String(), replacedByJwt: testMemberTokenOf(identity.NetworkId, replacedId, nil)}
	if err := world.sidecar.keepPendingRemove(replaced); err != nil {
		t.Fatal(err)
	}
	held := make(chan struct{})
	func() {
		world.api.stateLock.Lock()
		defer world.api.stateLock.Unlock()
		world.api.removeHeldBearer, world.api.removeHeld = replaced.replacedByJwt, held
	}()

	world.sidecar.runningGeneration().tokenManager.Load().end(SidecarReasonRefused)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 1))
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 2))
	generation := world.sidecar.runningGeneration()
	testAwait(t, generation.pendingDone, "the start's post of what was pending, while api has not answered the removal")
	if count := world.api.deltaPostCount(); count != 2 {
		t.Fatalf("%d posts of the pending statement, not the first and the start's", count)
	}
	if kept, err := world.sidecar.pendingReplacedRemoves(); err != nil || len(kept) != 1 {
		t.Fatalf("%d removals kept while api answers none: %v", len(kept), err)
	}
	close(held)
	testAwait(t, generation.replacedDone, "the removal once api answered")
	if kept, err := world.sidecar.pendingReplacedRemoves(); err != nil || len(kept) != 0 {
		t.Fatalf("%d removals kept once api answered: %v", len(kept), err)
	}
}

// A replaced client's removal that api never answers is left after its own time, so the retry loop, which posts the
// kept removals one after the other, comes back to those that a revocation waits for.
func TestReplacedRemoveIsLeftWhereApiNeverAnswers(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitTestRunningGeneration(world.sidecar, 1)
	<-world.sidecar.runningGeneration().pendingDone
	<-world.sidecar.runningGeneration().replacedDone
	replacedId := NewId()
	replaced := &sidecarPendingRemove{
		id: replacedId.String(), replacedByJwt: testMemberTokenOf(world.sidecar.currentIdentity().NetworkId, replacedId, nil),
	}
	if err := world.sidecar.keepPendingRemove(replaced); err != nil {
		t.Fatal(err)
	}
	world.sidecar.settings.ReplacedRemoveTimeout = testScaled(200 * time.Millisecond)
	world.api.hangRemovalsOf(replaced.replacedByJwt)
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(20*time.Second))
	defer cancel()
	if left, err := world.sidecar.postPendingRemoves(ctx); left != 1 || !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		t.Fatalf("%d removals stay: %v, the round's own time: %v", left, err, ctx.Err())
	}
}

// Waits until the generation number runs, 0 for none.
func awaitTestRunningGeneration(sidecar *Sidecar, number int64) {
	for {
		running, changed := sidecar.runningGenerationNumber.Get()
		if running == number {
			return
		}
		<-changed
	}
}

// A replaced client's removal that an earlier build kept under the statements' prefix goes once api answers, and the
// queued writes that waited for it go on.
func TestReplacedRemoveKeptUnderTheStatementsPrefixEnds(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitTestRunningGeneration(world.sidecar, 1)
	<-world.sidecar.runningGeneration().pendingDone
	replacedId := NewId()
	remove := &sidecarPendingRemove{
		id: replacedId.String(), replacedByJwt: testMemberTokenOf(world.sidecar.currentIdentity().NetworkId, replacedId, nil),
	}
	if err := world.sidecar.currentCoreSecrets().Put(sidecarPendingRemovePrefix+remove.id, remove.encode()); err != nil {
		t.Fatal(err)
	}
	if err := world.sidecar.postQueuedRevocations(t.Context()); err != nil {
		t.Fatalf("a queued write still waits once api answered: %v", err)
	}
	if removes, err := world.sidecar.pendingRemoves(); err != nil || len(removes) != 0 {
		t.Fatalf("%d removals kept: %v", len(removes), err)
	}
}

// A replaced client's record that does not read holds up no removal that a revocation waits for.
func TestUnreadReplacedRemoveHoldsUpNoRevocation(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitTestRunningGeneration(world.sidecar, 1)
	<-world.sidecar.runningGeneration().pendingDone
	secrets := world.sidecar.currentCoreSecrets()
	if err := secrets.Put(sidecarPendingReplacedPrefix+NewId().String(), []byte{sidecarPendingRemoveVersion + 1}); err != nil {
		t.Fatal(err)
	}
	if err := world.sidecar.keepPendingRemove(&sidecarPendingRemove{id: "statement", signed: []byte("a synthetic statement")}); err != nil {
		t.Fatal(err)
	}
	if left, err := world.sidecar.postPendingRemoves(t.Context()); left != 0 || !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("%d removals stay beside the record that does not read: %v", left, err)
	}
	if removes, err := world.sidecar.pendingRemoves(); err != nil || len(removes) != 0 {
		t.Fatalf("%d removals of revocations stay: %v", len(removes), err)
	}
}

// An ephemeral enrollment needs a keychain in memory: refused before anything is sent where a disk would hold it,
// and on a memory backend nothing reaches a file.
func TestEphemeralWritesNoFile(t *testing.T) {
	directory := t.TempDir()
	backend, err := NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	onDisk := newTestEnrollWorldOn(t, backend)
	err = onDisk.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), Ephemeral: true})
	if !errors.Is(err, ErrSidecarEnrollEphemeral) {
		t.Fatalf("%v", err)
	}
	if paths := onDisk.api.requestedPaths(); len(paths) != 0 {
		t.Errorf("sent %v", paths)
	}

	inMemory := newTestEnrollWorld(t)
	if err := inMemory.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), Ephemeral: true}); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, inMemory.sidecar, atStatus(SidecarStateOffline, 1))
	if !inMemory.instance.memoryOnly() {
		t.Error("the ephemeral instance is not in memory")
	}
}

// api's preview and no_genesis refusals reach ur as typed errors, with nothing kept.
func TestPreviewRefusalSurfaces(t *testing.T) {
	cases := []struct {
		refusal *testApiRefusal
		reason  string
	}{
		{refusal: &testApiRefusal{status: http.StatusForbidden, code: "not_preview"}, reason: SidecarEnrollPreview},
		{refusal: &testApiRefusal{status: http.StatusForbidden, code: "no_genesis"}, reason: SidecarEnrollNoGenesis},
		{refusal: &testApiRefusal{status: http.StatusTooManyRequests, code: "rate_limited"}, reason: SidecarEnrollRefused},
	}
	for _, c := range cases {
		world := newTestEnrollWorld(t)
		world.api.enrollRefusal = c.refusal
		before := backendSnapshot(t, world.backend)
		err := world.enroll(context.Background())
		var enrollErr *SidecarEnrollError
		if !errors.As(err, &enrollErr) || enrollErr.Reason != c.reason || enrollErr.Api.Code != c.refusal.code {
			t.Errorf("%s: %v", c.refusal.code, err)
		}
		if strings.Contains(err.Error(), "synthetic refusal") {
			t.Errorf("%s: the error repeats the server's text", c.refusal.code)
		}
		if after := backendSnapshot(t, world.backend); !snapshotsEqual(before, after) {
			t.Errorf("%s: a refusal left something on disk", c.refusal.code)
		}
	}
}

// D-TRUST-3: a readable network by_jwt in an app's .auth_state, or the extension in a browser profile, refuses
// enrollment before anything is sent; an .auth_state whose by_jwt is empty, as every one holds the key, does not.
func TestHostStoreRefusesEnroll(t *testing.T) {
	writeFile := func(path string, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name  string
		goos  string
		files map[string]string
		kinds []string
	}{
		{name: "empty", goos: "darwin", files: map[string]string{}, kinds: nil},
		{name: "empty by_jwt", goos: "linux", files: map[string]string{
			"Documents/.by/.auth_state": `{"version":1,"by_jwt":"","by_client_jwt":"synthetic"}`,
		}, kinds: nil},
		{name: "documents", goos: "linux", files: map[string]string{
			"Documents/.by/.auth_state": `{"version":1,"by_jwt":"synthetic.network.jwt"}`,
		}, kinds: []string{"app"}},
		{name: "container", goos: "darwin", files: map[string]string{
			"Library/Containers/network.ur/Data/Documents/.by/.auth_state": `{"by_jwt":"synthetic.network.jwt"}`,
		}, kinds: []string{"app"}},
		{name: "legacy", goos: "linux", files: map[string]string{
			".local/state/urnetwork/.by/.by_jwt": "synthetic.network.jwt\n",
		}, kinds: []string{"app"}},
		{name: "nested", goos: "linux", files: map[string]string{
			".local/state/urnetwork/app/.by/.auth_state": `{"by_jwt":"synthetic.network.jwt"}`,
		}, kinds: []string{"app"}},
		{name: "chrome", goos: "darwin", files: map[string]string{
			"Library/Application Support/Google/Chrome/Default/Extensions/abcdef/1.2.3_0/manifest.json": `{"name":"URnetwork VPN","version":"1.2.3"}`,
		}, kinds: []string{"extension"}},
		{name: "another extension", goos: "darwin", files: map[string]string{
			"Library/Application Support/Google/Chrome/Default/Extensions/abcdef/1.0_0/manifest.json": `{"name":"Another"}`,
		}, kinds: nil},
		{name: "firefox", goos: "linux", files: map[string]string{
			".mozilla/firefox/synthetic.default/extensions.json": `{"addons":[{"id":"urnetwork@bringyour.com"}]}`,
		}, kinds: []string{"extension"}},
	}
	for _, c := range cases {
		home := t.TempDir()
		for name, content := range c.files {
			writeFile(filepath.Join(home, name), content)
		}
		roots := &hostStoreRoots{goos: c.goos, home: home, mayAsk: true}
		stores := hostCredentialStoresIn(roots)
		kinds := []string{}
		for _, store := range stores {
			kinds = append(kinds, store.Kind)
		}
		if strings.Join(kinds, " ") != strings.Join(c.kinds, " ") {
			t.Errorf("%s: kinds %v, want %v", c.name, kinds, c.kinds)
		}
		if 0 < len(c.kinds) {
			world := newTestEnrollWorld(t)
			world.sidecar.hostStores = func(bool) []SidecarHostCredentialStore {
				return hostCredentialStoresIn(roots)
			}
			if err := world.enroll(context.Background()); !errors.Is(err, ErrSidecarHostCredentialStore) {
				t.Errorf("%s: %v", c.name, err)
			}
			if paths := world.api.requestedPaths(); len(paths) != 0 {
				t.Errorf("%s: sent %v", c.name, paths)
			}
		}
	}
}

// An enrolled daemon alarms while a store holds a network credential, with no path in the event.
func TestEnrolledSidecarAlarmsForHostStore(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	alarms := make(chan SidecarEvent, 4)
	remove := world.sidecar.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventCredentialStore {
			alarms <- event
		}
	})
	defer remove()
	world.sidecar.hostStores = func(mayAsk bool) []SidecarHostCredentialStore {
		if mayAsk {
			t.Error("the alarm lets the system ask the person")
		}
		return []SidecarHostCredentialStore{{Kind: "app"}}
	}
	world.sidecar.alarmHostCredentialStores()
	select {
	case event := <-alarms:
		if event.Path != "" {
			t.Error("the alarm names a path")
		}
	case <-time.After(sidecarTestTimeout):
		t.Fatal("no alarm")
	}
}

// A locked instance, or a lost keychain, enrolls nothing.
func TestEnrollRefusesALockedInstance(t *testing.T) {
	world := newTestEnrollWorld(t)
	world.instance.Lock()
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateLocked, 0))
	if err := world.enroll(context.Background()); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Errorf("%v", err)
	}
	if paths := world.api.requestedPaths(); len(paths) != 0 {
		t.Errorf("sent %v", paths)
	}
}

// Unlock returns before the run loop has taken the Sidecar out of Locked. An enrollment made meanwhile, of a device, of
// a host's child or by a pairing, waits for the loop instead of refusing a store that is open.
func TestEnrollRightAfterUnlockWaitsForTheRunLoop(t *testing.T) {
	for _, way := range []struct {
		name   string
		enroll func(ctx context.Context, world *testEnrollWorld) error
	}{
		{name: "a device", enroll: func(ctx context.Context, world *testEnrollWorld) error { return world.enroll(ctx) }},
		{name: "a child", enroll: func(ctx context.Context, world *testEnrollWorld) error {
			childId := NewId()
			return world.sidecar.Enroll(ctx, &SidecarEnrollCredential{ParentClientId: NewId(),
				MintChild: func(ctx context.Context, clientPublicKey []byte) (*SidecarAuthClientResult, error) {
					return &SidecarAuthClientResult{ByClientJwt: testPairChildToken(world.api.networkId, childId, true), ClientId: childId, AdminRefused: true, StrictExp: true}, nil
				}})
		}},
		{name: "a pairing", enroll: func(ctx context.Context, world *testEnrollWorld) error {
			return world.sidecar.Pair(ctx, testPairChildToken(world.api.networkId, NewId(), true))
		}},
	} {
		world := newTestEnrollWorld(t)
		locked, release := make(chan struct{}), make(chan struct{})
		remove := world.sidecar.AddEventCallback(func(event SidecarEvent) {
			if event.Kind == SidecarEventState && event.State == SidecarStateLocked {
				close(locked)
				<-release
			}
		})
		defer remove()
		world.instance.Lock()
		<-locked
		if err := world.sidecar.Unlock(testPass); err != nil {
			close(release)
			t.Fatal(err)
		}
		ended, cancel := context.WithCancel(context.Background())
		cancel()
		err := way.enroll(ended, world)
		paths := world.api.requestedPaths()
		close(release)
		if !errors.Is(err, context.Canceled) || len(paths) != 0 {
			t.Fatalf("%s while the run loop is behind: %v, sent %v", way.name, err, paths)
		}
		if err := way.enroll(context.Background(), world); err != nil {
			t.Fatalf("%s right after the unlock: %v", way.name, err)
		}
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	}
}

// The files under one network's directory.
func networkFiles(t *testing.T, backend SidecarStoreBackend, networkId Id) []SidecarStoreEntry {
	t.Helper()
	entries, err := backend.List(networkDirectoryPath(networkId) + "/")
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

// ur logout at M1: the client is removed with its own token first, then the network's keychain, directory and record
// go, and a later enrollment is a first one.
func TestLogoutRemovesTheClientAndWipes(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	world.platform.connected.Set(true)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
	identity := world.sidecar.currentIdentity()
	if len(networkFiles(t, world.backend, identity.NetworkId)) == 0 {
		t.Fatal("the enrollment wrote no network files")
	}
	// a verified log that never admitted it: nothing to sign out of (CORE-M2-07)
	world.installAuthority(t, nil)

	if err := world.sidecar.Logout(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(world.api.removed) != 1 || world.api.removed[0] != identity.ClientId {
		t.Fatalf("removed %v", world.api.removed)
	}
	if _, removerClient, ok := sidecarJwtClient(world.api.removers[0]); !ok || removerClient != identity.ClientId {
		t.Error("the client was not removed with its own token")
	}
	awaitSidecarStatus(t, world.sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateUnenrolled })
	if files := networkFiles(t, world.backend, identity.NetworkId); len(files) != 0 {
		t.Errorf("logout left %d network files", len(files))
	}
	if len(world.instance.Networks()) != 0 || world.sidecar.currentIdentity() != nil {
		t.Error("logout kept the network's record or identity")
	}
	if err := world.enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
	if world.sidecar.currentIdentity().SidecarId == identity.SidecarId {
		t.Error("an enrollment after logout kept the old sidecar_id")
	}
}

// A device that enrolled more than once in its life signs out and enrolls again: the new sidecar's first generation runs,
// though the old one's count stood past it.
func TestEnrollAfterTheLogoutOfALaterGeneration(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.platform.connected.Set(true)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
	world.sidecar.runningGeneration().tokenManager.Load().end(SidecarReasonRefused)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 1))
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 2))
	identity := world.sidecar.currentIdentity()
	world.installAuthority(t, nil)

	if err := world.sidecar.Logout(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 0))
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
	if world.sidecar.currentIdentity().SidecarId == identity.SidecarId {
		t.Error("an enrollment after logout kept the old sidecar_id")
	}
}

// A refused removal wipes nothing, so the person can try again.
func TestLogoutKeepsEverythingWhenRemovalFails(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	identity := world.sidecar.currentIdentity()
	world.installAuthority(t, nil)
	// an enrolled device's thread monitor makes the redaction list as it starts, which may be only now, and no logout writes
	// it: made here, it is there before the files are read
	if list := world.sidecar.activeRedactions(); list != nil {
		if _, err := list.List(); err != nil {
			t.Fatal(err)
		}
	}
	before := backendSnapshot(t, world.backend)
	world.api.removeRefusal = &testApiRefusal{status: http.StatusServiceUnavailable, code: "unavailable"}
	if err := world.sidecar.Logout(context.Background()); err == nil {
		t.Fatal("a refused removal logged out")
	}
	requireSameBackend(t, before, world.backend)
	if world.sidecar.currentIdentity() == nil || world.instance.Networks()[0].SidecarId != identity.SidecarId {
		t.Error("a failed logout dropped the identity")
	}
}

// A device its person signed out shows no reason, whatever ended its client on the way: api refuses the token of the
// client the logout itself removes, and that refusal can reach the lifecycle before the logout is done.
func TestLogoutLeavesNoReason(t *testing.T) {
	for _, reason := range []SidecarStateReason{SidecarReasonParentLost, SidecarReasonRefused, SidecarReasonSessionEnded, SidecarReasonExpired} {
		world := newTestEnrollWorld(t)
		if err := world.enroll(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.platform.connected.Set(true)
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
		world.sidecar.runningGeneration().tokenManager.Load().end(reason)
		awaitSidecarStatus(t, world.sidecar, func(status SidecarStatus) bool {
			return status.State == SidecarStateUnenrolled && status.Reason == reason
		})
		if err := world.sidecar.Logout(t.Context()); err != nil {
			t.Fatal(err)
		}
		if status := world.sidecar.Status(); status.State != SidecarStateUnenrolled || status.Reason != "" {
			t.Errorf("%s: a signed out device is %s, %q", reason, status.State, status.Reason)
		}
	}
}

// A logout asks for the removal of a client an enrollment here replaced, and goes on whatever comes of it: a person can
// sign a device out while api has no answer for that client's token alone, a request that hangs included, or its kept
// record does not read. An api that answers nothing refuses the logout by this device's own client, and the next one
// leaves neither.
func TestLogoutGoesOnPastAReplacedClient(t *testing.T) {
	for _, c := range []struct {
		name string
		// what api answers 503 to at the first logout
		refuseAll   bool
		refuseFirst bool
		// api takes the replaced client's removal and never answers it
		hangFirst bool
		damaged   bool
		removed   int
	}{
		{name: "api answers", removed: 2},
		{name: "api has no answer for the replaced client", refuseFirst: true, removed: 1},
		{name: "api never answers the replaced client", refuseFirst: true, hangFirst: true, removed: 1},
		{name: "the kept record does not read", damaged: true, removed: 1},
		{name: "api answers nothing", refuseAll: true, removed: 2},
	} {
		world := newTestEnrollWorld(t)
		if err := world.enroll(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.platform.connected.Set(true)
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
		first := world.sidecar.currentIdentity()
		refuse := func(all bool, byJwt string) {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			world.api.removeRefusal, world.api.removeRefusedBearer = nil, byJwt
			if all {
				world.api.removeRefusal = &testApiRefusal{status: http.StatusServiceUnavailable, code: "unavailable"}
			}
		}
		firstByJwt, err := loadSidecarByJwt(world.sidecar.currentCoreSecrets())
		if err != nil {
			t.Fatal(err)
		}
		refuse(false, firstByJwt)
		world.sidecar.runningGeneration().tokenManager.Load().end(SidecarReasonRefused)
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 1))
		if err := world.enroll(t.Context()); err != nil {
			t.Fatal(err)
		}
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 2))
		// the start's own post of the kept removal has run, so only the logouts post
		<-world.sidecar.runningGeneration().replacedDone
		second := world.sidecar.currentIdentity()
		world.installAuthority(t, nil)
		kept, err := world.sidecar.pendingReplacedRemoves()
		if err != nil || len(kept) != 1 {
			t.Fatalf("%s: %d removals kept: %v", c.name, len(kept), err)
		}
		if c.damaged {
			if err := world.sidecar.currentCoreSecrets().Put(kept[0].recordName(), []byte{sidecarPendingRemoveVersion + 1}); err != nil {
				t.Fatal(err)
			}
		}
		if c.refuseAll {
			refuse(true, "")
			if err := world.sidecar.Logout(t.Context()); err == nil || world.sidecar.currentIdentity() == nil {
				t.Fatalf("%s: signed out: %v", c.name, err)
			}
			if kept, err := world.sidecar.pendingReplacedRemoves(); err != nil || len(kept) != 1 {
				t.Fatalf("%s: the refused logout left %d removals: %v", c.name, len(kept), err)
			}
		}
		if !c.refuseFirst {
			refuse(false, "")
		}
		if c.hangFirst {
			world.sidecar.settings.ReplacedRemoveTimeout = testScaled(200 * time.Millisecond)
			world.api.hangRemovalsOf(firstByJwt)
		}
		if err := world.logoutWithin(t, testScaled(20*time.Second)); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if files := networkFiles(t, world.backend, second.NetworkId); len(files) != 0 {
			t.Errorf("%s: the logout left %d network files", c.name, len(files))
		}
		func() {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			if want := []Id{first.ClientId, second.ClientId}[2-c.removed:]; !slices.Equal(world.api.removed, want) {
				t.Errorf("%s: removed %v, want %v", c.name, world.api.removed, want)
			}
		}()
	}
}

// Two clients an enrollment here replaced, and api leaves the removal of the one that goes first without an answer until it
// has answered the other's: a logout removes both, for the wipe takes their tokens. One that waited for the first before it
// asked for the other would lose the first one's time and then its removal.
func TestLogoutRemovesAReplacedClientBesideOneThatHangs(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitTestRunningGeneration(world.sidecar, 1)
	identity := world.sidecar.currentIdentity()
	world.sidecar.runningGeneration().tokenManager.Load().end(SidecarReasonRefused)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 1))
	awaitTestRunningGeneration(world.sidecar, 0)
	for range 2 {
		replacedId := NewId()
		replaced := &sidecarPendingRemove{id: replacedId.String(), replacedByJwt: testMemberTokenOf(identity.NetworkId, replacedId, nil)}
		if err := world.sidecar.keepPendingRemove(replaced); err != nil {
			t.Fatal(err)
		}
	}
	kept, err := world.sidecar.pendingReplacedRemoves()
	if err != nil || len(kept) != 2 {
		t.Fatalf("%d removals kept: %v", len(kept), err)
	}
	world.api.hangRemovalsOf(kept[0].replacedByJwt)
	func() {
		world.api.stateLock.Lock()
		defer world.api.stateLock.Unlock()
		held := world.api.removeHeld
		world.api.onRemoved = func(clientId Id) {
			if clientId.String() == kept[1].id {
				close(held)
			}
		}
	}()
	if err := world.logoutWithin(t, testScaled(20*time.Second)); err != nil {
		t.Fatal(err)
	}
	if removed := world.api.removedSoFar(); len(removed) != 2 || removed[0].String() != kept[1].id || removed[1].String() != kept[0].id {
		t.Errorf("removed %v, not %s and then %s", removed, kept[1].id, kept[0].id)
	}
	if files := networkFiles(t, world.backend, identity.NetworkId); len(files) != 0 {
		t.Errorf("the logout left %d network files", len(files))
	}
}

// A logout after a confirmed rejection signs nothing, so nothing at api ends a client an enrollment here replaced: its
// kept removal goes before the wipe takes its token, and an api that never answers it holds the wipe up no longer than
// its own time.
func TestLogoutAfterRefusalRemovesAReplacedClient(t *testing.T) {
	for _, hang := range []bool{false, true} {
		world := newTestEnrollWorld(t)
		if err := world.enroll(t.Context()); err != nil {
			t.Fatal(err)
		}
		awaitTestRunningGeneration(world.sidecar, 1)
		identity := world.sidecar.currentIdentity()
		world.sidecar.runningGeneration().tokenManager.Load().end(SidecarReasonRefused)
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 1))
		awaitTestRunningGeneration(world.sidecar, 0)
		replacedId := NewId()
		replaced := &sidecarPendingRemove{id: replacedId.String(), replacedByJwt: testMemberTokenOf(identity.NetworkId, replacedId, nil)}
		if err := world.sidecar.keepPendingRemove(replaced); err != nil {
			t.Fatal(err)
		}
		want := []Id{replacedId}
		if hang {
			world.sidecar.settings.ReplacedRemoveTimeout = testScaled(200 * time.Millisecond)
			world.api.hangRemovalsOf(replaced.replacedByJwt)
			want = nil
		}
		if err := world.logoutWithin(t, testScaled(20*time.Second)); err != nil {
			t.Fatalf("hang %t: %v", hang, err)
		}
		if removed := world.api.removedSoFar(); !slices.Equal(removed, want) {
			t.Errorf("hang %t: removed %v, want %v", hang, removed, want)
		}
		if files := networkFiles(t, world.backend, identity.NetworkId); len(files) != 0 {
			t.Errorf("hang %t: the logout left %d network files", hang, len(files))
		}
	}
}

// After a confirmed rejection there is no client to remove: logout wipes at once.
func TestLogoutAfterRefusalWipesWithoutRemoving(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	world.platform.connected.Set(true)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
	identity := world.sidecar.currentIdentity()
	world.sidecar.runningGeneration().tokenManager.Load().end(SidecarReasonRefused)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 1))
	if err := world.sidecar.Logout(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(world.api.removed) != 0 {
		t.Error("logout tried to remove a refused client")
	}
	if files := networkFiles(t, world.backend, identity.NetworkId); len(files) != 0 {
		t.Errorf("logout left %d network files", len(files))
	}
}
