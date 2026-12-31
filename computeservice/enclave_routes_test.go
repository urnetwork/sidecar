package computeservice

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A synthetic current policy. Nothing the HTTP peer sends changes it.
type testEnclaveBrokerAuthority struct {
	caller    sidecar.Id
	network   sidecar.Id
	permitted bool
	spend     sidecar.SpendState
	refused   bool
}

// A separate proof of current identity and operation.
func (self *testEnclaveBrokerAuthority) AuthorizeEnclave(ctx context.Context, c *ComputeCaller, check EnclaveBrokerCheck) error {
	if c.NetworkId != self.network || c.SidecarId != self.caller || !self.permitted {
		return ErrEnclaveInvalid
	}
	if check.Launch != nil && check.Launch.StartAuthority != sidecar.EnclaveStartPerson && (check.Launch.StartAuthority != sidecar.EnclaveStartApproved || self.spend == nil) {
		return ErrEnclaveInvalid
	}
	return nil
}

// A fresh local quote which cannot be repriced by the request.
func (self *testEnclaveBrokerAuthority) EnclaveOffer(ctx context.Context, c *ComputeCaller, check EnclaveBrokerCheck) (*EnclaveBrokerOffer, error) {
	return &EnclaveBrokerOffer{CommunitySpend: self.spend, Shape: &ComputeProviderShape{ShapeId: "cpu-2", Label: sidecar.ComputeLabelNone}, PricePerHourNanoUsd: 24_000_000, Tier: "pro", Egress: sidecar.EnclaveEgressAuto}, nil
}

// Test only the operation-specific refusal when explicitly enabled.
func (self *testEnclaveBrokerAuthority) RefusedEnclaveEvidence(ctx context.Context, c *ComputeCaller, row *EnclaveRecord) bool {
	return self.refused
}

// Only the one admitted network of this in-memory lifecycle store.
func (self *testEnclaveLifecycleStore) latestEnclave(ctx context.Context, network, id sidecar.Id) (*EnclaveRecord, error) {
	if self.record == nil || self.record.Ref.NetworkId != network || self.record.Ref.EnclaveId != id {
		return nil, ErrEnclaveNotFound
	}
	return self.Read(ctx, self.record.Ref)
}

// The one subject in the fixture, absent in a different network.
func (self *testEnclaveLifecycleStore) enclaveIds(ctx context.Context, network sidecar.Id) ([]sidecar.Id, error) {
	if self.record == nil || self.record.Ref.NetworkId != network {
		return nil, nil
	}
	return []sidecar.Id{self.record.Ref.EnclaveId}, nil
}

// Capture the per-room public test boot input at the same seam the
// real provider receives. Persist nothing on the stored row.
type testEnclaveCaptureProvider struct {
	*testEnclaveLifecycleProvider
	token string
}

func (self *testEnclaveCaptureProvider) CreateVm(ctx context.Context, spec *ComputeVmSpec) (*ComputeVm, error) {
	self.token = string(spec.VmToken)
	return self.testEnclaveLifecycleProvider.CreateVm(ctx, spec)
}

// The actual compute guard with registered C3 handlers.
func testEnclaveBrokerFixture(t *testing.T, broker *EnclaveBroker) *computeFixture {
	t.Helper()
	return newComputeFixture(t, &computeFixtureOptions{
		handlers: computeRouteHandlers,
		editDeps: func(deps *ComputeEngineDeps) { deps.enclaves = broker },
	})
}

// No authorization state or service registration can be inferred from
// a syntactically well-formed path.
func TestEnclaveBrokerUnprovisioned(t *testing.T) {
	f := testEnclaveBrokerFixture(t, nil)
	path := "/v1/enclaves/" + sidecar.EvsKeyId(sidecar.NewId())
	for _, test := range []struct{ method, path string }{
		{method: http.MethodGet, path: path},
		{method: http.MethodGet, path: "/v1/enclaves"},
		{method: http.MethodPost, path: path + "/provision"},
		{method: http.MethodPost, path: path + "/evidence"},
	} {
		requireComputeRefusal(t, f.serve(test.method, test.path, f.token(), "", nil), http.StatusServiceUnavailable, ComputeRefusalUnavailable)
	}
}

// A path names one enclave in either form of its id, and the zero id and any other text name none.
func TestEnclavePathNamesAnEnclaveInEachForm(t *testing.T) {
	id := sidecar.NewEnclaveId()
	digits := sidecar.EvsKeyId(id)
	named := func(text string) (sidecar.Id, bool) {
		request := &http.Request{}
		request.SetPathValue("id", text)
		return enclavePathId(&ComputeRequest{Http: request})
	}
	for _, text := range []string{digits, strings.ToUpper(digits), id.String(), strings.ToUpper(id.String())} {
		if got, ok := named(text); !ok || got != id {
			t.Errorf("%s names %s, %t", text, got, ok)
		}
	}
	for _, text := range []string{"", digits[1:], strings.Replace(id.String(), "-", "_", 1), sidecar.Id{}.String(), strings.Repeat("0", 32)} {
		if got, ok := named(text); ok {
			t.Errorf("%q names %s", text, got)
		}
	}
}

func testEnclaveRouteBytes(t *testing.T, msg proto.Message) string {
	t.Helper()
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// End-to-end guarded start through the real orchestrator, provider seam
// and opaque VM mailbox. All identities and keys are synthetic.
func TestEnclaveBrokerPersonalStartAndRelay(t *testing.T) {
	rooms, store, base, holds, _, _ := newTestEnclaveLifecycle(t)
	provider := &testEnclaveCaptureProvider{testEnclaveLifecycleProvider: base}
	rooms.provider = provider
	authority := &testEnclaveBrokerAuthority{}
	broker, err := NewEnclaveBroker(rooms, authority)
	if err != nil {
		t.Fatal(err)
	}
	f := testEnclaveBrokerFixture(t, broker)
	bounded, cancel := context.WithTimeout(f.ctx, rooms.settings.Enclave.ReadinessPollTimeout)
	defer cancel()
	f.ctx = bounded
	authority.caller, authority.network = f.sidecarId, f.networkId
	ref := EnclaveIncarnation{NetworkId: f.networkId, EnclaveId: sidecar.NewEnclaveId(), Incarnation: 2}
	prior := ref
	prior.Incarnation = 1
	role := protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
	store.record = &EnclaveRecord{Ref: prior, SponsorSidecarId: f.sidecarId, ShapeId: "cpu-2", Role: role, Provider: ComputeProviderIdCathedral, PricePerHourNanoUsd: 24_000_000, Egress: sidecar.EnclaveEgressAuto, State: enclaveStopped, VmGone: true}
	spec := testEnclaveLaunchSpec(t, ref, f.sidecarId, role, rooms.settings.Enclave.Formats)
	key, err := sidecar.EnclaveStartEffectKey(sidecar.EnclaveStartPerson, spec.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{ComputeIdempotencyKeyHeader: enclaveKey(key)}
	path := "/v1/enclaves/" + sidecar.EvsKeyId(ref.EnclaveId)
	body := &protocol.EnclaveCreateRequest{StartAuthority: sidecar.EnclaveStartPerson, Role: role, Shape: spec.ShapeId, ProviderPreference: []string{"cathedral"}, Bootstrap: spec.Bootstrap, BootstrapSha256: spec.BootstrapSha256}
	start := func(raw string) *httptest.ResponseRecorder {
		return f.serve(http.MethodPost, path+"/start", f.token(), raw, headers)
	}
	raw := testEnclaveRouteBytes(t, body)
	if r := start(raw); r.Code == http.StatusOK {
		t.Fatal("no independently verified origin")
	}
	authority.permitted = true
	if r := start(raw); r.Code != http.StatusForbidden || computeRefusalCodeOf(r) != ComputeRefusalScope {
		t.Fatal("a missing predecessor was accepted")
	}
	// The store's latest pointer and addressable incarnation must agree.
	store.records = map[EnclaveIncarnation]*EnclaveRecord{prior: store.record}
	store.events = map[EnclaveIncarnation][]enclaveRunWindowState{}
	store.appendEvent(store.record)
	for _, change := range []func(*protocol.EnclaveCreateRequest){
		func(b *protocol.EnclaveCreateRequest) { b.StartAuthority = 0 },
		func(b *protocol.EnclaveCreateRequest) { b.StartAuthority = sidecar.EnclaveStartKeeper },
		func(b *protocol.EnclaveCreateRequest) { b.Decisions = [][]byte{[]byte("mixed approval")} },
		func(b *protocol.EnclaveCreateRequest) { b.Shape = "cpu-1" },
		func(b *protocol.EnclaveCreateRequest) { b.BootstrapSha256[0] ^= 1 },
		func(b *protocol.EnclaveCreateRequest) { b.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER },
	} {
		changed := proto.Clone(body).(*protocol.EnclaveCreateRequest)
		change(changed)
		if r := start(testEnclaveRouteBytes(t, changed)); r.Code == http.StatusOK {
			t.Fatal("changed start was accepted")
		}
	}
	if r := start(raw + raw); r.Code == http.StatusOK || provider.createCount != 0 || holds.holds != 0 {
		t.Fatal("an unverified start reached the provider")
	}
	reader := rooms.chainStop
	rooms.chainStop = nil
	requireComputeRefusal(t, start(raw), http.StatusServiceUnavailable, ComputeRefusalPaused)
	if holds.holds != 0 || provider.createCount != 0 {
		t.Fatal("paused admission reached a hold or provider")
	}
	rooms.chainStop = reader
	for i := 0; i < 2; i++ {
		if r := start(raw); r.Code != http.StatusOK {
			t.Fatalf("start %d returned %d (%s)", i, r.Code, computeRefusalCodeOf(r))
		}
	}
	if provider.createCount != 1 || provider.token == "" || holds.holds != 1 || store.record.State != enclaveCreating {
		t.Fatal("a repeated start lost or duplicated an effect")
	}
	vmPath := path + "/evidence"
	requireComputeRefusal(t, f.serve(http.MethodPost, vmPath, "other-token", "", nil), http.StatusUnauthorized, ComputeRefusalUnauthenticated)
	first := f.serve(http.MethodPost, vmPath, provider.token, "", nil)
	poll := &protocol.EnclaveVmEvidencePoll{}
	if first.Code != http.StatusOK || proto.Unmarshal(first.Body.Bytes(), poll) != nil || !bytes.Equal(poll.Bootstrap, spec.Bootstrap) || store.record.State != enclaveAttesting {
		t.Fatal("VM did not receive its own bootstrap")
	}
	nonce := bytes.Repeat([]byte{0x79}, rooms.settings.Enclave.Formats.NonceByteCount)
	nonceReply := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		nonceReply <- f.serve(http.MethodGet, vmPath+"?nonce="+hex.EncodeToString(nonce), f.token(), "", nil)
	}()
	next := f.serve(http.MethodPost, vmPath, provider.token, "", nil)
	if next.Code != http.StatusOK || proto.Unmarshal(next.Body.Bytes(), poll) != nil || !bytes.Equal(poll.Nonce, nonce) {
		t.Fatal("wrong relay challenge")
	}
	answer := []byte("synthetic opaque evidence")
	post := testEnclaveRouteBytes(t, &protocol.EnclaveVmEvidencePost{Nonce: nonce, Answer: answer})
	bundleReply := make(chan *httptest.ResponseRecorder, 1)
	go func() { bundleReply <- f.serve(http.MethodPost, vmPath, provider.token, post, nil) }()
	select {
	case r := <-nonceReply:
		if r.Code != http.StatusOK || !bytes.Equal(r.Body.Bytes(), answer) {
			t.Fatal("relay changed opaque bytes")
		}
	case <-t.Context().Done():
		t.Fatal("no nonce response")
	}
	sealed := []byte("opaque ciphertext")
	message := &protocol.EnclaveProvisionRequest{Incarnation: ref.Incarnation, BootstrapSha256: spec.BootstrapSha256, SealedBundle: sealed}
	put := func() *httptest.ResponseRecorder {
		return f.serve(http.MethodPost, path+"/provision", f.token(), testEnclaveRouteBytes(t, message), nil)
	}
	message.Incarnation--
	if r := put(); r.Code == http.StatusOK {
		t.Fatal("old incarnation received bundle")
	}
	message.Incarnation++
	message.Ready = &protocol.EnclaveReadyReport{Role: role}
	if r := put(); r.Code == http.StatusOK {
		t.Fatal("combined bundle and readiness")
	}
	message.Ready = nil
	authority.permitted = false
	if r := put(); r.Code == http.StatusOK {
		t.Fatal("revoked authority released the bundle")
	}
	authority.permitted = true
	if r := put(); r.Code != http.StatusOK {
		t.Fatalf("approved bundle refused: %d", r.Code)
	}
	select {
	case r := <-bundleReply:
		if r.Code != http.StatusOK || proto.Unmarshal(r.Body.Bytes(), poll) != nil || !bytes.Equal(poll.SealedBundle, sealed) {
			t.Fatal("bundle missing")
		}
	case <-t.Context().Done():
		t.Fatal("no bundle response")
	}
	if r := put(); r.Code == http.StatusOK || store.record.State != enclaveJoining {
		t.Fatal("a replay changed billing")
	}
	requireComputeRefusal(t, f.serve(http.MethodPost, vmPath, provider.token, post, nil), http.StatusUnauthorized, ComputeRefusalUnauthenticated)
	message.SealedBundle = nil
	message.Ready = &protocol.EnclaveReadyReport{Role: role, HarnessServing: true, CardsTakenOver: true}
	if r := put(); r.Code == http.StatusOK || store.record.State != enclaveJoining {
		t.Fatal("unverified host started billing")
	}
	message.Ready.HostKeyVerified = true
	if r := put(); r.Code != http.StatusOK || store.record.State != enclaveRunning {
		t.Fatal("verified agent did not run")
	}
	if r := put(); r.Code == http.StatusOK {
		t.Fatal("repeated readiness")
	}
}

// A start the ledger won't fund says why. The device offers a plan for the balance alone and waits for held; any other
// failed hold stays unavailable, and none reaches the provider (TIER-1).
func TestEnclaveBrokerAnswersUnfundedStart(t *testing.T) {
	for _, c := range []struct {
		holdErr error
		status  int
		code    ComputeRefusalCode
		body    string
	}{
		{
			holdErr: &enclaveHoldRefusedError{refusal: &controller.ComputeRefusal{Reason: controller.ComputeRefusalBalance}},
			status:  http.StatusPaymentRequired, code: ComputeRefusalInsufficientQuota, body: `{"code":"insufficient_quota","reason":"balance"}`,
		},
		{
			holdErr: &enclaveHoldRefusedError{refusal: &controller.ComputeRefusal{Reason: controller.ComputeRefusalHeld, RetryAfter: 4 * time.Second}},
			status:  http.StatusTooManyRequests, code: ComputeRefusalHeld, body: `{"code":"held","retry_after_ms":4000}`,
		},
		{holdErr: ErrEnclaveConflict, status: http.StatusServiceUnavailable, code: ComputeRefusalUnavailable},
	} {
		answer, provider, holds := testEnclavePersonStart(t, c.holdErr, nil)
		if body := strings.TrimSpace(answer.Body.String()); c.body != "" && body != c.body {
			t.Errorf("%v answered %s, want %s", c.holdErr, body, c.body)
		}
		requireComputeRefusal(t, answer, c.status, c.code)
		if holds.holds != 1 || provider.createCount != 0 {
			t.Errorf("%v: %d holds, %d rooms", c.holdErr, holds.holds, provider.createCount)
		}
	}
}

// A start past one of §11.13's limits says which, and when a day's one ends, before anything is held or made (IMP-5).
func TestEnclaveBrokerAnswersLimitedStart(t *testing.T) {
	for _, c := range []struct {
		acceptErr error
		body      string
	}{
		{acceptErr: &enclaveLimitReachedError{reason: sidecar.EnclaveLimitReasonEnclaves}, body: `{"code":"rate_limited","reason":"enclaves"}`},
		{
			acceptErr: &enclaveLimitReachedError{reason: sidecar.EnclaveLimitReasonStarts, retryAfter: 90 * time.Minute},
			body:      `{"code":"rate_limited","reason":"starts","retry_after_ms":5400000}`,
		},
	} {
		answer, provider, holds := testEnclavePersonStart(t, nil, c.acceptErr)
		if body := strings.TrimSpace(answer.Body.String()); body != c.body {
			t.Errorf("%v answered %s, want %s", c.acceptErr, body, c.body)
		}
		requireComputeRefusal(t, answer, http.StatusTooManyRequests, ComputeRefusalRateLimited)
		if holds.holds != 0 || provider.createCount != 0 {
			t.Errorf("%v: %d holds, %d rooms", c.acceptErr, holds.holds, provider.createCount)
		}
	}
}

// A start whose room the newest policy does not pin hears that there is no machine for it, not that the person lacks a
// right, and nothing is held or made (ATTACH-16, QD-1698).
func TestEnclaveBrokerAnswersUnpinnedStart(t *testing.T) {
	answer, provider, holds := testEnclavePersonStart(t, nil, nil, func(rooms *EnclaveOrchestrator) {
		cathedral, _ := newTestCathedral(t, nil)
		rooms.installation = &enclaveBrokerInstallation{provider: cathedral}
	})
	requireComputeRefusal(t, answer, http.StatusServiceUnavailable, ComputeRefusalCapacity)
	if holds.holds != 0 || provider.createCount != 0 {
		t.Errorf("%d holds, %d rooms", holds.holds, provider.createCount)
	}
}

// Each limit is reached at its own count, a day's before the enclaves at once, and only a day's has a time.
func TestEnclaveLimitReached(t *testing.T) {
	tier := &sidecar.EnclaveTierLimit{EnclaveMaxCount: 2, IncarnationMaxCountPerDay: 10, FailedTryMaxCountPerDay: 5}
	for _, c := range []struct {
		active, starts, failed int64
		reason                 string
		retryAfter             time.Duration
	}{
		{active: 1, starts: 9, failed: 4},
		{active: 2, starts: 9, failed: 4, reason: sidecar.EnclaveLimitReasonEnclaves},
		{active: 1, starts: 10, failed: 4, reason: sidecar.EnclaveLimitReasonStarts, retryAfter: time.Hour},
		{active: 1, starts: 9, failed: 5, reason: sidecar.EnclaveLimitReasonFailedStarts, retryAfter: time.Hour},
		{active: 2, starts: 10, failed: 5, reason: sidecar.EnclaveLimitReasonStarts, retryAfter: time.Hour},
	} {
		err := enclaveLimitReached(tier, int64(tier.EnclaveMaxCount), c.active, c.starts, c.failed, time.Hour)
		var limit *enclaveLimitReachedError
		if c.reason == "" {
			if err != nil {
				t.Errorf("%+v: %v", c, err)
			}
			continue
		}
		if !errors.As(err, &limit) || !errors.Is(err, ErrEnclaveLimit) || limit.reason != c.reason || limit.retryAfter != c.retryAfter {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// Has a person start a stopped enclave of theirs again, with a hold or an admission that refuses it, and answers what
// the route said, the provider and the holds. configure, where given, changes the rooms before anything is served.
func testEnclavePersonStart(t *testing.T, holdErr error, acceptErr error, configure ...func(rooms *EnclaveOrchestrator)) (*httptest.ResponseRecorder, *testEnclaveLifecycleProvider, *testEnclaveFirstHold) {
	t.Helper()
	rooms, store, provider, holds, _, _ := newTestEnclaveLifecycle(t)
	holds.holdErr, store.acceptErr = holdErr, acceptErr
	for _, change := range configure {
		change(rooms)
	}
	authority := &testEnclaveBrokerAuthority{permitted: true}
	broker, err := NewEnclaveBroker(rooms, authority)
	if err != nil {
		t.Fatal(err)
	}
	f := testEnclaveBrokerFixture(t, broker)
	authority.caller, authority.network = f.sidecarId, f.networkId
	ref := EnclaveIncarnation{NetworkId: f.networkId, EnclaveId: sidecar.NewEnclaveId(), Incarnation: 2}
	prior := ref
	prior.Incarnation = 1
	role := protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
	store.record = &EnclaveRecord{Ref: prior, SponsorSidecarId: f.sidecarId, ShapeId: "cpu-2", Role: role, Provider: ComputeProviderIdCathedral, PricePerHourNanoUsd: 24_000_000, Egress: sidecar.EnclaveEgressAuto, State: enclaveStopped, VmGone: true}
	store.records = map[EnclaveIncarnation]*EnclaveRecord{prior: store.record}
	store.events = map[EnclaveIncarnation][]enclaveRunWindowState{}
	store.appendEvent(store.record)
	spec := testEnclaveLaunchSpec(t, ref, f.sidecarId, role, rooms.settings.Enclave.Formats)
	key, err := sidecar.EnclaveStartEffectKey(sidecar.EnclaveStartPerson, spec.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	answer := f.serve(http.MethodPost, "/v1/enclaves/"+sidecar.EvsKeyId(ref.EnclaveId)+"/start", f.token(), testEnclaveRouteBytes(t, &protocol.EnclaveCreateRequest{
		StartAuthority: sidecar.EnclaveStartPerson, Role: role, Shape: spec.ShapeId, ProviderPreference: []string{"cathedral"},
		Bootstrap: spec.Bootstrap, BootstrapSha256: spec.BootstrapSha256,
	}), map[string]string{ComputeIdempotencyKeyHeader: enclaveKey(key)})
	return answer, provider, holds
}

// In-flight material must survive neither a stop nor the ten-minute
// retention bound, even without a waiting device or VM.
func TestEnclaveRelayExpiryClearsOpaqueMaterial(t *testing.T) {
	_, _, _, _, clock, _ := newTestEnclaveLifecycle(t)
	ref := EnclaveIncarnation{NetworkId: sidecar.NewId(), EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1}
	r := &enclaveRelay{}
	for _, expire := range []bool{true, false} {
		token := []byte("synthetic VM token")
		bootstrap := []byte("public bootstrap")
		if !r.begin(clock, ref, token, bootstrap) || r.begin(clock, ref, token, bootstrap) {
			t.Fatal("room relay or duplicate")
		}
		room := r.rooms[ref]
		room.answer = []byte("opaque reply")
		room.sealed = []byte("opaque bundle")
		room.nonce = []byte("one nonce")
		if r.poller(sidecar.NewId(), string(token)) != nil || r.poller(ref.EnclaveId, "other") != nil {
			t.Fatal("accepted wrong room or token")
		}
		if expire {
			clock.Advance(enclaveRelayLifetime)
		} else {
			r.close(ref)
		}
		select {
		case <-room.changed:
		default:
			t.Fatal("waiter still blocked after expiry")
		}
		if len(r.rooms) != 0 || len(r.tokens) != 0 || r.poller(ref.EnclaveId, string(token)) != nil {
			t.Fatal("retained VM token or relay")
		}
		for _, buf := range [][]byte{room.bootstrap, room.nonce, room.answer, room.sealed} {
			if !bytes.Equal(buf, make([]byte, len(buf))) {
				t.Fatal("retained in-flight data")
			}
		}
		if string(bootstrap) != "public bootstrap" {
			t.Fatal("relay cleared the caller's bootstrap")
		}
	}
}

// Treat an exact refusal as a failed, uncharged room only after the
// matching provider deletion. Never reinterpret a foreign incarnation.
func TestEnclaveBrokerRefusedStepSix(t *testing.T) {
	rooms, store, provider, holds, _, launch := newTestEnclaveLifecycle(t)
	authority := &testEnclaveBrokerAuthority{permitted: true, refused: true}
	broker, err := NewEnclaveBroker(rooms, authority)
	if err != nil {
		t.Fatal(err)
	}
	f := testEnclaveBrokerFixture(t, broker)
	authority.caller, authority.network = f.sidecarId, f.networkId
	ref := EnclaveIncarnation{NetworkId: f.networkId, EnclaveId: launch.Spec.EnclaveId, Incarnation: 1}
	launch.Spec = testEnclaveLaunchSpec(t, ref, f.sidecarId, launch.Role, rooms.settings.Enclave.Formats)
	launch.NetworkId, launch.SidecarId = f.networkId, f.sidecarId
	testPrepareEnclaveApproval(t, launch)
	if _, err = rooms.Create(t.Context(), launch); err != nil {
		t.Fatal(err)
	}
	if _, err = rooms.Transition(t.Context(), ref, enclaveAttesting); err != nil {
		t.Fatal(err)
	}
	path := "/v1/enclaves/" + sidecar.EvsKeyId(ref.EnclaveId) + "/stop"
	for _, query := range []string{"", "?incarnation=2", "?incarnation=01", "?incarnation=1&cause=loss"} {
		if response := f.serve(http.MethodPost, path+query, f.token(), "", nil); response.Code == http.StatusOK || provider.deleteCount != 0 || store.record.State != enclaveAttesting {
			t.Fatal("changed target or supplied cause")
		}
	}
	response := f.serve(http.MethodPost, path+"?incarnation=1", f.token(), "", nil)
	if response.Code != http.StatusOK || provider.deleteCount != 1 || !store.record.VmGone || store.record.State != enclaveFailed ||
		store.record.StateCause != EnclaveCauseProvisioningRefused || holds.releases != 1 {
		t.Fatalf("unconfirmed evidence failure: %d %v", response.Code, store.record.State)
	}
}

// A room that never boots ends as failed when its sponsor's wait runs out or
// the relay's own time does, and the sponsor's stop after that keeps it so. A
// room stopped while its sponsor waits stays stopped.
func TestEnclaveBrokerUnansweredRoomFails(t *testing.T) {
	for label, test := range map[string]struct {
		wait    time.Duration
		stopped bool
		state   protocol.EnclaveState
	}{
		"the sponsor's wait": {wait: enclaveRelayLifetime / 2, state: enclaveFailed},
		"the relay's time":   {wait: 2 * enclaveRelayLifetime, state: enclaveFailed},
		"a stop meanwhile":   {wait: enclaveRelayLifetime / 2, stopped: true, state: enclaveStopped},
	} {
		rooms, store, provider, holds, clock, launch := newTestEnclaveLifecycle(t)
		// one ask, held for all of it
		rooms.settings.Enclave.AttestingTimeout, rooms.settings.Enclave.EvidencePollTimeout = test.wait, test.wait
		authority := &testEnclaveBrokerAuthority{permitted: true}
		broker, err := NewEnclaveBroker(rooms, authority)
		if err != nil {
			t.Fatal(err)
		}
		f := testEnclaveBrokerFixture(t, broker)
		authority.caller, authority.network = f.sidecarId, f.networkId
		ref := EnclaveIncarnation{NetworkId: f.networkId, EnclaveId: launch.Spec.EnclaveId, Incarnation: 1}
		launch.Spec = testEnclaveLaunchSpec(t, ref, f.sidecarId, launch.Role, rooms.settings.Enclave.Formats)
		launch.NetworkId, launch.SidecarId = f.networkId, f.sidecarId
		testPrepareEnclaveApproval(t, launch)
		if _, err = rooms.Create(t.Context(), launch); err != nil {
			t.Fatal(err)
		}
		if !broker.relay.begin(clock, ref, []byte("synthetic VM token"), launch.Spec.Bootstrap) {
			t.Fatalf("%s: no relay for the room", label)
		}
		path := "/v1/enclaves/" + sidecar.EvsKeyId(ref.EnclaveId)
		nonce := hex.EncodeToString(bytes.Repeat([]byte{0x79}, rooms.settings.Enclave.Formats.NonceByteCount))
		waited := make(chan *httptest.ResponseRecorder, 1)
		timers := len(clock.PendingTimers())
		go func() { waited <- f.serve(http.MethodGet, path+"/evidence?nonce="+nonce, f.token(), "", nil) }()
		if err := clock.AwaitTimers(t.Context(), timers+1); err != nil {
			t.Fatal(err)
		}
		stop := func() {
			t.Helper()
			if response := f.serve(http.MethodPost, path+"/stop?incarnation=1", f.token(), "", nil); response.Code != http.StatusOK {
				t.Fatalf("%s: the sponsor's stop answered %d", label, response.Code)
			}
		}
		if test.stopped {
			stop()
		} else {
			clock.Advance(min(test.wait, enclaveRelayLifetime))
		}
		select {
		case response := <-waited:
			requireComputeRefusal(t, response, http.StatusServiceUnavailable, ComputeRefusalUnavailable)
		case <-t.Context().Done():
			t.Fatalf("%s: the sponsor still waits", label)
		}
		stop()
		if store.record.State != test.state || !store.record.VmGone || provider.deleteCount != 1 || holds.releases == 0 {
			t.Errorf("%s: the room is %v, gone %t after %d deletes, its hold released %d times", label, store.record.State, store.record.VmGone, provider.deleteCount, holds.releases)
		}
	}
}

// Kind 19's full canonical bytes and approved decision are verified again
// from the current spend facts. An old stranger's signature, alternate
// action, wrong key or changed profile must never allocate a room.
func TestEnclaveBrokerApprovalLookup(t *testing.T) {
	rooms, store, provider, holds, _, launch := newTestEnclaveLifecycle(t)
	world := newTestBudgetRaiseWorld()
	authority := &testEnclaveBrokerAuthority{permitted: true, spend: world.state}
	broker, err := NewEnclaveBroker(rooms, authority)
	if err != nil {
		t.Fatal(err)
	}
	f := testEnclaveBrokerFixture(t, broker)
	authority.caller, authority.network = f.sidecarId, f.networkId
	world.laptop.sidecarId = f.sidecarId
	world.state.devices[0] = world.laptop
	f.authState.admit(&ComputeCaller{NetworkId: f.networkId, ClientId: f.clientId, SidecarId: f.sidecarId, MemberId: world.laptop.memberId, Community: true})
	ref := EnclaveIncarnation{NetworkId: f.networkId, EnclaveId: launch.Spec.EnclaveId, Incarnation: 1}
	launch.Spec = testEnclaveLaunchSpec(t, ref, f.sidecarId, launch.Role, rooms.settings.Enclave.Formats)
	launch.NetworkId, launch.SidecarId = f.networkId, f.sidecarId
	testPrepareEnclaveApproval(t, launch)
	action, err := sidecar.ParseStoredCanonicalAction(launch.ApprovedAction)
	if err != nil {
		t.Fatal(err)
	}
	approvalId := launch.Authorization.ApprovalId
	key := enclaveKey(launch.Authorization.EffectKey)
	expiry := f.clock.Now().Add(rooms.settings.Enclave.CreatingTimeout)
	decide := func(signer testBudgetRaiseDevice) []byte {
		return world.decision(t, action, approvalId, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, expiry, signer)
	}
	body := &protocol.EnclaveCreateRequest{Shape: launch.Shape.ShapeId, Role: launch.Role, ProviderPreference: []string{sidecar.EnclaveProviderCathedral}, Bootstrap: launch.Spec.Bootstrap, BootstrapSha256: launch.Spec.BootstrapSha256, Decisions: [][]byte{decide(world.phone)}, Action: action.Bytes}
	send := func(msg *protocol.EnclaveCreateRequest, effect string) *httptest.ResponseRecorder {
		return f.serve(http.MethodPost, "/v1/enclaves", f.token(), testEnclaveRouteBytes(t, msg), map[string]string{ComputeIdempotencyKeyHeader: effect})
	}
	wrong := enclaveKey([32]byte{1})
	if r := send(body, wrong); r.Code == http.StatusOK {
		t.Fatal("wrong approval key")
	}
	for _, change := range []func(*protocol.EnclaveCreateRequest){
		func(b *protocol.EnclaveCreateRequest) { b.Decisions = nil },
		func(b *protocol.EnclaveCreateRequest) { b.Decisions[0] = decide(world.stranger) },
		func(b *protocol.EnclaveCreateRequest) { b.Action[len(b.Action)-1] ^= 1 },
		func(b *protocol.EnclaveCreateRequest) { b.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER },
		func(b *protocol.EnclaveCreateRequest) { b.StartAuthority = sidecar.EnclaveStartPerson },
	} {
		bad := proto.Clone(body).(*protocol.EnclaveCreateRequest)
		change(bad)
		if r := send(bad, key); r.Code == http.StatusOK || holds.holds != 0 || provider.createCount != 0 {
			t.Fatal("changed approval crossed the dispatch boundary")
		}
	}
	for i := 0; i < 2; i++ {
		if r := send(body, key); r.Code != http.StatusOK {
			t.Fatalf("approved create %d returned %d %s", i, r.Code, computeRefusalCodeOf(r))
		}
	}
	if provider.createCount != 1 || holds.holds != 1 || store.record.Authorization == nil || store.record.Authorization.ApprovalId != approvalId {
		t.Fatal("lost or duplicate approved create")
	}
	lookup := func(effect string) *httptest.ResponseRecorder {
		return f.serve(http.MethodGet, "/v1/enclaves/"+sidecar.EvsKeyId(ref.EnclaveId), f.token(), "", map[string]string{ComputeIdempotencyKeyHeader: effect})
	}
	if r := lookup(wrong); r.Code == http.StatusOK {
		t.Fatal("another effect found the room")
	}
	if r := lookup(key); r.Code != http.StatusOK {
		t.Fatal("approved effect lookup failed")
	}
	authority.permitted = false
	if r := lookup(key); r.Code == http.StatusOK {
		t.Fatal("revoked sponsor obtained the room")
	}
	broker.relay.close(ref)
}

// The store's word that a keeper's starts are used up, as its one transaction gives it.
type testEnclaveLimitStore struct {
	*testEnclaveLifecycleStore
	err error
	// the devices that the last start was judged by
	devices *ComputeDeviceRoom
}

func (self *testEnclaveLimitStore) accept(ctx context.Context, requested *EnclaveRecord, start bool, limits enclaveLaunchLimits) (*EnclaveRecord, error) {
	self.devices = limits.devices
	return nil, self.err
}

// A start past the keeper's limit or the network's devices answers a code of its own, so the device tells a person rather
// than trying again, and no room or hold was made for it. The device's parser takes no member beside the ones here.
func TestEnclaveBrokerStartLimits(t *testing.T) {
	rooms, store, provider, holds, _, _ := newTestEnclaveLifecycle(t)
	refusing := &testEnclaveLimitStore{testEnclaveLifecycleStore: store}
	rooms.store = refusing
	authority := &testEnclaveBrokerAuthority{permitted: true}
	broker, err := NewEnclaveBroker(rooms, authority)
	if err != nil {
		t.Fatal(err)
	}
	f := testEnclaveBrokerFixture(t, broker)
	authority.caller, authority.network = f.sidecarId, f.networkId
	ref := EnclaveIncarnation{NetworkId: f.networkId, EnclaveId: sidecar.NewEnclaveId(), Incarnation: 2}
	prior := ref
	prior.Incarnation = 1
	role := protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
	store.record = &EnclaveRecord{Ref: prior, SponsorSidecarId: f.sidecarId, ShapeId: "cpu-2", Role: role, Provider: ComputeProviderIdCathedral,
		PricePerHourNanoUsd: 24_000_000, Egress: sidecar.EnclaveEgressAuto, State: enclaveStopped, VmGone: true}
	store.records = map[EnclaveIncarnation]*EnclaveRecord{prior: store.record}
	store.events = map[EnclaveIncarnation][]enclaveRunWindowState{}
	spec := testEnclaveLaunchSpec(t, ref, f.sidecarId, role, rooms.settings.Enclave.Formats)
	key, err := sidecar.EnclaveStartEffectKey(sidecar.EnclaveStartPerson, spec.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	body := testEnclaveRouteBytes(t, &protocol.EnclaveCreateRequest{StartAuthority: sidecar.EnclaveStartPerson, Role: role, Shape: spec.ShapeId,
		ProviderPreference: []string{"cathedral"}, Bootstrap: spec.Bootstrap, BootstrapSha256: spec.BootstrapSha256})
	room := &ComputeDeviceRoom{Limit: 3, Connected: 2, Upgrade: true}
	var roomErr error
	rooms.deviceRoom = func(ctx context.Context, networkId sidecar.Id, without []sidecar.Id) (*ComputeDeviceRoom, error) {
		if networkId != f.networkId {
			t.Errorf("the devices of %s", networkId)
		}
		return room, roomErr
	}
	for _, c := range []struct {
		err    error
		status int
		body   string
	}{
		{err: ErrEnclaveKeeperLimit, status: http.StatusTooManyRequests, body: `{"code":"rate_limited"}`},
		{err: &EnclaveDeviceLimitError{Limit: 3, Used: 3, Upgrade: true}, status: http.StatusPaymentRequired, body: `{"code":"device_limit","limit":3,"used":3}`},
		{err: &EnclaveDeviceLimitError{Limit: 0, Used: 0}, status: http.StatusConflict, body: `{"code":"device_limit","limit":0,"used":0}`},
	} {
		refusing.err, refusing.devices = c.err, nil
		answer := f.serve(http.MethodPost, "/v1/enclaves/"+sidecar.EvsKeyId(ref.EnclaveId)+"/start", f.token(), body,
			map[string]string{ComputeIdempotencyKeyHeader: enclaveKey(key)})
		if answer.Code != c.status || strings.TrimSpace(answer.Body.String()) != c.body || answer.Header().Get("Retry-After") != "" {
			t.Fatalf("%v: %d %s", c.err, answer.Code, answer.Body.String())
		}
		if provider.createCount != 0 || holds.holds != 0 {
			t.Fatalf("%d rooms and %d holds for a refused start", provider.createCount, holds.holds)
		}
		if refusing.devices != room {
			t.Fatalf("judged by %+v", refusing.devices)
		}
	}
	// a count that can't be read refuses nobody
	roomErr = errors.New("no answer")
	if devices, _ := rooms.devices(t.Context(), f.networkId); devices != nil {
		t.Fatalf("judged by an unread count: %+v", devices)
	}
	rooms.deviceRoom = nil
	if devices, _ := rooms.devices(t.Context(), f.networkId); devices != nil {
		t.Fatalf("judged by no count: %+v", devices)
	}
}

// Any member's own device reads that the network's indexer is one and who runs it, which it must know to check it and to
// tell its person (DESIGN-COMPUTE 11.10), and not what it costs. It ends none.
func TestEnclaveBrokerTellsMembersOfTheIndexer(t *testing.T) {
	rooms, store, _, _, _, _ := newTestEnclaveLifecycle(t)
	authority := &testEnclaveBrokerAuthority{permitted: true}
	broker, err := NewEnclaveBroker(rooms, authority)
	if err != nil {
		t.Fatal(err)
	}
	f := testEnclaveBrokerFixture(t, broker)
	authority.caller, authority.network = f.sidecarId, f.networkId
	ref := EnclaveIncarnation{NetworkId: f.networkId, EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1}
	hash := [32]byte{7}
	path := "/v1/enclaves/" + sidecar.EvsKeyId(ref.EnclaveId)
	for _, step := range []struct {
		name string
		// what of the caller and the room differs from a member's own device reading the indexer
		caller func(caller *ComputeCaller)
		role   protocol.EnclaveRole
		header map[string]string
		// whether the caller reads it, and its price too
		told    bool
		managed bool
	}{
		{name: "a member", told: true},
		{name: "an Owner", caller: func(caller *ComputeCaller) { caller.Role = bridge.MemberRole_MEMBER_ROLE_OWNER }, told: true, managed: true},
		{name: "a member, of an agents' enclave", role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, told: true, managed: true},
		{name: "a member who asks for an effect", header: map[string]string{ComputeIdempotencyKeyHeader: enclaveKey([32]byte{1})}},
		{name: "a tagged device", caller: func(caller *ComputeCaller) { caller.MemberId = sidecar.Id{} }},
		{name: "a device its member did not consent to", caller: func(caller *ComputeCaller) { caller.Consented = false }},
		{name: "a device that only reads", caller: func(caller *ComputeCaller) { caller.ReadOnly = true }},
	} {
		role := step.role
		if role == 0 {
			role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
		}
		store.record = &EnclaveRecord{Ref: ref, SponsorSidecarId: sidecar.NewId(), ShapeId: "cpu-2", Role: role, Provider: ComputeProviderIdCathedral,
			PricePerHourNanoUsd: 24_000_000, State: protocol.EnclaveState_ENCLAVE_STATE_RUNNING, BootstrapSha256: hash}
		store.records = map[EnclaveIncarnation]*EnclaveRecord{ref: store.record}
		caller := &ComputeCaller{NetworkId: f.networkId, ClientId: f.clientId, SidecarId: f.sidecarId, MemberId: sidecar.NewId(),
			Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, Consented: true}
		if step.caller != nil {
			step.caller(caller)
		}
		f.authState.admit(caller)
		// a hosted installation lets nobody manage the room whom the network's policy does not
		rooms.installation = nil
		if !step.managed {
			rooms.installation = &enclaveBrokerInstallation{}
		}
		answered := f.serve(http.MethodGet, path, f.token(), "", step.header)
		if (answered.Code == http.StatusOK) != step.told {
			t.Errorf("%s: %d %s", step.name, answered.Code, computeRefusalCodeOf(answered))
			continue
		}
		if step.told {
			view := &protocol.EnclaveView{}
			if err := proto.Unmarshal(answered.Body.Bytes(), view); err != nil || view.GetRole() != role || view.GetProvider() != string(ComputeProviderIdCathedral) ||
				view.GetIncarnation() != 1 || !bytes.Equal(view.GetBootstrapSha256(), hash[:]) || (view.GetPricePerHour() != 0) != step.managed || (view.GetShape() != "") != step.managed {
				t.Errorf("%s reads %+v, %v", step.name, view, err)
			}
		}
		if step.managed {
			continue
		}
		for _, method := range []string{http.MethodDelete, http.MethodPost} {
			target := path
			if method == http.MethodPost {
				target += "/stop"
			}
			if ended := f.serve(method, target+"?incarnation=1", f.token(), "", nil); ended.Code == http.StatusOK {
				t.Errorf("%s ended the indexer by %s", step.name, method)
			}
		}
	}
}

// A keeper's start that its own device gives up while the room joins ends as failed, which its next start is judged by.
// A person's start ended there is stopped, as before.
func TestEnclaveBrokerKeeperStartGivenUpFails(t *testing.T) {
	for _, test := range []struct {
		keeper bool
		state  protocol.EnclaveState
	}{{keeper: true, state: enclaveFailed}, {state: enclaveStopped}} {
		rooms, store, provider, _, _, launch := newTestEnclaveLifecycle(t)
		authority := &testEnclaveBrokerAuthority{permitted: true, refused: true}
		broker, err := NewEnclaveBroker(rooms, authority)
		if err != nil {
			t.Fatal(err)
		}
		f := testEnclaveBrokerFixture(t, broker)
		authority.caller, authority.network = f.sidecarId, f.networkId
		ref := EnclaveIncarnation{NetworkId: f.networkId, EnclaveId: launch.Spec.EnclaveId, Incarnation: 1}
		launch.Spec = testEnclaveLaunchSpec(t, ref, f.sidecarId, launch.Role, rooms.settings.Enclave.Formats)
		launch.NetworkId, launch.SidecarId = f.networkId, f.sidecarId
		testPrepareEnclaveApproval(t, launch)
		if _, err := rooms.Create(t.Context(), launch); err != nil {
			t.Fatal(err)
		}
		store.record.KeeperStart = test.keeper
		for _, state := range []protocol.EnclaveState{enclaveAttesting, enclaveProvisioned, enclaveJoining} {
			if _, err := rooms.Transition(t.Context(), ref, state); err != nil {
				t.Fatal(err)
			}
		}
		// asked twice, as by a device whose first answer was lost
		for range 2 {
			response := f.serve(http.MethodPost, "/v1/enclaves/"+sidecar.EvsKeyId(ref.EnclaveId)+"/stop?incarnation=1", f.token(), "", nil)
			if response.Code != http.StatusOK || provider.deleteCount != 1 || !store.record.VmGone || store.record.State != test.state {
				t.Fatalf("a keeper's start %t: %d, %+v", test.keeper, response.Code, store.record)
			}
		}
	}
}
