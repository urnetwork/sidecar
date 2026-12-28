package computeservice

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A synthetic account key and room image digest; nothing here is any real account's or image's.
const (
	testCathedralApiKey       = "synthetic-cathedral-account-key"
	testCathedralImage        = "registry.example/ur-enclave-room@sha256:0000000000000000000000000000000000000000000000000000000000000001"
	testCathedralImageVersion = "2026.12.2-test"
	testCathedralHost         = "hotel-synthetic-1"
	testCathedralChipId       = "00c41b0000000001"
)

// A policy in force whose enclaves line pins the synthetic host, chip and image, as line changes it. A nil one from
// line leaves the policy with no enclaves line.
func testCathedralPolicy(t testing.TB, change func(line *sidecar.EnclavePolicyLine) *sidecar.EnclavePolicyLine) *sidecar.ComputePolicy {
	t.Helper()
	_, digest, _ := strings.Cut(testCathedralImage, "@sha256:")
	line := &sidecar.EnclavePolicyLine{Cathedral: &sidecar.EnclaveCathedralPins{
		DedicatedHost: testCathedralHost, AmdChipId: testCathedralChipId,
		RoomImages: []*sidecar.EnclaveRoomImagePin{{Version: testCathedralImageVersion, Sha256: digest}},
	}}
	if change != nil {
		line = change(line)
	}
	policy := &sidecar.ComputePolicy{Version: 1, NotAfterMs: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli()}
	if line != nil {
		raw, err := json.Marshal(line)
		if err != nil {
			t.Fatal(err)
		}
		policy.Enclaves = raw
	}
	return policy
}

// Cathedral's documented API as the guide gives it, in memory: the rooms, each request seen, and the answers a test
// sets.
type testCathedralApi struct {
	stateLock sync.Mutex
	requests  []*testCathedralRequest
	rooms     map[string]string
	// a status the next create answers with, and its code; 0 for a create that takes
	createStatus int
	createCode   string
	newRoomState string
	// the room ids by idempotency key, so a create retried under one key makes one room
	createdBy    map[string]string
	deleteStatus int
	// answered in place of the account's rooms, where set
	listAnswer map[string]any
}

// One request as the API saw it.
type testCathedralRequest struct {
	method         string
	path           string
	authorization  string
	idempotencyKey string
	body           map[string]any
	// the body's bytes as sent
	raw []byte
}

func newTestCathedralApi() *testCathedralApi {
	return &testCathedralApi{rooms: map[string]string{}, createdBy: map[string]string{}, newRoomState: "pending"}
}

func (self *testCathedralApi) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	data, _ := io.ReadAll(request.Body)
	seen := &testCathedralRequest{method: request.Method, path: request.URL.Path, authorization: request.Header.Get("Authorization"),
		idempotencyKey: request.Header.Get("Idempotency-Key"), raw: data}
	if 0 < len(data) {
		json.Unmarshal(data, &seen.body)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.requests = append(self.requests, seen)
	answer := func(status int, value any) {
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(status)
		json.NewEncoder(writer).Encode(value)
	}
	switch {
	case request.Method == http.MethodPost && request.URL.Path == "/v1/sandboxes":
		if self.createStatus != 0 {
			answer(self.createStatus, map[string]string{"error": "synthetic", "code": self.createCode})
			return
		}
		id, again := self.createdBy[seen.idempotencyKey]
		if !again {
			id = "room-" + string(rune('a'+len(self.createdBy)))
			self.createdBy[seen.idempotencyKey] = id
			self.rooms[id] = self.newRoomState
		}
		answer(http.StatusCreated, map[string]string{"id": id, "status": self.rooms[id]})
	case request.Method == http.MethodGet && request.URL.Path == "/v1/sandboxes":
		data := []map[string]string{}
		for id, status := range self.rooms {
			data = append(data, map[string]string{"id": id, "status": status})
		}
		if self.listAnswer != nil {
			answer(http.StatusOK, self.listAnswer)
			return
		}
		answer(http.StatusOK, map[string]any{"data": data})
	case strings.HasPrefix(request.URL.Path, "/v1/sandboxes/"):
		id := strings.TrimPrefix(request.URL.Path, "/v1/sandboxes/")
		status, ok := self.rooms[id]
		switch {
		case request.Method == http.MethodDelete && self.deleteStatus != 0:
			answer(self.deleteStatus, map[string]string{"error": "synthetic"})
		case !ok:
			answer(http.StatusNotFound, map[string]string{"error": "not found"})
		case request.Method == http.MethodGet:
			answer(http.StatusOK, map[string]string{"id": id, "status": status})
		case request.Method == http.MethodDelete:
			delete(self.rooms, id)
			writer.WriteHeader(http.StatusNoContent)
		}
	default:
		answer(http.StatusNotFound, map[string]string{"error": "no such route"})
	}
}

func (self *testCathedralApi) seen() []*testCathedralRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*testCathedralRequest{}, self.requests...)
}

// Cathedral's adapter over a fake API, configured for a synthetic dedicated host and chip and one room image.
func newTestCathedral(t *testing.T, change func(settings *CathedralEnclaveProviderSettings)) (*CathedralEnclaveProvider, *testCathedralApi) {
	t.Helper()
	api := newTestCathedralApi()
	server := httptest.NewTLSServer(api)
	t.Cleanup(server.Close)
	settings := DefaultCathedralEnclaveProviderSettings()
	settings.ApiBaseUrl = server.URL
	settings.DedicatedHotel = testCathedralHost
	settings.ChipId = testCathedralChipId
	settings.RoomImages = map[string]string{testCathedralImageVersion: testCathedralImage}
	if change != nil {
		change(settings)
	}
	policy := testCathedralPolicy(t, nil)
	provider, err := newCathedralEnclaveProvider(&ComputeProviderArgs{
		Id:          ComputeProviderIdCathedral,
		Settings:    DefaultComputeProviderSettings(),
		Policy:      func() *sidecar.ComputePolicy { return policy },
		Credentials: func() ([]byte, error) { return []byte("api_key: " + testCathedralApiKey + "\n"), nil },
		HttpClient:  server.Client(),
	}, settings)
	if err != nil {
		t.Fatal(err)
	}
	return provider, api
}

// A VM spec for incarnation of an enclave, its B a synthetic one.
func testCathedralSpec(t *testing.T, enclaveId sidecar.Id, incarnation uint64, shape string) *ComputeVmSpec {
	t.Helper()
	bootstrap, err := sidecar.NewEnclaveBootstrap(&sidecar.EnclaveBootstrapArgs{
		EnclaveId: enclaveId, Incarnation: incarnation, NetworkId: sidecar.NewId(), Role: 1,
		ImageVersion: testCathedralImageVersion, PayloadRootSha256: make([]byte, 32), BrokerUrl: "https://compute.example",
		SidecarId: sidecar.NewId(),
	}, sidecar.DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	bootstrapSha256 := sidecar.EnclaveBootstrapSha256(bootstrap)
	return &ComputeVmSpec{
		EnclaveId: enclaveId, Incarnation: incarnation, ShapeId: shape, ImageVersion: testCathedralImageVersion,
		Bootstrap: bootstrap, BootstrapSha256: bootstrapSha256[:], VmToken: []byte("vm-token-synthetic"),
	}
}

// A room is made on the dedicated host and its chip with internet egress and tun, until deleted, from the room image by
// its digest, its template and disk the shape's, its spend capped at 30 days of its price, B and the token its launch
// input, under an idempotency key of the enclave and incarnation, so a retried create makes no second room (QD-1632,
// Q-CATH-7, EPC-4).
func TestCathedralCreateInternetEgress(t *testing.T) {
	provider, api := newTestCathedral(t, nil)
	enclaveId := sidecar.NewEnclaveId()
	spec := testCathedralSpec(t, enclaveId, 2, "cpu-4")
	vm, err := provider.CreateVm(context.Background(), spec)
	if err != nil || vm.VmId != "room-a" || vm.State != ComputeVmCreating {
		t.Fatalf("the create: %+v, %v", vm, err)
	}
	request := api.seen()[0]
	if request.method != http.MethodPost || request.path != "/v1/sandboxes" || request.authorization != "Bearer "+testCathedralApiKey {
		t.Errorf("the request: %s %s %q", request.method, request.path, request.authorization)
	}
	body := request.body
	for field, want := range map[string]any{
		"required_hardware": "amd_sev_snp", "template": "sealed-8x16", "image": testCathedralImage, "tenancy": "dedicated",
		"dedicated_hotel": testCathedralHost, "require_chip_id": testCathedralChipId, "network": "internet",
		"network_capability": "tun", "lifetime_policy": "until_delete",
	} {
		if body[field] != want {
			t.Errorf("%s: %v, want %v", field, body[field], want)
		}
	}
	if resources, _ := body["resources"].(map[string]any); resources["disk_gib"] != float64(10) {
		t.Errorf("the disk: %v", body["resources"])
	}
	// $0.04 an hour over 30 days
	if body["max_spend_usd"] != 28.8 {
		t.Errorf("the spend cap: %v", body["max_spend_usd"])
	}
	// the room's launch input is the token, the enclave's id and B's broker alone; B, and its network and device ids,
	// never cross Cathedral's API (QD-1703)
	envVars, _ := body["env_vars"].(map[string]any)
	if len(envVars) != 3 || envVars[sidecar.EnclaveLaunchVmTokenVariable] != "vm-token-synthetic" ||
		envVars[sidecar.EnclaveLaunchEnclaveIdVariable] != hex.EncodeToString(enclaveId.Bytes()) ||
		envVars[sidecar.EnclaveLaunchBrokerUrlVariable] != "https://compute.example" {
		t.Errorf("the launch input: %v", envVars)
	}
	bootstrap, err := sidecar.ParseEnclaveBootstrap(spec.Bootstrap, sidecar.DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range [][]byte{bootstrap.GetNetworkId(), bootstrap.GetSidecarId()} {
		for _, form := range []string{hex.EncodeToString(id), base64.StdEncoding.EncodeToString(id), base64.RawURLEncoding.EncodeToString(id)} {
			if bytes.Contains(request.raw, []byte(form)) {
				t.Errorf("the create carries B's id %s", form)
			}
		}
	}
	if bytes.Contains(request.raw, []byte(base64.StdEncoding.EncodeToString(spec.Bootstrap))) {
		t.Error("the create carries B")
	}
	if len(body) != 12 {
		t.Errorf("the create carries %d fields, the documented 12 alone: %v", len(body), body)
	}
	want := computeCathedralIdempotencyKey(computeCathedralCreateKeyDomain, enclaveId, 2)
	if request.idempotencyKey != want {
		t.Errorf("the idempotency key: %q", request.idempotencyKey)
	}
	again, err := provider.CreateVm(context.Background(), spec)
	if err != nil || again.VmId != vm.VmId {
		t.Errorf("a retried create made another room: %+v, %v", again, err)
	}
	next, err := provider.CreateVm(context.Background(), testCathedralSpec(t, enclaveId, 3, "cpu-2"))
	if err != nil || next.VmId == vm.VmId {
		t.Errorf("the next incarnation's room: %+v, %v", next, err)
	}
}

// QD-1698: a room is made only on the host, chip and image digest the newest verified policy pins, read at each create.
// With settings that name a whole deployment, a policy that is missing or past its not_after, one with no readable
// enclaves line, one that revokes the chip it pins, and one that pins another host, chip, version or digest each refuse
// before any request; the pins the settings do match make the room again.
func TestCathedralTakesItsRoomPinsFromTheNewestPolicy(t *testing.T) {
	provider, api := newTestCathedral(t, nil)
	pinned := testCathedralPolicy(t, nil)
	expired := testCathedralPolicy(t, nil)
	expired.NotAfterMs = time.Now().Add(-time.Minute).UnixMilli()
	unknown := testCathedralPolicy(t, nil)
	unknown.Enclaves = json.RawMessage(strings.Replace(string(pinned.Enclaves), `"dedicated_host"`, `"hotel"`, 1))
	twice := testCathedralPolicy(t, func(line *sidecar.EnclavePolicyLine) *sidecar.EnclavePolicyLine {
		line.Cathedral.RoomImages = append(line.Cathedral.RoomImages, line.Cathedral.RoomImages[0])
		return line
	})
	revoked := testCathedralPolicy(t, nil)
	revoked.Revoked.Chips = []*sidecar.ComputePolicyChip{{Kind: sidecar.ComputePolicyChipAmdChipId, Id: testCathedralChipId}}
	policies := map[string]*sidecar.ComputePolicy{
		"no policy": nil, "a policy past its not_after": expired, "a policy that revokes its chip": revoked, "a line with a member this build does not know": unknown, "a version pinned twice": twice,
		"no line": testCathedralPolicy(t, func(*sidecar.EnclavePolicyLine) *sidecar.EnclavePolicyLine { return nil }),
		"no provider": testCathedralPolicy(t, func(line *sidecar.EnclavePolicyLine) *sidecar.EnclavePolicyLine {
			line.Cathedral = nil
			return line
		}),
	}
	for name, change := range map[string]func(pins *sidecar.EnclaveCathedralPins){
		"no host":         func(pins *sidecar.EnclaveCathedralPins) { pins.DedicatedHost = "" },
		"another host":    func(pins *sidecar.EnclaveCathedralPins) { pins.DedicatedHost = "hotel-synthetic-2" },
		"no chip":         func(pins *sidecar.EnclaveCathedralPins) { pins.AmdChipId = "" },
		"another chip":    func(pins *sidecar.EnclaveCathedralPins) { pins.AmdChipId = "00c41b0000000002" },
		"no image":        func(pins *sidecar.EnclaveCathedralPins) { pins.RoomImages = nil },
		"another version": func(pins *sidecar.EnclaveCathedralPins) { pins.RoomImages[0].Version = "2026.12.3-test" },
		"another digest":  func(pins *sidecar.EnclaveCathedralPins) { pins.RoomImages[0].Sha256 = strings.Repeat("0", 63) + "2" },
	} {
		policies[name] = testCathedralPolicy(t, func(line *sidecar.EnclavePolicyLine) *sidecar.EnclavePolicyLine {
			change(line.Cathedral)
			return line
		})
	}
	var newest *sidecar.ComputePolicy
	provider.args.Policy = func() *sidecar.ComputePolicy { return newest }
	for name, policy := range policies {
		newest = policy
		if _, err := provider.CreateVm(t.Context(), testCathedralSpec(t, sidecar.NewEnclaveId(), 1, "cpu-2")); !errors.Is(err, ErrCathedralRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(api.seen()) != 0 {
		t.Errorf("a create the policy does not pin reached Cathedral")
	}
	newest = pinned
	if _, err := provider.CreateVm(t.Context(), testCathedralSpec(t, sidecar.NewEnclaveId(), 1, "cpu-2")); err != nil {
		t.Errorf("the pinned room: %v", err)
	}
}

// A room's egress is internet with tun or nothing: a deployment that sets another refuses every create before any
// request, and setup over SSH, held and never Cathedral's, refuses too.
func TestCathedralRefusesOtherEgressModes(t *testing.T) {
	for _, network := range []string{"allowlist", "deny_all", ""} {
		provider, api := newTestCathedral(t, func(settings *CathedralEnclaveProviderSettings) { settings.Network = network })
		if _, err := provider.CreateVm(context.Background(), testCathedralSpec(t, sidecar.NewEnclaveId(), 1, "cpu-2")); !errors.Is(err, ErrCathedralRefused) {
			t.Errorf("%q: %v", network, err)
		}
		if len(api.seen()) != 0 {
			t.Errorf("%q: a request reached Cathedral", network)
		}
	}
	provider, api := newTestCathedral(t, nil)
	spec := testCathedralSpec(t, sidecar.NewEnclaveId(), 1, "cpu-2")
	spec.SetupSshPublicKey = []byte("ssh-ed25519 AAAAsynthetic")
	if _, err := provider.CreateVm(context.Background(), spec); !errors.Is(err, ErrCathedralRefused) || len(api.seen()) != 0 {
		t.Errorf("setup over SSH: %v", err)
	}
	// the room's environment names B's own enclave, which its init holds the B it fetches to (QD-1703)
	spec = testCathedralSpec(t, sidecar.NewEnclaveId(), 1, "cpu-2")
	spec.EnclaveId = sidecar.NewEnclaveId()
	if _, err := provider.CreateVm(context.Background(), spec); !errors.Is(err, ErrCathedralRefused) || len(api.seen()) != 0 {
		t.Errorf("a B of another enclave: %v", err)
	}
}

// What Cathedral leaves undocumented is refused, named, never guessed: a state word outside the table, the balance, a
// room's own evidence; and what the adapter cannot make as offered refuses before any request: a shape with no
// template (cpu-8), an image version with no pinned digest, no dedicated host or chip, a B whose hash is not the
// spec's. A refusal of the account's credit is capacity, and no error carries the key.
func TestCathedralUndocumentedFailsClosed(t *testing.T) {
	provider, api := newTestCathedral(t, nil)
	vm, err := provider.CreateVm(context.Background(), testCathedralSpec(t, sidecar.NewEnclaveId(), 1, "cpu-2"))
	if err != nil {
		t.Fatal(err)
	}
	api.stateLock.Lock()
	api.rooms[vm.VmId] = "hibernating"
	api.stateLock.Unlock()
	if _, err := provider.VmStatus(context.Background(), vm.VmId); !errors.Is(err, ErrCathedralUndocumented) {
		t.Errorf("an unknown state word: %v", err)
	}
	if _, err := provider.ListVms(context.Background()); !errors.Is(err, ErrCathedralUndocumented) {
		t.Errorf("a listed unknown state word: %v", err)
	}
	if _, err := provider.Balance(context.Background()); !errors.Is(err, ErrCathedralUndocumented) {
		t.Errorf("the balance: %v", err)
	}
	if _, err := provider.VmEvidence(context.Background(), vm.VmId, make([]byte, 32)); !errors.Is(err, ErrComputeNotOffered) {
		t.Errorf("a room's evidence: %v", err)
	}
	before := len(api.seen())
	mismatched := testCathedralSpec(t, sidecar.NewEnclaveId(), 1, "cpu-2")
	mismatched.BootstrapSha256 = make([]byte, 32)
	unpinned := testCathedralSpec(t, sidecar.NewEnclaveId(), 1, "cpu-2")
	unpinned.ImageVersion = "2026.11.30-test"
	binary := testCathedralSpec(t, sidecar.NewEnclaveId(), 1, "cpu-2")
	binary.VmToken = []byte{'t', 0xff, 0x00}
	for name, spec := range map[string]*ComputeVmSpec{
		"cpu-8":       testCathedralSpec(t, sidecar.NewEnclaveId(), 1, "cpu-8"),
		"unpinned":    unpinned,
		"binary":      binary,
		"B's hash":    mismatched,
		"no token":    {EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1, ShapeId: "cpu-2", Bootstrap: []byte("b")},
		"no spec":     nil,
		"incarnation": {EnclaveId: sidecar.NewEnclaveId(), ShapeId: "cpu-2", Bootstrap: []byte("b"), VmToken: []byte("t")},
	} {
		if _, err := provider.CreateVm(context.Background(), spec); !errors.Is(err, ErrCathedralRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, change := range []func(settings *CathedralEnclaveProviderSettings){
		func(settings *CathedralEnclaveProviderSettings) { settings.DedicatedHotel = "" },
		func(settings *CathedralEnclaveProviderSettings) { settings.ChipId = "" },
	} {
		unset, unsetApi := newTestCathedral(t, change)
		if _, err := unset.CreateVm(context.Background(), testCathedralSpec(t, sidecar.NewEnclaveId(), 1, "cpu-2")); !errors.Is(err, ErrCathedralRefused) || len(unsetApi.seen()) != 0 {
			t.Errorf("no host or chip: %v", err)
		}
	}
	if len(api.seen()) != before {
		t.Errorf("a refused create reached Cathedral")
	}
	api.stateLock.Lock()
	api.createStatus, api.createCode = http.StatusPaymentRequired, "insufficient_credits"
	api.stateLock.Unlock()
	_, err = provider.CreateVm(context.Background(), testCathedralSpec(t, sidecar.NewEnclaveId(), 1, "cpu-2"))
	if !errors.Is(err, ErrComputeEnclaveCapacity) || strings.Contains(err.Error(), testCathedralApiKey) {
		t.Errorf("no credit: %v", err)
	}
	if _, err := provider.VmStatus(context.Background(), "../account"); !errors.Is(err, ErrCathedralRefused) {
		t.Errorf("a room id that leaves the route: %v", err)
	}
	if _, err := newCathedralEnclaveProvider(&ComputeProviderArgs{Settings: DefaultComputeProviderSettings()}, func() *CathedralEnclaveProviderSettings {
		settings := DefaultCathedralEnclaveProviderSettings()
		settings.ApiBaseUrl = "http://cathedral.example"
		return settings
	}()); !errors.Is(err, ErrCathedralRefused) {
		t.Errorf("an API that is no https: %v", err)
	}
	// the defaults name no API, host or chip: every call refuses before any request
	unnamed, unnamedApi := newTestCathedral(t, func(settings *CathedralEnclaveProviderSettings) {
		settings.ApiBaseUrl = DefaultCathedralEnclaveProviderSettings().ApiBaseUrl
	})
	if _, err := unnamed.VmStatus(context.Background(), vm.VmId); !errors.Is(err, ErrCathedralRefused) || len(unnamedApi.seen()) != 0 {
		t.Errorf("no API: %v", err)
	}
}

// A documented room id is still available to remove after a successful create returns an unknown
// state. Invalid path components never become room ids for a provider operation.
func TestCathedralKeepsRoomIdWhenCreateStateIsUnknown(t *testing.T) {
	provider, api := newTestCathedral(t, nil)
	api.stateLock.Lock()
	api.newRoomState = "synthetic-unknown"
	api.stateLock.Unlock()
	vm, err := provider.CreateVm(t.Context(), testCathedralSpec(t, sidecar.NewEnclaveId(), 1, "cpu-2"))
	if !errors.Is(err, ErrCathedralUndocumented) || vm == nil || vm.VmId != "room-a" || vm.State != 0 {
		t.Fatalf("unrecognized state lost or vouched for the room: %+v, %v", vm, err)
	}
	for _, roomId := range []string{".", ".."} {
		if _, err := computeCathedralRoomPath(roomId); !errors.Is(err, ErrCathedralRefused) {
			t.Errorf("an invalid room id was accepted: %v", err)
		}
	}
}

// A list that goes on past its answer, or that holds no rooms' field, is none: a room missing from it proves nothing.
func TestCathedralListIsWholeOrRefused(t *testing.T) {
	provider, api := newTestCathedral(t, nil)
	for label, listAnswer := range map[string]map[string]any{
		"no rooms' field":  {"rooms": []any{}},
		"one page of more": {"data": []any{}, "has_more": true},
	} {
		api.stateLock.Lock()
		api.listAnswer = listAnswer
		api.stateLock.Unlock()
		if listed, err := provider.ListVms(context.Background()); !errors.Is(err, ErrCathedralAnswer) {
			t.Errorf("%s: %+v, %v", label, listed, err)
		}
	}
	api.stateLock.Lock()
	api.listAnswer = map[string]any{"data": []any{}, "has_more": false}
	api.stateLock.Unlock()
	if listed, err := provider.ListVms(context.Background()); err != nil || len(listed) != 0 {
		t.Errorf("an account with no rooms: %+v, %v", listed, err)
	}
}

// A room's status maps its state word; a room Cathedral no longer has is deleted; a delete under its own key is done
// even where the room is gone already, and a failed one is an error; the account's rooms list for reconciliation.
func TestCathedralStatusAndDelete(t *testing.T) {
	provider, api := newTestCathedral(t, nil)
	vm, err := provider.CreateVm(context.Background(), testCathedralSpec(t, sidecar.NewEnclaveId(), 1, "cpu-2"))
	if err != nil {
		t.Fatal(err)
	}
	for word, want := range map[string]ComputeVmState{"running": ComputeVmRunning, "stopped": ComputeVmStopped, "lost": ComputeVmLost} {
		api.stateLock.Lock()
		api.rooms[vm.VmId] = word
		api.stateLock.Unlock()
		status, err := provider.VmStatus(context.Background(), vm.VmId)
		if err != nil || status.State != want || status.VmId != vm.VmId {
			t.Errorf("%s: %+v, %v", word, status, err)
		}
	}
	listed, err := provider.ListVms(context.Background())
	if err != nil || len(listed) != 1 || listed[0].VmId != vm.VmId {
		t.Errorf("the list: %+v, %v", listed, err)
	}
	if err := provider.DeleteVm(context.Background(), vm.VmId); err != nil {
		t.Fatal(err)
	}
	deleteRequest := api.seen()[len(api.seen())-1]
	if deleteRequest.method != http.MethodDelete || deleteRequest.idempotencyKey == "" {
		t.Errorf("the delete: %+v", deleteRequest)
	}
	if status, err := provider.VmStatus(context.Background(), vm.VmId); err != nil || status.State != ComputeVmDeleted {
		t.Errorf("a gone room: %+v, %v", status, err)
	}
	if err := provider.DeleteVm(context.Background(), vm.VmId); err != nil {
		t.Errorf("a second delete: %v", err)
	}
	api.stateLock.Lock()
	api.deleteStatus = http.StatusInternalServerError
	api.stateLock.Unlock()
	if err := provider.DeleteVm(context.Background(), vm.VmId); !errors.Is(err, ErrCathedralAnswer) {
		t.Errorf("a failed delete: %v", err)
	}
}

// As offered, Cathedral serves wherever a deployment enables it and its row reads gated, production included, unlike
// the reference provider. By default that is main alone, and only once its gate is recorded; its shapes are cpu-2 and cpu-4 with no cpu-8, labeled none, since a
// room has no attestation of its own (QD-1632, Q-CATH-7, Q-CATH-8).
func TestCathedralServesAsOffered(t *testing.T) {
	statuses := &fakeComputeProviderStatuses{}
	statuses.set(map[ComputeProviderId]ComputeProviderStatus{ComputeProviderIdCathedral: ComputeProviderStatusGated}, nil)
	registration := &computeProviderRegistration{id: ComputeProviderIdCathedral, construct: func(args *ComputeProviderArgs) (ComputeProvider, error) {
		return newCathedralEnclaveProvider(args, DefaultCathedralEnclaveProviderSettings())
	}}
	byDefault := func(env string) *ComputeProviderSettings {
		settings := DefaultComputeProviderSettings()
		settings.Environment = env
		return settings
	}
	for name, c := range map[string]struct {
		settings *ComputeProviderSettings
		serves   bool
	}{
		"main, default":       {settings: byDefault("main"), serves: true},
		"staging, default":    {settings: byDefault("canary"), serves: false},
		"local, default":      {settings: byDefault("local"), serves: false},
		"production, enabled": {settings: testComputeProviderSettings("prod", ComputeDeploymentProduction, ComputeProviderIdCathedral), serves: true},
		"staging, enabled":    {settings: testComputeProviderSettings("canary", ComputeDeploymentStaging, ComputeProviderIdCathedral), serves: true},
		"production, default": {settings: testComputeProviderSettings("prod", ComputeDeploymentProduction), serves: false},
	} {
		registry, err := NewComputeProviderRegistry(&ComputeProviderRegistryArgs{
			Settings: c.settings, testRegistrations: []*computeProviderRegistration{registration}, testStatuses: statuses,
		})
		if err != nil {
			t.Fatal(err)
		}
		provider, err := registry.Enabled(context.Background(), ComputeProviderIdCathedral)
		if (err == nil) != c.serves {
			t.Errorf("%s: serves %t: %v", name, err == nil, err)
		}
		if provider == nil {
			continue
		}
		catalog, err := provider.Catalog(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		shapes := []string{}
		for _, shape := range catalog.Shapes {
			shapes = append(shapes, shape.ShapeId)
			if shape.Label != sidecar.ComputeLabelNone {
				t.Errorf("%s: %s is labeled %s", name, shape.ShapeId, shape.Label)
			}
		}
		if strings.Join(shapes, " ") != "cpu-2 cpu-4 cpu-1 cpu-2s" || catalog.GammaNanoUsd != 1_000_000_000 || catalog.Shapes[0].HourNanoGamma != 20_000_000 ||
			catalog.Shapes[2].HourNanoGamma != 5_000_000 || catalog.Shapes[2].VcpuCount != 1 || catalog.Shapes[2].MemoryByteCount != 2*1024*1024*1024 ||
			catalog.Shapes[3].HourNanoGamma != 10_000_000 || catalog.Shapes[3].VcpuCount != 2 || catalog.Shapes[3].MemoryByteCount != 4*1024*1024*1024 {
			t.Errorf("%s: the catalog: %v", name, shapes)
		}
	}
	// settings that name no env enable it nowhere, and main serves nothing before its gate is recorded
	if DefaultComputeProviderSettings().Enabled(ComputeProviderIdCathedral) {
		t.Error("settings without an env enable Cathedral")
	}
	for _, status := range []ComputeProviderStatus{ComputeProviderStatusListed, ComputeProviderStatusSuspended} {
		ungated := &fakeComputeProviderStatuses{}
		ungated.set(map[ComputeProviderId]ComputeProviderStatus{ComputeProviderIdCathedral: status}, nil)
		registry, err := NewComputeProviderRegistry(&ComputeProviderRegistryArgs{
			Settings: byDefault("main"), testRegistrations: []*computeProviderRegistration{registration}, testStatuses: ungated,
		})
		if err != nil {
			t.Fatal(err)
		}
		if provider, err := registry.Enabled(context.Background(), ComputeProviderIdCathedral); err == nil || provider != nil {
			t.Errorf("main serves Cathedral while its row reads %s", status)
		}
	}
}

// The hourly catalog read stores Cathedral's shapes labeled none, the owner's exception as offered, and refuses a shape
// labeled none from any other enclave provider, whose enclaves always run in a TEE (R-PROV-1, QD-1632, Q-CATH-8).
func TestCathedralCatalogStoresAsOffered(t *testing.T) {
	provider, _ := newTestCathedral(t, nil)
	catalog, err := provider.Catalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultComputeProviderSettings()
	if err := computeProviderCheckCatalog(ComputeProviderIdCathedral, catalog, settings); err != nil {
		t.Errorf("Cathedral's catalog: %v", err)
	}
	other := *catalog
	other.Provider = ComputeProviderIdHippius
	if err := computeProviderCheckCatalog(ComputeProviderIdHippius, &other, settings); !errors.Is(err, errComputeProviderCatalog) {
		t.Errorf("another provider's shape labeled none: %v", err)
	}
	a2 := *catalog
	a2Shape := *catalog.Shapes[0]
	a2Shape.Label = sidecar.ComputeLabelA2
	a2.Shapes = []*ComputeProviderShape{&a2Shape}
	if err := computeProviderCheckCatalog(ComputeProviderIdCathedral, &a2, settings); !errors.Is(err, errComputeProviderCatalog) {
		t.Errorf("Cathedral's shape under a label it is never given: %v", err)
	}
}
