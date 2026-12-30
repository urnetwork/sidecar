//go:build !ios_extension && !sidecar_http && !js

// ATTEST-M15-01's GPU evidence through NRAS (DESIGN-COMPUTE §5.3, Q-ATTEST-2 (a)) on tokens in NRAS's documented shape,
// signed ES384 by a test key whose certificate chains to a test root standing in for the NRAS root the policy pins,
// with a fake NRAS behind a test dialer standing in for the evidence tunnel. Hosts are .example names. None of this has
// met the live NRAS.

package sidecar

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The test NRAS's issuer and base url.
const testNrasUrl = "https://nras.vendor.example"

// A test NRAS and what it signs: a root the policy pins, its signing key's certificate, the profile whose GPUs it
// attests, the nonce they answer, and each token's claims, which a test edits before answer().
type testNrasWorld struct {
	t        *testing.T
	settings *AttestSettings
	root     *testChutesPki
	leaf     *testChutesPki
	kid      string
	policy   *ComputePolicy
	profile  *ComputePolicyProfile
	nonce    []byte
	platform map[string]any
	gpus     []map[string]any
	// the made-up cards and NVSwitches that the claims are of, and the switches' claims and platform token
	devices        []*testDevice
	switchDevices  []*testDevice
	switches       []map[string]any
	switchPlatform map[string]any
	// the claims version it answers in
	version string
	// the algorithm the header names
	algorithm string
}

func newTestNrasWorld(t *testing.T, gpuCount int) *testNrasWorld {
	t.Helper()
	return newTestNrasDevicesWorld(t, "b200", newTestCards(t, attestChipBlackwell, gpuCount), nil)
}

// The same for the cards of model and the NVSwitches given.
func newTestNrasDevicesWorld(t *testing.T, model string, devices []*testDevice, switchDevices []*testDevice) *testNrasWorld {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := newTestChutesPki(t, "NVIDIA test NRAS root, not NVIDIA's", rootKey, nil, true)
	leaf := newTestChutesPki(t, "NVIDIA test NRAS signer, not NVIDIA's", leafKey, root, false)
	settings := DefaultAttestSettings()
	settings.NrasUrl = testNrasUrl
	settings.NrasIssuer = testNrasUrl
	world := &testNrasWorld{
		t:         t,
		settings:  settings,
		root:      root,
		leaf:      leaf,
		kid:       "nras-test-key-1",
		profile:   &ComputePolicyProfile{Id: "gpu-test-1", Cpu: ComputePolicyCpuTdx, GpuModel: model, GpuCount: uint32(len(devices))},
		nonce:     []byte("the scheme's nonce, 32 bytes long"[:32]),
		algorithm: attestNrasAlgorithm,
		version:   attestNrasClaimsVersion,

		devices:       devices,
		switchDevices: switchDevices,
	}
	world.policy = &ComputePolicy{Version: 9, Roots: ComputePolicyRoots{NvidiaNras: []string{root.sha256()}}}
	times := func(claims map[string]any) {
		claims[attestNrasClaimIssuer] = testNrasUrl
		claims[attestNrasClaimNonce] = hex.EncodeToString(world.nonce)
		claims[attestNrasClaimIssuedAt] = testAttestNow.Add(-time.Minute).Unix()
		claims[attestNrasClaimNotBefore] = testAttestNow.Add(-time.Minute).Unix()
		claims[attestNrasClaimExpires] = testAttestNow.Add(time.Hour).Unix()
	}
	platform := func() map[string]any {
		claims := map[string]any{attestNrasClaimOverallResult: true}
		times(claims)
		return claims
	}
	claimsOf := func(device *testDevice, leg *attestNrasLeg) map[string]any {
		claims := map[string]any{
			attestNrasClaimMeasurements: attestNrasMeasurementsSuccess,
			attestNrasClaimDebug:        attestNrasDebugDisabled,
			attestNrasClaimSerial:       device.serial,
			attestNrasClaimWarning:      nil,
			attestNrasClaimChip:         device.chip,
			leg.biosClaim:               "97.00.88.00.0f",
		}
		if leg.driverClaim != "" {
			claims[leg.driverClaim] = "595.112.13"
		}
		for _, name := range leg.trueClaims {
			claims[name] = true
		}
		for _, name := range leg.chainClaims {
			claims[name] = map[string]any{attestNrasClaimCertStatus: attestNrasCertValid, attestNrasClaimOcspStatus: attestNrasOcspGood,
				attestNrasClaimOcspValid: true, attestNrasClaimOcspFresh: true}
		}
		times(claims)
		return claims
	}
	world.platform, world.switchPlatform = platform(), platform()
	for _, device := range devices {
		world.gpus = append(world.gpus, claimsOf(device, attestNrasGpuLeg))
	}
	for _, device := range switchDevices {
		claims := claimsOf(device, attestNrasSwitchLeg)
		claims[attestNrasClaimSwitchVersion] = "96.10.55.00.01"
		world.switches = append(world.switches, claims)
	}
	return world
}

// The key set NRAS serves, its one key's x5c the leaf and the root.
func (self *testNrasWorld) jwks(kid string) []byte {
	self.t.Helper()
	public := self.leaf.key.Public().(*ecdsa.PublicKey)
	x, y := make([]byte, 48), make([]byte, 48)
	public.X.FillBytes(x)
	public.Y.FillBytes(y)
	set, err := json.Marshal(map[string]any{"keys": []map[string]any{{
		"kty": "EC", "crv": "P-384", "kid": kid, "use": "sig",
		"x":   base64.RawURLEncoding.EncodeToString(x),
		"y":   base64.RawURLEncoding.EncodeToString(y),
		"x5c": []string{base64.StdEncoding.EncodeToString(self.leaf.certificate.Raw), base64.StdEncoding.EncodeToString(self.root.certificate.Raw)},
	}}})
	if err != nil {
		self.t.Fatal(err)
	}
	return set
}

// The key set, as the client verifies tokens with it.
func (self *testNrasWorld) keys() *attestNrasKeySet {
	self.t.Helper()
	keys, err := parseAttestNrasKeySet(self.jwks(self.kid))
	if err != nil {
		self.t.Fatal(err)
	}
	return keys
}

// claims as a compact JWS by the leaf's key.
func (self *testNrasWorld) token(claims map[string]any) string {
	self.t.Helper()
	header, err := json.Marshal(map[string]string{"alg": self.algorithm, "kid": self.kid, "typ": "JWT"})
	if err != nil {
		self.t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		self.t.Fatal(err)
	}
	signed := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha512.Sum384([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, self.leaf.key.(*ecdsa.PrivateKey), digest[:])
	if err != nil {
		self.t.Fatal(err)
	}
	signature := make([]byte, 96)
	r.FillBytes(signature[:48])
	s.FillBytes(signature[48:])
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// NRAS's answer about the cards: each one's token, and the platform token naming each by its digest.
func (self *testNrasWorld) answer() []byte {
	self.t.Helper()
	return self.answerFor(attestNrasGpuLeg, self.platform, self.gpus)
}

func (self *testNrasWorld) answerFor(leg *attestNrasLeg, platform map[string]any, devices []map[string]any) []byte {
	self.t.Helper()
	tokens := map[string]string{}
	submodules := map[string]any{}
	for index, claims := range devices {
		if self.version == attestNrasClaimsVersionHeaded && leg == attestNrasGpuLeg {
			if _, set := claims[attestNrasClaimGpuVersion]; !set {
				claims[attestNrasClaimGpuVersion] = self.version
			}
		}
		token := self.token(claims)
		name := leg.prefix + strconv.Itoa(index)
		tokens[name] = token
		digest := sha256.Sum256([]byte(token))
		submodules[name] = []any{"DIGEST", []string{"SHA-256", hex.EncodeToString(digest[:])}}
	}
	if _, set := platform[attestNrasClaimSubmodules]; !set {
		platform[attestNrasClaimSubmodules] = submodules
	}
	if _, set := platform[attestNrasClaimVersion]; !set {
		platform[attestNrasClaimVersion] = attestNrasClaimsVersion
		if leg == attestNrasGpuLeg {
			platform[attestNrasClaimVersion] = self.version
		}
	}
	answer, err := json.Marshal([]any{[]string{"JWT", self.token(platform)}, tokens})
	if err != nil {
		self.t.Fatal(err)
	}
	return answer
}

// How answer is verified under the world's policy, for as many cards as its profile names.
func (self *testNrasWorld) args(answer []byte) *attestNrasTokenArgs {
	self.t.Helper()
	return &attestNrasTokenArgs{Leg: attestNrasGpuLeg, Version: self.version, Count: int(self.profile.GpuCount),
		Answer: answer, Keys: self.keys(), Policy: self.policy, Nonce: self.nonce, Now: testAttestNow, Settings: self.settings}
}

// Verifies the world's answer under its policy and profile.
func (self *testNrasWorld) verify() ([]*AttestGpuClaims, error) {
	self.t.Helper()
	return attestVerifyNrasToken(self.args(self.answer()))
}

// NRAS's answer for two GPUs verifies: every token under the key the pinned root certifies, every claim passing, each
// GPU's chip and serial the token's.
func TestNrasTokenVerifies(t *testing.T) {
	world := newTestNrasWorld(t, 2)
	gpus, err := world.verify()
	if err != nil {
		t.Fatal(err)
	}
	if len(gpus) != 2 || gpus[0].chip != attestChipBlackwell || gpus[1].chip != attestChipBlackwell || gpus[0].Serial != "1650035000000" || gpus[1].Serial != "1650035000001" ||
		gpus[0].DriverVersion != "595.112.13" || gpus[1].Index != 1 {
		t.Fatalf("the GPUs %+v %+v", gpus[0], gpus[1])
	}
}

// A token whose signing key does not chain to the NRAS root the policy pins is refused: another root pinned, a key
// whose certificate holds another key, a key the set lacks, a signature by another key.
func TestNrasTokenKeyOffPinnedRootRefused(t *testing.T) {
	world := newTestNrasWorld(t, 1)
	world.policy.Roots.NvidiaNras = []string{strings.Repeat("ab", 32)}
	if _, err := world.verify(); err == nil {
		t.Fatal("a key off the pinned root passed")
	}

	world = newTestNrasWorld(t, 1)
	otherKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := world.keys()
	keys.keys[0].public = &otherKey.PublicKey
	args := world.args(world.answer())
	args.Keys = keys
	if _, err := attestVerifyNrasToken(args); err == nil {
		t.Fatal("a key whose certificate holds another key passed")
	}

	world = newTestNrasWorld(t, 1)
	unknown, err := parseAttestNrasKeySet(world.jwks("another-kid"))
	if err != nil {
		t.Fatal(err)
	}
	args = world.args(world.answer())
	args.Keys = unknown
	if _, err := attestVerifyNrasToken(args); !errors.Is(err, errAttestNrasKeyUnknown) {
		t.Fatalf("a token under a key the set lacks: %v", err)
	}

	world = newTestNrasWorld(t, 1)
	other := newTestNrasWorld(t, 1)
	args = world.args(world.answer())
	args.Keys, args.Policy = other.keys(), other.policy
	if _, err := attestVerifyNrasToken(args); err == nil {
		t.Fatal("a token signed by another NRAS key passed under the set of a key of the same id")
	}
}

// A key set's keys that are not P-384 points with a certificate chain are skipped, never used: another type or curve,
// a coordinate of the wrong size, no chain, a chain that does not decode.
func TestNrasKeySetSkipsUnusableKeys(t *testing.T) {
	world := newTestNrasWorld(t, 1)
	parsed := &struct {
		Keys []map[string]any `json:"keys"`
	}{}
	if err := json.Unmarshal(world.jwks(world.kid), parsed); err != nil || len(parsed.Keys) != 1 {
		t.Fatalf("the test key set: %v", err)
	}
	good := parsed.Keys[0]
	with := func(name string, value any) map[string]any {
		key := map[string]any{}
		for field, kept := range good {
			key[field] = kept
		}
		key["kid"] = name
		if value == nil {
			delete(key, name)
		} else {
			key[name] = value
		}
		return key
	}
	unusable := []map[string]any{
		with("kty", "RSA"),
		with("crv", "P-256"),
		with("x", base64.RawURLEncoding.EncodeToString(make([]byte, 32))),
		with("x5c", nil),
		with("x5c", []string{"not base64!"}),
		with("x5c", []string{base64.StdEncoding.EncodeToString([]byte("not a certificate"))}),
	}
	set, err := json.Marshal(map[string]any{"keys": append(unusable, good)})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := parseAttestNrasKeySet(set)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys.keys) != 1 || keys.keys[0].id != world.kid {
		t.Fatalf("%d keys kept", len(keys.keys))
	}
	if _, err := parseAttestNrasKeySet([]byte(`{"keys":[]} trailing`)); err == nil {
		t.Fatal("a key set with data after it")
	}
}

// A token for another nonce, the platform's or a GPU's, is stale and refused.
func TestNrasTokenStaleNonceRefused(t *testing.T) {
	world := newTestNrasWorld(t, 1)
	world.platform[attestNrasClaimNonce] = strings.Repeat("00", 32)
	if _, err := world.verify(); err == nil {
		t.Fatal("a platform token for another nonce passed")
	}
	world = newTestNrasWorld(t, 2)
	world.gpus[1][attestNrasClaimNonce] = strings.Repeat("00", 32)
	if _, err := world.verify(); err == nil || !strings.Contains(err.Error(), "GPU-1") {
		t.Fatalf("a GPU token for another nonce: %v", err)
	}
}

// A GPU in DevTools mode, its measurements not the production RIMs' and its VBIOS's RIM not found, is refused, naming
// each failed claim.
func TestNrasTokenDevToolsRefused(t *testing.T) {
	world := newTestNrasWorld(t, 2)
	world.gpus[1][attestNrasClaimMeasurements] = "fail"
	world.gpus[1]["x-nvidia-gpu-vbios-rim-fetched"] = false
	world.gpus[1]["x-nvidia-gpu-vbios-rim-measurements-available"] = false
	_, err := world.verify()
	if err == nil {
		t.Fatal("a GPU in DevTools mode passed")
	}
	for _, name := range []string{"GPU-1", attestNrasClaimMeasurements, "x-nvidia-gpu-vbios-rim-fetched", "x-nvidia-gpu-vbios-rim-measurements-available"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("the refusal %q does not name %s", err, name)
		}
	}
}

// A GPU the profile names and the answer lacks fails the whole instance, whether its token is gone or the answer
// attests fewer GPUs than the profile names.
func TestNrasTokenMissingGpuRefused(t *testing.T) {
	world := newTestNrasWorld(t, 2)
	world.profile.GpuCount = 3
	if _, err := world.verify(); err == nil {
		t.Fatal("two GPUs passed for a profile of three")
	}
	world = newTestNrasWorld(t, 2)
	answer := world.answer()
	var parts []json.RawMessage
	if err := json.Unmarshal(answer, &parts); err != nil {
		t.Fatal(err)
	}
	tokens := map[string]string{}
	if err := json.Unmarshal(parts[1], &tokens); err != nil {
		t.Fatal(err)
	}
	delete(tokens, "GPU-1")
	tokens["GPU-7"] = "x.y.z"
	rewritten, err := json.Marshal([]any{parts[0], tokens})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attestVerifyNrasToken(world.args(rewritten)); err == nil {
		t.Fatal("an answer missing GPU-1 passed")
	}
}

// One GPU's evidence sent twice stands for one GPU: two tokens of one serial refuse the instance whose profile names two.
func TestNrasTokenDuplicateSerialRefused(t *testing.T) {
	world := newTestNrasWorld(t, 2)
	world.gpus[1][attestNrasClaimSerial] = world.gpus[0][attestNrasClaimSerial]
	_, err := world.verify()
	if err == nil || !strings.Contains(err.Error(), "GPU-1") {
		t.Fatalf("one GPU's serial twice: %v", err)
	}
}

// Debug on, secure boot off, an attestation warning, a certificate chain not valid or its OCSP answer revoked, a
// revoked GPU serial: each refused.
func TestNrasTokenGpuStateRefused(t *testing.T) {
	edits := []func(world *testNrasWorld){
		func(world *testNrasWorld) { world.gpus[0][attestNrasClaimDebug] = "enabled" },
		func(world *testNrasWorld) { world.gpus[0][attestNrasClaimSecureBoot] = false },
		func(world *testNrasWorld) { world.gpus[0][attestNrasClaimWarning] = "CERT_HOLD" },
		func(world *testNrasWorld) { delete(world.gpus[0], "x-nvidia-gpu-attestation-report-nonce-match") },
		func(world *testNrasWorld) {
			world.gpus[0]["x-nvidia-gpu-attestation-report-cert-chain"] = map[string]any{attestNrasClaimCertStatus: attestNrasCertValid, attestNrasClaimOcspStatus: "revoked"}
		},
		func(world *testNrasWorld) {
			world.policy.Revoked.GpuSerials = []string{world.gpus[0][attestNrasClaimSerial].(string)}
		},
		func(world *testNrasWorld) { delete(world.gpus[0], attestNrasClaimSerial) },
	}
	for i, edit := range edits {
		world := newTestNrasWorld(t, 1)
		edit(world)
		if _, err := world.verify(); err == nil {
			t.Errorf("edit %d passed", i)
		}
	}
}

// A token expired, not yet valid, from another issuer, under another algorithm, an overall result not true, or a GPU
// token the platform token does not name by its digest, or claims of another version than was asked for: each refused.
func TestNrasTokenShapeRefused(t *testing.T) {
	edits := []func(world *testNrasWorld){
		func(world *testNrasWorld) {
			world.platform[attestNrasClaimExpires] = testAttestNow.Add(-time.Hour).Unix()
		},
		func(world *testNrasWorld) { delete(world.gpus[0], attestNrasClaimExpires) },
		func(world *testNrasWorld) {
			world.gpus[0][attestNrasClaimNotBefore] = testAttestNow.Add(time.Hour).Unix()
		},
		func(world *testNrasWorld) { world.platform[attestNrasClaimIssuer] = "https://another.vendor.example" },
		func(world *testNrasWorld) { world.algorithm = "ES256" },
		func(world *testNrasWorld) { world.platform[attestNrasClaimOverallResult] = false },
		func(world *testNrasWorld) {
			world.platform[attestNrasClaimSubmodules] = map[string]any{"GPU-0": []any{"DIGEST", []string{"SHA-256", strings.Repeat("00", 32)}}}
		},
		func(world *testNrasWorld) { world.platform[attestNrasClaimVersion] = "2.0" },
		func(world *testNrasWorld) { world.platform[attestNrasClaimVersion] = nil },
	}
	for i, edit := range edits {
		world := newTestNrasWorld(t, 1)
		edit(world)
		if _, err := world.verify(); err == nil {
			t.Errorf("edit %d passed", i)
		}
	}
	world := newTestNrasWorld(t, 1)
	for i, answer := range [][]byte{[]byte(`{}`), []byte(`[["JWT"]]`), []byte(`[["JWS","a.b.c"],{}]`), []byte(`[["JWT","a.b"],{"GPU-0":"a.b.c"}]`)} {
		if _, err := attestVerifyNrasToken(world.args(answer)); err == nil {
			t.Errorf("answer %d passed", i)
		}
	}
}

// A fake NRAS behind the test dialer: it answers the device's POST with tokens for the nonce signNonce makes of the
// one it was sent, and its key set with whichever kid the test names, counting each. A test changes what it signs only
// through edit, under the server's lock, as the handler reads it.
type testNrasServer struct {
	dialer *testAttestDialer

	stateLock sync.Mutex
	world     *testNrasWorld
	keySetKid string
	keyReads  int
	requested []byte
	// the last request about NVSwitches
	switchesRequested []byte
	signNonce         func(asked []byte) []byte
}

func newTestNrasServer(t *testing.T, world *testNrasWorld) *testNrasServer {
	t.Helper()
	server := &testNrasServer{world: world, keySetKid: world.kid, signNonce: func(asked []byte) []byte { return asked }}
	server.dialer = newTestAttestDialer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		server.stateLock.Lock()
		defer server.stateLock.Unlock()
		switch request.Method + " " + request.URL.Path {
		case "GET " + attestNrasKeysPath:
			server.keyReads += 1
			writer.Write(world.jwks(server.keySetKid))
		case "POST " + attestNrasAttestPath, "POST " + attestNrasSwitchPath:
			body, err := io.ReadAll(request.Body)
			if err != nil {
				t.Error(err)
				return
			}
			asked := &struct {
				Nonce   string `json:"nonce"`
				Version string `json:"claims_version"`
			}{}
			if err := json.Unmarshal(body, asked); err != nil {
				t.Error(err)
				return
			}
			nonce, err := hex.DecodeString(asked.Nonce)
			if err != nil {
				t.Error(err)
				return
			}
			leg, platform, devices := attestNrasGpuLeg, world.platform, world.gpus
			if request.URL.Path == attestNrasSwitchPath {
				leg, platform, devices = attestNrasSwitchLeg, world.switchPlatform, world.switches
				server.switchesRequested = body
			} else {
				server.requested, world.version = body, asked.Version
				delete(platform, attestNrasClaimVersion)
			}
			signed := server.signNonce(nonce)
			world.nonce = signed
			for _, claims := range append([]map[string]any{platform}, devices...) {
				claims[attestNrasClaimNonce] = hex.EncodeToString(signed)
			}
			delete(platform, attestNrasClaimSubmodules)
			writer.Write(world.answerFor(leg, platform, devices))
		default:
			http.NotFound(writer, request)
		}
	}))
	return server
}

// Changes what the server signs or serves, under its lock.
func (self *testNrasServer) edit(change func(server *testNrasServer)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	change(self)
}

// The last request's body, and how many times the key set was read.
func (self *testNrasServer) seen() ([]byte, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.requested, self.keyReads
}

// The device posts each GPU's evidence to NRAS through the tunnel, with the nonce the scheme derived and the
// architecture the profile's model has, and verifies the answer under the key set it reads there; a key NVIDIA rotated
// since the set was kept is read again once.
func TestNrasClientThroughTunnel(t *testing.T) {
	world := newTestNrasWorld(t, 2)
	server := newTestNrasServer(t, world)
	clock := newTestAttestClock(testAttestNow)
	client, err := NewAttestNrasClient(&AttestNrasClientArgs{Dialer: server.dialer, Settings: world.settings, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	nonce := []byte("the device's derived GPU nonce!!!")[:32]
	evidence := &AttestGpuEvidence{Items: []*AttestGpuEvidenceItem{{Evidence: "ZXZpZGVuY2UgMA==", Certificate: "Y2VydCAw"}, {Evidence: "ZXZpZGVuY2UgMQ==", Certificate: "Y2VydCAx"}}}
	args := &attestGpuArgs{Evidence: evidence, Count: 2, Nonce: nonce, Policy: world.policy, Profile: world.profile, Now: testAttestNow}
	verdict, err := client.verifyGpus(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	if verdict.verifier != "nras" || len(verdict.gpus) != 2 || verdict.gpus[1].Model != "b200" || len(verdict.switches) != 0 {
		t.Fatalf("%s %d GPUs", verdict.verifier, len(verdict.gpus))
	}
	requested, _ := server.seen()
	request := map[string]any{}
	if err := json.Unmarshal(requested, &request); err != nil {
		t.Fatal(err)
	}
	if request["nonce"] != hex.EncodeToString(nonce) || request["arch"] != "BLACKWELL" || request["claims_version"] != attestNrasClaimsVersion {
		t.Fatalf("the request %v", request)
	}
	list, _ := request["evidence_list"].([]any)
	if len(list) != 2 || list[1].(map[string]any)["evidence"] != "ZXZpZGVuY2UgMQ==" || list[1].(map[string]any)["certificate"] != "Y2VydCAx" {
		t.Fatalf("the evidence list %v", request["evidence_list"])
	}
	if asked := server.dialer.asked(); !slices.Equal(asked, []string{"nras.vendor.example:443", "nras.vendor.example:443"}) {
		t.Fatalf("the tunnel was asked for %v", asked)
	}
	// the set is kept within its age
	_, err = client.verifyGpus(context.Background(), args)
	if _, keyReads := server.seen(); err != nil || keyReads != 1 {
		t.Fatalf("a kept key set: %v, %d reads", err, keyReads)
	}
	// NVIDIA rotates its key: the kept set lacks the kid, so the set is read once more
	server.edit(func(server *testNrasServer) {
		server.world.kid = "nras-test-key-2"
		server.keySetKid = server.world.kid
	})
	_, err = client.verifyGpus(context.Background(), args)
	if _, keyReads := server.seen(); err != nil || keyReads != 2 {
		t.Fatalf("a rotated key: %v, %d reads", err, keyReads)
	}

	// NRAS answers for another nonce than the device sent: refused
	server.edit(func(server *testNrasServer) {
		server.signNonce = func(asked []byte) []byte { return append([]byte{asked[0] ^ 1}, asked[1:]...) }
	})
	if _, err := client.verifyGpus(context.Background(), args); err == nil {
		t.Fatal("tokens for another nonce passed")
	}
	// a profile whose model names no architecture, or evidence of another count, asks NRAS nothing
	before := len(server.dialer.asked())
	unknown := *world.profile
	unknown.GpuModel = "an unknown gpu"
	if _, err := client.verifyGpus(context.Background(), &attestGpuArgs{Evidence: evidence, Count: 2, Nonce: nonce, Policy: world.policy, Profile: &unknown, Now: testAttestNow}); err == nil {
		t.Fatal("a GPU model with no architecture passed")
	}
	if _, err := client.verifyGpus(context.Background(), &attestGpuArgs{Evidence: &AttestGpuEvidence{Items: evidence.Items[:1]}, Count: 2, Nonce: nonce, Policy: world.policy, Profile: world.profile, Now: testAttestNow}); err == nil {
		t.Fatal("one GPU's evidence passed for a profile of two")
	}
	if after := len(server.dialer.asked()); after != before {
		t.Fatalf("a refused request reached NRAS: %d dials", after-before)
	}
}

// The wrapper, quote and NRAS verifier each run, using the nonce from
// the device and the key, and the CPU report covers the GPUs' reports,
// so the pass leaves nothing to the provider. A GPU that NRAS refuses,
// one that answered another session, a machine whose GPU count is not
// the profile's and one without GPU evidence stay refused.
func TestChutesGpuInstanceVerifiesThroughNras(t *testing.T) {
	world := newTestChutesWorld(t)
	world.tdx.profile.GpuModel, world.tdx.profile.GpuCount = "b200", 1
	nras := newTestNrasWorld(t, 1)
	world.gpus = nras.devices
	world.tdx.policy.Roots.NvidiaNras = nras.policy.Roots.NvidiaNras
	world.tdx.settings.NrasUrl, world.tdx.settings.NrasIssuer = testNrasUrl, testNrasUrl
	server := newTestNrasServer(t, nras)
	client, err := NewAttestNrasClient(&AttestNrasClientArgs{Dialer: server.dialer, Settings: world.tdx.settings, Clock: world.tdx.clock})
	if err != nil {
		t.Fatal(err)
	}
	verify := func() (*AttestPass, error) {
		evidence := world.evidence()
		return world.verifier(client).Verify(context.Background(), &AttestEvidence{Provider: "chutes", InstanceId: world.instanceId, Chutes: evidence}, AttestSchemeChutesE2e, world.expected())
	}
	profile := world.tdx.profile
	profile.GpuTopology = "single"
	profile.GpuDriverMin = "595.112.13"
	profile.GpuVbiosReleases = []*ComputePolicyGpuVbiosRelease{{Version: "97.00.88.00.0f", Release: "1.2.1"}}
	pass, err := verify()
	if err != nil {
		t.Fatal(err)
	}
	said := AttestGpuNotesText(AttestGpuNotes(pass.Result))
	if pass.Result.GetGpuDriverUnrepaired() || pass.Result.GetGpuTopology() != "single" || said != "" {
		t.Fatalf("the pass says %q of its GPU: %+v", said, pass.Result)
	}
	gpuNonce := attestChutesGpuNonce(world.nonce, world.e2eKey)
	requested, _ := server.seen()
	request := map[string]any{}
	if err := json.Unmarshal(requested, &request); err != nil {
		t.Fatal(err)
	}
	if request["nonce"] != hex.EncodeToString(gpuNonce[:]) {
		t.Fatalf("NRAS was asked with nonce %v", request["nonce"])
	}

	refused := func(what string) {
		t.Helper()
		pass, err := verify()
		if pass != nil {
			t.Errorf("%s passed", what)
		}
		requireAttestChecks(t, err, AttestCheckGpu)
	}
	// NRAS refuses the GPU: the instance is refused, naming the GPU
	server.edit(func(server *testNrasServer) { server.world.gpus[0][attestNrasClaimDebug] = "enabled" })
	refused("a GPU in debug mode")
	server.edit(func(server *testNrasServer) {
		server.world.gpus[0][attestNrasClaimDebug] = attestNrasDebugDisabled
		server.signNonce = func(asked []byte) []byte { return append([]byte{asked[0] ^ 1}, asked[1:]...) }
	})
	refused("another session's GPU report")
	server.edit(func(server *testNrasServer) { server.signNonce = nil })
	world.gpus = append(slices.Clone(world.gpus), newTestDevice(t, attestChipBlackwell, "77"))
	refused("a second GPU beside the profile's one")
	// the body carries no GPU evidence for a profile that names one
	world.gpus = nil
	refused("a machine without GPU evidence")
}
