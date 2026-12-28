//go:build !ios_extension && !sidecar_http && !js

// ENC-M14-07's step 6 (DESIGN-COMPUTE §11.7, EPC-1's first form, §5.5's ur-enclave-v1) on ATTEST's signed TDX and
// SEV-SNP test worlds: a profile whose guest version and payload root hash are B's, an image measured at launch with no
// launch data and no replayed register, report data the measured init would write for the device's nonce, B and H.
// Each refusal changes one input against the same kind of signed evidence and names the check that refused it.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a verifier wrote to the support log, in order.
type testEnclaveVerifyEvents struct {
	stateLock sync.Mutex
	codes     []SupportLogCode
	fields    [][]SupportLogField
}

// See SupportLogWriter.
func (self *testEnclaveVerifyEvents) Event(code SupportLogCode, fields ...SupportLogField) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.codes = append(self.codes, code)
	self.fields = append(self.fields, slices.Clone(fields))
}

// The codes written so far, and the fields of the last.
func (self *testEnclaveVerifyEvents) last() ([]SupportLogCode, []SupportLogField) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.codes) == 0 {
		return nil, nil
	}
	return slices.Clone(self.codes), self.fields[len(self.fields)-1]
}

// One first-form incarnation on a test TDX or SEV-SNP world, and the device's verifier over that world's policy,
// collateral and clock.
type testEnclaveVerifyWorld struct {
	t         *testing.T
	cpu       string
	tdx       *testTdxWorld
	snp       *testSnpWorld
	policy    *ComputePolicy
	provider  *ComputePolicyProvider
	profile   *ComputePolicyProfile
	bootstrap []byte
	parsed    *protocol.EnclaveBootstrap
	keys      *protocol.EnclavePublicKeys
	nonce     []byte
	attest    *AttestVerifier
	verifier  *EnclaveVerifier
	events    *testEnclaveVerifyEvents
}

// A world of cpu whose profile is ur-enclave's for the test B: its guest version and payload root hash, RTMR3 or the
// measurement fixed, no replay, and no launch data.
func newTestEnclaveVerifyWorld(t *testing.T, cpu string) *testEnclaveVerifyWorld {
	t.Helper()
	bootstrap, _ := testEnclaveBootstrap(t)
	return newTestEnclaveVerifyWorldOf(t, cpu, bootstrap)
}

// newTestEnclaveVerifyWorld's world for bootstrap, the B a test's guest boots from.
func newTestEnclaveVerifyWorldOf(t *testing.T, cpu string, bootstrap []byte) *testEnclaveVerifyWorld {
	t.Helper()
	switch cpu {
	case ComputePolicyCpuTdx:
		return newTestEnclaveVerifyWorldOn(t, newTestTdxWorld(t), nil, bootstrap)
	case ComputePolicyCpuSnp:
		return newTestEnclaveVerifyWorldOn(t, nil, newTestSnpKeyHoldingWorld(t), bootstrap)
	}
	t.Fatalf("no world of cpu %q", cpu)
	return nil
}

// newTestEnclaveVerifyWorldOf's world on the TDX world tdx, or on the SEV-SNP world snp where tdx is nil.
func newTestEnclaveVerifyWorldOn(t *testing.T, tdx *testTdxWorld, snp *testSnpWorld, bootstrap []byte) *testEnclaveVerifyWorld {
	t.Helper()
	testStandInsOnly(t)
	parsed, err := ParseEnclaveBootstrap(bootstrap, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := testEnclaveKeys(t)
	world := &testEnclaveVerifyWorld{
		t:         t,
		cpu:       ComputePolicyCpuSnp,
		tdx:       tdx,
		snp:       snp,
		bootstrap: bootstrap,
		parsed:    parsed,
		keys:      keys,
		nonce:     bytes.Repeat([]byte{0x41}, 32),
		events:    &testEnclaveVerifyEvents{},
	}
	var collateral attestCollateralGetter
	var settings *AttestSettings
	var clock Clock
	if tdx != nil {
		world.cpu = ComputePolicyCpuTdx
		world.tdx.body.mrConfigId = [48]byte{}
		copy(world.tdx.body.rtmrs[3][:], bytes.Repeat([]byte{0x36}, sha512.Size384))
		world.tdx.profile.Rtmr3 = hex.EncodeToString(world.tdx.body.rtmrs[3][:])
		world.tdx.profile.Replayed = nil
		world.tdx.serve()
		world.policy, world.provider, world.profile = world.tdx.policy, world.tdx.provider, world.tdx.profile
		collateral, settings, clock = world.tdx.client, world.tdx.settings, world.tdx.clock
	} else {
		world.snp.report.HostData = make([]byte, attestHostDataByteCount)
		world.snp.serve()
		world.policy, world.provider, world.profile = world.snp.policy, world.snp.provider, world.snp.profile
		collateral, settings, clock = world.snp.client, world.snp.settings, world.snp.clock
	}
	world.profile.GuestVersion = parsed.GetImageVersion()
	world.profile.PayloadRootSha256 = hex.EncodeToString(parsed.GetPayloadRootSha256())
	world.attest = newTestAttestVerifier(t, func() *ComputePolicy { return world.policy }, collateral, settings, clock)
	world.verifier, err = NewEnclaveVerifier(&EnclaveVerifierArgs{
		Attest:     world.attest,
		Policy:     func() (*ComputePolicy, error) { return world.policy, nil },
		Clock:      clock,
		SupportLog: world.events,
	})
	if err != nil {
		t.Fatal(err)
	}
	return world
}

// The world's signed evidence of an incarnation whose init read bootstrap, drew keys and answered nonce, with launchData
// in MRCONFIGID or HOST_DATA, nil for none.
func (self *testEnclaveVerifyWorld) evidence(nonce []byte, bootstrap []byte, keys *protocol.EnclavePublicKeys, launchData []byte) []byte {
	self.t.Helper()
	bootstrapSha256 := sha256.Sum256(bootstrap)
	keysSha256, err := EnclavePublicKeysSha256(keys)
	if err != nil {
		self.t.Fatal(err)
	}
	reportData, err := AttestReportDataEnclave(nonce, bootstrapSha256[:], keysSha256[:], nil)
	if err != nil {
		self.t.Fatal(err)
	}
	if self.cpu == ComputePolicyCpuTdx {
		self.tdx.body.reportData = reportData
		self.tdx.body.mrConfigId = [48]byte{}
		copy(self.tdx.body.mrConfigId[:], launchData)
		return self.tdx.quote(4)
	}
	self.snp.report.ReportData = reportData[:]
	self.snp.report.HostData = make([]byte, attestHostDataByteCount)
	copy(self.snp.report.HostData, launchData)
	return self.snp.raw()
}

// What the device verifies the world's own incarnation under, its answer carrying evidence.
func (self *testEnclaveVerifyWorld) args(evidence []byte) *EnclaveVerifyArgs {
	return &EnclaveVerifyArgs{
		Approved:  &protocol.EnclaveFields{EnclaveId: self.parsed.GetEnclaveId(), Provider: self.provider.Id},
		Provider:  self.provider.Id,
		Bootstrap: self.bootstrap,
		Nonce:     slices.Clone(self.nonce),
		Answer:    &protocol.EnclaveEvidenceAnswer{Evidence: evidence, Keys: proto.Clone(self.keys).(*protocol.EnclavePublicKeys)},
	}
}

// The chip identity the world's evidence names.
func (self *testEnclaveVerifyWorld) chip() (string, string) {
	if self.cpu == ComputePolicyCpuTdx {
		return ComputePolicyChipIntelPpid, hex.EncodeToString(testTdxPpid)
	}
	return ComputePolicyChipAmdChipId, hex.EncodeToString(self.snp.chipId[:])
}

// A B of the test's fields but for edit.
func testEnclaveVerifyBootstrap(t *testing.T, edit func(args *EnclaveBootstrapArgs)) []byte {
	t.Helper()
	_, args := testEnclaveBootstrap(t)
	edit(args)
	bootstrap, err := NewEnclaveBootstrap(args, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	return bootstrap
}

// A TDX quote and an SEV-SNP report of the first form pass: the result names the provider, the policy's label and the
// profile matched, records SHA-256 of H and the incarnation's instance id; the five keys, H, the chip identity and B
// come back beside it with the one-use pass, which the verifier's cache no longer holds; and the outcome is logged.
func TestEnclaveVerifyTdxAndSnp(t *testing.T) {
	for _, cpu := range []string{ComputePolicyCpuTdx, ComputePolicyCpuSnp} {
		world := newTestEnclaveVerifyWorld(t, cpu)
		verified, err := world.verifier.Verify(context.Background(), world.args(world.evidence(world.nonce, world.bootstrap, world.keys, nil)))
		if err != nil {
			t.Fatalf("%s: %v", cpu, err)
		}
		keysSha256, err := EnclavePublicKeysSha256(world.keys)
		if err != nil {
			t.Fatal(err)
		}
		result := verified.Result
		if result.GetProvider() != world.provider.Id || result.GetLabel() != string(world.provider.Label) ||
			result.GetScheme() != ComputePolicySchemeEnclave || result.GetCpu() != cpu || result.GetProfileId() != world.profile.Id ||
			result.GetPolicyVersion() != world.policy.Version || !bytes.Equal(result.GetKeySha256(), keysSha256[:]) ||
			result.GetInstanceId() != EnclaveIncarnationInstanceId(world.parsed) || len(result.GetEvidenceSha256()) != sha256.Size {
			t.Errorf("%s: result %v", cpu, result)
		}
		chipKind, chipId := world.chip()
		if !proto.Equal(verified.Keys, world.keys) || verified.KeysSha256 != keysSha256 || verified.ChipKind != chipKind ||
			verified.ChipId != chipId || !proto.Equal(verified.Bootstrap, world.parsed) ||
			verified.BootstrapSha256 != sha256.Sum256(world.bootstrap) {
			t.Errorf("%s: verified %+v", cpu, verified)
		}
		if verified.Pass == nil || !verified.Pass.OneUse || verified.Pass.KeySha256 != keysSha256 || world.attest.Passes().Len() != 0 {
			t.Errorf("%s: the pass %+v, %d kept", cpu, verified.Pass, world.attest.Passes().Len())
		}
		if codes, _ := world.events.last(); !slices.Equal(codes, []SupportLogCode{SupportLogCodeEnclaveEvidenceVerified}) {
			t.Errorf("%s: logged %v", cpu, codes)
		}
	}
}

// Each input changed alone against the world's signed evidence is refused, naming its check, ATTEST's check beneath
// where the CPU's evidence refused; nothing is kept in the pass cache; each refusal is logged with its check. A nonce
// whose evidence passed is refused the second time.
func TestEnclaveVerifyRefusals(t *testing.T) {
	for _, cpu := range []string{ComputePolicyCpuTdx, ComputePolicyCpuSnp} {
		world := newTestEnclaveVerifyWorld(t, cpu)
		good := world.evidence(world.nonce, world.bootstrap, world.keys, nil)
		otherNonce := bytes.Repeat([]byte{0x42}, 32)
		forOtherNonce := world.evidence(otherNonce, world.bootstrap, world.keys, nil)
		nextBootstrap := testEnclaveVerifyBootstrap(t, func(args *EnclaveBootstrapArgs) { args.Incarnation += 1 })
		forNextBootstrap := world.evidence(world.nonce, nextBootstrap, world.keys, nil)
		otherKeys, _ := testEnclaveKeys(t)
		forOtherKeys := world.evidence(world.nonce, world.bootstrap, otherKeys, nil)
		bootstrapSha256 := sha256.Sum256(world.bootstrap)
		withLaunchData := world.evidence(world.nonce, world.bootstrap, world.keys, bootstrapSha256[:])

		cases := []struct {
			name   string
			edit   func(args *EnclaveVerifyArgs)
			policy func(world *testEnclaveVerifyWorld) func()
			check  string
			attest string
			cause  error
		}{
			{name: "no approval", edit: func(args *EnclaveVerifyArgs) { args.Approved = nil }, check: EnclaveVerifyCheckApproval},
			{name: "an approval naming no provider", edit: func(args *EnclaveVerifyArgs) { args.Approved.Provider = "" }, check: EnclaveVerifyCheckApproval},
			{name: "a provider the approval did not name", edit: func(args *EnclaveVerifyArgs) { args.Provider = "othertee" }, check: EnclaveVerifyCheckApproval},
			{name: "an approval of another enclave", edit: func(args *EnclaveVerifyArgs) { args.Approved.EnclaveId = bytes.Repeat([]byte{0x77}, 16) }, check: EnclaveVerifyCheckApproval},
			{name: "B not its one encoding", edit: func(args *EnclaveVerifyArgs) { args.Bootstrap = append(slices.Clone(args.Bootstrap), 0) }, check: EnclaveVerifyCheckBootstrap, cause: ErrEnclaveBootstrapInvalid},
			{name: "a short nonce", edit: func(args *EnclaveVerifyArgs) { args.Nonce = args.Nonce[:31] }, check: EnclaveVerifyCheckNonce},
			{name: "an all-zero nonce", edit: func(args *EnclaveVerifyArgs) { args.Nonce = make([]byte, 32) }, check: EnclaveVerifyCheckNonce},
			{name: "no answer", edit: func(args *EnclaveVerifyArgs) { args.Answer = nil }, check: EnclaveVerifyCheckAnswer},
			{name: "no evidence", edit: func(args *EnclaveVerifyArgs) { args.Answer.Evidence = nil }, check: EnclaveVerifyCheckAnswer},
			{name: "a key of the wrong size", edit: func(args *EnclaveVerifyArgs) {
				args.Answer.Keys.SshHostPublicKey = args.Answer.Keys.SshHostPublicKey[:31]
			}, check: EnclaveVerifyCheckAnswer, cause: ErrEnclaveKeysInvalid},
			{name: "GPU evidence", edit: func(args *EnclaveVerifyArgs) { args.Answer.GpuEvidence = [][]byte{{0x01}} }, check: EnclaveVerifyCheckForm, cause: ErrEnclaveFormHeld},
			{name: "an event log", edit: func(args *EnclaveVerifyArgs) { args.Answer.EventLog = []byte{0x01} }, check: EnclaveVerifyCheckForm, cause: ErrEnclaveFormHeld},
			{name: "a setup statement", edit: func(args *EnclaveVerifyArgs) { args.Answer.SetupStatement = &bridge.Signed{} }, check: EnclaveVerifyCheckForm, cause: ErrEnclaveFormHeld},
			{name: "a provider the policy does not list", edit: func(args *EnclaveVerifyArgs) { args.Approved.Provider, args.Provider = "unlisted", "unlisted" }, check: EnclaveVerifyCheckProvider, cause: ErrEnclaveProviderRefused},
			{name: "a provider without ur-enclave-v1", policy: func(world *testEnclaveVerifyWorld) func() {
				schemes := world.provider.Schemes
				world.provider.Schemes = []string{ComputePolicySchemeEnclaveSession}
				return func() { world.provider.Schemes = schemes }
			}, check: EnclaveVerifyCheckProvider, cause: ErrEnclaveProviderRefused},
			{name: "an image version the policy does not pin", edit: func(args *EnclaveVerifyArgs) {
				args.Bootstrap = testEnclaveVerifyBootstrap(t, func(args *EnclaveBootstrapArgs) { args.ImageVersion = "2027.9.9" })
			}, check: EnclaveVerifyCheckImage, cause: ErrEnclaveProviderRefused},
			{name: "a payload root hash not the policy's", edit: func(args *EnclaveVerifyArgs) {
				args.Bootstrap = testEnclaveVerifyBootstrap(t, func(args *EnclaveBootstrapArgs) { args.PayloadRootSha256 = bytes.Repeat([]byte{0x5e}, 32) })
			}, check: EnclaveVerifyCheckImage, cause: ErrEnclaveProviderRefused},
			{name: "a profile naming a held form", policy: func(world *testEnclaveVerifyWorld) func() {
				world.profile.Replayed = []*ComputePolicyReplayed{{Register: "rtmr3", Events: []string{hex.EncodeToString(bytes.Repeat([]byte{0x31}, 48))}}}
				return func() { world.profile.Replayed = nil }
			}, check: EnclaveVerifyCheckImage, cause: ErrEnclaveFormHeld},
			{name: "another image's profile matched", policy: func(world *testEnclaveVerifyWorld) func() {
				// the evidence's measurements now match only a profile of another version, listed first
				other := *world.profile
				other.Id, other.GuestVersion = world.profile.Id+"-older", "2026.12.1"
				profiles := world.provider.Profiles
				own := *world.profile
				own.Id = world.profile.Id + "-own"
				if cpu == ComputePolicyCpuTdx {
					own.Mrtd = hex.EncodeToString(bytes.Repeat([]byte{0x19}, 48))
				} else {
					own.Measurement = hex.EncodeToString(bytes.Repeat([]byte{0x19}, 48))
				}
				world.provider.Profiles = []*ComputePolicyProfile{&other, &own}
				return func() { world.provider.Profiles = profiles }
			}, check: EnclaveVerifyCheckImage, cause: ErrEnclaveProviderRefused},
			{name: "report data for another nonce", edit: func(args *EnclaveVerifyArgs) { args.Answer.Evidence = forOtherNonce }, check: EnclaveVerifyCheckAttest, attest: AttestTeeCheckBinding},
			{name: "report data for the next incarnation's B", edit: func(args *EnclaveVerifyArgs) { args.Answer.Evidence = forNextBootstrap }, check: EnclaveVerifyCheckAttest, attest: AttestTeeCheckBinding},
			{name: "report data for other keys", edit: func(args *EnclaveVerifyArgs) { args.Answer.Evidence = forOtherKeys }, check: EnclaveVerifyCheckAttest, attest: AttestTeeCheckBinding},
			{name: "launch data, the second form", edit: func(args *EnclaveVerifyArgs) { args.Answer.Evidence = withLaunchData }, check: EnclaveVerifyCheckAttest, attest: AttestTeeCheckBinding},
			{name: "evidence that is no quote or report", edit: func(args *EnclaveVerifyArgs) { args.Answer.Evidence = []byte("no quote") }, check: EnclaveVerifyCheckAttest, attest: AttestTeeCheckFormat},
		}
		for _, c := range cases {
			args := world.args(good)
			if c.edit != nil {
				c.edit(args)
			}
			restore := func() {}
			if c.policy != nil {
				restore = c.policy(world)
			}
			verified, err := world.verifier.Verify(context.Background(), args)
			restore()
			if verified != nil || !errors.Is(err, ErrEnclaveEvidenceRefused) || EnclaveVerifyCheckOf(err) != c.check {
				t.Errorf("%s %s: %v, %v", cpu, c.name, verified, err)
				continue
			}
			if c.attest != "" && !slices.Equal(AttestChecksOf(err), []string{c.attest}) {
				t.Errorf("%s %s: ATTEST's checks %v (%v)", cpu, c.name, AttestChecksOf(err), err)
			}
			if c.cause != nil && !errors.Is(err, c.cause) {
				t.Errorf("%s %s: %v is not %v", cpu, c.name, err, c.cause)
			}
			if world.attest.Passes().Len() != 0 {
				t.Errorf("%s %s: a pass is kept", cpu, c.name)
			}
			codes, fields := world.events.last()
			if len(codes) == 0 || codes[len(codes)-1] != SupportLogCodeEnclaveEvidenceRefused || len(fields) != 1 ||
				fields[0].number != supportLogFieldNumberEnclaveVerifyCheck || fields[0].value != uint64(enclaveVerifySupportCheck(c.check)) {
				t.Errorf("%s %s: logged %v %v", cpu, c.name, codes, fields)
			}
		}

		// the unchanged evidence passes once, and its nonce is spent
		if _, err := world.verifier.Verify(context.Background(), world.args(good)); err != nil {
			t.Fatalf("%s: the positive control: %v", cpu, err)
		}
		if verified, err := world.verifier.Verify(context.Background(), world.args(good)); verified != nil || EnclaveVerifyCheckOf(err) != EnclaveVerifyCheckNonce {
			t.Errorf("%s: a spent nonce: %v, %v", cpu, verified, err)
		}
	}
}

// Cathedral as offered gives no per-enclave evidence (QD-1632): its incarnations answer ErrEnclaveUnattested, which is
// no refusal of evidence, before anything is read; its rules say so; and the answer is logged as unattested.
func TestEnclaveCathedralIsUnattested(t *testing.T) {
	world := newTestEnclaveVerifyWorld(t, ComputePolicyCpuTdx)
	args := world.args(world.evidence(world.nonce, world.bootstrap, world.keys, nil))
	args.Approved.Provider, args.Provider = EnclaveProviderCathedral, EnclaveProviderCathedral
	verified, err := world.verifier.Verify(context.Background(), args)
	if verified != nil || !errors.Is(err, ErrEnclaveUnattested) || errors.Is(err, ErrEnclaveEvidenceRefused) {
		t.Errorf("cathedral: %v, %v", verified, err)
	}
	if codes, _ := world.events.last(); !slices.Equal(codes, []SupportLogCode{SupportLogCodeEnclaveEvidenceUnattested}) {
		t.Errorf("logged %v", codes)
	}
	rules, err := NewEnclaveProviderRules(nil, EnclaveProviderCathedral, testAttestNow)
	if err != nil || !rules.Unattested || rules.LaunchData {
		t.Fatalf("cathedral's rules %+v, %v", rules, err)
	}
	if _, err := rules.Image(world.parsed.GetImageVersion()); !errors.Is(err, ErrEnclaveUnattested) {
		t.Errorf("cathedral's image: %v", err)
	}
	if err := rules.CheckProfile(world.profile, world.parsed); !errors.Is(err, ErrEnclaveUnattested) {
		t.Errorf("cathedral's profile: %v", err)
	}
	// a Cathedral approval for another provider's evidence is still the approval's refusal
	args.Provider = world.provider.Id
	if _, err := world.verifier.Verify(context.Background(), args); EnclaveVerifyCheckOf(err) != EnclaveVerifyCheckApproval {
		t.Errorf("another provider under a Cathedral approval: %v", err)
	}
}

// One rules vector (testdata/enclave/verify/rules.json): a provider's profiles, what form each names, and which image
// versions come out pinned and to which root, or which refusal Image answers.
type testEnclaveRulesVector struct {
	Name     string                  `json:"name"`
	Profiles []*ComputePolicyProfile `json:"profiles"`
	Revoked  []string                `json:"revoked"`
	Forms    []string                `json:"forms"`
	Images   []struct {
		Version string   `json:"version"`
		Root    string   `json:"root"`
		Cpus    []string `json:"cpus"`
	} `json:"images"`
	Refused []struct {
		Version string `json:"version"`
		Held    bool   `json:"held"`
	} `json:"refused"`
}

// EnclaveProviderRules reads the first form alone (QD-1634): each vector's profiles name the forms it lists, its
// current first-form images come out pinned to their roots for the CPU types measured, in the provider's order, and a
// version no current first-form profile pins, or pins with two roots, is refused, a held form's named as held.
func TestEnclaveProviderRulesVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "enclave", "verify", "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	vectors := []*testEnclaveRulesVector{}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) == 0 {
		t.Fatal("no vectors")
	}
	now := time.UnixMilli(1_800_000_000_000)
	for _, vector := range vectors {
		policy := &ComputePolicy{
			Providers: []*ComputePolicyProvider{{
				Id:       "testtee",
				Cpus:     []string{ComputePolicyCpuTdx, ComputePolicyCpuSnp},
				Schemes:  []string{ComputePolicySchemeEnclave},
				Label:    ComputeLabelA1,
				Profiles: vector.Profiles,
			}},
			Revoked: ComputePolicyRevoked{Profiles: vector.Revoked},
		}
		forms := []string{}
		for _, profile := range vector.Profiles {
			forms = append(forms, string(EnclaveProfileForm(profile)))
		}
		if !slices.Equal(forms, vector.Forms) {
			t.Errorf("%s: forms %q, want %q", vector.Name, forms, vector.Forms)
		}
		rules, err := NewEnclaveProviderRules(policy, "testtee", now)
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		if rules.LaunchData || rules.Unattested {
			t.Errorf("%s: launch data or unattested", vector.Name)
		}
		if len(rules.Images) != len(vector.Images) {
			t.Errorf("%s: %d images, want %d", vector.Name, len(rules.Images), len(vector.Images))
		}
		for _, want := range vector.Images {
			image, err := rules.Image(want.Version)
			if err != nil || hex.EncodeToString(image.PayloadRootSha256) != want.Root || !slices.Equal(image.Cpus, want.Cpus) {
				t.Errorf("%s: image %s: %+v, %v", vector.Name, want.Version, image, err)
			}
		}
		for _, refused := range vector.Refused {
			image, err := rules.Image(refused.Version)
			if image != nil || !errors.Is(err, ErrEnclaveProviderRefused) || errors.Is(err, ErrEnclaveFormHeld) != refused.Held {
				t.Errorf("%s: version %s: %+v, %v", vector.Name, refused.Version, image, err)
			}
		}
	}
	// a provider the policy lists without ur-enclave-v1, and one it does not list, have no rules
	policy := &ComputePolicy{Providers: []*ComputePolicyProvider{{Id: "testtee", Cpus: []string{ComputePolicyCpuTdx}, Schemes: []string{ComputePolicySchemeChutesE2e}}}}
	for _, providerId := range []string{"testtee", "unlisted", ""} {
		if rules, err := NewEnclaveProviderRules(policy, providerId, now); rules != nil || !errors.Is(err, ErrEnclaveProviderRefused) {
			t.Errorf("provider %q: %+v, %v", providerId, rules, err)
		}
	}
	if rules, err := NewEnclaveProviderRules(nil, "testtee", now); rules != nil || !errors.Is(err, ErrEnclaveProviderRefused) {
		t.Errorf("no policy: %+v, %v", rules, err)
	}
}

// A profile of another provider, and one naming no image or a held form, is no profile CheckProfile passes, even when
// its version and root are B's.
func TestEnclaveProviderRulesCheckProfile(t *testing.T) {
	world := newTestEnclaveVerifyWorld(t, ComputePolicyCpuSnp)
	rules, err := NewEnclaveProviderRules(world.policy, world.provider.Id, testAttestNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := rules.CheckProfile(world.profile, world.parsed); err != nil {
		t.Fatalf("the world's own profile: %v", err)
	}
	copied := *world.profile
	noRoot := *world.profile
	noRoot.PayloadRootSha256 = ""
	held := *world.profile
	held.Replayed = []*ComputePolicyReplayed{{Register: "pcr15", Events: []string{hex.EncodeToString(bytes.Repeat([]byte{0x31}, 32))}}}
	for _, c := range []struct {
		name    string
		profile *ComputePolicyProfile
		held    bool
	}{
		{name: "a copy no entry of the provider holds", profile: &copied},
		{name: "no payload root hash", profile: &noRoot},
		{name: "a held form", profile: &held, held: true},
		{name: "none", profile: nil},
	} {
		if c.profile != nil && c.profile != &copied {
			world.provider.Profiles = append(world.provider.Profiles, c.profile)
		}
		err := rules.CheckProfile(c.profile, world.parsed)
		if !errors.Is(err, ErrEnclaveProviderRefused) || errors.Is(err, ErrEnclaveFormHeld) != c.held {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
