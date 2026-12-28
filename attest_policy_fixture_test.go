//go:build !ios_extension && !sidecar_http

// The compute policy's test keys and vectors (ATTEST-M11-01): test release keys of both kinds from a fixed seed, with
// salts from a fixed stream and ML-DSA signatures of the deterministic kind, so each signature in
// testdata/attest/policy/ repeats byte for byte. TestComputePolicyVectorsAreCurrent holds the committed files to what
// these make; SIDECAR_WRITE_ATTEST_VECTORS=1 rewrites them, as after the format changes before it freezes. No build
// trusts any of these keys: its verifier pins the release's alone.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/connect/releasesig"
)

// The instant the vectors are signed and judged at: before policy.json's not_after, and after its disclosures took
// effect.
var testAttestNow = time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)

const (
	testAttestVectorDirectory         = "testdata/attest/policy"
	testAttestWriteVectorsEnvironment = "SIDECAR_WRITE_ATTEST_VECTORS"
)

// The committed vectors, in the test binary, so that one run away from its sources reads them too.
//
//go:embed testdata/attest/policy
var testAttestVectorFileSystem embed.FS

// A deterministic stream: SHA-256 of label and a counter, block after block.
type testAttestStream struct {
	label   string
	counter uint64
	buffer  []byte
}

func (self *testAttestStream) Read(out []byte) (int, error) {
	for len(self.buffer) < len(out) {
		block := sha256.New()
		block.Write([]byte(self.label))
		binary.Write(block, binary.BigEndian, self.counter)
		self.counter += 1
		self.buffer = block.Sum(self.buffer)
	}
	count := copy(out, self.buffer)
	self.buffer = self.buffer[count:]
	return count, nil
}

// A stream that repeats for label.
func testAttestRandom(label string) io.Reader {
	return &testAttestStream{label: "urnetwork-sidecar test attest stream " + label}
}

// byteCount bytes in lowercase hex that stand in a test for a hash, a measurement or an id somebody measured, the same
// for label every run. The pipeline can't tell them from real ones, which is why no file of the tests writes one down:
// what is written down here, anybody can copy into a change set, and the pipeline refuses those (attest_policy_build_values.go).
func testAttestMeasured(label string, byteCount int) string {
	value := make([]byte, byteCount)
	// the stream never ends and never fails
	io.ReadFull(testAttestRandom("measured "+label), value)
	return hex.EncodeToString(value)
}

// The policy after previous with changes applied as the pipeline applies them, 7 days long from at, which staging and
// production both take, and held to none of the pipeline's checks: for a test of what a device does with a newer policy
// over the vectors' own values, which the pipeline signs for nobody, and of a document made outside the pipeline.
func testAttestVectorNext(t testing.TB, previous *ComputePolicy, changes *ComputePolicyChangeSet, at time.Time) []byte {
	t.Helper()
	policy, err := computePolicyJsonCopy(previous)
	if err != nil {
		t.Fatal(err)
	}
	policy.Version, policy.NotAfterMs = previous.Version+1, at.Add(DefaultAttestSettings().StagingPolicyLifetime).UnixMilli()
	if _, err := NewComputePolicyBuilder(nil).apply(policy, previous, changes, at); err != nil {
		t.Fatal(err)
	}
	document, err := computePolicyCanonical(policy)
	if err != nil {
		t.Fatal(err)
	}
	return document
}

// Keys of both kinds from label, the same every run.
func testAttestKey(t testing.TB, label string) *ComputePolicySigningKeys {
	t.Helper()
	keys, err := NewComputePolicySigningKeys(sha256.Sum256([]byte("urnetwork-sidecar test attest key " + label)))
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

// An operator's Ed25519 key from label, the same every run.
func testAttestOperatorKey(t testing.TB, label string) ssh.Signer {
	t.Helper()
	seed := sha256.Sum256([]byte("urnetwork-sidecar test attest key " + label))
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// The test keys: the release's, the build machine's, and a pair no build pins.
type testAttestKeys struct {
	release      *ComputePolicySigningKeys
	builder      *ComputePolicySigningKeys
	otherRelease *ComputePolicySigningKeys
}

func newTestAttestKeys(t testing.TB) *testAttestKeys {
	t.Helper()
	builder := testAttestKey(t, "builder")
	builder.MlDsa87Context = ComputePolicyBuilderContext
	return &testAttestKeys{release: testAttestKey(t, "release"), builder: builder, otherRelease: testAttestKey(t, "other release")}
}

// The test release keys, as a builder pins them.
func (self *testAttestKeys) releaseKeys() *releasesig.Keys {
	keys := self.release.Public()
	return &keys
}

// A production build's verifier over the test keys of both signers.
func (self *testAttestKeys) verifierOfBoth() *ComputePolicyVerifier {
	return newComputePolicyVerifierOfBoth(DefaultAttestSettings(), self.release.Public(), self.builder.Public(), ComputePolicyNamespace, false)
}

// A verifier that pins the test release keys, as a production build (staging false) or a staging one.
func (self *testAttestKeys) verifier(staging bool) *ComputePolicyVerifier {
	namespace := ComputePolicyNamespace
	if staging {
		namespace = ComputePolicyStagingNamespace
	}
	return newComputePolicyVerifier(DefaultAttestSettings(), self.release.Public(), namespace, staging)
}

// A signature over message by both of keys under namespace, made at signedAt.
func testAttestSignAt(t testing.TB, keys *ComputePolicySigningKeys, namespace string, message []byte, signedAt time.Time) []byte {
	t.Helper()
	signatures, err := keys.Sign(testAttestRandom("sign"), namespace, signedAt, message)
	if err != nil {
		t.Fatal(err)
	}
	return signatures[0]
}

// The same, made at testAttestNow.
func testAttestSign(t testing.TB, keys *ComputePolicySigningKeys, namespace string, message []byte) []byte {
	t.Helper()
	return testAttestSignAt(t, keys, namespace, message, testAttestNow)
}

// text's signature with its lines of kind name left out.
func testAttestWithoutKind(t testing.TB, signature []byte, name string) []byte {
	t.Helper()
	kept := []string{}
	for _, line := range strings.SplitAfter(string(signature), "\n") {
		if !strings.HasPrefix(line, name+" ") {
			kept = append(kept, line)
		}
	}
	without := []byte(strings.Join(kept, ""))
	if bytes.Equal(without, signature) {
		t.Fatalf("the signature has no %s line", name)
	}
	return without
}

// policy.json, the vector document.
func testAttestPolicyDocument(t testing.TB) []byte {
	t.Helper()
	return testAttestVector(t, "policy.json")
}

// The vector document at version, its version line rewritten.
func testAttestPolicyVersion(t testing.TB, version int) []byte {
	t.Helper()
	document := testAttestPolicyDocument(t)
	rewritten := bytes.Replace(document, []byte(`"version": 3,`), []byte(`"version": `+strconv.Itoa(version)+`,`), 1)
	if bytes.Equal(rewritten, document) && version != 3 {
		t.Fatal("policy.json has no version line to rewrite")
	}
	return rewritten
}

// The vector document with old replaced by replacement once, which must be there.
func testAttestPolicyEdit(t testing.TB, old string, replacement string) []byte {
	t.Helper()
	document := testAttestPolicyDocument(t)
	if !bytes.Contains(document, []byte(old)) {
		t.Fatalf("policy.json does not hold %q", old)
	}
	return bytes.Replace(document, []byte(old), []byte(replacement), 1)
}

// A release's SHA256SUMS.
var testAttestSha256sums = []byte("0000000000000000000000000000000000000000000000000000000000000000  ur-test-linux-amd64.tar.gz\n")

// Every vector file but policy.json, by name, as the keys make them: signatures over policy.json, and a release's
// SHA256SUMS with its two signature files by the same keys, and an operator's signature over it.
func testAttestVectorFiles(t testing.TB) map[string][]byte {
	t.Helper()
	keys := newTestAttestKeys(t)
	document := testAttestPolicyDocument(t)
	good := testAttestSign(t, keys.release, ComputePolicyNamespace, document)
	sumsLines, err := keys.release.SignLines(testAttestSha256sums)
	if err != nil {
		t.Fatal(err)
	}
	operatorSignature, err := ComputeSshsigSign(testAttestRandom("sign"), testAttestOperatorKey(t, "operator"), computeReleaseNamespace, testAttestSha256sums)
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{
		"policy.json.sig":            good,
		"policy.json.staging.sig":    testAttestSign(t, keys.release, ComputePolicyStagingNamespace, document),
		"policy.json.builder.sig":    testAttestSign(t, keys.builder, ComputePolicyNamespace, document),
		"policy.json.other-keys.sig": testAttestSign(t, keys.otherRelease, ComputePolicyNamespace, document),
		"policy.json.old.sig":        testAttestSignAt(t, keys.release, ComputePolicyNamespace, document, testAttestNow.AddDate(-2, 0, 0)),
		"policy.json.ahead.sig":      testAttestSignAt(t, keys.release, ComputePolicyNamespace, document, testAttestNow.AddDate(0, 1, 0)),
		"policy.json.ed25519.sig":    testAttestWithoutKind(t, good, releasesig.MlDsa87Name),
		"policy.json.ml-dsa-87.sig":  testAttestWithoutKind(t, good, releasesig.Ed25519Name),
		"SHA256SUMS":                 testAttestSha256sums,
		"SHA256SUMS.sigs":            releasesig.RenderSigs(sumsLines),
		"SHA256SUMS.operator.sig":    operatorSignature,
	}
}

// A committed vector file.
func testAttestVector(t testing.TB, name string) []byte {
	t.Helper()
	data, err := testAttestVectorFileSystem.ReadFile(testAttestVectorDirectory + "/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The committed vectors are what the keys make, so a test reading one reads what this file would make, and a reviewer
// sees a change of the format in them. SIDECAR_WRITE_ATTEST_VECTORS=1 rewrites them.
func TestComputePolicyVectorsAreCurrent(t *testing.T) {
	files := testAttestVectorFiles(t)
	if os.Getenv(testAttestWriteVectorsEnvironment) != "" {
		for name, data := range files {
			if err := os.WriteFile(filepath.Join(testAttestVectorDirectory, name), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	for name, data := range files {
		committed, err := testAttestVectorFileSystem.ReadFile(testAttestVectorDirectory + "/" + name)
		if err != nil {
			t.Errorf("%s: %v (rewrite with %s=1)", name, err, testAttestWriteVectorsEnvironment)
			continue
		}
		if !bytes.Equal(committed, data) {
			t.Errorf("%s differs from what the test keys make (rewrite with %s=1)", name, testAttestWriteVectorsEnvironment)
		}
	}
}
