//go:build !ios_extension && !sidecar_http

// The verifier against testdata/attest/policy/'s vectors (ATTEST-M11-01): the good policy, then each refusal
// attest_policy_verify.go's list names, each in its own test, each refused for its own reason.

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/connect/releasesig"
)

// The vector's signature, verified at testAttestNow by a production build's verifier over the test release keys.
func testAttestVerify(t *testing.T, signatureName string, staging bool) (*ComputePolicy, error) {
	t.Helper()
	return newTestAttestKeys(t).verifier(staging).Verify(testAttestPolicyDocument(t), testAttestVector(t, signatureName), testAttestNow)
}

// A refusal for want's reason, wrapped in ErrComputePolicyRefused.
func testAttestWantRefused(t *testing.T, policy *ComputePolicy, err error, want error) {
	t.Helper()
	if policy != nil || !errors.Is(err, ErrComputePolicyRefused) || !errors.Is(err, want) {
		t.Fatalf("got %v, %v; want a refusal for %v", policy, err, want)
	}
}

// policy.json under both release keys' signature verifies, and parses to what the document says.
func TestComputePolicyVerifies(t *testing.T) {
	policy, err := testAttestVerify(t, "policy.json.sig", false)
	if err != nil {
		t.Fatal(err)
	}
	if policy.Version != 3 || policy.NotAfterMs != 1801440000000 || !policy.Current(testAttestNow) {
		t.Errorf("version %d, not_after %d, current %t", policy.Version, policy.NotAfterMs, policy.Current(testAttestNow))
	}
	if !bytes.Equal(policy.Document(), testAttestPolicyDocument(t)) || !bytes.Equal(policy.Signature(), testAttestVector(t, "policy.json.sig")) {
		t.Error("the policy does not hold the bytes verified")
	}
	keys := newTestAttestKeys(t).releaseKeys()
	want := ComputePolicySigner{
		Ed25519KeyId: releasesig.KeyId(releasesig.Ed25519Name, keys.Ed25519[0]),
		MlDsa87KeyId: releasesig.KeyId(releasesig.MlDsa87Name, keys.MlDsa87[0].Bytes()),
		SignedAt:     testAttestNow,
		Namespace:    ComputePolicyNamespace,
	}
	if signer := policy.Signer(); signer != want {
		t.Errorf("signer %+v, want %+v", signer, want)
	}
	tee := policy.Provider("teetest")
	if tee == nil || tee.Label != ComputeLabelAp || tee.ProviderModelId("test-model-27b") != "chute-test-0001" || tee.Profile("teetest-2026.11.1") == nil {
		t.Errorf("teetest's line %+v", tee)
	}
	direct := policy.DirectProvider("directtest")
	if direct == nil || direct.Model("test-model-35b") == nil || !direct.Model("test-model-35b").ZeroRetention {
		t.Errorf("directtest's line %+v", direct)
	}
	if !policy.LimitedUse("teetest", "test-model-27b") || !policy.LimitedUse("directtest", "test-model-35b") || policy.LimitedUse("directtest", "other") {
		t.Error("limited_use does not read as one list over every provider's models")
	}
	if !policy.ProfileRevoked("teetest-2026.10.1") || policy.ProfileRevoked("teetest-2026.11.1") || !policy.GpuSerialRevoked("TEST-GPU-0001") ||
		!policy.ChipRevoked(ComputePolicyChipAmdChipId, policy.Revoked.Chips[0].Id) {
		t.Error("the revoked line does not read as written")
	}
}

// The staging policy's signature, by the same keys, never passes in a production build, nor the reverse.
func TestComputePolicyRefusesAnotherNamespace(t *testing.T) {
	policy, err := testAttestVerify(t, "policy.json.staging.sig", false)
	testAttestWantRefused(t, policy, err, errComputePolicyNamespace)
	if _, err := testAttestVerify(t, "policy.json.staging.sig", true); err != nil {
		t.Errorf("a staging build refused the staging policy: %v", err)
	}
	policy, err = testAttestVerify(t, "policy.json.sig", true)
	testAttestWantRefused(t, policy, err, errComputePolicyNamespace)
	// the namespace line changed after signing: the keys signed other bytes
	renamed := bytes.Replace(testAttestVector(t, "policy.json.staging.sig"), []byte(ComputePolicyStagingNamespace), []byte(ComputePolicyNamespace), 1)
	policy, err = newTestAttestKeys(t).verifier(false).Verify(testAttestPolicyDocument(t), renamed, testAttestNow)
	testAttestWantRefused(t, policy, err, errComputePolicySignature)
}

// One key's signature alone is refused, whichever it is, and so are both by keys no build pins.
func TestComputePolicyRefusesOneSignatureOrOtherKeys(t *testing.T) {
	for _, name := range []string{"policy.json.ed25519.sig", "policy.json.ml-dsa-87.sig", "policy.json.other-keys.sig"} {
		policy, err := testAttestVerify(t, name, false)
		testAttestWantRefused(t, policy, err, errComputePolicySignature)
	}
	// one good signature beside another key's: both must be by pinned keys
	keys := newTestAttestKeys(t)
	document := testAttestPolicyDocument(t)
	mixed := &ComputePolicySigningKeys{Ed25519: keys.release.Ed25519, MlDsa87: keys.otherRelease.MlDsa87}
	policy, err := keys.verifier(false).Verify(document, testAttestSign(t, mixed, ComputePolicyNamespace, document), testAttestNow)
	testAttestWantRefused(t, policy, err, errComputePolicySignature)
}

// A build pins a spare of each kind: any pinned Ed25519 key with any pinned ML-DSA-87 key passes, so a lost key's
// spare signs with no new release.
func TestComputePolicyTakesASpareKey(t *testing.T) {
	keys := newTestAttestKeys(t)
	daily, spare := keys.release.Public(), keys.otherRelease.Public()
	verifier := newComputePolicyVerifier(DefaultAttestSettings(), releasesig.Keys{
		Ed25519: slices.Concat(daily.Ed25519, spare.Ed25519),
		MlDsa87: slices.Concat(daily.MlDsa87, spare.MlDsa87),
	}, ComputePolicyNamespace, false)
	document := testAttestPolicyDocument(t)
	for name, signing := range map[string]*ComputePolicySigningKeys{
		"both daily keys":   keys.release,
		"both spares":       keys.otherRelease,
		"the Ed25519 spare": {Ed25519: keys.otherRelease.Ed25519, MlDsa87: keys.release.MlDsa87},
		"the ML-DSA spare":  {Ed25519: keys.release.Ed25519, MlDsa87: keys.otherRelease.MlDsa87},
	} {
		if _, err := verifier.Verify(document, testAttestSign(t, signing, ComputePolicyNamespace, document), testAttestNow); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A signature is good for a year from its signing and no longer, and one made later than the device's clock says is
// taken only within the allowance.
func TestComputePolicyRefusesSignaturePastAYearOrAhead(t *testing.T) {
	policy, err := testAttestVerify(t, "policy.json.old.sig", false)
	testAttestWantRefused(t, policy, err, errComputePolicyValidity)
	policy, err = testAttestVerify(t, "policy.json.ahead.sig", false)
	testAttestWantRefused(t, policy, err, errComputePolicyValidity)

	verifier := newTestAttestKeys(t).verifier(false)
	document, signature := testAttestPolicyDocument(t), testAttestVector(t, "policy.json.sig")
	settings := DefaultAttestSettings()
	for _, c := range []struct {
		now   time.Time
		taken bool
	}{
		{now: testAttestNow.Add(-settings.SignatureClockAllowance), taken: true},
		{now: testAttestNow.Add(-settings.SignatureClockAllowance - time.Second)},
		{now: testAttestNow.Add(settings.SignatureMaxAge - time.Second), taken: true},
		{now: testAttestNow.Add(settings.SignatureMaxAge)},
	} {
		_, err := verifier.Verify(document, signature, c.now)
		if c.taken && err != nil || !c.taken && !errors.Is(err, errComputePolicyValidity) {
			t.Errorf("at %s: %v", c.now, err)
		}
	}
	// the date changed after signing: the keys signed other bytes
	dated := bytes.Replace(testAttestVector(t, "policy.json.old.sig"), []byte("signed 2024-"), []byte("signed 2026-"), 1)
	policy, err = verifier.Verify(document, dated, testAttestNow)
	testAttestWantRefused(t, policy, err, errComputePolicySignature)
}

// A policy that ends more than 90 days after its signing is refused, though both keys signed it.
func TestComputePolicyRefusesLifetimePastItsSigning(t *testing.T) {
	keys := newTestAttestKeys(t)
	document := testAttestPolicyDocument(t)
	notAfter := time.UnixMilli(1801440000000)
	lifetime := DefaultAttestSettings().PolicyMaxLifetime
	sign := func(signedAt time.Time) []byte {
		return testAttestSignAt(t, keys.release, ComputePolicyNamespace, document, signedAt)
	}
	if _, err := keys.verifier(false).Verify(document, sign(notAfter.Add(-lifetime)), testAttestNow); err != nil {
		t.Errorf("90 days: %v", err)
	}
	policy, err := keys.verifier(false).Verify(document, sign(notAfter.Add(-lifetime-time.Second)), testAttestNow)
	testAttestWantRefused(t, policy, err, errComputePolicyLifetime)
}

// A release's signature, by the same two keys, never passes for a policy's, nor a policy's for a release's, whichever
// bytes it is shown with.
func TestComputePolicyAndReleaseSignaturesNeverPassForEachOther(t *testing.T) {
	keys := newTestAttestKeys(t)
	verifier := keys.verifier(false)
	sums, sumsSignatures := testAttestVector(t, "SHA256SUMS"), testAttestVector(t, "SHA256SUMS.sigs")
	document, signature := testAttestPolicyDocument(t), testAttestVector(t, "policy.json.sig")
	for _, message := range [][]byte{sums, document} {
		if policy, err := verifier.Verify(message, sumsSignatures, testAttestNow); policy != nil || !errors.Is(err, errComputePolicySignatureText) {
			t.Errorf("a release's signature as a policy's: %v, %v", policy, err)
		}
	}
	// the release's own check: what the keys signed for a policy, given as a SHA256SUMS
	policySignature, err := parseComputePolicySignature(signature)
	if err != nil {
		t.Fatal(err)
	}
	// both signatures are good over the statement's bytes, which list no file
	fileName := "ur-2026.12.1-1.tar.gz"
	verdict, err := releasesig.Check(releasesig.Policy{State: releasesig.State2}, *keys.releaseKeys(), releasesig.Release{
		Version:    "2026.12.1-1",
		Sha256Sums: policySignature.signed,
		Sigs:       releasesig.RenderSigs(policySignature.sigLines),
	}, fileName)
	if err == nil || !strings.Contains(err.Error(), "has no line for "+fileName) {
		t.Errorf("a policy's statement as a SHA256SUMS: %+v, %v", verdict, err)
	}
}

// The policy's good signature presented over other bytes: SHA256SUMS's, and the policy with one byte changed.
func TestComputePolicyRefusesSignatureOverOtherBytes(t *testing.T) {
	verifier := newTestAttestKeys(t).verifier(false)
	signature := testAttestVector(t, "policy.json.sig")
	policy, err := verifier.Verify(testAttestVector(t, "SHA256SUMS"), signature, testAttestNow)
	testAttestWantRefused(t, policy, err, errComputePolicyDocument)
	tampered := testAttestPolicyEdit(t, `"version": 3,`, `"version": 9,`)
	policy, err = verifier.Verify(tampered, signature, testAttestNow)
	testAttestWantRefused(t, policy, err, errComputePolicyDocument)
	// a line for the changed document added to the statement: the keys did not sign it
	parsed, err := parseComputePolicySignature(signature)
	if err != nil {
		t.Fatal(err)
	}
	parsed.statement.Documents = append(parsed.statement.Documents, computePolicyDocumentHash(parsed.salt, tampered))
	policy, err = verifier.Verify(tampered, parsed.statement.Signature(parsed.salt, parsed.sigLines), testAttestNow)
	testAttestWantRefused(t, policy, err, errComputePolicySignature)
}

// One sitting's statement covers several documents, each under its own salt: every signature verifies its own document
// and no other, and no document's bare hash is in the text. Its time is rounded up to a whole second.
func TestComputePolicyStatementCoversEachDocumentAlone(t *testing.T) {
	keys := newTestAttestKeys(t)
	documents := [][]byte{testAttestPolicyVersion(t, 4), testAttestPolicyVersion(t, 5), testAttestPolicyVersion(t, 5)}
	signatures, err := keys.release.Sign(testAttestRandom("sitting"), ComputePolicyNamespace, testAttestNow.Add(-time.Millisecond), documents...)
	if err != nil {
		t.Fatal(err)
	}
	verifier := keys.verifier(false)
	for i, document := range documents {
		policy, err := verifier.Verify(document, signatures[i], testAttestNow)
		if err != nil || !policy.Signer().SignedAt.Equal(testAttestNow) {
			t.Errorf("document %d: %v", i, err)
		}
	}
	policy, err := verifier.Verify(documents[0], signatures[1], testAttestNow)
	testAttestWantRefused(t, policy, err, errComputePolicyDocument)
	parsed, err := parseComputePolicySignature(signatures[1])
	if err != nil {
		t.Fatal(err)
	}
	if hashes := parsed.statement.Documents; hashes[1] == hashes[2] {
		t.Error("two equal documents have one line's hash, so the salts are the same")
	}
	if slices.Contains(parsed.statement.Documents, computePolicyDocumentHash(nil, documents[0])) {
		t.Error("the statement holds a document's bare hash")
	}
}

// This build pins the app releases' keys, so no policy the test keys signed passes; a verifier with no key of either
// kind refuses every one. A production build takes the production namespace alone, and a sidecar_compute_staging build
// the staging one.
func TestComputePolicyBuildPinsTheReleaseKeys(t *testing.T) {
	verifier := NewComputePolicyVerifier(DefaultAttestSettings())
	want := ComputePolicyNamespace
	name := "policy.json.sig"
	if computePolicyStagingBuild {
		want, name = ComputePolicyStagingNamespace, "policy.json.staging.sig"
	}
	if verifier.Namespace() != want || verifier.Staging() != computePolicyStagingBuild {
		t.Errorf("this build verifies %q, staging %t", verifier.Namespace(), verifier.Staging())
	}
	if len(verifier.releaseKeys.Ed25519) != len(releasesig.ReleaseKeys.Ed25519) || len(verifier.releaseKeys.MlDsa87) != len(releasesig.ReleaseKeys.MlDsa87) ||
		len(verifier.releaseKeys.Ed25519) == 0 || len(verifier.releaseKeys.MlDsa87) == 0 {
		t.Errorf("this build pins %d and %d keys", len(verifier.releaseKeys.Ed25519), len(verifier.releaseKeys.MlDsa87))
	}
	policy, err := verifier.Verify(testAttestPolicyDocument(t), testAttestVector(t, name), testAttestNow)
	testAttestWantRefused(t, policy, err, errComputePolicySignature)

	test := newTestAttestKeys(t).release.Public()
	for _, keys := range []releasesig.Keys{{}, {Ed25519: test.Ed25519}, {MlDsa87: test.MlDsa87}} {
		unpinned := newComputePolicyVerifier(DefaultAttestSettings(), keys, ComputePolicyNamespace, false)
		policy, err := unpinned.Verify(testAttestPolicyDocument(t), testAttestVector(t, "policy.json.sig"), testAttestNow)
		testAttestWantRefused(t, policy, err, errComputePolicyNoRoot)
	}
}

// A signature text that is not of the format's one spelling, in each way a line can differ.
func TestComputePolicyRefusesMalformedSignatures(t *testing.T) {
	verifier := newTestAttestKeys(t).verifier(false)
	good := string(testAttestVector(t, "policy.json.sig"))
	lines := strings.SplitAfter(good, "\n")
	replaced := func(old string, replacement string) string {
		t.Helper()
		if !strings.Contains(good, old) {
			t.Fatalf("the signature does not hold %q", old)
		}
		return strings.Replace(good, old, replacement, 1)
	}
	without := func(prefix string) string {
		return strings.Join(slices.DeleteFunc(slices.Clone(lines), func(line string) bool { return strings.HasPrefix(line, prefix) }), "")
	}
	hash := strings.TrimSuffix(strings.TrimPrefix(lines[3], "document "), "\n")
	cases := map[string]string{
		"empty":               "",
		"crlf":                strings.ReplaceAll(good, "\n", "\r\n"),
		"bytes before":        "x" + good,
		"a blank line before": "\n" + good,
		"bytes after":         good + "x",
		"another version":     replaced("ur-compute-policy-signature 1\n", "ur-compute-policy-signature 2\n"),
		"no first line":       without("ur-compute-policy-signature"),
		"no namespace":        without("namespace "),
		"no time":             without("signed "),
		"another time zone":   replaced("T00:00:00Z", "T00:00:00+00:00"),
		"a part of a second":  replaced("T00:00:00Z", "T00:00:00.5Z"),
		"no document":         without("document "),
		"an upper case hash":  replaced(hash, strings.ToUpper(hash)),
		"a short hash":        replaced(hash, hash[2:]),
		"two spaces":          replaced("document ", "document  "),
		"a comment":           replaced("salt ", "# salt\nsalt "),
		"no salt":             without("salt "),
		"a short salt":        replaced("salt ", "salt 00\nsalt "),
		"no keys' lines":      good[:strings.Index(good, "urnetwork-signatures 1")],
		"a cut signature":     good[:len(good)-20],
		"the old SSH form":    "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n",
		"the statement twice": good[:strings.Index(good, "salt ")] + good,
	}
	for name, signature := range cases {
		policy, err := verifier.Verify(testAttestPolicyDocument(t), []byte(signature), testAttestNow)
		if policy != nil || !errors.Is(err, ErrComputePolicyRefused) {
			t.Errorf("%s: %v, %v", name, policy, err)
		}
	}
}

// The sizes bound the work before anything is parsed.
func TestComputePolicyRefusesOversizeInputs(t *testing.T) {
	keys := newTestAttestKeys(t)
	settings := DefaultAttestSettings()
	document := testAttestPolicyDocument(t)
	signature := testAttestVector(t, "policy.json.sig")
	settings.PolicyMaxByteCount = len(document) - 1
	verifier := newComputePolicyVerifier(settings, keys.release.Public(), ComputePolicyNamespace, false)
	policy, err := verifier.Verify(document, signature, testAttestNow)
	testAttestWantRefused(t, policy, err, errComputePolicyTooLarge)
	settings = DefaultAttestSettings()
	settings.SignatureMaxByteCount = len(signature) - 1
	verifier = newComputePolicyVerifier(settings, keys.release.Public(), ComputePolicyNamespace, false)
	policy, err = verifier.Verify(document, signature, testAttestNow)
	testAttestWantRefused(t, policy, err, errComputePolicyTooLarge)
}

// A sitting of a policy and a revocation's 36 tickets fits the default bounds.
func TestComputePolicySittingFitsItsBounds(t *testing.T) {
	documents := make([][]byte, 37)
	for i := range documents {
		documents[i] = []byte{byte(i)}
	}
	signatures, err := newTestAttestKeys(t).release.Sign(testAttestRandom("bounds"), ComputePolicyStagingNamespace, testAttestNow, documents...)
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultAttestSettings()
	if byteCount := len(signatures[0]); settings.SignatureMaxByteCount < byteCount || settings.TicketMaxByteCount < byteCount+200 {
		t.Errorf("a signature is %d bytes", byteCount)
	}
}

// An operator's signature the framing makes is the one ssh-keygen would: the armor round-trips through the parser to
// the same key, namespace and hash.
func TestComputeSshsigRoundTrips(t *testing.T) {
	signer := testAttestOperatorKey(t, "operator")
	armored, err := ComputeSshsigSign(testAttestRandom("sign"), signer, computeReleaseNamespace, []byte("message"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := computeSshsigParse(armored)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.namespace != computeReleaseNamespace || parsed.hashAlgorithm != computeSshsigHashSha512 ||
		ssh.FingerprintSHA256(parsed.publicKey) != ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Errorf("parsed %+v", parsed)
	}
	signed, err := computeSshsigSignedData(parsed.namespace, parsed.hashAlgorithm, []byte("message"))
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.PublicKey().Verify(signed, parsed.signature); err != nil {
		t.Errorf("the signature does not verify: %v", err)
	}
}
