//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The sidecar_testhooks seam for sidecartest's compute fakes (CTEST-M11-02's FakeComputePolicy, DESIGN-COMPUTE §18): a
// verifier that pins test keys in place of the release's, and a store whose release's copy a test gives;
// and, for a test that opens a whole Sidecar it cannot reach inside, as an SDK test opens the app's core (QD-1821),
// settings that make the Sidecar's own policy store do both. Only the sidecar_testhooks build has it (§22.4), and make
// check fails a release leg built with that tag, so no shipped build trusts a test key.

package sidecar

import (
	"bytes"
	"sync"

	"github.com/urnetwork/connect/releasesig"
)

// A verifier pinning releaseKeys, for a production build's namespace or, with staging, a staging build's.
func NewComputePolicyVerifierForTest(settings *AttestSettings, releaseKeys releasesig.Keys, staging bool) *ComputePolicyVerifier {
	namespace := ComputePolicyNamespace
	if staging {
		namespace = ComputePolicyStagingNamespace
	}
	return newComputePolicyVerifier(settings, releaseKeys, namespace, staging)
}

// The same pinning builderKeys as the build machine's too.
func NewComputePolicyVerifierOfBothForTest(settings *AttestSettings, releaseKeys releasesig.Keys, builderKeys releasesig.Keys, staging bool) *ComputePolicyVerifier {
	verifier := NewComputePolicyVerifierForTest(settings, releaseKeys, staging)
	return newComputePolicyVerifierOfBoth(settings, releaseKeys, builderKeys, verifier.namespace, staging)
}

// Gives the store these args build the release's copy document and signature in place of the embedded one; nil and
// nil is a build that carries none.
func (self *ComputePolicyStoreArgs) SetReleaseCopyForTest(document []byte, signature []byte) {
	self.releaseDocument = document
	self.releaseSignature = signature
	self.releaseGiven = true
}

// Where a build that is no test's program fetches its policies from by default. A test that serves that place itself, in a
// world where its name leads nowhere else, gives it to a Sidecar of its own through AttestSettings.FetchBaseUrls, which has
// none in a test's program.
func ComputePolicyServingUrlForTest() string {
	return computePolicyBuildServingUrl
}

// A release a test stands in for this build's: the keys its signatures are verified under, and its copy.
type computeAttestTestRelease struct {
	releaseKeys releasesig.Keys
	staging     bool
	document    []byte
	signature   []byte
}

// The releases tests stand in, by the settings a Sidecar is built with (SetTestReleaseForTest).
var computeAttestTestReleases sync.Map

// Makes a Sidecar built with these settings trust releaseKeys alone for its compute policy store, as a production build's
// namespace or, with staging, a staging build's, and read document and signature as the release's copy in place of the
// embedded one (QD-1821): what an SDK test needs to read a signed catalogue through the app's own core.
func (self *AttestSettings) SetTestReleaseForTest(releaseKeys releasesig.Keys, staging bool, document []byte, signature []byte) {
	computeAttestTestReleases.Store(self, &computeAttestTestRelease{releaseKeys: releaseKeys, staging: staging,
		document: bytes.Clone(document), signature: bytes.Clone(signature)})
}

// Stands the test release settings carry in for this build's in args, a Sidecar's policy store's; nothing where they
// carry none.
func computeAttestTestStoreArgs(settings *AttestSettings, args *ComputePolicyStoreArgs) {
	value, ok := computeAttestTestReleases.Load(settings)
	if !ok {
		return
	}
	release := value.(*computeAttestTestRelease)
	args.Verifier = NewComputePolicyVerifierForTest(settings, release.releaseKeys, release.staging)
	args.SetReleaseCopyForTest(release.document, release.signature)
}

// Offers a signed fixture policy to this store using the test keys, through the normal commit path.
func (self *ComputePolicyStore) OfferWithVerifierForTest(document []byte, signature []byte, verifier *ComputePolicyVerifier) (*ComputePolicy, error) {
	return self.offerWith(verifier, document, signature)
}
