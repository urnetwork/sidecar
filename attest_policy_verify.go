//go:build !ios_extension && !sidecar_http

// The compute policy's verifier (DESIGN-COMPUTE §5.4, R-ATTEST-3, D-ATTEST-2, D-ATTEST-8, D-ATTEST-9, IC-9; owner
// decisions 1199, 1200 and 1217): two keys sign it, the owner's, which every app release of ours and ur's own are
// signed with (connect/releasesig), or the build machine's own pair (attest_policy_root.go), in the text
// attest_policy_signature.go describes, detached as <version>.json.sig. A policy verifies only when every one of these
// holds, checked in this order, each refusal its own error wrapped in ErrComputePolicyRefused:
//
//	sizes      the document within PolicyMaxByteCount and the signature within SignatureMaxByteCount
//	keys       this build pins a release key of each kind
//	framing    the signature is a statement, this document's salt and the keys' lines, in the format's one spelling
//	namespace  the statement's is this build's alone: ur-compute-policy in production, ur-compute-policy-staging in a
//	           staging or CI build, so a staging line never reaches a user
//	validity   signed at most SignatureMaxAge ago, never good forever, and not after now by more than
//	           SignatureClockAllowance, which is for a device whose clock is behind
//	document   the statement lists this document's hash under its salt
//	signature  an Ed25519 and an ML-DSA-87 signature over the statement, both by pinned keys of the owner or both by the
//	           build machine's: one alone, or one of each, is refused
//	format     the document parses strictly as this build's format (attest_policy.go)
//	version    one that the build machine signed is at most BuilderPolicyMaxVersion, so the owner can always sign a higher
//	lifetime   it ends at most PolicyMaxLifetime after it was signed
//
// A release's signature, by the same keys, never passes for a policy's, nor the reverse: a SHA256SUMS does not begin
// with a statement's first line, and a statement holds no line that a SHA256SUMS lookup reads. The same checks verify a
// freshness ticket's signature (ATTEST-M12-01), under the same namespace; the ticket's own strict parse keeps it from
// passing for a policy.
//
// Safe for concurrent use: a verifier is fixed once built.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/connect/releasesig"
)

// The reasons a signature is refused, each wrapped in ErrComputePolicyRefused.
var (
	// The document or signature past its size bound.
	errComputePolicyTooLarge = errors.New("larger than this build takes")
	// This build does not pin a key of each kind.
	errComputePolicyNoRoot = errors.New("this build pins no release key")
	// The statement's namespace is not this build's.
	errComputePolicyNamespace = errors.New("signed under another namespace")
	// Signed too long ago, or later than now.
	errComputePolicyValidity = errors.New("signed too long ago, or later than now")
	// The statement does not list the document.
	errComputePolicyDocument = errors.New("the signature is for other bytes")
	// One of the two signatures is missing or does not verify.
	errComputePolicySignature = errors.New("not signed by both keys of one signer")
	// The build machine signed a version past BuilderPolicyMaxVersion.
	errComputePolicyBuilderVersion = errors.New("its version is above those the build machine may sign")
	// The policy ends later than PolicyMaxLifetime after its signing.
	errComputePolicyLifetime = errors.New("it ends too long after it was signed")
)

// Verifies policies and tickets against this build's pins: the two signers' keys and the one namespace.
type ComputePolicyVerifier struct {
	settings *AttestSettings
	// The owner's keys, those of the day and their spares.
	releaseKeys releasesig.Keys
	// The build machine's keys; none refuses its signatures.
	builderKeys releasesig.Keys
	// The one namespace this build verifies.
	namespace string
	// Whether this is a staging or CI build.
	staging bool
}

// This build's verifier: the release keys connect/releasesig pins, the build machine's, and this build's namespace.
func NewComputePolicyVerifier(settings *AttestSettings) *ComputePolicyVerifier {
	return newComputePolicyVerifierOfBoth(settings, releasesig.ReleaseKeys, computePolicyBuilderKeys(), computePolicyBuildNamespace, computePolicyStagingBuild)
}

// A verifier over releaseKeys alone and namespace: the seam tests and sidecartest's fakes use to stand in test keys and
// either build's namespace (attest_policy_testhooks.go).
func newComputePolicyVerifier(settings *AttestSettings, releaseKeys releasesig.Keys, namespace string, staging bool) *ComputePolicyVerifier {
	return newComputePolicyVerifierOfBoth(settings, releaseKeys, releasesig.Keys{}, namespace, staging)
}

// The same over both signers' keys.
func newComputePolicyVerifierOfBoth(settings *AttestSettings, releaseKeys releasesig.Keys, builderKeys releasesig.Keys, namespace string, staging bool) *ComputePolicyVerifier {
	clone := func(keys releasesig.Keys) releasesig.Keys {
		return releasesig.Keys{Ed25519: slices.Clone(keys.Ed25519), MlDsa87: slices.Clone(keys.MlDsa87)}
	}
	return &ComputePolicyVerifier{
		settings:    settings,
		releaseKeys: clone(releaseKeys),
		builderKeys: clone(builderKeys),
		namespace:   namespace,
		staging:     staging,
	}
}

// The namespace this verifier takes.
func (self *ComputePolicyVerifier) Namespace() string {
	return self.namespace
}

// Whether it verifies for a staging or CI build.
func (self *ComputePolicyVerifier) Staging() bool {
	return self.staging
}

// The policy document holds, once its detached signature verifies at now and it parses strictly; else an error
// wrapping ErrComputePolicyRefused and the reason's own error, which never repeats the bytes. now is the device's clock
// as the caller reads it; the store and the gate never pass one earlier than the newest current ticket's start.
func (self *ComputePolicyVerifier) Verify(document []byte, signature []byte, now time.Time) (*ComputePolicy, error) {
	if self.settings.PolicyMaxByteCount < len(document) {
		return nil, fmt.Errorf("%w: the document is %w", ErrComputePolicyRefused, errComputePolicyTooLarge)
	}
	signer, err := self.verifySignature(document, signature, now)
	if err != nil {
		return nil, err
	}
	policy, err := parseComputePolicy(document, self.settings)
	if err != nil {
		return nil, err
	}
	if signer.Builder && self.settings.BuilderPolicyMaxVersion < policy.Version {
		return nil, fmt.Errorf("%w: %w", ErrComputePolicyRefused, errComputePolicyBuilderVersion)
	}
	if signer.SignedAt.Add(self.settings.PolicyMaxLifetime).Before(policy.NotAfter()) {
		return nil, fmt.Errorf("%w: %w", ErrComputePolicyRefused, errComputePolicyLifetime)
	}
	policy.signature = bytes.Clone(signature)
	policy.signer = *signer
	return policy, nil
}

// Who signed message under this build's namespace and when, checked at now, or why it is refused.
func (self *ComputePolicyVerifier) verifySignature(message []byte, signature []byte, now time.Time) (*ComputePolicySigner, error) {
	refuse := func(reason error) error {
		return fmt.Errorf("%w: %w", ErrComputePolicyRefused, reason)
	}
	if self.settings.SignatureMaxByteCount < len(signature) {
		return nil, fmt.Errorf("%w: the signature is %w", ErrComputePolicyRefused, errComputePolicyTooLarge)
	}
	if len(self.releaseKeys.Ed25519) == 0 || len(self.releaseKeys.MlDsa87) == 0 {
		return nil, refuse(errComputePolicyNoRoot)
	}
	parsed, err := parseComputePolicySignature(signature)
	if err != nil {
		return nil, refuse(err)
	}
	statement := parsed.statement
	if statement.Namespace != self.namespace {
		return nil, refuse(errComputePolicyNamespace)
	}
	if !now.Before(statement.SignedAt.Add(self.settings.SignatureMaxAge)) ||
		now.Add(self.settings.SignatureClockAllowance).Before(statement.SignedAt) {
		return nil, refuse(errComputePolicyValidity)
	}
	if !parsed.lists(message) {
		return nil, refuse(errComputePolicyDocument)
	}
	var signer *ComputePolicySigner
	for _, candidate := range []struct {
		keys    releasesig.Keys
		context string
		builder bool
	}{
		{keys: self.releaseKeys, context: releasesig.ReleaseContext},
		{keys: self.builderKeys, context: ComputePolicyBuilderContext, builder: true},
	} {
		ed25519KeyId, mldsaKeyId, bad := parsed.keyIds(candidate.keys, candidate.context)
		if bad {
			return nil, refuse(errComputePolicySignature)
		}
		if signer == nil && ed25519KeyId != "" && mldsaKeyId != "" {
			signer = &ComputePolicySigner{
				Ed25519KeyId: ed25519KeyId,
				MlDsa87KeyId: mldsaKeyId,
				SignedAt:     statement.SignedAt,
				Namespace:    statement.Namespace,
				Builder:      candidate.builder,
			}
		}
	}
	if signer == nil {
		return nil, refuse(errComputePolicySignature)
	}
	return signer, nil
}
