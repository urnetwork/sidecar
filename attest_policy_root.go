//go:build !ios_extension && !sidecar_http

// The compute policy's roots and namespaces (DESIGN-COMPUTE §5.4, D-ATTEST-9, Q-ATTEST-4). Two may sign the policy and
// its tickets, the owner and the build machine (owner decisions 1199, 1217 and 1225), each with keys of their own:
//
//   - the owner, with the keys every app release of ours and ur's own are signed with, connect/releasesig's
//     ReleaseKeys: an Ed25519 and an ML-DSA-87 key of the day, and a spare of each. One person signs alone, on the
//     release Mac, up to TicketBatchMaxLifetime of tickets in advance;
//   - the build machine, with a pair it has for this alone, attest_policy_builder_keys.txt's, whose ML-DSA-87
//     signatures cover ComputePolicyBuilderContext. It signs one ticket a night, which lasts at most
//     BuilderTicketBatchMaxLifetime, so it holds none in advance, and renews the policy unchanged before it ends.
//
// A device takes both signatures of one of them, never one of each. No updater knows the build machine's pair, and its
// list of a nightly's files is signed by another key under another label, so neither key signs for the other's purpose.
// Who signed changes nothing about age: a device refuses an older version than it has seen from either. That number
// outlives the build machine's keys, so the versions it may sign end at BuilderPolicyMaxVersion, and the owner can
// always sign a higher one.
//
// Whoever controls either Mac can change the policy, which the owner knows. What the format keeps from the design
// before it: both signatures are required, none is good for more than a year, a policy ends within 90 days, and each
// namespace is its own.
//
// Tests stand in their own keys through the verifier's unexported constructor, and sidecartest's fakes through the
// sidecar_testhooks seam (attest_policy_testhooks.go).

package sidecar

import (
	"crypto/ed25519"
	"crypto/mldsa"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/connect/releasesig"
)

// §5.4's namespaces, identifiers. A build pins one of the two policy namespaces alone (attest_policy_pin.go,
// attest_policy_pin_staging.go), so no staging line reaches a user and no production policy runs a staging build.
const (
	// The production policy's and its tickets'.
	ComputePolicyNamespace = "ur-compute-policy"
	// The staging policy's and its tickets'.
	ComputePolicyStagingNamespace = "ur-compute-policy-staging"
)

// The label the build machine's ML-DSA-87 signatures cover, chipsign's policy purpose. A release's is
// releasesig.ReleaseContext, which the owner's cover here too.
const ComputePolicyBuilderContext = "urnetwork-policy-1"

// The word before each of the build machine's keys in its file.
const computePolicyBuilderKeyWord = "policy"

//go:embed attest_policy_builder_keys.txt
var computePolicyBuilderKeysText string

// This build's keys of the build machine, none where the file holds none. A file that does not read gives none, so
// only the owner's signatures pass; TestComputePolicyBuilderKeysFile fails on one.
var computePolicyBuilderKeys = sync.OnceValue(func() releasesig.Keys {
	keys, err := parseComputePolicyBuilderKeys(computePolicyBuilderKeysText)
	if err != nil {
		return releasesig.Keys{}
	}
	return keys
})

// Reads the build machine's public keys: a line for each, "policy <kind> <key id> <base64>", with # lines and blank
// ones between. It refuses one kind without the other, an id that is not its key's, and a key that signs releases or
// key notices, which must never be able to pass for the build machine's.
func parseComputePolicyBuilderKeys(text string) (releasesig.Keys, error) {
	refuse := func(line int, reason string) (releasesig.Keys, error) {
		return releasesig.Keys{}, fmt.Errorf("the build machine's keys, line %d: %s", line, reason)
	}
	keys := releasesig.Keys{}
	for i, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 4 || fields[0] != computePolicyBuilderKeyWord {
			return refuse(i+1, "not \"policy <kind> <key id> <base64>\"")
		}
		public, err := base64.StdEncoding.DecodeString(fields[3])
		if err != nil || releasesig.KeyId(fields[1], public) != fields[2] {
			return refuse(i+1, "the key does not match its id")
		}
		switch fields[1] {
		case releasesig.Ed25519Name:
			key := ed25519.PublicKey(public)
			if len(public) != ed25519.PublicKeySize {
				return refuse(i+1, "not an Ed25519 key")
			}
			if slices.ContainsFunc(slices.Concat(releasesig.ReleaseKeys.Ed25519, releasesig.NoticeKeys.Ed25519), func(other ed25519.PublicKey) bool { return other.Equal(key) }) {
				return refuse(i+1, "a key that signs releases")
			}
			keys.Ed25519 = append(keys.Ed25519, key)
		case releasesig.MlDsa87Name:
			key, err := mldsa.NewPublicKey(mldsa.MLDSA87(), public)
			if err != nil {
				return refuse(i+1, "not an ML-DSA-87 key")
			}
			if slices.ContainsFunc(slices.Concat(releasesig.ReleaseKeys.MlDsa87, releasesig.NoticeKeys.MlDsa87), func(other *mldsa.PublicKey) bool { return other.Equal(key) }) {
				return refuse(i+1, "a key that signs releases")
			}
			keys.MlDsa87 = append(keys.MlDsa87, key)
		default:
			return refuse(i+1, "an unknown kind of key")
		}
	}
	if (len(keys.Ed25519) == 0) != (len(keys.MlDsa87) == 0) {
		return releasesig.Keys{}, errors.New("the build machine's keys: one kind without the other")
	}
	return keys, nil
}
