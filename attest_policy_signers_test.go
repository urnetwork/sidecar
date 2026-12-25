//go:build !ios_extension && !sidecar_http && !js

// The policy's two signers (owner decisions 1217 and 1225): a device takes both signatures of the owner or both of the
// build machine, never one of each; each signer's keys and label sign for nothing else; the build machine holds no
// ticket in advance; and an older version is refused whoever signed it.

package sidecar

import (
	"encoding/base64"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect/releasesig"
)

// The vector document's statement at testAttestNow with the lines sign gives over it.
func testAttestSignedBy(t *testing.T, sign func(message []byte) []releasesig.SigLine) []byte {
	t.Helper()
	statement, salted, err := NewComputePolicyStatement(testAttestRandom("sign"), ComputePolicyNamespace, testAttestNow, testAttestPolicyDocument(t))
	if err != nil {
		t.Fatal(err)
	}
	return statement.Signature(salted[0].Salt, sign(statement.Bytes()))
}

// keys' two lines over message: the Ed25519 line, then the ML-DSA-87 line.
func testAttestLines(t *testing.T, keys *ComputePolicySigningKeys, message []byte) []releasesig.SigLine {
	t.Helper()
	lines, err := keys.SignLines(message)
	if err != nil {
		t.Fatal(err)
	}
	return lines
}

// Either signer's two signatures pass, and the policy says whose they are; a build that knows no key of the build
// machine refuses its policy.
func TestComputePolicyTakesEitherSigner(t *testing.T) {
	keys := newTestAttestKeys(t)
	document := testAttestPolicyDocument(t)
	for name, c := range map[string]struct {
		keys    *ComputePolicySigningKeys
		builder bool
	}{
		"policy.json.sig":         {keys: keys.release},
		"policy.json.builder.sig": {keys: keys.builder, builder: true},
	} {
		policy, err := keys.verifierOfBoth().Verify(document, testAttestVector(t, name), testAttestNow)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		public := c.keys.Public()
		want := ComputePolicySigner{
			Ed25519KeyId: releasesig.KeyId(releasesig.Ed25519Name, public.Ed25519[0]),
			MlDsa87KeyId: releasesig.KeyId(releasesig.MlDsa87Name, public.MlDsa87[0].Bytes()),
			SignedAt:     testAttestNow,
			Namespace:    ComputePolicyNamespace,
			Builder:      c.builder,
		}
		if signer := policy.Signer(); signer != want {
			t.Errorf("%s: signer %+v, want %+v", name, signer, want)
		}
	}
	policy, err := testAttestVerify(t, "policy.json.builder.sig", false)
	testAttestWantRefused(t, policy, err, errComputePolicySignature)
}

// One signature of each signer is refused, whichever way round, and so is one of the build machine's alone.
func TestComputePolicyRefusesOneSignatureOfEach(t *testing.T) {
	keys := newTestAttestKeys(t)
	document := testAttestPolicyDocument(t)
	for name, pick := range map[string]func(owner []releasesig.SigLine, builder []releasesig.SigLine) []releasesig.SigLine{
		"the owner's Ed25519 with the builder's ML-DSA": func(owner []releasesig.SigLine, builder []releasesig.SigLine) []releasesig.SigLine {
			return []releasesig.SigLine{owner[0], builder[1]}
		},
		"the builder's Ed25519 with the owner's ML-DSA": func(owner []releasesig.SigLine, builder []releasesig.SigLine) []releasesig.SigLine {
			return []releasesig.SigLine{builder[0], owner[1]}
		},
		"the builder's Ed25519 alone": func(owner []releasesig.SigLine, builder []releasesig.SigLine) []releasesig.SigLine {
			return builder[:1]
		},
		"the builder's ML-DSA alone": func(owner []releasesig.SigLine, builder []releasesig.SigLine) []releasesig.SigLine {
			return builder[1:]
		},
	} {
		signature := testAttestSignedBy(t, func(message []byte) []releasesig.SigLine {
			return pick(testAttestLines(t, keys.release, message), testAttestLines(t, keys.builder, message))
		})
		policy, err := keys.verifierOfBoth().Verify(document, signature, testAttestNow)
		if policy != nil || !errors.Is(err, errComputePolicySignature) {
			t.Errorf("%s: %v, %v", name, policy, err)
		}
	}
	// a line of a known key that does not verify refuses, though the other signer's two are good
	signature := testAttestSignedBy(t, func(message []byte) []releasesig.SigLine {
		bad := testAttestLines(t, keys.builder, append([]byte("other "), message...))
		return append(testAttestLines(t, keys.release, message), bad[1])
	})
	policy, err := keys.verifierOfBoth().Verify(document, signature, testAttestNow)
	testAttestWantRefused(t, policy, err, errComputePolicySignature)
}

// Each signer's ML-DSA-87 key signs under its own label alone: the build machine's under a release's or the nightly
// file list's label is refused, and so is the owner's under the build machine's.
func TestComputePolicyRefusesAnotherLabel(t *testing.T) {
	keys := newTestAttestKeys(t)
	document := testAttestPolicyDocument(t)
	for name, signing := range map[string]*ComputePolicySigningKeys{
		"the builder under a release's label":   {Ed25519: keys.builder.Ed25519, MlDsa87: keys.builder.MlDsa87, MlDsa87Context: releasesig.ReleaseContext},
		"the builder under the file list's":     {Ed25519: keys.builder.Ed25519, MlDsa87: keys.builder.MlDsa87, MlDsa87Context: "urnetwork-build-1"},
		"the owner under the builder's label":   {Ed25519: keys.release.Ed25519, MlDsa87: keys.release.MlDsa87, MlDsa87Context: ComputePolicyBuilderContext},
		"keys no build pins, under the builder": {Ed25519: keys.otherRelease.Ed25519, MlDsa87: keys.otherRelease.MlDsa87, MlDsa87Context: ComputePolicyBuilderContext},
	} {
		policy, err := keys.verifierOfBoth().Verify(document, testAttestSign(t, signing, ComputePolicyNamespace, document), testAttestNow)
		if policy != nil || !errors.Is(err, errComputePolicySignature) {
			t.Errorf("%s: %v, %v", name, policy, err)
		}
	}
}

// The build machine's pair signs no release: an updater does not pin it, and even one that did would refuse its
// ML-DSA-87 signature, which covers another label.
func TestComputePolicyBuilderKeysSignNoRelease(t *testing.T) {
	keys := newTestAttestKeys(t)
	fileName := "ur-test-linux-amd64.tar.gz"
	check := func(pinned releasesig.Keys, signing *ComputePolicySigningKeys) error {
		_, err := releasesig.Check(releasesig.Policy{State: releasesig.State2}, pinned, releasesig.Release{
			Version:    "2026.12.1-1",
			Sha256Sums: testAttestSha256sums,
			Sigs:       releasesig.RenderSigs(testAttestLines(t, signing, testAttestSha256sums)),
		}, fileName)
		return err
	}
	if err := check(keys.release.Public(), keys.release); err != nil {
		t.Fatalf("the owner's own release: %v", err)
	}
	if err := check(keys.release.Public(), keys.builder); err == nil {
		t.Error("an updater took a release the build machine's policy keys signed")
	}
	if err := check(keys.builder.Public(), keys.builder); err == nil {
		t.Error("an updater that pins the policy keys took their release")
	}
}

// The build machine's ticket lasts 72 hours from its sitting and no longer; the same batch by the owner may run 35 days.
func TestBuilderTicketLastsNoLongerThanSeventyTwoHours(t *testing.T) {
	keys := newTestAttestKeys(t)
	ticket := func(expires time.Duration) *ComputePolicyTicket {
		return &ComputePolicyTicket{
			Batch:         ComputePolicyTicketBatch{Id: testAttestBatchId("nightly"), SignedAt: testAttestSitting, Expires: testAttestSitting.Add(expires)},
			PolicyVersion: 3, NotBefore: testAttestSitting, NotAfter: testAttestSitting.Add(72 * time.Hour),
		}
	}
	verify := func(signing *ComputePolicySigningKeys, ticket *ComputePolicyTicket) (*ComputePolicyTicket, error) {
		return keys.verifierOfBoth().VerifyTicket(testAttestSignTicket(t, signing, ComputePolicyNamespace, ticket), testAttestSitting)
	}
	verified, err := verify(keys.builder, ticket(72*time.Hour))
	if err != nil || !verified.Signer().Builder || !verified.Current(testAttestSitting, DefaultAttestSettings()) {
		t.Fatalf("72 hours by the build machine: %+v, %v", verified, err)
	}
	if verified.Current(testAttestSitting.Add(72*time.Hour), DefaultAttestSettings()) {
		t.Error("the ticket is current at its end")
	}
	for _, long := range []time.Duration{72*time.Hour + time.Millisecond, 35 * 24 * time.Hour} {
		if ticket, err := verify(keys.builder, ticket(long)); ticket != nil || !errors.Is(err, errComputePolicyTicketFormat) {
			t.Errorf("%s by the build machine: %+v, %v", long, ticket, err)
		}
		if _, err := verify(keys.release, ticket(long)); err != nil {
			t.Errorf("%s by the owner: %v", long, err)
		}
	}
	// one it dated ahead starts no earlier than it says, so a device keeps none of them today
	ahead := ticket(72 * time.Hour)
	ahead.NotBefore, ahead.NotAfter = testAttestSitting.Add(24*time.Hour), testAttestSitting.Add(72*time.Hour)
	if verified, err := verify(keys.builder, ahead); err != nil || verified.Current(testAttestSitting, DefaultAttestSettings()) {
		t.Errorf("a ticket from tomorrow: %+v, %v", verified, err)
	}
}

// The nightly batch the pipeline builds is one ticket from the sitting for 72 hours, which a device takes at once.
func TestTicketBatchNightlyIsOneTicketFromItsSitting(t *testing.T) {
	keys := newTestAttestKeys(t)
	batches := NewComputeTicketBatchBuilder(&ComputeTicketBatchBuilderArgs{Clock: newTestAttestClock(testAttestSitting), Random: testAttestRandom("nightly")})
	batch, err := batches.Build(&ComputeTicketBatchArgs{PolicyVersion: 3, Nightly: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Tickets) != 1 || !batch.Tickets[0].NotBefore.Equal(testAttestSitting) || !batch.Tickets[0].NotAfter.Equal(testAttestSitting.Add(72*time.Hour)) ||
		!batch.Batch.Expires.Equal(testAttestSitting.Add(72*time.Hour)) {
		t.Fatalf("batch %+v with %d tickets", batch.Batch, len(batch.Tickets))
	}
	file := testAttestSignBatch(t, keys.builder, ComputePolicyNamespace, batch)[0]
	if ticket, err := keys.verifierOfBoth().VerifyTicket(file, testAttestSitting); err != nil || !ticket.Current(testAttestSitting, DefaultAttestSettings()) {
		t.Errorf("a device at the sitting: %+v, %v", ticket, err)
	}
	builderKeys := keys.builder.Public()
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{ReleaseKeys: keys.releaseKeys(), BuilderKeys: &builderKeys, Clock: newTestAttestClock(testAttestSitting)})
	if _, err := builder.VerifyTicket(file); err != nil {
		t.Errorf("the pipeline's own check: %v", err)
	}
}

// A device never takes an older version than it has seen, whichever of the two signed either: not after a newer
// policy, and not a ticket that names an older one while the newer is withheld.
func TestComputePolicyOlderVersionRefusedWhoeverSigned(t *testing.T) {
	for name, c := range map[string]struct {
		newer, older func(keys *testAttestKeys) *ComputePolicySigningKeys
	}{
		"the owner's, then the builder's older": {
			newer: func(keys *testAttestKeys) *ComputePolicySigningKeys { return keys.release },
			older: func(keys *testAttestKeys) *ComputePolicySigningKeys { return keys.builder },
		},
		"the builder's, then the owner's older": {
			newer: func(keys *testAttestKeys) *ComputePolicySigningKeys { return keys.builder },
			older: func(keys *testAttestKeys) *ComputePolicySigningKeys { return keys.release },
		},
	} {
		t.Run(name, func(t *testing.T) {
			world := newTestAttestStoreWorld(t)
			world.verifier = world.keys.verifierOfBoth()
			store := world.open(t, 0)
			offer := func(signing *ComputePolicySigningKeys, version int) error {
				document := testAttestPolicyVersion(t, version)
				_, err := store.Offer(document, testAttestSign(t, signing, ComputePolicyNamespace, document))
				return err
			}
			if err := offer(c.newer(world.keys), 5); err != nil {
				t.Fatal(err)
			}
			if err := offer(c.older(world.keys), 4); !errors.Is(err, ErrComputePolicyStale) || testAttestNewestVersion(store) != 5 {
				t.Errorf("version 4 after 5: %v, and the store holds %d", err, testAttestNewestVersion(store))
			}
			if err := offer(c.older(world.keys), 6); err != nil || testAttestNewestVersion(store) != 6 {
				t.Errorf("version 6 after 5: %v, and the store holds %d", err, testAttestNewestVersion(store))
			}
			if reopened := world.open(t, 0); testAttestNewestVersion(reopened) != 6 {
				t.Errorf("after a restart the store holds %d", testAttestNewestVersion(reopened))
			}
		})
	}
}

// The build machine's versions end, for a policy and for a ticket, and the owner's don't: whatever it signed, a device
// that saw it takes the owner's next version and works on, also once its keys are gone from the build.
func TestBuilderVersionsEndBelowTheOwners(t *testing.T) {
	last := DefaultAttestSettings().BuilderPolicyMaxVersion
	world := &testAttestGateWorld{testAttestStoreWorld: newTestAttestStoreWorld(t)}
	world.verifier = world.keys.verifierOfBoth()
	world.clock.Set(testAttestSitting)
	world.reopen(t)
	offer := func(signing *ComputePolicySigningKeys, version uint64) error {
		document := testAttestPolicyVersion(t, int(version))
		_, err := world.policyStore.Offer(document, testAttestSignAt(t, signing, ComputePolicyNamespace, document, testAttestSitting))
		return err
	}
	offerTicket := func(signing *ComputePolicySigningKeys, version uint64) error {
		_, err := world.gate.OfferTicket(testAttestSignTicket(t, signing, ComputePolicyNamespace, &ComputePolicyTicket{
			Batch:         ComputePolicyTicketBatch{Id: testAttestBatchId("versions"), SignedAt: testAttestSitting, Expires: testAttestSitting.Add(72 * time.Hour)},
			PolicyVersion: version, NotBefore: testAttestSitting, NotAfter: testAttestSitting.Add(72 * time.Hour),
		}))
		return err
	}
	if err := offer(world.keys.release, 3); err != nil {
		t.Fatal(err)
	}
	for _, version := range []uint64{last + 1, math.MaxInt64} {
		if err := offer(world.keys.builder, version); !errors.Is(err, errComputePolicyBuilderVersion) || !errors.Is(err, ErrComputePolicyRefused) {
			t.Errorf("the builder's version %d: %v", version, err)
		}
		if err := offerTicket(world.keys.builder, version); !errors.Is(err, errComputePolicyBuilderVersion) || !errors.Is(err, ErrComputePolicyRefused) {
			t.Errorf("the builder's ticket for version %d: %v", version, err)
		}
	}
	if err := offerTicket(world.keys.builder, math.MaxUint64); !errors.Is(err, errComputePolicyBuilderVersion) {
		t.Errorf("the builder's ticket for the last number there is: %v", err)
	}
	if seen := world.policyStore.HighestSeen(); seen != 3 {
		t.Fatalf("what was refused left %d as the highest version seen", seen)
	}

	// the highest it may sign stops remote work, as a newer version does, and the owner goes on from there
	if err := offerTicket(world.keys.builder, last); err != nil {
		t.Fatal(err)
	}
	world.wantLapsed(t, testAttestSitting, ComputeRemoteLapsePolicyNewerSeen)
	world.verifier = world.keys.verifier(false)
	world.reopen(t)
	if err := offer(world.keys.release, last+1); err != nil {
		t.Fatal(err)
	}
	if err := offerTicket(world.keys.release, last+1); err != nil {
		t.Fatal(err)
	}
	world.wantRemoteWork(t, testAttestSitting)
}

// This build's file of the build machine's keys reads, and what must never be in it is refused: one kind alone, a key
// that signs releases or key notices, an id that is not the key's, and lines of another form.
func TestComputePolicyBuilderKeysFile(t *testing.T) {
	if _, err := parseComputePolicyBuilderKeys(computePolicyBuilderKeysText); err != nil {
		t.Fatalf("attest_policy_builder_keys.txt: %v", err)
	}
	line := func(kind string, public []byte) string {
		return "policy " + kind + " " + releasesig.KeyId(kind, public) + " " + base64.StdEncoding.EncodeToString(public) + "\n"
	}
	public := newTestAttestKeys(t).builder.Public()
	ed25519Line, mldsaLine := line(releasesig.Ed25519Name, public.Ed25519[0]), line(releasesig.MlDsa87Name, public.MlDsa87[0].Bytes())
	keys, err := parseComputePolicyBuilderKeys("# a comment\n\n" + mldsaLine + ed25519Line)
	if err != nil || len(keys.Ed25519) != 1 || len(keys.MlDsa87) != 1 || !keys.Ed25519[0].Equal(public.Ed25519[0]) || !keys.MlDsa87[0].Equal(public.MlDsa87[0]) {
		t.Fatalf("both keys: %+v, %v", keys, err)
	}
	if keys, err := parseComputePolicyBuilderKeys("# none yet\n"); err != nil || len(keys.Ed25519) != 0 || len(keys.MlDsa87) != 0 {
		t.Errorf("no key: %+v, %v", keys, err)
	}
	cases := map[string]string{
		"one kind alone":        ed25519Line,
		"the other kind alone":  mldsaLine,
		"another word":          strings.Replace(ed25519Line, "policy ", "build ", 1) + mldsaLine,
		"another key's id":      ed25519Line + strings.Replace(mldsaLine, releasesig.KeyId(releasesig.MlDsa87Name, public.MlDsa87[0].Bytes()), "0123456789abcdef", 1),
		"an unknown kind":       ed25519Line + mldsaLine + line("rsa", []byte("key")),
		"a short Ed25519 key":   line(releasesig.Ed25519Name, public.Ed25519[0][:31]) + mldsaLine,
		"a short ML-DSA-87 key": ed25519Line + line(releasesig.MlDsa87Name, public.MlDsa87[0].Bytes()[:100]),
		"a line of two words":   "policy key\n" + ed25519Line + mldsaLine,
	}
	for i, key := range slices.Concat(releasesig.ReleaseKeys.Ed25519, releasesig.NoticeKeys.Ed25519) {
		cases["Ed25519 release key "+string(rune('a'+i))] = line(releasesig.Ed25519Name, key) + mldsaLine
	}
	for i, key := range slices.Concat(releasesig.ReleaseKeys.MlDsa87, releasesig.NoticeKeys.MlDsa87) {
		cases["ML-DSA-87 release key "+string(rune('a'+i))] = ed25519Line + line(releasesig.MlDsa87Name, key.Bytes())
	}
	for name, text := range cases {
		if keys, err := parseComputePolicyBuilderKeys(text); err == nil || len(keys.Ed25519) != 0 || len(keys.MlDsa87) != 0 {
			t.Errorf("%s: %+v, %v", name, keys, err)
		}
	}
}
