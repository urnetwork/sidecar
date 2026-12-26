//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Access to a repository that ends from a browser: the person's key confirms the sheet that says whose access ends, though
// the log asks no key for it (owner decisions 1441, 1463 and 1490). Synthetic values only.

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// With no key, or one that the person put away, nothing ends. The question says whose access to which repository, what it
// allows and until when, and the revoke carries the key's signature.
func TestEndRepoAccessInABrowserTakesThePersonsKey(t *testing.T) {
	test := newTestRepoAccess(t)
	test.sidecar.SetHarnessSavePresence(func(context.Context, *HarnessSaveStep) SidecarPresenceCheck { return nil })
	key, keyId := addTestPresenceKey(t, test.authority.testActAuthority)
	end := func(check SidecarPresenceCheck) error {
		return test.sidecar.EndRepoAccess(t.Context(), &RepoAccessEndArgs{RepoId: test.repoId, Subject: test.writer, Confirmed: true, Check: check})
	}
	said, seen := []string{}, []byte{}
	for name, check := range map[string]SidecarPresenceCheck{
		"no check": nil,
		"put away": func(countersigned []byte) (*bridge.WebAuthnEvidence, error) {
			said = testFactTexts(test.sidecar.presenceSigns.factsOf(countersigned))
			return nil, errors.New("put away")
		},
	} {
		if err := end(check); !errors.Is(err, ErrSidecarActPresence) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if posts := test.deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted without the key", len(posts))
	}
	for _, text := range []string{"act: access_taken_back", "repository: " + test.repoId.String(), "member: " + test.writer.String(), "access: access_writer", "until: no_end"} {
		if !slices.Contains(said, text) {
			t.Errorf("the sheet doesn't say %q: %q", text, said)
		}
	}
	if err := end(testPresenceCheck(t, key, keyId, &seen)); err != nil {
		t.Fatal(err)
	}
	posts := test.deltaApi.postsSoFar()
	if len(posts) != 1 {
		t.Fatalf("%d statements posted", len(posts))
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(posts[0], signed); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPresenceCountersignature(signed, bridge.SignedPurposeAcl, test.authority.LiveKeys(Id{})[0]); err != nil {
		t.Errorf("the key's signature over the revoke: %v", err)
	}
}

// Access that is given says what it allows from now on, until when, and what it takes the place of. What names nobody is no
// question.
func TestRepoAccessFactsSayWhatIsGiven(t *testing.T) {
	test := newTestRepoAccess(t)
	until := time.Now().Add(24 * time.Hour).UnixMilli()
	said := func(grant *protocol.RepoGrant) []string {
		grant.Header = test.net.header()
		body, err := proto.Marshal(grant)
		if err != nil {
			t.Fatal(err)
		}
		return testFactTexts(test.sidecar.signedActFacts([]*sidecarActStatement{{signedType: bridge.SignedType_SIGNED_REPO_GRANT, purpose: bridge.SignedPurposeAcl, body: body}}))
	}
	facts := said(&protocol.RepoGrant{RepoId: test.repoId.Bytes(), Subject: test.writer.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER, Expires: until})
	for _, text := range []string{"act: access_given", "repository: " + test.repoId.String(), "member: " + test.writer.String(), "access: access_reader", "was: access_writer"} {
		if !slices.Contains(facts, text) {
			t.Errorf("the sheet doesn't say %q: %q", text, facts)
		}
	}
	if slices.Contains(facts, "until: no_end") {
		t.Errorf("access for a day has no end: %q", facts)
	}
	if facts := said(&protocol.RepoGrant{RepoId: test.repoId.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER}); len(facts) != 0 {
		t.Errorf("access for nobody says %q", facts)
	}
}
