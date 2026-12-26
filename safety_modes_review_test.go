//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestSafetyApprovalReviewAppliesToReviewedVault(t *testing.T) {
	const config = `{"version":1, "models":{"allow":[ "local:test" ]}, "approvals":{"mode":"ask"}, "compute":{"disclosures":{"approvals:auto":1}}}`
	world, server := newTestSafetyApprovalWriter(t, config)
	review := testSafetyApprovalReview(t, world, "auto")
	view := review.View()
	disclosure := view.Disclosure
	if view.Preference != "ask" || view.TargetMode != "auto" || view.DisclosureVersion != 1 || !view.Acknowledged ||
		disclosure == nil || disclosure.Id != "approvals:auto" || disclosure.Version != 1 || disclosure.Revision != 0 ||
		disclosure.Locale != "en" || disclosure.Summary != "An automatic decision can be wrong." ||
		len(disclosure.Exposed) != 1 || disclosure.Exposed[0] != "A decision can affect your data." ||
		len(disclosure.Private) != 1 || disclosure.Private[0] != "The check keeps its input on this device." {
		t.Fatalf("the review did not carry the signed English fallback and personal acknowledgment: %+v, %+v", view, disclosure)
	}
	disclosure.Exposed[0] = "changed by the caller"
	if view := review.View(); view.Disclosure.Exposed[0] != "A decision can affect your data." {
		t.Fatalf("the caller changed the reviewed text: %+v", view.Disclosure)
	}

	ctx := t.Context()
	confirmed := &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}
	if _, err := world.core.SetSafetyApprovalSettingsIfCurrent(ctx, nil, review, nil); !errors.Is(err, ErrHarnessConfigRefused) {
		t.Fatalf("an unconfirmed apply answered %v", err)
	}
	if _, err := new(Sidecar).SetSafetyApprovalSettingsIfCurrent(ctx, confirmed, review, nil); !errors.Is(err, ErrSafetyApprovalSettingsChanged) {
		t.Fatalf("a foreign Core accepted the review: %v", err)
	}
	if committed, err := world.core.SetSafetyApprovalSettingsIfCurrent(ctx, confirmed, review, nil); !committed || err != nil {
		t.Fatalf("apply did not commit: %v, %v", committed, err)
	}
	if committed, err := world.core.SetSafetyApprovalSettingsIfCurrent(ctx, confirmed, review, nil); committed || !errors.Is(err, ErrSafetyApprovalSettingsChanged) {
		t.Fatalf("the previous config was accepted after a commit: %v, %v", committed, err)
	}
	current := testSafetyApprovalReview(t, world, "auto")
	if current.View().Preference != "auto" {
		t.Fatalf("the reviewed preference did not land: %+v", current.View())
	}
	if committed, err := world.core.SetSafetyApprovalSettingsIfCurrent(ctx, confirmed, current, nil); committed || err != nil {
		t.Fatalf("a current same-mode review caused a write or failed: %v, %v", committed, err)
	}
	if len(server.postedStatements) != 1 {
		t.Fatalf("submitted %d settings writes", len(server.postedStatements))
	}
	statement, err := ParseEvsStatement(server.postedStatements[0])
	if err != nil {
		t.Fatal(err)
	}
	identity := world.core.Identity()
	push := statement.Push
	if err := statement.Verify(identity.IdentityPublicKey); err != nil ||
		!proto.Equal(push.GetAuth(), world.config.log.Pin()) ||
		!bytes.Equal(push.GetSignerSidecarId(), identity.SidecarId.Bytes()) ||
		!bytes.Equal(push.GetClientId(), identity.ClientId.Bytes()) ||
		!bytes.Equal(push.GetRepoId(), world.vault.repoId.Bytes()) {
		t.Fatalf("the push escaped its reviewed enrollment and vault: %v", err)
	}
	store, err := world.core.MemberHarnessConfig()
	if err != nil {
		t.Fatal(err)
	}
	read, err := store.Read(ctx)
	const wanted = `{"version":1, "models":{"allow":[ "local:test" ]}, "approvals":{"mode":"auto"}, "compute":{"disclosures":{"approvals:auto":1}}}`
	if err != nil {
		t.Fatal(err)
	}
	if string(read.Bytes()) != wanted {
		t.Fatalf("the change modified another key: %q", read.Bytes())
	}
}

func TestSafetyApprovalReviewRequiresExactAckForAuto(t *testing.T) {
	for _, entry := range []struct {
		name string
		data string
	}{
		{name: "absent", data: `{"version":1}`},
		{name: "older during grace", data: `{"version":1,"compute":{"disclosures":{"approvals:auto":1}}}`},
		{name: "future", data: `{"version":1,"compute":{"disclosures":{"approvals:auto":3}}}`},
		{name: "malformed", data: `{"version":1,"compute":{"disclosures":{"approvals:auto":"2"}}}`},
	} {
		world, server := newTestSafetyApprovalWriter(t, entry.data)
		world.offerPolicy(t, 4, 2)
		review := testSafetyApprovalReview(t, world, "auto")
		view := review.View()
		if view.Acknowledged || view.Disclosure == nil || view.DisclosureVersion != 2 {
			t.Fatalf("%s: the review misreported the missing exact acknowledgment: %+v", entry.name, view)
		}
		// The default is already Auto. The acknowledgment is required before a same-mode success.
		confirmed := &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}
		if committed, err := world.core.SetSafetyApprovalSettingsIfCurrent(t.Context(), confirmed, review, nil); committed || !errors.Is(err, ErrDisclosureRequired) {
			t.Fatalf("%s: Auto without its exact acknowledgment: %v, %v", entry.name, committed, err)
		}
		if len(server.postedStatements) != 0 {
			t.Fatalf("%s: Auto without acknowledgment reached the vault", entry.name)
		}
	}
}

func TestSafetyApprovalReviewAskWithoutCurrentPolicy(t *testing.T) {
	for _, entry := range []struct {
		name   string
		change func(*testSafetyApprovalWorld)
		want   error
	}{
		{name: "absent", change: func(world *testSafetyApprovalWorld) {
			world.policy.setState(computePolicyState{})
		}, want: ErrComputeDisclosurePolicyUnavailable},
		{name: "expired", change: func(world *testSafetyApprovalWorld) {
			world.attest.clock.Set(world.policy.Newest().NotAfter().Add(time.Second))
		}, want: ErrComputePolicyNotCurrent},
	} {
		world, server := newTestSafetyApprovalWriter(t, `{"version":1}`)
		entry.change(world)
		if review, err := world.core.ReviewSafetyApprovalSettings(t.Context(), world.config.networkId, world.config.ownerMemberId, "auto", "en"); review != nil || !errors.Is(err, entry.want) {
			t.Fatalf("%s: review of Auto without its policy: %v, %v", entry.name, review, err)
		}
		review := testSafetyApprovalReview(t, world, "ask")
		if view := review.View(); view.Preference != "auto" || view.TargetMode != "ask" || view.Disclosure != nil ||
			view.DisclosureVersion != 0 || view.Acknowledged {
			t.Fatalf("%s: Ask depended on the missing policy: %+v", entry.name, view)
		}
		confirmed := &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}
		if committed, err := world.core.SetSafetyApprovalSettingsIfCurrent(t.Context(), confirmed, review, nil); !committed || err != nil {
			t.Fatalf("%s: could not set Ask without the policy: %v, %v", entry.name, committed, err)
		}
		if len(server.postedStatements) != 1 {
			t.Fatalf("%s: Ask submitted %d writes", entry.name, len(server.postedStatements))
		}
	}
}

func TestSafetyApprovalReviewRejectsReboundOwner(t *testing.T) {
	world, server := newTestSafetyApprovalWriter(t, `{"version":1}`)
	ctx := t.Context()
	other := testConfigId("different signed-in actor")
	for _, expected := range []struct{ network, member Id }{
		{network: world.config.networkId, member: other},
		{network: other, member: world.config.ownerMemberId},
	} {
		if review, err := world.core.ReviewSafetyApprovalSettings(ctx, expected.network, expected.member, "ask", "en"); review != nil || !errors.Is(err, ErrSafetyApprovalSettingsChanged) {
			t.Fatalf("review for another signed-in actor: %v, %v", review, err)
		}
	}
	if world.vault.reads != 0 {
		t.Fatal("the review for another actor reached the vault")
	}
	review := testSafetyApprovalReview(t, world, "ask")
	original := world.core.Identity()
	row, ok := world.core.networkRecordOf(original.NetworkId)
	if !ok {
		t.Fatal("the original actor has no enrollment")
	}
	replacement := original.clone()
	replacement.ClientId = testConfigId("different enrollment client")
	replacement.Generation++
	newRow := row
	newRow.ClientId, newRow.Generation = replacement.ClientId, replacement.Generation
	if err := world.core.instance.RecordNetwork(newRow); err != nil {
		t.Fatal(err)
	}
	reads := world.vault.reads
	assertStale := func(label string) {
		t.Helper()
		confirmed := &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}
		if err := world.core.CheckSafetyApprovalSettingsReviewCurrent(ctx, review); !errors.Is(err, ErrHarnessConfigUnavailable) {
			t.Fatalf("%s: published a stale review: %v", label, err)
		}
		if committed, err := world.core.SetSafetyApprovalSettingsIfCurrent(ctx, confirmed, review, nil); committed || !errors.Is(err, ErrHarnessConfigUnavailable) {
			t.Fatalf("%s: stale review answered %v, %v", label, committed, err)
		}
		if len(server.postedStatements) != 0 || world.vault.reads != reads {
			t.Fatalf("%s: stale review reached the vault", label)
		}
	}
	assertStale("new binding before the native run catches up")
	world.core.setIdentity(world.core.coreSecrets, replacement)
	assertStale("identity moved on the same receiving Core")
	if err := world.core.instance.RecordNetwork(row); err != nil {
		t.Fatal(err)
	}
	world.core.setIdentity(world.core.coreSecrets, original)
	assertStale("same identity fields after an intervening binding")
}

// A same-mode successor (A, B, then A again) still changes the reviewed predecessor.
func TestSafetyApprovalReviewRejectsChangedPredecessor(t *testing.T) {
	confirmed := &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}
	const config = `{"version":1,"approvals":{"mode":"ask"}}`
	world, server := newTestSafetyApprovalWriter(t, config)
	review := testSafetyApprovalReview(t, world, "ask")
	world.vault.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(`{"version":1,"approvals":{"mode":"auto"}}`)})
	world.vault.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(config)})
	if committed, err := world.core.SetSafetyApprovalSettingsIfCurrent(t.Context(), confirmed, review, nil); committed || !errors.Is(err, ErrSafetyApprovalSettingsChanged) {
		t.Fatalf("a same-mode successor was accepted on the old review: %v, %v", committed, err)
	}
	if len(server.postedStatements) != 0 {
		t.Fatal("the stale same-mode review submitted a write")
	}
}

// An edit that lands while the reviewed write is pushed wins the conditional commit, and the review is not rebased.
func TestSafetyApprovalReviewRejectsChangedPredecessorAtCommit(t *testing.T) {
	confirmed := &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}
	world, server := newTestSafetyApprovalWriter(t, `{"version":1,"approvals":{"mode":"ask"},"compute":{"disclosures":{"approvals:auto":1}}}`)
	review := testSafetyApprovalReview(t, world, "auto")
	var competingVersion uint64
	server.onPush = func(_ *EvsStatement) {
		if competingVersion == 0 {
			world.vault.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(`{"version":1,"approvals":{"mode":"ask"}}`)})
			competingVersion, _ = world.vault.head()
		}
	}
	if committed, err := world.core.SetSafetyApprovalSettingsIfCurrent(t.Context(), confirmed, review, nil); committed || !errors.Is(err, ErrSafetyApprovalSettingsChanged) {
		t.Fatalf("Auto rebased over an intervening edit: %v, %v", committed, err)
	}
	if version, _ := world.vault.head(); version != competingVersion || len(server.postedStatements) != 1 {
		t.Fatalf("the conditional edit survived a conflict: head %d, competing head %d, submissions %d", version, competingVersion, len(server.postedStatements))
	}
}

func TestSafetyApprovalReviewChecksPolicyAtSigningAndSend(t *testing.T) {
	for _, entry := range []struct {
		name   string
		atSign bool
		renew  bool
	}{
		{name: "signing", atSign: true},
		{name: "after token acquisition"},
		{name: "on token renewal", renew: true},
	} {
		world, server := newTestSafetyApprovalWriter(t, `{"version":1,"approvals":{"mode":"ask"},"compute":{"disclosures":{"approvals:auto":1}}}`)
		review := testSafetyApprovalReview(t, world, "auto")
		client := world.core.MemberReplica().evs
		var signed atomic.Bool
		sign := client.args.Sign
		client.args.Sign = func(purpose string, kind bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			answer, err := sign(purpose, kind, body, agentId)
			if err == nil && signed.CompareAndSwap(false, true) && entry.atSign {
				world.offerPolicy(t, 4, 1)
			}
			return answer, err
		}
		if entry.renew {
			server.pushRefusals = []*evsTestRefusal{{
				status: http.StatusUnauthorized,
				reply:  &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED},
			}}
		}
		token := client.http.serviceToken
		client.http.serviceToken = func(ctx context.Context, resource string, scopes []string) (string, error) {
			if !entry.atSign && signed.Load() && (!entry.renew || len(server.postedStatements) == 1) {
				// A newly signed policy can keep the disclosure version and acknowledgment.
				world.offerPolicy(t, 4, 1)
			}
			return token(ctx, resource, scopes)
		}
		head, _ := world.vault.head()
		confirmed := &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}
		if committed, err := world.core.SetSafetyApprovalSettingsIfCurrent(t.Context(), confirmed, review, nil); committed || !errors.Is(err, ErrDisclosureChanged) || !signed.Load() {
			t.Fatalf("%s: the policy changed after the review: %v, %v", entry.name, committed, err)
		}
		wantSubmissions := 0
		if entry.renew {
			wantSubmissions = 1
		}
		if version, _ := world.vault.head(); version != head || len(server.postedStatements) != wantSubmissions {
			t.Fatalf("%s: the superseded policy reached the vault: head %d, submissions %d", entry.name, version, len(server.postedStatements))
		}
	}
}

func TestSafetyApprovalReviewChecksSDKOwnerBeforeSend(t *testing.T) {
	world, server := newTestSafetyApprovalWriter(t, `{"version":1}`)
	review := testSafetyApprovalReview(t, world, "ask")
	client := world.core.MemberReplica().evs
	var signing, signed, closing atomic.Bool
	sign := client.args.Sign
	client.args.Sign = func(purpose string, kind bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
		if !signing.Load() {
			t.Error("the owner did not guard the local signature")
		}
		answer, err := sign(purpose, kind, body, agentId)
		signed.Store(err == nil)
		return answer, err
	}
	token := client.http.serviceToken
	client.http.serviceToken = func(ctx context.Context, resource string, scopes []string) (string, error) {
		if signed.Load() {
			closing.Store(true)
		}
		return token(ctx, resource, scopes)
	}
	withOwner := func(use func() error) error {
		if closing.Load() {
			return ErrSidecarClosed
		}
		if use != nil {
			signing.Store(true)
			defer signing.Store(false)
			return use()
		}
		return nil
	}
	confirmed := &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}
	committed, err := world.core.SetSafetyApprovalSettingsIfCurrent(t.Context(), confirmed, review, withOwner)
	if committed || !errors.Is(err, ErrSidecarClosed) || !signed.Load() || world.core.isClosed() {
		t.Fatalf("the early SDK close flag did not fence the signed change: %v, %v", committed, err)
	}
	if len(server.postedStatements) != 0 {
		t.Fatal("a signed request crossed the SDK close flag")
	}
}

func TestSafetyApprovalReviewScopesResultAfterSend(t *testing.T) {
	world, server := newTestSafetyApprovalWriter(t, `{"version":1}`)
	review := testSafetyApprovalReview(t, world, "ask")
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	server.onPush = func(_ *EvsStatement) {
		close(entered)
		<-release
	}
	var closing atomic.Bool
	withOwner := func(use func() error) error {
		if closing.Load() {
			return ErrSidecarClosed
		}
		if use != nil {
			return use()
		}
		return nil
	}
	type result struct {
		committed bool
		err       error
	}
	resultCh := make(chan result, 1)
	confirmed := &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}
	go func() {
		committed, err := world.core.SetSafetyApprovalSettingsIfCurrent(t.Context(), confirmed, review, withOwner)
		resultCh <- result{committed: committed, err: err}
	}()
	select {
	case <-entered:
	case early := <-resultCh:
		t.Fatalf("the write never reached the response barrier: %+v", early)
	case <-time.After(sidecarTestTimeout):
		t.Fatal("the write did not reach the response barrier")
	}
	closing.Store(true)
	unblock()
	select {
	case got := <-resultCh:
		if !got.committed || !errors.Is(got.err, ErrSafetyApprovalSettingsCommitted) || !errors.Is(got.err, ErrSidecarClosed) {
			t.Fatalf("the scoped write must distinguish a late close from an ordinary success: %+v", got)
		}
	case <-time.After(sidecarTestTimeout):
		t.Fatal("the held response did not return")
	}
	if got := testSafetyApprovalReview(t, world, "ask").View(); got.Preference != "ask" {
		t.Fatalf("the original vault lost the committed change: %+v", got)
	}
}

func TestSafetyApprovalReviewLeavesLostReplyUnconfirmed(t *testing.T) {
	for _, entry := range []struct {
		name   string
		retire bool
	}{
		{name: "lost reply"},
		{name: "lost reply followed by sign-out", retire: true},
	} {
		world, server := newTestSafetyApprovalWriter(t, `{"version":1}`)
		review := testSafetyApprovalReview(t, world, "ask")
		client := world.core.MemberReplica().evs
		client.settings.PushRetryCount = 0
		if entry.retire {
			client.settings.PushRetryCount = 1
			client.settings.ReadRetryWait = 0
		}
		var retired atomic.Bool
		transport := client.http.transport
		client.http.transport = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
			response, err := transport.RoundTrip(request)
			if err == nil && request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/push") &&
				response.StatusCode == http.StatusOK {
				response.Body.Close()
				retired.Store(entry.retire)
				return nil, io.EOF
			}
			return response, err
		})
		confirmed := &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}
		committed, err := world.core.SetSafetyApprovalSettingsIfCurrent(t.Context(), confirmed, review, func(use func() error) error {
			if retired.Load() {
				return ErrSidecarClosed
			}
			if use != nil {
				return use()
			}
			return nil
		})
		wantCause := io.EOF
		if entry.retire {
			wantCause = ErrSidecarClosed
		}
		if committed || !errors.Is(err, ErrSafetyApprovalSettingsUnconfirmed) || !errors.Is(err, wantCause) {
			t.Fatalf("%s: a lost reply did not leave an unconfirmed result: %v, %v", entry.name, committed, err)
		}
		if got := testSafetyApprovalReview(t, world, "ask").View(); got.Preference != "ask" || len(server.postedStatements) != 1 {
			t.Fatalf("%s: the request did not commit exactly once in the original vault: %+v, %d sends", entry.name, got, len(server.postedStatements))
		}
	}
}

func testSafetyApprovalReview(t *testing.T, world *testSafetyApprovalWorld, mode string) *SafetyApprovalSettingsReview {
	t.Helper()
	review, err := world.core.ReviewSafetyApprovalSettings(t.Context(), world.config.networkId, world.config.ownerMemberId, mode, "fr-CA")
	if err != nil {
		t.Fatalf("review of %s: %v", mode, err)
	}
	return review
}

// In a browser a review turns automatic approvals on with the person's passkey alone, asked each time: one write of the
// mode, the acknowledgment of the reviewed explanation and the proof of both. Without the passkey, after a no and by the
// setting itself nothing is signed or sent. Asking again takes none, and leaves no proof behind.
func TestSafetyApprovalReviewInABrowserTurnsOnWithThePasskey(t *testing.T) {
	world, server := newTestSafetyApprovalWriter(t, `{"version":1,"models":{"tee_only":true},"approvals":{"mode":"ask"}}`)
	store, err := world.core.MemberHarnessConfig()
	if err != nil {
		t.Fatal(err)
	}
	store.turnsApprovalsOn = false
	world.core.clock = world.core.MemberReplica().Evs().clock
	confirmed := &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}
	saver := world.saverWith(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	world.config.log.State().SidecarRow(world.config.owner.sidecarId).Capabilities = configCapabilityBrowser
	passkey := saver.key
	refused := errors.New("the person closed the window")
	turnOn := func() (bool, error) {
		return world.core.SetSafetyApprovalSettingsIfCurrent(t.Context(), confirmed, testSafetyApprovalReview(t, world, "auto"), nil)
	}

	if err := world.core.SetSafetyApprovalSettings(t.Context(), confirmed, `{"mode":"auto"}`); !errors.Is(err, ErrHarnessConfigRefused) {
		t.Fatalf("the setting: %v", err)
	}
	saver.key = nil
	if committed, err := turnOn(); committed || !errors.Is(err, ErrSidecarActPresence) {
		t.Fatalf("without a passkey: %t, %v", committed, err)
	}
	saver.key, saver.answer = passkey, func([]byte) (*bridge.WebAuthnEvidence, error) { return nil, refused }
	if committed, err := turnOn(); committed || !errors.Is(err, refused) {
		t.Fatalf("after a no: %t, %v", committed, err)
	}
	if len(server.uploads) != 0 || len(server.postedStatements) != 0 {
		t.Fatalf("%d uploads and %d pushes", len(server.uploads), len(server.postedStatements))
	}

	for i, mode := range []string{"auto", "ask", "auto"} {
		saver.answer, saver.asked = nil, nil
		if mode == "auto" {
			if committed, err := turnOn(); !committed || err != nil {
				t.Fatalf("turning on, %d: %t, %v", i, committed, err)
			}
		} else if err := world.core.SetSafetyApprovalSettings(t.Context(), confirmed, `{"mode":"ask"}`); err != nil {
			t.Fatalf("turning to ask: %v", err)
		}
		if want := []HarnessSave{HarnessSaveApprovals}; mode == "auto" && !slices.Equal(saver.asked, want) || mode == "ask" && len(saver.asked) != 0 {
			t.Fatalf("the person was asked %v for %s", saver.asked, mode)
		}
		read, err := store.Read(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		preference, err := safetyApprovalMode(read)
		_, isProven := read.Key(safetyApprovalProofKey)
		if err != nil || preference != mode || !safetyApprovalAcknowledged(read, 1) || isProven != (mode == "auto") || len(read.Unconfirmed) != 0 {
			t.Fatalf("after %s it reads %s, %v, proof %t: %s", mode, preference, err, isProven, read.Bytes())
		}
		if len(server.postedStatements) != i+1 {
			t.Fatalf("%d pushes after %d changes", len(server.postedStatements), i+1)
		}
	}
}

// The settings as a device's removal would leave them know the browsers as the settings now do.
func TestARemovalsDraftKnowsTheBrowsers(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	world.authority.browsers = map[Id]bool{world.laptop: true}
	without := &memberConfigAuthorityWithout{MemberHarnessConfigAuthority: world.authority, deviceId: world.phone}
	if !without.Browser(world.laptop) || without.Browser(world.phone) {
		t.Fatal("the draft forgets who is a browser")
	}
}
